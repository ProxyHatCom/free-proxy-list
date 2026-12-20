"""Check thousands of proxies at once.

The verdicts come from proxyvet (ProxyHat's proxy checker): how an error is named and how anonymity
is judged from the headers a judge saw. This module only adds the mass transport: one curl session
for many proxies, small capped answers, two passes so that the judge sees only live proxies.

Pass 1, every candidate: plain-HTTP Cloudflare trace. Alive = an untampered trace came back.
Pass 2, live ones only: the trace again (latency at low load, and a proxy must answer twice), the
anonymity judge, and an HTTPS trace through the proxy with certificate verification (a proxy that
swaps certificates fails it).
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from curl_cffi import CurlHttpVersion
from curl_cffi.requests import AsyncSession
from proxyvet.checks import JUDGE_URL, assess_anonymity, classify_exception

from fpl.collect import Candidate

TRACE_HOST = "www.cloudflare.com"
TRACE_HTTP = f"http://{TRACE_HOST}/cdn-cgi/trace"
TRACE_HTTPS = f"https://{TRACE_HOST}/cdn-cgi/trace"
BODY_LIMIT = 64 * 1024
USER_AGENT = "free-proxy-list-checker/1.0 (+https://github.com/ProxyHatCom/free-proxy-list)"


class BodyTooLarge(Exception):
    pass


@dataclass
class Result:
    candidate: Candidate
    alive: bool = False
    answered: bool = False  # passed pass 1 (alive may still turn False in pass 2)
    error: str | None = None
    latency_ms: int | None = None
    exit_ip: str | None = None
    anonymity: str | None = None  # elite | anonymous | transparent | unknown
    proxy_headers: list[str] = field(default_factory=list)  # header names the proxy added
    https: bool | None = None
    https_error: str | None = None
    judge_error: str | None = None

    @property
    def key(self) -> str:
        return self.candidate.key


@dataclass
class Fetched:
    status: int
    body: bytes
    ms: int


def proxy_url(c: Candidate) -> str:
    # socks4/socks5 resolve the target locally: every SOCKS server understands an IP, not all a name.
    return f"{c.protocol}://{c.ip}:{c.port}"


async def fetch(session: AsyncSession, url: str, proxy: str, timeout: float) -> Fetched:
    """One GET through ``proxy``; at most BODY_LIMIT bytes are kept, more aborts the transfer."""
    buf = bytearray()

    def sink(chunk: bytes) -> None:
        buf.extend(chunk)
        if len(buf) > BODY_LIMIT:
            raise BodyTooLarge

    t0 = time.monotonic()
    r = await session.get(
        url,
        proxy=proxy,
        timeout=timeout,
        allow_redirects=False,
        # Plain HTTP through a proxy must stay HTTP/1.1, or curl adds "Upgrade: h2c" (see proxyvet).
        http_version=CurlHttpVersion.V1_1,
        headers={"User-Agent": USER_AGENT},
        content_callback=sink,
    )
    return Fetched(r.status_code, bytes(buf), int((time.monotonic() - t0) * 1000))


def parse_trace(body: bytes, host: str = TRACE_HOST) -> str | None:
    """The exit IP from a Cloudflare trace, or None if this is not an untouched trace for ``host``."""
    try:
        text = body.decode("ascii")
    except UnicodeDecodeError:
        return None
    fields = dict(line.split("=", 1) for line in text.splitlines() if "=" in line)
    if fields.get("h") != host or "fl" not in fields:
        return None
    try:
        return str(ipaddress.ip_address(fields.get("ip", "")))
    except ValueError:
        return None


def _error(exc: BaseException) -> str:
    if isinstance(exc, BodyTooLarge) or isinstance(exc.__context__, BodyTooLarge):
        return "oversized_response"
    code, msg = classify_exception(exc)
    if "curl: (60)" in msg:  # the certificate we got is not www.cloudflare.com's: someone swapped it
        return "tls_cert_invalid"
    return code


async def _trace(
    session: AsyncSession, c: Candidate, url: str, timeout: float
) -> tuple[str | None, int | None, str | None]:
    """(exit_ip, ms, error) for one trace through the proxy."""
    try:
        f = await fetch(session, url, proxy_url(c), timeout)
    except Exception as exc:  # curl raises many types; all of them mean "did not work"
        return None, None, _error(exc)
    if f.status != 200:
        return None, f.ms, f"http_{f.status}"
    ip = parse_trace(f.body)
    if ip is None:
        return None, f.ms, "bad_response"  # a captive portal, an ad injector or a broken proxy
    return ip, f.ms, None


async def pass1(session: AsyncSession, c: Candidate, real_ips: set[str], timeout: float) -> Result:
    res = Result(candidate=c)
    ip, ms, err = await _trace(session, c, TRACE_HTTP, timeout)
    res.latency_ms, res.error = ms, err
    if ip and ip in real_ips:
        # Cloudflare saw our own address: the "proxy" is a Cloudflare edge (or anything else that
        # answered the trace itself), not a proxy.
        res.error = "not_a_proxy"
    elif ip:
        res.alive, res.answered, res.exit_ip = True, True, ip
    return res


async def _judge(
    session: AsyncSession, c: Candidate, url: str, sem: asyncio.Semaphore | None, timeout: float
) -> tuple[dict | None, str | None]:
    """The judge's echo of the request as it arrived, or None and why not."""
    try:
        if sem:
            async with sem:
                f = await fetch(session, url, proxy_url(c), timeout)
        else:
            f = await fetch(session, url, proxy_url(c), timeout)
    except Exception as exc:
        return None, _error(exc)
    if f.status != 200:
        return None, f"http_{f.status}"
    try:
        data = json.loads(f.body)
    except ValueError:
        return None, "bad_response"
    if not isinstance(data, dict) or not isinstance(data.get("headers"), dict):
        return None, "bad_response"
    return data, None


async def pass2(
    session: AsyncSession,
    res: Result,
    real_ips: set[str],
    judge: asyncio.Semaphore | None,
    timeout: float,
    judge_url: str | None = JUDGE_URL,
) -> Result:
    c = res.candidate
    ip, ms, err = await _trace(session, c, TRACE_HTTP, timeout)
    if not ip or ip in real_ips:
        res.alive, res.error = False, ("not_a_proxy" if ip else err) or "flaky"
        return res
    res.exit_ip, res.latency_ms = ip, ms

    res.anonymity = "unknown"
    if judge_url:
        # Two tries: a free proxy that just answered the trace often stalls once, and the public
        # judge has its own bad moments. Still failing -> "unknown", kept out of the txt lists.
        for attempt in range(2):
            data, res.judge_error = await _judge(session, c, judge_url, judge, timeout)
            if data is not None:
                level, found, _leaks = assess_anonymity(data["headers"], data.get("origin"), real_ips)
                res.anonymity, res.proxy_headers = level, sorted(found)
                break
            if attempt == 0:
                await asyncio.sleep(1)
    hip, _, herr = await _trace(session, c, TRACE_HTTPS, timeout)
    res.https = hip is not None
    res.https_error = herr
    return res


async def run_checks(
    candidates: Iterable[Candidate],
    real_ips: set[str],
    *,
    concurrency: int = 800,
    pass2_concurrency: int = 150,
    judge_concurrency: int = 40,
    timeout1: float = 10.0,
    timeout2: float = 15.0,
    judge_url: str | None = JUDGE_URL,
    progress: Callable[[str], None] | None = None,
) -> list[Result]:
    if min(concurrency, pass2_concurrency, judge_concurrency) < 1:
        raise ValueError("concurrency must be 1 or more")  # a zero-permit semaphore never finishes
    cands = list(candidates)
    say = progress or (lambda _m: None)

    async def bounded(sem: asyncio.Semaphore, coro):
        async with sem:
            return await coro

    opts = {"trust_env": False}
    s1 = asyncio.Semaphore(concurrency)
    async with AsyncSession(max_clients=concurrency, **opts) as session:
        first = await asyncio.gather(*(bounded(s1, pass1(session, c, real_ips, timeout1)) for c in cands))
    live = [r for r in first if r.alive]
    say(f"pass 1: {len(live)}/{len(cands)} answered")

    s2 = asyncio.Semaphore(pass2_concurrency)
    judge = asyncio.Semaphore(judge_concurrency)
    async with AsyncSession(max_clients=pass2_concurrency, **opts) as session:
        await asyncio.gather(
            *(bounded(s2, pass2(session, r, real_ips, judge, timeout2, judge_url)) for r in live)
        )
    say(f"pass 2: {sum(r.alive for r in live)} confirmed")
    return first
