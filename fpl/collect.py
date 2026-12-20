"""Download the public lists and turn them into a deduplicated set of candidates."""

from __future__ import annotations

import asyncio
import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path

from curl_cffi.requests import AsyncSession

from fpl.sources import PROTOCOLS, SOURCES, Source

MAX_LIST_BYTES = 20 * 1024 * 1024  # a list bigger than this is not what we signed up for
MAX_PER_SOURCE = 100_000

_LINE = re.compile(r"^(?:(?P<scheme>[a-z0-9]+)://)?(?P<ip>\d{1,3}(?:\.\d{1,3}){3}):(?P<port>\d{1,5})$")


@dataclass
class Candidate:
    protocol: str
    ip: str
    port: int
    sources: set[str] = field(default_factory=set)

    @property
    def key(self) -> str:
        return f"{self.protocol}://{self.ip}:{self.port}"


def parse_key(key: str) -> Candidate | None:
    """``socks5://1.2.3.4:1080`` back into a candidate (for proxies we keep re-checking from history)."""
    m = _LINE.match(key.strip())
    if not m or m.group("scheme") not in PROTOCOLS:
        return None
    return _candidate(m.group("scheme"), m.group("ip"), m.group("port"))


def _candidate(protocol: str, ip: str, port: str) -> Candidate | None:
    try:
        addr = ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    n = int(port)
    # Only public unicast addresses: a list that points us at 10.x or 127.0.0.1 is broken or hostile.
    if not addr.is_global or addr.is_multicast or not 0 < n < 65536:
        return None
    return Candidate(protocol, str(addr), n)


def parse_list(text: str, protocol: str) -> list[Candidate]:
    """One ``ip:port`` per line, optionally ``scheme://ip:port``. Anything else is skipped."""
    out: list[Candidate] = []
    for line in text.splitlines():
        m = _LINE.match(line.strip())
        if not m:
            continue
        scheme = m.group("scheme")
        # A scheme in the line wins over the file's label, but only one we know how to check.
        proto = scheme if scheme in PROTOCOLS else protocol if scheme in (None, "https") else None
        if proto is None:
            continue
        c = _candidate(proto, m.group("ip"), m.group("port"))
        if c:
            out.append(c)
        if len(out) >= MAX_PER_SOURCE:
            break
    return out


async def _fetch(session: AsyncSession, src: Source) -> tuple[Source, str | None, str | None]:
    buf = bytearray()

    def sink(chunk: bytes) -> None:
        buf.extend(chunk)
        if len(buf) > MAX_LIST_BYTES:
            raise ValueError("list too large")

    try:
        r = await session.get(src.url, content_callback=sink)
    except Exception as exc:  # one broken source must not stop the run
        return src, None, f"{type(exc).__name__}: {exc}"[:200]
    if r.status_code != 200:
        return src, None, f"HTTP {r.status_code}"
    return src, buf.decode("utf-8", "replace"), None


async def collect(sources: list[Source] = SOURCES) -> tuple[dict[str, Candidate], dict[str, dict]]:
    """All candidates keyed by ``protocol://ip:port``, and a per-source report (count or error)."""
    async with AsyncSession(timeout=60) as s:
        fetched = await asyncio.gather(*(_fetch(s, src) for src in sources))
    candidates: dict[str, Candidate] = {}
    report: dict[str, dict] = {}
    for src, text, error in fetched:
        entry = report.setdefault(src.repo, {"license": src.license, "candidates": 0, "errors": []})
        if error:
            entry["errors"].append(f"{src.path}: {error}")
            continue
        for c in parse_list(text or "", src.protocol):
            known = candidates.setdefault(c.key, c)
            known.sources.add(src.repo)
            entry["candidates"] += 1
    return candidates, report


def load_exclusions(path: Path) -> set[str]:
    """``ip`` or ``ip:port`` per line (``#`` comments): addresses whose owners asked to be left out."""
    if not path.exists():
        return set()
    out = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            out.add(line)
    return out


def is_excluded(c: Candidate, exclusions: set[str]) -> bool:
    return c.ip in exclusions or f"{c.ip}:{c.port}" in exclusions
