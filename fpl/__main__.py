"""python -m fpl run | geo — the scheduled job and the database refresh."""

from __future__ import annotations

import argparse
import asyncio
import datetime as dt
import json
import sys
import time
from collections import Counter
from pathlib import Path

from curl_cffi import CurlHttpVersion
from curl_cffi.requests import AsyncSession
from proxyvet.checks import JUDGE_URL, detect_real_ips

from fpl import history as hist
from fpl import publish
from fpl.check import TRACE_HTTP, parse_trace, run_checks
from fpl.collect import collect, is_excluded, load_exclusions, parse_key
from fpl.geo import Geo, download

# Refuse to publish when the list shrinks this much at once: more likely our side broke than the
# proxies died. The previous files stay; the failed run shows up red in Actions.
MIN_SHARE_OF_PREVIOUS = 0.2


def log(msg: str) -> None:
    print(msg, flush=True)


async def preflight() -> set[str]:
    """Our own IPs, and proof that the trace and the judge answer without a proxy."""
    real_ips = await detect_real_ips()
    if not real_ips:
        raise SystemExit("preflight: cannot learn our own IP; without it leaks go unnoticed")
    async with AsyncSession(timeout=15, trust_env=False) as s:
        t = await s.get(TRACE_HTTP, http_version=CurlHttpVersion.V1_1)
        if parse_trace(t.content) not in real_ips:
            raise SystemExit(f"preflight: trace endpoint unusable (HTTP {t.status_code})")
        j = await s.get(JUDGE_URL, http_version=CurlHttpVersion.V1_1)
        if j.status_code != 200 or not isinstance(j.json().get("headers"), dict):
            raise SystemExit(f"preflight: anonymity judge down (HTTP {j.status_code})")
    return real_ips


async def run(args: argparse.Namespace) -> int:
    root = Path(args.root)
    out = root / "proxies"
    data = root / "data"
    started = time.monotonic()
    now = dt.datetime.now(dt.UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")

    real_ips = await preflight()
    log(f"preflight ok: {len(real_ips)} own IP(s)")

    candidates, report = await collect()
    history = hist.load(data / "history.json")
    for key in hist.recheck_keys(history):
        if key not in candidates and (c := parse_key(key)):
            c.sources.add("history")
            candidates[key] = c
    exclusions = load_exclusions(data / "exclude.txt")
    for key in [k for k, c in candidates.items() if is_excluded(c, exclusions)]:
        del candidates[key]
        history.pop(key, None)
    cands = list(candidates.values())
    if args.limit:
        cands = cands[: args.limit]
    log(f"candidates: {len(cands)} ({sum(v['candidates'] for v in report.values())} lines from sources)")
    for repo, entry in report.items():
        for err in entry["errors"]:
            log(f"  source error {repo}: {err}")

    results = await run_checks(cands, real_ips, concurrency=args.concurrency, progress=log)
    answered = sum(1 for r in results if r.answered)
    # Why the rest failed: the first thing to read when a run looks wrong in the Actions log.
    log(f"errors: {dict(Counter(r.error for r in results if not r.alive).most_common(12))}")
    log(f"judge errors: {dict(Counter(r.judge_error for r in results if r.alive and r.judge_error))}")

    history = hist.update(history, {r.key: r.alive for r in results}, now)
    geo = Geo(Path(args.geo_dir))
    try:
        recs = publish.records(results, geo, history)
    finally:
        geo.close()
    stats = publish.run_stats(recs, len(cands), answered, now, int(time.monotonic() - started))
    log(json.dumps(stats))

    if stats["listed"] == 0:
        log("refusing to publish: nothing passed")
        return 4
    prev = publish.last_listed(data / "runs.csv")
    if shrank_too_much(stats["listed"], prev) and not (args.limit or args.force):
        # A limited run is a sample and cannot be compared with a full one. A refused run is not
        # recorded, so a real lasting drop keeps failing until someone checks it and runs with --force.
        log(f"refusing to publish: {stats['listed']} listed now, {prev} last run (--force to accept)")
        return 4

    publish.write_lists(out, recs, now)
    publish.append_runs(data / "runs.csv", stats)
    alive_by_source: dict[str, int] = {}
    for r in recs:
        for s in r["sources"]:
            alive_by_source[s] = alive_by_source.get(s, 0) + 1
    for repo, entry in report.items():
        entry["alive"] = alive_by_source.get(repo, 0)
    (data / "last-run.json").write_text(json.dumps({"stats": stats, "sources": report}, indent=1) + "\n")
    hist.save(data / "history.json", history)
    publish.update_readme(root / "README.md", stats)
    return 0


def shrank_too_much(listed: int, prev: int | None) -> bool:
    return bool(prev and prev >= 50 and listed < prev * MIN_SHARE_OF_PREVIOUS)


def positive(value: str) -> int:
    n = int(value)
    if n < 1:
        raise argparse.ArgumentTypeError("must be 1 or more")
    return n


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="fpl")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="collect, check and publish")
    r.add_argument("--root", default=".", help="repository root to write into")
    r.add_argument("--geo-dir", default=".geo")
    r.add_argument("--concurrency", type=positive, default=800)
    r.add_argument("--limit", type=int, default=0, help="check only the first N candidates (testing)")
    r.add_argument("--force", action="store_true", help="publish even if the list shrank more than 80%%")
    g = sub.add_parser("geo", help="download the DB-IP Lite databases")
    g.add_argument("--dir", default=".geo")
    args = p.parse_args(argv)
    if args.cmd == "geo":
        download(Path(args.dir))
        return 0
    return asyncio.run(run(args))


if __name__ == "__main__":
    sys.exit(main())
