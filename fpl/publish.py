"""Write the published files: txt by protocol and by country, JSON and CSV, run stats, README numbers."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter
from pathlib import Path

from fpl import history as hist
from fpl.check import Result
from fpl.geo import Geo, GeoInfo

# Only these go into the .txt lists. A transparent proxy hands your IP to every site; "unknown"
# means the judge could not tell, so we do not vouch for it. Both stay in JSON/CSV with the label.
LISTED = ("elite", "anonymous")
FIELDS = [
    "proxy",
    "protocol",
    "ip",
    "port",
    "exit_ip",
    "country",
    "country_name",
    "asn",
    "as_org",
    "anonymity",
    "proxy_headers",
    "https",
    "latency_ms",
    "uptime",
    "checks",
    "first_seen",
    "last_alive",
    "sources",
]
_COUNTRY_FILE = re.compile(r"^[A-Z]{2}\.txt$")
STATS_START, STATS_END = "<!-- stats:start -->", "<!-- stats:end -->"


def records(results: list[Result], geo: Geo | None, history: dict[str, dict]) -> list[dict]:
    out = []
    for r in results:
        if not r.alive:
            continue
        c = r.candidate
        g = geo.lookup(r.exit_ip) if geo and r.exit_ip else GeoInfo()
        entry = history.get(r.key, {})
        pct, n = hist.uptime(entry)
        out.append(
            {
                "proxy": r.key,
                "protocol": c.protocol,
                "ip": c.ip,
                "port": c.port,
                "exit_ip": r.exit_ip,
                "country": g.country,
                "country_name": g.country_name,
                "asn": g.asn,
                "as_org": g.as_org,
                "anonymity": r.anonymity,
                "proxy_headers": r.proxy_headers,
                "https": r.https,
                "latency_ms": r.latency_ms,
                "uptime": pct,
                "checks": n,
                "first_seen": entry.get("first_seen"),
                "last_alive": entry.get("last_alive"),
                "sources": sorted(c.sources),
            }
        )
    out.sort(key=lambda x: (x["latency_ms"] if x["latency_ms"] is not None else 1 << 30, x["proxy"]))
    return out


def _write(path: Path, lines: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(f"{x}\n" for x in lines))


def write_lists(out: Path, recs: list[dict], now: str) -> None:
    listed = [r for r in recs if r["anonymity"] in LISTED]
    hostport = lambda r: f"{r['ip']}:{r['port']}"  # noqa: E731
    _write(out / "all.txt", [r["proxy"] for r in listed])
    _write(out / "http.txt", [hostport(r) for r in listed if r["protocol"] == "http"])
    _write(out / "https.txt", [hostport(r) for r in listed if r["protocol"] == "http" and r["https"]])
    _write(out / "socks4.txt", [hostport(r) for r in listed if r["protocol"] == "socks4"])
    _write(out / "socks5.txt", [hostport(r) for r in listed if r["protocol"] == "socks5"])
    _write(out / "elite.txt", [r["proxy"] for r in listed if r["anonymity"] == "elite"])

    countries = out / "countries"
    countries.mkdir(parents=True, exist_ok=True)
    for old in countries.iterdir():
        if _COUNTRY_FILE.match(old.name):
            old.unlink()
    by_country: dict[str, list[str]] = {}
    for r in listed:
        if r["country"] and re.fullmatch(r"[A-Z]{2}", r["country"]):
            by_country.setdefault(r["country"], []).append(r["proxy"])
    for cc, lines in sorted(by_country.items()):
        _write(countries / f"{cc}.txt", lines)

    doc = {"updated": now, "count": len(recs), "proxies": recs}
    (out / "proxies.json").write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n")
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=FIELDS, lineterminator="\n")
    w.writeheader()
    for r in recs:
        row = dict(r)
        row["proxy_headers"] = ";".join(r["proxy_headers"])
        row["sources"] = ";".join(r["sources"])
        row["https"] = "" if r["https"] is None else str(r["https"]).lower()
        w.writerow(row)
    (out / "proxies.csv").write_text(buf.getvalue())


def run_stats(recs: list[dict], candidates: int, answered: int, now: str, duration_s: int) -> dict:
    proto = Counter(r["protocol"] for r in recs if r["anonymity"] in LISTED)
    anon = Counter(r["anonymity"] for r in recs)
    return {
        "time": now,
        "candidates": candidates,
        "answered": answered,
        "alive": len(recs),
        "listed": sum(proto.values()),
        "http": proto["http"],
        "https": sum(1 for r in recs if r["anonymity"] in LISTED and r["protocol"] == "http" and r["https"]),
        "socks4": proto["socks4"],
        "socks5": proto["socks5"],
        "elite": anon["elite"],
        "anonymous": anon["anonymous"],
        "transparent": anon["transparent"],
        "unknown": anon["unknown"],
        "countries": len({r["country"] for r in recs if r["anonymity"] in LISTED and r["country"]}),
        "duration_s": duration_s,
    }


def append_runs(path: Path, stats: dict) -> None:
    new = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(stats), lineterminator="\n")
        if new:
            w.writeheader()
        w.writerow(stats)


def last_listed(path: Path) -> int | None:
    """How many proxies the previous run listed, from runs.csv."""
    if not path.exists():
        return None
    rows = list(csv.DictReader(path.read_text().splitlines()))
    try:
        return int(rows[-1]["listed"]) if rows else None
    except (KeyError, ValueError):
        return None


def left_out_note(stats: dict) -> str:
    """Say why alive proxies are missing from the .txt lists, so the gap does not look like a loss."""
    left = stats["alive"] - stats["listed"]
    if left <= 0:
        return ""
    return (
        f"\n{stats['alive']} proxies answered every check; the {left} not in the `.txt` lists are left out "
        f"on purpose: {stats['transparent']} transparent (they pass your IP on) and {stats['unknown']} whose "
        f"anonymity the check could not confirm. They stay in `proxies.json` and `proxies.csv` "
        f"with that label.\n"
    )


def stats_block(stats: dict) -> str:
    when = stats["time"].replace("T", " ").removesuffix("Z")
    return (
        f"{STATS_START}\n"
        f"**{stats['listed']}** working anonymous proxies out of {stats['candidates']} published ones, "
        f"checked {when} UTC · "
        f"HTTP {stats['http']} (HTTPS-capable {stats['https']}) · SOCKS4 {stats['socks4']} · "
        f"SOCKS5 {stats['socks5']} · {stats['countries']} countries\n"
        f"{left_out_note(stats)}"
        f"{STATS_END}"
    )


def update_readme(path: Path, stats: dict) -> None:
    text = path.read_text()
    pattern = re.compile(re.escape(STATS_START) + r".*?" + re.escape(STATS_END), re.S)
    if not pattern.search(text):
        return
    path.write_text(pattern.sub(lambda _m: stats_block(stats), text, count=1))
