"""Offline tests: parsing, history, published files. No network."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

import pytest

from fpl import history as hist
from fpl import publish
from fpl.__main__ import main, shrank_too_much
from fpl.check import TRACE_HOST, Result, parse_trace, run_checks
from fpl.collect import Candidate, parse_key, parse_list
from fpl.sources import PROTOCOLS, SOURCES

ROOT = Path(__file__).resolve().parent.parent


# --- sources -----------------------------------------------------------------------------------


def test_every_source_is_credited_in_readme():
    readme = (ROOT / "README.md").read_text()
    for repo in {s.repo for s in SOURCES}:
        assert f"https://github.com/{repo}" in readme, f"{repo} missing from the README source table"


def test_sources_are_sane():
    for s in SOURCES:
        assert s.protocol in PROTOCOLS
        assert s.license in {"MIT", "WTFPL", "CC0-1.0", "Unlicense", "Apache-2.0", "BSD-3-Clause"}
        assert s.url.startswith("https://raw.githubusercontent.com/")
    assert len({s.url for s in SOURCES}) == len(SOURCES)


# --- list parsing --------------------------------------------------------------------------------


def test_parse_list_formats_and_junk():
    text = "\n".join(
        [
            "1.2.3.4:8080",
            "  5.6.7.8:3128  ",
            "socks5://9.9.9.9:1080",
            "https://8.8.4.4:443",  # https lists are http proxies that speak CONNECT
            "ftp://8.8.8.8:21",  # unknown scheme: skipped
            "10.0.0.1:8080",  # private
            "127.0.0.1:80",  # loopback
            "224.0.0.1:80",  # multicast
            "1.2.3.4:0",
            "1.2.3.4:70000",
            "999.1.1.1:80",
            "# comment",
            "",
            "1.2.3.4:8080:user:pass",
        ]
    )
    got = [c.key for c in parse_list(text, "http")]
    assert got == [
        "http://1.2.3.4:8080",
        "http://5.6.7.8:3128",
        "socks5://9.9.9.9:1080",
        "http://8.8.4.4:443",
    ]


def test_parse_key_roundtrip_and_rejects():
    c = parse_key("socks4://1.2.3.4:1080")
    assert c and c.protocol == "socks4" and c.ip == "1.2.3.4" and c.port == 1080
    assert parse_key("https://1.2.3.4:443") is None
    assert parse_key("1.2.3.4:443") is None
    assert parse_key("http://192.168.1.1:80") is None


# --- Cloudflare trace ----------------------------------------------------------------------------


def _trace(**over: str) -> bytes:
    fields = {"fl": "123f45", "h": TRACE_HOST, "ip": "203.0.113.7", "ts": "1.2", "visit_scheme": "http"}
    fields.update(over)
    return "".join(f"{k}={v}\n" for k, v in fields.items()).encode()


def test_parse_trace():
    assert parse_trace(_trace()) == "203.0.113.7"
    assert parse_trace(_trace(ip="2001:db8::1")) == "2001:db8::1"
    assert parse_trace(_trace(h="support.cloudflare.com")) is None  # someone else's page
    assert parse_trace(_trace(ip="not-an-ip")) is None
    assert parse_trace(b"<html>REMOTE_ADDR = 1.2.3.4</html>") is None
    assert parse_trace(b"\xff\xfe") is None
    no_fl = b"h=www.cloudflare.com\nip=203.0.113.7\n"
    assert parse_trace(no_fl) is None


# --- history -------------------------------------------------------------------------------------


def test_history_update():
    h = hist.update({}, {"http://1.1.1.2:80": True, "http://1.1.1.3:80": False}, "T1")
    assert list(h) == ["http://1.1.1.2:80"]  # never-alive proxies are not remembered
    assert h["http://1.1.1.2:80"] == {"first_seen": "T1", "checks": "1", "last_alive": "T1"}

    h = hist.update(h, {"http://1.1.1.2:80": False}, "T2")
    assert h["http://1.1.1.2:80"]["checks"] == "10"
    assert h["http://1.1.1.2:80"]["last_alive"] == "T1"
    assert hist.uptime(h["http://1.1.1.2:80"]) == (50.0, 2)
    assert hist.recheck_keys(h) == ["http://1.1.1.2:80"]


def test_history_window_forgets_dead():
    entry = {"first_seen": "T0", "checks": "1" + "0" * (hist.WINDOW - 1), "last_alive": "T0"}
    h = hist.update({"http://1.1.1.2:80": entry}, {"http://1.1.1.2:80": False}, "T9")
    assert h == {}  # the only "1" fell out of the window


def test_history_window_is_capped():
    entry = {"first_seen": "T0", "checks": "1" * hist.WINDOW}
    h = hist.update({"k": entry}, {"k": True}, "T1")
    assert len(h["k"]["checks"]) == hist.WINDOW


def test_history_save_load(tmp_path):
    h = {"http://1.1.1.2:80": {"first_seen": "T1", "checks": "1", "last_alive": "T1"}}
    hist.save(tmp_path / "data" / "history.json", h)
    assert hist.load(tmp_path / "data" / "history.json") == h
    assert hist.load(tmp_path / "missing.json") == {}


def test_uptime_empty():
    assert hist.uptime(None) == (None, 0)


# --- publishing ----------------------------------------------------------------------------------


def _result(proto, ip, port, anonymity, latency, https=False, alive=True, exit_ip=None):
    c = Candidate(proto, ip, port, {"monosans/proxy-list"})
    return Result(
        candidate=c,
        alive=alive,
        answered=alive,
        exit_ip=exit_ip or ip,
        latency_ms=latency,
        anonymity=anonymity,
        proxy_headers=["x-forwarded-for"] if anonymity == "transparent" else [],
        https=https,
    )


class FakeGeo:
    def lookup(self, ip):
        from fpl.geo import GeoInfo

        return GeoInfo(country="DE" if ip.startswith("2.") else "US", country_name="X", asn=1, as_org="Y")


def _recs():
    results = [
        _result("http", "2.0.0.1", 8080, "elite", 300, https=True),
        _result("http", "2.0.0.2", 3128, "transparent", 100),
        _result("socks5", "3.0.0.1", 1080, "anonymous", 200),
        _result("socks4", "3.0.0.2", 1080, "unknown", 50),
        _result("http", "3.0.0.3", 80, "elite", 10, alive=False),
    ]
    h = hist.update({}, {r.key: r.alive for r in results}, "T1")
    return publish.records(results, FakeGeo(), h)


def test_records_sorted_and_alive_only():
    recs = _recs()
    assert [r["proxy"] for r in recs] == [
        "socks4://3.0.0.2:1080",
        "http://2.0.0.2:3128",
        "socks5://3.0.0.1:1080",
        "http://2.0.0.1:8080",
    ]
    assert recs[0]["uptime"] == 100.0 and recs[0]["checks"] == 1


def test_write_lists(tmp_path):
    out = tmp_path / "proxies"
    (out / "countries").mkdir(parents=True)
    (out / "countries" / "FR.txt").write_text("stale\n")
    (out / "countries" / "README.md").write_text("keep\n")
    publish.write_lists(out, _recs(), "2026-12-20T00:00:00Z")

    read = lambda name: (out / name).read_text().splitlines()  # noqa: E731
    assert read("all.txt") == ["socks5://3.0.0.1:1080", "http://2.0.0.1:8080"]
    assert read("http.txt") == ["2.0.0.1:8080"]  # transparent one is not listed
    assert read("https.txt") == ["2.0.0.1:8080"]
    assert read("socks5.txt") == ["3.0.0.1:1080"]
    assert read("socks4.txt") == []  # "unknown" anonymity is not listed
    assert read("elite.txt") == ["http://2.0.0.1:8080"]
    assert sorted(p.name for p in (out / "countries").iterdir()) == ["DE.txt", "README.md", "US.txt"]
    assert read("countries/DE.txt") == ["http://2.0.0.1:8080"]

    doc = json.loads((out / "proxies.json").read_text())
    assert doc["count"] == 4 and doc["updated"] == "2026-12-20T00:00:00Z"
    assert {p["anonymity"] for p in doc["proxies"]} == {"elite", "anonymous", "transparent", "unknown"}

    rows = list(csv.DictReader((out / "proxies.csv").read_text().splitlines()))
    assert len(rows) == 4 and list(rows[0]) == publish.FIELDS
    assert rows[1]["proxy_headers"] == "x-forwarded-for"
    assert rows[3]["https"] == "true"


def test_stats_runs_and_readme(tmp_path):
    stats = publish.run_stats(_recs(), 10, 5, "2026-12-20T01:02:03Z", 42)
    assert stats["alive"] == 4 and stats["listed"] == 2
    assert (stats["http"], stats["https"], stats["socks4"], stats["socks5"]) == (1, 1, 0, 1)
    assert stats["countries"] == 2

    runs = tmp_path / "data" / "runs.csv"
    assert publish.last_listed(runs) is None
    publish.append_runs(runs, stats)
    publish.append_runs(runs, {**stats, "listed": 7})
    assert publish.last_listed(runs) == 7
    assert runs.read_text().count("time,") == 1

    readme = tmp_path / "README.md"
    readme.write_text(f"top\n{publish.STATS_START}\nold\n{publish.STATS_END}\nbottom\n")
    publish.update_readme(readme, stats)
    text = readme.read_text()
    assert "old" not in text and text.startswith("top\n") and text.endswith("bottom\n")
    assert re.search(r"\*\*2\*\* working anonymous proxies out of 10", text)
    assert "4 proxies answered every check; the 2 not in the `.txt` lists" in text
    assert "left out" not in publish.stats_block({**stats, "alive": 2})
    publish.update_readme(readme, stats)  # idempotent
    assert text == readme.read_text()


def test_readme_has_stats_markers():
    text = (ROOT / "README.md").read_text()
    assert publish.STATS_START in text and publish.STATS_END in text


def test_exclusions(tmp_path):
    from fpl.collect import is_excluded, load_exclusions

    f = tmp_path / "exclude.txt"
    assert load_exclusions(f) == set()
    f.write_text("# owners who asked\n1.2.3.4\n5.6.7.8:3128  # only this port\n\n")
    ex = load_exclusions(f)
    assert is_excluded(Candidate("http", "1.2.3.4", 80), ex)
    assert is_excluded(Candidate("socks5", "5.6.7.8", 3128), ex)
    assert not is_excluded(Candidate("http", "5.6.7.8", 8080), ex)


def test_history_keeps_unchecked_entries():
    entry = {"first_seen": "T0", "checks": "1", "last_alive": "T0"}
    h = hist.update({"a": entry}, {"b": True}, "T1")
    assert h["a"] == entry and h["b"]["checks"] == "1"


def test_concurrency_must_be_positive():
    with pytest.raises(SystemExit) as e:
        main(["run", "--concurrency", "0"])
    assert e.value.code == 2
    with pytest.raises(ValueError):
        import asyncio

        asyncio.run(run_checks([], set(), judge_concurrency=0))


def test_shrink_guard():
    assert not shrank_too_much(5, None)
    assert not shrank_too_much(1, 49)  # small lists swing a lot
    assert shrank_too_much(39, 200) and not shrank_too_much(40, 200)
