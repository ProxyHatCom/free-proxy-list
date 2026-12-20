"""Uptime history: the last WINDOW checks of every proxy that has worked at least once in them.

A proxy that worked once stays on our re-check list even after its source drops it, until it has
failed WINDOW checks in a row: that is how the uptime figure means something.
"""

from __future__ import annotations

import json
from pathlib import Path

WINDOW = 84  # checks kept per proxy: 7 days at one run every 2 hours


def load(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    data = json.loads(path.read_text())
    proxies = data.get("proxies") if isinstance(data, dict) else None
    return proxies if isinstance(proxies, dict) else {}


def save(path: Path, history: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {"window": WINDOW, "proxies": dict(sorted(history.items()))}
    path.write_text(json.dumps(doc, separators=(",", ":"), sort_keys=False) + "\n")


def recheck_keys(history: dict[str, dict]) -> list[str]:
    return [k for k, v in history.items() if "1" in v.get("checks", "")]


def update(history: dict[str, dict], outcomes: dict[str, bool], now: str) -> dict[str, dict]:
    """Append this run's outcome (True = alive) for every checked proxy; returns the new history."""
    out: dict[str, dict] = {}
    for key, alive in outcomes.items():
        entry = dict(history.get(key) or {})
        if not entry and not alive:
            continue  # never worked: not worth remembering
        entry.setdefault("first_seen", now)
        checks = (entry.get("checks", "") + ("1" if alive else "0"))[-WINDOW:]
        if "1" not in checks:
            continue  # dead for the whole window: forget it
        entry["checks"] = checks
        if alive:
            entry["last_alive"] = now
        out[key] = entry
    # Proxies in history that were not checked this run (should not happen) keep their record.
    for key, entry in history.items():
        if key not in outcomes:
            out[key] = entry
    return out


def uptime(entry: dict | None) -> tuple[float | None, int]:
    """(percent alive over the window, number of checks)."""
    checks = (entry or {}).get("checks", "")
    if not checks:
        return None, 0
    return round(100 * checks.count("1") / len(checks), 1), len(checks)
