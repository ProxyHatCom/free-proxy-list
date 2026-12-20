"""Country and ASN of an exit IP, offline, from DB-IP Lite (CC BY 4.0: credit "IP Geolocation by DB-IP").

DB-IP publishes the Lite databases monthly, without an account or a key, and allows commercial use
with attribution. ip-api's free tier is non-commercial and GeoLite needs a license key, so neither fits.
"""

from __future__ import annotations

import datetime as dt
import gzip
import os
from dataclasses import dataclass
from pathlib import Path

import maxminddb
from curl_cffi import requests

URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{ym}.mmdb.gz"
KINDS = ("country", "asn")
MAX_GZ_BYTES = 200 * 1024 * 1024


@dataclass
class GeoInfo:
    country: str | None = None
    country_name: str | None = None
    asn: int | None = None
    as_org: str | None = None


def _months(today: dt.date) -> list[str]:
    first = today.replace(day=1)
    prev = (first - dt.timedelta(days=1)).replace(day=1)
    return [first.strftime("%Y-%m"), prev.strftime("%Y-%m")]


def download(directory: Path, today: dt.date | None = None) -> None:
    """Fetch this month's databases (last month's early in a month, before DB-IP publishes)."""
    directory.mkdir(parents=True, exist_ok=True)
    for kind in KINDS:
        target = directory / f"dbip-{kind}-lite.mmdb"
        last_error = None
        for ym in _months(today or dt.date.today()):
            r = requests.get(URL.format(kind=kind, ym=ym), timeout=120)
            if r.status_code != 200 or len(r.content) > MAX_GZ_BYTES:
                last_error = f"{kind} {ym}: HTTP {r.status_code}"
                continue
            tmp = target.with_suffix(".tmp")
            tmp.write_bytes(gzip.decompress(r.content))
            maxminddb.open_database(str(tmp)).close()  # refuse a file that does not open
            os.replace(tmp, target)
            break
        else:
            raise RuntimeError(f"no DB-IP database: {last_error}")


class Geo:
    def __init__(self, directory: Path):
        self._country = maxminddb.open_database(str(directory / "dbip-country-lite.mmdb"))
        self._asn = maxminddb.open_database(str(directory / "dbip-asn-lite.mmdb"))

    def lookup(self, ip: str) -> GeoInfo:
        info = GeoInfo()
        try:
            c = self._country.get(ip) or {}
            a = self._asn.get(ip) or {}
        except ValueError:
            return info
        country = c.get("country") or {}
        info.country = country.get("iso_code")
        info.country_name = (country.get("names") or {}).get("en")
        info.asn = a.get("autonomous_system_number")
        info.as_org = a.get("autonomous_system_organization")
        return info

    def close(self) -> None:
        self._country.close()
        self._asn.close()
