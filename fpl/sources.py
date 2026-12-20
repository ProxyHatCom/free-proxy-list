"""Where candidate proxies come from: public lists only, each under a license that allows reuse.

We never scan the internet for open proxies. Every candidate here was already published by someone
else; we only re-check it. Adding a source: it must be public, actively updated and carry a permissive
license (MIT, WTFPL, CC0...). Add it to README.md's source table in the same commit (a test checks).
"""

from __future__ import annotations

from dataclasses import dataclass

RAW = "https://raw.githubusercontent.com"


@dataclass(frozen=True)
class Source:
    repo: str  # owner/name on GitHub: the credit line in the README
    license: str  # SPDX id, as GitHub reports it for the repo
    path: str  # branch/path to the raw file
    protocol: str  # http | socks4 | socks5 — what the list says the proxies speak

    @property
    def url(self) -> str:
        return f"{RAW}/{self.repo}/{self.path}"


def _many(repo: str, license: str, files: dict[str, str]) -> list[Source]:
    return [Source(repo, license, path, protocol) for path, protocol in files.items()]


# "https" lists elsewhere mean HTTP proxies that accept CONNECT: they are checked as http and the
# HTTPS test decides whether they really tunnel TLS.
SOURCES: list[Source] = [
    *_many(
        "monosans/proxy-list",
        "MIT",
        {
            "main/proxies/http.txt": "http",
            "main/proxies/socks4.txt": "socks4",
            "main/proxies/socks5.txt": "socks5",
        },
    ),
    *_many(
        "vakhov/fresh-proxy-list",
        "MIT",
        {
            "master/http.txt": "http",
            "master/https.txt": "http",
            "master/socks4.txt": "socks4",
            "master/socks5.txt": "socks5",
        },
    ),
    *_many(
        "iplocate/free-proxy-list",
        "MIT",
        {
            "main/protocols/http.txt": "http",
            "main/protocols/https.txt": "http",
            "main/protocols/socks4.txt": "socks4",
            "main/protocols/socks5.txt": "socks5",
        },
    ),
    *_many(
        "ALIILAPRO/Proxy",
        "MIT",
        {
            "main/http.txt": "http",
            "main/socks4.txt": "socks4",
            "main/socks5.txt": "socks5",
        },
    ),
    *_many(
        "elliottophellia/proxylist",
        "WTFPL",
        {
            "master/results/http/global/http_checked.txt": "http",
            "master/results/socks4/global/socks4_checked.txt": "socks4",
            "master/results/socks5/global/socks5_checked.txt": "socks5",
        },
    ),
]

PROTOCOLS = ("http", "socks4", "socks5")
