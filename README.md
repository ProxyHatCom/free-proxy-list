# Free Proxy List — re-checked every 2 hours

> [!WARNING]
> **For tests and learning only. Do not log in or send personal data through these proxies.**
> They are run by strangers: the operator sees and can change all unencrypted traffic, and many of
> these proxies will be gone by the next check. Use them to try a scraper, test geo-blocking or learn
> how proxies work, not for anything you would not post publicly.

HTTP, HTTPS, SOCKS4 and SOCKS5 proxies collected from other public lists and **checked by us every
2 hours**: alive, real protocol, anonymity, exit country and network, latency and whether HTTPS works.
Only proxies that passed every check this run are in the files below, fastest first.

<!-- stats:start -->
**200** working anonymous proxies out of 9886 published ones, checked 2026-12-20 20:30:31 UTC · HTTP 38 (HTTPS-capable 12) · SOCKS4 151 · SOCKS5 11 · 49 countries

403 proxies answered every check; the 203 not in the `.txt` lists are left out on purpose: 87 transparent (they pass your IP on) and 116 whose anonymity the check could not confirm. They stay in `proxies.json` and `proxies.csv` with that label.
<!-- stats:end -->

## Download

| File | What is in it |
|---|---|
| [`proxies/http.txt`](proxies/http.txt) | HTTP proxies, `ip:port` |
| [`proxies/https.txt`](proxies/https.txt) | HTTP proxies that also tunnel HTTPS (CONNECT) with a valid certificate, `ip:port` |
| [`proxies/socks4.txt`](proxies/socks4.txt) | SOCKS4, `ip:port` |
| [`proxies/socks5.txt`](proxies/socks5.txt) | SOCKS5, `ip:port` |
| [`proxies/all.txt`](proxies/all.txt) | all of the above as URLs: `http://ip:port`, `socks5://ip:port` |
| [`proxies/elite.txt`](proxies/elite.txt) | only elite proxies (add no headers at all), as URLs |
| [`proxies/countries/`](proxies/countries) | one file per exit country: `US.txt`, `DE.txt`, … as URLs |
| [`proxies/proxies.json`](proxies/proxies.json) | every working proxy with all fields (below) |
| [`proxies/proxies.csv`](proxies/proxies.csv) | the same as CSV |

The `.txt` files contain only **elite** and **anonymous** proxies. Transparent proxies (they pass your
IP on to the site) and proxies whose anonymity we could not determine are only in the JSON and CSV,
labelled as such.

Direct links for scripts:

```
https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/http.txt
https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/socks5.txt
https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/proxies.json
```

The same files through the jsDelivr CDN (its copy can be a few hours behind):
`https://cdn.jsdelivr.net/gh/ProxyHatCom/free-proxy-list@main/proxies/http.txt`

```bash
curl -s https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/socks5.txt | head
```

```python
import requests

url = "https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/proxies.json"
proxies = requests.get(url, timeout=30).json()["proxies"]
fast_de = [
    p["proxy"]
    for p in proxies
    if p["country"] == "DE" and p["anonymity"] == "elite" and p["latency_ms"] < 1000
]
```

### Command line

A small CLI downloads the current list and filters it. The npm package (`npx free-proxy-list`) is
coming soon; until then run it from a clone, it has no dependencies:

```bash
git clone --depth 1 https://github.com/ProxyHatCom/free-proxy-list
cd free-proxy-list
node cli/bin/free-proxy-list.js --protocol socks5 --country US,DE --anonymity elite --limit 20
node cli/bin/free-proxy-list.js --https --max-latency 800 --format url
node cli/bin/free-proxy-list.js --min-uptime 80 --format json > proxies.json
```

Options: `--protocol http|socks4|socks5`, `--country` (ISO codes, comma-separated), `--anonymity
elite|anonymous|transparent|unknown`, `--https`, `--max-latency <ms>`, `--min-uptime <percent>`,
`--limit <n>`, `--format txt|url|json|csv`. No dependencies, Node.js 18+. Source in [`cli/`](cli).

## What is checked

Every proxy goes through two passes from a GitHub Actions runner:

1. **Alive.** A plain HTTP request through the proxy to Cloudflare's
   [trace page](https://www.cloudflare.com/cdn-cgi/trace). The answer must be an untouched trace and
   show an exit IP that is not ours. This drops dead proxies, fake "proxies" that serve their own
   page, honeypots that echo the request, and Cloudflare addresses that leaked into other lists.
2. **Confirmed.** The live ones are checked again, a few seconds later:
   - **latency** — time of the second trace request, in milliseconds, from a GitHub-hosted runner (usually in the US);
   - **anonymity** — a request to the [httpbin.org](https://httpbin.org/get) judge shows which headers
     the proxy added. `elite`: no proxy headers and our IP nowhere; `anonymous`: proxy headers such as
     `Via`, but our IP hidden; `transparent`: our IP passed on (`X-Forwarded-For` and the like).
     The logic is [proxyvet](https://github.com/ProxyHatCom/proxyvet)'s, our open-source proxy checker;
   - **HTTPS** — a request to `https://www.cloudflare.com/cdn-cgi/trace` through the proxy with full
     certificate verification. A proxy that presents another certificate (TLS interception) fails;
   - **country and network** of the exit IP, from the DB-IP Lite databases.

A proxy that fails the second pass is not published. Country is where traffic **leaves** the proxy,
which is not always the address you connect to.

### Fields in `proxies.json` / `proxies.csv`

| Field | Meaning |
|---|---|
| `proxy` | `protocol://ip:port`, ready to pass to most HTTP clients |
| `protocol` | `http`, `socks4` or `socks5` |
| `ip`, `port` | address you connect to |
| `exit_ip` | address the site sees |
| `country`, `country_name` | exit country (ISO 3166-1 alpha-2) |
| `asn`, `as_org` | network of the exit IP |
| `anonymity` | `elite`, `anonymous`, `transparent` or `unknown` |
| `proxy_headers` | headers the proxy added to our request (names only) |
| `https` | `true` if HTTPS through the proxy worked with a valid certificate |
| `latency_ms` | response time of the second check |
| `uptime` | percent of our checks it passed over the last 7 days (84 checks) |
| `checks` | how many of those checks there were so far |
| `first_seen`, `last_alive` | UTC time we first saw it working, and last saw it working |
| `sources` | lists it was found in; `history` means we keep re-checking it after its list dropped it |

Run history: [`data/runs.csv`](data/runs.csv) (one row per run) and
[`data/last-run.json`](data/last-run.json) (the last run, with candidates and working proxies per
source).

## Where the proxies come from

We do not scan the internet for open proxies and do not run any of these proxies. Every candidate
was already published in one of the lists below; we only check it again and publish the ones that
work. Each source is used under its license:

| Source | License |
|---|---|
| [monosans/proxy-list](https://github.com/monosans/proxy-list) | MIT |
| [vakhov/fresh-proxy-list](https://github.com/vakhov/fresh-proxy-list) | MIT |
| [iplocate/free-proxy-list](https://github.com/iplocate/free-proxy-list) | MIT |
| [ALIILAPRO/Proxy](https://github.com/ALIILAPRO/Proxy) | MIT |
| [elliottophellia/proxylist](https://github.com/elliottophellia/proxylist) | WTFPL |

Lists without a license, or under a license that does not allow this, are not used, however popular.
A proxy that worked once is re-checked for 7 days even if its list drops it, which is where the
uptime numbers come from.

**Is your address in the list and you want it out?** Open an issue with the address, or a private
report under the repository's Security tab if you prefer not to post it publicly. We add it to
[`data/exclude.txt`](data/exclude.txt) and it stops appearing from the next run.

## Need proxies you can rely on?

Free proxies are shared, short-lived and run by people you do not know. When a project needs
reliability and security, [ProxyHat](https://proxyhat.com?utm_source=github&utm_medium=readme&utm_campaign=free-proxy-list)
has clean residential IPs in 150+ countries.

## Run it yourself

```bash
pip install -e .
python -m fpl geo                         # download the DB-IP Lite databases into .geo/
python -m fpl run --limit 300             # check the first 300 candidates and write the files
```

The scheduled job is [`.github/workflows/check.yml`](.github/workflows/check.yml). A run refuses to
publish if nothing passed, or if a list of 50 or more shrank by more than 80% since the last full run:
that is more likely our problem than the proxies'. The run then fails and the old files stay; once the
cause is understood, a manual run with `force` publishes the smaller list. Runs with `--limit` are
samples: they skip that comparison and are never committed.

## License

Code: [MIT](LICENSE). The lists are compiled from the sources above under their licenses.
<a href="https://db-ip.com">IP Geolocation by DB-IP</a>: country and network data come from the DB-IP
Lite databases, licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).
