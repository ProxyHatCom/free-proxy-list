# free-proxy-list

Free HTTP, HTTPS, SOCKS4 and SOCKS5 proxies, **re-checked every 2 hours**, downloaded and filtered
from the command line or from code. The list itself lives at
[ProxyHatCom/free-proxy-list](https://github.com/ProxyHatCom/free-proxy-list): what is checked,
where the proxies come from and every field are described there.

> **For tests and learning only.** Do not log in or send personal data through free proxies: they
> are run by strangers who can read and change unencrypted traffic.

```bash
npx free-proxy-list --protocol socks5 --country US,DE --limit 20
npx free-proxy-list --https --max-latency 800 --format txt
npx free-proxy-list --anonymity elite --min-uptime 80 --format json > proxies.json
```

| Option | |
|---|---|
| `-p, --protocol` | `http`, `socks4`, `socks5` (comma-separated) |
| `-c, --country` | exit country, ISO codes: `US,DE,JP` |
| `-a, --anonymity` | `elite`, `anonymous`, `transparent`, `unknown` (default `elite,anonymous`) |
| `--https` | only proxies that tunnel HTTPS with a valid certificate |
| `--max-latency <ms>` | only proxies that answered within this time |
| `--min-uptime <pct>` | only proxies up at least this share of checks in the last 7 days |
| `-n, --limit <n>` | at most n proxies, fastest first |
| `-f, --format` | `url` (`socks5://ip:port`, default), `txt` (`ip:port`), `json`, `csv` |
| `--url <url>` | download `proxies.json` from a mirror instead |

Exit codes: 0 done (even if nothing matched), 1 the list could not be downloaded, 2 bad options.

## From code

```js
import { getProxies } from 'free-proxy-list';

const proxies = await getProxies({ protocol: ['socks5'], country: ['US'], maxLatency: 1000, limit: 10 });
console.log(proxies.map((p) => p.proxy)); // ['socks5://…', …]
```

`fetchList()`, `filterProxies(proxies, filters)` and `formatProxies(proxies, format)` are exported too.
Node.js 18.3+, no dependencies.

When you need reliability and security,
[ProxyHat](https://proxyhat.com?utm_source=npm&utm_medium=readme&utm_campaign=free-proxy-list) has
clean residential IPs in 150+ countries.

MIT
