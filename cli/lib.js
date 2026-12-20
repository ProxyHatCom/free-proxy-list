// Download and filter the list published by github.com/ProxyHatCom/free-proxy-list. No dependencies.

export const SOURCES = [
  'https://raw.githubusercontent.com/ProxyHatCom/free-proxy-list/main/proxies/proxies.json',
  // jsDelivr mirrors the repository; its copy can be a few hours behind, so it is only the fallback.
  'https://cdn.jsdelivr.net/gh/ProxyHatCom/free-proxy-list@main/proxies/proxies.json',
];

export const PROTOCOLS = ['http', 'socks4', 'socks5'];
export const ANONYMITY = ['elite', 'anonymous', 'transparent', 'unknown'];
// The same default as the published .txt files: a transparent proxy passes your IP on to the site.
export const DEFAULT_ANONYMITY = ['elite', 'anonymous'];
export const FORMATS = ['url', 'txt', 'json', 'csv'];
export const FIELDS = [
  'proxy', 'protocol', 'ip', 'port', 'exit_ip', 'country', 'country_name', 'asn', 'as_org',
  'anonymity', 'proxy_headers', 'https', 'latency_ms', 'uptime', 'checks', 'first_seen',
  'last_alive', 'sources',
];

/**
 * Fetch the current list: `{ updated, count, proxies }`.
 * Tries each URL in turn; throws if none answers with a valid document.
 */
export async function fetchList({ urls = SOURCES, timeoutMs = 30000, fetchImpl = globalThis.fetch } = {}) {
  const errors = [];
  for (const url of urls) {
    try {
      const res = await fetchImpl(url, {
        signal: AbortSignal.timeout(timeoutMs),
        headers: { 'user-agent': 'free-proxy-list-cli (+https://github.com/ProxyHatCom/free-proxy-list)' },
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const doc = await res.json();
      if (!doc || !Array.isArray(doc.proxies)) throw new Error('not a proxy list');
      return doc;
    } catch (err) {
      errors.push(`${url}: ${err.message}`);
    }
  }
  throw new Error(`could not download the list\n  ${errors.join('\n  ')}`);
}

/**
 * Keep the proxies that match every given filter. All filters are optional.
 * @param {object[]} proxies
 * @param {{protocol?: string[], country?: string[], anonymity?: string[], https?: boolean,
 *          maxLatency?: number, minUptime?: number, limit?: number}} f
 */
export function filterProxies(proxies, f = {}) {
  const set = (xs, norm) => (xs && xs.length ? new Set(xs.map(norm)) : null);
  const protocol = set(f.protocol, (x) => x.toLowerCase());
  const country = set(f.country, (x) => x.toUpperCase());
  const anonymity = set(f.anonymity?.length ? f.anonymity : DEFAULT_ANONYMITY, (x) => x.toLowerCase());
  const out = proxies.filter(
    (p) =>
      (!protocol || protocol.has(p.protocol)) &&
      (!country || country.has(p.country)) &&
      (!anonymity || anonymity.has(p.anonymity)) &&
      (!f.https || p.https === true) &&
      (f.maxLatency == null || (p.latency_ms != null && p.latency_ms <= f.maxLatency)) &&
      (f.minUptime == null || (p.uptime != null && p.uptime >= f.minUptime)),
  );
  return f.limit == null ? out : out.slice(0, f.limit);
}

function csvCell(v) {
  if (v == null) return '';
  const s = Array.isArray(v) ? v.join(';') : String(v);
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Render proxies as `url` (protocol://ip:port), `txt` (ip:port), `json` or `csv`. */
export function formatProxies(proxies, format = 'url') {
  switch (format) {
    case 'url':
      return proxies.map((p) => `${p.proxy}\n`).join('');
    case 'txt':
      return proxies.map((p) => `${p.ip}:${p.port}\n`).join('');
    case 'json':
      return `${JSON.stringify(proxies, null, 2)}\n`;
    case 'csv':
      return [FIELDS.join(','), ...proxies.map((p) => FIELDS.map((k) => csvCell(p[k])).join(','))]
        .map((l) => `${l}\n`)
        .join('');
    default:
      throw new Error(`unknown format: ${format}`);
  }
}

/** Download, filter, return the matching proxies. */
export async function getProxies(filters = {}, options = {}) {
  const doc = await fetchList(options);
  return filterProxies(doc.proxies, filters);
}
