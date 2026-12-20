#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { parseArgs } from 'node:util';
import {
  ANONYMITY,
  DEFAULT_ANONYMITY,
  FORMATS,
  PROTOCOLS,
  fetchList,
  filterProxies,
  formatProxies,
} from '../lib.js';

const HELP = `free-proxy-list — free proxies re-checked every 2 hours, filtered to what you need

Usage: free-proxy-list [options]

  -p, --protocol <list>     ${PROTOCOLS.join(', ')} (comma-separated)
  -c, --country <list>      exit country, ISO codes: US,DE,JP
  -a, --anonymity <list>    ${ANONYMITY.join(', ')} (default: ${DEFAULT_ANONYMITY.join(',')})
      --https               only proxies that tunnel HTTPS with a valid certificate
      --max-latency <ms>    only proxies that answered within this time
      --min-uptime <pct>    only proxies up at least this share of checks in the last 7 days
  -n, --limit <n>           at most n proxies (fastest first)
  -f, --format <fmt>        ${FORMATS.join(', ')} (default: url)
      --url <url>           download proxies.json from this address instead (a mirror)
  -h, --help
  -v, --version

For tests and learning only: do not log in or send personal data through free proxies.
List and details: https://github.com/ProxyHatCom/free-proxy-list
`;

function fail(msg) {
  process.stderr.write(`free-proxy-list: ${msg}\n`);
  process.exit(2);
}

function list(value, allowed, name) {
  if (value == null) return undefined;
  const xs = value.split(',').map((x) => x.trim()).filter(Boolean);
  if (!xs.length) fail(`--${name} needs at least one value`);
  for (const x of xs) {
    if (allowed && !allowed.includes(x.toLowerCase())) fail(`unknown ${name} "${x}" (use ${allowed.join(', ')})`);
    if (!allowed && !/^[A-Za-z]{2}$/.test(x)) fail(`country must be a two-letter code, got "${x}"`);
  }
  return xs;
}

function number(value, name, { integer = false } = {}) {
  if (value == null) return undefined;
  const n = Number(value);
  if (!Number.isFinite(n) || n < 0 || (integer && !Number.isInteger(n))) fail(`${name} must be a number ≥ 0`);
  return n;
}

function ago(iso) {
  const min = Math.round((Date.now() - Date.parse(iso)) / 60000);
  if (!Number.isFinite(min)) return 'at an unknown time';
  return min < 90 ? `${min} min ago` : `${Math.round(min / 60)} h ago`;
}

process.stdout.on('error', (err) => {
  if (err.code === 'EPIPE') process.exit(0); // piped into head: fine
  throw err;
});

async function main() {
  let values;
  try {
    ({ values } = parseArgs({
      options: {
        protocol: { type: 'string', short: 'p' },
        country: { type: 'string', short: 'c' },
        anonymity: { type: 'string', short: 'a' },
        https: { type: 'boolean' },
        'max-latency': { type: 'string' },
        'min-uptime': { type: 'string' },
        limit: { type: 'string', short: 'n' },
        format: { type: 'string', short: 'f', default: 'url' },
        url: { type: 'string' },
        help: { type: 'boolean', short: 'h' },
        version: { type: 'boolean', short: 'v' },
      },
    }));
  } catch (err) {
    fail(`${err.message}\nRun with --help for the options.`);
  }
  if (values.help) return process.stdout.write(HELP);
  if (values.version) {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    return process.stdout.write(`${pkg.version}\n`);
  }
  if (!FORMATS.includes(values.format)) fail(`unknown format "${values.format}" (use ${FORMATS.join(', ')})`);

  const filters = {
    protocol: list(values.protocol, PROTOCOLS, 'protocol'),
    country: list(values.country, null, 'country'),
    anonymity: list(values.anonymity, ANONYMITY, 'anonymity'),
    https: values.https,
    maxLatency: number(values['max-latency'], '--max-latency'),
    minUptime: number(values['min-uptime'], '--min-uptime'),
    limit: number(values.limit, '--limit', { integer: true }),
  };

  let doc;
  try {
    doc = await fetchList(values.url ? { urls: [values.url] } : {});
  } catch (err) {
    process.stderr.write(`free-proxy-list: ${err.message}\n`);
    process.exit(1);
  }
  const proxies = filterProxies(doc.proxies, filters);
  process.stdout.write(formatProxies(proxies, values.format));
  if (process.stderr.isTTY) {
    process.stderr.write(`${proxies.length} of ${doc.proxies.length} proxies, checked ${ago(doc.updated)}\n`);
  }
}

main();
