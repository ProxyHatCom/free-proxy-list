import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

import { fetchList, filterProxies, formatProxies, FIELDS } from '../lib.js';

const BIN = fileURLToPath(new URL('../bin/free-proxy-list.js', import.meta.url));
const run = promisify(execFile);

const P = (o) => ({
  proxy: `${o.protocol}://${o.ip}:${o.port}`,
  exit_ip: o.ip,
  country_name: null,
  asn: null,
  as_org: null,
  proxy_headers: [],
  checks: 3,
  first_seen: '2026-12-20T00:00:00Z',
  last_alive: '2026-12-20T00:00:00Z',
  sources: ['monosans/proxy-list'],
  ...o,
});

const DOC = {
  updated: '2026-12-20T10:00:00Z',
  count: 4,
  proxies: [
    P({ protocol: 'http', ip: '1.1.1.1', port: 80, country: 'US', anonymity: 'elite', https: true, latency_ms: 100, uptime: 100 }),
    P({ protocol: 'socks5', ip: '2.2.2.2', port: 1080, country: 'DE', anonymity: 'anonymous', https: false, latency_ms: 300, uptime: 50 }),
    P({ protocol: 'http', ip: '3.3.3.3', port: 8080, country: 'US', anonymity: 'transparent', https: true, latency_ms: 50, uptime: 100, proxy_headers: ['x-forwarded-for', 'via'] }),
    P({ protocol: 'socks4', ip: '4.4.4.4', port: 1080, country: 'JP', anonymity: 'unknown', https: null, latency_ms: 900, uptime: 66.7 }),
  ],
};

test('default filter keeps elite and anonymous only, like the .txt files', () => {
  assert.deepEqual(filterProxies(DOC.proxies).map((p) => p.ip), ['1.1.1.1', '2.2.2.2']);
});

test('filters combine', () => {
  const ips = (f) => filterProxies(DOC.proxies, f).map((p) => p.ip);
  assert.deepEqual(ips({ protocol: ['SOCKS5'] }), ['2.2.2.2']);
  assert.deepEqual(ips({ country: ['us'], anonymity: ANY() }), ['1.1.1.1', '3.3.3.3']);
  assert.deepEqual(ips({ https: true, anonymity: ANY() }), ['1.1.1.1', '3.3.3.3']);
  assert.deepEqual(ips({ maxLatency: 300 }), ['1.1.1.1', '2.2.2.2']);
  assert.deepEqual(ips({ minUptime: 60, anonymity: ANY() }), ['1.1.1.1', '3.3.3.3', '4.4.4.4']);
  assert.deepEqual(ips({ limit: 1 }), ['1.1.1.1']);
  assert.deepEqual(ips({ anonymity: ['unknown'] }), ['4.4.4.4']);
  assert.deepEqual(ips({ anonymity: [] }), ['1.1.1.1', '2.2.2.2'], 'empty anonymity keeps the safe default');
  assert.deepEqual(ips({ limit: 0 }), []);
});

function ANY() {
  return ['elite', 'anonymous', 'transparent', 'unknown'];
}

test('formats', () => {
  const two = DOC.proxies.slice(0, 2);
  assert.equal(formatProxies(two, 'url'), 'http://1.1.1.1:80\nsocks5://2.2.2.2:1080\n');
  assert.equal(formatProxies(two, 'txt'), '1.1.1.1:80\n2.2.2.2:1080\n');
  assert.deepEqual(JSON.parse(formatProxies(two, 'json')), two);
  const csv = formatProxies([DOC.proxies[2]], 'csv').split('\n');
  assert.equal(csv[0], FIELDS.join(','));
  assert.match(csv[1], /,x-forwarded-for;via,true,50,/);
  assert.equal(csv[2], '');
  assert.throws(() => formatProxies(two, 'xml'));
});

test('csv quotes cells with commas and quotes', () => {
  const p = { ...DOC.proxies[0], as_org: 'Acme, "Inc"' };
  assert.match(formatProxies([p], 'csv'), /,"Acme, ""Inc""",/);
});

test('fetchList falls back to the next URL', async () => {
  const calls = [];
  const fake = async (url) => {
    calls.push(url);
    if (url === 'a') return { ok: false, status: 503 };
    return { ok: true, json: async () => DOC };
  };
  const doc = await fetchList({ urls: ['a', 'b'], fetchImpl: fake });
  assert.equal(doc.count, 4);
  assert.deepEqual(calls, ['a', 'b']);
  await assert.rejects(
    fetchList({ urls: ['a'], fetchImpl: fake }),
    /could not download the list\n {2}a: HTTP 503/,
  );
  const notList = async () => ({ ok: true, json: async () => ({ hello: 1 }) });
  await assert.rejects(fetchList({ urls: ['x'], fetchImpl: notList }), /not a proxy list/);
});

async function withServer(fn) {
  const server = createServer((req, res) => {
    res.setHeader('content-type', 'application/json');
    res.end(JSON.stringify(DOC));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    return await fn(`http://127.0.0.1:${server.address().port}/proxies.json`);
  } finally {
    server.close();
  }
}

test('cli end to end', async () => {
  await withServer(async (url) => {
    const { stdout } = await run(process.execPath, [BIN, '--url', url, '-p', 'http,socks5', '-c', 'US,DE']);
    assert.equal(stdout, 'http://1.1.1.1:80\nsocks5://2.2.2.2:1080\n');
    const txt = await run(process.execPath, [BIN, '--url', url, '--https', '-a', 'elite,transparent', '-f', 'txt']);
    assert.equal(txt.stdout, '1.1.1.1:80\n3.3.3.3:8080\n');
  });
});

test('cli rejects bad options with exit code 2', async () => {
  for (const args of [['-p', 'ftp'], ['-c', 'USA'], ['--max-latency', 'fast'], ['--limit', '1.5'], ['-f', 'xml'], ['--nope']]) {
    await assert.rejects(run(process.execPath, [BIN, ...args]), (err) => err.code === 2, args.join(' '));
  }
});

test('cli download failure exits 1', async () => {
  await assert.rejects(
    run(process.execPath, [BIN, '--url', 'http://127.0.0.1:9/none.json']),
    (err) => err.code === 1 && /could not download/.test(err.stderr),
  );
});

test('cli --help and --version', async () => {
  assert.match((await run(process.execPath, [BIN, '--help'])).stdout, /tests and learning only/);
  assert.match((await run(process.execPath, [BIN, '-v'])).stdout, /^\d+\.\d+\.\d+\n$/);
});
