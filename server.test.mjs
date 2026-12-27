import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import http from 'node:http';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const KEY = 'vqs_live_' + 'a'.repeat(43);
const hello = [
  { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '1' } } },
  { jsonrpc: '2.0', method: 'notifications/initialized' },
];
const call = (id, name, args = {}) => ({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args } });

/** Runs the server against a pretend service and returns its answers by id. */
async function run(messages, reply, env = {}) {
  const asked = [];
  const service = http.createServer((req, res) => { asked.push(req); reply(req, res); });
  await new Promise((ready) => service.listen(0, '127.0.0.1', ready));
  const { VULCO_API_KEY: _key, VULCO_MCP_ALLOW_WRITE: _write, ...clean } = process.env;
  const child = spawn(process.execPath, [fileURLToPath(new URL('server.mjs', import.meta.url))], { env: { ...clean, VULCO_URL: `http://127.0.0.1:${service.address().port}`, ...env } });
  let out = '';
  child.stdout.on('data', (chunk) => { out += chunk; });
  child.stdin.end([...hello, ...messages].map((m) => JSON.stringify(m) + '\n').join(''));
  await new Promise((done) => child.on('close', done));
  service.close();
  return { asked, out, answers: Object.fromEntries(out.trim().split('\n').map((line) => { const m = JSON.parse(line); return [m.id, m]; })) };
}
const json = (res, body, status = 200) => { res.writeHead(status, { 'Content-Type': 'application/json' }); res.end(JSON.stringify(body)); };
const site = { host: 'www.example.com', answer: 'no', met: false, missing: ['no post-quantum key exchange'], addresses: [{ host: 'www.example.com', postQuantumKeyExchange: false, tls: 'TLSv1.2', certificateTrusted: true, certificateExpires: '2027-02-01T00:00:00.000Z', certificateFromP256Authority: null }], noAnswerFrom: [], unclear: [] };

test('without a key there is one tool, and it sends the name and nothing else', async () => {
  const { asked, answers } = await run([{ jsonrpc: '2.0', id: 2, method: 'tools/list' }, call(3, 'vulco_check_website', { website: 'WWW.example.com', require: 'pq' }), call(4, 'vulco_list_findings')], (_req, res) => json(res, site, 417));
  assert.deepEqual(answers[2].result.tools.map(({ name }) => name), ['vulco_check_website']);
  assert.equal(asked.length, 1);
  assert.equal(asked[0].url, '/pq/www.example.com?format=json&require=pq');
  assert.equal(asked[0].headers.authorization, undefined);
  const { untrustedData } = JSON.parse(answers[3].result.content[0].text);
  assert.equal(untrustedData.met, false);
  assert.equal(untrustedData.addresses[0].certificateFromP256Authority, null, 'not known is not a no');
  assert.ok(answers[4].error);
});

test('the free check never carries the account key', async () => {
  const { asked } = await run([call(2, 'vulco_check_website', { website: 'www.example.com' })], (_req, res) => json(res, site), { VULCO_API_KEY: KEY });
  assert.ok(!JSON.stringify(asked.map(({ url, headers }) => [url, headers])).includes(KEY));
});

test('addresses, internal names and tricks are refused before anything is sent', async () => {
  const odd = ['10.0.0.1', 'intranet', 'a/../b.com', 'x.com?y=1', 'http://x.com', '-x.com', `${KEY}.com`];
  const { asked, answers } = await run(odd.map((website, i) => call(10 + i, 'vulco_check_website', { website })), (_req, res) => json(res, site));
  assert.equal(asked.length, 0);
  odd.forEach((name, i) => assert.ok(answers[10 + i].error, name));
});

test('trouble at the service is an error, never a result', async () => {
  for (const [status, words] of [[429, /Too many/], [400, /not a public/], [500, /did not answer/], [302, /did not answer/]]) {
    const { answers } = await run([call(2, 'vulco_check_website', { website: 'www.example.com' })], (_req, res) => json(res, {}, status));
    assert.equal(answers[2].result.isError, true);
    assert.match(answers[2].result.content[0].text, words);
  }
});

test('with a key the account tools appear, writing only when switched on, and the key never comes back', async () => {
  const list = { jsonrpc: '2.0', id: 2, method: 'tools/list' };
  const names = async (env) => (await run([list], () => {}, env)).answers[2].result.tools.map(({ name }) => name);
  assert.deepEqual(await names({ VULCO_API_KEY: KEY }), ['vulco_check_website', 'vulco_list_findings', 'vulco_get_finding', 'vulco_verification_status']);
  assert.equal((await names({ VULCO_API_KEY: KEY, VULCO_MCP_ALLOW_WRITE: '1' })).length, 6);
  const { asked, out } = await run([call(3, 'vulco_list_findings', { limit: 1 })], (_req, res) => json(res, { total: 1, page: 1, findings: [{ assetKey: 'a'.repeat(64), algorithm: KEY, location: '<script>' }] }), { VULCO_API_KEY: KEY });
  assert.equal(asked[0].headers.authorization, `Bearer ${KEY}`);
  assert.ok(!out.includes(KEY) && !out.includes('<script>'));
});
