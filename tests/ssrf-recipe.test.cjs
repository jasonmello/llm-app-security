'use strict';
// Runs the SSRF code people copy from 02 §11, so a change there cannot quietly open it.
const test = require('node:test');
const assert = require('node:assert');
const dns = require('node:dns');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { pathToFileURL } = require('node:url');

const doc = fs.readFileSync(path.join(__dirname, '../skills/jason/02-LLM-CODE-PITFALLS.md'), 'utf8');
const code = [...doc.matchAll(/```js\n([\s\S]*?)```/g)].map((m) => m[1]).find((c) => c.includes('fetchPublic'));

test('the SSRF recipe blocks internal addresses', async (t) => {
  assert.ok(code, 'found the recipe in 02 §11');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssrf-'));
  const file = path.join(dir, 'recipe.mjs');
  fs.writeFileSync(file, code);
  let hits = 0;
  const server = http.createServer((req, res) => { hits++; res.end('internal'); });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  t.after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });
  const { fetchPublic } = await import(pathToFileURL(file));

  for (const url of ['http://127.0.0.1', 'http://2130706433', 'http://0x7f.1', 'http://0.0.0.0', 'http://[::1]',
    'http://[::ffff:127.0.0.1]', 'http://[2002:7f00:1::]', 'http://10.0.0.1', 'http://172.16.0.1', 'http://192.168.0.1',
    'http://169.254.169.254', 'http://2852039166', 'http://[fd00:ec2::254]']) {
    await assert.rejects(fetchPublic(`${url}:${port}/`), /blocked address/, url);
  }
  await assert.rejects(fetchPublic('file:///etc/passwd'), /blocked protocol/);

  // Names: every answer is checked, and a second answer cannot replace the checked one.
  const answers = (list) => (host, options, done) => done(null, list.map((address) => ({ address, family: 4 })));
  const lookup = t.mock.method(dns, 'lookup', answers(['127.0.0.1']));
  await assert.rejects(fetchPublic(`http://rebind.test:${port}/`), /blocked address/);
  lookup.mock.mockImplementation(answers(['93.184.215.14', '127.0.0.1']));
  await assert.rejects(fetchPublic(`http://mixed.test:${port}/`), /blocked address/);
  assert.strictEqual(hits, 0, 'nothing reached the internal server');
});

test('the SSRF recipe connects to the checked address, refuses redirects and limits size', async (t) => {
  // 203.0.113.0/24 is a documentation range the recipe treats as public; the socket is redirected to a local server.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'ssrf-'));
  const file = path.join(dir, 'recipe.mjs');
  fs.writeFileSync(file, code);
  const { fetchPublic } = await import(pathToFileURL(file));
  const server = http.createServer((req, res) => {
    if (req.url === '/redirect') { res.writeHead(302, { location: '/' }); return res.end(); }
    res.end(req.url === '/big' ? 'x'.repeat(2000) : 'ok');
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  t.after(() => { server.close(); fs.rmSync(dir, { recursive: true, force: true }); });

  const lookup = t.mock.method(dns, 'lookup', (host, options, done) => done(null, [{ address: '203.0.113.7', family: 4 }]));
  const seen = [];
  const get = http.get;
  t.mock.method(http, 'get', (url, options, cb) => get(url, {
    ...options,
    lookup: (host, o, done) => options.lookup(host, o, (error, found) => {
      if (error) return done(error);
      seen.push(Array.isArray(found) ? found[0].address : found);
      if (o.all) return done(null, [{ address: '127.0.0.1', family: 4 }]);
      done(null, '127.0.0.1', 4);
    }),
  }, cb));
  const at = (p) => fetchPublic(`http://site.test:${port}${p}`, { maxBytes: 1000 });
  assert.strictEqual(String(await at('/')), 'ok');
  assert.deepStrictEqual(seen, ['203.0.113.7']);
  assert.strictEqual(lookup.mock.callCount(), 1, 'the name is resolved once');
  await assert.rejects(at('/redirect'), /unexpected status/);
  await assert.rejects(at('/big'), /too large/);
});
