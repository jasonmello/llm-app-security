'use strict';
// Runs the patch-queue code people copy from 05 §2 against fake KEV and EPSS answers (no network).
const test = require('node:test');
const assert = require('node:assert');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const doc = fs.readFileSync(path.join(__dirname, '../skills/jason/05-RELEASE-SUPPLY-CHAIN.md'), 'utf8');
const code = [...doc.matchAll(/```js\n([\s\S]*?)```/g)].map((m) => m[1]).find((c) => c.includes('patch-queue'));

const FAKE_FETCH = `
globalThis.fetch = async (url) => {
  const { host, searchParams } = new URL(url);
  if (process.env.FAIL === host) return { ok: false, status: 503 };
  if (host === 'www.cisa.gov') return { ok: true, json: async () => ({ vulnerabilities: [{ cveID: 'CVE-2020-0003' }] }) };
  const asked = searchParams.get('cve').split(',');
  if (asked.length > 100) throw new Error('more than 100 in one request');
  const scores = { 'CVE-2020-0001': '0.100000000', 'CVE-2020-0002': '0.900000000', 'CVE-2020-0003': '0.010000000' };
  return { ok: true, json: async () => ({ data: asked.filter((c) => scores[c]).map((cve) => ({ cve, epss: scores[cve] })) }) };
};`;

function run(t, input, env = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'queue-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  fs.writeFileSync(path.join(dir, 'fake.mjs'), FAKE_FETCH);
  fs.writeFileSync(path.join(dir, 'patch-queue.mjs'), code);
  return spawnSync(process.execPath, ['--import', './fake.mjs', 'patch-queue.mjs'],
    { cwd: dir, input, encoding: 'utf8', env: { ...process.env, ...env } });
}

test('the patch queue puts exploited flaws first, then the highest EPSS, then no score', (t) => {
  assert.ok(code, 'found the recipe in 05 §2');
  const r = run(t, JSON.stringify({ aliases: ['CVE-2020-0001', 'CVE-2020-9999', 'CVE-2020-0002', 'CVE-2020-0003', 'CVE-2020-0001'] }));
  assert.strictEqual(r.status, 0, r.stderr);
  assert.deepStrictEqual(r.stdout.trim().split('\n'),
    ['CVE-2020-0003 KEV 0.010', 'CVE-2020-0002 - 0.900', 'CVE-2020-0001 - 0.100', 'CVE-2020-9999 - no score']);
});

test('the patch queue asks in groups of 100 and loses none', (t) => {
  const r = run(t, Array.from({ length: 250 }, (_, i) => `CVE-2021-${10000 + i}`).join(' '));
  assert.strictEqual(r.status, 0, r.stderr);
  assert.strictEqual(r.stdout.trim().split('\n').length, 250);
});

test('the patch queue never passes in silence when nothing was checked', (t) => {
  const empty = run(t, '{"url":"https://github.com/advisories/GHSA-fr5h-rqp8-mj6g"}');
  assert.strictEqual(empty.status, 2);
  assert.match(empty.stderr, /nothing was checked/);
  for (const host of ['www.cisa.gov', 'api.first.org']) {
    const r = run(t, 'CVE-2020-0001', { FAIL: host });
    assert.notStrictEqual(r.status, 0, host);
    assert.strictEqual(r.stdout, '');
  }
});
