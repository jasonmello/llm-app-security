'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { run } = require('../skills/jason/scripts/ship-gate.cjs');
const crypto = require('node:crypto');
const sha = (v) => crypto.createHash('sha256').update(v).digest('hex');

// The gate treats a CI environment differently (no-git fallback); tests control it explicitly.
delete process.env.CI;

const EXAMPLE = path.join(__dirname, '..', 'examples', 'vulnerable-vibe-app');
const TODAY = '2026-11-15';
// Fake credentials are assembled at runtime so secret scanners do not flag this file.
const FAKE = {
  stripe: ['sk', 'live', 'Zq9Rt2Lm8Vb4Nc7Xw1Ks5Hd3'].join('_'),
  aws: 'AK' + 'IA' + 'QWERTYUIOPASDFGH',
  serviceRole: () => {
    const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
    return `${b64({ alg: 'HS256', typ: 'JWT' })}.${b64({ iss: 'supabase', role: 'service' + '_role', iat: 1 })}.c2lnbmF0dXJlc2lnbmF0dXJl`;
  },
};

function tmp() { return fs.mkdtempSync(path.join(os.tmpdir(), 'sg-')); }
function write(root, rel, text) {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), text);
}
const app = (files) => { const root = tmp(); for (const [f, t] of Object.entries(files)) write(root, f, t); return root; };
const blocked = (files) => checks(run(app(files), { today: TODAY }));
const checks = (res) => res.items.filter((i) => i.level === 'block' && !i.waived).map((i) => i.check);

// A corrected copy of the example app: same features, blockers fixed.
function fixedApp() {
  const root = tmp();
  fs.cpSync(EXAMPLE, root, { recursive: true });
  write(root, '.gitignore', '.env*\n!.env.example\n');
  write(root, '.env', 'OPENAI_API_KEY=sk-EXAMPLE-NOT-A-REAL-KEY-0000\nDATABASE_URL=postgres://app:EXAMPLE_PASSWORD@db.example.invalid:5432/app\n');
  write(root, 'src/chat.jsx', "export async function ask(q) { return fetch('/api/chat', { method: 'POST', body: JSON.stringify({ q }) }); }\n");
  write(root, 'supabase/migrations/001_init.sql', [
    'create table profiles (id uuid primary key, email text);',
    'create table invoices (id uuid primary key, user_id uuid, total numeric);',
    'alter table profiles enable row level security;',
    'alter table invoices enable row level security;',
    'create policy "own invoices" on invoices for select using (auth.uid() = user_id);',
  ].join('\n'));
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  pkg.dependencies['express-rate-limit'] = '^7.0.0';
  delete pkg.dependencies['expresss-validator-pro'];
  write(root, 'package.json', JSON.stringify(pkg, null, 2));
  return root;
}

test('ship-gate blocks the vulnerable example app', () => {
  const res = run(EXAMPLE, { today: TODAY });
  assert.strictEqual(res.passed, false);
  const c = checks(res);
  for (const id of ['SG-SECRET-PUBLIC-ENV', 'SG-DB-NO-RLS', 'SG-DB-OPEN-POLICY', 'SG-RATE-LIMIT']) assert.ok(c.includes(id), id);
  assert.ok(!c.includes('SG-SECRET-VALUE'), 'placeholder values are not reported as live secrets');
});

test('ship-gate passes the fixed app', () => {
  const res = run(fixedApp(), { today: TODAY });
  assert.deepStrictEqual(checks(res), []);
  assert.strictEqual(res.passed, true);
});

test('live secrets block, including in build output and service_role JWTs; never printed in full', () => {
  const root = fixedApp();
  write(root, 'dist/assets/index.js', `const k="${FAKE.stripe}";`);
  write(root, 'src/admin.js', `const key = "${FAKE.serviceRole()}";\nconst aws = "${FAKE.aws}";`);
  const res = run(root, { today: TODAY });
  const secrets = res.items.filter((i) => i.check === 'SG-SECRET-VALUE');
  assert.ok(secrets.some((i) => /Stripe/.test(i.message) && /build output/.test(i.message)));
  assert.ok(secrets.some((i) => /service_role/.test(i.message)));
  assert.ok(secrets.some((i) => /AWS/.test(i.message)));
  const out = JSON.stringify(res);
  assert.ok(!out.includes(FAKE.stripe) && !out.includes(FAKE.aws), 'values are redacted');
});

test('registered honeytokens: only the exact bait value is exempt', () => {
  const root = fixedApp();
  write(root, 'password.txt', `aws_access_key_id = ${FAKE.aws}\n`);
  write(root, '.jason/gate.json', JSON.stringify({ honeytokens: [sha(FAKE.aws)] }));
  let res = run(root, { today: TODAY });
  assert.deepStrictEqual(checks(res), []);
  assert.ok(res.honeytokens.length === 1, 'exemption is reported');
  write(root, 'password.txt', `aws_access_key_id = ${FAKE.aws}\nstripe = ${FAKE.stripe}\n`);
  res = run(root, { today: TODAY });
  assert.ok(res.items.some((i) => i.check === 'SG-SECRET-VALUE' && /Stripe/.test(i.message)), 'other secrets in a bait file still block');
  write(root, 'security/honeytokens.md', '| ID | Type | Bait location |\n|---|---|---|\n| HT-01 | Stripe | `password.txt` |\n');
  assert.ok(checks(run(root, { today: TODAY })).includes('SG-SECRET-VALUE'), 'the inventory alone exempts nothing');
});

test('Firebase open and test-mode rules block', () => {
  const root = fixedApp();
  write(root, 'firestore.rules', "rules_version = '2';\nservice cloud.firestore { match /databases/{db}/documents {\n  match /tips/{id} { allow read, write: if true; }\n  match /{document=**} { allow read, write: if request.time < timestamp.date(2027, 1, 31); }\n} }\n");
  write(root, 'database.rules.json', '{ "rules": { ".read": true } }');
  const c = checks(run(root, { today: TODAY }));
  assert.strictEqual(c.filter((x) => x === 'SG-DB-OPEN-RULES').length, 3);
});

test('public_tables and a declared edge rate limit are honored', () => {
  const root = fixedApp();
  write(root, 'supabase/migrations/002_products.sql', 'create table products (id int);\nalter table products enable row level security;\ncreate policy "catalog" on products for select using (true);\n');
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  let c = checks(run(root, { today: TODAY }));
  assert.ok(c.includes('SG-DB-OPEN-POLICY') && c.includes('SG-RATE-LIMIT'));
  write(root, '.jason/gate.json', JSON.stringify({ public_tables: ['products'], rate_limit: { where: 'Cloudflare WAF rule "auth-and-chat" (10 req/min/IP)' } }));
  c = checks(run(root, { today: TODAY }));
  assert.deepStrictEqual(c, []);
});

test('waivers: valid ones waive, expired and unwaivable ones block', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-RATE-LIMIT', reason: 'beta behind invite-only access until launch', owner: 'jason', expires: '2026-12-01' },
  ] }));
  let res = run(root, { today: TODAY });
  assert.strictEqual(res.passed, true);
  assert.ok(res.items.some((i) => i.check === 'SG-RATE-LIMIT' && i.waived));

  res = run(root, { today: '2026-12-02' });
  assert.strictEqual(res.passed, false);
  assert.ok(res.items.some((i) => i.check === 'SG-WAIVERS' && /expired/.test(i.message)));

  write(root, 'src/leak.js', `const k = "${FAKE.stripe}";`);
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-SECRET-VALUE', reason: 'later', owner: 'jason', expires: '2026-12-01' },
  ] }));
  res = run(root, { today: TODAY });
  assert.ok(res.items.some((i) => i.check === 'SG-WAIVERS' && /cannot be waived/.test(i.message)));
  assert.ok(checks(res).includes('SG-SECRET-VALUE'));
});

test('confirmed critical/high findings block until fixed or waived by fingerprint', () => {
  const root = fixedApp();
  write(root, 'security/findings.json', JSON.stringify({ schema_version: 2, findings: [
    { id: 'LAS-001', fingerprint: 'idor/server.js/api/orders/:id/GET', status: 'confirmed', severity: 'high', title: 'IDOR on orders', location: [{ file: 'server.js', line: 27 }], fix: 'filter by user_id' },
    { id: 'LAS-002', fingerprint: 'config/server.js/errors', status: 'confirmed', severity: 'medium', title: 'stack traces', location: [{ file: 'server.js' }] },
  ] }));
  let c = checks(run(root, { today: TODAY }));
  assert.deepStrictEqual(c, ['SG-FINDING']);
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'finding:idor/server.js/api/orders/:id/GET', reason: 'orders endpoint disabled behind feature flag', owner: 'jason', expires: '2026-11-30' },
  ] }));
  c = checks(run(root, { today: TODAY }));
  assert.deepStrictEqual(c, []);
});

test('CLI exit codes', () => {
  const { spawnSync } = require('node:child_process');
  const script = path.join(__dirname, '..', 'skills/jason/scripts/ship-gate.cjs');
  assert.strictEqual(spawnSync(process.execPath, [script, EXAMPLE], { encoding: 'utf8' }).status, 1);
  assert.strictEqual(spawnSync(process.execPath, [script, fixedApp()], { encoding: 'utf8' }).status, 0);
  assert.strictEqual(spawnSync(process.execPath, [script, '/nonexistent-dir-xyz'], { encoding: 'utf8' }).status, 2);
});

test('reviewer regressions: unconditional Firebase rule, LLM via helper, authenticated-only policy, view without security_invoker', () => {
  const root = fixedApp();
  write(root, 'storage.rules', "service firebase.storage { match /b/{bucket}/o { match /{all=**} { allow read, write; } } }\n");
  write(root, 'supabase/migrations/002.sql', [
    "create policy \"any user updates\" on invoices for update using (auth.role() = 'authenticated');",
    'create view public.team_usage as select 1;',
    'create view public.safe_view with (security_invoker = true) as select 1;',
  ].join('\n'));
  let res = run(root, { today: TODAY });
  const msgs = res.items.filter((i) => i.level === 'block').map((i) => `${i.check} ${i.message}`).join('\n');
  assert.match(msgs, /SG-DB-OPEN-RULES .*allow read, write;/);
  assert.match(msgs, /SG-DB-OPEN-POLICY .*any signed-in user/);
  assert.match(msgs, /SG-DB-NO-RLS view public\.team_usage/);
  assert.doesNotMatch(msgs, /safe_view/);

  const py = tmp();
  write(py, 'app/main.py', 'from fastapi import FastAPI\nfrom .agent import run_agent\napp = FastAPI()\n@app.post("/chat")\ndef chat(q: str):\n    return run_agent(q)\n');
  write(py, 'app/agent.py', 'from openai import OpenAI\nclient = OpenAI()\n');
  write(py, 'requirements.txt', 'fastapi\nopenai\n');
  res = run(py, { today: TODAY });
  assert.ok(res.items.some((i) => i.check === 'SG-RATE-LIMIT' && /LLM via app\/agent\.py/.test(i.message)));
});

test('no unwaivable false positives on local-dev values; bait env files skipped; ignore_paths still scans secrets', () => {
  const root = fixedApp();
  fs.copyFileSync(path.join(__dirname, '..', 'skills/jason/templates/pr-gates.yml'), path.join(root, 'pr-gates.yml'));
  write(root, 'docker-compose.yml', 'DATABASE_URL: postgres://app:s3cretpass@db:5432/app\n');
  const b64 = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  write(root, 'supabase/seed.env', `KEY=${b64({ alg: 'HS256' })}.${b64({ iss: 'supabase-demo', role: 'service' + '_role' })}.c2lnbmF0dXJlc2lnbmF0dXJl\n`);
  write(root, '.env.backup', 'NEXT_PUBLIC_OPENAI_API_KEY=bait-value-123\n');
  write(root, '.jason/gate.json', JSON.stringify({ honeytokens: [sha('bait-value-123')] }));
  assert.deepStrictEqual(checks(run(root, { today: TODAY })), []);

  write(root, 'fixtures/leak.js', `const k = "${FAKE.stripe}";`);
  write(root, '.jason/gate.json', JSON.stringify({ ignore_paths: ['fixtures/'], honeytokens: [sha('bait-value-123')] }));
  const res = run(root, { today: TODAY });
  assert.ok(res.passed, 'ignored path does not block');
  assert.ok(res.items.some((i) => i.check === 'SG-SECRET-VALUE' && i.level === 'warn' && /ignore_paths/.test(i.message)), 'but is still reported');
});

test('rate limit: one item per route so a waiver target narrows it; a TODO comment is not a limiter', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'app/api/chat/route.ts', "// TODO: add rate limit\nimport OpenAI from 'openai';\nexport async function POST(req: Request) { return new OpenAI().chat.completions.create({} as any); }\n");
  let res = run(root, { today: TODAY });
  const rl = res.items.filter((i) => i.check === 'SG-RATE-LIMIT');
  assert.deepStrictEqual(rl.map((i) => i.file).sort(), ['app/api/chat/route.ts', 'server.js']);
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-RATE-LIMIT', target: 'app/api/chat', reason: 'invite-only beta', owner: 'jason', expires: '2026-12-01' },
  ] }));
  res = run(root, { today: TODAY });
  assert.deepStrictEqual(checks(res), ['SG-RATE-LIMIT'], 'login route still blocks');
  assert.ok(res.items.find((i) => i.file === 'app/api/chat/route.ts').waived);
});

test('waiver dates are validated; far-future waivers warn', () => {
  const root = fixedApp();
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-RATE-LIMIT', reason: 'x', owner: 'y', expires: '2026-02-31' },
    { check: 'SG-DB-NO-RLS', reason: 'x', owner: 'y', expires: '2027-12-31' },
  ] }));
  const res = run(root, { today: TODAY });
  assert.ok(res.items.some((i) => /not a valid YYYY-MM-DD/.test(i.message) && i.level === 'block'));
  assert.ok(res.items.some((i) => /more than 90 days/.test(i.message) && i.level === 'warn'));
});

test('without git metadata in CI, a real .env blocks', () => {
  const root = fixedApp();
  process.env.CI = 'true';
  try {
    assert.ok(checks(run(root, { today: TODAY })).includes('SG-ENV-COMMITTED'));
  } finally {
    delete process.env.CI;
  }
});

test('the gate copied into the app (as documented) does not silence its own checks', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  const scripts = path.join(__dirname, '..', 'skills/jason/scripts');
  for (const f of ['ship-gate.cjs', 'rls-guard.sh', 'check-honeytokens.cjs', 'validate-findings.cjs']) {
    fs.mkdirSync(path.join(root, 'scripts/ci'), { recursive: true });
    fs.copyFileSync(path.join(scripts, f), path.join(root, 'scripts/ci', f));
  }
  const res = run(root, { today: TODAY });
  assert.deepStrictEqual(checks(res), ['SG-RATE-LIMIT'], 'rate-limit check still fires, nothing from the scripts themselves');
  assert.ok(!res.items.some((i) => (i.file || '').startsWith('scripts/ci/')), 'no findings in the copied scripts');
});

test('the self marker cannot be used to hide a file from the gate', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'src/ship-gate.cjs', `// J.A.S.O.N. ship-gate\nconst k = "${FAKE.stripe}";\n`);
  const c = checks(run(root, { today: TODAY }));
  assert.ok(c.includes('SG-SECRET-VALUE'), 'secret still found');
  assert.ok(c.includes('SG-RATE-LIMIT'), 'rate-limit check still runs');
});


// ---- self-audit regressions (v0.5.0) ----
test('a placeholder word elsewhere on the line no longer hides a real secret', () => {
  const root = fixedApp();
  write(root, 'src/config.js', `const key = "${FAKE.stripe}"; // EXAMPLE: replace in prod\n`);
  write(root, 'dist/app.min.js', `var placeholder="your-key";var k="${FAKE.stripe}";`);
  const hits = run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-SECRET-VALUE' && i.level === 'block');
  assert.strictEqual(hits.length, 2);
});

test('templates copied as-is never loosen the gate', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  const tpl = path.join(__dirname, '..', 'skills/jason/templates');
  fs.mkdirSync(path.join(root, '.jason'), { recursive: true });
  fs.copyFileSync(path.join(tpl, 'gate.json'), path.join(root, '.jason/gate.json'));
  fs.copyFileSync(path.join(tpl, 'waivers.json'), path.join(root, '.jason/waivers.json'));
  const c = checks(run(root, { today: TODAY }));
  assert.ok(c.includes('SG-CONFIG'), 'placeholder rate_limit.where blocks');
  assert.ok(c.includes('SG-RATE-LIMIT'), 'and the rate-limit blocker stays');
});

test('rate_limit.covers narrows the declared edge limiter', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'app/api/chat/route.ts', "import OpenAI from 'openai';\nexport async function POST() { return new OpenAI().chat.completions.create({} as any); }\n");
  write(root, '.jason/gate.json', JSON.stringify({ rate_limit: { where: 'Cloudflare WAF rule auth, 10 req/min per IP', covers: ['server.js'] } }));
  let res = run(root, { today: TODAY });
  assert.deepStrictEqual(res.items.filter((i) => i.check === 'SG-RATE-LIMIT' && i.level === 'block').map((i) => i.file), ['app/api/chat/route.ts']);
  write(root, '.jason/gate.json', JSON.stringify({ rate_limit: { where: 'Cloudflare WAF rule auth, 10 req/min per IP' } }));
  res = run(root, { today: TODAY });
  assert.ok(res.passed);
  assert.strictEqual(res.items.filter((i) => i.check === 'SG-RATE-LIMIT' && i.level === 'warn').length, 2, 'each assumed-covered route is listed');
  assert.ok(res.declarations.length === 1);
});

test('secret scan covers .claude/, vendor/, coverage/ and non-lockfiles named *.lock; NUL text files warn', () => {
  const root = fixedApp();
  for (const f of ['.claude/settings.local.json', 'vendor/lib.js', 'coverage/x.js', 'secrets.lock']) write(root, f, `k="${FAKE.stripe}"\n`);
  fs.writeFileSync(path.join(root, 'utf16.env'), Buffer.from(`﻿KEY=${FAKE.stripe}\n`, 'utf16le'));
  fs.writeFileSync(path.join(root, 'weird.json'), Buffer.from(`{"a":"\u0000","k":"${FAKE.stripe}"}`));
  const res = run(root, { today: TODAY });
  const files = res.items.filter((i) => i.check === 'SG-SECRET-VALUE' && i.level === 'block').map((i) => i.file).sort();
  assert.deepStrictEqual(files, ['.claude/settings.local.json', 'coverage/x.js', 'secrets.lock', 'utf16.env', 'vendor/lib.js', 'weird.json']);
  assert.ok(res.items.some((i) => i.file === 'weird.json' && /NUL bytes/.test(i.message)), 'NUL bytes no longer hide a file');
});

test('RLS: string-literal tricks, drop+recreate, unreadable migrations, materialized views', () => {
  const root = fixedApp();
  write(root, 'supabase/migrations/002.sql', [
    'create table a (id int);',
    "select 'alter table a enable row level security';",
    'create table b (id int); alter table b enable row level security; drop table b; create table b (id int);',
    'create materialized view public.stats as select 1;',
    'create or replace view public.v2 (x) with (security_invoker = true) as select 1;',
  ].join('\n'));
  fs.writeFileSync(path.join(root, 'supabase/migrations/003.sql'), Buffer.from('create table c (id int);\u0000'));
  const res = run(root, { today: TODAY });
  const msgs = res.items.filter((i) => i.check === 'SG-DB-NO-RLS').map((i) => i.message).join('\n');
  assert.match(msgs, /public\.a has no RLS/);
  assert.match(msgs, /public\.b has no RLS/);
  assert.match(msgs, /materialized view public\.stats/);
  assert.match(msgs, /public\.c has no RLS/, 'NUL bytes in a migration do not hide it');
  assert.doesNotMatch(msgs, /v2/);
});

test('waivers: placeholder or bot owners rejected; target is a path prefix, not a substring', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-RATE-LIMIT', reason: 'beta', owner: 'maintainer-name', expires: '2026-12-01' },
  ] }));
  assert.ok(run(root, { today: TODAY }).items.some((i) => /placeholder or a bot/.test(i.message)));
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [
    { check: 'SG-RATE-LIMIT', target: 'server', reason: 'beta', owner: 'jason', expires: '2026-12-01' },
  ] }));
  assert.ok(checks(run(root, { today: TODAY })).includes('SG-RATE-LIMIT'), '"server" does not match server.js');
});

test('legacy security/ config still works but warns to move to .jason/', () => {
  const root = fixedApp();
  write(root, 'security/ship-gate.json', JSON.stringify({ public_tables: [] }));
  const res = run(root, { today: TODAY });
  assert.ok(res.passed);
  assert.ok(res.items.some((i) => i.check === 'SG-CONFIG' && i.level === 'warn' && /old location/.test(i.message)));
});

test('crafted files cannot stall the gate (ReDoS guards)', () => {
  const root = fixedApp();
  write(root, 'src/jwt.txt', 'eyJ'.repeat(200000));
  write(root, 'supabase/migrations/004.sql', '$$'.repeat(100000) + '$a$'.repeat(50000));
  const t0 = Date.now();
  run(root, { today: TODAY });
  assert.ok(Date.now() - t0 < 8000, `took ${Date.now() - t0} ms`);
});


// ---- re-audit regressions (v0.5.0, round 2) ----
test('UTF-16 BOM tricks do not hide secrets (both decodings are scanned)', () => {
  const root = fixedApp();
  fs.writeFileSync(path.join(root, 'notes.txt'), Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(`# cfg\nKEY=${FAKE.stripe}\n`)]));
  fs.writeFileSync(path.join(root, 'b.txt'), Buffer.concat([Buffer.from([0xfe, 0xff]), Buffer.from(`# cfg\nKEY=${FAKE.stripe}\n\n`)]));
  const files = run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-SECRET-VALUE' && i.level === 'block').map((i) => i.file).sort();
  assert.deepStrictEqual(files, ['b.txt', 'notes.txt']);
});

test('RLS: rename, multi-table drop, multi-action alter, comment/string tricks, set schema, select into, nested true', () => {
  const cases = {
    rename: 'create table s (id int); alter table s enable row level security; alter table s rename to s_old; create table s (id int);',
    multidrop: 'create table o (id int); create table s (id int); alter table o enable row level security; alter table s enable row level security; drop table o, s; create table s (id int);',
    multiaction: 'create table s (id int); alter table s enable row level security; alter table s add column x int, disable row level security;',
    dashInString: "create table s (id int); alter table s enable row level security; select '--'; alter table s disable row level security; select 'x';",
    setSchema: 'create schema priv; create table priv.s (id int); alter table priv.s set schema public;',
    selectInto: 'create table base (id int); alter table base enable row level security; select * into public.s from base;',
  };
  for (const [k, sql] of Object.entries(cases)) {
    const root = fixedApp();
    write(root, 'supabase/migrations/009.sql', sql);
    assert.ok(run(root, { today: TODAY }).items.some((i) => i.check === 'SG-DB-NO-RLS' && /public\.s has no RLS/.test(i.message)), k);
  }
  const root = fixedApp();
  write(root, 'supabase/migrations/009.sql', [
    'create table s (id int); alter table s enable row level security;',
    'select 1 as "--"; create policy p on s for all using ((true));',
    'create policy p2 on s for select to anon using (true or false);',
  ].join('\n'));
  assert.strictEqual(run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-DB-OPEN-POLICY').length, 2);
});

test('lockfile names are exempt only next to their manifest and outside public/build folders', () => {
  const root = fixedApp();
  write(root, 'public/package-lock.json', `{"k":"${FAKE.stripe}"}`);
  write(root, 'config/yarn.lock', `token: ${FAKE.stripe}`);
  write(root, 'package-lock.json', `{"k":"${FAKE.stripe}"}`); // real lockfile next to package.json: skipped
  const files = run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-SECRET-VALUE' && i.level === 'block').map((i) => i.file).sort();
  assert.deepStrictEqual(files, ['config/yarn.lock', 'public/package-lock.json']);
});

test('legacy security/ waivers and config are ignored (with a warning)', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'security/waivers.json', JSON.stringify({ schema_version: 1, waivers: [{ check: 'SG-RATE-LIMIT', reason: 'x', owner: 'jason', expires: '2026-12-01' }] }));
  const res = run(root, { today: TODAY });
  assert.ok(checks(res).includes('SG-RATE-LIMIT'), 'legacy waiver not honored');
  assert.ok(res.items.some((i) => i.check === 'SG-CONFIG' && /is ignored/.test(i.message)));
});

test('rate limit: routes under vendor-like subfolders are checked; devDependency or examples/ mention is not evidence; Fastify and Gemini detected', () => {
  const root = fixedApp();
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  delete pkg.dependencies['express-rate-limit'];
  pkg.devDependencies = { [['express', 'rate', 'limit'].join('-')]: '^7' };
  write(root, 'package.json', JSON.stringify(pkg));
  write(root, 'examples/limiter.js', "const rateLimit = require('express-" + "rate-limit'); rateLimit({});");
  write(root, 'app/api/target/route.ts', 'export async function POST() { return Response.json({}); } // /api/login');
  write(root, 'src/server.ts', "fastify.post('/api/signup', async () => ({}));");
  write(root, 'src/ai.ts', "import { GoogleGenAI } from '@google" + "/genai';\nfastify.post('/api/ask', async () => new GoogleGenAI({}).models.generateContent({}));");
  const files = run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-RATE-LIMIT' && i.level === 'block').map((i) => i.file).sort();
  for (const f of ['server.js', 'src/server.ts', 'src/ai.ts']) assert.ok(files.includes(f), f);
});

test('the gate copied into an app with routes but no LLM adds no LLM item', () => {
  const root = fixedApp();
  fs.mkdirSync(path.join(root, 'scripts/ci'), { recursive: true });
  fs.copyFileSync(path.join(__dirname, '..', 'skills/jason/scripts/ship-gate.cjs'), path.join(root, 'scripts/ci/ship-gate.cjs'));
  const res = run(root, { today: TODAY });
  assert.ok(res.passed, JSON.stringify(res.items.filter((i) => i.level === 'block')));
});

test('Firebase: comment markers inside strings, parenthesized true, rules files named in firebase.json', () => {
  const root = fixedApp();
  write(root, 'firebase.json', JSON.stringify({ firestore: { rules: 'config/fs-rules.txt' } }));
  write(root, 'config/fs-rules.txt', "service cloud.firestore { match /databases/{d}/documents {\n match /a/{id} { allow read: if resource.data.url == 'http://x' ; allow write: if (true); }\n match /b/{id} { allow read, write: if ((true)); }\n} }\n");
  assert.ok(run(root, { today: TODAY }).items.filter((i) => i.check === 'SG-DB-OPEN-RULES' && i.level === 'block').length >= 2);
});

test('honeytokens: per-value exemption only; hashes name no files; --honeytoken-hashes prints hashes only', () => {
  const { spawnSync } = require('node:child_process');
  const root = fixedApp();
  write(root, '.env.backup', `AWS_ACCESS_KEY_ID=${FAKE.aws}\nNEXT_PUBLIC_OPENAI_API_KEY=realish-value\n`);
  write(root, '.jason/gate.json', JSON.stringify({ honeytokens: [sha(FAKE.aws)] }));
  const prev = process.env.CI; process.env.CI = 'true';
  try {
    const c = checks(run(root, { today: TODAY }));
    assert.ok(c.includes('SG-SECRET-PUBLIC-ENV'), 'unregistered line still blocks');
    assert.ok(c.includes('SG-ENV-COMMITTED'), 'file with non-bait values is not treated as bait');
  } finally { if (prev === undefined) delete process.env.CI; else process.env.CI = prev; }
  const out = spawnSync(process.execPath, [path.join(__dirname, '..', 'skills/jason/scripts/ship-gate.cjs'), '--honeytoken-hashes', path.join(root, '.env.backup')], { encoding: 'utf8' });
  const parsed = JSON.parse(out.stdout);
  assert.ok(parsed.honeytokens.includes(sha(FAKE.aws)));
  assert.ok(!out.stdout.includes('.env.backup') && !out.stdout.includes(FAKE.aws.slice(4)), 'no file names or values printed');
});

test('DB URL: placeholder words in a real password do not hide it; config symlinked outside is refused; empty waiver target rejected', () => {
  const root = fixedApp();
  write(root, 'src/db.js', 'const u = "postgres://admin:Example2024Prod@db.prod-host.net:5432/app";');
  assert.ok(run(root, { today: TODAY }).items.some((i) => i.check === 'SG-SECRET-VALUE' && /database URL/.test(i.message)));
  const outside = tmp();
  write(outside, 'gate.json', JSON.stringify({ ignore_paths: ['src/'] }));
  fs.mkdirSync(path.join(root, '.jason'), { recursive: true });
  fs.symlinkSync(path.join(outside, 'gate.json'), path.join(root, '.jason/gate.json'));
  let res = run(root, { today: TODAY });
  assert.ok(res.items.some((i) => i.check === 'SG-CONFIG' && /outside the repository/.test(i.message)));
  fs.unlinkSync(path.join(root, '.jason/gate.json'));
  write(root, '.jason/waivers.json', JSON.stringify({ schema_version: 1, waivers: [{ check: 'SG-RATE-LIMIT', target: '', reason: 'x', owner: 'jason', expires: '2026-12-01' }] }));
  res = run(root, { today: TODAY });
  assert.ok(res.items.some((i) => /target is empty/.test(i.message)));
});

test('RLS: schema kept outside migrations/ is checked; Supabase with no SQL blocks as unchecked', () => {
  // One schema file, no migrations folder (the case that used to pass silently).
  const single = tmp();
  write(single, 'supabase/esquema.sql', 'create table notas (id uuid primary key, user_id uuid);\n');
  write(single, 'supabase/tests/rls.test.sql', 'create table scratch (id int);\n');
  let res = run(single, { today: TODAY });
  const noRls = res.items.filter((i) => i.check === 'SG-DB-NO-RLS');
  assert.deepStrictEqual(noRls.map((i) => i.file), ['supabase/esquema.sql']);
  assert.match(noRls[0].message, /public\.notas/);

  // Schema files next to migrations: both read, and migrations have the last word.
  const both = tmp();
  write(both, 'supabase/schemas/a.sql', 'create table a (id int);\ncreate table b (id int);\n');
  write(both, 'supabase/migrations/001.sql', 'create table a (id int);\nalter table a enable row level security;\nalter table b enable row level security;\n');
  assert.deepStrictEqual(checks(run(both, { today: TODAY })), []);

  // Supabase in use, schema not in the repo: nothing was checked, so it blocks.
  const dashOnly = tmp();
  write(dashOnly, 'package.json', JSON.stringify({ dependencies: { '@supabase/supabase-js': '^2.0.0' } }));
  res = run(dashOnly, { today: TODAY });
  assert.deepStrictEqual(checks(res), ['SG-DB-UNCHECKED']);
  const emptyDir = tmp();
  write(emptyDir, 'supabase/config.toml', '[api]\n');
  assert.deepStrictEqual(checks(run(emptyDir, { today: TODAY })), ['SG-DB-UNCHECKED']);

  // supabase/ itself symlinked outside the repository: refused, not followed.
  const outside = tmp(); write(outside, 'x.sql', 'create table hidden (id int);\n');
  const linked = tmp(); fs.symlinkSync(outside, path.join(linked, 'supabase'));
  res = run(linked, { today: TODAY });
  assert.deepStrictEqual(checks(res), ['SG-DB-NO-RLS']);
  assert.match(res.items.find((i) => i.check === 'SG-DB-NO-RLS').message, /symlink pointing outside/);

  // No Supabase at all: no DB item.
  assert.deepStrictEqual(checks(run(app({ 'a.js': '1;' }), { today: TODAY })), []);
});

const CT = 'create table a (id int);\n';
const RLS = 'alter table a enable row level security;\n';
const M = 'supabase/migrations/';

test('RLS: a stale schema file never hides what the migrations do', () => {
  const off = 'alter table a disable row level security;\n';
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: CT + RLS, [`${M}2.sql`]: off, 'supabase/schema.sql': CT + RLS }), ['SG-DB-NO-RLS']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: CT, 'supabase/schemas/a.sql': CT + RLS }), ['SG-DB-NO-RLS']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: 'create table if not exists a (id int);', 'supabase/schema.sql': CT + RLS }), ['SG-DB-NO-RLS']);
  // Repeating "if not exists" inside the migrations changes nothing.
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: CT + RLS, [`${M}2.sql`]: 'create table if not exists a (id int);' }), []);
  // Split schema files: the RLS file may sort before the tables file.
  assert.deepStrictEqual(blocked({ 'supabase/schemas/rls.sql': RLS, 'supabase/schemas/tables.sql': CT }), []);
});

test('RLS: DDL inside DO blocks counts, function bodies do not', () => {
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: 'do $$ begin if true then create table a (id int); end if; end $$;' }), ['SG-DB-NO-RLS']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: `do language plpgsql $x$ begin ${CT} ${RLS} end $x$;` }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: `create function f() returns void language plpgsql as $$ begin ${CT} end $$;` }), []);
});

test('Supabase projects are found anywhere in a monorepo and in other languages', () => {
  const res = run(app({ 'apps/web/supabase/migrations/1.sql': CT, 'apps/api/supabase/migrations/1.sql': CT + RLS }), { today: TODAY });
  assert.deepStrictEqual(res.items.map((i) => [i.check, i.file]), [['SG-DB-NO-RLS', 'apps/web/supabase/migrations/1.sql']]);
  for (const [f, t] of [['requirements.txt', 'supabase==2.0\n'], ['pyproject.toml', 'dependencies = [\n  "supabase>=2",\n]\n'], ['pubspec.yaml', 'dependencies:\n  supabase_flutter: ^2.0.0\n'],
    ['Package.swift', '.package(url: "https://github.com/supabase/supabase-swift", from: "2.0.0")'], ['apps/web/package.json', '{"dependencies":{"@supabase/ssr":"1"}}']]) {
    assert.deepStrictEqual(blocked({ [f]: t }), ['SG-DB-UNCHECKED'], f);
  }
  // A client in one package, the schema in another: checked, no complaint.
  assert.deepStrictEqual(blocked({ 'apps/web/package.json': '{"dependencies":{"@supabase/ssr":"1"}}', 'packages/db/supabase/migrations/1.sql': CT + RLS }), []);
  // A folder of client helpers named supabase is not a project.
  assert.deepStrictEqual(blocked({ 'src/lib/supabase/client.ts': 'export {}' }), []);
  // ignore_paths applies to a nested project.
  assert.deepStrictEqual(blocked({ 'demo/supabase/migrations/1.sql': CT, '.jason/gate.json': '{"ignore_paths":["demo"]}' }), []);
});

test('policies and views fixed by a later migration stop blocking', () => {
  const open = `${CT}${RLS}create policy "p" on a for select using (true);\n`;
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: open }), ['SG-DB-OPEN-POLICY']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: open, [`${M}2.sql`]: 'drop policy if exists "p" on public.a;' }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: open, [`${M}2.sql`]: 'drop policy "other" on a;' }), ['SG-DB-OPEN-POLICY']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: open, [`${M}2.sql`]: 'alter policy "p" on a using (auth.uid() = id);' }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: `${CT}${RLS}create policy p on a for update using (auth.uid() = id);`, [`${M}2.sql`]: 'alter policy p on a using (true);' }), ['SG-DB-OPEN-POLICY']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: 'create view v as select 1;' }), ['SG-DB-NO-RLS']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: 'create view v as select 1;', [`${M}2.sql`]: 'drop view if exists v;' }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: 'create view v as select 1;', [`${M}2.sql`]: 'alter view v set (security_invoker = true);' }), []);
});

test('public storage buckets block unless listed in public_buckets', () => {
  const ins = (v) => `insert into storage.buckets (id, name, public) values ('avatars', 'avatars', false), ('invoices', 'a, (b)', ${v}) on conflict (id) do nothing;`;
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: ins('true') }), ['SG-DB-PUBLIC-BUCKET']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: ins('false') }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: ins('true'), [`${M}2.sql`]: "update storage.buckets set public = false where id = 'invoices';" }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: ins('false'), [`${M}2.sql`]: "update storage.buckets set public = true where id = 'invoices';" }), ['SG-DB-PUBLIC-BUCKET']);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: ins('true'), '.jason/gate.json': '{"public_buckets":["invoices"]}' }), []);
  assert.deepStrictEqual(blocked({ [`${M}1.sql`]: CT + RLS, 'supabase/config.toml': '[storage.buckets.docs]\npublic = true\n' }), ['SG-DB-PUBLIC-BUCKET']);
});

test('Firebase: any signed-in user, and conditions that are always true', () => {
  const fs1 = (rule) => run(app({ 'firestore.rules': `service cloud.firestore { match /databases/{d}/documents {\n function signedIn() { return request.auth != null; }\n match /{x=**} { ${rule} } } }` }), { today: TODAY }).items.map((i) => `${i.level}:${i.check}`);
  const B = ['block:SG-DB-OPEN-RULES'];
  const W = ['warn:SG-DB-OPEN-RULES'];
  assert.deepStrictEqual(fs1('allow read, write: if request.auth != null;'), B);
  assert.deepStrictEqual(fs1('allow update: if (request.auth.uid != null);'), B);
  assert.deepStrictEqual(fs1('allow write: if signedIn();'), B);
  assert.deepStrictEqual(fs1('allow read: if true || request.auth != null;'), B);
  assert.deepStrictEqual(fs1('allow write: if request.auth != null || true;'), B);
  assert.deepStrictEqual(fs1('allow read: if request.auth != null;'), W);
  assert.deepStrictEqual(fs1('allow create: if request.auth != null;'), W);
  assert.deepStrictEqual(fs1('allow write: if request.auth != null && request.auth.uid == x;'), []);
  const rt = (o) => run(app({ 'database.rules.json': JSON.stringify({ rules: o }) }), { today: TODAY }).items.map((i) => `${i.level}:${i.check}`);
  assert.deepStrictEqual(rt({ '.write': 'auth != null' }), B);
  assert.deepStrictEqual(rt({ '.read': 'auth != null' }), W);
  assert.deepStrictEqual(rt({ u: { $id: { '.write': 'auth != null && auth.uid === $id' } } }), []);
});

test('rate limit: login routes in Go, PHP, Java, C#, Django, Rails and Kotlin', () => {
  const cases = {
    go: ['main.go', 'package main\nfunc main(){ r := gin.Default(); r.POST("/login", login) }', '\nvar l = rate.NewLimiter(1, 5)\n'],
    gohttp: ['web.go', 'package main\nfunc main(){ http.HandleFunc("/login", login) }', '\nimport "github.com/go-chi/httprate"\n'],
    php: ['routes/api.php', "<?php Route::post('/login', [A::class,'login'])", "->middleware('throttle:5,1');"],
    java: ['src/A.java', '@RestController class A { @PostMapping("/login") String l(){return "";} }', '\nimport io.github.bucket4j.Bucket;\n'],
    cs: ['A.cs', 'app.MapPost("/login", () => 1);', '\nbuilder.Services.AddRateLimiter(o => {});\n'],
    csattr: ['B.cs', '[HttpPost("login")] public int L() => 1;', '\n[EnableRateLimiting("x")]\n'],
    django: ['urls.py', "urlpatterns = [path('login/', views.login)]", '\nfrom django_ratelimit.decorators import ratelimit\n'],
    rails: ['config/routes.rb', "post 'login', to: 'sessions#create'", '\nrate_limit to: 5, within: 1.minute\n'],
    ktor: ['App.kt', 'fun r() { routing { post("/login") { } } }', '\ninstall(RateLimit) { }\n'],
  };
  for (const [name, [file, code, limiter]] of Object.entries(cases)) {
    assert.deepStrictEqual(blocked({ [file]: code }), ['SG-RATE-LIMIT'], name);
    assert.deepStrictEqual(blocked({ [file]: code + limiter }), [], `${name} with limiter`);
  }
  // Not login routes of this app: an HTTP client call and a test file.
  assert.deepStrictEqual(blocked({ 'c.go': 'package c\nfunc f(){ http.Post("https://x.test/login", "a", nil) }', 'a_test.go': 'package a\nfunc T(){ r.POST("/login", x) }' }), []);
});

test('secrets: Slack, GitLab, Hugging Face, npm, GitHub OAuth, SendGrid, Stripe webhook', () => {
  const v = 'Zq9Rt2Lm8Vb4Nc7Xw1Ks5Hd3Pf6Gy0JuTe4Ry8Wa2Qs6Df';
  const c = (n) => v.slice(0, n);
  const tokens = [`xo${'xb'}-123456789012-123456789012-${c(24)}`, `gl${'pat'}-${c(20)}`, `h${'f'}_${c(34)}`, `np${'m'}_${c(36)}`, `gh${'o'}_${c(36)}`, `gh${'s'}_${c(36)}`,
    `S${'G'}.${c(22)}.${c(43)}`, `wh${'sec'}_${c(32)}`];
  for (const t of tokens) assert.deepStrictEqual(blocked({ 'a.gd': `var k = "${t}"` }), ['SG-SECRET-VALUE'], t.slice(0, 5));
  for (const t of ['npm_config_registry', 'hf_model_name', `xo${'xb'}-your-token-here-placeholder`]) assert.deepStrictEqual(blocked({ 'a.sh': t }), [], t);
  // In a git-ignored local .env these are a warning, not a block nobody can waive.
  const root = app({ '.gitignore': '.env*\n', '.env.local': `STRIPE_WEBHOOK=${tokens[7]}\n`, 'a.js': '1;' });
  require('node:child_process').execFileSync('git', ['init', '-q', root]);
  assert.deepStrictEqual(run(root, { today: TODAY }).items.map((i) => `${i.level}:${i.check}`), ['warn:SG-SECRET-VALUE']);
});

test('the result says what was and was not checked; an empty folder never passes', () => {
  assert.deepStrictEqual(checks(run(tmp(), { today: TODAY })), ['SG-NOTHING-CHECKED']);
  const { format } = require('../skills/jason/scripts/ship-gate.cjs');
  const res = run(app({ 'player.gd': 'extends Node', 'enemy.gd': 'extends Node' }), { today: TODAY });
  assert.strictEqual(res.passed, true);
  assert.match(res.checked.join('\n'), /secrets: 2 file/);
  assert.match(res.not_checked.join('\n'), /2 \.gd/);
  assert.match(format(res), /Not checked:[\s\S]*\.gd[\s\S]*Result: PASS/);
});

test('rls-guard.sh agrees with the gate on order, DO blocks and monorepos', () => {
  const { spawnSync } = require('node:child_process');
  const guard = (files) => spawnSync('bash', [path.join(__dirname, '..', 'skills/jason/scripts/rls-guard.sh'), app(files)], { encoding: 'utf8' });
  const off = 'alter table a disable row level security;\n';
  const bad = [
    { [`${M}1.sql`]: CT + RLS, [`${M}2.sql`]: off, 'supabase/schema.sql': CT + RLS },
    { [`${M}1.sql`]: CT, 'supabase/schemas/a.sql': CT + RLS },
    { [`${M}1.sql`]: `do $$ begin ${CT} end $$;` },
    { 'apps/web/supabase/migrations/1.sql': CT },
    { [`${M}1.sql`]: CT + RLS, 'apps/my web/supabase/migrations/1.sql': CT },
  ];
  const good = [
    { [`${M}1.sql`]: CT + RLS, [`${M}2.sql`]: 'create table if not exists a (id int);', 'supabase/schemas/a.sql': CT },
    { 'supabase/schemas/rls.sql': RLS, 'supabase/schemas/tables.sql': CT },
    { [`${M}1.sql`]: `create function f() returns void language plpgsql as $$ begin ${CT} end $$;` },
    { 'apps/web/supabase/migrations/1.sql': CT + RLS, 'src/lib/supabase/client.ts': '' },
    { 'node_modules/x/supabase/migrations/1.sql': CT },
  ];
  bad.forEach((f, i) => { const r = guard(f); assert.strictEqual(r.status, 1, `bad ${i}: ${r.stdout}${r.stderr}`); });
  good.forEach((f, i) => { const r = guard(f); assert.strictEqual(r.status, 0, `good ${i}: ${r.stdout}${r.stderr}`); });
});

test('software types: one per platform, several at once, plain web adds none', () => {
  const types = (files) => run(app(files), { today: TODAY }).types.map((t) => `${t.type}:${t.name}`);
  const cases = [
    ['game:Godot', { 'project.godot': 'config_version=5' }],
    ['game:Unity', { 'ProjectSettings/ProjectVersion.txt': 'm_EditorVersion: 6000.0.1f1' }],
    ['game:Unreal', { 'My Game.uproject': '{}' }],
    ['game:Roblox', { 'default.project.json': '{"tree":{"$className":"DataModel"}}' }],
    ['game:Phaser', { 'package.json': '{"dependencies":{"phaser":"^3.80.0"}}' }],
    ['mobile:Android', { 'app/src/main/AndroidManifest.xml': '<manifest/>' }],
    ['mobile:iOS', { 'App.xcodeproj/project.pbxproj': '{ SDKROOT = iphoneos; }' }],
    ['mobile:Flutter', { 'pubspec.yaml': 'dependencies:\n  flutter:\n    sdk: flutter\n' }],
    ['mobile:Expo / React Native', { 'package.json': '{"dependencies":{"expo":"~54.0.0"}}' }],
    ['backend:Go', { 'main.go': 'package main\nfunc main(){ http.HandleFunc("/users", h) }' }],
    ['backend:Laravel', { 'composer.json': '{"require":{"laravel/framework":"^12.0"}}' }],
    ['backend:Spring', { 'pom.xml': '<groupId>org.springframework.boot</groupId>' }],
    ['backend:ASP.NET', { 'Api.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"></Project>' }],
    ['backend:Django', { 'manage.py': 'os.environ.setdefault("DJANGO_SETTINGS_MODULE", "x.settings")' }],
    ['backend:Rails', { Gemfile: "source 'https://rubygems.org'\ngem 'rails', '~> 8.0'\n" }],
    ['backend:Rust', { 'Cargo.toml': '[dependencies]\naxum = "0.8"\n' }],
    ['backend:GraphQL / WebSocket / gRPC', { 'package.json': '{"dependencies":{"socket.io":"4"}}' }],
  ];
  for (const [want, files] of cases) assert.deepStrictEqual(types(files), [want], want);
  // A mobile game with its own server is three types, each with its module.
  const multi = run(app({ 'game/project.godot': '', 'game/android/AndroidManifest.xml': '<manifest/>', 'server/main.go': 'package main\nfunc main(){ http.HandleFunc("/score", h) }' }), { today: TODAY });
  assert.deepStrictEqual(multi.types.map((t) => t.module), ['08-GAMES.md', '09-MOBILE.md', '10-BACKEND.md']);
  // Plain web apps, libraries, desktop code and examples add nothing.
  for (const files of [
    { 'package.json': '{"dependencies":{"next":"16","react":"19"}}', 'app/page.tsx': 'export default 1' },
    { 'server.js': "app.get('/x', h)", 'package.json': '{"dependencies":{"express":"5"}}' },
    { 'go.mod': 'module lib', 'lib.go': 'package lib' },
    { 'Lib.csproj': '<Project Sdk="Microsoft.NET.Sdk"></Project>' },
    { 'pubspec.yaml': 'name: cli\n' },
    { 'App.xcodeproj/project.pbxproj': '{ SDKROOT = macosx; }' },
    { 'examples/game/project.godot': '', 'a.js': '1' },
  ]) assert.deepStrictEqual(types(files), [], JSON.stringify(Object.keys(files)));
  const { format } = require('../skills/jason/scripts/ship-gate.cjs');
  assert.match(multi.not_checked.join('\n'), /game: .*08-GAMES\.md[\s\S]*mobile: .*09-MOBILE\.md/);
  assert.match(format(multi), /Software type: game \(Godot\) → 08-GAMES\.md/);
  assert.strictEqual(run(app({ 'project.godot': '' , 'a.gd': 'x' }), { today: TODAY }).passed, true, 'types never block');
});

test('rate limit: login pages provided by the framework count (Spring Security, Django, Devise)', () => {
  const cases = [
    [{ 'src/Sec.java': 'return http.formLogin(f -> f.loginProcessingUrl("/login")).build();' }, '\nimport io.github.bucket4j.Bucket;'],
    [{ 'src/Sec.kt': 'http { formLogin { } }' }, '\nimport io.github.bucket4j.Bucket'],
    [{ 'urls.py': "urlpatterns = [path('accounts/', include('django.contrib.auth.urls'))]" }, "\nINSTALLED_APPS = ['axes']"],
    [{ 'config/routes.rb': 'devise_for :users' }, '\nRack::Attack.throttle("x")'],
  ];
  for (const [files, limiter] of cases) {
    const [f, t] = Object.entries(files)[0];
    assert.deepStrictEqual(blocked(files), ['SG-RATE-LIMIT'], f);
    assert.deepStrictEqual(blocked({ [f]: t + limiter }), [], `${f} with limiter`);
  }
  assert.deepStrictEqual(blocked({ 'src/Sec.java': 'return http.formLogin(f -> f.disable()).build(); http.formLogin(AbstractHttpConfigurer::disable);' }), []);
});
