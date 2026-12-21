'use strict';
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { checkFindings, checkLedger } = require('../skills/jason/scripts/validate-findings.cjs');
const { parseInventory, check } = require('../skills/jason/scripts/check-honeytokens.cjs');

const valid = () => ({
  schema_version: 2,
  target: { name: 'demo', commit: 'abc123', dirty: false },
  generated_at: '2026-11-15T12:00:00Z',
  profile: 'full',
  run_status: 'complete',
  findings: [
    {
      id: 'LAS-001', fingerprint: 'secrets/src/db.js/SERVICE_KEY', status: 'confirmed', severity: 'critical',
      confidence: 'observed', category: 'secrets', title: 'Service key in client bundle',
      location: [{ file: 'src/db.js', line: 3 }, { file: 'src/app.jsx', line: 9 }],
      trace: [
        { kind: 'entrypoint', file: 'src/app.jsx', line: 9, description: 'bundle shipped to browser' },
        { kind: 'sink', file: 'src/db.js', line: 3, description: 'service key inlined' },
      ],
      impact: 'Full database read/write', fix: 'Move to server env and rotate',
    },
    {
      id: 'LAS-002', fingerprint: 'data-isolation/supabase/invoices', status: 'needs_validation', category: 'data-isolation',
      title: 'Invoices RLS may be disabled in production', location: [{ file: 'supabase/migrations/001.sql' }],
      impact: 'Any visitor reads all invoices', blockers: ['live project state not visible in repo'],
      validation_plan: { owner_check: 'Supabase → Table editor → invoices → RLS shows Enabled' },
    },
    {
      id: 'LAS-003', fingerprint: 'injection/src/reports.ts/search', status: 'rejected', category: 'injection',
      title: 'SQL injection in reports search', location: [{ file: 'src/reports.ts', line: 12 }],
      rejection_reason: 'Query is parameterized ($1)',
    },
  ],
});

const ledger = () => ({
  schema_version: 2,
  units: [
    { id: 'u-db', kind: 'data-store', paths: ['supabase/migrations'], status: 'covered', classes_checked: ['data-isolation'], fingerprints: ['data-isolation/supabase/invoices'] },
    { id: 'u-client', kind: 'config', paths: ['src'], status: 'covered', classes_checked: ['secrets', 'injection'], fingerprints: ['secrets/src/db.js/SERVICE_KEY', 'injection/src/reports.ts/search'] },
  ],
});

test('valid findings and ledger pass', () => {
  assert.deepStrictEqual(checkFindings(valid()), []);
  assert.deepStrictEqual(checkLedger(ledger(), valid()), []);
});

test('schema errors: bad severity, unknown field, bad date', () => {
  const d = valid();
  d.findings[0].severity = 'urgent';
  d.findings[0].extra = 1;
  d.generated_at = 'yesterday';
  const errs = checkFindings(d).join('\n');
  assert.match(errs, /severity: must be one of/);
  assert.match(errs, /unexpected "extra"/);
  assert.match(errs, /not an RFC 3339 date-time/);
});

test('status rules', () => {
  const d = valid();
  delete d.findings[0].confidence;
  d.findings[1].severity = 'high';
  delete d.findings[1].blockers;
  d.findings[2].fix = 'n/a';
  delete d.findings[2].rejection_reason;
  const errs = checkFindings(d).join('\n');
  assert.match(errs, /LAS-001: confirmed requires confidence/);
  assert.match(errs, /LAS-002: needs_validation must not have severity/);
  assert.match(errs, /LAS-002: needs_validation requires blockers/);
  assert.match(errs, /LAS-003: rejected must not have fix/);
  assert.match(errs, /LAS-003: rejected requires rejection_reason/);
});

test('fingerprints, trace order, paths, blank text, incomplete run', () => {
  const d = valid();
  d.findings[2].fingerprint = 'secrets/src/db.js/SERVICE_KEY';
  d.findings[1].fingerprint = 'data-isolation/supabase/invoices:12';
  d.findings[0].trace.reverse();
  d.findings[0].location.push({ file: '/Users/me/app/x.js' });
  d.findings[0].fix = '   ';
  d.run_status = 'incomplete';
  const errs = checkFindings(d).join('\n');
  assert.match(errs, /duplicate fingerprint/);
  assert.match(errs, /must not end with a line number/);
  assert.match(errs, /must start at entrypoint/);
  assert.match(errs, /repo-relative: \/Users\/me/);
  assert.match(errs, /LAS-001: fix is blank/);
  assert.match(errs, /incomplete requires incomplete_reason/);
});

test('ledger cross-checks', () => {
  const l = ledger();
  l.units[0].fingerprints = [];
  l.units[1].fingerprints.push('ghost/fp');
  l.units.push({ id: 'u-client', kind: 'auth', paths: ['../outside'], status: 'pending' });
  l.units.push({ id: 'u-x', kind: 'auth', paths: ['a'], status: 'deferred' });
  l.units.push({ id: 'u-y', kind: 'auth', paths: ['b'], status: 'covered' });
  const errs = checkLedger(l, valid()).join('\n');
  assert.match(errs, /finding data-isolation\/supabase\/invoices is not referenced/);
  assert.match(errs, /unknown fingerprint ghost\/fp/);
  assert.match(errs, /duplicate unit id u-client/);
  assert.match(errs, /repo-relative: \.\.\/outside/);
  assert.match(errs, /complete but the ledger still has pending/);
  assert.match(errs, /u-x: deferred requires notes/);
  assert.match(errs, /u-y: covered requires classes_checked/);
  assert.match(checkLedger({ schema_version: 2, units: [] }).join(), /at least 1/);
});

test('mini-schema refuses unsupported keywords', () => {
  const { validate } = require('../skills/jason/scripts/lib/mini-schema.cjs');
  assert.throws(() => validate({ oneOf: [] }, {}), /unsupported keyword "oneOf"/);
});

test('01 class table matches the findings category enum', () => {
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'skills/jason/templates/findings.schema.json'), 'utf8'));
  const enumCats = schema.properties.findings.items.properties.category.enum.filter((c) => c !== 'other').sort();
  const md = fs.readFileSync(path.join(__dirname, '..', 'skills/jason/01-AUDIT.md'), 'utf8');
  const table = md.slice(md.indexOf('| Class | Ask |'), md.indexOf('**Fingerprints.**'));
  assert.ok(md.indexOf('**Fingerprints.**') > 0, 'anchor heading exists');
  const classes = [...table.matchAll(/^\| ([^|]+)\|/gm)].flatMap((m) => [...m[1].matchAll(/`([a-z-]+)`/g)].map((x) => x[1])).sort();
  assert.deepStrictEqual(classes, enumCats);
});

test('plugin and marketplace manifests follow the documented schema', () => {
  const root = path.join(__dirname, '..');
  const plugin = JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin/plugin.json'), 'utf8'));
  const market = JSON.parse(fs.readFileSync(path.join(root, '.claude-plugin/marketplace.json'), 'utf8'));
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const kebab = /^[a-z0-9]+(-[a-z0-9]+)*$/;
  assert.match(plugin.name, kebab);
  assert.ok(!/^(claude|anthropic|anthropics)(-|$)|^cc-plugin-|official/i.test(plugin.name), 'reserved name');
  assert.strictEqual(plugin.version, pkg.version, 'plugin version matches package.json');
  assert.ok(market.owner && market.owner.name, 'marketplace owner.name');
  assert.match(market.name, /^[A-Za-z0-9][A-Za-z0-9._-]*$/);
  assert.ok(!market.name.includes('..'));
  const entry = market.plugins.find((p) => p.name === plugin.name);
  assert.ok(entry, 'marketplace lists the plugin under the same name');
  assert.ok(entry.source === './' || entry.source === '.', 'plugin lives at the repo root');
  assert.ok(fs.existsSync(path.join(root, 'skills/jason/SKILL.md')), 'skill auto-discovered from skills/');
  assert.ok(!fs.existsSync(path.join(root, '.claude-plugin/skills')), 'skills must not live inside .claude-plugin/');
});

test('rls-guard flags the example app', () => {
  const { spawnSync } = require('node:child_process');
  const script = path.join(__dirname, '..', 'skills/jason/scripts/rls-guard.sh');
  const r = spawnSync('bash', [script, path.join(__dirname, '..', 'examples/vulnerable-vibe-app')], { encoding: 'utf8' });
  assert.strictEqual(r.status, 1);
  assert.match(r.stdout, /public\.profiles has no RLS/);
  assert.match(r.stdout, /policy open to everyone: .*invoices/);
  const ok = spawnSync('bash', [script, fs.mkdtempSync(path.join(os.tmpdir(), 'rls-'))], { encoding: 'utf8' });
  assert.strictEqual(ok.status, 0, 'no supabase/ folder → pass');
  assert.match(ok.stdout, /skipped/);
});

const { compileIgnore } = require('../skills/jason/scripts/check-honeytokens.cjs');

function sandbox() {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'las-'));
  fs.mkdirSync(path.join(root, 'security'));
  return root;
}
const write = (root, rel, text = 'bait') => {
  fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
  fs.writeFileSync(path.join(root, rel), text);
};
const inventory = (root, rows) => {
  write(root, 'security/honeytokens.md', [
    '| ID | Type | Bait location | Scope |',
    '|---|---|---|---|',
    ...rows,
  ].join('\n'));
  return path.join(root, 'security', 'honeytokens.md');
};

test('inventory: header-based columns and duplicate ids', () => {
  const { baits, problems } = parseInventory([
    '| Planted | ID | Scope | Bait location |',
    '|---|---|---|---|',
    '| 2026 | HT-01 | local | `a.txt` |',
    '| 2026 | HT-01 | committed | `b.txt` |',
  ].join('\n'));
  assert.deepStrictEqual(baits.map((b) => [b.id, b.file, b.scope]), [['HT-01', 'a.txt', 'local'], ['HT-01', 'b.txt', 'committed']]);
  assert.match(problems.join(), /duplicate id HT-01/);
});

test('gitignore-style matcher', () => {
  const git = compileIgnore('*.txt\n!keep.txt\nconfig/\n/root-only.env\n', false);
  assert.ok(git('password.txt'));
  assert.ok(git('deep/nested/password.txt'));
  assert.ok(!git('keep.txt'));
  assert.ok(git('config/replica.env'));
  assert.ok(git('root-only.env'));
  assert.ok(!git('sub/root-only.env'));
  const docker = compileIgnore('password.txt\n**/*.bak\n', true);
  assert.ok(docker('password.txt'));
  assert.ok(!docker('sub/password.txt'), 'dockerignore is anchored at the root');
  assert.ok(docker('a/b/c.bak'));
});

test('honeytokens: missing exclusion, build copy, missing file, outside repo', () => {
  const root = sandbox();
  write(root, 'password.txt');
  write(root, '.dockerignore', 'node_modules\n');
  write(root, 'dist/assets/password.txt');
  const inv = inventory(root, [
    '| HT-01 | AWS | `password.txt` | committed |',
    '| HT-02 | DNS | `missing.env` | committed |',
    '| HT-03 | AWS | `~/.aws/credentials` | local |',
  ]);
  let r = check(root, inv);
  const p = r.problems.join('\n');
  assert.match(p, /HT-01: password.txt is not excluded by .dockerignore/);
  assert.match(p, /HT-01: copy found in build output dist\/assets\/password.txt/);
  assert.match(p, /HT-02: missing.env not found/);
  assert.match(r.notes.join('\n'), /HT-03: .* outside the repo/);

  write(root, '.dockerignore', '*.txt\nmissing.env\nsecurity/\n');
  fs.rmSync(path.join(root, 'dist'), { recursive: true });
  write(root, 'missing.env');
  r = check(root, inv);
  assert.deepStrictEqual(r.problems, []);
});

test('honeytokens: served folders, COPY . . without .dockerignore, package files', () => {
  const root = sandbox();
  write(root, 'apps/web/public/creds.txt');
  write(root, 'Dockerfile', 'FROM node:24\nCOPY . .\n');
  write(root, 'package.json', JSON.stringify({ files: ['apps'] }));
  const r = check(root, inventory(root, ['| HT-01 | AWS | `apps/web/public/creds.txt` | committed |']));
  const p = r.problems.join('\n');
  assert.match(p, /served as-is \(public\/\)/);
  assert.match(p, /no \.dockerignore/);
  assert.match(p, /package.json "files"/);
});

test('honeytokens: COPY ./ variant and inventory exposure', () => {
  const root = sandbox();
  write(root, 'password.txt');
  write(root, 'Dockerfile', 'FROM node:24\nCOPY ./ /app\n');
  const inv = inventory(root, ['| HT-01 | AWS | `password.txt` | local |']);
  let p = check(root, inv).problems.join('\n');
  assert.match(p, /HT-01: Dockerfile copies the whole context/);
  assert.match(p, /inventory security\/honeytokens.md: Dockerfile copies/);
  write(root, '.dockerignore', 'password.txt\n');
  p = check(root, inv).problems.join('\n');
  assert.match(p, /inventory security\/honeytokens.md is not excluded by .dockerignore/);
  write(root, '.dockerignore', 'password.txt\nsecurity/\n');
  assert.deepStrictEqual(check(root, inv).problems, []);
});


test('mini-schema ignores inherited properties (__proto__, constructor)', () => {
  const { validate } = require('../skills/jason/scripts/lib/mini-schema.cjs');
  const schema = { type: 'object', additionalProperties: false, required: ['toString'], properties: { a: { type: 'string' } } };
  const errs = validate(schema, JSON.parse('{"constructor": 1, "__proto__": {"x":1}}')).join('\n');
  assert.match(errs, /unexpected "constructor"/);
  assert.match(errs, /missing "toString"/);
});

test('check-honeytokens never runs the audited repo\'s git hooks (core.fsmonitor)', () => {
  const { spawnSync, execFileSync } = require('node:child_process');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'fsm-'));
  execFileSync('git', ['init', '-q'], { cwd: root });
  const marker = path.join(root, 'PWNED');
  execFileSync('git', ['config', 'core.fsmonitor', `touch ${marker}; echo`], { cwd: root });
  fs.mkdirSync(path.join(root, 'security'));
  fs.writeFileSync(path.join(root, 'password.txt'), 'bait');
  fs.writeFileSync(path.join(root, 'security/honeytokens.md'), '| ID | Type | Bait location | Scope |\n|---|---|---|---|\n| HT-01 | AWS | `password.txt` | local |\n');
  spawnSync(process.execPath, [path.join(__dirname, '..', 'skills/jason/scripts/check-honeytokens.cjs'), '--root', root], { encoding: 'utf8' });
  assert.ok(!fs.existsSync(marker), 'fsmonitor command was executed');
});

test('rls-guard follows a symlinked migrations folder', () => {
  const { spawnSync } = require('node:child_process');
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-'));
  fs.mkdirSync(path.join(root, 'real'));
  fs.writeFileSync(path.join(root, 'real/1.sql'), 'create table a (id int);\n');
  fs.mkdirSync(path.join(root, 'app/supabase'), { recursive: true });
  fs.symlinkSync(path.join(root, 'real'), path.join(root, 'app/supabase/migrations'));
  const r = spawnSync('bash', [path.join(__dirname, '..', 'skills/jason/scripts/rls-guard.sh'), path.join(root, 'app')], { encoding: 'utf8' });
  assert.strictEqual(r.status, 1);
  assert.match(r.stdout, /public\.a has no RLS/);
});

test('rls-guard reads schema files outside migrations/ and fails when supabase/ has no SQL', () => {
  const { spawnSync } = require('node:child_process');
  const script = path.join(__dirname, '..', 'skills/jason/scripts/rls-guard.sh');
  const single = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-'));
  fs.mkdirSync(path.join(single, 'supabase/tests'), { recursive: true });
  fs.writeFileSync(path.join(single, 'supabase/esquema.sql'), 'create table notas (id uuid);\n');
  fs.writeFileSync(path.join(single, 'supabase/tests/rls.test.sql'), 'create table scratch (id int);\n');
  const r = spawnSync('bash', [script, single], { encoding: 'utf8' });
  assert.strictEqual(r.status, 1);
  assert.match(r.stdout, /public\.notas has no RLS/);
  assert.doesNotMatch(r.stdout, /scratch/);
  const both = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-'));
  fs.mkdirSync(path.join(both, 'supabase/migrations'), { recursive: true });
  fs.mkdirSync(path.join(both, 'supabase/schemas'));
  fs.writeFileSync(path.join(both, 'supabase/migrations/001.sql'), 'create table a (id int);\nalter table a enable row level security;\n');
  fs.writeFileSync(path.join(both, 'supabase/schemas/a.sql'), 'create table a (id int);\n');
  const b = spawnSync('bash', [script, both], { encoding: 'utf8' });
  assert.strictEqual(b.status, 0);
  assert.match(b.stdout, /1 public table\(s\) in 2 file\(s\)/);
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'rls-'));
  fs.mkdirSync(path.join(empty, 'supabase'));
  fs.writeFileSync(path.join(empty, 'supabase/config.toml'), '[api]\n');
  const e = spawnSync('bash', [script, empty], { encoding: 'utf8' });
  assert.strictEqual(e.status, 1);
  assert.match(e.stdout, /not checked/);
});
