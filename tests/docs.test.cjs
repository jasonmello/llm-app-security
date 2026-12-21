'use strict';
// Fails when AGENTS.md or DESIGN.md cite a repository path or npm script that no longer exists.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const root = path.join(__dirname, '..');
const DOCS = ['AGENTS.md', 'DESIGN.md'];
// Only paths inside this repository; paths the skill writes into target repos (security/, .jason/) are not checked.
const REPO_PATH = /^(skills|examples|tests|assets|\.github|\.claude-plugin)\/|^[A-Z][A-Z_]*\.md$|^package\.json$/;

for (const doc of DOCS) {
  test(`${doc} cites only paths that exist`, () => {
    const text = fs.readFileSync(path.join(root, doc), 'utf8');
    const cited = [...text.matchAll(/`([^`\s]+)`/g)].map((m) => m[1]).filter((p) => REPO_PATH.test(p));
    assert.ok(cited.length > 0, 'found paths to check');
    const missing = cited.filter((p) => !fs.existsSync(path.join(root, p.replace(/:\d+$/, ''))));
    assert.deepStrictEqual(missing, []);
  });
}

test('AGENTS.md cites only npm scripts that exist', () => {
  const scripts = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).scripts;
  const text = fs.readFileSync(path.join(root, 'AGENTS.md'), 'utf8');
  const used = [...text.matchAll(/npm (?:run )?([a-z][\w:-]*)/g)].map((m) => m[1]);
  const missing = used.filter((s) => !(s in scripts));
  assert.deepStrictEqual(missing, []);
});

test('SKILL.md and README cite every module, and only modules that exist', () => {
  const dir = path.join(root, 'skills/jason');
  const modules = fs.readdirSync(dir).filter((f) => /^\d\d-[A-Z-]+\.md$/.test(f)).sort();
  const cited = (text) => [...new Set([...text.matchAll(/\b(\d\d-[A-Z][A-Z-]+[A-Z])\b/g)].map((m) => `${m[1]}.md`))].sort();
  assert.deepStrictEqual(cited(fs.readFileSync(path.join(dir, 'SKILL.md'), 'utf8')), modules);
  // English, Portuguese and Spanish each have a module table.
  const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
  for (const m of modules) assert.strictEqual(readme.split(`| \`${m.replace('.md', '')}\` |`).length - 1, 3, `${m} in the three README tables`);
  // The gate names only modules that exist.
  for (const m of cited(fs.readFileSync(path.join(dir, 'scripts/ship-gate.cjs'), 'utf8'))) assert.ok(modules.includes(m), m);
});

test('links between modules resolve', () => {
  const dir = path.join(root, 'skills/jason');
  for (const f of fs.readdirSync(dir).filter((x) => x.endsWith('.md'))) {
    const text = fs.readFileSync(path.join(dir, f), 'utf8');
    for (const m of text.matchAll(/\]\(((?!https?:|#)[^)#\s]+)/g)) assert.ok(fs.existsSync(path.join(dir, m[1])), `${f} → ${m[1]}`);
  }
});

test('SKILL.md description fits the 1024-character limit of the skill format', () => {
  const text = fs.readFileSync(path.join(root, 'skills/jason/SKILL.md'), 'utf8');
  const description = text.match(/^description: (.*)$/m)[1];
  assert.ok(description.length <= 1024, `${description.length} characters`);
});
