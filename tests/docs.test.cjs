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
