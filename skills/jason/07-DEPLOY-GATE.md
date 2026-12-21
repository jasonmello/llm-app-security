# 07 — Deploy gate (block the deploy, don't just warn)

A review at launch is too late: by then the app has a public URL and real
users. And warnings get shipped over, every time. This module turns the
critical findings into a **gate that stops the deploy**, starting with the
**first** deploy. Nothing here is set up without the user's approval: it
changes how they ship.

## Two layers

1. **Deterministic checks that block on their own** —
   `scripts/ship-gate.cjs`: one file, zero dependencies, read-only, never runs
   target code, never prints full secret values. Same result every run, and
   it cannot be talked out of a result by text in the repo.
2. **Reviewed findings that block until handled** — confirmed critical/high
   findings in `security/findings.json` (from the full audit, 01) block until
   they are fixed or explicitly waived. The agent's judgment feeds the gate
   through a file a human can read and version, never through a live LLM call
   in the pipeline.

The pre-deploy check (SKILL.md) runs layer 1 and reports its result next to
its own findings.

**Threat model.** The gate catches mistakes by people and coding agents,
including a hijacked agent whose edit gets merged. It is not a defense against
someone with commit rights who deliberately writes code to slip past a regex:
CODEOWNERS on `.jason/` and `scripts/ci/`, human review, and the database-level
`db-rules` job (06, `templates/pr-gates.yml`) cover that. Its SQL parsing
is a heuristic; the `db-rules` job querying `pg_class` is authoritative.

Findings (layer 2) block wherever `security/findings.json` exists: locally and
in the pre-deploy check. In CI and host builds it is absent (git-ignored), so
in public repos those builds check layer 1 only. A private repo can commit a
copy as `.jason/findings.json` **if the user decides to**; it stays in git
history if the repo ever goes public, and must be excluded from deploy
contexts like any other sensitive file.

## What blocks

| Check | Blocks when |
|---|---|
| `SG-SECRET-PUBLIC-ENV` | a secret-type variable has a public prefix (`NEXT_PUBLIC_`, `VITE_`, `EXPO_PUBLIC_`…) in an env file, or client code reads one |
| `SG-SECRET-VALUE` | a real-looking live secret (Stripe live, Supabase `sb_secret_`/`service_role` JWT, Stripe webhook, OpenAI, Anthropic, AWS, GitHub, GitLab, Slack, npm, Hugging Face, SendGrid, private key, DB URL with password) is in any file, including build output when the gate runs after the build. Scans every file except dependency folders and real lockfiles (next to their manifest, outside public/build folders); UTF-16 and NUL-padded files are decoded, not skipped. Skipped: values that are themselves placeholders (`EXAMPLE`, `NOTREAL`…; words elsewhere on the line do not count), honeytoken values registered by hash in `.jason/gate.json`, local-dev DB URLs (localhost, docker service names, `postgres:postgres`) and the public Supabase CLI demo key. A `.env` file that git confirms is ignored is a warning on a developer's machine (that is where a local key belongs) and still a block in CI or inside a build or public folder. **Cannot be waived: rotate it.** |
| `SG-ENV-COMMITTED` | a real `.env` file is tracked by git (warning when the folder is not a git repo and `.env` is not ignored) |
| `SG-DB-NO-RLS` | a public Supabase table has RLS off after all schema SQL: every `.sql` under `supabase/` (at the root or nested in a monorepo) except `tests/`, `functions/`, `.temp/` and `.branches/`. Schema files are read first and migrations last, in file order, so a stale schema file cannot hide what a migration did (tracked through renames, `SET SCHEMA`, multi-table `DROP`, multi-action `ALTER`, `SELECT INTO`, `DO` blocks; text inside strings and comments never counts), a public view lacks `security_invoker = true`, a materialized view is public, or a schema file cannot be read or is a symlink pointing outside the repository |
| `SG-DB-UNCHECKED` | the app uses Supabase (a `supabase/` folder, or a Supabase client in any `package.json`, `requirements.txt`, `pyproject.toml`, `Pipfile`, `pubspec.yaml`, `Package.swift`, Gradle or `.csproj` file) but no `.sql` schema was found under `supabase/`: nothing was checked, so a PASS would mean nothing. Commit the schema (`supabase db dump --schema public -f supabase/schema.sql`) or waive it after a named owner checks RLS in the dashboard |
| `SG-DB-OPEN-POLICY` | a Supabase policy is `using (true)` / `with check (true)`, or only requires a signed-in user (`auth.role() = 'authenticated'`, `auth.uid() is not null`): with open signup that is anyone. Policies dropped or fixed by a later migration do not count. SELECT-only on a table listed in `public_tables` is allowed |
| `SG-DB-PUBLIC-BUCKET` | a migration or `supabase/config.toml` leaves a storage bucket public and it is not listed in `public_buckets` |
| `SG-DB-OPEN-RULES` | Firebase rules `if true` (also as one side of an `\|\|`) or with no condition at all (`allow read, write;`), test-mode `request.time < timestamp.date(...)`, Realtime Database `".read"/".write": true`, or a write, update or delete that only checks for a signed-in user (warning for reads and creates) |
| `SG-RATE-LIMIT` | auth (login, signup, OTP, reset…) or LLM endpoints exist (including routes that call an LLM through a helper module) and no rate limiter is imported or called, and none is declared in `.jason/gate.json` (`rate_limit.where`, narrowed by `covers`). Reads JS/TS, Python (Flask, FastAPI, Django), Go, PHP (Laravel, Symfony), Java and Kotlin (Spring, Ktor), C# (ASP.NET) and Ruby (Rails). One item per route, so a waiver can target one. A comment saying "TODO rate limit" does not count |
| `SG-FINDING` | `security/findings.json` (local) or `.jason/findings.json` (committed, private repos) has a confirmed critical or high finding |
| `SG-FINDINGS` | the findings file exists but is not valid JSON or has no `findings` array |
| `SG-NOTHING-CHECKED` | the folder has no readable text file: usually the wrong path |
| `SG-CONFIG` / `SG-WAIVERS` | the gate's own inputs are invalid: placeholder `rate_limit.where`, a waiver with a placeholder or bot owner, a bad or expired date |

Limits, stated plainly: the rate-limit check is a heuristic (it detects that a
limiter exists, not that it covers every route); missing auth on a route, IDOR
and business logic need the audit (layer 2). A PASS means "no deterministic
blockers", not "secure".

The output starts with the type of software it recognized (`types` in `--json`)
and the module to read for it (08, 09, 10). This never blocks. It ends with
**Checked** and **Not checked** lists (`checked` and
`not_checked` in `--json`): how many files each rule read, code in languages no
rule reads (Swift, Dart, Rust, C++, GDScript…: scanned for secrets only), and
databases without a rule. Report the second list to the user with the result.

## Setup (do this before the first deploy)

1. Copy the gate into the target repo: `scripts/ci/ship-gate.cjs` (command to
   run it from the skill folder is in SKILL.md "Scripts").
2. Run it once locally; fix blockers until it passes.
3. Wire it so a failure **stops** the deploy (pick what the project uses):
   - **Build script** (works on Vercel, Netlify, Cloudflare Pages, Render…):
     run it before **and after** the build in `package.json`:
     `"build": "node scripts/ci/ship-gate.cjs && next build && node scripts/ci/ship-gate.cjs"`.
     The host runs the build; a non-zero exit cancels the deploy. The run after
     the build is the one that sees `dist/`, `.next/static` and other bundles,
     including public env values set in the host dashboard.
   - **GitHub Actions deploy**: a `ship-gate` job and `needs: ship-gate` on the
     deploy job ([templates/deploy-gate.yml](templates/deploy-gate.yml)).
   - **Firebase**: `predeploy` is per target in `firebase.json`:
     `"hosting": { "predeploy": ["node scripts/ci/ship-gate.cjs"] }` and the same
     under `"functions"`.
   - **Supabase**: run it in the workflow step before `supabase db push` /
     `supabase functions deploy`.
   - **Expo EAS**: `"eas-build-pre-install": "node scripts/ci/ship-gate.cjs"` in
     `package.json` gates builds. OTA updates (`eas update`) skip that hook and
     also ship `EXPO_PUBLIC_` values: gate them too, e.g.
     `"update": "node scripts/ci/ship-gate.cjs && eas update"`.
   - **Lovable, Bolt, v0 and other one-click publishers** have no pipeline hook:
     connect the GitHub repo and gate the branch they publish from (06 merge
     blocking + this job as a required check), or run the gate by hand before
     every publish. Say this limitation to the user plainly.
4. Make the gate a required check (06) so it cannot be skipped on merge.

## Configuration and waivers

The gate reads its inputs from **`.jason/`**, which is committed (unlike
`security/`, which holds audit reports and stays out of git). Without that, CI
would never see waivers or config. Put `.jason/` and `scripts/ci/` under
CODEOWNERS (06 §3) so an agent PR cannot quietly loosen the gate.

`.jason/gate.json` ([template](templates/gate.json); the template blocks until
you fill it in):

- `ignore_paths`: fixtures, docs. Skipped by every check except secret
  scanning, where hits become warnings, so nothing leaks silently.
- `public_tables`: tables and views public by design.
- `public_buckets`: storage buckets public by design (avatars, site images).
- `rate_limit.where`: the limiter at the edge (Cloudflare, API gateway…); a
  placeholder or empty value blocks. `covers`: path fragments of the routes it
  protects. Without `covers`, every route is assumed covered and each is
  listed as a warning.
- `honeytokens`: a list of SHA-256 hashes of committed bait values
  (`node ship-gate.cjs --honeytoken-hashes <file>` prints them). Only those
  exact values are exempt, wherever they appear; every other value, line and
  file is still checked. The list names no files and reveals no values, so it
  is not a map of the bait. Private repos only (module 03).

Findings in CI: see "Threat model" above. The agent asks before committing
`.jason/findings.json`, and never does so in a public repo.

The output always lists waived items, ignored paths, matched honeytokens and
declared limiters, so a PASS can be audited.

Without git metadata (archives, some build containers) the committed-`.env`
check falls back to: block when a real `.env` is present and `CI` is set,
otherwise warn.

`.jason/waivers.json` ([template](templates/waivers.json), empty) records a
conscious decision to ship despite a blocker:

- Every waiver needs `check` (or `finding:<fingerprint>`), `reason`, `owner`
  (a person, not a placeholder or a bot), `expires` (YYYY-MM-DD); optional
  `target` narrows it to a path prefix (or a table name). Example:
  `{ "check": "SG-RATE-LIMIT", "target": "app/api/chat", "reason": "invite-only beta, limiter lands before launch", "owner": "jason", "expires": "2026-12-15" }`
- Expired waivers block. Waivers that match nothing are reported.
- Keep them short (30 days or less) and tied to a concrete plan; more than 90
  days out is reported.
- `SG-SECRET-VALUE` can never be waived.
- **The agent never writes a waiver on its own.** It may draft one when the
  user decides to accept a risk, showing the reason and owner the user gave.

## When the gate blocks

Report each blocker with its fix (the output includes one), fix in this order:
secrets (rotate first), database rules, rate limits, findings. Re-run until
PASS. If the user wants to ship anyway, that is their call: draft the waiver
with their reason and an expiry, and say what an attacker could do meanwhile.
