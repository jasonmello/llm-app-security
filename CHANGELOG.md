# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- The skill, plugin and README descriptions cover what 0.9.0 to 0.11.0 added:
  games, mobile and backend checklists, SSRF, webhooks, uploads, CI protection
  and which vulnerable dependency to fix first.

## [0.11.0] - 2027-01-02

### Added
- 05 §2: which vulnerable dependency to fix first, with a tested script that
  puts known-exploited flaws (CISA KEV) ahead and sorts the rest by EPSS, and
  deadlines based on CISA's BOD 26-04.
- 02 §12: slow connections (slowloris) and HTTP/2 floods on servers you run:
  timeouts, versions to check and what is not a finding.

### Changed
- 02 §11: Trusted Types now has its own part, with a policy, the header, the
  rollout and what it does not cover.

## [0.10.0] - 2027-01-01

### Added
- 02 §11: how to find and fix server-side requests to a URL the user chose
  (SSRF, with tested Node code), webhooks, file uploads, CSP and OAuth
  integrations, with what is not a finding.
- 02 §4: Postgres outside Supabase's API, where the app's role skips RLS.
- 06 §3: cloud login from CI (OIDC), cache poisoning and self-hosted runners.
- 06 §4: acceptance criteria for webhooks, URL fields and uploads.

### Changed
- The severity guide covers forged webhooks, cloud roles open to other
  repositories and stored OAuth tokens.

## [0.9.0] - 2027-01-01

### Added
- `08-GAMES.md`: what the server must decide, remote calls in Godot, Unity,
  Unreal and Roblox, rankings, in-game purchases, saves and mods that run code.
- `09-MOBILE.md`: Android, iOS, Flutter, React Native and Expo. The mobile text
  of 02 §10 moved here.
- `10-BACKEND.md`: Go, PHP, Java, Kotlin, C#, Django, Rails, Rust and C++, plus
  template injection, XXE, prototype pollution, ReDoS, GraphQL, WebSocket, gRPC,
  queues and logs.
- The ship-gate names the type of software and the module to read (`types` in
  `--json`). It never blocks on it. The same table is in `SKILL.md`.
- `game-integrity` category in the audit and in `findings.schema.json`.
- Terms-of-use clause that forbids copying, reverse engineering, scraping and
  using the code as the basis for another product, in English, Portuguese and
  Spanish (05 §5). The pre-deploy check says when a public product lacks it,
  without changing the verdict.

### Changed
- The ship-gate's "Not checked" list names what a game or mobile app still needs
  reviewed, and the PASS line points to that list.
- The severity guide covers XXE, users who can set their own role or tenant, and
  WebSockets opened by other sites.

### Fixed
- Missing rate limits are found on login pages the framework provides: Spring
  Security `formLogin`, `django.contrib.auth` and Devise.

**Upgrading:** projects with one of those login pages and no rate limiter now
block. Re-copy `scripts/ci/ship-gate.cjs` if you vendored it.

## [0.8.1] - 2026-12-21

### Fixed
- **Regression in 0.8.0:** schema files were read after the migrations, so an
  old `supabase/schema.sql` could hide a migration that turned RLS off.
  Migrations now have the last word, in `ship-gate.cjs` and `rls-guard.sh`.
- The ship-gate passed without checking, and now blocks: nested `supabase/`
  projects in a monorepo (also in `rls-guard.sh`), Supabase used from Python,
  Flutter, Swift, Kotlin or C# with no schema in the repository, tables created
  inside `DO` blocks (also in `rls-guard.sh`), public storage buckets (new
  `SG-DB-PUBLIC-BUCKET`), Firebase rules that let any signed-in user write, and
  conditions such as `true || …`.
- Missing rate limits on login routes are found in Go, PHP, Java, Kotlin, C#,
  Django and Rails, not only in JS/TS, Flask and FastAPI.
- Secret scan: GitLab, Slack, npm, Hugging Face, SendGrid, Stripe webhook and
  the remaining GitHub token types.
- False blocks: `create table if not exists` repeated after RLS was enabled,
  and policies or views that a later migration drops or fixes.
- An empty folder no longer passes (`SG-NOTHING-CHECKED`).

### Changed
- A real key in a `.env` file that git ignores is a warning on a developer's
  machine instead of a block that could not be waived. In CI and in build or
  public folders it still blocks.
- The result lists what was checked and what was not (`checked` and
  `not_checked` in `--json`).

**Upgrading:** projects that passed may now block. Public buckets that are
meant to be public go in `.jason/gate.json` → `public_buckets`. Re-copy
`scripts/ci/ship-gate.cjs` and `scripts/ci/rls-guard.sh` if you vendored them.

## [0.8.0] - 2026-12-20

### Fixed
- `ship-gate.cjs` and `rls-guard.sh` read only `supabase/migrations/`, so a
  project that keeps its schema in one file (`supabase/schema.sql`) or in
  declarative schemas (`supabase/schemas/`) passed with nothing checked. Both
  now read every `.sql` under `supabase/` (migrations first; `tests/`,
  `functions/`, `.temp/` and `.branches/` skipped), and fail when the app uses
  Supabase but no schema SQL is in the repository (new `SG-DB-UNCHECKED`,
  waivable). `rls-guard.sh` prints how many files it read.

**Upgrading:** a Supabase project whose schema is not in the repository now
blocks the deploy (`SG-DB-UNCHECKED`) and fails `rls-guard.sh`, where it used
to pass. Commit the schema (`supabase db dump --schema public -f
supabase/schema.sql`) or add a waiver. Re-copy `scripts/ci/ship-gate.cjs` and
`scripts/ci/rls-guard.sh` if you vendored them.

## [0.7.1] - 2026-12-20

### Fixed
- Answer key: `invoices` with `using (true)` is critical, not high, as the 01 severity guide rates unauthenticated access to all users' data.

## [0.7.0] - 2026-12-20

### Added
- Session lifetime (02 §9, 01 `session`): short access token plus a rotated
  refresh token with reuse detection, idle and absolute limits, "sign out
  everywhere", re-authentication for sensitive actions.
- Business logic fixes (02 §9): integer positive quantities with a database
  `CHECK`, coupon use under a `UNIQUE` constraint and an atomic limit, webhook
  amount compared with the order. Matching acceptance criteria in 06 §4.
- Customer-facing bots (02 §6, 04 §4, pre-deploy item 5): questions like "is
  this number or payment ours?" answered by a lookup, not the model (OWASP
  LLM09); attack-message regression set; logs with prompt and model version.
- Mobile (02 §10): the app binary is public; restrict shipped keys by bundle
  and signature, per-user quotas, App Check / Play Integrity / App Attest as
  hardening, obfuscation is not a fix.
- Published container ports bypass the host firewall (02 §9, 05 checklist).
- Download integrity (05 §2): SHA-256 from a separate channel, signatures
  preferred; release checklist asks for checksums or provenance.

### Changed
- License changed from MIT to Apache 2.0, with a NOTICE file that redistributions must keep. Versions released before this change stay available under MIT.
- Contributor docs: `AGENTS.md` (map for coding agents, with `CLAUDE.md` importing it), `DESIGN.md` (voice, output formats, visual assets) and a test that fails when either cites a path or npm script that no longer exists.

## [0.6.0] - 2026-11-15

### Added
- Tool annotation honesty (02 §6): MCP hints are claims, not controls. A
  `readOnlyHint` tool that writes (raw SQL included), or a `destructiveHint:
  false` tool that deletes or overwrites, is an approval bypass in clients that
  skip confirmation on those hints (ChatGPT developer mode, claude.ai
  connectors). WebMCP hints default to `false`, so a WebMCP tool with
  irreversible effects and no `consequentialHint` is the usual finding. Fixes by
  construction: confirmation decided by server-side policy, read-only tools get
  read-only clients, server-side confirmation (plus Claude Code's
  `requiresUserInteraction`).
- Pre-deploy check item 5 and the 01 severity guide cover it (high only when a
  client skips confirmation on the hint and the tool has a side effect).
- 04 §4: never auto-approve third-party tools because of their annotations.
- 06 §4: acceptance criterion and a spy-based unit test (handlers built from
  injected clients; SQL text inspected, so raw `query("update ...")` is caught),
  with its limit stated: evidence, not proof.
- Pre-deploy check: a ship-gate block decides the verdict, but the row keeps
  its severity from the 01 guide.
- Example app: an MCP server with a dishonest `readOnlyHint` tool and a
  genuinely read-only decoy; answer key now has 17 flaws.

Not added to the ship-gate on purpose: tracing tool handlers across files by
pattern would block on false positives and miss real cases.

## [0.5.0] - 2026-11-15

Result of running J.A.S.O.N. on its own repository: 23 findings, all confirmed
by an adversarial verifier, all fixed here with regression tests.

### Security
- **v0.4.0 users: re-copy `scripts/ci/ship-gate.cjs`.** In 0.4.0 the gate's
  own source contained strings it treats as evidence of a rate limiter, so a
  copy placed in the repo (as documented) silently disabled `SG-RATE-LIMIT`.
  The gate's patterns are now assembled so its source never matches itself.
- `check-honeytokens.cjs` ran `git` inside the audited repo, so a planted
  `core.fsmonitor` command would execute. It now runs git outside the repo with
  fsmonitor disabled (same as the gate).
- A placeholder word anywhere on the same line (e.g. `// EXAMPLE`) hid a real
  secret from the gate. Placeholders are now judged on the value only.
- The honeytoken inventory exempted whole files from every check. Committed
  bait values are now registered as bare SHA-256 hashes in `.jason/gate.json`
  (`--honeytoken-hashes` prints them); the list names no files, and every other
  value, line and file is still checked.
- Files starting with a UTF-16 byte-order mark, or containing NUL bytes, could
  hide secrets; both decodings are now scanned and NULs are stripped.
- Any file named like a lockfile was skipped; now only real lockfiles next to
  their manifest and outside public/build folders are.

### Changed
- Gate inputs moved to the committed `.jason/` folder (`gate.json`,
  `waivers.json`): `security/` is git-ignored, so CI never saw them. The old
  `security/ship-gate.json` and `security/waivers.json` are ignored (with a
  warning) so a waiver outside CODEOWNERS can never apply. Put `.jason/` and
  `scripts/ci/` under CODEOWNERS.
- Templates are safe to copy as-is: `gate.json` has a placeholder that blocks
  until filled in, `waivers.json` is empty.
- `rate_limit.covers` now narrows a declared edge limiter; without it every
  route is listed as an assumed-covered warning.
- Waivers reject placeholder or bot owners; `target` matches a path prefix.
- Secret scan now covers `.claude/`, `vendor/`, `coverage/`, build caches,
  UTF-16 files and files named `*.lock` that are not real lockfiles; text-like
  files with NUL bytes are reported.
- RLS check rebuilt on a single-pass SQL lexer (strings, quoted identifiers,
  nested comments, dollar quotes): tracks renames, `SET SCHEMA`, multi-table
  `DROP`, multi-action `ALTER`, `SELECT INTO`; reads large migrations
  (unreadable ones block); flags materialized views and open policies written
  as `((true))`, `true or …` or `1=1`. `rls-guard.sh` gets the string and
  `DROP TABLE` fixes and follows a symlinked migrations folder.
- Rate limit: routes in subfolders named like tool dirs are checked;
  devDependencies and examples/docs/tests no longer count as a limiter; the
  output says where the limiter evidence came from; Fastify/Hono-style routes
  and more LLM SDKs (Gemini, Groq, Mistral, AI SDK, LangChain) are detected.
- Firebase: comment markers inside strings no longer hide rules, parenthesized
  `true` is caught, and rules files named in `firebase.json` are checked.
- Inputs (config, waivers, findings, migrations) that are symlinks pointing
  outside the repository are refused; an empty waiver `target` is rejected.
- Threat model stated in 07: the gate catches mistakes, not a committer who
  deliberately evades it; CODEOWNERS and the `db-rules` job cover that.
- Firebase: unconditional and `1 == 1` rules block; write rules without
  `request.auth` warn.
- Linear-time parsing guards against crafted files (JWT, SQL dollar quotes,
  line numbers); per-file match cap.
- `mini-schema` ignores inherited properties (`__proto__`, `constructor`).
- Pre-deploy output lists every waived item, ignored path and declared limiter
  next to the gate result. 04 §1 scan works in zsh. `deploy-gate.yml` runs the
  gate again after the build.

## [0.4.0] - 2026-11-15

A review at launch is too late and warnings get shipped over: J.A.S.O.N. now
gates the deploy.

### Added
- `scripts/ship-gate.cjs`: deterministic, read-only deploy gate (single file,
  zero dependencies). Blocks on secrets with public env prefixes or read by
  client code, real-looking live secrets (including build output and Supabase
  `service_role` JWTs), committed `.env`, Supabase tables without RLS and open
  policies, open Firebase rules, auth/LLM endpoints without rate limiting, and
  confirmed critical/high findings. Exit 1 = do not deploy.
- Expiring waivers (`security/waivers.json`) with reason and owner; leaked
  live secrets cannot be waived. Config in `security/ship-gate.json`
  (`ignore_paths`, `public_tables`, `rate_limit.where`).
- Module `07-DEPLOY-GATE.md`: setup before the first deploy for build scripts
  (Vercel, Netlify, Cloudflare Pages), GitHub Actions (`needs: ship-gate`),
  Firebase predeploy, Supabase and Expo EAS; honest limits for one-click
  publishers.
- Templates: `deploy-gate.yml`, `ship-gate.json`, `waivers.json`; ship-gate job
  in `pr-gates.yml`.
- Tests: the example app is blocked, a fixed copy passes, waivers, Firebase,
  honeytoken exclusion, findings, CLI exit codes, and regressions from an
  independent evaluation on 5 generated apps (15 true positives, 0 false
  positives; the 4 in-scope misses it found are now blocked: unconditional
  Firebase rules, LLM routes calling a helper, authenticated-only policies,
  views without `security_invoker`).
- No unwaivable false positives on local-dev values (localhost or docker DB
  URLs, Supabase CLI demo key); honeytoken bait skipped by every check;
  `ignore_paths` never hides secrets (they become warnings); one rate-limit
  item per route so waivers can target a route; waiver dates validated.

### Changed
- Quick mode is now the **pre-deploy check**: meant for before the first deploy,
  starts with the ship-gate, and its verdict is "do not deploy" when there is a
  blocker or a critical.
- README (EN/pt-BR/ES): deploy gate section, pre-deploy wording.

## [0.3.0] - 2026-11-15

### Changed
- New name: **J.A.S.O.N. — LLM App Security** (Just Audit, Secure, Observe,
  Notify), named after its author. The skill is now `jason`: the folder moved
  from `skills/llm-app-security` to `skills/jason`, so manual installs must copy
  the new folder (and Codex `AGENTS.md` snippets must point to
  `.skills/jason/SKILL.md`). Delete the old `llm-app-security` skill folder
  before copying the new one, or two overlapping skills stay installed.
  Invoke with `/jason`, or `/llm-app-security:jason` as a plugin.
- The repository, the plugin id and its install commands are unchanged.
- README (EN/pt-BR/ES): new title, acronym table, origin of the name; icon
  with a discreet 13.

## [0.2.1] - 2026-11-15

### Changed
- README lists only the agents actually tested (Claude Code, OpenAI Codex CLI);
  Gemini CLI and Cursor removed.

### Added
- Plugin icon. The official `claude plugin validate` passes with no warnings
  and now runs in CI (pinned Claude Code version).

## [0.2.0] - 2026-11-15

### Added
- Claude Code plugin: `.claude-plugin/plugin.json` and a marketplace manifest,
  so users can install with `/plugin marketplace add jasonmello/llm-app-security`
  and `/plugin install llm-app-security@llm-app-security`.
- README: real quick-mode example answer (EN, pt-BR, ES) and plugin install.
- Test that checks the plugin and marketplace manifests.

### Changed
- Script paths in the skill use `${CLAUDE_SKILL_DIR}` so they resolve when
  installed as a plugin; other agents use the skill's own folder.
- Compatibility: tested with OpenAI Codex CLI through `AGENTS.md` (in addition
  to Claude Code).

## [0.1.0] - 2026-11-15

First public release.

### Added
- Quick mode: read-only pre-launch review (exposed keys, routes without login,
  databases without access rules), with owner checks for facts only visible in
  dashboards. Answers in the user's language.
- Full and scoped audits: recon, coverage ledger, coverage-led hunting with a
  coverage critic, adversarial validation, stable fingerprints,
  status-specific findings (confirmed / needs_validation / rejected), report.
- Pitfalls of AI-generated code: secrets, auth, IDOR, mass assignment,
  Supabase and Firebase rules, Next.js server actions, LLM tool loops,
  injection, deserialization, supply chain, desktop and mobile.
- Passive honeytokens with Canarytokens: placement plan, inventory, incident
  runbook and `check-honeytokens.cjs`.
- Repository defense against prompt injection aimed at coding agents.
- Release hygiene and PR quality gates in three tiers, with a SHA-pinned
  starter workflow and the `rls-guard.sh` Supabase migration check.
- Zero-dependency validators, tests, and a deliberately vulnerable example app
  with an answer key.
- README in English, Portuguese (Brazil) and Spanish.

[0.11.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.11.0
[0.10.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.10.0
[0.9.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.9.0
[0.8.1]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.8.1
[0.8.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.8.0
[0.7.1]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.7.1
[0.7.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.7.0
[0.6.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.6.0
[0.5.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.5.0
[0.4.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.4.0
[0.3.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.3.0
[0.2.1]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.2.1
[0.2.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.2.0
[0.1.0]: https://github.com/jasonmello/llm-app-security/releases/tag/v0.1.0
