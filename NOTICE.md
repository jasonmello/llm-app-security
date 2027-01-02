llm-app-security (J.A.S.O.N.)
Copyright 2026 Jason Mello

This product was created by Jason Mello (https://github.com/jasonmello).
Original source: https://github.com/jasonmello/llm-app-security

Licensed under the Apache License, Version 2.0 (see LICENSE). Under section
4(d) of the license, redistributions and derivative works must include a
readable copy of this NOTICE file.

# Notice

- The audit phase structure in `skills/jason/01-AUDIT.md`
  (reconnaissance, coverage ledger, coverage-led hunting, adversarial
  validation, schema-checked findings, re-verification, reporting), and
  mechanisms such as stable fingerprints, status-specific finding fields,
  owner checks and coverage critics, are inspired by Cloudflare's
  `security-audit-skill`
  (https://github.com/cloudflare/security-audit-skill), MIT License.
  Wording, checklists, schemas and scripts were written independently for
  this project; no files were copied.
- The choice of topics in `skills/jason/02-LLM-CODE-PITFALLS.md` §11 and §12, the
  patch order in `skills/jason/05-RELEASE-SUPPLY-CHAIN.md` §2, the
  Postgres role item in §4 and the OIDC, cache and runner items in
  `skills/jason/06-PR-GATES.md` §3 came from comparing this project with the
  security skills published by Profanus (https://profanus.com.br/skills). Text
  and code were written independently, from the official documentation; no files
  were copied.
- Canarytokens is a project of Thinkst Applied Research
  (https://canarytokens.org, https://github.com/thinkst/canarytokens). This
  project is not affiliated with Thinkst; it only documents how to use their
  service.
