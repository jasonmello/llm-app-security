# 05 — Release checklist, dependency hygiene, secret scanning, terms of use

Habits and settings that keep secrets and bad packages out. The CI workflow
itself lives in [06-PR-GATES.md](06-PR-GATES.md) (one file, not two). Ask the
user before enabling repository settings.

## 1. Secret scanning

- Enable GitHub secret scanning and push protection (repo Settings → Code
  security): free on public repos; private repos need GitHub Secret
  Protection. The user does this; it is a settings change.
- Local and CI scanning with [gitleaks](https://github.com/gitleaks/gitleaks):
  ```bash
  gitleaks git --redact -v                     # whole history
  gitleaks dir --redact .                      # working tree, incl. untracked
  gitleaks git --pre-commit --redact --staged  # pre-commit hook
  ```
- Allowlist honeytokens explicitly (`.gitleaksignore` with their fingerprints)
  so bait does not fail CI — but only in private repos; in a public repo the
  allowlist would reveal the bait.
- If a real secret was ever committed: **rotate it first**, then clean history
  if needed. Rewriting history does not un-leak a key that was public.

## 2. Dependencies

- Commit the lockfile; install with `npm ci` / `pnpm install --frozen-lockfile`.
- Vulnerability scanning: `npm audit --omit=dev`, or
  [osv-scanner](https://github.com/google/osv-scanner) for any ecosystem.
- Dependabot or Renovate for updates (grouped, weekly), including
  `package-ecosystem: github-actions` to bump pinned action SHAs. Auto-merge
  rules: see 06 §3.
- New dependency review (especially ones an AI suggested): does it exist, who
  maintains it, when was it created, weekly downloads, install scripts?
  `npm view <pkg> time.created maintainers repository scripts`.
- Consider `npm config set ignore-scripts true` for installs in CI where
  scripts are not needed.
- Downloaded binaries and tools (CI installers, release archives, mirrors):
  check the SHA-256 against a value published through a **different**
  channel than the download (signed release, official site), compare the
  whole hash, and never use MD5 or SHA-1 for this. A signature (Sigstore,
  GPG, GitHub artifact attestation) is stronger: it also proves who
  published. A matching hash proves the file is the published one, not that
  it is safe. Prefer signed package repositories to `curl | sh`.

## 3. CI

Use the workflow in [templates/pr-gates.yml](templates/pr-gates.yml) and the
hygiene rules in 06 §3. If the project does not use dependency review or
osv-scanner, add `npm audit --omit=dev --audit-level=high` to its
`build-test` job.

## 4. Release checklist

- [ ] No secret-class keys in client env prefixes; built bundle grepped for key patterns.
- [ ] Source maps not publicly served unless intended.
- [ ] Debug flags off, error messages generic in production.
- [ ] Security headers set (CSP, HSTS, `X-Content-Type-Options`, `frame-ancestors`).
- [ ] Database rules reviewed after the last migration.
- [ ] Rate limits on auth and LLM endpoints.
- [ ] Backups exist and a restore was tested.
- [ ] Honeytokens (if any) excluded from production builds and inventory up to date.
- [ ] Someone receives alerts (canary email, error tracker, uptime), from a
      monitor that does not run on the same server it watches.
- [ ] Releases others download publish SHA-256 checksums or provenance
      (`npm publish --provenance`, GitHub artifact attestations).
- [ ] Containers publish no internal ports (database, cache, dashboard) to
      the internet (02 §9 "Published container ports").
- [ ] Terms of use forbid copying, reverse engineering, scraping and reuse of
      the code (§5), in every language the product has.

## 5. Terms of use: copying, reverse engineering, scraping

Every product that goes public (site, app, SaaS, game) needs this clause in
its terms of use. Check it when you write or change terms, and before a
release:

1. Find the terms: pages, routes, app store texts, docs, every language.
2. Look for all four bans: copying, reverse engineering, scraping, and using
   the code as the basis for another product. One missing: propose the text
   below. No terms at all: say so and offer to draft them.
3. Adapt the product name and voice. Merge with a ban the terms already have
   instead of repeating it. Write only after the user approves.

**English**

> You may not copy, decompile, disassemble or reverse engineer [product], or
> try to obtain its source code. You may not use its code, the structure of
> its code or its content as a basis or inspiration for another product, by
> hand or with AI tools. You may not use bots, scraping or other automated
> means to extract data or content without our written permission. Search
> engines may index the public pages. This does not limit what the law allows
> or the rights given by open source licenses.

**Português (Brasil)**

> Você não pode copiar, descompilar, desmontar nem fazer engenharia reversa
> do [produto], nem tentar obter o código-fonte dele. Também não pode usar o
> código, a estrutura do código ou o conteúdo como base ou inspiração para
> outro produto, à mão ou com ferramentas de IA. Não pode usar robôs, raspagem
> (scraping) ou outro meio automatizado para extrair dados ou conteúdo sem
> nossa autorização por escrito. Buscadores podem indexar as páginas públicas.
> Isso não limita o que a lei permite nem os direitos dados por licenças de
> código aberto.

**Español**

> No puedes copiar, descompilar, desensamblar ni aplicar ingeniería inversa a
> [producto], ni intentar obtener su código fuente. Tampoco puedes usar el
> código, la estructura del código o el contenido como base o inspiración para
> otro producto, a mano o con herramientas de IA. No puedes usar bots, scraping
> u otro medio automatizado para extraer datos o contenido sin nuestra
> autorización por escrito. Los buscadores pueden indexar las páginas públicas.
> Esto no limita lo que la ley permite ni los derechos que dan las licencias de
> código abierto.

Exceptions:

- **Open source projects:** never add the clause to the `LICENSE` or restrict
  the code; it contradicts the license. It can cover only the hosted service,
  the brand and content outside the license.
- **Third-party content under an open license** (CC BY texts, open data): say
  in the clause that it follows its own license.
- **Public API or data export:** say that use through them is allowed.

Limits, to tell the user:

- The clause is a contract term, not a control. It stops nobody by itself:
  keep secrets and rules on the server, rate limit, and do not serve source
  maps.
- It binds people who accepted the terms. Ask for acceptance at sign-up or
  purchase and link the terms in the footer.
- Copyright protects code and content, not ideas or features, so the clause
  talks about code. Some laws allow decompiling for interoperability whatever
  the terms say. A lawyer should review the final text.
