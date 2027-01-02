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

### Which fix first

A scanner lists dozens of flaws, and its severity does not say which ones are
being attacked. Two free public sources do:

- **KEV** (CISA): flaws with reliable evidence of exploitation. It looks at the
  past. Absence does not mean safe.
- **EPSS** (FIRST): probability, from 0 to 1, that exploitation will be seen in the
  next 30 days. It is not severity or impact, and it does not know your app. Do not
  multiply it by CVSS.

Save as `patch-queue.mjs`. It reads any scanner output that has CVE numbers and
prints the exploited ones first:

```js
// node patch-queue.mjs < scan.json
import { readFileSync } from 'node:fs';

const KEV = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
const EPSS = 'https://api.first.org/data/v1/epss?cve=';

const getJson = async (url) => {
  const response = await fetch(url, { signal: AbortSignal.timeout(30_000) });
  if (!response.ok) throw new Error(`${new URL(url).host} answered ${response.status}`);
  return response.json();
};

const cves = [...new Set(readFileSync(0, 'utf8').match(/CVE-\d{4}-\d{4,}/g) ?? [])];
if (!cves.length) {
  console.error('No CVE numbers in the input: nothing was checked.');
  process.exit(2);
}
const kev = new Set((await getJson(KEV)).vulnerabilities.map((v) => v.cveID));
const epss = new Map();
for (let i = 0; i < cves.length; i += 100) {
  const { data } = await getJson(EPSS + cves.slice(i, i + 100).join(','));
  for (const row of data) epss.set(row.cve, Number(row.epss));
}
cves
  .map((cve) => ({ cve, exploited: kev.has(cve), epss: epss.get(cve) }))
  .sort((a, b) => b.exploited - a.exploited || (b.epss ?? -1) - (a.epss ?? -1))
  .forEach((r) => console.log(r.cve, r.exploited ? 'KEV' : '-', r.epss?.toFixed(3) ?? 'no score'));
```

- Input: osv-scanner's JSON carries CVE numbers. `npm audit --json` carries only
  GHSA links, so the script stops with "nothing was checked".
- It sends the CVE numbers to FIRST. To send nothing, download the daily file with
  every score instead: `https://epss.empiricalsecurity.com/epss_scores-current.csv.gz`.
- Include what the lockfile does not list: base image, proxy, database, CMS and its
  plugins, VPN and router.

**How fast.** CISA's BOD 26-04 (June 2026) binds only US federal agencies, but its
deadlines are a good reference, in calendar days:

| Reachable from the internet? | Exploited (KEV) | Not in KEV |
|---|---|---|
| Yes | 3 (14 if it cannot be automated **and** gives partial control) | 3 if automated **and** total control; 14 if only one of them; 60 if neither |
| No | 3 if automated **and** total control; otherwise 14 | 60 if it can be automated; otherwise the next upgrade |

"Automated" and "control" are the `Automatable` and `Technical Impact` values CISA
adds to many CVE records (cve.org, "CISA ADP Vulnrichment"). For a flaw outside KEV
with no values, CISA assumes not automatable and total control.

- **Before the deadline, check that it applies**: affected version installed, and
  the vulnerable function or feature used. In KEV but not reachable is not an
  emergency; say what you checked.
- **Exploited and reachable: updating does not remove someone already inside.** Read
  the logs since the flaw became public, look for new accounts and files, and rotate
  the secrets that server could read
  ([incident runbook](templates/incident-runbook.md)).
- **Done means deployed**: check the version in the running container, not in the
  pull request. A release-age delay (06 §3) does not apply to these fixes.
- KEV and EPSS set the **order**. Severity still follows the impact in this app
  (01 phase 4).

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
- [ ] No dependency, base image or server with a known-exploited flaw that applies (§2).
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
