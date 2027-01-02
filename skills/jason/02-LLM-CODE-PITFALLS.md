# 02 — Pitfalls typical of AI-generated code

Coding agents produce code that works on the happy path and ships fast. These
are the failures we see most. Use this as the hunting checklist in the full
audit (phase 2) and as the reference behind the pre-deploy check's list.

## 1. Secrets in the wrong place

- Keys pasted into source "to test", then committed. Check history, not just
  HEAD: `git log -p -S 'sk_' --all`, `git log -p -S 'service_role' --all`.
- Secret keys behind client prefixes: `NEXT_PUBLIC_OPENAI_API_KEY`,
  `VITE_STRIPE_SECRET`, `EXPO_PUBLIC_SUPABASE_SERVICE_ROLE`. Anything with
  these prefixes is shipped to every visitor.
- `.env` committed because `.gitignore` was generated after the first commit.
- LLM API called directly from the browser with the key in the bundle. Fix:
  proxy through a server route with auth and rate limit.
- Secrets or override codes in system prompts ("Your API key is …"). Prompts
  leak; the system prompt is not access control.
- Built output (`dist/`, `.next/`, `build/`) committed with inlined env.

Placeholders vs real values: SKILL.md ground rule 8. Patterns worth grepping
(case-insensitive; put specific prefixes before generic ones):

```
sk-ant-[A-Za-z0-9_-]{20,}                       Anthropic
\bsk-(proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}  OpenAI-style
sk_live_[A-Za-z0-9]{20,}  rk_live_[A-Za-z0-9]{20,}   Stripe secret / restricted
sb_secret_[A-Za-z0-9_-]{20,}                    Supabase secret key (new format)
eyJ[A-Za-z0-9_-]{20,}\.eyJ                      JWT (Supabase legacy: check payload "role":"service_role")
AKIA[0-9A-Z]{16}                                AWS access key id
ghp_[A-Za-z0-9]{36}  github_pat_[A-Za-z0-9_]{22,}   GitHub tokens
xox[baprs]-                                     Slack
-----BEGIN .*PRIVATE KEY-----
postgres(ql)?://[^ ]+:[^ ]+@                    DB URL with password
mongodb(\+srv)?://[^ ]+:[^ ]+@
```

**Honeytokens:** before reporting a "secret", check the honeytoken inventory
if the user keeps one. Planted bait is expected and must not be reported as a
leak (nor used).

## 2. Auth only in the UI

- The page hides the admin button, but `/api/admin/*` never checks the role.
- Middleware protects pages but not API routes or server actions
  (Next.js `matcher` that excludes `/api`).
- Next.js **server actions are public POST endpoints**: "logged in" is not
  authorization. Verify the caller's role in the target tenant, and never pair
  a service-role client with IDs from the client.
- Middleware as the only gate on self-hosted Next.js 11.1.4–15.2.2 (fixed in
  12.3.5 / 13.5.9 / 14.2.25 / 15.2.3) is bypassable with the
  `x-middleware-subrequest` header (CVE-2025-29927). Flag from the lockfile
  version as "(inferred, registry not checked)".
- Server action / RPC / Cloud Function (`onRequest`) trusts `userId` sent by
  the client instead of the session or a verified ID token. Prefer `onCall`
  with `request.auth`.
- Machine routes (cron, non-Stripe webhooks, seed/debug endpoints) without a
  verified signature or secret header.
- Fail open: an empty `catch` around token verification or `getUser` must deny.
- JWT not verified: JS `jwt.decode` instead of `jwt.verify`; PyJWT/python-jose
  with `verify_signature: False` or no `algorithms=[...]`; `alg: none`
  accepted; `exp`/`iss`/`aud` unchecked; secret is `"secret"`.
- Open redirect: `?next=` / `redirect_to` / `returnUrl` must start with
  exactly one `/` followed by a character that is not `/` or `\`, or be parsed
  with `new URL(next, origin)` and required to keep `.origin === origin`.
  Auth-provider redirect allow-lists exact (no wildcards).
- Password reset tokens that never expire or are predictable.
- Mass assignment: `update(req.body)`, Prisma `data: body`, Firestore
  `setDoc(..., {merge: true})` from form state let users set `role`, `plan`,
  `credits`, `tenant_id`. Allow-list fields (zod `.pick().strict()`), keep
  entitlements where users cannot write (see §4 for the DB-rule version).

## 3. IDOR (the most common real bug)

`GET /api/orders/:id` returns any order to any logged-in user. Every query
by ID must also filter by owner/tenant from the session:
`where id = $1 and user_id = $session.user`. Writes too: `UPDATE/DELETE ...
WHERE id = $1` without the owner filter (with `RETURNING` it also leaks the
victim's row). The tell is one handler missing the `user_id` filter its
siblings have.

## 4. Database rules missing or fake

- **Supabase**: RLS disabled on any table (including ones added in later
  migrations) → the anon key, public by design, reads/writes it.
  `service_role` / `sb_secret_` in client code bypasses everything. Then:
  - Views run as their owner and bypass RLS unless created
    `with (security_invoker = true)` (or anon/authenticated grants revoked).
  - `using (true)` is fine only for SELECT on data meant to be public.
    `to authenticated using (true)` or `auth.role() = 'authenticated'` on
    UPDATE/DELETE means cross-tenant writes once signup is open: scope with
    `auth.uid()` or a membership check.
  - An explicit `with check` weaker than `using`, or a tenant/owner column the
    user can change, lets rows move to another tenant.
  - An INSERT policy on a membership/roles table that checks only
    `auth.uid() = user_id` lets anyone join any tenant with any role.
  - Roles and tenant IDs from `user_metadata` are client input: use
    `app_metadata` or a table users cannot write. An "update own row" policy
    without column limits is mass assignment
    (`grant update (name, avatar) on profiles to authenticated`).
  - `security definer` functions are fine when they pin `search_path` and scope
    to `auth.uid()`; otherwise `revoke execute ... from public, anon`
    (functions are executable by PUBLIC by default).
  - `storage.objects` policies scoped to the owner's path; Edge Functions
    with `verify_jwt = false` must verify on their own.
  - Live project state (Security Advisor) cannot be seen from code: list it
    under "not checked".
- **Firebase**: `firestore.rules`, `database.rules.json`, `storage.rules`.
  `allow read, write: if true;` or `if request.time < timestamp.date(...)`
  (test mode; compare the date with today). Rules are OR'd: one permissive
  match (e.g. `/{document=**}`) overrides every stricter rule; Realtime
  Database grants cascade and cannot be revoked deeper down. Owner-write rules
  (`request.auth.uid == userId`) without field limits let users set `role`,
  `balance`, `banned`: require
  `request.resource.data.diff(resource.data).affectedKeys().hasOnly([...])` on
  update and `request.resource.data.keys().hasOnly([...])` on create, and grant
  admin via custom claims (`request.auth.token.admin`). App Check not enforced
  is a note, not a finding.
- **Postgres with RLS, outside Supabase's API** (Prisma, Drizzle, a server with
  `DATABASE_URL`): policies exist but never run.
  - Superusers and roles with `BYPASSRLS` always skip them, and the table's owner
    skips them unless the table has `force row level security`. Look for an app
    that connects as `postgres` or as the role that runs the migrations.
  - Fix: one role for migrations, another for the app, owner of nothing, created
    `nosuperuser nobypassrls`. Check it from the app's own connection:
    `select rolsuper, rolbypassrls from pg_roles where rolname = current_user`.
  - The tenant goes in with `select set_config('app.tenant_id', $1, true)` inside
    the transaction. A plain `set` stays on a pooled connection and the next
    request inherits it. With no tenant set, the policy must return no rows.
  - Jobs, queues and reports often use the bypass role on purpose. Then every
    query in them needs the tenant filter, and the job takes the tenant from the
    record, not only from the message (10 §7).
  - Isolation tests run as the app's role. Run as the owner, they pass or fail
    for the wrong reason.
  - Not a finding: an app that does not rely on RLS and filters by tenant in every
    query. Which role production uses is an owner check.
- Public storage buckets holding user uploads, invoices, IDs.

## 5. Injection and unsafe parsing

- SQL built with template strings: `` `select * from users where email = '${email}'` ``.
- NoSQL (Mongo): request JSON like `{"$ne": null}` placed into a query bypasses
  login and filters. Cast values to strings or validate with a schema.
- `child_process.exec` / `os.system` with user input; prefer `execFile` with args.
- `path.join(uploadDir, req.params.name)` without normalizing → path traversal.
- Deserializing or evaluating untrusted data → RCE: `pickle`/`marshal`/
  `jsonpickle`/`joblib`, `torch.load` without `weights_only=True`, `yaml.load`
  without `SafeLoader`, `eval`/`exec`/`new Function`/`vm`, `node-serialize`.
  Not findings on their own: `json.loads`, `yaml.safe_load`, `ast.literal_eval`.
- `dangerouslySetInnerHTML`, `v-html`, `innerHTML` with user or model content → XSS.
- Markdown renderers with HTML enabled, or loading remote images, for model
  output (images are an exfiltration channel: block or allow-list hosts).
- Fetching user-supplied URLs server-side (link previews, webhooks, "import
  from URL", LLM fetch tools) → SSRF to `169.254.169.254` / internal services.
  What does not fix it, and what does: §11.

## 6. LLM-feature risks

- **Prompt injection with side effects**: user or third-party content (emails,
  docs, web pages, RAG results) reaches a model that can call tools (send
  email, DB write, refund). Report the tool-dispatch loop as one finding.
  Fix: least-privilege tools scoped to the requesting user, confirmation
  outside the model for side effects.
- **Output trusted as code**: model output executed (`eval`, SQL, shell) or
  rendered as HTML.
- **Open proxy / cost exhaustion**: no auth or rate limit on the chat endpoint;
  no `max_tokens`; unbounded history; a route that forwards client-supplied
  `system` messages, `model` or `max_tokens`. The server owns system prompt,
  model, tools and limits; client history is restricted to user/assistant.
- **Data leakage across users**: shared conversation cache, RAG retrieval
  without a tenant filter applied before scoring; agent memory, prompt-cache
  or embedding keys without the user/tenant; memory writable by other users
  (persistent poisoning).
- **Tool arguments are untrusted input**: a JSON schema constrains shape, not
  authorization. The handler re-checks that the requester owns the resource
  named in the arguments and validates paths, URLs and SQL. Confused deputy:
  a tool running with `service_role` that never re-checks the requesting user.
- **Approval binding**: the confirmation must bind the exact tool name and full
  argument object and be single-use; otherwise the model executes different
  arguments or replays it on retry/resume. Side-effecting tools need
  idempotency keys; agent loops need step and spend caps per request.
- **Tool annotations are claims, not controls.** MCP hints (`readOnlyHint`,
  `destructiveHint`, `idempotentHint`, `openWorldHint`) are self-declared; the
  spec says clients must treat them as untrusted unless the server is trusted,
  and its defaults are the cautious case (no annotation = may write,
  destructive, open world). Some clients act on them anyway: ChatGPT developer
  mode and claude.ai connectors run `readOnlyHint: true` tools without asking.
  Check the handler, not the label:
  - `readOnlyHint: true` is dishonest if the handler writes anything: database
    insert/update/delete (including raw SQL in `query(...)`), files, messages,
    payments, or a mutating API call. Reading from the network is fine.
  - `destructiveHint: false` means "only additive changes": inserting a row or
    sending a message is honest; it is dishonest only if the handler deletes,
    overwrites or updates existing data, or does something irreversible.
  - **WebMCP** (browser tools; W3C Community Group draft with a Chrome origin
    trial as of late 2026; API names still changing) has its own hints:
    `readOnlyHint`, `consequentialHint` (significant or irreversible effects),
    `untrustedContentHint` (and `debugging`), all defaulting to `false`. A
    WebMCP tool with a significant or irreversible effect and **no**
    `consequentialHint` is not treated as consequential: there the usual
    finding is the missing hint, not a lie. These tools run with the user's
    session.
  - Fix by construction, so a wrong label cannot matter: decide confirmation
    from your own server-side policy (a list of side-effect-free tools), not
    from the annotation; give read-only tools read-only capabilities (a
    database role or client limited to SELECT, no write secrets); confirm side
    effects on the server (e.g. a second confirmation step). In Claude Code,
    `_meta["anthropic/requiresUserInteraction"]: true` also forces a prompt on
    every call; other clients may ignore it.
  - Where to look: TS SDK v2 `registerTool(name, { annotations: {...} }, handler)`
    (v1 also `server.tool(name, description, schema, annotations, handler)`),
    Python SDK `@mcp.tool(annotations=ToolAnnotations(read_only_hint=...))`
    (camelCase also accepted), WebMCP `document.modelContext.registerTool(...)`
    (older code: `navigator.modelContext`; names may change while it is a draft).
- **Answers that commit the business**: a customer-facing bot (support chat,
  WhatsApp, CRM assistant) that lets the model answer "is this phone number,
  Pix key, invoice or link yours?", prices, deadlines or refunds. Models lean
  toward "yes", and the company answers for what its bot said (OWASP LLM09
  Misinformation; LLM06 when the bot can also act). Fix: a tool that compares
  the normalized value with the official list and returns official / not
  official; a filter outside the model that blocks replies citing a number,
  key or link when that tool did not run; a fixed safe reply ("we do not
  confirm contacts here; our channels are X and Y"); handoff to a human when
  money is involved.
- Report injected text by what it can reach (tools, data, rendering), not by
  its mere presence. Instructions in a system prompt ("never reveal X") are
  not access control; enforce limits in code.

## 7. Hallucinated and risky dependencies

- Packages that do not exist (an attacker may register them: "slopsquatting").
  Verify each unfamiliar dependency exists, has history, maintainers and
  downloads: `npm view <pkg> time.created maintainers repository`. If you
  cannot look it up, report it as "(inferred)" and list the lookup as not done.
- Near-miss names of popular packages.
- `postinstall` scripts in new deps; `curl | sh` in setup docs.
- Lockfile missing or ignored.

## 8. Config and defaults

- `DEBUG=True`, stack traces to the client, GraphQL introspection in prod.
- CORS reflecting any origin (`origin: true`) or `*` with `credentials: true`
  when auth is a cookie.
- No security headers (CSP, `X-Content-Type-Options`, `frame-ancestors`). A CSP
  that does not stop injected scripts: §11.
- Default admin credentials in seed files used in prod.
- Payment amount taken from the request body; Stripe webhook without
  signature verification.
- No rate limit on login, signup, OTP, password reset, email sending, LLM.

**Usually not findings** (low/info at most; check the condition, not the
pattern): self-XSS or an attacker acting only on their own data; debug output, `ssl: false` or seeds gated on
`NODE_ENV !== 'production'` when the deploy sets production (if `NODE_ENV`
defaults to development when unset, that is ONE low row or one owner check,
not both, never one row per gated behavior); `trust proxy` set to a hop count
(flag `true`; the hop count itself is an owner check); reflected or any-origin
CORS, with or without `credentials: true`, when auth is only an
`Authorization: Bearer` header (no auth cookies). Rate limits: report them on
endpoints that are otherwise properly authenticated; never restate a
missing-auth finding as a rate-limit row.

## 9. Also check (often missed)

- **Account takeover flows**: email change without re-auth or confirmation to
  the old address; reset links built from the `Host` header; account linking
  by unverified email (e.g. NextAuth `allowDangerousEmailAccountLinking`),
  hand-rolled OAuth without `state`/PKCE; login/reset/invite responses that
  reveal whether an email exists; MFA enrollment or replacement without fresh
  authentication.
- **Session lifetime**: sessions survive password change, logout or role
  removal; role claims cached in the JWT (Supabase custom claims) stay stale
  until refresh. Long-lived access tokens (days) instead of a short access
  token (5 to 60 min) plus a refresh token; refresh tokens that are not
  rotated on use, or whose reuse does not revoke the whole family; no idle
  expiry and no absolute limit (30 to 90 days); no way for the user to list
  sessions and sign out everywhere. Hand-rolled rotation without a grace
  window logs users out when two tabs refresh at once. With Supabase Auth,
  Clerk or Auth0, check their settings instead of rewriting this.
  Sensitive actions (email, password, payout details) ask for the password or
  a code again even with a valid session.
- **Spoofable client IP**: rate limiters keyed on `X-Forwarded-For` without a
  correct `trust proxy` setting can be bypassed by sending the header.
- **Excessive data exposure**: `select *` or full objects returned to the client
  (password hashes, other users' emails, internal flags), including props
  passed to client components and API responses filtered only in the UI.
- **Business logic**: paywalls, credits, quotas or trial limits enforced only
  in the client; coupons reusable; negative, zero or fractional quantities;
  skipping steps in checkout/onboarding; race conditions on balance/credit
  updates (check-then-decrement). Fixes: the client sends product ID and
  quantity only, the server reads the price; validate quantity as an integer
  in a range and add `CHECK (quantity > 0)`; record coupon use under
  `UNIQUE (coupon_id, user_id)` and take the limit in one statement
  (`UPDATE coupons SET uses = uses + 1 WHERE id = $1 AND uses < max_uses`)
  inside the order's transaction; the payment webhook compares the amount
  paid with the order total. Random IDs (UUID) make guessing harder but are
  not an ownership check.
- **Webhooks**: every provider (Stripe, Clerk, Supabase auth hooks, GitHub)
  verified by signature, deduplicated by event ID, timestamp tolerance
  checked; never trust a user ID in an unverified body. Raw body, one secret per
  environment and gateways that do not sign: §11.
- **Data lifecycle**: signed URLs with long expiry or built from a
  user-supplied path; export/CSV endpoints without tenant scope; search,
  filters or counts that reveal records the user cannot open; account
  deletion that leaves data in storage, vector indexes, exports or queues.
- **Weak randomness and crypto**: tokens, reset codes or IDs from
  `Math.random()`, short numeric OTPs without attempt limits, MD5/SHA1 for
  passwords, homemade encryption.
- **File uploads**: type checked only by extension or client MIME, no size
  limit, files served from the app origin (stored XSS via SVG/HTML), original
  filenames used in paths, public buckets. Fix: §11.
- **Unbounded queries**: list endpoints without pagination/limit, user-chosen
  `limit`, expensive search without rate limit.
- **Sensitive data to third parties**: full prompts with personal data sent to
  LLM providers or logged in observability tools; secrets or tokens in logs.
- **Preview and staging**: preview deploys public with production keys or
  data; Lovable/Bolt/Replit projects or Supabase dashboards shared publicly.
- **Browser storage and messaging**: long-lived tokens in `localStorage`
  (XSS steals them); `postMessage` handlers without an exact `event.origin`
  check (common in embedded chat widgets); third-party scripts on pages with
  sensitive data; service workers caching personalized responses that
  survive logout.
- **Environment drift**: dev flags or env defaults that disable auth outside
  local development; edge middleware assuming a check the origin does not
  enforce; Docker images containing `.env` because `.dockerignore` is missing.
- **Published container ports**: `ports: "5432:5432"` (or `-p`) for a
  database, Redis, an admin panel or a deploy dashboard is open to the
  internet even when the host firewall (UFW) blocks the port, because Docker
  routes published ports before those rules. Fix: do not publish internal
  services (use the compose network), or bind them to `127.0.0.1:` or a
  private VPN address. Whether the host is reachable from outside is an owner
  check.

## 10. Desktop and mobile

- Electron: `nodeIntegration: true`, `contextIsolation: false`,
  `webSecurity: false`; IPC handlers that take raw paths/commands or skip
  `event.senderFrame` checks; `shell.openExternal(userInput)`; remote content in
  a privileged window; windows loading remote content without `will-navigate` /
  `setWindowOpenHandler` guards; renderer HTML without CSP; auto-update feed
  over `http://` or unsigned (electron-updater `publish` URL, signing,
  notarization); unsupported Electron major.
- Mobile (Android, iOS, Flutter, React Native, Expo): see
  [09-MOBILE.md](09-MOBILE.md). Games: [08-GAMES.md](08-GAMES.md).

## 11. Requests, files and tokens from outside

Checks and fixes for five places where outside data reaches the server. The
bullets in §5, §8 and §9 point here.

### Fetching a URL the user chose (SSRF)

Look for `fetch`, `axios`, `got`, `requests`, `curl` or a headless browser whose
URL comes from a request, a database row a user can write, or a model's tool
call: link previews, import from URL, avatar by URL, PDF or screenshot of a
page, webhooks the customer registers.

These do not fix it:

- Comparing the URL text with `localhost` or `127.0.0.1`: `http://2852039166/`,
  `http://[::ffff:127.0.0.1]/` and a public domain with a private address pass.
- Resolving the name, checking the address, then calling `fetch`: the name is
  resolved again and can give another address (DNS rebinding).
- Checking only the first URL while redirects are followed.

Fix: if the destinations are known, an exact list of hosts. If any site is
allowed, check the address the connection will use, turn redirects off (or check
each hop the same way), and limit time and size. In Node:

```js
import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import net from 'node:net';

const blocked = new net.BlockList();
for (const [network, bits] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10],
  ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24],
  ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 4], ['240.0.0.0', 4]]) {
  blocked.addSubnet(network, bits, 'ipv4');
}
const publicV6 = new net.BlockList();
publicV6.addSubnet('2000::', 3, 'ipv6');
const tunnelV6 = new net.BlockList(); // 6to4 and Teredo carry an IPv4 address inside
tunnelV6.addSubnet('2002::', 16, 'ipv6');
tunnelV6.addSubnet('2001::', 32, 'ipv6');

const isPublic = (ip) => net.isIP(ip) === 4
  ? !blocked.check(ip, 'ipv4')
  : net.isIP(ip) === 6 && publicV6.check(ip, 'ipv6') && !tunnelV6.check(ip, 'ipv6');

// Node connects to the address this returns, so the one checked is the one used.
function safeLookup(host, options, done) {
  dns.lookup(host, { ...options, all: true }, (error, found) => {
    if (error) return done(error);
    if (!found.length || !found.every((a) => isPublic(a.address))) return done(new Error('blocked address'));
    if (options.all) return done(null, found);
    done(null, found[0].address, found[0].family);
  });
}

export function fetchPublic(text, { maxBytes = 5_000_000, timeoutMs = 5000 } = {}) {
  return new Promise((resolve, reject) => {
    const url = new URL(text);
    if (!['http:', 'https:'].includes(url.protocol)) throw new Error('blocked protocol');
    const host = url.hostname.replace(/^\[|\]$/g, '');
    // Node skips the lookup when the URL already has an address.
    if (net.isIP(host) && !isPublic(host)) throw new Error('blocked address');
    const request = (url.protocol === 'https:' ? https : http).get(url, {
      lookup: safeLookup, agent: false, signal: AbortSignal.timeout(timeoutMs),
    }, (response) => {
      // http.get does not follow redirects: a 3xx is an error here.
      if (response.statusCode !== 200) { response.destroy(); return reject(new Error('unexpected status')); }
      const chunks = []; let size = 0;
      response.on('data', (chunk) => {
        size += chunk.length;
        if (size > maxBytes) { response.destroy(); return reject(new Error('too large')); }
        chunks.push(chunk);
      });
      response.on('end', () => resolve(Buffer.concat(chunks)));
      response.on('error', reject);
    });
    request.on('error', reject);
  });
}
```

- Do not send the raw body or the error text back: errors show which internal
  ports answer.
- This check does not hold behind an outbound proxy (the proxy resolves the
  name) or in a headless browser (the page opens other addresses). There the
  block belongs in the network: outbound firewall rules. On AWS also require
  IMDSv2.
- Not a finding: a fixed host with user input only in the query string, or a
  fetch that runs in the user's own browser.

### Receiving webhooks

- **Raw body.** The signature covers the exact bytes. `express.json()` before
  the webhook route, or `JSON.stringify(req.body)` passed to the check, breaks
  it, and the usual "fix" is to remove the check. Next.js: `await request.text()`.
  Express: `express.raw({ type: 'application/json' })` on that route only.
- **The provider's library first** (`stripe.webhooks.constructEvent`). By hand:
  HMAC over the raw body, compared with `crypto.timingSafeEqual` (equal lengths
  first) or `hmac.compare_digest`, never `===`.
- **Old events.** Reject a signed timestamp outside the tolerance. Stripe's
  libraries use five minutes; a tolerance of `0` turns the check off.
- **One secret per environment.** If test and production share it, a test event
  releases a real order. A missing variable must refuse every event:
  `if (secret && !valid)` accepts them all when it is unset.
- **A fixed token in a header is not a signature.** Some gateways send only
  that (Asaas: `asaas-access-token`). Whoever learns it can forge any event, so
  read the charge from the provider's API before releasing anything.
- **Repeated and out of order.** In one transaction: insert the event ID under a
  unique key, then `update orders set status = 'paid' where id = $1 and status =
  'pending' and total_cents = $2 and currency = $3`. The status condition matters
  because two different events can describe the same payment.
- Not a finding: no CSRF token on a webhook with a verified signature.

### Receiving files

- The extension, the client's `Content-Type` and the first bytes can all be
  forged. They are a quick filter, not proof.
- **Images: decode and write a new file**, and keep only that one. It drops
  trailing data and, with sharp's defaults, the metadata (photo location).
  Limit pixels before decoding: sharp accepts about 268 million by default
  (`limitInputPixels`).
- **Limit** the request size and, for archives, the number of entries and the
  unpacked size (names with `../`: 10 §3).
- **Generate the stored name.** Keep the original only as text.
- **Serve from another domain that has no session cookie**, with
  `X-Content-Type-Options: nosniff`, `Content-Disposition: attachment` for
  anything that is not a re-written image, and
  `Content-Security-Policy: default-src 'none'; sandbox`. SVG can carry scripts:
  refuse it, convert it or serve it only as a download.
- Not a finding: an SVG shown only through `<img>` from a domain with no session
  (scripts do not run there), or uploads only their own author can open.

### CSP that stops injected scripts

A `script-src` with `'unsafe-inline'` and no nonce or hash, or with `https:` or
`*`, lets injected scripts run. A list of allowed CDNs is weak too: many host
files that run any code.

- Use a nonce (new and random in every response) or hashes:
  `script-src 'nonce-…' 'strict-dynamic'; object-src 'none'; base-uri 'none'`.
- A nonce written in a static file, in the build or in a page a CDN caches is
  the same for everyone. Send `Cache-Control: private` on pages with a nonce; for
  static pages use hashes.
- Middleware that adds the nonce to every `<script>` in the final HTML also
  approves the injected ones. Only the template may add it.
- Trusted Types stop the injection one step earlier, in the page's own code:
  next heading.
- Start with `Content-Security-Policy-Report-Only`, fix what it reports, then
  enforce. Left in report-only, it blocks nothing.
- A weak or missing CSP is hardening (low). It is not an XSS by itself, and a
  good one does not fix an XSS.

### Trusted Types: no plain strings in `innerHTML`

With `require-trusted-types-for 'script'` in the CSP, the browser throws a
`TypeError` when a plain string reaches `innerHTML`, `document.write`,
`iframe.srcdoc`, `eval` or a script's `src`. Only a value made by a named
policy passes, so the code to review shrinks to the policies. All major browsers
have it since February 2026; older ones ignore it, so sanitizing stays.

Worth it when the app renders HTML from users, Markdown or a model. Look for
`innerHTML`, `insertAdjacentHTML`, `dangerouslySetInnerHTML`, `v-html` and
`{@html}`. One policy, in one file:

```js
import DOMPurify from 'dompurify';

const policy = globalThis.trustedTypes?.createPolicy('app-html', {
  createHTML: (dirty) => DOMPurify.sanitize(dirty),
});
// Browsers without Trusted Types still get sanitized HTML.
export const safeHtml = (dirty) => policy ? policy.createHTML(dirty) : DOMPurify.sanitize(dirty);
```

```text
Content-Security-Policy: require-trusted-types-for 'script'; trusted-types app-html dompurify
```

- **List every policy name.** DOMPurify creates its own, `dompurify`; left out,
  `sanitize` returns empty HTML under enforcement. Frameworks and bundlers may
  create others: take the names from the reports.
- **Name the policies.** Without the `trusted-types` directive, or with `*`, any
  script on the page can create a policy that lets everything through.
- **Roll out** with both directives in `Content-Security-Policy-Report-Only` and a
  `report-to` address. Strings still work and each use is reported. Fix them, then
  enforce.

These do not fix it:

- A policy that returns its input unchanged (`createHTML: (s) => s`).
- A policy named `default`, which receives every plain string, left there for
  good. It is a step for old code, and only if it sanitizes.
- Trusted Types alone: `href="javascript:…"` built from input is not covered.
  Check the link's protocol, and keep the nonce above.

Not having Trusted Types is hardening (low), never an XSS by itself. Not a
finding: an app that puts no HTML strings in the page.

### Connecting the user's accounts (OAuth integrations)

For "connect your Google, Slack, GitHub". Login with a provider is in §9.

- **Scopes**: ask for what the feature uses, when the user turns it on. Look for
  full mailbox or drive access in a feature that only reads a calendar.
- **Callback**: `state` random, single-use and tied to the session that started
  the flow, plus PKCE. Without it, an attacker can attach their own account to
  the victim's profile. The tenant comes from that session, never from a query
  parameter.
- **Tokens**: refresh tokens stay on the server, encrypted with a key kept
  outside the database, and never appear in logs, API responses or client props.
  Supabase: a `connections` table that users can `select` under RLS still
  hands the token to the browser.
- **Use**: each job loads the connection by tenant **and** ID. An ID from the
  request alone is IDOR on someone else's account.
- **End**: disconnecting, deleting the account or removing a member revokes the
  token at the provider and deletes it. Deleting only the row leaves it valid.
- Not a finding: a public `client_id`, or a mobile or single-page app with PKCE
  and no client secret.

## 12. Slow connections and HTTP/2 floods

These take a server down with little traffic, and a rate limit in the app does
not see them: the request never finishes, so no route runs.

**First, who receives the connection?** On Vercel, Netlify, Cloudflare Pages or
behind a CDN, the provider does: not a finding. Read on for a server you run
(VPS, container, Kubernetes ingress), or an origin that also answers on its own
IP. Cloudflare's HTTP DDoS protection is in every plan, including the free one,
but only for traffic that goes through it: the origin's firewall must accept only
the CDN.

**Slow requests (slowloris).** The client opens many connections and sends each
header or body a few bytes at a time. What to look for:

- **Node**: the defaults are good (`headersTimeout` 60 s, `requestTimeout` 5 min).
  The finding is code that sets either to `0`, usually to "fix" a slow upload.
- **Go**: `http.ListenAndServe` and an `http.Server` without
  `ReadHeaderTimeout` wait forever. Set it, plus `IdleTimeout`.
- **Python**: gunicorn's default `sync` workers serve one connection each.
  Put nginx in front, which reads the whole request first.
- **nginx**: `client_header_timeout` and `client_body_timeout` are 60 s by
  default. The body one counts between two reads, not the whole upload, so it does
  not stop a steady trickle: limit connections per address too.

```nginx
# http { }
limit_conn_zone $binary_remote_addr zone=per_ip:10m;
# server { }
client_header_timeout 10s;
client_body_timeout 10s;
limit_conn per_ip 50;
```

With HTTP/2, `limit_conn` counts each concurrent request as one connection, and a
whole office can share one address: start with `limit_conn_dry_run on` and read the
log. Behind a CDN or load balancer, restore the client's real address first
(`real_ip_header`, and `set_real_ip_from` with the provider's ranges only), or every visitor shares one
limit.

**HTTP/2 floods.** These are flaws in the server software. The fix is the version,
not a setting:

| Flaw | What happens |
|---|---|
| Rapid Reset, CVE-2023-44487 | requests opened and canceled at once; canceled ones leave the concurrent count, so that limit alone does not stop it. Exploited since 2023 |
| CONTINUATION flood, VU#421644 (2024) | headers that never end use up memory or CPU. One CVE per product: Node, Go, Apache, Envoy and others |
| CVE-2026-49975 | Apache HTTP Server 2.4.17 to 2.4.67: requests that allocate too much memory. Fixed in 2.4.68 |

- List what speaks HTTP/2 to the internet: proxy, ingress, base image, language
  runtime. Compare the **running** version (`nginx -v`, `httpd -v`, `node -v` in the
  container) with the vendor's advisory. Linux distributions fix old version
  numbers in place, so check the package's changelog before calling it affected.
- No fix available yet: turn HTTP/2 off on that server (browsers go back to
  HTTP/1.1) or put a CDN in front.
- Order of the updates: 05 §2.

**Severity** (`config`): medium when an affected version receives connections from
the internet; low for missing timeouts. An outage exposes no data. What the repo
does not show (firewall, running version) is an owner check.

**Never** run a flood or slowloris tool, not even "to confirm": version and
configuration settle it, and load against a host can take down other customers.
