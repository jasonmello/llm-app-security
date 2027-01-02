# 10 — Backends in any language, GraphQL, WebSocket, gRPC, queues

Load this when the server is not only JS/TS or Flask/FastAPI, or when it uses
GraphQL, WebSocket, gRPC or a queue. It adds to 02, it does not replace it.
IDOR (02 §3), SQL, shell and path basics (02 §5), CORS and rate limits (02 §8),
sessions, webhooks and business logic (02 §9) apply to every language and are
not repeated here.

## 1. Map routes and the login check first

For each framework, find where routes are declared, then where the login is
checked **by default**. List every route with its rule; a route with none is
the first thing to read. Order matters: a check registered after the routes,
or a broad "allow" before a narrow "deny", protects nothing.

```bash
# Go
grep -rnE '\.(HandleFunc|Handle|GET|POST|PUT|PATCH|DELETE|Get|Post|Put|Patch|Delete|Group|Use)\(' --include='*.go' .
# PHP: Laravel, Symfony, plain
grep -rnE "Route::|->middleware\(|withoutMiddleware|#\[(Route|IsGranted)|\\\$_(GET|POST|REQUEST|COOKIE|FILES)" --include='*.php' . | grep -v '/vendor/'
# Java, Kotlin (Spring, JAX-RS, Ktor)
grep -rnE '@(Request|Get|Post|Put|Patch|Delete)Mapping|@Path|permitAll|anyRequest|@PreAuthorize|@Secured|authenticate\(|csrf' --include='*.java' --include='*.kt' .
# C# (ASP.NET)
grep -rnE '\[(Authorize|AllowAnonymous|Http(Get|Post|Put|Patch|Delete)|Route)|Map(Get|Post|Put|Patch|Delete|Group|Controllers)|RequireAuthorization|FallbackPolicy|UseAuth' --include='*.cs' .
# Python (Django, DRF)
grep -rnE 'path\(|csrf_exempt|login_required|LoginRequiredMixin|permission_classes|DEFAULT_PERMISSION_CLASSES|AllowAny' --include='*.py' . | grep -v venv
# Ruby (Rails)
grep -rnE 'before_action|skip_before_action|authenticate_|permit!|params\[|resources? :|skip_forgery_protection' --include='*.rb' . ; grep -nE 'get|post|resources|mount' config/routes.rb
# Rust (axum, actix-web, rocket)
grep -rnE '\.route\(|\.nest\(|route_layer|#\[(get|post|put|patch|delete)\(|\.layer\(|\.wrap\(' --include='*.rs' .
```

## 2. What goes wrong per framework

**Go**
- `r.Use(auth)` applied to one group while a sibling group or a route on the
  root router stays outside.
- After `http.Error(w, …, 401)` without `return`, the handler keeps running.
- `fmt.Sprintf` building SQL; placeholders (`$1`, `?`) are the fix.
- `text/template` producing HTML: use `html/template`. `template.HTML(input)`
  turns escaping off.
- User-supplied names in `filepath.Join`: use `os.OpenInRoot` / `os.Root`
  (Go 1.24+) or `filepath.IsLocal`.
- `net/http/pprof` imported on the public port; `http.ListenAndServe` without
  timeouts (low, 02 §12). `InsecureSkipVerify: true`.
- Maps written by several requests without a lock, or two goroutines writing to
  the same gorilla/websocket connection (it allows one writer): one client can
  crash the process (medium if remote, category `config`).

**PHP (Laravel, Symfony, plain)**
- Mass assignment: `$guarded = []` or `forceFill` together with
  `$request->all()`. Neither alone is a finding: the pair is. Fix:
  `$request->validated()` and a short `$fillable`.
- `DB::raw`, `whereRaw`, `orderByRaw` with input joined into the string.
- Blade `{!! $x !!}`; plain `echo $_GET[...]`.
- `APP_DEBUG=true` in production (shows environment values); `.env` reachable
  because the web root is not `public/`; `APP_KEY` committed (it signs and
  encrypts cookies: critical when real).
- `unserialize()` on input; `include`/`require` with input; `==` comparing
  tokens or hashes (use `hash_equals`).
- Uploads stored under the web root with their original extension: a `.php`
  upload is remote code execution.
- Route model binding loads the record but does not check the owner: look for
  a Policy, `authorize()` or a scoped query.

**Java, Kotlin (Spring)**
- `permitAll()` on broad patterns; `anyRequest().permitAll()`; a missing
  `anyRequest().authenticated()` or `denyAll()` at the end; controllers under a
  path no rule matches. `@PreAuthorize` has no effect without
  `@EnableMethodSecurity`.
- `csrf().disable()` with cookie login is a finding; with Bearer tokens only,
  it is not.
- Actuator: `management.endpoints.web.exposure.include=*` reachable without
  login. Critical when it gives secrets: `heapdump` open (`heapdump.access`
  set, or an older version: 3.5+ closes it by default) or `env` with
  `show-values` other than `never`. Otherwise medium: it still shows routes and
  settings. Only `/health` is exposed over HTTP by default.
- `formLogin` has no attempt limit of its own.
- Entities bound straight from the request (`@RequestBody User`): mass
  assignment. Use a DTO.
- `createQuery("… " + input)`, `Statement` with joined text; `ObjectInputStream`
  on input; Jackson default typing (`activateDefaultTyping`) with a permissive
  validator; SpEL built from input; H2 console on in production.

**C# (ASP.NET Core)**
- Endpoints are open unless marked: without a `FallbackPolicy`, each controller
  or `Map*` needs `[Authorize]` / `RequireAuthorization()`. `[AllowAnonymous]`
  on a controller beats `[Authorize]` on its actions.
- `UseAuthorization()` missing or placed before `UseAuthentication()`.
- `FromSqlRaw($"…{input}")` is injection; `FromSqlInterpolated` and `FromSql`
  with an interpolated string are parameterized (not a finding).
- Binding entities directly (over-posting); `Html.Raw(input)`;
  `UseDeveloperExceptionPage` outside development.
- `BinaryFormatter`, `TypeNameHandling` other than `None` on input.

**Python (Django)**
- `DEBUG = True`, `ALLOWED_HOSTS = ['*']`, `SECRET_KEY` in the repository
  (critical when real and used in production: it signs sessions and reset
  links).
- DRF: no `DEFAULT_PERMISSION_CLASSES` means everything is open (`AllowAny`).
- `@csrf_exempt` on a view that relies on the session cookie. On a webhook with
  a verified signature it is correct.
- `.raw()`, `.extra()`, `cursor.execute(f"…")`; `mark_safe`, `|safe` on input.
- `ModelForm` / serializer with `fields = "__all__"` exposing or accepting
  `is_staff`, `owner`. `get_object_or_404(Order, pk=pk)` without the owner.
- Uploaded media served from the same origin; `/admin/` open with a weak
  password (owner check).

**Ruby (Rails)**
- `params.permit!` or `permit(:role, :admin)`; `Model.find(params[:id])`
  instead of `current_user.orders.find(params[:id])`.
- `where("name = '#{params[:q]}'")`, `order(params[:sort])`; `.html_safe` and
  `raw` on input; `send`, `constantize`, `Marshal.load`, `YAML.unsafe_load`
  with input; `render inline:` with input.
- `skip_before_action :authenticate_user!` broader than intended;
  `skip_forgery_protection` with cookie login; `master.key` committed
  (critical); Sidekiq or other dashboards mounted without login.

**Rust (axum, actix-web, rocket)**
- axum: `.route_layer()` / `.layer()` covers only routes added **before** it.
- `format!` building SQL for `sqlx::query`; `query!` and `.bind()` are safe.
- `unwrap()` or indexing on input: a panic ends that request, or the process
  with `panic = "abort"` (medium if remote). `unsafe` blocks that use a length
  or index from input: read each one.

**C, C++ servers and parsers**
- Lengths from the network used in `memcpy`, `malloc(n * size)`, `strcpy`,
  `sprintf` or array indexes without a check. Critical when reachable without
  login. Recommend sanitizers and fuzzing in CI; mark what you could not
  confirm by reading as `needs_validation`.

## 3. Injection beyond SQL and shell (`injection`)

- **Server-side template injection**: input used as the **template**, not as a
  value: `render_template_string(input)`, `Template(input)` (Jinja),
  `ERB.new(input)`, Twig `createTemplate`, Freemarker, Velocity, Handlebars
  `compile(input)`. Usually code execution: critical. Input passed as a
  variable to a fixed template is fine.
- **XXE**: XML from users (SVG, DOCX, SAML, RSS, SOAP) parsed with external
  entities on. Java parsers need `disallow-doctype-decl` set to true; Python
  uses `defusedxml` for untrusted XML; PHP must not pass `LIBXML_NOENT` or
  `LIBXML_DTDLOAD`; libxml2 the same with `XML_PARSE_NOENT` and
  `XML_PARSE_DTDLOAD`; .NET Framework before 4.5.2 is unsafe by default,
  modern .NET is not.
- **Unsafe deserialization** by language: Java `ObjectInputStream`, PHP
  `unserialize`, Ruby `Marshal`, .NET `BinaryFormatter`, Python `pickle`
  (02 §5). Signing the data only helps while the key is secret.
- **Prototype pollution** (JS): recursive merge or `obj[a][b] = c` with keys
  from input, reaching `__proto__` or `constructor`. Fix: `Map`, a null
  prototype object, or a schema that rejects unknown keys. Rate by what the
  polluted property changes; with no such effect it is low.
- **ReDoS**: nested or overlapping repetition (`(a+)+$`, `(.*,)*`) on input of
  unlimited length, in a backtracking engine (JS, Java, Python, Ruby, PHP,
  .NET). Go and Rust's `regex` are not affected. Fix: limit the length first,
  simplify, or set a timeout. Medium when reachable without login.
- **LDAP, XPath, header and log injection**: input joined into a filter or
  header. CR/LF in a mail header sends mail to others.
- **Archives**: entries with `../` or links written outside the folder; no
  limit on unpacked size.

## 4. GraphQL

- Authorization lives in **each resolver** (or the layer below it), not in the
  route. Check nested paths: `order(id).customer.email` can skip the rule that
  protects `customer(id)`. `node(id)` and mutations count too.
- Cost: limit depth, aliases, batch size and page size, plus a cost or rate
  limit. A login mutation repeated with 1,000 aliases in one request passes a
  per-request rate limit: count attempts, not requests.
- Introspection open in production is low at most, and only for a private API:
  hiding the schema is not access control.
- Errors carry stack traces or SQL. Mutations over GET, or accepted as a plain
  form post with cookie login, are CSRF.
- Subscriptions follow §5.

## 5. WebSocket, SSE, Socket.IO

- **Origin**: with cookie login, the handshake must compare `Origin` with an
  exact allowlist, or any site opens a logged-in socket. `cors: { origin: "*" }`
  in Socket.IO and `CheckOrigin: return true` in Go's gorilla are the usual
  forms. With a token sent in the first message, it is not a finding. A session
  cookie with `SameSite=Lax` or `Strict` also stops most of it: read where the
  cookie is created, or make it an owner check when that code is elsewhere.
- **Each message** is a request: check permission for the room, document or
  channel in every handler, not only at connection. `join(roomId)` with an ID
  from the client is IDOR.
- Connections stay open after logout, ban or role change: close them or check
  again on a timer.
- Limits on message size, rate and connections per user. Tokens in the URL end
  up in logs: prefer a header, a cookie or a single-use ticket.
- Broadcasting whole objects sends fields the others should not see.

## 6. gRPC and service-to-service calls

- Authentication in an interceptor for unary **and** streaming calls; many
  projects cover only the first.
- "Internal" services reachable from outside, or trusting a header such as
  `X-User-Id` that the gateway does not strip from outside requests.
- `insecure` credentials across networks; reflection on in production (low).
- Old API versions and forgotten hosts still running (owner check).
- Answers from third-party APIs are input too: validate them, set timeouts, do
  not follow redirects blindly.

## 7. Queues, jobs and scheduled tasks

- Who can publish? A broker without a password, or a public endpoint that
  enqueues any job name or arguments, hands over the worker.
- Workers check owner and permission again: the message says who asked, not
  that they may.
- Job payloads use JSON, not `pickle` or native objects.
- Jobs that move money or send messages are idempotent, with a retry limit.
- Task dashboards (Horizon, Sidekiq, Flower, Hangfire) need login.

## 8. Logs that help when something happens

Look for these; when missing, recommend them (not a finding on its own):

- Logged with time, user, IP and result: failed and successful login, password
  or MFA change, permission change, denied access, admin action, payment,
  data export. An alert for many failures.
- Never logged: passwords, tokens, session cookies, card numbers, full bodies
  of login or payment requests. Logging them **is** a finding
  (`data-exposure`): medium, high when many people read the logs.
- Line breaks from input removed before writing. Logs kept where the
  application cannot erase them.

**Not findings by themselves**: a framework version string, `csrf().disable()`
on a token-only API, raw SQL with bound parameters, `permitAll` on login,
health and public pages, `@csrf_exempt` on a signed webhook, introspection on a
public API.
