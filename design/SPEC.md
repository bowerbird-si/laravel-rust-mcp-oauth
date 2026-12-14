# laravel-rust-mcp-oauth: specification

The authority on what laravel-rust-mcp-oauth does. Change it in the same pull request as the behaviour.

## Purpose

MCP clients (Claude, ChatGPT, Cursor, VS Code, Codex, Gemini CLI, MCP Inspector) sign in to a remote MCP
server with OAuth 2.1. This crate gives a Laravel for Rust application the authorization server and the
route middleware for that:

- discovery metadata (RFC 9728, RFC 8414);
- client registration with Client ID Metadata Documents (CIMD) and dynamic registration (DCR, RFC 7591);
- the authorization endpoint with an approval page that uses the application's own sign-in;
- the token endpoint with PKCE S256, refresh-token rotation and replay detection;
- revocation (RFC 7009), resource indicators (RFC 8707) and the `iss` parameter (RFC 9207);
- `McpAuthenticate`, middleware that protects an MCP route and answers with the challenge clients
  discover the server from;
- a connections API, events, commands and test helpers.

It is for applications that serve an MCP endpoint and want people to connect it to their AI assistant
with a sign-in and an approval click, instead of pasting an API key.

It protects any route handler, including routes serving `rmcp`. The middleware is designed for
[Laravel's first-party MCP server](https://github.com/laravel/rust-framework/pull/321), which is
unreleased, and compatibility is still unverified.

## Public API

### Install

```rust
use laravel_rust_mcp_oauth::McpOAuthServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(McpOAuthServiceProvider::<model::Users<User>>::new());
    })
    .with_auth(|auth, _| {
        auth.session::<model::Users<User>>(); // the approval page uses the app's normal sign-in
    })
```

`laravel migrate` creates the tables (see Storage). The provider registers the routes, views, migrations,
commands and a daily prune schedule. `P` is the application's user provider, as for the session guard.

The provider takes hooks, all optional:

```rust
McpOAuthServiceProvider::<model::Users<User>>::new()
    .can_approve(|user: User| async move { Ok(user.email_verified_at.is_some()) }) // who may approve
    .can_use(|user: User| async move { Ok(!user.suspended) })                     // checked on every MCP request
    .register_url("/register")                 // where a guest on the approval page creates an account
    .on_grant(|grant: laravel_rust_mcp_oauth::store::Grant| async move { Ok(()) })                            // after an approval
    .known_client(KnownClient::cimd("https://example.com/oauth/client.json", "Example")
        .redirect("https://example.com/callback"))
    .user_display(|user: &User| UserDisplay { name: user.name.clone(), email: user.email.clone() }) // the framework's Authenticatable has only an ID
    .scope_label("mcp", "Read your projects")  // the approval page's wording per scope
    .protect_name("Example Corp")              // more names an unreviewed app may not imitate
```

### Protect the MCP route

```rust
use laravel_rust_mcp_oauth::McpAuthenticate;

// With Laravel's first-party MCP (when a framework release includes it):
servers
    .web("/mcp", app_server)
    .middleware(McpAuthenticate::<User>::new()
        .allow_guest_methods(["server/discover"])
        .require_scopes(["mcp"]));

// With any handler:
route.middleware(McpAuthenticate::<User>::new()).group(|route| {
    route.any("/mcp", mcp_endpoint);
});
```

`McpAuthenticate<U>`:

1. answers `OPTIONS` with 204 and `Allow: GET, POST, DELETE, OPTIONS`. For an allowed `Origin` it
   echoes the origin and returns the same methods, the allowed request headers (`authorization`,
   `content-type`, `mcp-protocol-version`, `mcp-session-id`, `last-event-id`), and a 600-second
   preflight cache lifetime;
2. refuses (403) a request whose `Origin` header is present and isn't `APP_URL`'s origin or one of
   `allowed_origins(..)`, against DNS rebinding; requests without `Origin` (native clients) pass;
3. loads the body within the framework's body limit. A guest method runs only for a `POST` with
   `Content-Type: application/json` (parameters allowed) and one JSON-RPC 2.0 message with a listed
   method. The route still receives the original bytes;
4. otherwise extracts a bounded, nonempty bearer from a single `Authorization` field. OAuth tokens
   are hashed and checked against the grant on the **writer** connection. If the application opted
   in to personal access tokens, a matching prefix goes only to its resolver after strict raw
   header validation;
5. refuses an expired or revoked token, a revoked grant, a token for another resource, a user the
   `can_use` hook refuses, and a token without the required scopes;
6. puts the `McpGrant` and the checked user in the request extensions, records `last_used_at` at most
   every five minutes for OAuth tokens, and runs the route.

It checks scopes **before** the MCP server runs, because an MCP server turns errors inside a tool into
tool results, and the HTTP 403 challenge would be lost.

Answers:

| Case | Status | `WWW-Authenticate` |
| --- | --- | --- |
| No token | 401 | `Bearer resource_metadata="<url>", scope="<scopes>"` |
| Invalid, expired or revoked token | 401 | the same, plus `error="invalid_token", error_description="…"` |
| Token without a required scope | 403 | `Bearer error="insufficient_scope", scope="<missing>", resource_metadata="<url>"` |
| The token store or personal access token verifier is unavailable | 503 | none; `Retry-After: 5` |

Every answer carries `Cache-Control: no-store` and a JSON body
`{"error": "...", "error_description": "..."}`. A 401 without a token has no `error` attribute in the
header (RFC 6750 §3.1). The 401 challenge advertises the route's required scopes when set. Otherwise,
it advertises only the default scope, the first configured scope. It appends `offline_access` and lists
each scope once. Quoted strings in the header are escaped.

### Personal access tokens

`McpOAuthServiceProvider::personal_access_tokens` takes an ASCII prefix and an async resolver.
At boot, neither prefix may start with the other. Both `McpAuthenticate` and `McpTokens`
route matching credentials to the resolver without querying the OAuth store. Both require a
case-insensitive `Bearer` scheme, exactly one ASCII space, and an RFC 6750 `b64token` in the
raw field. The callback
receives a redacting `Secret` and returns a user, non-secret record ID and scopes in
`PersonalAccessToken<U>`. A miss rejects the credential and an error becomes a generic
503. The usual `can_use` hook runs after the resolver. The application owns the lifecycle
of these credentials.

The middleware validates and enforces the resolved scopes before inserting `McpGrant` and
`McpUser<U>`. Personal access grants expose their record ID and empty OAuth client fields.
`McpGrant::is_personal_access_token` identifies the grant source.

### Use the grant

```rust
// In a first-party MCP tool (custom extractors are marked #[extract]):
#[mcp::tool(read_only)]
pub async fn list_projects(#[extract] user: McpUser<User>, #[extract] grant: McpGrant) -> laravel::Result<Vec<Project>> {
    // grant.id(), grant.client_id(), grant.client_family(), grant.scopes(), grant.can("mcp:write")
}

// A tool shown only to grants with a scope:
#[mcp::tool(when = can_write)]
pub async fn save_project(#[extract] user: McpUser<User>, name: String) -> laravel::Result<String> { /* ... */ }

async fn can_write(grant: McpGrant) -> laravel::Result<bool> {
    Ok(grant.can("mcp:write"))
}
```

- `McpGrant` is an extractor that reads the grant `McpAuthenticate` stored. On a route without
  `McpAuthenticate` it fails with a 500 and a message naming the middleware.
- The user row comes from the application's user provider. An application with read replicas should
  read suspension state in `can_use` from the writer, so a suspension takes effect at once.
- `McpGrant::client_family()` is an analytics label from a known CIMD client ID or the selected known
  callback. Without either, the family is `other`. Use the grant ID or account for enforcement such
  as rate limits.
- `McpUser<U>` is the user `McpAuthenticate` already checked, taken from the request extensions. It does
  no second read.
- `when` only hides a tool: a client that calls a hidden tool gets JSON-RPC `-32602`, not an HTTP 403.
  When a scope must produce the 403 challenge (so the client can ask for more), put it in
  `require_scopes` on the route.
- `McpTokens<U>` is a `RequestGuard` over the same grant, for `Authenticate::via::<McpTokens<User>>()` on
  routes that have no guest methods.
- Once a framework release lets packages set the request user (laravel/rust-framework#340), `McpAuthenticate`
  also sets it, so `Auth<User>` works in tools. Until then, use `McpUser<U>`.

### Connections, revocation and pruning

```rust
let connections = McpOAuth::connections(&user).await?; // Vec<Connection>: id, app name, family, scopes, verified, created_at, last_used_at, revoked_at
McpOAuth::revoke(&grant_id, &user).await?;              // only the user's own grant; Ok(false) when not found
McpOAuth::revoke_all(&user).await?;                     // on suspension, password change or account deletion
```

Commands:

- `mcp-oauth:prune` runs daily. It removes expired codes and pending requests, tokens 30 days after
  expiry, and revoked grants after `retention_days`. It removes unused DCR clients after 30 days and
  unused CIMD registrations and invalidation markers once their metadata is older than
  `metadata_cache_hours + metadata_max_stale_hours`. An active or retained revoked grant or an unexpired
  pending approval keeps its client row. Pruning rechecks both under the client lock before deleting.
- `mcp-oauth:clients`: a table of clients: ID, name, family, registration method, grants, last used.

### Events

`GrantCreated`, `GrantRevoked { reason }` (`User`, `Replay`, `Prune`, `Application`) and
`RefreshTokenReplayed`. Framework events, so applications listen with `#[listener]`. Payloads carry IDs,
never tokens or hashes.

### Testing helpers

```rust
#[laravel::test]
async fn expired_tokens_are_refused(app: Application) -> laravel::Result<()> {
    let user = User::factory().create().await?;
    let token = McpOAuth::testing().token_for(&user).await?; // a real client, grant, access and refresh token
    app.post("/mcp").json(tools_list()).token(&token.access).await.assert_ok();
    app.travel(61.minutes());
    app.post("/mcp").json(tools_list()).token(&token.access).await.assert_status(401);
    Ok(())
}
```

`McpOAuth::testing()` also gives `client(..)` (a CIMD or DCR client), `pending(..)` (a pending approval),
`fake_metadata(url, document)` (CIMD without the network) and `assert_revoked(grant_id)`.

## Endpoints

| Route | Group | Notes |
| --- | --- | --- |
| `GET /.well-known/oauth-protected-resource` and `…/oauth-protected-resource{resource_path}` | no group | RFC 9728; `Cache-Control: public, max-age=300`; CORS `*` |
| `GET /.well-known/oauth-authorization-server` | no group | RFC 8414; same caching and CORS |
| `POST /oauth/register` | no group | Only when DCR is on |
| `GET /oauth/authorize` | `web` | Validates the request, stores a pending approval, redirects to it |
| `GET`, `POST /oauth/authorize/{pending}` | `web` | The approval page and the decision |
| `POST /oauth/token` | no group | `authorization_code` and `refresh_token` |
| `POST /oauth/revoke` | no group | RFC 7009. Requires `client_id` and `token` and uses a per-address rate limit |

"No group" means `routing().routes(..)`: no `/api` prefix, no session, no CSRF. The `/oauth` prefix is
configurable. Every advertised URL is built from `APP_URL` and config, never from the request's `Host` or
`X-Forwarded-*` headers.

Protected-resource metadata:

```json
{
  "resource": "https://app.example/mcp",
  "authorization_servers": ["https://app.example"],
  "scopes_supported": ["mcp", "offline_access"],
  "bearer_methods_supported": ["header"]
}
```

Authorization-server metadata:

```json
{
  "issuer": "https://app.example",
  "authorization_endpoint": "https://app.example/oauth/authorize",
  "token_endpoint": "https://app.example/oauth/token",
  "registration_endpoint": "https://app.example/oauth/register",
  "revocation_endpoint": "https://app.example/oauth/revoke",
  "response_types_supported": ["code"],
  "grant_types_supported": ["authorization_code", "refresh_token"],
  "code_challenge_methods_supported": ["S256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "client_id_metadata_document_supported": true,
  "authorization_response_iss_parameter_supported": true,
  "scopes_supported": ["mcp", "offline_access"]
}
```

`issuer` has no trailing slash. `registration_endpoint` is absent when DCR is off.

### Clients

- **CIMD.** A `client_id` that is an HTTPS URL with a path is a metadata document. The document's
  `client_id` must equal the URL. It is fetched by the rules in Behaviour at the edges and cached for
  `metadata_cache_hours`. After a transient failure (timeout, connection error, 5xx), a cached copy
  with callbacks can stand in if it is younger than `metadata_max_stale_hours` when the fallback is
  chosen. A 4xx answer, an invalid document or the removal of a previously registered callback writes
  an invalidation marker, even on a first fetch. The marker has an empty `redirect_uris` array and a
  new `metadata_fetched_at` value. Client resolution refuses the marker and retries the fetch when
  `metadata_cache_hours` elapses. Invalidation takes precedence over concurrent successful fetches,
  including when it finishes last. A successful fetch inserts only if the row is still absent, or
  updates only if `metadata_fetched_at` still matches the value observed before the fetch. On conflict,
  the transaction keeps the callbacks that appear in both the current row and the fetched document,
  comparing strings exactly and keeping the stored order. It retains the other metadata and advances
  `metadata_fetched_at`. An empty intersection becomes an invalidation marker. An existing marker
  remains unchanged on conflict. A later refresh with no conflict can register new callbacks.
  A 15-second cache lock deduplicates refreshes when the store supports exclusion. When the lock is
  held, a contender uses a usable writer row within the stale limit or shows a `temporarily_unavailable`
  problem page. With the `discard` store, every request that needs a refresh fetches the document.
  The database enforces write ordering regardless of the cache store or lease duration.
- **DCR.** `POST /oauth/register` with JSON. Accepted: `client_name`, `redirect_uris` (an array, 1 to 10),
  `grant_types` (only `authorization_code` and `refresh_token`), `response_types` (only `code`),
  `token_endpoint_auth_method` (any value is answered as `none`), `client_uri`, `logo_uri`, `scope`,
  `application_type`. The answer is `201` with the registered metadata, `client_id` with the configured
  prefix, and `token_endpoint_auth_method: "none"`.
- **Redirect URIs.** HTTPS, loopback (`127.0.0.1`, `[::1]` or `localhost`, any port) or a private-use
  scheme (`cursor://…`). Refused: `javascript:`, `data:`, `file:`, `http:` other than loopback, fragments,
  userinfo, backslashes, non-printable characters, a non-numeric port, and a query carrying `code`,
  `state`, `iss` or `error`. Matching is exact, except that a loopback URI matches on any port.
- **Known clients.** A built-in list identifies Claude, Claude Code, ChatGPT, Codex, Cursor, VS Code,
  Gemini CLI and MCP Inspector by CIMD URL or redirect URI. The app can add more with `known_client`.

### Authorize

`GET /oauth/authorize` requires `response_type=code`, `client_id`, `redirect_uri`, `code_challenge`,
`code_challenge_method=S256` and optional `state`, `scope` and `resource`.

- Until the client and redirect URI are trusted, errors show the problem page and never redirect.
- After that, errors redirect to `redirect_uri` with `error`, `error_description`, `state` and `iss`.
- `resource`, when sent, must equal the configured resource (RFC 8707). Otherwise `invalid_target`.
- An omitted or empty `scope` grants the default scope and `offline_access`.
- In an explicit list, unknown scopes are dropped and `offline_access` is granted only when requested.
  If no recognized scope remains, use the first configured scope other than `offline_access`. If there
  is no such scope, return `invalid_scope`.
- The rate limit per address is checked before any metadata document is fetched.

The pending approval is stored and the browser is redirected to `/oauth/authorize/{pending}`. Its ID is a
random 128-bit value, not a database ID.

### The approval page

The view `mcp-oauth::approve` gets plain data:

```rust
pub struct ApprovalView {
    pub service_name: String,     // the application name from APP_NAME
    pub app: AppDisplay,           // name, verdict (Verified | LocalProgram | Unreviewed | Lookalike), host, local
    pub user: Option<UserDisplay>, // name and email of the signed-in person, or None for a guest
    pub available: bool,           // can_approve's answer
    pub scopes: Vec<ScopeLine>,    // each scope with the app's wording from config
    pub sign_in_url: String,
    pub register_url: String,
    pub decide_url: String,        // POST decision=approve|deny|switch
    pub csrf_token: String,
}
```

- The app is named by its CIMD host or by the host of the **selected** redirect URI, never by its
  self-asserted name alone.
- **Verified** requires a selected HTTPS callback from a known client's CIMD document or a known
  callback. The client family used for analytics is independent of this verdict.
- **LocalProgram** means a known client registration uses a loopback or private-use callback. The page
  asks “Connect a program on this computer to {service}?” and says “It says it is {claims}. Only continue
  if you just started it yourself.” The view puts the known client's name in `app.claimed_name`.
- **Lookalike** means an unreviewed app's name matches a known client or a protected name ("Anthropic",
  "OpenAI", and the app's own list). The page tells the person to cancel. After NFKC and a
  confusables fold, adjacent whole words match if joining them without separators yields the protected
  name folded the same way. For example, “Open AI Helper” matches “OpenAI.”
- The page sends `Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`,
  `Cache-Control: private, no-store` and `Referrer-Policy: same-origin`.
- `decision=approve` consumes the pending approval atomically, creates or reuses the grant for the same
  user, client and exact scope set, regardless of scope order. A different scope set creates a separate
  grant. The decision transaction checks that the selected callback is still registered before
  issuing a code or redirecting a denial. If it has been removed the browser shows the problem page.
  The approval redirect carries `code`, `state` and `iss` with `Referrer-Policy: no-referrer` and
  `Cache-Control: private, no-store`. Every callback redirect marks its `Location` header sensitive
  for debug output.
- `deny` redirects with `error=access_denied`. `switch` signs the person out and returns to the page.
- A guest's "Log in" link is `GET /oauth/authorize/{pending}/continue`, a route behind the framework's
  `Authenticate` middleware. The middleware stores the page as the intended URL and sends the guest to the
  app's login page, and a login that ends with `Redirect::intended` brings them back. The "Create an
  account" link goes to `register_url`. Once a framework release has `Redirect::guest`
  (laravel/rust-framework#696), the register link stores the intended URL too.
- Approvals are limited per account.

Without `user_display`, the page says "Your account". The crate ships the view and a problem page in
MiniJinja, so it enables the framework's `minijinja` feature (on by default in the framework). Applications override them in
`resources/views/vendor/mcp-oauth/`, in any engine registered with the framework's views.

### Token

`POST /oauth/token`, form-encoded, `client_id` required.

- `authorization_code`: `code`, `redirect_uri`, `code_verifier`, optional `resource`. The code is claimed
  first; any failure after that (expired, wrong redirect URI, wrong verifier, wrong resource, revoked
  grant) leaves it spent, and the client starts a new authorization. Verifiers are 43 to 128 characters of
  the RFC 7636 alphabet. A challenge is exactly 43 base64url characters. The code and grant must agree
  on the scope set, and the token carries exactly the approved scopes. If the code's callback is no
  longer registered, the code is spent and the exchange returns `invalid_grant`.
- `refresh_token`: `refresh_token`, optional `resource` and `scope`. Omit `scope` or send the exact
  approved set in any order. An empty `scope` is treated as omitted (RFC 6749 §3.2). Wider and
  narrower sets return `invalid_scope`. For a narrower set the description explains that the server
  issues the grant's full scopes. A `resource` other than the configured one is `invalid_target`.
- Answer: `{"access_token", "token_type": "Bearer", "expires_in", "refresh_token", "scope"}` with
  `Cache-Control: no-store`. The server includes `refresh_token` only when the grant includes
  `offline_access`. Omitted or empty authorization scopes include it by default.

Refresh rotation, per refresh token: `active` → used → `rotated` → after the grace window → `spent`.

- A rotated token presented again **inside** the grace window, whose successor is unused, revokes that
  successor and returns a fresh pair. This lets a client retry a refresh whose answer it lost.
- Other reuse of a token that has yet to expire revokes the whole grant, emits `RefreshTokenReplayed`
  and answers `invalid_grant`. The revocation commits although the answer is an error.
- A token expires at its expiry timestamp. An expired refresh token is rejected before replay
  detection, even if it has a successor and would otherwise qualify for the retry window.
- A code used twice revokes every token issued from it.

`POST /oauth/revoke` requires form fields `client_id` and `token`. Missing fields and an empty or
whitespace-only `client_id` return `400 invalid_request`. A live access or refresh token issued to that
client revokes the token's **whole grant** and returns `200 {}`. Unknown, expired and revoked tokens,
and tokens issued to a different client, also return `200 {}` and leave the grant unchanged. This
endpoint uses its own per-address `tokens_per_minute` limit and responds with `429` and `Retry-After`
when the limit is reached.

## Configuration

`McpOAuthConfig`, a framework config section:

| Option | Env | Default | What it sets |
| --- | --- | --- | --- |
| `resource_path` | `MCP_OAUTH_RESOURCE_PATH` | `/mcp` | With `APP_URL`, the resource identifier |
| `route_prefix` | `MCP_OAUTH_ROUTE_PREFIX` | `/oauth` | Where register, authorize, token and revoke live |
| `scopes` | `MCP_OAUTH_SCOPES` | `mcp` | At least one space-separated RFC 6749 scope token. The first is the default. `offline_access` is always offered |
| `dynamic_registration` | `MCP_OAUTH_DCR` | `true` | Whether DCR is on |
| `client_metadata_documents` | `MCP_OAUTH_CIMD` | `true` | Whether CIMD is on |
| `access_token_ttl_seconds` | `MCP_OAUTH_ACCESS_TTL` | `3600` | |
| `refresh_token_days` | `MCP_OAUTH_REFRESH_DAYS` | `180` | From issue |
| `refresh_grace_seconds` | `MCP_OAUTH_REFRESH_GRACE` | `120` | The retry window described above |
| `code_ttl_seconds` | `MCP_OAUTH_CODE_TTL` | `300` | |
| `pending_ttl_seconds` | `MCP_OAUTH_PENDING_TTL` | `1800` | How long the approval page waits |
| `metadata_cache_hours` | `MCP_OAUTH_METADATA_CACHE_HOURS` | `24` | CIMD cache |
| `metadata_max_stale_hours` | `MCP_OAUTH_METADATA_MAX_STALE_HOURS` | `168` | How long cached metadata may stand in during a refresh or after a transient failure |
| `retention_days` | `MCP_OAUTH_RETENTION_DAYS` | `90` | Revoked grants kept for the connections history |
| `token_prefix` | `MCP_OAUTH_TOKEN_PREFIX` | `mcp_` | Gives `mcp_at_`, `mcp_rt_`, `mcp_ac_`, for secret scanners |
| `client_id_prefix` | `MCP_OAUTH_CLIENT_ID_PREFIX` | `mcp_c_` | DCR client IDs |
| `table_prefix` | `MCP_OAUTH_TABLE_PREFIX` | `mcp_` | See Storage |
| `migrations` | `MCP_OAUTH_MIGRATIONS` | `true` | `false` when another application owns the tables |
| `schedule_prune` | `MCP_OAUTH_SCHEDULE_PRUNE` | `true` | `false` when another application prunes the shared tables |
| `authorizations_per_hour` | `MCP_OAUTH_AUTHORIZATIONS_PER_HOUR` | `60` | Per address |
| `registrations_per_hour` | `MCP_OAUTH_REGISTRATIONS_PER_HOUR` | `30` | Per address |
| `tokens_per_minute` | `MCP_OAUTH_TOKENS_PER_MINUTE` | `60` | Per address with independent limits for the token and revocation endpoints |
| `approvals_per_hour` | `MCP_OAUTH_APPROVALS_PER_HOUR` | `10` | Per account |
| `unauthorized_message` | `MCP_OAUTH_UNAUTHORIZED_MESSAGE` | a sentence | The 401 body's `error_description` |

`boot` refuses to start with a non-HTTPS `APP_URL` outside the `local` and `testing` environments.

## Storage

Five tables, names prefixed with `table_prefix`: `oauth_clients`, `grants`, `authorization_requests`,
`authorization_codes` and `tokens`. The schema is documented in `docs/` and kept stable within a minor
version.

- Codes, access tokens and refresh tokens are 256-bit random values. Only their SHA-256 hex digests are
  stored.
- A token row holds an access hash, an optional refresh hash, both expiries, `rotated_at`,
  `replaced_by_id` and `revoked_at`.
- Codes, refresh tokens and pending approvals are read and claimed under a lock in the same
  transaction as what they produce. PostgreSQL and MySQL use row locks. SQLite takes its writer
  lock before reading rows it may claim.
- The store compares decoded UTC timestamps for credential checks, usage throttling and CIMD
  reconciliation. The client row stays locked through the CIMD check and update. SQLite accepts mixed
  timestamp formats from shared writers, including `YYYY-MM-DD HH:MM:SS` and RFC 3339.
- Pruning compares decoded timestamps in batches and rechecks candidates under lock before deletion.
  It also checks for grants and any pending approvals left after the expiry sweep before deleting
  a client.
- Each set of tables serves exactly one protected resource. RFC 8707 is checked at the authorization
  and token endpoints. The table set binds stored tokens to that resource. Use different
  `table_prefix` values for applications with different resources. Changing `resource_path` keeps
  existing tokens valid under the same prefix. To end those connections, revoke them with `revoke_all`.
- Account keys and client IDs compare byte for byte. MySQL and MariaDB use binary collations that
  treat trailing spaces as significant. See [decision 0009](decisions/0009-byte-exact-account-keys.md).
- The connections list marks a registration verified only if it has callbacks and every current
  callback verifies as the same known client. Registrations with local callbacks are unverified there.
- Events (`GrantCreated`, `GrantRevoked`, `RefreshTokenReplayed`) are dispatched after the transaction
  commits. A rolled-back transaction emits none.
- Because the hashes, prefixes and table names are configurable, an application can share the tables with
  another implementation serving the same resource and using the same schema. Grants work in both directions.

## Behaviour at the edges

- **CIMD fetching.** HTTPS on port 443 only, no userinfo. The host is resolved and every address must be
  public: not private, loopback, link-local, CGNAT, benchmarking, documentation, multicast, broadcast,
  6to4, NAT64, Teredo or IPv4-mapped non-public. The connection goes to a checked address (no DNS
  rebinding between check and connect). No redirects, no proxy from the environment, no cookies. 5-second
  timeout, 10 KB cap while streaming. Local names (`localhost`, `*.local`, `*.internal`, `*.home.arpa`)
  are refused before resolving.
- **Lengths.** Tokens, codes, client IDs, state and verifiers over their maximum are refused before any
  hash or query.
- **Outages.** A store error while checking a token gives 503, never 401, so clients keep their tokens.
- **Concurrency.** Two refreshes of one token, two approvals of one pending request and two exchanges of
  one code: exactly one succeeds, on every supported database.
- **Logging.** Tokens, codes, verifiers and callback `Location` headers are never logged. Every type
  that holds a credential redacts it in `Debug`.
- **Clock.** All expiry arithmetic saturates. Times are UTC.
- **Suspension.** `can_use` runs on every protected request, so a refused user's tokens stop working at
  once.

## Fitting Laravel's first-party MCP

The crate has no dependency on the framework's MCP feature and no MCP type in its public API. Its
middleware sets its own `WWW-Authenticate`, so a server's default `Bearer realm="mcp"` challenge steps
aside. `McpGrant` and `McpUser<U>` are ordinary route extractors. The first-party examples illustrate
the intended use in tools and `when` conditions once Laravel ships MCP. Compatibility with the
unreleased first-party server is still unverified.

## Out of scope

- An MCP server, MCP Apps or MCP test helpers.
- A general OAuth 2.1 or OpenID Connect provider: no confidential clients, client credentials, JWT access
  tokens, `id_token`, userinfo or introspection.
- Client authentication with `private_key_jwt`, which some published metadata documents declare. Such
  clients connect through DCR as public clients (decision 0008). A candidate for a later minor version.
- Remembered consent: every connection is approved by a person.
- Sign-in and registration: the application's own auth does that.
- An admin UI beyond the connections API and the `mcp-oauth:clients` command.

## Borrowed behaviour

- The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization),
  revision 2026-07-28, with CIMD as the preferred registration method and DCR as a fallback.
- The public flow and naming of [`laravel/mcp`](https://github.com/laravel/mcp)'s `Mcp::oauthRoutes()` with
  [Laravel Passport](https://github.com/laravel/passport) (both MIT). This crate needs no Passport, supports
  CIMD, and uses opaque hashed tokens instead of JWTs.
- RFC 6749, RFC 6750, RFC 7009, RFC 7591, RFC 7636, RFC 8414, RFC 8707, RFC 9207, RFC 9700 and RFC 9728.
- Ideas, not code, from other Laravel for Rust OAuth crates, recorded in `design/decisions/`.
