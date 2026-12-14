# Protecting routes

`McpAuthenticate` checks the bearer token on your MCP route and gives your tools the grant and its authenticated user.

## The middleware

```rust
use laravel_rust_mcp_oauth::McpAuthenticate;

McpAuthenticate::<User>::new()
    .allow_guest_methods(["server/discover"]) // JSON-RPC methods that work without a token
    .require_scopes(["mcp"])                   // every request needs these scopes
    .allowed_origins(["https://inspector.example"]) // more browser origins besides APP_URL's
```

For each request it:

1. answers `OPTIONS` itself with 204 and `Allow: GET, POST, DELETE, OPTIONS`;
2. refuses a request whose `Origin` header is present and isn't your `APP_URL`'s origin or an allowed one. Native clients send no `Origin` and pass. This stops DNS rebinding attacks;
3. allows a guest method only in an `application/json` POST with one JSON-RPC 2.0 message. Content type parameters such as `charset=utf-8` are allowed. The route still receives the original body;
4. checks the bearer token, its grant and its user, and asks your `can_use` hook;
5. checks the required scopes;
6. puts the grant and the user in the request, and runs your route.

It checks everything before your MCP server runs. An MCP server turns errors inside a tool into tool results, so a scope check inside a tool couldn't give the client the HTTP 403 it needs to ask for more access.

## Its answers

For both OAuth and personal access tokens, `McpAuthenticate` returns JSON with `error` and
`error_description` fields and sets `Cache-Control: no-store`.

| Case | Status | JSON `error` | `WWW-Authenticate` |
| --- | --- | --- | --- |
| No token | 401 | `unauthorized` | `Bearer resource_metadata="…", scope="mcp offline_access"` |
| Invalid, expired or revoked token, or a user `can_use` refuses | 401 | `invalid_token` | The same challenge with `error="invalid_token"` and a description |
| A required scope is missing | 403 | `insufficient_scope` | `Bearer error="insufficient_scope", scope="<missing>", resource_metadata="…"` |
| The OAuth store or personal access token verifier is unavailable | 503 | `temporarily_unavailable` | None. The response includes `Retry-After: 5`. |

The 401 and 403 challenges include the protected resource metadata URL defined by [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728#section-5.1).

For `OPTIONS` with an allowed `Origin`, the guard echoes the origin and allows the methods in `Allow`.
It allows the headers `authorization`, `content-type`, `mcp-protocol-version`, `mcp-session-id` and
`last-event-id`, with a 600-second preflight cache lifetime. Other `OPTIONS` requests receive 204 without
CORS headers.

The 401 challenge lists the route's required scopes. When the route has none, it lists only the default scope, the first configured scope. It always includes `offline_access` once. Set the description of the 401 with `MCP_OAUTH_UNAUTHORIZED_MESSAGE`.

## The grant and the user in your tools

`McpGrant` and `McpUser<U>` work in route handlers, including handlers serving `rmcp`. The middleware is designed for [Laravel's first-party MCP server](https://github.com/laravel/rust-framework/pull/321), which is unreleased, and compatibility is still unverified. This example shows how tools are intended to use `#[extract]` once that server ships.

```rust
use laravel_rust_mcp_oauth::{McpGrant, McpUser};

#[mcp::tool(read_only)]
pub async fn list_projects(#[extract] user: McpUser<User>, #[extract] grant: McpGrant) -> laravel::Result<Vec<Project>> {
    // grant.id(), grant.client_id(), grant.client_family(), grant.scopes(), grant.can("mcp:write")
    Project::for_owner(&user).await
}
```

- `McpUser<U>` is the user the middleware already checked. It costs no extra query.
- `grant.client_family()` is an analytics label from a known CIMD client ID or selected known callback. Other OAuth clients are labeled `other`. For personal access tokens, both OAuth client getters return an empty string. Use the authenticated user or the grant ID together with its source for enforcement such as rate limits.
- On a route without `McpAuthenticate` both extractors fail with a 500 that names the middleware.

### Tools for some scopes only

In the proposed first-party MCP API, `when` hides a tool unless its condition passes. This example shows the intended usage with a grant once the server ships.

```rust
#[mcp::tool(when = can_write)]
pub async fn save_project(#[extract] user: McpUser<User>, name: String) -> laravel::Result<String> { /* ... */ }

async fn can_write(grant: McpGrant) -> laravel::Result<bool> {
    Ok(grant.can("mcp:write"))
}
```

A hidden tool answers a direct call with JSON-RPC `-32602`, not an HTTP 403. When a missing scope must make the client ask for more access, put it in `require_scopes` instead.

### `Auth<User>`

`McpAuthenticate` makes the authenticated user available through `McpUser<U>`, not `Auth<User>`. Use `McpUser<U>` in handlers protected by this middleware.

`McpTokens<U>` is also available as a Laravel request guard. It applies the origin and `can_use`
checks to both credential sources. A missing or invalid credential returns `Ok(None)` from the
guard. Laravel renders its standard unauthenticated response (401 for API requests) without an
OAuth JSON body or `WWW-Authenticate` challenge. An unavailable OAuth store or personal access token
verifier returns Laravel's standard 503 response with `Retry-After: 5` and `Cache-Control: no-store`.
Use `McpAuthenticate` to enforce route scopes and return discovery challenges.

```rust
route.middleware(Authenticate::via::<McpTokens<User>>())
```

## Personal access tokens

By default, the guards only accept OAuth bearer tokens. To accept application-managed personal
access tokens alongside them, configure a distinct prefix and async resolver with
[`personal_access_tokens`](cookbook.md#accept-application-managed-personal-access-tokens).

Both guards require a single `Authorization` field. If the extracted bearer matches the configured
prefix, the guard checks the raw field for a case-insensitive `Bearer` scheme, exactly one ASCII
space, and a token that fits the length limit and follows
[RFC 6750's bearer token syntax](https://www.rfc-editor.org/rfc/rfc6750#section-2.1).
Malformed personal access headers are rejected before either verifier runs. A valid header sends
the full credential only to the resolver. A resolver miss counts as an invalid token and a resolver
error counts as verifier unavailability, with the same responses described above for each guard.

Both sources provide `McpUser<U>` and `McpGrant` on routes using `McpAuthenticate`.
Use `grant.is_personal_access_token()` to distinguish them. For a personal access token,
`grant.id()` is the application's non-secret token record ID.

## Suspending users

The `can_use` hook runs on every protected request, so a suspended user's assistants stop working at once:

```rust
McpOAuthServiceProvider::<model::Users<User>>::new()
    .can_use(|user: User| async move { Ok(!user.suspended) })
```

Token and grant are read from the database's writer connection, so a revocation is seen at once even with read replicas. Your user provider may read from a replica; if suspension must take effect at once, read it from the writer in `can_use`.
