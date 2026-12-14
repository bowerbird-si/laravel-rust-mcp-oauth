# Cookbook

Complete, tested Rust recipes for protecting MCP routes, enforcing scopes, branding approvals, managing connected apps and testing expiry and replay.

Runnable versions of the route, scope, branding, connections and replay recipes below are compiled and verified against SQLite in `crates/laravel-rust-mcp-oauth/tests/cookbook.rs`.

## Protect an MCP route and assert the discovery challenge

Mount `McpAuthenticate<User>` on your JSON-RPC route, allow a read-only discovery method for unauthenticated callers and extract `McpGrant` and `McpUser<User>` on authenticated requests.

```rust
use laravel::Application;
use laravel::http::{Json, Request};
use laravel_rust_mcp_oauth::{McpAuthenticate, McpGrant, McpOAuthServiceProvider, McpUser};
use serde_json::{Value, json};

async fn mcp_handler(request: Request) -> Json<Value> {
    let body = request.content().map_or(&[][..], |bytes| bytes.as_ref());
    Json(json!({ "jsonrpc": "2.0", "ok": !body.is_empty(), "id": 1 }))
}

async fn whoami(grant: McpGrant, McpUser(user): McpUser<User>) -> Json<Value> {
    Json(json!({
        "user_id": user.id,
        "client_id": grant.client_id(),
        "scopes": grant.scopes(),
    }))
}

let app = Application::configure()
    .with_providers(|providers| {
        providers.add(McpOAuthServiceProvider::<Users>::new());
    })
    .with_routing(|routing, _| {
        routing.routes(|route| {
            route.post("/mcp", mcp_handler).middleware(
                McpAuthenticate::<User>::new()
                    .allow_guest_methods(["server/discover"])
                    .require_scopes(["mcp"]),
            );
            route
                .post("/mcp/whoami", whoami)
                .middleware(McpAuthenticate::<User>::new());
        });
    })
    .create();
```

An unauthenticated POST to `/mcp` with `tools/list` returns `401` with `WWW-Authenticate: Bearer resource_metadata="...", scope="mcp offline_access"`, while a valid JSON-RPC 2.0 POST for `server/discover` passes through to `mcp_handler`. Do not add `McpGrant` or `McpUser<User>` to a route that permits guests, because those extractors return `500` when no bearer token was authenticated.

## Enforce independent per-route scopes

Attach distinct `McpAuthenticate::require_scopes(...)` layers to read and write endpoints so insufficient-scope calls fail with `403` before your handler runs.

```rust
route.post("/mcp/read", read_handler).middleware(
    McpAuthenticate::<User>::new().require_scopes(["mcp"]),
);
route.post("/mcp/write", write_handler).middleware(
    McpAuthenticate::<User>::new().require_scopes(["mcp", "mcp:write"]),
);
```

When a token holds `["mcp", "offline_access"]` but not `"mcp:write"`, `/mcp/write` answers `403` with `WWW-Authenticate: Bearer error="insufficient_scope", scope="mcp:write", resource_metadata="..."` (listing only the missing scopes) and `Cache-Control: no-store`. Inside a handler you can also check `grant.can("mcp:write")` before running individual tools.

## Accept application-managed personal access tokens

Add the resolver to your existing provider registration. In this example, `verify_mcp_token`
is an application function that returns `laravel::Result<Option<PersonalAccessToken<User>>>`.

```rust
use laravel_rust_mcp_oauth::McpOAuthServiceProvider;

let provider = McpOAuthServiceProvider::<Users>::new()
    .personal_access_tokens("pat_", |token| async move {
        verify_mcp_token(token.expose()).await
    });
```

Choose a nonempty prefix made of ASCII letters, digits, underscores or hyphens. The
application refuses to boot if either prefix starts with the other. The OAuth prefix
defaults to `mcp_` and is set by `MCP_OAUTH_TOKEN_PREFIX`. Also reserve the new prefix
from any OAuth credentials that are still live from an older configuration.

Verify the token for this MCP resource on each call. If valid, return
`Ok(Some(PersonalAccessToken::new(record_id, user, scopes)))` with a stable, non-secret record ID.
Pass each scope as a separate case-sensitive OAuth scope token. Duplicate scopes are removed in
first-seen order and an empty list grants no scopes. Return `Ok(None)` for unknown, expired or
revoked tokens, and an error when the application cannot check the token.

Your application manages issuance, storage, expiry and revocation for these credentials.
The package checks account eligibility with `can_use` and applies `require_scopes` on routes
using [`McpAuthenticate`](protecting-routes.md). Send either credential in
`Authorization: Bearer <token>`.

## Brand the approval page and register a known client

Customize how users, scopes and trusted first-party or partner assistants appear on the OAuth approval screen using setters on `McpOAuthServiceProvider`:

```rust
use laravel_rust_mcp_oauth::{
    McpOAuthServiceProvider, UserDisplay,
    protocol::known_clients::KnownClient,
};

let provider = McpOAuthServiceProvider::<Users>::new()
    .user_display(|user: &User| UserDisplay {
        name: user.display_name.clone(),
        email: user.account_handle.clone(),
    })
    .scope_label("mcp", "Read your workspace items")
    .scope_label("mcp:write", "Create and edit workspace items")
    .protect_name("Acme Workspace")
    .known_client(KnownClient::cimd(
        "https://assistant.example/client.json",
        "Example Assistant",
    ))
    .can_approve(|user: User| async move { Ok(user.active) })
    .can_use(|user: User| async move { Ok(user.active) });
```

`protect_name` flags lookalike clients that imitate your product name, while `known_client` upgrades a partner's CIMD or redirect-based client to `AppVerdict::Verified`.

## List and revoke connected assistants with `McpOAuth`

Build a "Connected apps" settings page around `McpOAuth::connections`, `McpOAuth::revoke` and `McpOAuth::revoke_all`. Each call is scoped to the passed `Authenticatable` user so one account cannot revoke another user's grant.

```rust
use laravel_rust_mcp_oauth::McpOAuth;

let connections = McpOAuth::connections(&user).await?;
assert_eq!(connections.len(), 1);
let grant_id = connections[0].id.clone();

// Revoke one connection (returns true when an active grant was revoked):
assert!(McpOAuth::revoke(&grant_id, &user).await?);

// Or revoke every active connection for the user at once:
let revoked_count = McpOAuth::revoke_all(&user).await?;
```

`McpOAuth::revoke` emits `GrantRevoked` with `RevocationReason::User`, while `McpOAuth::revoke_all` emits `RevocationReason::Application`, both after the database transaction commits.

## Test token expiry, revocation and refresh replay with `McpOAuth::testing()`

Issue real database-backed tokens with `McpOAuth::testing().token_for(&user)` and move the application clock forward with `app.travel(Duration::from_secs(...))`.

```rust
use std::time::Duration;
use laravel_rust_mcp_oauth::McpOAuth;

let tokens = McpOAuth::testing().token_for(&user).await?;

// 1. Exchange the refresh token once:
let first_refresh = app
    .post("/oauth/token")
    .form([
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens.refresh.as_str()),
        ("client_id", tokens.client_id.as_str()),
    ])
    .await;
first_refresh.assert_ok();

// 2. Wait past the 120-second retry grace window and replay the old refresh token:
app.travel(Duration::from_secs(180));
app.post("/oauth/token")
    .form([
        ("grant_type", "refresh_token"),
        ("refresh_token", tokens.refresh.as_str()),
        ("client_id", tokens.client_id.as_str()),
    ])
    .await
    .assert_status(400)
    .assert_json_path("error", "invalid_grant");

// 3. Replay revokes the whole grant and invalidates the newly issued access token:
McpOAuth::testing().assert_revoked(&tokens.grant_id).await?;
```

To use SQLite in your application test suite when production runs PostgreSQL, keep the default `postgres` feature for production and add `laravel-rust = { version = "0.3", features = ["database-sqlite"] }` under `[dev-dependencies]` (or switch crate features with `default-features = false, features = ["sqlite"]`).

## Share existing tables during a cutover

When migrating an existing OAuth schema without re-issuing grants, disable package migrations, match the existing prefixes and opt into integer user IDs if your schema stores `BIGINT` user keys:

```rust
let provider = McpOAuthServiceProvider::<Users>::new().with_integer_user_ids();
```

Set matching environment variables:

```dotenv
MCP_OAUTH_MIGRATIONS=false
MCP_OAUTH_SCHEDULE_PRUNE=false
MCP_OAUTH_TABLE_PREFIX=mcp_
MCP_OAUTH_TOKEN_PREFIX=mcp_
MCP_OAUTH_CLIENT_ID_PREFIX=mcp_c_
```

Ensure string ID columns compare byte-for-byte (including trailing spaces): MySQL uses `utf8mb4_0900_bin` and MariaDB uses `utf8mb4_nopad_bin`. See [Existing tables](existing-tables.md) for the exact column checklist.

## Next steps

- Review every `MCP_OAUTH_*` setting and default limit in [Configuration](configuration.md).
- Diagnose discovery, scope, extractor and replay failures in [Troubleshooting](troubleshooting.md).
