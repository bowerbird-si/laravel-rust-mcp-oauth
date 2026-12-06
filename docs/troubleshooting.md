# Troubleshooting

Diagnose startup validation failures, `401`/`403`/`503` responses, extractor panics, missing refresh tokens and metadata fetch rejections.

## Startup and configuration errors

| Symptom | Cause | Fix |
| --- | --- | --- |
| App refuses to start outside `local`/`testing` | `APP_URL` is plain HTTP, missing a host, or includes credentials, query or fragment | Set `APP_URL` to a clean `https://` origin (plus optional base path) in staging and production. |
| Configuration error on prefixes or lifetimes | Non-positive TTL, invalid character in `MCP_OAUTH_TOKEN_PREFIX`/`CLIENT_ID_PREFIX`, or invalid/too-long `MCP_OAUTH_TABLE_PREFIX` | Use positive integers for TTLs, ASCII `[A-Za-z0-9_-]` for token/client prefixes and a valid SQL identifier that keeps full table names within 63 bytes. |
| Database compile error when disabling default features | Laravel for Rust 0.2 requires at least one database driver feature enabled | Enable exactly one driver feature (`postgres`, `mysql` or `sqlite`) when setting `default-features = false`. |
| Integer user ID schema mismatch | Database stores `BIGINT` user IDs while the default store binds string IDs | Call `.with_integer_user_ids()` on `McpOAuthServiceProvider` and manage the table schema with app-owned migrations (`MCP_OAUTH_MIGRATIONS=false`). |

## HTTP responses from `/mcp` and `/oauth/*`

| Status / Error | Meaning | What to check |
| --- | --- | --- |
| `401 unauthorized` with `WWW-Authenticate` | Request had no bearer token (or a guest method was sent with wrong HTTP method / `Content-Type` / JSON-RPC envelope) | Guest methods only bypass auth for a single UTF-8 JSON-RPC 2.0 object sent via `POST` with `Content-Type: application/json`. |
| `401 invalid_token` | Token is unknown, expired, revoked, belongs to a user rejected by `can_use`, or was issued under another `MCP_OAUTH_TOKEN_PREFIX` | Check `can_use` hook, `MCP_OAUTH_ACCESS_TTL` and `MCP_OAUTH_TOKEN_PREFIX`. Note that changing `MCP_OAUTH_RESOURCE_PATH` under the same table prefix does not invalidate existing tokens. |
| `403 insufficient_scope` | Token is valid, but missing one or more scopes passed to `McpAuthenticate::require_scopes` | Verify `MCP_OAUTH_SCOPES` advertises the scope and that the assistant requested it during authorization. |
| `500` on a route with `McpGrant` or `McpUser<U>` | Extractor ran on a route without `McpAuthenticate` or on a request that took the guest bypass path | Keep `McpGrant` and `McpUser<U>` strictly on authenticated routes, never on routes that allow guest methods. |
| `503` with `Retry-After: 5` | Database or user provider lookup failed while verifying the bearer token | Check database connectivity and user-provider errors in application logs. |
| `400 invalid_grant` on `/oauth/token` | Authorization code was already spent, PKCE `code_verifier` did not match, refresh token expired, or a live rotated refresh token was replayed outside the grace window | Authorization codes are spent even on a failed exchange; replaying a code or a live old refresh token outside `MCP_OAUTH_REFRESH_GRACE` revokes the grant. |
| `400 invalid_scope` on refresh | Client requested a narrowed subset of scopes on `grant_type=refresh_token` | The HTTP refresh endpoint rejects scope narrowing; omit `scope` or request the grant's full scopes. |

## Common integration pitfalls

### `Auth<User>` is empty inside an `McpAuthenticate` route

On Laravel for Rust 0.2, `McpAuthenticate<U>` installs `McpGrant` and `McpUser<U>` rather than populating `Auth<U>`. Read `McpUser<U>` inside `McpAuthenticate` routes, or use `Authenticate::via::<McpTokens<User>>()` when you need `Auth<User>` and do not need OAuth discovery challenges, scope enforcement or guest methods.

### Assistants do not receive a refresh token

When an authorization request omits `scope` (or sends an empty scope string), the server grants the first scope configured in `MCP_OAUTH_SCOPES` plus `offline_access`. When an assistant sends an explicit `scope` list, it receives a refresh token only if `offline_access` is included in that list.

### CIMD metadata document fetch fails

Metadata fetches enforce strict SSRF rules: HTTPS on port 443 only, resolved public IP addresses pinned, no redirects, no proxies, no cookies, 5-second timeout and a 10 KiB size limit (`MAX_DOCUMENT_BYTES`), plus an exact match between `client_id` in the document and the URL. In tests, inject `FakeDocuments` via `.with_documents(...)` or call `McpOAuth::testing().fake_metadata(...)` instead of hitting a local HTTP server.

### `POST /oauth/register` returns `404`

Dynamic Client Registration is disabled when `MCP_OAUTH_DCR=false`. Re-enable it if assistants that do not publish CIMD documents need to register dynamically.

### `POST /oauth/revoke` returns `200` for an unknown token

Per RFC 7009, token revocation always returns `200` for unknown, expired, already-revoked or wrong-client tokens so callers cannot probe whether a token exists.

### Rate limit set to `0` blocks all requests

Setting any of `MCP_OAUTH_AUTHORIZATIONS_PER_HOUR`, `MCP_OAUTH_REGISTRATIONS_PER_HOUR`, `MCP_OAUTH_TOKENS_PER_MINUTE` or `MCP_OAUTH_APPROVALS_PER_HOUR` to `0` blocks that operation completely rather than disabling rate limiting.

## Next steps

- Review the threat model and hardening details in [Security](security.md).
- Compare tested setups in the [Cookbook](cookbook.md).
