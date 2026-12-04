# Existing tables

If another application already issues tokens from the same tables, the crate can share them, so connected assistants keep working while you move over.

## The tables

With the default prefix `mcp_`:

| Table | Holds |
| --- | --- |
| `mcp_oauth_clients` | Every client: its ID, how it registered (`cimd` or `dcr`), name, callbacks, family, when its document was fetched |
| `mcp_grants` | One row per person and app: user, client, scopes, family, last used, revoked |
| `mcp_authorization_requests` | Pending approvals |
| `mcp_authorization_codes` | Codes, as SHA-256 digests, with their callback, challenge, resource and scopes |
| `mcp_tokens` | Access and refresh tokens, as SHA-256 digests, with their expiry, rotation and revocation |

The exact columns are in the crate's `database/migrations/`. They stay stable within a minor version.

## Sharing them

Point the crate at the tables and let the other application keep owning the schema:

```env
MCP_OAUTH_MIGRATIONS=false
MCP_OAUTH_SCHEDULE_PRUNE=false
MCP_OAUTH_TABLE_PREFIX=mcp_
MCP_OAUTH_TOKEN_PREFIX=acme_
MCP_OAUTH_CLIENT_ID_PREFIX=acme_c_
MCP_OAUTH_SCOPES=acme
```

```rust
McpOAuthServiceProvider::<model::Users<User>>::new()
    .with_integer_user_ids() // when the grants table's user column is an integer
```

Then both directions work:

- tokens the other application issued verify and refresh here;
- tokens this crate issues are stored the same way: hex digests, `replaced_by_id`, `rotated_at` and `revoked_at`. So the other application can verify them too, and you can switch back.

The other application must follow the same rules for the rows to mean the same thing: SHA-256 hex digests of the full token, refresh rotation with the same grace window, and a revoked grant ending all its tokens.

## Moving over

1. Run both against the same tables, with this crate's migrations and schedule off.
2. Move the discovery documents and OAuth endpoints, then the MCP route.
3. Once nothing uses the old application, turn the schedule on here and let this crate own the migrations.
