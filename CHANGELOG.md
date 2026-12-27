# Changelog

All notable changes to this package. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow the package standards'
versioning rules: while the version is `0.x`, a minor release may break, a patch never does.

## [Unreleased]

## [0.6.0] - 2026-12-27

Requires `laravel-rust` 0.7 (was 0.5).

### Changed

- **Breaking:** requires `laravel-rust` 0.7 (was 0.5).

### Migration from 0.5
Update your dependencies in `Cargo.toml`.
Before:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-mcp-oauth = "0.5"
```

After:

```toml
[dependencies]
laravel-rust = "0.7"
laravel-rust-mcp-oauth = "0.6"
```

## [0.5.0] - 2026-12-23

Requires `laravel-rust` 0.5 (was 0.4).

### Changed

- **Breaking:** requires `laravel-rust` 0.5 (was 0.4).

### Added

- A Discord community badge, a "Questions and help" contact in the issue chooser and `SUPPORT.md`.

### Fixed

- The install commands and requirement lines in the README and the guides name the current versions.

### Migration from 0.4

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-mcp-oauth = "0.4"
```

After:

```toml
[dependencies]
laravel-rust = "0.5"
laravel-rust-mcp-oauth = "0.5"
```

## [0.4.0] - 2026-12-17

Requires `laravel-rust` 0.4 (was 0.3).

### Changed

- **Breaking:** requires `laravel-rust` 0.4 (was 0.3).
- Framework 0.4 compatibility: fix: adapt RequestGuard::user to &mut Request and encode random ULID directly.

### Migration from 0.3

Update your dependencies in `Cargo.toml`.

Before:

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-mcp-oauth = "0.3"
```

After:

```toml
[dependencies]
laravel-rust = "0.4"
laravel-rust-mcp-oauth = "0.4"
```


## [0.3.0] - 2026-12-14

### Added

- Opt in to application-managed personal access tokens with `McpOAuthServiceProvider::personal_access_tokens`. Both MCP guards accept these credentials alongside OAuth tokens. `McpAuthenticate` applies the same eligibility and scope checks and exposes the grant source through `McpGrant::is_personal_access_token`.

### Changed

- Package kit upgraded to v0.3.21.

## [0.2.0] - 2026-12-11

Requires `laravel-rust` 0.3 (was 0.2).

### Changed

- **Breaking:** requires `laravel-rust` 0.3 (was 0.2). Migrations use the new transaction type and storage uses the new row type. The table schema is unchanged.
- The framework now reports approval-form CSRF token mismatches as `403 Forbidden` with
  `X-CSRF-Error: token-mismatch` (previously `419`).

### Fixed

- Reject malformed SQLite text in OAuth records instead of using replacement characters for account IDs or other stored values.
- Round the remaining rate-limit delay up to whole seconds and return at least one second in `Retry-After`.

### Migration from 0.1

Update both dependencies in `Cargo.toml`. Keep any existing feature flags.

Before

```toml
[dependencies]
laravel-rust = "0.2"
laravel-rust-mcp-oauth = "0.1"
```

After

```toml
[dependencies]
laravel-rust = "0.3"
laravel-rust-mcp-oauth = "0.2"
```

If you copied the package migrations into your application, change their signatures from
`laravel::db::AnyTransaction<'_>` to `laravel::db::Transaction<'_>`. Change any custom
`FromRow` implementations from `&laravel::db::AnyRow` to `&laravel::db::Row`.
Existing databases do not need a schema migration.

## [0.1.0] - 2026-12-05

First release. Requires `laravel-rust` 0.2 and Rust 1.99. The `postgres` feature is on by default; MySQL and SQLite applications use `default-features = false` with `mysql` or `sqlite` (laravel/rust-framework#419).

### Added

- An OAuth 2.1 authorization server for MCP servers in Laravel for Rust, so assistants such as Claude, ChatGPT, Cursor and VS Code can connect with a sign-in and an approval click:
  - discovery documents for protected resources (RFC 9728) and the authorization server (RFC 8414);
  - client registration with Client ID Metadata Documents and dynamic registration (RFC 7591), public clients only;
  - authorization with PKCE S256, resource indicators (RFC 8707) and the `iss` parameter (RFC 9207);
  - an approval page on the application's own sign-in that names apps by evidence and warns about unreviewed apps, look-alike names and local programs, as overridable MiniJinja views;
  - opaque tokens stored as SHA-256 digests, refresh rotation with a two-minute retry window, and replay detection that revokes the connection;
  - revocation (RFC 7009) of a whole connection.
- `McpAuthenticate`, middleware that protects an MCP route: guest methods such as `server/discover`, the 401, 403 and 503 answers clients discover the server from, scope checks before the route runs, and an `Origin` check. `McpGrant` and `McpUser` extractors and the `McpTokens` request guard.
- A fetcher for client metadata documents that only reaches public HTTPS addresses, with no redirects, a 5-second timeout and a 10 KB cap.
- Storage on PostgreSQL, MySQL and SQLite with a configurable table prefix, so an application can share the tables with another implementation of the same schema.
- `McpOAuth` for a connected-apps page (`connections`, `revoke`, `revoke_all`), the `GrantCreated`, `GrantRevoked` and `RefreshTokenReplayed` events, the `mcp-oauth:prune` and `mcp-oauth:clients` commands and a daily prune.
- `McpOAuth::testing()` helpers that issue real tokens in application tests.
- A user guide, a threat model, end-to-end tests with the official Rust MCP SDK's OAuth client, conformance vectors and fuzz targets for every parser of untrusted input.

