# laravel-rust-mcp-oauth

OAuth 2.1 sign-in for MCP servers in Laravel for Rust, so users can connect AI assistants with their normal account instead of copying API keys.

When someone adds your MCP server to Claude, ChatGPT, Cursor, VS Code or another assistant, the assistant discovers your endpoints automatically, signs the user in through your app and receives rotating, hashed bearer tokens. It works today with any route handler, including an `rmcp` service. The middleware is designed for [Laravel's first-party MCP server](https://github.com/laravel/rust-framework/pull/321), which is unreleased, and compatibility is still unverified.

## Start

- [Getting started](getting-started.md) — install the crate, pick your database feature, register the provider and connect a first assistant.
- [Protecting routes](protecting-routes.md) — guard `/mcp` with `McpAuthenticate`, read `McpGrant` and `McpUser`, allow guest methods and enforce route scopes.

## Integration

- [The approval page](approval-page.md) — customize user display, scope labels, known clients and the MiniJinja views.
- [Clients](clients.md) — how Client ID Metadata Documents (CIMD), dynamic registration (DCR) and lookalike checks work.
- [Tokens and connections](tokens-and-connections.md) — list and revoke connections with `McpOAuth`, react to events and prune expired records.
- [Testing](testing.md) — issue database-backed test tokens, stub metadata documents and verify replay revocation.

## Operations and reference

- [Configuration](configuration.md) — every `MCP_OAUTH_*` environment variable, lifetime, rate limit and `APP_URL` rule.
- [Existing tables](existing-tables.md) — share an existing schema, disable package migrations and align integer user IDs or prefixes.
- [Security](security.md) — threat model, SSRF pinning, PKCE S256, token hashing and replay detection guarantees.

## Recipes and help

- [Cookbook](cookbook.md) — complete, compiled Rust recipes for protected routes, scopes, approval branding, connections UI and clock-driven tests.
- [Troubleshooting](troubleshooting.md) — diagnose `APP_URL` startup failures, `401`/`403`/`503` responses, guest extractor errors and refresh replay.

Community package, not affiliated with Laravel.
