# laravel-rust-mcp-oauth

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-mcp-oauth/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-mcp-oauth/actions/workflows/ci.yml) [![status: alpha](https://img.shields.io/badge/status-alpha-orange?style=flat)](#status-and-licence) [![crates.io](https://img.shields.io/crates/v/laravel-rust-mcp-oauth?style=flat&logo=rust&label=crates.io)](https://crates.io/crates/laravel-rust-mcp-oauth) [![docs.rs](https://img.shields.io/docsrs/laravel-rust-mcp-oauth?style=flat&logo=docsdotrs&label=docs.rs)](https://docs.rs/laravel-rust-mcp-oauth) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE) [![Discord](https://img.shields.io/badge/community-Discord-5865F2?style=flat&logo=discord)](https://bowerbird.si/community)
<!-- /kit:badges -->

OAuth 2.1 sign-in for MCP servers in [Laravel for Rust](https://github.com/laravel/rust-framework), so people can connect your app to Claude, ChatGPT, Cursor, VS Code and other AI assistants with their normal account and one click, instead of pasting an API key.

It gives your application the discovery documents assistants look for, client registration with Client ID Metadata Documents and dynamic registration, an approval page that uses your own sign-in, rotating tokens with replay detection, and `McpAuthenticate`, middleware that protects your MCP route. It works today with any route handler, including an `rmcp` service. The middleware is designed for [Laravel's first-party MCP server](https://github.com/laravel/rust-framework/pull/321), which is unreleased, and compatibility is still unverified.

Both MCP guards can also accept [application-managed personal access tokens](docs/cookbook.md#accept-application-managed-personal-access-tokens) when you opt in.

**Status:** alpha. The API may change in a minor release while the version is 0.x; see the [changelog](CHANGELOG.md).

## Quick start

```toml
[dependencies]
laravel-rust-mcp-oauth = "0.5"
```

```rust
//! Quick start: register the provider and protect an MCP route.
//!
//! CI compiles this program. It needs a database and a signed-in user to do anything, so it builds the
//! application without serving it.

use laravel::auth::{Authenticatable, RememberToken};
use laravel::hash::PasswordHash;
use laravel::http::Json;
use laravel::model::{self, model};
use laravel::time::Timestamp;
use laravel::Application;
use laravel_rust_mcp_oauth::{McpAuthenticate, McpGrant, McpOAuthServiceProvider, McpUser};
use serde_json::{Value, json};

/// The application's user, as Laravel for Rust generates it.
#[model]
#[derive(Authenticatable)]
struct User {
    id: i64,
    name: String,
    email: String,
    email_verified_at: Option<Timestamp>,
    #[serde(skip)]
    password: PasswordHash,
    #[serde(skip)]
    remember_token: Option<RememberToken>,
    created_at: Timestamp,
    updated_at: Timestamp,
}

/// A stand-in for your MCP server: it answers with who is connected.
async fn mcp(user: McpUser<User>, grant: McpGrant) -> Json<Value> {
    Json(json!({ "user": user.name, "app": grant.client_family() }))
}

fn main() {
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(
                McpOAuthServiceProvider::<model::Users<User>>::new()
                    .can_use(|user: User| async move { Ok(user.email_verified_at.is_some()) }),
            );
        })
        .with_auth(|auth, _| {
            auth.session::<model::Users<User>>();
        })
        .with_routing(|routes, _| {
            routes.routes(|route| {
                route
                    .middleware(McpAuthenticate::<User>::new().allow_guest_methods(["server/discover"]))
                    .group(|route| {
                        route.post("/mcp", mcp);
                    });
            });
        });
}
```

The same program is [`crates/laravel-rust-mcp-oauth/examples/quickstart.rs`](crates/laravel-rust-mcp-oauth/examples/quickstart.rs);
CI compiles it. It needs your database and a signed-in user to run. Then `laravel migrate` creates the tables, and an assistant pointed at `https://your-app.example/mcp` finds the sign-in on its own.

## What happens when an assistant connects

1. It calls your MCP route without a token and gets `401` with `WWW-Authenticate: Bearer resource_metadata="…", scope="mcp offline_access"` by default.
2. It reads the two discovery documents and registers, by metadata document or dynamic registration.
3. It opens your approval page in the browser. The person logs in with your normal sign-in and clicks **Connect**.
4. It exchanges the one-time code (PKCE S256) for an access token and calls your MCP route with it. It also receives a refresh token if the grant includes `offline_access`, which is granted by default when the authorization request omits scopes.
5. When the access token expires, the assistant can use the refresh token to get a new pair. A brief retry window lets it recover a lost response. Reuse outside the window revokes the grant if the reused token is still within its lifetime.

## Installation and configuration

See the [guide](docs/index.md): [getting started](docs/getting-started.md), [protecting routes](docs/protecting-routes.md), [the approval page](docs/approval-page.md), [clients](docs/clients.md), [tokens and connections](docs/tokens-and-connections.md), [configuration](docs/configuration.md), [existing tables](docs/existing-tables.md), [testing](docs/testing.md) and [security](docs/security.md).

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | Lowest supported | Latest tested | MSRV |
| --- | --- | --- | --- | --- |
| `laravel-rust-mcp-oauth` | `laravel-rust` 0.5 | 0.5.0 | 0.5.0 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
193 tests · 10 fuzz targets (counted by `kit readme`)
<!-- /kit:counts -->

<!-- kit:related -->
## Related packages

- [`laravel-go-mcp-oauth`](https://github.com/bowerbird-si/laravel-go-mcp-oauth): the Go version of this package.
<!-- /kit:related -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

- [`laravel/mcp`](https://github.com/laravel/mcp) and [Laravel Passport](https://github.com/laravel/passport) (both MIT): this crate follows the public flow of `Mcp::oauthRoutes()`. It differs in three ways: it needs no Passport, it supports Client ID Metadata Documents as the authorization server, and it uses opaque, hashed tokens instead of JWTs.
- The [MCP authorization specification](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization) and the RFCs it builds on.
- Built for [Laravel for Rust](https://github.com/laravel/rust-framework).

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
