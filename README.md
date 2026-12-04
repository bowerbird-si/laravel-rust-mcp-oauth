# laravel-rust-mcp-oauth

<!-- kit:badges -->
[![CI](https://img.shields.io/github/actions/workflow/status/bowerbird-si/laravel-rust-mcp-oauth/ci.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI)](https://github.com/bowerbird-si/laravel-rust-mcp-oauth/actions/workflows/ci.yml) [![status: pre-release](https://img.shields.io/badge/status-pre--release-orange?style=flat)](#status-and-licence) [![docs](https://img.shields.io/badge/docs-guide-blue?style=flat&logo=readthedocs)](docs/index.md) [![MSRV 1.99](https://img.shields.io/badge/MSRV-1.99-blue?style=flat&logo=rust)](#compatibility) [![Licence: MIT](https://img.shields.io/badge/licence-MIT-blue?style=flat)](LICENSE)
<!-- /kit:badges -->

OAuth 2.1 sign-in for MCP servers in Laravel for Rust: discovery, client registration (CIMD and DCR), an approval page, rotating tokens and route middleware.

**Status:** in development, not released yet.

## Quick start

```toml
[dependencies]
laravel-rust-mcp-oauth = { git = "https://github.com/bowerbird-si/laravel-rust-mcp-oauth" }
```

```rust
//! Quick start: the README shows this program, and CI builds and runs it.

fn main() {
    println!("laravel-rust-mcp-oauth {}", laravel_rust_mcp_oauth::version());
}
```

The same program is [`crates/laravel-rust-mcp-oauth/examples/quickstart.rs`](crates/laravel-rust-mcp-oauth/examples/quickstart.rs);
CI builds and runs it.

## Installation and configuration

See the [guide](docs/index.md).

## Compatibility

<!-- kit:compatibility -->
| Crate | Framework | MSRV |
| --- | --- | --- |
| `laravel-rust-mcp-oauth` | `laravel-rust` 0.2 | 1.99 |
<!-- /kit:compatibility -->

<!-- kit:counts -->
126 tests (counted by `kit readme`)
<!-- /kit:counts -->

## Contributing

Issues and pull requests are welcome, of any size: bug reports, failing test cases, docs fixes, new
features. Contributions written with AI coding agents are welcome too; please say what you checked. Run
`scripts/kit ci` before opening a pull request, and see [CONTRIBUTING.md](CONTRIBUTING.md). If you aren't
sure, open an issue first.

## Credits

Built for Laravel for Rust.

## Status and licence

Maintenance status: active. MIT licensed, see [LICENSE](LICENSE).

Community package, not affiliated with Laravel.
