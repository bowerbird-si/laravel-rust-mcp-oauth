//! OAuth 2.1 sign-in for MCP servers in Laravel for Rust: discovery, client registration (CIMD and DCR), an approval page, rotating tokens and route middleware.
//!
//! ```
//! assert_eq!(laravel_rust_mcp_oauth::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod protocol;

pub mod fetch;

pub mod config;
pub mod error;
pub mod events;
pub mod hooks;
pub mod provider;
pub mod store;

pub mod clients;
pub mod http;

pub mod facade;
pub mod guard;
pub mod testing;

pub use config::McpOAuthConfig;
pub use events::{GrantCreated, GrantRevoked, RefreshTokenReplayed};
pub use facade::{Connection, McpOAuth};
pub use guard::{McpAuthenticate, McpGrant, McpTokens, McpUser};
pub use hooks::PersonalAccessToken;
pub use http::{AppDisplay, AppVerdict, ApprovalView, ScopeLine, UserDisplay};
pub use protocol::known_clients::KnownClient;
pub use provider::McpOAuthServiceProvider;

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_mcp_oauth::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
