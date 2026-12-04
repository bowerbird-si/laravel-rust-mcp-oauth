//! OAuth 2.1 sign-in for MCP servers in Laravel for Rust: discovery, client registration (CIMD and DCR), an approval page, rotating tokens and route middleware.
//!
//! ```
//! assert_eq!(laravel_rust_mcp_oauth::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

// Modules under construction sit behind temporary `dev-*` features, so a half-written module
// doesn't break the others' builds. The features go away before the first release.

#[cfg(feature = "dev-protocol")]
pub mod protocol;

#[cfg(feature = "dev-fetch")]
pub mod fetch;

#[cfg(feature = "dev-foundation")]
pub mod config;
#[cfg(feature = "dev-foundation")]
pub mod error;
#[cfg(feature = "dev-foundation")]
pub mod events;
#[cfg(feature = "dev-foundation")]
pub mod hooks;
#[cfg(feature = "dev-foundation")]
pub mod provider;
#[cfg(feature = "dev-foundation")]
pub mod store;

#[cfg(feature = "dev-http")]
pub mod clients;
#[cfg(feature = "dev-http")]
pub mod http;

#[cfg(feature = "dev-guard")]
pub mod facade;
#[cfg(feature = "dev-guard")]
pub mod guard;
#[cfg(feature = "dev-guard")]
pub mod testing;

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
