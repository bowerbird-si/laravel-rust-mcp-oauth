//! OAuth 2.1 sign-in for MCP servers in Laravel for Rust: discovery, client registration (CIMD and DCR), an approval page, rotating tokens and route middleware.
//!
//! ```
//! assert_eq!(laravel_rust_mcp_oauth::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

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
