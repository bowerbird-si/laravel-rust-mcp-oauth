//! The OAuth and MCP authorization rules, as plain functions and types.
//!
//! Nothing in this module imports `laravel`: it is pure Rust, unit- and property-tested on its own.
//! The HTTP layer calls it.

pub mod challenge;
pub mod cimd;
pub mod dcr;
pub mod guest;
pub mod known_clients;
pub mod metadata;
pub mod names;
pub mod pkce;
pub mod redirect_uri;
pub mod resource;
pub mod rotation;
pub mod scope;
pub mod secret;
