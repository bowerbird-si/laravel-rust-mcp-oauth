# 6. No dependency on first-party MCP

Date: 2026-12-04

## Context

Laravel's first-party MCP server for Rust (laravel/rust-framework#321) is open and unreleased, and a
competing design exists. Its README says OAuth isn't included.

## Decision

The crate doesn't depend on a framework `mcp` feature and has no MCP type in its public API. A CI job
builds an example against the first-party branch, pinned to a commit and resolved against the crate's
framework version. It doesn't block releases until a framework release includes MCP.

## Consequences

Changes in the first-party design can't break the crate. If Laravel ships OAuth for MCP, existing users
get bug fixes and a tested migration guide, and new features stop.
