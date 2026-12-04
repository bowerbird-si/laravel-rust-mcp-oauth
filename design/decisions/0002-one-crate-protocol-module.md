# 2. One crate, with a framework-free protocol module

Date: 2026-12-04

## Context

Framework-agnostic OAuth cores for Rust already exist. What Laravel for Rust applications lack is the
Laravel-shaped part: the service provider, the app's own sign-in and session, overridable views,
migrations, config sections, commands, events and test helpers.

## Decision

Ship one crate. The protocol rules (PKCE, redirect URIs, CIMD and DCR validation, scopes, resource,
metadata and the challenge header) live in a `protocol` module with no `laravel` imports, unit- and
property-tested on their own. Refresh rotation lives in the store and is tested through its database
transactions.

## Consequences

One public API and one release to maintain. Splitting out a core later costs little, because the
`protocol` module already has no framework dependency.
