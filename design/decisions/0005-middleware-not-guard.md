# 5. Middleware, not only a request guard

Date: 2026-12-04

## Context

On Laravel for Rust 0.2 a `RequestGuard` can't shape its 401 (no `resource_metadata` challenge), and
`Authenticate::via` can't let a guest method such as `server/discover` through. MCP servers also turn
errors inside a tool into tool results, so a scope check in a tool loses the HTTP 403 challenge.

## Decision

`McpAuthenticate<U>` is the supported way to protect an MCP route. It checks the token, user and scopes
before the route runs and stores the grant and user in the request extensions. `McpGrant` and
`McpUser<U>` read them. `McpTokens<U>` is also exported as a plain guard. When a framework release lets
packages set the request user (laravel/rust-framework#340), the middleware sets it too.

## Consequences

Works on any route and any MCP server implementation. `Auth<User>` in tools waits for #340.
