# 7. A code is spent by its first exchange attempt

Date: 2026-12-04

## Context

Checking everything before claiming a code would let a client retry after a wrong verifier, but it needs
an attempt counter to stop guessing, and implementations sharing the same tables would disagree.

## Decision

The token endpoint claims the code first, atomically. Any failure after that (expired, wrong redirect URI,
wrong verifier, wrong resource, revoked grant) leaves the code spent. A second use revokes the tokens
issued from it.

## Consequences

No counter column and no guessing window. A client that sends a wrong verifier starts a new
authorization, which the person approves again.
