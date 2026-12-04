# 4. A grace window for refresh retries

Date: 2026-12-04

## Context

RFC 9700 says a reused refresh token should revoke the grant. Real clients lose answers (a timeout, a
crash between sending and storing) and retry the refresh with the old token. A strict rule disconnects
them, and the person has to approve the app again.

## Decision

A rotated refresh token presented again within `refresh_grace_seconds` (default 120), whose successor is
still unused, revokes that successor and returns a fresh pair. Only hashes are stored, so the successor
itself can't be returned. Any other reuse revokes the whole grant.

## Consequences

A retrying client stays connected. An attacker who replays a stolen token within two minutes, before the
real client uses its successor, gets a pair, but the real client's next refresh then revokes the grant.
