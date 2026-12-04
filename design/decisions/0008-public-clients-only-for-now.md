# 8. Public clients only, for now

Date: 2026-12-04

## Context

Some published client metadata documents declare `token_endpoint_auth_method: private_key_jwt` with a
`jwks_uri` (ChatGPT's, and a confidential variant of Claude's, as fetched on 2026-12-04). Supporting them
means fetching and caching a JWKS, verifying signed client assertions at the token endpoint, and replay
protection for assertion IDs.

## Decision

Version 0.1 supports public clients only and advertises `token_endpoint_auth_methods_supported: ["none"]`.
A metadata document that declares another method is refused. Clients that publish such a document still
connect through dynamic registration, as public clients, using their published callback, which is how
existing servers that only accept public clients work with them today.

## Consequences

Fewer moving parts in the first release. `private_key_jwt` for metadata-document clients is the first
candidate for a later minor version; the fixtures for both documents are already in the tests.
