# 3. Opaque, hashed tokens with configurable prefixes and tables

Date: 2026-12-04

## Context

Access tokens can be JWTs, encrypted blobs or opaque random strings. JWTs and encrypted tokens can't be
withdrawn before they expire without a lookup anyway, and encrypted tokens die when the app key rotates.

## Decision

Codes and tokens are 256-bit random strings with a type prefix (`<prefix>at_`, `rt_`, `ac_`). Only their
SHA-256 hex digests are stored. Token prefix, client ID prefix and table prefix are configurable.

## Consequences

Every protected request reads the token row, which also gives immediate revocation. A leaked database
gives no usable tokens. Secret scanners can recognise the prefixes. An application can share the tables
with another implementation of the same resource and schema, and grants keep working in both directions.
