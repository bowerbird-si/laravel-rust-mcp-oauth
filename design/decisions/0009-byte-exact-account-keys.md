# 9. Byte-exact account keys

Date: 2026-12-04

## Context

The grant table stores string account IDs as text. `utf8mb4_bin` compares text case-sensitively on
MySQL and MariaDB, but treats trailing spaces as padding. Account IDs that differ by a trailing space
must identify separate accounts.

## Decision

Use the schema builder's table collation. MySQL uses `utf8mb4_0900_bin` and MariaDB uses
`utf8mb4_nopad_bin`. Both treat trailing spaces as significant and preserve the existing string types
and indexes. PostgreSQL and SQLite use their default exact text equality.

The same table collations cover public client IDs, pending IDs, internal IDs and their foreign keys,
and hashes. Pending IDs reject spaces at the endpoint. Code and token hashes are always 64 lowercase
hexadecimal characters.

## Consequences

MySQL requires a version with `utf8mb4_0900_bin` (8.0.17 or newer). MariaDB needs
`utf8mb4_nopad_bin` and a `mariadb://` connection URL to select that dialect. Application-owned
tables must use equivalent equality rules. Tables already created with a space-padding collation
need a schema update before use.
