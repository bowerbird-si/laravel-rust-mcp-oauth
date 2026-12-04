# Security

This page lists what the crate does against each attack on an MCP sign-in, and how to report a vulnerability.

| Attack | What the crate does |
| --- | --- |
| An app pretends to be Claude or ChatGPT | The approval page names apps by evidence (their metadata URL or callback), labels unreviewed apps, and tells the person to cancel when a name imitates a known one, also with look-alike letters. Every connection needs a person's click |
| A stolen authorization code | PKCE S256 is required. Codes work once, live 5 minutes and are bound to the client, callback, challenge, resource and scopes. A second use revokes what the first one got |
| A stolen refresh token | Tokens rotate on every refresh. An old one coming back outside a 2-minute retry window revokes the whole grant |
| A code sent to the wrong place | Callbacks must match a registered one exactly. Errors before the client and callback are trusted never redirect. Dangerous schemes, user names in URLs and `..` tricks are refused |
| A token for another server | Tokens are bound to your MCP resource (RFC 8707). Redirects back carry `iss` (RFC 9207) |
| Cross-site requests and framing | The approval form has a CSRF token, and the page can't be framed or cached. The redirect that carries a code sends no `Referer` |
| Reaching your network through a metadata URL | Fetching uses HTTPS on 443 only and public addresses only, checked after resolution, with the connection pinned to them. No redirects, proxies or cookies, 5 seconds, 10 KB |
| A forged `Host` header | Every advertised URL comes from `APP_URL`, never from the request |
| DNS rebinding against `/mcp` | `McpAuthenticate` refuses browser origins other than `APP_URL`'s and the ones you allow |
| Flooding the endpoints | Per-address limits on authorization (before any fetch), registration and tokens; per-account limits on approvals |
| A database leak | Only SHA-256 digests of 256-bit random tokens are stored |
| Tokens in logs | Tokens, codes and verifiers are never logged, and print as `[redacted]` |
| A suspended user keeps access | Your `can_use` hook runs on every request; `revoke_all` ends every connection |
| A database outage logging everyone out | A token that can't be checked gets 503, not 401 |

## Reporting a vulnerability

Please report it privately through [GitHub's private vulnerability reporting](https://github.com/bowerbird-si/laravel-rust-mcp-oauth/security/advisories/new), not in a public issue. See [SECURITY.md](https://github.com/bowerbird-si/laravel-rust-mcp-oauth/blob/main/SECURITY.md).
