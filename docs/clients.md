# Clients

Assistants identify themselves to your server in one of two ways, and the crate supports both, so the assistants people use today can connect.

## Client ID Metadata Documents

The MCP specification's preferred way. The assistant's `client_id` is an HTTPS URL, such as `https://claude.ai/oauth/mcp-oauth-client-metadata`, that serves a JSON document with its name and callbacks. The crate fetches it, checks that the document names the same URL, and caches it for `MCP_OAUTH_METADATA_CACHE_HOURS` (24).

Anyone can start an authorization with any URL, so fetching is locked down:

- HTTPS on port 443 only, without a user name or password in the URL;
- the host must resolve to public addresses only, and the connection goes to an address that was checked, so DNS can't be switched in between;
- local names such as `localhost` and `*.internal` are refused before any lookup;
- no redirects, no proxy, no cookies, a 5-second timeout and at most 10 KB.

When a refresh fails for a passing reason (a timeout, a connection error, a 5xx), a cached copy younger than `MCP_OAUTH_METADATA_MAX_STALE_HOURS` (7 days) stands in. A 4xx answer or an invalid document clears the cached callbacks. A 15-second cache lock allows one refresh per client ID at a time, including the first fetch. If the lock is held, the request skips the fetch and uses the cached row within the same stale limit. Without a usable row the request shows a `temporarily_unavailable` problem page. A conditional write that loses to another writer uses the current database row.

For deployments with multiple workers, use a shared cache store that supports atomic locks so every worker takes the same lock.

Turn it off with `MCP_OAUTH_CIMD=false`.

## Dynamic registration

Clients that don't publish a document register themselves with `POST /oauth/register` (RFC 7591) and get a `client_id` starting with `mcp_c_`. Turn it off with `MCP_OAUTH_DCR=false`; the registration endpoint then disappears from the metadata.

At most `MCP_OAUTH_REGISTRATIONS_PER_HOUR` registrations per address (30).

## Public clients only

Every client is public (`token_endpoint_auth_method: none`) and proves itself with PKCE S256. A registration that asks for another method is answered as `none`.

Some published metadata documents declare `private_key_jwt`; this version doesn't support it. Those assistants connect through dynamic registration instead, as they do with other servers that accept only public clients.

## Callbacks

A callback (`redirect_uri`) must be one of:

- an HTTPS URL;
- `http://127.0.0.1`, `http://[::1]` or `http://localhost`, on any port, for programs on the person's computer;
- a private-use scheme, such as `cursor://anysphere.cursor-retrieval/oauth/callback`.

Refused: `javascript:`, `data:`, `file:` and similar schemes, plain HTTP to other hosts, fragments, user names in the URL, `..` segments, encoded slashes, ports that aren't numbers, and a query that already carries `code`, `state`, `iss` or `error`. A callback must match a registered one exactly; a loopback callback may differ only in its port.

## Known clients

The crate recognises Claude, Claude Code, ChatGPT, Codex, Cursor, VS Code, Gemini CLI and MCP Inspector, and shows them as verified on the approval page when the evidence holds (see [The approval page](approval-page.md)). Add your own:

```rust
use laravel_rust_mcp_oauth::KnownClient;

McpOAuthServiceProvider::<model::Users<User>>::new()
    .known_client(KnownClient::cimd("https://assistant.example/oauth/client.json", "Example Assistant"))
    .known_client(
        KnownClient::redirect_based("Other Assistant", "other")
            .redirect("https://other.example/oauth/callback"),
    )
```

Verification requires a selected HTTPS callback tied to a known client. A known registration that uses a loopback or private-use callback appears as a local program and shows the claimed name.

The list `mcp-oauth:clients` prints shows every client that has registered or connected, with its grants and when it was last used.
