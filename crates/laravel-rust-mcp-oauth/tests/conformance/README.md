# OAuth HTTP conformance vectors

Replay each JSON file against a fresh server with default OAuth settings and a
guarded MCP route at `/mcp`. Keep cookies for the duration of a file and leave
HTTP redirects unfollowed. The authorization flow uses the fixture's
`GET /test/sign-in` endpoint, which signs in a test account and returns 204.
Other implementations can map that step to their test sign-in procedure.

Each file has a `name` and an ordered array of `steps`. Every step has a
`name`, `request`, and `expect`, with optional `capture`.

- `request` has a `method`, an origin-relative `path`, optional `headers`
  and `query` objects, and an optional `body`. Use `{"json": …}` for JSON or
  `{"form": {…}}` for URL-encoded string fields. The runner sets the matching
  content type and encodes query and form fields after variable substitution.
- `expect.status` is the HTTP status code. Optional `headers`, `json`, and
  `location_query` map header names, RFC 6901 JSON Pointers, and decoded
  redirect query keys to checks. Use `{"equals": …}` for exact values,
  `{"contains": "…"}` for substrings, `{"absent": true}` for missing values,
  and `{"type": "number"}` or `{"type": "string"}` for type checks.
- `capture` maps variable names to string sources for subsequent steps.
  Use `{"json": "/client_id"}` for a JSON Pointer,
  `"location_path"` for the path from the resolved Location header,
  `{"location_query": "code"}` for a decoded redirect query value, or
  `{"body_between": ["start", "end"]}` for text between literal delimiters.

The runner defines `${origin}` as the application URL without a trailing slash.
Use `${name}` in request strings and expected values to insert a captured
value. Captures contain runtime credentials and should never appear in logs.

The Streamable HTTP request shapes were checked against the
[official TypeScript SDK](https://github.com/modelcontextprotocol/typescript-sdk/blob/main/packages/client/src/client/streamableHttp.ts).
