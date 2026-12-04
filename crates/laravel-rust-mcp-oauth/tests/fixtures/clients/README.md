# Published client metadata

These responses were fetched on 2026-12-04. Tests use the stored JSON without accessing the network.

| Fixture | Published URL |
| --- | --- |
| `claude.json` | <https://claude.ai/oauth/mcp-oauth-client-metadata> |
| `claude-code.json` | <https://claude.ai/oauth/claude-code-client-metadata> |
| `claude-confidential.json` | <https://claude.ai/oauth/mcp-oauth-client-metadata/confidential_client> |
| `chatgpt.json` | <https://chatgpt.com/oauth/client.json> |
| `codex.json` | <https://chatgpt.com/oauth/codex/client.json> |
| `cursor.json` | <https://cursor.com/oauth/mcp-client.json> |
| `vscode.json` | <https://vscode.dev/oauth/client-metadata.json> |

The Claude confidential and ChatGPT documents declare `private_key_jwt`. They exercise the required
public-client parser rejection. ChatGPT's published HTTPS callback also supports redirect-based
recognition when used with dynamic registration. The Codex document is eligible on servers advertising
RFC 9207 issuer identification.

Cursor also uses a desktop callback documented by its maintainers.
[Cursor support](https://forum.cursor.com/t/oauth-redirect-uri-changed-from-cursor-to-http-localhost-for-streamable-http-mcp/165019/6)

Gemini CLI and MCP Inspector use local callbacks. Their names are used for look-alike warnings and
analytics. A local callback does not prove which app is listening.
[Gemini CLI](https://github.com/google-gemini/gemini-cli/blob/main/docs/tools/mcp-server.md)
[MCP Inspector](https://github.com/modelcontextprotocol/inspector/blob/main/clients/cli/README.md)
