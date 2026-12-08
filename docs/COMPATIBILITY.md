# Compatibility

References checked December 8, 2026. A documented client capability establishes a potential path. An integrated account test establishes compatibility for that specific version and settings.

| Client or feature | Status | Evidence or condition |
| --- | --- | --- |
| Official Python MCP SDK | Local protocol verification | Authenticated Streamable HTTP, handshake negotiation, modern server discovery and structured schemas tested with synthetic data. |
| ChatGPT custom MCP | Documented, hosted test pending | OAuth DCR with an eligible workspace. [Guide](integrations/CHATGPT.md) |
| ChatGPT Dots | Unverified | The private server must appear in this Dot's allowed app access list. [Guide](integrations/CHATGPT-DOTS.md) |
| Codex | Documented, client test pending | Remote Streamable HTTP with OAuth, subject to callback support. [Guide](integrations/CODEX.md) |
| OpenAI Agents SDK | Tested locally with 0.26.2 | MCPServerStreamableHttp discovered tools and called list_folders using an issued bearer against synthetic ASGI data. [SDK reference](https://openai.github.io/openai-agents-python/mcp/) |
| OpenAI Responses API | Documented, hosted test pending | Remote MCP URL and valid bearer in the authorization field. [Responses API](https://developers.openai.com/api/docs/guides/tools-connectors-mcp) |
| Claude and Claude Code | Documented, client test pending | Remote HTTPS or HTTP transport, subject to callback support. [Guide](integrations/CLAUDE.md) |
| Cursor or successor client | Documented, client test pending | Remote HTTP/OAuth support varies by build and callback. [MCP reference](https://cursor.com/docs/context/mcp) |
| OpenClaw | Documented, client test pending | Streamable HTTP with supplied authorization on a supported harness. [Runtime settings](https://docs.openclaw.ai/plugins/sdk-agent-harness/runtime-config) |
| SSE-only and stdio-only clients | Unavailable | Current container exposes Streamable HTTP. Legacy `/sse` returns 410. |
| CIMD and client assertions | Unavailable | This version implements exact-allowlisted OAuth DCR with public clients. |
| Provider OAuth login and automatic refresh | Unavailable | XOAUTH2 accepts independently obtained access tokens. |
| GMX | Preset verified, mailbox test pending | Official server and app-password settings. [Guide](providers/GMX.md) |
| Other providers | Endpoint presets and manual configuration | Protocol fixture tests verify local behavior. CI uses synthetic mail only. |

The SDK supports handshake-era negotiation through `2025-11-25` and the stateless `2026-07-28` envelope. Start verification with `list_folders` and bounded `list_emails` against a synthetic mailbox.
