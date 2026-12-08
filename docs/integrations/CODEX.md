# Codex

Register the service with `codex mcp add mail --url https://mail-mcp.example.com/mcp`. Configure the exact callback provided by the target Codex surface before using its MCP OAuth login. Run `codex mcp list` to check configuration. Clients offering fixed HTTP loopback callbacks must use the exact same IP, path and port on each login. Codex Streamable HTTP also supports a bearer sourced from an environment variable.

A full authenticated Codex session has not been verified for this fork. [Codex MCP documentation](https://developers.openai.com/codex/mcp)
