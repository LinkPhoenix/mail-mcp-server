# Cloudflare

If Cloudflare proxies the hostname, use **Full (strict)** and a valid origin certificate. Restrict the origin to trusted ingress as appropriate.

Bypass cache for `/mcp`, `/oauth/*` and `/.well-known/*`. Preserve Host, Authorization, Accept and MCP version headers. Keep interactive browser challenges away from machine-to-machine requests. Limit OAuth and request volume with rules compatible with your client. Test on a synthetic mailbox.

Streamable HTTP uses stateless JSON responses. OAuth codes, bearer tokens and mail data belong outside cache and edge logs. If a mail operation exceeds proxy timings, reduce mailbox operation limits and check provider connectivity.

[Cloudflare Full (strict)](https://developers.cloudflare.com/ssl/origin-configuration/ssl-modes/full-strict/) · [Cache rules](https://developers.cloudflare.com/cache/how-to/cache-rules/) · [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/latest/basic/transports)
