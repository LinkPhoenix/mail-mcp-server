# Traefik

The overlay joins an existing external Docker network. Configure the HTTPS entrypoint and TLS resolver. Preserve the public Host and forward to port 8000 on the Docker network.

Route the entire hostname so `/mcp`, `/.well-known/*` and `/oauth/*` share the same origin. Preserve Authorization and MCP negotiation headers. Avoid a buffering or retry middleware on MCP calls. Restrict trusted forwarded headers to known proxies and omit query strings and authorization headers from logs.

[Traefik Docker provider](https://doc.traefik.io/traefik/providers/docker/) · [Cloudflare setup](CLOUDFLARE.md)
