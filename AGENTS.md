# Mail MCP Server agent instructions

- Use the Python patch pinned in `.python-version`, uv and `uv.lock`. Run Ruff, mypy and Pytest as applicable.
- Keep transport, OAuth, mail adapters, tool authorization and local administration separate. Follow the [architecture](docs/ARCHITECTURE.md).
- Maintain a read-only default. Add explicit output schemas, accurate annotations and server-side authorization with new tools. Use fixture mailboxes and credentials.
- Keep provider addresses under administrator control, validate their resolved addresses and require verified TLS. Never log private message data, secrets, OAuth query strings or request bodies.
- Preserve the original license and attributions. Never mutate the upstream repository or publish releases or images without explicit authorization.
- Record which clients, providers and platforms were tested in [compatibility](docs/COMPATIBILITY.md).
