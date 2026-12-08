# Initial upstream audit

Reviewed December 8, 2026 at `3551efdc4fe2b26d9fad8b02b6c271e8fb8e3c29`. Scope includes Python source, tests, Docker and Compose, GitHub Actions, operational documentation and the May upstream reviews. Evidence is based on source and an isolated upstream test run. No mailbox, client account or production service was probed.

## Architecture and baseline

The threaded standard-library HTTP server multiplexes JSON-RPC, OAuth, HTML consent and audit events. The adapter and service modules already separate SMTP, IMAP and capability checks. OAuth uses a single SQLite connection under an RLock, HMAC-signed access tokens and Fernet credential encryption. Mail sessions are opened per operation. The only declared runtime dependency is cryptography (minimum 42). Tooling uses Python 3.12, Pytest (minimum 8.2), Ruff (minimum 0.5) and mypy (minimum 1.10). There was no dependency lock or SBOM.

The existing test suite covers milestone behavior through mocks and local HTTP, including OAuth, permissions, MIME and packaging. The isolated baseline passed all 339 tests in 16.82 seconds on Linux, CPython 3.12.16 and the resolved dependency floors listed in [verification](VERIFICATION.md). The manual compatibility suite requires a separate mailbox and was excluded from the baseline. Upstream PRs #1–20 cover milestones, Docker publishing, tool schemas, licensing and security reviews. Open issue [#21](https://github.com/mrworf/imap-smtp-mcp/issues/21) requests explicit mailbox identity allowlisting.

## Findings and modernization priorities

| Level | Source evidence | Effect and remediation |
| --- | --- | --- |
| Critical | No confirmed Critical finding in the reviewed configuration | Treat the report as a source-based review with limited deployment evidence. |
| High | `oauth.py` validates access token claims independently of the session's scopes. Key strength depended on deployment mode. | Require strong secrets, bind granted scopes to session state and invalidate legacy authorization state at cutover. |
| High | `oauth.py` reads and revokes refresh records in separate commits. | Consume and replace refresh grants atomically, and invalidate their session on verified replay. |
| High | `server.py` uses a thread per connection with no end-to-end request budget. DCR has no durable registration cap. | Adopt bounded ASGI serving, bounded request bodies, quotas and timeouts. |
| High | `write_tools.py` falls back to mailbox-wide EXPUNGE. `send_tools.py` sends directly without a durable approval or submission claim. | Avoid broad expunge and require a human approval and single-use send claim. |
| Medium | `oauth.py` accepts mailbox credentials after registration, with no mailbox identity allowlist. | Require administrator-approved identities before provider authentication on public deployments. |
| Medium | `read_tools.py` retrieves entire MIME messages before limiting output, and fetches RFC822 in a writable selection. | Use EXAMINE and bounded BODY.PEEK fetches, stable UIDVALIDITY references and shaped outputs. |
| Medium | `imap_adapter.py` lacks socket timeouts and retries login errors. Provider addresses have no egress policy. | Pin validated addresses while retaining TLS identity and bound mail I/O. |
| Medium | `send_tools.py` accepts sender identity from the OAuth form. Error metadata can contain mailbox search terms. | Bind sender to configured/verified identity and log fixed fields only. |
| Medium | `server.py` hand-builds MCP discovery, version negotiation and JSON-RPC at `/sse`. | Use a locked version of the official SDK at `/mcp`. |
| Low | Docker builds floating wheels. The CI job publishes images on main and uses mutable action tags. | Lock builds and gate publication separately from normal CI. |
| Low | Search aliases and input/output schemas are maintained in parallel. Historical docs describe the old endpoint. | Generate tool schemas from typed interfaces and provide a migration path. |

Observations in the May reports were checked against this source snapshot. Some previously reported gaps already have controls, including redirect allowlist matching, strict TLS in the adapters and bounded in-memory OAuth auxiliary maps. Exact provider behavior and proxy configuration require separate verification.

References: [upstream history](https://github.com/mrworf/imap-smtp-mcp/commits/main/), [MCP transport](https://modelcontextprotocol.io/specification/latest/basic/transports), [MCP authorization](https://modelcontextprotocol.io/specification/latest/basic/authorization).
