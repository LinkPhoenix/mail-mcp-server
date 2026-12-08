# Architecture

```mermaid
flowchart LR
  Client[MCP client] -->|HTTPS /mcp| Proxy[Traefik]
  Browser[Mailbox owner] -->|HTTPS OAuth consent| Proxy
  Proxy --> HTTP[ASGI request boundary]
  HTTP --> MCP[Official MCP SDK]
  HTTP --> OAuth[OAuth service]
  MCP --> Scope[Tool scopes and configuration]
  OAuth --> DB[(SQLite and Fernet)]
  Scope --> IMAP[IMAP adapter with verified TLS]
  Scope --> Drafts[Encrypted draft store]
  Drafts --> DB
  Operator[Local operator CLI] --> Drafts
  Drafts -->|Approved claim| SMTP[SMTP adapter with verified TLS]
  IMAP --> Provider[Mail provider]
  SMTP --> Provider
```

`app.py` composes Starlette, Uvicorn and the official Python SDK. `http_security.py` validates Host, Origin and content before routing. SDK handling covers discovery, JSON-RPC, protocol negotiation, structured output and tool dispatch. OAuth grants and server-side drafts persist independently of HTTP requests.

One ASGI process owns rate-limit and browser consent state. SQLite provides inexpensive transactional claims and online backups. PostgreSQL would add operational cost for this single-instance use case. Multiple replicas would also require separate work on shared request state and provider concurrency.

`mailbox.py` references messages using folder, UIDVALIDITY, UID and a mailbox binding. Read operations use EXAMINE and BODY.PEEK. Recent and search results use descending UID windows. Each operation opens its own bounded connection so account credentials or mailbox selection cannot leak between callers. `drafts.py` claims each immutable, approved revision in SQLite before SMTP. A claimed draft stays claimed even if the worker shuts down before the send result is recorded.

```mermaid
sequenceDiagram
  participant C as MCP client
  participant S as Mail MCP server
  participant U as Mailbox owner
  participant M as IMAP provider
  C->>S: Discover resource and issuer
  C->>S: Register exact callback
  C->>U: Open authorization request with S256
  U->>S: Consent and enter mailbox secret
  S->>M: Verify mailbox login over TLS
  S-->>C: Authorization code via callback
  C->>S: Exchange code with verifier and resource
  S-->>C: Expiring bearer and rotating refresh grant
  C->>S: Bearer token and tool request
  S->>S: Verify resource, session and action scope
  S->>M: Execute authorized IMAP request
```

```mermaid
flowchart TD
  Request[Tool call] --> OAuth[Valid bearer and live session]
  OAuth --> Policy[Scope and enabled action]
  Policy --> Read[Read or permitted organization]
  Policy --> Draft[Stage encrypted draft]
  Draft --> Human[Operator checks immutable revision]
  Human --> Claim[Consume approval once]
  Claim --> Send[Submit over SMTP]
```
