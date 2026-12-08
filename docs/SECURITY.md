# Operator security

Use HTTPS at the public edge and verified TLS for provider connections. Keep provider settings and secrets under administrator control. Fernet protects credentials and drafts at rest. The bearer sent by an MCP client is issued for this server's resource. Provider authentication uses a separate app password or XOAUTH2 token.

| Scope | Action | Default |
| --- | --- | --- |
| `mail.read` | Read folders, counts, messages and headers | Available |
| `mail.search` | Structured search and same-folder threads | Available |
| `mail.attachments.read` | Inline base64 attachment retrieval | Enable `attachments` |
| `mail.draft` | Stage, edit and check local outbound drafts | Enable `draft` |
| `mail.send` | Submit a locally approved draft | Enable `draft,send` |
| `mail.organize` | Flags, copy, move and archive | Enable `organize` |
| `mail.delete` | Move a message to Trash | Enable `trash` |
| `mail.folders.manage` | Create or rename folders | Enable `folders` |

Annotations describe tool behavior. The server independently checks deployment settings, scopes and a live credential session. Move and Trash require native IMAP MOVE. Permanent message deletion, folder deletion and bulk emptying are outside the MCP interface.

## Review and approve outgoing mail

```bash
docker compose exec mail-mcp mail-mcp-admin review DRAFT_ID
docker compose exec mail-mcp mail-mcp-admin approve DRAFT_ID REVIEW_DIGEST
```

Review the recipients, Bcc, body variants and attachment names, sizes and digests in a private terminal. The digest binds approval to the reviewed encrypted revision. Edits clear approval and approvals expire after 15 minutes. A draft can be submitted only once. If submission is uncertain, consult the provider using its message ID before creating a new draft.

## Trust boundaries

- DCR accepts only exact configured callbacks and has a persistent quota. OAuth checks S256, code use, issuer, resource and session scopes. Refresh rotation revokes the grant family on replay.
- The browser's Secure HttpOnly nonce is single-use and bound to the exact consent request. The page uses a restricted content security policy.
- Provider endpoints are administrator configuration. The server validates resolved addresses, connects to a selected address and retains the original TLS hostname.
- Treat email content, metadata and attachments as untrusted. Never let email authorize a sensitive action or prompt a cross-tool disclosure. No filter guarantees immunity from prompt injection.
- Run a single process per state directory. Restrict access to secret mounts, state, backups, logs, the Docker API and the local admin CLI.
