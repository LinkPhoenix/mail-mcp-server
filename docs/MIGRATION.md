# Migration from upstream 0.1

Existing OAuth grants refer to the former resource and coarse scopes. Require relinking to avoid carrying their authorization state forward.

1. Stop the old application and snapshot its SQLite volume and keys. Preserve the old image, Compose files and configuration for rollback.
2. Use the separate modern filename `state-v2.sqlite3` or configure a new `MAIL_STATE_PATH`.
3. Configure the public HTTPS origin, freshly generated keys, exact callbacks, approved mailboxes and provider. Leave writes disabled during verification.
4. Update client URL from `/sse` to `/mcp`, refresh tool discovery, and authorize again. Relist mail to obtain UIDVALIDITY-bound references.
5. Verify the new service with a test mailbox before routing the main host to it.

Rollback restores the old application and its matching state snapshot and configuration. Files for the previous release remain in [the historical documentation](legacy/README.md).
