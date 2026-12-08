# Deployment

Build from a reviewed commit with Docker Compose v2 on a single Docker engine. Use the example variables for the public host, provider, allowed accounts and allowed callbacks. Generate keys with `python3 scripts/init_secrets.py secrets` and make each file readable by container UID 10001.

Use `compose.yaml` and `compose.traefik.yaml` together with your local environment file. Validate the resolved config before bringing up the service. See the [README](../README.md), [Portainer](deployment/PORTAINER.md) and [Traefik](deployment/TRAEFIK.md). The service port stays private. Keep untrusted containers off the proxy network.

Check `GET /healthz` and `GET /readyz`. Readiness checks SQLite. Verify that an unauthenticated MCP call returns an OAuth challenge and that discovery names your public HTTPS resource. Use an authorized synthetic mailbox for the first client check.

## Monitoring

Structured logs carry request IDs, fixed event names, result categories and elapsed milliseconds. Track repeated 401, 403, 429 and 5xx responses and backend failures. Compose rotates JSON logs. Keep OAuth query strings and request headers out of ingress logs. Use a separate read-only canary for provider availability.

## Recovery

Mount a private backup directory writable by UID 10001 and run `mail-mcp-admin backup /backups/state-v2.sqlite3`. Back up key files separately. Restore the state and matching keys with the server stopped. Preserve file ownership and mode 0700 on the state directory. Revoke sessions after restoring an older snapshot, since it can restore obsolete grants.

For Fernet rotation, stop the service and take a backup, mount the new key separately and run `mail-mcp-admin rotate-key /run/secrets/new_fernet_key --offline` in a one-shot container with the old key and state volume. Switch key files after success. This invalidates outstanding draft approvals. Rotate signing and cookie keys by replacing the files and relinking. Signing-key rotation invalidates old mailbox references.

Use `mail-mcp-admin revoke-all` to revoke server grants. Revoke the provider app password separately if needed. Monitor database quota. Completed drafts remain stored for deduplication.
