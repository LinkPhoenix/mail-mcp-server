# Changelog

## 0.2.0 — Unreleased

- Forked upstream 0.1.0 at `3551efdc4fe2b26d9fad8b02b6c271e8fb8e3c29`.
- Adopted uv and the official Python SDK with secured Streamable HTTP at `/mcp`.
- Added read-only defaults, granular scopes, exact OAuth callback allowlists and mailbox identity restrictions.
- Added bounded UIDVALIDITY-based reads, cursor search, thread lookup and provider presets.
- Added encrypted drafts, local approval, single-claim SMTP submission and opt-in mailbox organization.
- Added non-root Compose and Traefik packaging, offline administration and gated CI.
- Client URLs, OAuth state and message references require [migration](docs/MIGRATION.md).
