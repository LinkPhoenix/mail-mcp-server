# Threat model

| Boundary | Threat | Controls | Residual risk |
| --- | --- | --- | --- |
| MCP client to HTTPS edge | Unauthorized use, malformed messages | TLS, exact Host and Origin, size bounds, bearer validation, tool scopes | Misconfigured proxies or clients can record private data |
| OAuth browser consent | CSRF, guessing, callback confusion | One-time nonce, CSP, exact callback, rate-limit and registration quota | Trusted clients and users must inspect consent |
| OAuth grant to mailbox session | Replay, cross-account reads, scope escalation | Resource and issuer binding, short lifetime, hashed one-time codes, refresh rotation, session revocation | A stolen live bearer grants its scopes until expiry or revocation |
| Mail data to model | Prompt injection, data exposure | Structured data, no remote loading, read-only defaults, local approval for SMTP | A client or another connected tool may still act on untrusted content |
| App to provider | SSRF, DNS rebinding, server impersonation | Operator-owned FQDN, validated address and verified TLS, explicit CIDRs | Operator controls DNS, egress routes, trust roots and private mail servers |
| State and local operator | Theft, tampering, duplicate mail | Fernet, transactions, approval bound to a snapshot, single-use submission | A compromised host can access keys and private data. SMTP acceptance does not prove delivery |
| Build and runtime | Dependency compromise, secret publication | Locked inputs, non-root and read-only container, pinned workflows, scanners, SBOM, gated release | Upstream advisories and runner entitlements require ongoing review |

See [operator security](SECURITY.md) and [deployment](DEPLOYMENT.md).
