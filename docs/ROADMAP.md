# Modernization roadmap

1. Preserve the upstream baseline and review source, deployment and operational boundaries.
2. Lock a maintained Python toolchain and add the official MCP SDK. Use stateless Streamable HTTP at `/mcp`. Remove the obsolete HTTP listener from deployment entry points.
3. Enforce OAuth resource binding and read-only defaults. Reuse SQLite and Fernet, add exact redirect and mailbox allowlists, and bound registration, token exchange and SMTP approval state.
4. Keep credential entry in the browser or operator environment. Place an explicit administrative policy in front of mail sockets and apply scope and capability checks on each tool call.
5. Establish UIDVALIDITY-based identifiers, bounded reads, cursor search and consent for outbound mail. Preserve safe upstream service behavior and cover provider variants with fixtures.
6. Build a non-root container, compose and proxy configurations, immutable CI hooks and explicit release gates. Document operational controls and re-linking.
7. Run isolated regression, protocol and concurrency tests. Record scan, performance and compatibility evidence and open a draft PR for the fork.

Acceptance evidence belongs in [verification](VERIFICATION.md) and [compatibility](COMPATIBILITY.md). Live provider and hosted-client certification requires an authorized test mailbox and the target account's entitlements.

## Follow-up candidates

- Validate GMX and hosted ChatGPT with a dedicated mailbox, then check whether the target Dot can attach the private plugin.
- Add provider-side OAuth enrollment and renewal behind per-provider application registration.
- Evaluate allowlisted CIMD, retention controls for completed drafts and attachment part streaming for very large messages.
- Evaluate a reviewed operator-only workflow for permanent actions. Keep unattended deletion disabled.
