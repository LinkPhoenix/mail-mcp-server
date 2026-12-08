# Verification

## Toolchain

| Component | Upstream | Modernized |
| --- | --- | --- |
| Python | 3.12, baseline 3.12.16 | 3.14.10 |
| Official MCP SDK | No dependency | 2.3.0 |
| HTTP server | Threaded Python HTTP server | Uvicorn 0.56.0 and Starlette 1.10.0 |
| Runtime type and schema validation | Hand-built schemas | Pydantic 2.14.4 |
| Cryptography | At least 42, baseline resolved 51.0.1 | 51.0.1 locked |
| Pytest | At least 8.2, baseline resolved 9.2.0 | 9.2.0 locked |
| Ruff and mypy | At least 0.5 and 1.10 | 0.17.6 and 2.4.1 locked |
| Dependencies | Floating pip solve | uv 0.13.8 and uv.lock |

Python 3.14 is a maintained series with verified target wheels and container support. The newer 3.15 series was not part of this verification. The Python lock is reproducible. Base images and the Dockerfile frontend are pinned by digest. Alpine's build-time security update resolves the latest signed packages in its stable repository.

## Tests and scans

- The isolated upstream Linux baseline passed 339 tests in 16.82 seconds.
- The fork passed 375 tests in 20.62 seconds in an isolated Linux container. OAuth, its HTTP boundary and encrypted draft handling reached 91.41% aggregate statement coverage. Ruff, mypy and the blocking Bandit gate passed.
- AMD64 and ARM64 images built and passed non-root, read-only filesystem, readiness and discovery smoke tests. ARM64 ran under the local emulator. Docker reported approximately 135 MB and 138 MB respectively.
- The modern fixtures exercise OAuth consent and replay, scopes, account isolation, stale message references, concurrent draft claims and SMTP partial or uncertain outcomes. Local network fixtures exercise verified TLS, IMAP EXAMINE and BODY.PEEK, SMTP STARTTLS, Bcc and XOAUTH2. No live mailbox is used.
- Gitleaks found no secrets in the tracked tree after replacing fixed sample credentials and request keys in tests with generated fixtures.
- Local pip-audit found no known vulnerabilities in the locked runtime Python dependencies.
- The initial Debian image scan flagged distro packages and vendored build tooling. The intermediate Alpine image still needed BusyBox, OpenSSL and SQLite updates. The updated Alpine AMD64 and ARM64 scans reported zero High or Critical advisories and zero secrets using Trivy 0.77.0. The dependency SBOM generated successfully as CycloneDX 1.6 with 30 components.
- CodeQL surfaced an ambiguous IMAP LIST parser expression and an implicit TLS minimum in the legacy listener. The parser now has disjoint alternatives, and the legacy TLS listener and provider sockets require TLS 1.2 or newer. The workflow rejects SARIF security severity scores of 7.0 or above. Two test-only URL assertions now compare exact components or configured values.
- Bandit has a blocking Medium/High gate. Lower-severity findings such as literal OAuth protocol values are reviewed separately. GitHub CI also defines CodeQL, a Gitleaks source scan and a CycloneDX dependency SBOM. The release workflow requires an explicit repository switch, manual dispatch, successful checks and a release environment.

## Benchmark

Run `uv run --locked python scripts/benchmark.py --iterations 1000`. It measures authenticated `list_folders` through ASGI against a deterministic fake IMAP peer, after 25 warm-ups, with logging disabled. It includes decoding and validation, SQLite credential lookup, tool execution and structured JSON serialization. Timing excludes public network, DNS, a provider connection and the client model.

On Windows AMD64 using Python 3.14.10, 1,000 sequential calls measured a median of **2.210 ms**, p95 **2.957 ms** and **442.0 calls/s**. These values come from a single local run and are not an end-to-end GMX latency claim.

To verify OpenAI Agents SDK discovery and tool execution with the same fixture, run:

```bash
uv run --locked --with 'openai-agents==0.26.2' --with 'mcp==2.3.0' python scripts/benchmark.py --agents-sdk-check
```

This exercised the Streamable HTTP client without invoking a hosted model.

See [compatibility](COMPATIBILITY.md) for client and provider evidence.
