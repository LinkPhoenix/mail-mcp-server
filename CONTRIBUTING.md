# Contributing

Use the Python version in `.python-version` and uv. Keep changes and verification scoped and preserve original copyright notices.

```bash
uv sync --locked --group audit
uv run --locked ruff check src scripts
uv run --locked ruff format --check src scripts
uv run --locked mypy src
uv run --locked pytest -q
```

Use synthetic mail and explicit test-only secrets. Network tests use isolated loopback fixtures. Updates to a tool should cover its output schema, annotations, authorization and expected failure behavior. Report confidential defects through [SECURITY.md](SECURITY.md).
