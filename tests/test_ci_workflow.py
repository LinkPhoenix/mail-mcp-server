from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_ci_keeps_quality_and_container_scan_gates() -> None:
    workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for check in (
        "uv sync --locked",
        "ruff check",
        "ruff format --check",
        "mypy src",
        "pytest -q",
        "pip-audit",
        "bandit",
        "gitleaks",
        "trivy-action",
        "cyclonedx-py",
        "smoke_container.py",
        "ubuntu-24.04-arm",
        'exit-code: "1"',
    ):
        assert check in workflow
    assert "--push" not in workflow
    assert "packages: write" not in workflow


def test_release_is_manual_and_security_gated() -> None:
    workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
    for gate in (
        "workflow_dispatch:",
        "MAIL_MCP_RELEASE_ENABLED",
        "github.ref_type == 'tag'",
        "needs: [validate, analyze]",
        "environment: release",
        "ghcr.io/",
        "linux/amd64,linux/arm64",
        "cosign sign",
        "--verify-tag --generate-notes --draft",
    ):
        assert gate in workflow
    assert "  push:" not in workflow


def test_external_actions_are_pinned_to_full_commits() -> None:
    for path in (ROOT / ".github/workflows").glob("*.yml"):
        for target in re.findall(r"uses:\s+([^\s#]+)", path.read_text(encoding="utf-8")):
            if not target.startswith("./"):
                assert re.fullmatch(r"[^@]+@[0-9a-f]{40}", target), (path, target)
