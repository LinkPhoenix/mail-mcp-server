from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _documentation_paths() -> list[Path]:
    current = [
        path
        for path in (ROOT / "docs").rglob("*.md")
        if "legacy" not in path.relative_to(ROOT).parts
    ]
    return [
        ROOT / "AGENTS.md",
        ROOT / "README.md",
        ROOT / "INTEGRATIONS.md",
        ROOT / ".env.example",
        *current,
    ]


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def test_configuration_reference_covers_environment_variables() -> None:
    config = _read(ROOT / "docs/CONFIGURATION.md")
    names = re.findall(r"^([A-Z][A-Z_]+)=", _read(ROOT / ".env.example"), re.M)
    assert names
    for name in names:
        assert name in config


def test_documentation_links_resolve():
    for path in _documentation_paths():
        for link in re.findall(r"\]\(([^ )]+)\)", _read(path)):
            if "://" in link or link.startswith("#"):
                continue
            assert (path.parent / link.split("#", 1)[0]).exists(), (path, link)


def test_dots_verification_and_deprecated_endpoint_are_explicit():
    dots = _read(ROOT / "docs/integrations/CHATGPT-DOTS.md")
    assert "has not been verified" in dots
    compatibility = _read(ROOT / "docs/COMPATIBILITY.md")
    assert "/sse" in compatibility and "410" in compatibility
    assert "Unverified" in compatibility


def test_documentation_has_no_obvious_real_sensitive_values() -> None:
    combined = "\n".join(_read(path) for path in _documentation_paths())

    assert not re.search(r"\b\d{3}-\d{2}-\d{4}\b", combined)
    assert not _contains_luhn_credit_card(combined)
    assert "password123" not in combined.lower()
    assert "BEGIN PRIVATE KEY" not in combined

    for name, value in _env_assignments(combined):
        if not _looks_sensitive_env_name(name) or value in {"", "false", "true"}:
            continue
        assert _is_placeholder_value(value), f"{name} must use placeholder-safe documentation"


def test_documentation_has_no_obvious_production_configuration() -> None:
    combined = "\n".join(_read(path) for path in _documentation_paths())

    assert (
        dict(_env_assignments(_read(ROOT / ".env.example")))["MAIL_HOSTNAME"]
        == "mail-mcp.example.com"
    )
    assert "test-mailbox@example.com" in combined
    assert not re.search(r"https://(?![^/\s]*example\.com)[^/\s]*\.(?:corp|internal)\b", combined)
    assert not re.search(
        r"\b(?:10|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b", combined
    )


def _env_assignments(text: str) -> list[tuple[str, str]]:
    assignments = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, value = stripped.split("=", 1)
        if re.fullmatch(r"[A-Z][A-Z0-9_]+", name):
            assignments.append((name, value.strip()))
    return assignments


def _looks_sensitive_env_name(name: str) -> bool:
    sensitive_names = {
        "OAUTH_SIGNING_KEY",
        "OAUTH_COOKIE_SECRET",
        "OAUTH_ENCRYPTION_KEY",
        "MCP_COMPAT_IMAP_PASSWORD",
        "MCP_COMPAT_SMTP_PASSWORD",
    }
    return name in sensitive_names or name.endswith("_PASSWORD")


def _is_placeholder_value(value: str) -> bool:
    placeholder_markers = (
        "<",
        "replace-with",
        "example",
        "fake",
        "your-",
        "YOUR_",
        "$",
        "/run/secrets/",
    )
    return any(marker in value for marker in placeholder_markers)


def _contains_luhn_credit_card(text: str) -> bool:
    for match in re.finditer(r"\b(?:\d[ -]?){13,19}\b", text):
        digits = re.sub(r"\D", "", match.group(0))
        if len(digits) < 13:
            continue
        if _luhn_valid(digits):
            return True
    return False


def _luhn_valid(digits: str) -> bool:
    total = 0
    parity = len(digits) % 2
    for index, char in enumerate(digits):
        digit = int(char)
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0
