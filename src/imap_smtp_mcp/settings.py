from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from os import environ
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.fernet import Fernet

from .attachments import AttachmentPolicy
from .config import (
    AppConfig,
    AppMetadata,
    ConfigError,
    EndpointConfig,
    OAuthConfig,
    ProtocolMode,
    ServerConfig,
)

ACTIONS = {
    "draft": "mail.draft",
    "send": "mail.send",
    "organize": "mail.organize",
    "trash": "mail.delete",
    "folders": "mail.folders.manage",
    "attachments": "mail.attachments.read",
}
READ_SCOPES = ("mail.read", "mail.search")
PRESETS = {
    "gmx": ("imap.gmx.com", "mail.gmx.com", 587),
    "gmx-de": ("imap.gmx.net", "mail.gmx.net", 587),
    "gmail": ("imap.gmail.com", "smtp.gmail.com", 587),
    "outlook": ("outlook.office365.com", "smtp-mail.outlook.com", 587),
    "microsoft365": ("outlook.office365.com", "smtp.office365.com", 587),
    "yahoo": ("imap.mail.yahoo.com", "smtp.mail.yahoo.com", 465),
    "icloud": ("imap.mail.me.com", "smtp.mail.me.com", 587),
    "fastmail": ("imap.fastmail.com", "smtp.fastmail.com", 465),
    "zoho": ("imap.zoho.com", "smtp.zoho.com", 587),
    "infomaniak": ("mail.infomaniak.com", "mail.infomaniak.com", 587),
    "hostinger": ("imap.hostinger.com", "smtp.hostinger.com", 465),
    "ovh-mxplan": ("ssl0.ovh.net", "ssl0.ovh.net", 465),
}
Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def _csv(name: str) -> tuple[str, ...]:
    return tuple(
        dict.fromkeys(value.strip() for value in environ.get(name, "").split(",") if value.strip())
    )


def _number(name: str, default: int, lower: int, upper: int) -> int:
    try:
        value = int(environ.get(name, str(default)))
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if not lower <= value <= upper:
        raise ConfigError(f"{name} is outside the permitted range")
    return value


def _flag(name: str) -> bool:
    value = environ.get(name, "false").lower()
    if value not in ("true", "false"):
        raise ConfigError(f"{name} must be true or false")
    return value == "true"


def _secret(name: str) -> str:
    value, filename = environ.get(name), environ.get(f"{name}_FILE")
    if value and filename:
        raise ConfigError(f"Configure only {name} or {name}_FILE")
    if filename:
        try:
            with Path(filename).open(encoding="ascii") as handle:
                value = handle.read(512).strip()
        except (OSError, UnicodeError) as exc:
            raise ConfigError(f"Unable to read {name}_FILE") from exc
    if not value or len(value) > 256 or not re.fullmatch(r"[A-Za-z0-9_=-]{32,256}", value):
        raise ConfigError(f"{name} must contain a generated URL-safe secret")
    return value


def _origin(raw: str) -> str:
    try:
        parsed = urlsplit(raw)
        _ = parsed.port
    except ValueError as exc:
        raise ConfigError("Invalid public URL") from exc
    if (
        parsed.scheme != "https"
        or not parsed.hostname
        or parsed.netloc != parsed.netloc.lower()
        or parsed.username is not None
        or parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or any(ord(char) <= 32 or ord(char) >= 127 or char == "\\" for char in raw)
    ):
        raise ConfigError("The public URL must be a canonical HTTPS origin")
    return f"https://{parsed.netloc}"


def _endpoint(protocol: str, host: str, port: int, mode: ProtocolMode) -> EndpointConfig:
    configured_host = environ.get(f"{protocol}_HOST", host).lower().rstrip(".")
    try:
        ipaddress.ip_address(configured_host)
    except ValueError:
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)*", configured_host):
            raise ConfigError(f"{protocol}_HOST must be a hostname or IP address") from None
    try:
        configured_mode = ProtocolMode(environ.get(f"{protocol}_MODE", mode.value))
    except ValueError as exc:
        raise ConfigError(f"Invalid {protocol}_MODE") from exc
    return EndpointConfig(
        configured_host, _number(f"{protocol}_PORT", port, 1, 65535), configured_mode
    )


@dataclass(frozen=True)
class Settings:
    app: AppConfig
    redirects: tuple[str, ...]
    allowed_accounts: tuple[str, ...]
    allowed_domains: tuple[str, ...]
    enabled: frozenset[str]
    private_networks: tuple[Network, ...]
    proxy_ips: tuple[str, ...]
    imap_xoauth2: bool
    smtp_xoauth2: bool
    append_sent: bool
    archive_folder: str
    login_limit: int
    operation_timeout: int
    mail_parallelism: int
    message_bytes: int
    body_chars: int
    request_bytes: int
    client_quota: int
    app_origins: tuple[str, ...]


def load_settings() -> Settings:
    provider = environ.get("MAIL_PROVIDER", "gmx")
    if provider != "custom" and provider not in PRESETS:
        raise ConfigError("Unknown MAIL_PROVIDER")
    imap_host, smtp_host, smtp_port = PRESETS.get(provider, ("", "", 587))
    imap = _endpoint("IMAP", imap_host, 993, ProtocolMode.SSL)
    smtp = _endpoint(
        "SMTP",
        smtp_host,
        smtp_port,
        ProtocolMode.SSL if smtp_port == 465 else ProtocolMode.STARTTLS,
    )

    origin = _origin(environ.get("MCP_PUBLIC_BASE_URL", ""))
    redirects = _csv("OAUTH_ALLOWED_REDIRECT_URIS")
    accounts = _csv("OAUTH_ALLOWED_EMAILS")
    domains = tuple(value.lower() for value in _csv("OAUTH_ALLOWED_EMAIL_DOMAINS"))
    if not redirects or not (accounts or domains):
        raise ConfigError("Configure exact callback URLs and allowed mailbox identities")
    enabled = frozenset(_csv("MAIL_ENABLE_ACTIONS"))
    if enabled - ACTIONS.keys() or ("send" in enabled and "draft" not in enabled):
        raise ConfigError("Invalid MAIL_ENABLE_ACTIONS; send requires draft")

    signing = _secret("OAUTH_SIGNING_KEY")
    cookie = _secret("OAUTH_COOKIE_SECRET")
    encryption = _secret("OAUTH_ENCRYPTION_KEY")
    if len({signing, cookie, encryption}) != 3:
        raise ConfigError("OAuth secrets must be independently generated")
    try:
        Fernet(encryption.encode("ascii"))
        networks = tuple(ipaddress.ip_network(value) for value in _csv("MAIL_PRIVATE_NETWORKS"))
    except ValueError as exc:
        raise ConfigError("Invalid encryption key or private network") from exc

    data_path = environ.get("APP_DATA_DIR", "/var/lib/mail-mcp")
    oauth = OAuthConfig(
        public_base_url=origin,
        issuer=origin,
        audience=f"{origin}/mcp",
        signing_key=signing,
        cookie_secret=cookie,
        encryption_key=encryption,
        required_scopes=READ_SCOPES
        + ("offline_access",)
        + tuple(ACTIONS[action] for action in sorted(enabled)),
        store_path=environ.get("MAIL_STATE_PATH", str(Path(data_path) / "state-v2.sqlite3")),
        access_token_ttl_seconds=_number("MAIL_ACCESS_TTL", 900, 60, 3600),
        authorization_code_ttl_seconds=180,
        refresh_token_ttl_seconds=_number("MAIL_REFRESH_TTL", 604800, 3600, 2592000),
        allowed_redirect_uri_patterns=tuple(re.escape(uri) for uri in redirects),
        strict=True,
    )
    operation_timeout = _number("MAIL_SOCKET_TIMEOUT", 8, 2, 30)
    app = AppConfig(
        imap=imap,
        smtp=smtp,
        smtp_from_domain=None,
        sent_folder=environ.get("MAIL_SENT_FOLDER", "Sent"),
        trash_folder=environ.get("MAIL_TRASH_FOLDER", "Trash"),
        imap_tls_verify=True,
        imap_tls_ca_bundle_path=environ.get("MAIL_CA_BUNDLE"),
        imap_max_retries=1,
        smtp_timeout_seconds=operation_timeout,
        action_flags={
            action: True
            for action in ("list_folders", "list_emails", "search_emails", "read_email")
        },
        audit_log_dir=data_path,
        attachment_policy=AttachmentPolicy(
            max_bytes=_number("MAIL_ATTACHMENT_BYTES", 262144, 1, 1048576),
            max_count=_number("MAIL_ATTACHMENT_COUNT", 5, 0, 10),
        ),
        oauth=oauth,
        server=ServerConfig(
            host=environ.get("MCP_HOST", "127.0.0.1"),
            port=_number("MCP_PORT", 8000, 1, 65535),
        ),
        app_metadata=AppMetadata(
            display_name="Mail MCP Server",
            description="Read and manage mail from an administrator-approved account.",
            website_url="https://github.com/LinkPhoenix/mail-mcp-server",
        ),
    )
    return Settings(
        app=app,
        redirects=redirects,
        allowed_accounts=accounts,
        allowed_domains=domains,
        enabled=enabled,
        private_networks=networks,
        proxy_ips=_csv("MAIL_TRUSTED_PROXIES"),
        imap_xoauth2=_flag("MAIL_IMAP_XOAUTH2"),
        smtp_xoauth2=_flag("MAIL_SMTP_XOAUTH2"),
        append_sent=_flag("MAIL_APPEND_SENT"),
        archive_folder=environ.get("MAIL_ARCHIVE_FOLDER", "Archive"),
        login_limit=_number("MAIL_LOGIN_ATTEMPTS", 5, 1, 20),
        operation_timeout=_number("MAIL_OPERATION_TIMEOUT", 25, 3, 60),
        mail_parallelism=_number("MAIL_CONNECTIONS", 4, 1, 16),
        message_bytes=_number("MAIL_MESSAGE_BYTES", 2097152, 32768, 8388608),
        body_chars=_number("MAIL_BODY_CHARS", 16000, 256, 64000),
        request_bytes=_number("MAIL_REQUEST_BYTES", 2097152, 16384, 8388608),
        client_quota=_number("MAIL_CLIENT_QUOTA", 64, 1, 512),
        app_origins=tuple(_origin(value) for value in _csv("MAIL_WEB_ORIGINS")),
    )
