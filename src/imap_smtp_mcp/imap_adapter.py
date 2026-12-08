from __future__ import annotations

import imaplib
import random
import ssl
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable

from .config import AppConfig, ProtocolMode


class ImapAdapterError(RuntimeError):
    """Base error for IMAP adapter failures."""


class ImapTlsError(ImapAdapterError):
    """Raised when TLS or certificate validation fails."""


class ImapConnectionError(ImapAdapterError):
    """Raised when IMAP connection attempts are exhausted."""


class FolderResolutionError(ImapAdapterError):
    """Raised when configured folders cannot be resolved."""


ImapClient = imaplib.IMAP4

ImapFactory = Callable[..., ImapClient]
StartTlsFactory = Callable[..., ImapClient]


@dataclass(frozen=True)
class ResolvedFolders:
    folders: tuple[str, ...]
    sent_folder: str
    trash_folder: str


class ImapAdapter:
    def __init__(
        self,
        config: AppConfig,
        ssl_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
        imap_ssl_factory: ImapFactory = imaplib.IMAP4_SSL,
        imap_starttls_factory: StartTlsFactory = imaplib.IMAP4,
        *,
        timeout: float | None = None,
        xoauth2: bool = False,
    ) -> None:
        self._config = config
        self._ssl_factory = ssl_factory
        self._imap_ssl_factory = imap_ssl_factory
        self._imap_starttls_factory = imap_starttls_factory
        self._timeout = timeout
        self._xoauth2 = xoauth2

    def create_ssl_context(self) -> ssl.SSLContext:
        context = self._ssl_factory()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        if self._config.imap_tls_ca_bundle_path:
            context.load_verify_locations(cafile=self._config.imap_tls_ca_bundle_path)
        return context

    def connect(self, username: str, password: str) -> ImapClient:
        retries = self._config.imap_max_retries
        context = self.create_ssl_context()
        last_error: Exception | None = None
        kwargs = {"timeout": self._timeout} if self._timeout is not None else {}
        for attempt in range(retries + 1):
            client: ImapClient | None = None
            try:
                if self._config.imap.mode == ProtocolMode.SSL:
                    client = self._imap_ssl_factory(
                        self._config.imap.host,
                        self._config.imap.port,
                        ssl_context=context,
                        **kwargs,
                    )
                else:
                    client = self._imap_starttls_factory(
                        self._config.imap.host, self._config.imap.port, **kwargs
                    )
                    client.starttls(context)
                if self._xoauth2:
                    response = f"user={username}\x01auth=Bearer {password}\x01\x01".encode()
                    client.authenticate("XOAUTH2", lambda challenge: b"" if challenge else response)
                else:
                    client.login(
                        encode_imap_quoted_string(username)
                        if self._timeout is not None
                        else username,
                        password,
                    )
                return client
            except ssl.SSLError as exc:
                _close_failed_client(client)
                raise ImapTlsError("IMAP TLS verification failed") from exc
            except (imaplib.IMAP4.error, OSError) as exc:
                _close_failed_client(client)
                last_error = exc
                if self._timeout is not None:
                    # Production retries transient connection errors only, before any mailbox command.
                    if isinstance(exc, imaplib.IMAP4.error):
                        break
                    if attempt < retries:
                        time.sleep(random.uniform(0.05, 0.15) * 2**attempt)
                continue

        raise ImapConnectionError(
            "Unable to establish IMAP connection after retries"
        ) from last_error

    @contextmanager
    def session(self, username: str, password: str) -> Iterator[ImapClient]:
        client = self.connect(username, password)
        try:
            yield client
        finally:
            logout = getattr(client, "logout", None)
            if callable(logout):
                try:
                    logout()
                except OSError, imaplib.IMAP4.error:
                    _close_failed_client(client)

    def list_folders(self, client: ImapClient) -> tuple[str, ...]:
        status, folders_raw = client.list()
        if status != "OK":
            raise ImapAdapterError("Failed to list IMAP folders")
        parsed: list[str] = []
        for item in folders_raw:
            if not isinstance(item, bytes):
                continue
            decoded = item.decode("utf-8", errors="replace")
            parsed.append(_parse_list_folder_name(decoded))
        return tuple(parsed)

    def resolve_configured_folders(self, client: ImapClient) -> ResolvedFolders:
        folders = self.list_folders(client)
        missing = [
            name
            for name in (self._config.sent_folder, self._config.trash_folder)
            if name not in folders
        ]
        if missing:
            raise FolderResolutionError(
                f"Configured folders missing on IMAP server: {', '.join(missing)}"
            )
        return ResolvedFolders(
            folders=folders,
            sent_folder=self._config.sent_folder,
            trash_folder=self._config.trash_folder,
        )


def _close_failed_client(client: ImapClient | None) -> None:
    shutdown = getattr(client, "shutdown", None)
    if callable(shutdown):
        try:
            shutdown()
        except OSError:
            pass


def _parse_list_folder_name(decoded: str) -> str:
    value = decoded.strip()
    if value.endswith('"'):
        start = value.rfind(' "')
        if start >= 0:
            return _unescape_quoted_mailbox(value[start + 2 : -1])
    return value.rsplit(" ", 1)[-1].strip('"')


def encode_mailbox_name(name: str) -> str:
    return encode_imap_quoted_string(name)


def encode_imap_quoted_string(value: str) -> str:
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _unescape_quoted_mailbox(name: str) -> str:
    out: list[str] = []
    escaped = False
    for char in name:
        if escaped:
            out.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        else:
            out.append(char)
    if escaped:
        out.append("\\")
    return "".join(out)
