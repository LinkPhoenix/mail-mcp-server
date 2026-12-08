from __future__ import annotations

import smtplib
import socket
import ssl
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from email.message import EmailMessage
from typing import Protocol

from .config import AppConfig, ProtocolMode


class SmtpAdapterError(RuntimeError):
    """Base error for SMTP adapter failures."""


class SmtpTlsError(SmtpAdapterError):
    """Raised when SMTP TLS handshake or cert validation fails."""


class SmtpConnectionError(SmtpAdapterError):
    """Raised when SMTP connection or auth fails."""


class SmtpClient(Protocol):
    def login(self, username: str, password: str) -> tuple[int, bytes]: ...

    def send_message(self, message: EmailMessage) -> dict[str, tuple[int, bytes]]: ...

    def starttls(self, *, context: ssl.SSLContext) -> tuple[int, bytes]: ...

    def auth(self, mechanism: str, authobject: Callable[..., str]) -> tuple[int, bytes]: ...

    def close(self) -> None: ...

    def quit(self) -> tuple[int, bytes]: ...


SmtpSslFactory = Callable[..., SmtpClient]
SmtpStartTlsFactory = Callable[..., SmtpClient]


class SmtpAdapter:
    def __init__(
        self,
        config: AppConfig,
        ssl_factory: Callable[[], ssl.SSLContext] = ssl.create_default_context,
        smtp_ssl_factory: SmtpSslFactory = smtplib.SMTP_SSL,
        smtp_starttls_factory: SmtpStartTlsFactory = smtplib.SMTP,
        *,
        xoauth2: bool = False,
    ) -> None:
        self._config = config
        self._ssl_factory = ssl_factory
        self._smtp_ssl_factory = smtp_ssl_factory
        self._smtp_starttls_factory = smtp_starttls_factory
        self._xoauth2 = xoauth2

    def create_ssl_context(self) -> ssl.SSLContext:
        context = self._ssl_factory()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        if self._config.imap_tls_ca_bundle_path:
            context.load_verify_locations(cafile=self._config.imap_tls_ca_bundle_path)
        return context

    def connect(self, username: str, password: str) -> SmtpClient:
        context = self.create_ssl_context()
        client: SmtpClient | None = None
        try:
            if self._config.smtp.mode == ProtocolMode.SSL:
                client = self._smtp_ssl_factory(
                    self._config.smtp.host,
                    self._config.smtp.port,
                    timeout=self._config.smtp_timeout_seconds,
                    context=context,
                )
            else:
                client = self._smtp_starttls_factory(
                    self._config.smtp.host,
                    self._config.smtp.port,
                    timeout=self._config.smtp_timeout_seconds,
                )
                client.starttls(context=context)
            if self._xoauth2:
                response = f"user={username}\x01auth=Bearer {password}\x01\x01"
                client.auth("XOAUTH2", lambda challenge=None: response if challenge is None else "")
            else:
                client.login(username, password)
            return client
        except ssl.SSLError as exc:
            _close_failed_client(client)
            raise SmtpTlsError("SMTP TLS verification failed") from exc
        except (smtplib.SMTPException, OSError, socket.timeout) as exc:
            _close_failed_client(client)
            raise SmtpConnectionError("Unable to establish SMTP connection") from exc

    @contextmanager
    def session(self, username: str, password: str) -> Iterator[SmtpClient]:
        client = self.connect(username, password)
        try:
            yield client
        finally:
            quit_client = getattr(client, "quit", None)
            if callable(quit_client):
                try:
                    quit_client()
                except OSError, smtplib.SMTPException:
                    _close_failed_client(client)


def _close_failed_client(client: SmtpClient | None) -> None:
    close = getattr(client, "close", None)
    if callable(close):
        try:
            close()
        except OSError:
            pass
