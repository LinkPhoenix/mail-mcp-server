"""Policy-aware sockets for operator-configured mail endpoints."""

from __future__ import annotations

import imaplib
import ipaddress
import smtplib
import socket
import time
from collections.abc import Callable

from .settings import Network

# Metadata services can also use routable-looking IPs. Private exceptions cannot permit these.
_METADATA = (
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.100.100.200/32"),
    ipaddress.ip_network("168.63.129.16/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
Address = ipaddress.IPv4Address | ipaddress.IPv6Address


def address_allowed(address: Address, private_networks: tuple[Network, ...]) -> bool:
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    if (
        address.is_multicast
        or address.is_unspecified
        or address.is_reserved
        or address.is_link_local
    ):
        return False
    if any(address in network for network in _METADATA):
        return False
    if isinstance(address, ipaddress.IPv6Address) and (
        address.sixtofour or address.teredo or address in ipaddress.ip_network("64:ff9b::/96")
    ):
        return False
    return address.is_global or any(address in network for network in private_networks)


def socket_factory(networks: tuple[Network, ...]) -> Callable[[str, int, float], socket.socket]:
    def connect(host: str, port: int, timeout: float) -> socket.socket:
        candidates = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        # Reject a mixed result and connect to a validated sockaddr from this resolution.
        if not candidates or any(
            not address_allowed(ipaddress.ip_address(row[4][0]), networks) for row in candidates
        ):
            raise OSError("Mail endpoint is outside the configured network policy")
        deadline = time.monotonic() + timeout
        last_error: OSError | None = None
        for family, kind, protocol, _, address in candidates[:4]:
            connection = socket.socket(family, kind, protocol)
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("Mail connection timed out")
                connection.settimeout(remaining)
                connection.connect(address)
                connection.settimeout(timeout)
                return connection
            except OSError as exc:
                connection.close()
                last_error = exc
        raise OSError("Unable to reach mail endpoint") from last_error

    return connect


def imap_factories(
    networks: tuple[Network, ...],
    *,
    response_limit: int = 4 * 1024 * 1024,
    time_limit: int = 25,
) -> tuple[type[imaplib.IMAP4_SSL], type[imaplib.IMAP4]]:
    connect = socket_factory(networks)

    class Imap(imaplib.IMAP4):
        _received = 0

        def _create_socket(self, timeout: float) -> socket.socket:
            self._deadline = time.monotonic() + time_limit
            self._idle_timeout = timeout
            return connect(self.host, self.port, timeout)

        def _check_budget(self, incoming: int = 0) -> None:
            remaining = self._deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("IMAP operation deadline reached")
            if incoming + self._received > response_limit:
                raise self.abort("IMAP response limit reached")
            self.sock.settimeout(min(self._idle_timeout, remaining))

        def read(self, size: int) -> bytes:
            self._check_budget(size)
            value = super().read(size)
            self._received += len(value)
            return value

        def readline(self) -> bytes:
            self._check_budget()
            value = super().readline()
            self._received += len(value)
            if self._received > response_limit:
                raise self.abort("IMAP response limit reached")
            return value

    class ImapTLS(imaplib.IMAP4_SSL, Imap):
        def _create_socket(self, timeout: float) -> socket.socket:
            raw = Imap._create_socket(self, timeout)
            try:
                return self.ssl_context.wrap_socket(raw, server_hostname=self.host)
            except BaseException:
                raw.close()
                raise

    return ImapTLS, Imap


def smtp_factories(
    networks: tuple[Network, ...],
) -> tuple[type[smtplib.SMTP_SSL], type[smtplib.SMTP]]:
    connect = socket_factory(networks)

    class Smtp(smtplib.SMTP):
        def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
            return connect(host, port, timeout)

    class SmtpTLS(smtplib.SMTP_SSL):
        def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
            raw = connect(host, port, timeout)
            try:
                return self.context.wrap_socket(raw, server_hostname=host)
            except BaseException:
                raw.close()
                raise

    return SmtpTLS, Smtp
