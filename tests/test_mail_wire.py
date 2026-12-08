"""Exercise actual TLS sockets and stdlib adapters against disposable loopback peers."""

from __future__ import annotations

import ipaddress
import secrets
import socketserver
import ssl
import threading
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from email.message import EmailMessage

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from imap_smtp_mcp.config import EndpointConfig, ProtocolMode
from imap_smtp_mcp.egress import imap_factories, smtp_factories
from imap_smtp_mcp.imap_adapter import ImapAdapter, ImapTlsError
from imap_smtp_mcp.mailbox import Mailbox
from imap_smtp_mcp.oauth import MailCredentials
from imap_smtp_mcp.settings import load_settings
from imap_smtp_mcp.smtp_adapter import SmtpAdapter

LOCAL = (ipaddress.ip_network("127.0.0.1/32"),)
FROM = "test-mailbox@example.com"
SECRET = "fixture-only"


@pytest.fixture
def tls_config(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "127.0.0.1")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(hours=1))
        .add_extension(
            x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path = tmp_path / "fixture.crt"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path = tmp_path / "fixture.key"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(cert_path, key_path)
    return server, str(cert_path)


class MailPeer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False

    def handle_error(self, request, client_address):
        # TLS rejection is exercised by a test on this synthetic peer.
        if not isinstance(__import__("sys").exception(), (ssl.SSLError, ConnectionError)):
            super().handle_error(request, client_address)


@contextmanager
def _peer(handler, tls):
    with MailPeer(("127.0.0.1", 0), handler) as server:
        server.tls = tls
        server.received = []
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.02})
        worker.start()
        try:
            yield server, server.server_address[1]
        finally:
            server.shutdown()
            worker.join(timeout=3)


class ImapPeer(socketserver.BaseRequestHandler):
    def handle(self):
        message = b"Subject: Wire fixture\r\nFrom: sender@example.com\r\n\r\nWire body"
        with (
            self.server.tls.wrap_socket(self.request, server_side=True) as tls,
            tls.makefile("rb") as reader,
        ):
            tls.sendall(b"* OK IMAP fixture ready\r\n")
            while line := reader.readline():
                tag, _, command = line.strip().partition(b" ")
                self.server.received.append(command)
                match command.split()[0]:
                    case b"CAPABILITY":
                        response = b"* CAPABILITY IMAP4REV1 AUTH=XOAUTH2 UIDPLUS MOVE\r\n"
                    case b"LOGIN":
                        response = b""
                    case b"AUTHENTICATE":
                        tls.sendall(b"+ \r\n")
                        self.server.received.append(reader.readline().strip())
                        response = b""
                    case b"EXAMINE":
                        response = b"* 1 EXISTS\r\n* OK [UIDVALIDITY 33]\r\n* OK [UIDNEXT 6]\r\n"
                    case b"UID" if command.startswith(b"UID SEARCH"):
                        response = b"* SEARCH 5\r\n"
                    case b"UID" if command.startswith(b"UID FETCH"):
                        response = (
                            b"* 1 FETCH (UID 5 BODY[] {%d}\r\n" % len(message) + message + b")\r\n"
                        )
                    case b"LOGOUT":
                        tls.sendall(b"* BYE Closing fixture\r\n" + tag + b" OK closing\r\n")
                        return
                    case _:
                        tls.sendall(tag + b" BAD unsupported fixture command\r\n")
                        continue
                tls.sendall(response + tag + b" OK fixture response\r\n")


class SmtpPeer(socketserver.BaseRequestHandler):
    def handle(self):
        connection = self.request
        reader = connection.makefile("rb")
        connection.sendall(b"220 fixture.example.com ESMTP\r\n")
        try:
            upgraded = False
            while line := reader.readline():
                name = line.split()[0].upper()
                self.server.received.append((upgraded, name))
                match name:
                    case b"EHLO":
                        ext = b"AUTH PLAIN XOAUTH2" if upgraded else b"STARTTLS"
                        reply = b"250-fixture.example.com\r\n250 " + ext + b"\r\n"
                    case b"STARTTLS":
                        connection.sendall(b"220 Begin TLS\r\n")
                        reader.close()
                        connection = self.server.tls.wrap_socket(connection, server_side=True)
                        reader = connection.makefile("rb")
                        upgraded = True
                        continue
                    case b"AUTH" if upgraded:
                        reply = b"235 authenticated\r\n"
                    case b"MAIL" | b"RCPT":
                        reply = b"250 accepted\r\n"
                    case b"DATA":
                        connection.sendall(b"354 end with dot\r\n")
                        data = []
                        while message_line := reader.readline():
                            if message_line == b".\r\n":
                                break
                            data.append(message_line)
                        self.server.received.append((upgraded, b"".join(data)))
                        reply = b"250 queued\r\n"
                    case b"QUIT":
                        connection.sendall(b"221 bye\r\n")
                        return
                    case _:
                        reply = b"550 unsupported fixture command\r\n"
                connection.sendall(reply)
        finally:
            reader.close()
            connection.close()


def configured(monkeypatch, tmp_path):
    monkeypatch.setenv("APP_DATA_DIR", str(tmp_path))
    monkeypatch.setenv("MCP_PUBLIC_BASE_URL", "https://mail-mcp.example.com")
    monkeypatch.setenv("OAUTH_ALLOWED_REDIRECT_URIS", "https://agent.example.com/callback")
    monkeypatch.setenv("OAUTH_ALLOWED_EMAILS", FROM)
    for name in ("OAUTH_SIGNING_KEY", "OAUTH_COOKIE_SECRET", "OAUTH_ENCRYPTION_KEY"):
        monkeypatch.setenv(name, secrets.token_urlsafe(32) + "=")
    return load_settings()


@pytest.mark.parametrize("xoauth2", [False, True])
def test_imap_tls_search_and_peek(tls_config, monkeypatch, tmp_path, xoauth2):
    tls, ca = tls_config
    settings = configured(monkeypatch, tmp_path)
    with _peer(ImapPeer, tls) as (peer, port):
        app_config = replace(
            settings.app,
            imap=EndpointConfig("127.0.0.1", port, ProtocolMode.SSL),
            imap_tls_ca_bundle_path=ca,
        )
        settings = replace(settings, app=app_config)
        implicit, starttls = imap_factories(LOCAL)
        adapter = ImapAdapter(
            app_config,
            imap_ssl_factory=implicit,
            imap_starttls_factory=starttls,
            timeout=2,
            xoauth2=xoauth2,
        )
        mailbox = Mailbox(adapter, settings)
        credentials = MailCredentials(FROM, SECRET, FROM, SECRET)
        page = mailbox.search(
            credentials, "INBOX", {"type": "subject", "value": "Réunion"}, 20, None
        )
        assert page.messages[0].ref.uid == 5
        assert mailbox.read(credentials, page.messages[0].ref).body_text == "Wire body"
        assert any(command.startswith(b'EXAMINE "INBOX"') for command in peer.received)
        assert any(b"SEARCH CHARSET UTF-8" in command for command in peer.received)
        assert any(b"BODY.PEEK" in command for command in peer.received)
        untrusted_config = replace(app_config, imap_tls_ca_bundle_path=None)
        with pytest.raises(ImapTlsError):
            ImapAdapter(untrusted_config, imap_ssl_factory=implicit, timeout=2).connect(
                FROM, SECRET
            )


@pytest.mark.parametrize("xoauth2", [False, True])
def test_smtp_requires_starttls_and_strips_bcc(tls_config, monkeypatch, tmp_path, xoauth2):
    tls, ca = tls_config
    settings = configured(monkeypatch, tmp_path)
    with _peer(SmtpPeer, tls) as (peer, port):
        config = replace(
            settings.app,
            smtp=EndpointConfig("127.0.0.1", port, ProtocolMode.STARTTLS),
            imap_tls_ca_bundle_path=ca,
        )
        implicit, starttls = smtp_factories(LOCAL)
        smtp = SmtpAdapter(
            config, smtp_ssl_factory=implicit, smtp_starttls_factory=starttls, xoauth2=xoauth2
        )
        mail = EmailMessage()
        mail["From"] = FROM
        mail["To"] = "holder@example.com"
        mail["Bcc"] = "hidden@example.com"
        mail["Subject"] = "Local fixture"
        mail.set_content("Test body")
        with smtp.session(FROM, SECRET) as client:
            assert client.send_message(mail) == {}
        assert (True, b"AUTH") in peer.received and (False, b"AUTH") not in peer.received
        assert peer.received.count((True, b"RCPT")) == 2
        message = next(data for _, data in peer.received if data.startswith(b"From:"))
        assert b"Bcc:" not in message and b"Test body" in message
