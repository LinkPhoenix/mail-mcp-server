from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import replace
from email.message import EmailMessage
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from cryptography.fernet import Fernet
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp_types.version import LATEST_HANDSHAKE_VERSION, LATEST_MODERN_VERSION

from imap_smtp_mcp.admin import _backup, _rotate
from imap_smtp_mcp.app import create_app
from imap_smtp_mcp.drafts import Drafts
from imap_smtp_mcp.egress import address_allowed
from imap_smtp_mcp.errors import NotFoundError, PermissionDisabledError
from imap_smtp_mcp.mailbox import _decode_folder, _mailbox_name
from imap_smtp_mcp.oauth import CredentialVault, OAuthError, OAuthService, OAuthStore
from imap_smtp_mcp.settings import ConfigError, load_settings

ISSUER = "https://mail-mcp.example.com"
RESOURCE = f"{ISSUER}/mcp"
CALLBACK = "https://agent.example.com/callback"
ACCOUNT = "test-mailbox@example.com"
EMAIL = b"Subject: hello\r\nFrom: sender@example.com\r\nTo: test-mailbox@example.com\r\nMessage-ID: <a@example.com>\r\n\r\nExample text"
VERIFIER = "a" * 48
CHALLENGE = (
    base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).decode().rstrip("=")
)


class FakeImap:
    capabilities = ("IMAP4REV1", "MOVE", "UIDPLUS")

    def __init__(self) -> None:
        self.selects = []
        self.calls = []
        self.authentications = []
        self.generation = b"33"

    @contextmanager
    def session(self, username, password):
        self.authentications.append(username)
        assert username in (ACCOUNT, "other@example.com") and password == "fixture-only"
        yield self

    def select(self, folder, readonly):
        self.selects.append((folder, readonly))
        return "OK", [b"3"]

    def response(self, key):
        return key, [self.generation if key == "UIDVALIDITY" else b"100"]

    def uid(self, command, *args):
        self.calls.append((command, args))
        if command == "SEARCH":
            return "OK", [b"3 4 5"]
        if args[1] == "(UID)":
            return "OK", [b"1 (UID 5)"]
        if command == "FETCH":
            entries = [
                (f"{uid} (UID {uid} BODY[] {{120}}".encode(), EMAIL) for uid in args[0].split(",")
            ]
            return "OK", entries
        return "OK", [None]

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"', b'(\\Sent) "/" "Sent"']


class FakeSmtp:
    def __init__(self, fail=False):
        self.messages = []
        self.fail = fail

    @contextmanager
    def session(self, username, password):
        assert username == ACCOUNT and password == "fixture-only"
        yield self

    def send_message(self, message):
        self.messages.append(message)
        if self.fail:
            raise ConnectionResetError
        return {}


@pytest.fixture
def anyio_backend():
    return "asyncio"


@pytest.fixture
def settings_env(monkeypatch, tmp_path):
    values = {
        "APP_DATA_DIR": str(tmp_path),
        "MAIL_PROVIDER": "gmx",
        "MCP_PUBLIC_BASE_URL": ISSUER,
        "OAUTH_ALLOWED_REDIRECT_URIS": CALLBACK,
        "OAUTH_ALLOWED_EMAILS": ACCOUNT,
        "OAUTH_ALLOWED_EMAIL_DOMAINS": "",
        "OAUTH_SIGNING_KEY": secrets.token_urlsafe(32),
        "OAUTH_COOKIE_SECRET": secrets.token_urlsafe(32),
        "OAUTH_ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "MAIL_ENABLE_ACTIONS": "",
    }
    for key, value in values.items():
        monkeypatch.setenv(key, value)
    return values


def test_gmx_defaults_and_secret_file(settings_env, tmp_path, monkeypatch):
    file = tmp_path / "key"
    file.write_text(settings_env["OAUTH_SIGNING_KEY"])
    monkeypatch.delenv("OAUTH_SIGNING_KEY")
    monkeypatch.setenv("OAUTH_SIGNING_KEY_FILE", str(file))
    settings = load_settings()
    assert settings.app.imap.host == "imap.gmx.com" and settings.app.imap.port == 993
    assert settings.app.smtp.host == "mail.gmx.com" and settings.app.smtp.port == 587
    assert settings.app.smtp.mode.value == "starttls"
    assert settings.app.oauth.required_scopes == ("mail.read", "mail.search", "offline_access")
    monkeypatch.setenv("OAUTH_SIGNING_KEY", settings_env["OAUTH_SIGNING_KEY"])
    with pytest.raises(ConfigError):
        load_settings()


@pytest.mark.parametrize(
    "name,value",
    [
        ("MCP_PUBLIC_BASE_URL", "http://mail-mcp.example.com"),
        ("MCP_PUBLIC_BASE_URL", "https://mail-mcp.example.com/path"),
        ("OAUTH_ALLOWED_REDIRECT_URIS", ""),
        ("OAUTH_ALLOWED_EMAILS", ""),
        ("MAIL_ENABLE_ACTIONS", "send"),
        ("MAIL_ENABLE_ACTIONS", "unknown"),
        ("MAIL_SOCKET_TIMEOUT", "199"),
    ],
)
def test_config_fails_closed(settings_env, monkeypatch, name, value):
    monkeypatch.setenv(name, value)
    with pytest.raises(ConfigError):
        load_settings()


@pytest.mark.parametrize(
    "ip,expected",
    [
        ("1.1.1.1", True),
        ("192.0.2.1", False),
        ("169.254.169.254", False),
        ("100.100.100.200", False),
        ("168.63.129.16", False),
        ("224.0.0.1", False),
        ("127.0.0.1", False),
        ("::ffff:169.254.169.254", False),
        ("fd00:ec2::254", False),
        ("2001:4860:4860::8888", True),
    ],
)
def test_egress_default(ip, expected):
    assert address_allowed(ipaddress.ip_address(ip), ()) is expected


def test_egress_narrow_private_override():
    allow = (ipaddress.ip_network("192.168.10.8/32"),)
    assert address_allowed(ipaddress.ip_address("192.168.10.8"), allow)
    assert not address_allowed(ipaddress.ip_address("192.168.10.9"), allow)
    assert not address_allowed(
        ipaddress.ip_address("169.254.169.254"), (ipaddress.ip_network("169.254.0.0/16"),)
    )


def test_folder_name_unicode_roundtrip():
    name = 'Dossiers & "réunions" 日本語'
    assert _decode_folder(_mailbox_name(name).encode()) == name


@contextmanager
def _service(settings):
    service = OAuthService(settings.app, imap_verifier=lambda *_: None, client_quota=2)
    try:
        yield service
    finally:
        service.store.close()


def _registration(oauth):
    return oauth.register_client({"redirect_uris": [CALLBACK]})["client_id"]


def _authorize(client_id, scopes="mail.read mail.search"):
    return {
        "client_id": client_id,
        "redirect_uri": CALLBACK,
        "scope": scopes,
        "resource": RESOURCE,
        "response_type": "code",
        "state": "roundtrip-state",
        "code_challenge": CHALLENGE,
        "code_challenge_method": "S256",
    }


def _token(client_id, code):
    return {
        "client_id": client_id,
        "resource": RESOURCE,
        "grant_type": "authorization_code",
        "redirect_uri": CALLBACK,
        "code_verifier": VERIFIER,
        "code": code,
    }


def _issue(service, scopes="mail.read mail.search", account=ACCOUNT):
    client_id = _registration(service)
    callback = service.authorize_with_credentials(
        _authorize(client_id, scopes),
        imap_username=account,
        imap_password="fixture-only",
        smtp_username=account,
        smtp_password="fixture-only",
        sender_display_name="Fixture",
        sender_email=account,
    )
    code = parse_qs(urlsplit(callback).query)["code"][0]
    return client_id, code


def test_strict_grant_issuer_resource_pkce_and_code_replay(settings_env):
    settings = load_settings()
    with _service(settings) as service:
        client, code = _issue(service)
        assert service.store.get_code(code) is None
        for changes in (
            {"resource": ISSUER},
            {"code_verifier": VERIFIER + "z"},
            {"client_id": "unregistered"},
            {"redirect_uri": CALLBACK + "/wrong"},
        ):
            with pytest.raises(OAuthError):
                service.exchange_code({**_token(client, code), **changes})
        response = service.exchange_code(_token(client, code))
        bearer = f"Bearer {response['access_token']}"
        claims, credentials = service.authenticate_bearer(bearer, required_scopes=("mail.read",))
        assert claims.audience == RESOURCE and claims.subject != credentials.imap_username
        with pytest.raises(OAuthError, match="missing required scope"):
            service.authenticate_bearer(bearer, required_scopes=("mail.send",))
        with pytest.raises(OAuthError, match="already been used"):
            service.exchange_code(_token(client, code))
        with pytest.raises(OAuthError):
            service.authenticate_bearer(bearer)


def test_durable_client_quota(settings_env):
    settings = load_settings()
    with _service(settings) as service:
        _registration(service)
        _registration(service)
    with _service(settings) as service:
        with pytest.raises(OAuthError, match="quota"):
            _registration(service)


def test_parallel_refresh_claim_and_replay(settings_env):
    settings = load_settings()
    with _service(settings) as service, ThreadPoolExecutor(max_workers=2) as workers:
        client, code = _issue(service)
        response = service.exchange_code(_token(client, code))
        data = {
            "client_id": client,
            "resource": RESOURCE,
            "grant_type": "refresh_token",
            "refresh_token": response["refresh_token"],
        }

        def refresh():
            try:
                return service.exchange_refresh_token(data)
            except OAuthError:
                return None

        outcomes = list(workers.map(lambda _: refresh(), range(2)))
        assert sum(item is not None for item in outcomes) == 1
        winner = next(item for item in outcomes if item)
        with pytest.raises(OAuthError):
            service.authenticate_bearer(f"Bearer {winner['access_token']}")


def test_rotation_and_migration_backup(settings_env, tmp_path):
    settings = load_settings()
    with _service(settings) as old:
        client, code = _issue(old)
        token = old.exchange_code(_token(client, code))["access_token"]
    config = settings.app.oauth
    Drafts(config.store_path, config.encryption_key).ensure_schema()
    snapshot = tmp_path / "backup.sqlite3"
    _backup(config.store_path, snapshot)
    with pytest.raises(FileExistsError):
        _backup(config.store_path, snapshot)
    with pytest.raises(Exception) as failed:
        _rotate(config.store_path, Fernet.generate_key().decode(), Fernet.generate_key().decode())
    assert failed.type.__name__ == "InvalidToken"
    with _service(settings) as previous:
        assert previous.authenticate_bearer(f"Bearer {token}")[1].imap_username == ACCOUNT
    replacement = Fernet.generate_key().decode()
    _rotate(config.store_path, config.encryption_key, replacement)
    with _service(settings) as previous:
        with pytest.raises(OAuthError):
            previous.authenticate_bearer(f"Bearer {token}")


def _headers(token=None):
    base = {
        "accept": "application/json, text/event-stream",
        "mcp-protocol-version": LATEST_HANDSHAKE_VERSION,
    }
    if token:
        base["authorization"] = f"Bearer {token}"
    return base


async def _rpc(http, token, method, params=None):
    data = {"jsonrpc": "2.0", "id": 13, "method": method}
    if params is not None:
        data["params"] = params
    return await http.post("/mcp", headers=_headers(token), json=data)


async def _grant(http, scope="mail.read mail.search", account=ACCOUNT):
    registered = await http.post(
        "/oauth/register", json={"redirect_uris": [CALLBACK], "client_name": "Fixture SDK"}
    )
    assert registered.status_code == 201, registered.text
    client_id = registered.json()["client_id"]
    query = _authorize(client_id, scope)
    consent = await http.get("/oauth/authorize", params=query)
    assert (
        consent.status_code == 200
        and "frame-ancestors 'none'" in consent.headers["Content-Security-Policy"]
    )
    assert consent.headers.get_list("Referrer-Policy") == ["strict-origin"]
    nonce = re.search(r'name="csrf" value="([^"]+)"', consent.text)[1]
    form = {"account": account, "imap_secret": "fixture-only", "csrf": nonce, "decision": "allow"}
    response = await http.post(
        "/oauth/authorize", params=query, data=form, headers={"origin": ISSUER}
    )
    assert response.status_code == 303, response.text
    callback = parse_qs(urlsplit(response.headers["location"]).query)
    assert callback["state"] == ["roundtrip-state"] and callback["iss"] == [ISSUER]
    repeated = await http.post("/oauth/authorize", params=query, data=form)
    assert repeated.status_code == 400
    exchanged = await http.post("/oauth/token", data=_token(client_id, callback["code"][0]))
    assert exchanged.status_code == 200, exchanged.text
    return client_id, exchanged.json()


@pytest.mark.anyio
async def test_mcp_http_read_only_and_uid_generation(settings_env):
    imap = FakeImap()
    app = create_app(imap=imap, smtp=FakeSmtp())
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        assert (await http.get("/readyz")).json() == {"ready": True}
        assert (await http.get("/sse")).status_code == 410
        unauthed = await _rpc(http, None, "tools/list")
        assert unauthed.status_code == 401
        metadata_url = re.search(
            r'resource_metadata="([^"]+)"', unauthed.headers["www-authenticate"]
        )[1]
        metadata = (await http.get(metadata_url)).json()
        assert metadata["resource"] == RESOURCE and metadata["authorization_servers"] == [ISSUER]
        assert "mail.send" not in metadata["scopes_supported"]
        assert (await http.get("/.well-known/oauth-authorization-server")).json()[
            "code_challenge_methods_supported"
        ] == ["S256"]
        assert (
            await http.get("/healthz", headers={"host": "wrong.example.com"})
        ).status_code == 421
        assert (
            await http.get("/healthz", headers={"origin": "https://untrusted.example.com"})
        ).status_code == 403
        assert (
            await http.post(
                "/oauth/register",
                content=b" " * 16385,
                headers={"content-type": "application/json"},
            )
        ).status_code == 413
        client, grant = await _grant(http)
        bearer = grant["access_token"]

        initialized = await _rpc(
            http,
            bearer,
            "initialize",
            {
                "protocolVersion": LATEST_HANDSHAKE_VERSION,
                "capabilities": {},
                "clientInfo": {"name": "fixture", "version": "1"},
            },
        )
        assert initialized.json()["result"]["protocolVersion"] == LATEST_HANDSHAKE_VERSION
        tools = (await _rpc(http, bearer, "tools/list")).json()["result"]["tools"]
        assert {tool["name"] for tool in tools} == {
            "count_messages",
            "list_folders",
            "list_emails",
            "search_emails",
            "read_email",
            "get_email_headers",
            "get_thread",
        }
        assert all(tool["outputSchema"] and tool["annotations"]["readOnlyHint"] for tool in tools)
        by_name = {tool["name"]: tool for tool in tools}
        assert by_name["search_emails"]["_meta"]["securitySchemes"] == [
            {"type": "oauth2", "scopes": ["mail.search"]},
        ]
        assert by_name["get_thread"]["_meta"]["securitySchemes"] == [
            {"type": "oauth2", "scopes": ["mail.search", "mail.read"]},
        ]
        assert (
            await http.post(
                "/mcp",
                headers={**_headers(bearer), "content-type": "application/json"},
                content=b"{",
            )
        ).json()["error"]["code"] == -32700

        page = await _rpc(
            http, bearer, "tools/call", {"name": "list_emails", "arguments": {"limit": 1}}
        )
        result = page.json()["result"]["structuredContent"]
        ref = result["messages"][0]["ref"]
        assert (
            ref["uid"] == 5
            and ref["uidvalidity"] == 33
            and result["next_cursor"]["before_uid"] == 5
        )
        row = await _rpc(
            http, bearer, "tools/call", {"name": "read_email", "arguments": {"ref": ref}}
        )
        assert row.json()["result"]["structuredContent"]["body_text"] == "Example text"
        assert all(readonly for _, readonly in imap.selects)
        assert any("BODY.PEEK" in str(args) for command, args in imap.calls if command == "FETCH")
        imap.generation = b"34"
        stale = await _rpc(
            http, bearer, "tools/call", {"name": "read_email", "arguments": {"ref": ref}}
        )
        assert stale.json()["result"]["isError"]
        assert (
            await http.post(
                "/oauth/revoke", data={"client_id": client, "token": grant["refresh_token"]}
            )
        ).status_code == 200
        assert (await _rpc(http, bearer, "tools/list")).status_code == 401


@pytest.mark.anyio
@pytest.mark.parametrize("disconnect", [False, True])
async def test_operator_approval_and_single_submission(settings_env, monkeypatch, disconnect):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "draft,send")
    settings = load_settings()
    smtp = FakeSmtp(fail=disconnect)
    app = create_app(settings, imap=FakeImap(), smtp=smtp)
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        _, grant = await _grant(http, "mail.read mail.draft mail.send")
        token = grant["access_token"]
        args = {
            "request_key": secrets.token_urlsafe(32),
            "message": {
                "to": ["recipient@example.com"],
                "bcc": ["hidden@example.com"],
                "subject": "Draft",
                "text": "Fixture body",
            },
        }
        pending = await _rpc(
            http, token, "tools/call", {"name": "prepare_draft", "arguments": args}
        )
        draft = pending.json()["result"]["structuredContent"]
        send = {"name": "send_email", "arguments": {"draft_id": draft["draft_id"]}}
        assert (await _rpc(http, token, "tools/call", send)).json()["result"]["isError"]

        store = Drafts(settings.app.oauth.store_path, settings.app.oauth.encryption_key)
        with pytest.raises(PermissionDisabledError):
            store.approve(draft["draft_id"], "wrong-digest")
        _, snapshot, digest = store.review(draft["draft_id"])
        assert "hidden@example.com" in str(snapshot["Bcc"])
        assert store.approve(draft["draft_id"], digest).status == "approved"

        first = await _rpc(http, token, "tools/call", send)
        second = await _rpc(http, token, "tools/call", send)
        assert len(smtp.messages) == 1
        expected = "delivery_unknown" if disconnect else "submitted"
        assert first.json()["result"]["structuredContent"]["status"] == expected
        assert second.json()["result"]["structuredContent"]["status"] == expected


@pytest.mark.anyio
async def test_official_sdk_modern_session_and_required_scope(settings_env, monkeypatch):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "organize")
    imap = FakeImap()
    app = create_app(imap=imap, smtp=FakeSmtp())
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        _, grant = await _grant(http, "mail.read")
        http.headers["authorization"] = f"Bearer {grant['access_token']}"
        async with Client(
            streamable_http_client(RESOURCE, http_client=http), mode="auto"
        ) as client:
            assert client.session.protocol_version == LATEST_MODERN_VERSION
            result = await client.call_tool("list_emails", {"limit": 1})
            ref = result.structured_content["messages"][0]["ref"]
            calls = len(imap.calls)
            denied = await client.call_tool("mark_read_state", {"ref": ref, "is_read": True})
            assert denied.is_error and len(imap.calls) == calls


@pytest.mark.anyio
async def test_oauth_http_validation_failures_and_cancel(settings_env, monkeypatch):
    monkeypatch.setenv("MAIL_CLIENT_QUOTA", "1")
    imap = FakeImap()
    app = create_app(imap=imap)
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        good = await http.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
        client_id = good.json()["client_id"]
        assert (
            await http.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
        ).status_code == 429
        for bad in (b"{}", b"[]", b"{", b'{"a":1,"a":2}'):
            response = await http.post(
                "/oauth/register", content=bad, headers={"content-type": "application/json"}
            )
            assert response.status_code == 400
        assert (
            await http.post(
                "/oauth/token",
                data={"grant_type": "bogus"},
                headers={"authorization": "Basic Zml4dHVyZQ=="},
            )
        ).json()["error"] == "invalid_client"
        duplicate = await http.post(
            "/oauth/token",
            content="state=x&state=y",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert duplicate.json()["error"] == "invalid_request"
        malformed = await http.post(
            "/oauth/token",
            content="state=%CA",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert malformed.json()["error"] == "invalid_request"
        duplicate = await http.post(
            "/oauth/revoke",
            content="token=x&token=y",
            headers={"content-type": "application/x-www-form-urlencoded"},
        )
        assert duplicate.status_code == 400
        params = _authorize(client_id)
        invalid = await http.get("/oauth/authorize", params={**params, "code_challenge": "bad"})
        assert invalid.status_code == 400
        consent = await http.get("/oauth/authorize", params=params)
        nonce = re.search(r'name="csrf" value="([^"]+)"', consent.text)[1]
        opaque = await http.post(
            "/oauth/authorize",
            params=params,
            data={"csrf": nonce, "decision": "deny"},
            headers={"origin": "null"},
        )
        assert opaque.status_code == 403
        bad = await http.post(
            "/oauth/authorize", params=params, data={"csrf": "wrong", "decision": "allow"}
        )
        assert bad.status_code == 400
        wrong = await http.post(
            "/oauth/authorize",
            params=params,
            data={
                "csrf": nonce,
                "decision": "allow",
                "account": "denied@example.com",
                "imap_secret": "fixture-only",
            },
        )
        assert wrong.json()["error"] == "access_denied"
        consent = await http.get("/oauth/authorize", params=params)
        nonce = re.search(r'name="csrf" value="([^"]+)"', consent.text)[1]
        denied = await http.post(
            "/oauth/authorize", params=params, data={"csrf": nonce, "decision": "deny"}
        )
        assert denied.status_code == 303
        assert parse_qs(urlsplit(denied.headers["location"]).query)["error"] == ["access_denied"]
        assert not imap.authentications


@pytest.mark.anyio
async def test_browser_consent_explains_scopes_and_recovers_without_echoing_credentials(
    settings_env, monkeypatch
):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "draft,organize,folders")
    app = create_app(imap=FakeImap())
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        client = await http.post("/oauth/register", json={"redirect_uris": [CALLBACK]})
        params = {
            **_authorize(
                client.json()["client_id"], "mail.read mail.draft mail.organize mail.folders.manage"
            ),
            "ui_locales": "fr-FR",
        }
        browser = {"accept": "text/html", "origin": ISSUER}
        consent = await http.get("/oauth/authorize", params=params, headers=browser)
        assert consent.status_code == 200
        assert '<html lang="fr">' in consent.text
        assert 'name="viewport"' in consent.text
        assert 'src="/assets/mail-mcp-icon.png"' in consent.text
        assert "img-src 'self'" in consent.headers["Content-Security-Policy"]
        icon = await http.get("/assets/mail-mcp-icon.png")
        assert icon.status_code == 200 and icon.headers["Content-Type"] == "image/png"
        assert icon.content.startswith(b"\x89PNG\r\n\x1a\n")
        assert "Autorisation" in consent.text
        assert "Préparer et modifier des brouillons" in consent.text
        assert "Marquer, archiver, copier et déplacer" in consent.text
        assert "Créer et renommer des dossiers" in consent.text
        assert "ni l’envoi ni la mise à la corbeille" in consent.text
        assert "smtp_secret" not in consent.text
        assert "formnovalidate" in consent.text
        assert consent.headers["Referrer-Policy"] == "strict-origin"
        assert "unsafe-inline" not in consent.headers["Content-Security-Policy"]
        stylesheet = re.search(r"<style>(.*?)</style>", consent.text, re.S)[1]
        digest = base64.b64encode(hashlib.sha256(stylesheet.encode()).digest()).decode()
        assert f"style-src 'sha256-{digest}'" in consent.headers["Content-Security-Policy"]
        form = {
            "csrf": re.search(r'name="csrf" value="([^"]+)"', consent.text)[1],
            "decision": "allow",
            "account": "denied@example.com",
            "imap_secret": "fixture-password-not-for-reflection",
        }
        denied = await http.post("/oauth/authorize", params=params, data=form, headers=browser)
        assert denied.status_code == 400
        assert "Recommencer" in denied.text and "activation d’IMAP" in denied.text
        assert form["account"] not in denied.text and form["imap_secret"] not in denied.text
        assert denied.headers["Referrer-Policy"] == "no-referrer"
        replay = await http.post("/oauth/authorize", params=params, data=form, headers=browser)
        assert replay.status_code == 400 and "formulaire a expiré" in replay.text
        invalid = await http.get(
            "/oauth/authorize",
            params={**params, "redirect_uri": "https://invalid.example/cb"},
            headers=browser,
        )
        assert invalid.status_code == 400 and "Recommencer" not in invalid.text
        assert "invalid.example" not in invalid.text


@pytest.mark.anyio
async def test_cross_account_refs_and_draft_revisions(settings_env, monkeypatch):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "draft,send")
    monkeypatch.setenv("OAUTH_ALLOWED_EMAILS", f"{ACCOUNT},other@example.com")
    settings = load_settings()
    smtp = FakeSmtp()
    app = create_app(settings, imap=FakeImap(), smtp=smtp)
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        _, first = await _grant(http, "mail.read mail.draft mail.send")
        _, second = await _grant(
            http, "mail.read mail.draft mail.send", account="other@example.com"
        )
        a, b = first["access_token"], second["access_token"]
        summaries = await _rpc(
            http, a, "tools/call", {"name": "list_emails", "arguments": {"limit": 1}}
        )
        ref = summaries.json()["result"]["structuredContent"]["messages"][0]["ref"]
        denied = await _rpc(
            http, b, "tools/call", {"name": "read_email", "arguments": {"ref": ref}}
        )
        assert denied.json()["result"]["isError"]
        args = {
            "request_key": secrets.token_urlsafe(32),
            "message": {"intent": "reply", "source": ref, "text": "Test reply"},
        }
        result = await _rpc(http, a, "tools/call", {"name": "prepare_draft", "arguments": args})
        draft = result.json()["result"]["structuredContent"]
        status = {"name": "draft_status", "arguments": {"draft_id": draft["draft_id"]}}
        assert (await _rpc(http, b, "tools/call", status)).json()["result"]["isError"]
        assert (await _rpc(http, a, "tools/call", status)).json()["result"][
            "structuredContent"
        ] == draft
        repo = Drafts(settings.app.oauth.store_path, settings.app.oauth.encryption_key)
        with pytest.raises(NotFoundError):
            repo.review("no-such-draft-id")
        _, snapshot, digest = repo.review(draft["draft_id"])
        assert snapshot["In-Reply-To"] == "<a@example.com>"
        repo.approve(draft["draft_id"], digest)
        args["draft_id"] = draft["draft_id"]
        args["revision"] = 1
        args["message"]["text"] = "Edited fixture"
        result = await _rpc(http, a, "tools/call", {"name": "prepare_draft", "arguments": args})
        new_draft = result.json()["result"]["structuredContent"]
        assert new_draft["revision"] == 2 and new_draft["status"] == "pending"
        assert new_draft["message_id"] == draft["message_id"]
        with pytest.raises(PermissionDisabledError):
            repo.approve(draft["draft_id"], digest)
        assert not smtp.messages


def test_legacy_state_is_rejected_without_writing(settings_env):
    settings = load_settings()
    path = settings.app.oauth.store_path
    legacy = OAuthStore(path)
    legacy.close()
    with pytest.raises(OAuthError, match="fresh state database"):
        OAuthStore(path, strict=True)
    still_legacy = OAuthStore(path)
    still_legacy.close()
    with pytest.raises(OAuthError, match="fresh state database"):
        OAuthStore(path, strict=True)


def test_tampered_credentials_and_signed_grant_policy(settings_env):
    settings = load_settings()
    with _service(settings) as service:
        client, code = _issue(service)
        access = service.exchange_code(_token(client, code))["access_token"]
        claims, credentials = service.authenticate_bearer(f"Bearer {access}")
        for corrupted in ("no-segments", "é.a.b", "a.b.c", str(access) + ".bad"):
            with pytest.raises(OAuthError):
                service.authenticate_bearer(f"Bearer {corrupted}")
        for forbidden in (
            replace(claims, scopes=(*claims.scopes, "mail.send")),
            replace(claims, issuer="https://other.example.com"),
            replace(claims, audience="https://other.example.com/mcp"),
        ):
            token = service.signer.issue(forbidden)
            with pytest.raises(OAuthError):
                service.authenticate_bearer(f"Bearer {token}")
        vault = CredentialVault(settings.app.oauth.encryption_key)
        sealed = vault.encrypt(credentials, binding=claims.session_id)
        assert vault.decrypt(sealed, binding=claims.session_id) == credentials
        with pytest.raises(OAuthError):
            vault.decrypt(sealed, binding="different-session")
        with pytest.raises(OAuthError):
            vault.decrypt(sealed[:30] + "invalid")
        with pytest.raises(OAuthError):
            CredentialVault().decrypt(sealed)


def test_encrypted_draft_has_single_concurrent_claim(settings_env, monkeypatch):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "draft,send")
    settings = load_settings()
    with _service(settings) as oauth, ThreadPoolExecutor(max_workers=2) as workers:
        client, code = _issue(oauth, "mail.read mail.draft mail.send")
        grant = oauth.exchange_code(_token(client, code))
        claims, _ = oauth.authenticate_bearer(f"Bearer {grant['access_token']}")
        store = Drafts(settings.app.oauth.store_path, settings.app.oauth.encryption_key)
        store.ensure_schema()
        message = EmailMessage()
        message["Message-ID"] = "<synthetic@example.com>"
        message.set_content("Private fixture")
        draft = store.prepare(claims.session_id, "fixture-request-key", message)
        repeated = store.prepare(claims.session_id, "fixture-request-key", message)
        assert draft == repeated
        with store.session() as db:
            ciphertext = db.execute("SELECT ciphertext FROM outbound_drafts").fetchone()[0]
            assert b"Private fixture" not in ciphertext
        _, _, digest = store.review(draft.draft_id)
        store.approve(draft.draft_id, digest)
        outcomes = list(
            workers.map(lambda _: store.claim(draft.draft_id, claims.session_id), range(2))
        )
        assert sum(isinstance(outcome, EmailMessage) for outcome in outcomes) == 1
        assert (
            store.finish(draft.draft_id, claims.session_id, "delivery_unknown").status
            == "delivery_unknown"
        )
        assert store.claim(draft.draft_id, claims.session_id).status == "delivery_unknown"


@pytest.mark.anyio
async def test_smtp_partial_refusal_and_sent_copy_outcome(settings_env, monkeypatch):
    monkeypatch.setenv("MAIL_ENABLE_ACTIONS", "draft,send")
    monkeypatch.setenv("MAIL_APPEND_SENT", "true")
    settings = load_settings()

    class PartialSmtp(FakeSmtp):
        def send_message(self, message):
            outcome = super().send_message(message)
            if str(message["Subject"]) == "Partial":
                return {"fixture@example.com": (550, b"fixture refusal")}
            return outcome

    class AppendUnavailable(FakeImap):
        def append(self, *_):
            return "NO", [b"could not append"]

    smtp = PartialSmtp()
    app = create_app(settings, imap=AppendUnavailable(), smtp=smtp)
    async with (
        app.router.lifespan_context(app),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as http,
    ):
        _, grant = await _grant(http, "mail.read mail.draft mail.send")
        access = grant["access_token"]
        store = Drafts(settings.app.oauth.store_path, settings.app.oauth.encryption_key)
        invalid = await _rpc(
            http,
            access,
            "tools/call",
            {
                "name": "prepare_draft",
                "arguments": {
                    "request_key": "invalid-recipient-key",
                    "message": {"to": ["broken"], "text": "Test"},
                },
            },
        )
        assert invalid.json()["result"]["isError"]
        for index, (subject, expected) in enumerate(
            (
                ("Partial", "partially_submitted"),
                ("Send", "submitted_sent_copy_failed"),
            )
        ):
            args = {
                "request_key": f"valid-unique-key-{index}",
                "message": {
                    "subject": subject,
                    "to": ["recipient@example.com"],
                    "text": "Fixture",
                    "html": "<p>Fixture</p>",
                },
            }
            prepared = await _rpc(
                http, access, "tools/call", {"name": "prepare_draft", "arguments": args}
            )
            draft = prepared.json()["result"]["structuredContent"]
            _, snapshot, digest = store.review(draft["draft_id"])
            assert (
                snapshot.get_body(preferencelist=("html",)).get_content().strip()
                == "<p>Fixture</p>"
            )
            store.approve(draft["draft_id"], digest)
            sent = await _rpc(
                http,
                access,
                "tools/call",
                {"name": "send_email", "arguments": {"draft_id": draft["draft_id"]}},
            )
            assert sent.json()["result"]["structuredContent"]["status"] == expected
        assert len(smtp.messages) == 2
