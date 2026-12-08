"""OAuth browser consent and public discovery endpoints."""

from __future__ import annotations

import hmac
import html
import json
import re
import secrets
import time
from collections import defaultdict, deque
from urllib.parse import parse_qsl, urlencode, urlsplit

import anyio
from mcp.server.auth.provider import AccessToken
from starlette.requests import Request
from starlette.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .imap_adapter import ImapAdapterError
from .oauth import OAuthError, OAuthService, _validate_redirect_uri
from .settings import Settings

_COOKIE = "__Host-mail-mcp-csrf"
_WINDOW = 600
_MAX_BUCKETS = 4096
_ACCOUNT = re.compile(r"[^\x00-\x20\x7f@]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", re.ASCII)


def _values(raw: str) -> dict[str, str]:
    items = parse_qsl(raw, keep_blank_values=True, max_num_fields=32, errors="strict")
    result = dict(items)
    if len(result) != len(items) or any(len(key) > 80 for key in result):
        raise OAuthError("invalid_request", "Invalid or duplicate parameters")
    return result


def _unique_json(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate JSON properties")
    return result


def _failure(exc: OAuthError) -> JSONResponse:
    code = exc.error
    status = 429 if code == "temporarily_unavailable" else 400
    return JSONResponse({"error": code, "error_description": exc.description}, status_code=status)


def account_allowed(settings: Settings, identity: str) -> bool:
    if len(identity) > 254 or not _ACCOUNT.fullmatch(identity):
        return False
    local, domain = identity.rsplit("@", 1)
    return (
        f"{local}@{domain.lower()}" in settings.allowed_accounts
        or domain.lower() in settings.allowed_domains
    )


class MailTokenVerifier:
    def __init__(self, oauth: OAuthService, settings: Settings) -> None:
        self.oauth = oauth
        self.settings = settings

    async def verify_token(self, token: str) -> AccessToken | None:
        try:
            claims, credentials = self.oauth.authenticate_bearer(f"Bearer {token}")
        except OAuthError:
            return None
        if not account_allowed(self.settings, credentials.imap_username):
            return None
        active_scopes = set(self.settings.app.oauth.required_scopes)
        return AccessToken(
            token=token,
            client_id=claims.session_id,
            subject=claims.subject,
            expires_at=claims.expires_at,
            resource=claims.audience,
            scopes=[scope for scope in claims.scopes if scope in active_scopes],
            claims={"iss": claims.issuer},
        )


class OAuthRoutes:
    def __init__(
        self,
        settings: Settings,
        oauth: OAuthService,
        limiter: anyio.CapacityLimiter,
    ) -> None:
        self.settings = settings
        self.oauth = oauth
        self.limiter = limiter
        self.entries: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self.one_time: dict[str, tuple[bytes, float]] = {}
        for redirect in settings.redirects:
            _validate_redirect_uri(
                redirect, settings.app.oauth.allowed_redirect_uri_patterns, allow_loopback=True
            )

    def limit(self, category: str, key: str, maximum: int) -> None:
        now = time.monotonic()
        for bucket, timestamps in list(self.entries.items()):
            while timestamps and timestamps[0] <= now - _WINDOW:
                timestamps.popleft()
            if not timestamps:
                del self.entries[bucket]
        if len(self.entries) >= _MAX_BUCKETS and (category, key) not in self.entries:
            raise OAuthError("temporarily_unavailable", "Try again later")
        timestamps = self.entries[category, key]
        if len(timestamps) >= maximum:
            raise OAuthError("temporarily_unavailable", "Try again later")
        timestamps.append(now)

    @staticmethod
    def _peer(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    async def server_metadata(self, _: Request) -> Response:
        metadata = self.oauth.authorization_server_metadata()
        metadata["revocation_endpoint"] = f"{self.settings.app.oauth.issuer}/oauth/revoke"
        metadata["revocation_endpoint_auth_methods_supported"] = ["none"]
        metadata["authorization_response_iss_parameter_supported"] = True
        return JSONResponse(metadata)

    async def register(self, request: Request) -> Response:
        try:
            self.limit("register", self._peer(request), 20)
            data = json.loads(await request.body(), object_pairs_hook=_unique_json)
            if not isinstance(data, dict):
                raise ValueError("Expected object")
            return JSONResponse(self.oauth.register_client(data), status_code=201)
        except OAuthError as exc:
            return _failure(exc)
        except ValueError, RecursionError:
            return _failure(OAuthError("invalid_request", "Invalid registration body"))

    async def authorize(self, request: Request) -> Response:
        try:
            raw = request.scope["query_string"]
            parameters = _values(raw.decode("ascii"))
            client = self.oauth.validate_authorize_request(parameters)
            if request.method == "GET":
                self.limit("consent", self._peer(request), 60)
                return self._consent(raw, parameters, client.client_id)
            form = _values((await request.body()).decode("ascii"))
            token = request.cookies.get(_COOKIE, "")
            given = form.get("csrf", "")
            if (
                not token
                or not token.isascii()
                or not given.isascii()
                or not secrets.compare_digest(token, given)
            ):
                raise OAuthError("invalid_request", "Authorization form expired or invalid")
            stamp = self.one_time.pop(self._csrf_key(token), None)
            if stamp is None or stamp[0] != raw or stamp[1] < time.monotonic():
                raise OAuthError("invalid_request", "Authorization form expired or invalid")
            if form.get("decision") == "deny":
                separator = "&" if "?" in parameters["redirect_uri"] else "?"
                query = {"error": "access_denied", "iss": self.settings.app.oauth.issuer}
                if "state" in parameters:
                    query["state"] = parameters["state"]
                return self._clear(
                    RedirectResponse(
                        parameters["redirect_uri"] + separator + urlencode(query), status_code=303
                    )
                )
            if form.get("decision") != "allow":
                raise OAuthError("invalid_request", "Authorization choice is required")
            response = await self._approve(request, parameters, form)
            return self._clear(response)
        except OAuthError as exc:
            return _failure(exc)
        except ValueError, TimeoutError, RecursionError:
            return _failure(OAuthError("invalid_request", "Invalid authorization request"))

    async def _approve(
        self, request: Request, parameters: dict[str, str], form: dict[str, str]
    ) -> Response:
        self.limit("login", self._peer(request), self.settings.login_limit)
        username = form.get("account", "")
        password = form.get("imap_secret", "")
        wants_send = "mail.send" in parameters["scope"].split()
        smtp_password = form.get("smtp_secret") or password
        imap_valid = (
            bool(password)
            and len(password) <= 4096
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in password)
        )
        smtp_valid = (
            bool(smtp_password)
            and len(smtp_password) <= 4096
            and not any(ord(ch) < 32 or ord(ch) == 127 for ch in smtp_password)
        )
        if (
            not account_allowed(self.settings, username)
            or not imap_valid
            or (wants_send and not smtp_valid)
        ):
            raise OAuthError("access_denied", "Mailbox authorization failed")
        self.limit("account", username, self.settings.login_limit * 2)

        def verify_and_issue() -> str:
            # The service uses this adapter through the injected verifier.
            return self.oauth.authorize_with_credentials(
                parameters,
                imap_username=username,
                imap_password=password,
                smtp_username=username,
                smtp_password=smtp_password if wants_send else "unused",
                sender_display_name="Mail MCP",
                sender_email=username,
            )

        try:
            with anyio.fail_after(self.settings.operation_timeout):
                redirect = await anyio.to_thread.run_sync(verify_and_issue, limiter=self.limiter)
        except ImapAdapterError as exc:
            raise OAuthError("access_denied", "Mailbox authorization failed") from exc
        return RedirectResponse(redirect, status_code=303)

    def _csrf_key(self, nonce: str) -> str:
        return hmac.digest(
            self.settings.app.oauth.cookie_secret.encode(), nonce.encode(), "sha256"
        ).hex()

    def _consent(self, raw: bytes, parameters: dict[str, str], client_id: str) -> Response:
        now = time.monotonic()
        self.one_time = {key: item for key, item in self.one_time.items() if item[1] > now}
        if len(self.one_time) >= _MAX_BUCKETS:
            raise OAuthError("temporarily_unavailable", "Try again later")
        token = secrets.token_urlsafe(32)
        self.one_time[self._csrf_key(token)] = (raw, now + 300)
        destination = html.escape(parameters["redirect_uri"])
        issuer = html.escape(self.settings.app.oauth.issuer)
        target = html.escape(parameters["resource"])
        action = "/oauth/authorize?" + html.escape(raw.decode("ascii"), quote=True)
        scopes = " ".join(parameters["scope"].split())
        smtp = ""
        if "mail.send" in scopes.split():
            smtp = '<p><label>Separate SMTP secret (optional) <input name="smtp_secret" type="password" maxlength="4096"></label></p>'
        body = f"""<!doctype html><html lang="en"><meta charset="utf-8"><title>Mail MCP authorization</title>
<h1>Connect a mailbox</h1><p>Server {issuer}</p><p>Client registration {html.escape(client_id)}</p>
<p>Callback {destination}</p><p>Resource {target}</p><p>Requested access {html.escape(scopes)}</p>
<form method="post" action="{action}">
<input type="hidden" name="csrf" value="{token}">
<p><label>Mailbox address <input type="email" name="account" maxlength="254" autocomplete="username"></label></p>
<p><label>IMAP app password or provider access token <input name="imap_secret" type="password" maxlength="4096" autocomplete="current-password"></label></p>
{smtp}
<button name="decision" value="allow">Authorize mailbox</button>
<button name="decision" value="deny">Cancel</button></form></html>"""
        response = HTMLResponse(
            body,
            headers={
                "Content-Security-Policy": "default-src 'none'; form-action 'self' "
                + self._callback_origin(parameters["redirect_uri"])
                + "; frame-ancestors 'none'; base-uri 'none'",
                "X-Frame-Options": "DENY",
            },
        )
        response.set_cookie(_COOKIE, token, max_age=300, secure=True, httponly=True, samesite="lax")
        return response

    @staticmethod
    def _callback_origin(uri: str) -> str:
        value = urlsplit(uri)
        return f"{value.scheme}://{value.netloc}"

    @staticmethod
    def _clear(response: Response) -> Response:
        response.delete_cookie(_COOKIE, secure=True, httponly=True)
        return response

    async def token(self, request: Request) -> Response:
        try:
            self.limit("token", self._peer(request), 120)
            data = _values((await request.body()).decode("ascii"))
            if request.headers.get("authorization") or "client_secret" in data:
                raise OAuthError("invalid_client", "Only public client authentication is supported")
            self.oauth.store.cleanup_expired()
            return JSONResponse(self.oauth.exchange_code(data))
        except OAuthError as exc:
            return _failure(exc)
        except ValueError:
            return _failure(OAuthError("invalid_request", "Invalid token parameters"))

    async def revoke(self, request: Request) -> Response:
        try:
            self.limit("revoke", self._peer(request), 60)
            data = _values((await request.body()).decode("ascii"))
            record = self.oauth.store.get_refresh_token(
                self.oauth.hash_refresh_token(data.get("token", ""))
            )
            if record and secrets.compare_digest(
                record.client_id, data.get("client_id", "").encode("ascii").decode("ascii")
            ):
                self.oauth.store.revoke_session(record.session_id)
            return Response(status_code=200)
        except OAuthError as exc:
            return _failure(exc)
        except ValueError:
            return _failure(OAuthError("invalid_request", "Invalid revocation parameters"))
