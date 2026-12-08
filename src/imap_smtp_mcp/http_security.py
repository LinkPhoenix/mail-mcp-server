"""HTTP boundaries shared by OAuth and MCP routes."""

from __future__ import annotations

import json
import logging
import secrets
import time
from contextvars import ContextVar
from urllib.parse import urlsplit

import anyio
from starlette.datastructures import Headers
from starlette.responses import Response
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from .settings import Settings

request_id: ContextVar[str] = ContextVar("request_id", default="")
logger = logging.getLogger("mail_mcp")
_RESERVED = (
    "host",
    "origin",
    "authorization",
    "content-length",
    "content-type",
    "mcp-protocol-version",
    "mcp-session-id",
)


def audit(event: str, outcome: str, elapsed: float) -> None:
    logger.info(
        json.dumps(
            {
                "event": event,
                "outcome": outcome,
                "request_id": request_id.get(),
                "duration_ms": round(elapsed * 1000, 1),
            }
        )
    )


class HttpBoundary:
    def __init__(self, app: ASGIApp, settings: Settings) -> None:
        self.app = app
        self.host = urlsplit(settings.app.oauth.public_base_url).netloc
        self.origin = settings.app.oauth.public_base_url
        self.mcp_origins = (self.origin, *settings.app_origins)
        self.max_body = settings.request_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope["path"]
        headers = Headers(scope=scope)
        outcome = "error"
        started = time.monotonic()
        trace = secrets.token_hex(12)
        reset = request_id.set(trace)

        async def send_headers(message: Message) -> None:
            nonlocal outcome
            if message["type"] == "http.response.start":
                outcome = str(message["status"])
                # Browsers send Origin: null on form POSTs from a no-referrer page.
                # The consent page can disclose its origin without exposing its OAuth query.
                consent = (
                    path == "/oauth/authorize" and scope["method"] == "GET" and outcome == "200"
                )
                referrer_policy = b"strict-origin" if consent else b"no-referrer"
                message["headers"] = [
                    *message["headers"],
                    (b"x-request-id", trace.encode()),
                    (b"cache-control", b"no-store"),
                    (b"x-content-type-options", b"nosniff"),
                    (b"referrer-policy", referrer_policy),
                ]
            await send(message)

        try:
            if any(len(headers.getlist(key)) > 1 for key in _RESERVED):
                await Response(status_code=400)(scope, receive, send_headers)
                return
            probe = path in ("/healthz", "/readyz") and headers.get("host") == "127.0.0.1:8000"
            if headers.get("host") != self.host and not probe:
                await Response(status_code=421)(scope, receive, send_headers)
                return
            origin = headers.get("origin")
            origins = self.mcp_origins if path == "/mcp" else (self.origin,)
            if origin is not None and origin not in origins:
                await Response(status_code=403)(scope, receive, send_headers)
                return
            if len(scope["query_string"]) > 8192 or len(headers.get("authorization", "")) > 4096:
                await Response(status_code=400)(scope, receive, send_headers)
                return
            if scope["method"] == "POST":
                content_type = headers.get("content-type", "").split(";", 1)[0].strip().lower()
                expected = (
                    "application/json"
                    if path in ("/mcp", "/sse", "/oauth/register")
                    else "application/x-www-form-urlencoded"
                )
                if (
                    content_type != expected
                    or headers.get("content-encoding", "identity") != "identity"
                ):
                    await Response(status_code=415)(scope, receive, send_headers)
                    return
                limit = self.max_body if path == "/mcp" else 16384
                body = bytearray()
                try:
                    with anyio.fail_after(10):
                        while True:
                            chunk = await receive()
                            if chunk["type"] == "http.disconnect":
                                return
                            body.extend(chunk["body"])
                            if len(body) > limit:
                                await Response(status_code=413)(scope, receive, send_headers)
                                return
                            if not chunk.get("more_body", False):
                                break
                except TimeoutError:
                    await Response(status_code=408)(scope, receive, send_headers)
                    return
                delivered = False

                async def replay() -> Message:
                    nonlocal delivered
                    if delivered:
                        return await receive()
                    delivered = True
                    return {"type": "http.request", "body": bytes(body), "more_body": False}

                await self.app(scope, replay, send_headers)
            else:
                await self.app(scope, receive, send_headers)
        finally:
            if path not in ("/healthz", "/readyz"):
                category = (
                    "mcp_http"
                    if path == "/mcp"
                    else "oauth_http"
                    if path.startswith("/oauth/")
                    else "http"
                )
                audit(category, outcome, time.monotonic() - started)
            request_id.reset(reset)
