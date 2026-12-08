"""Measure authenticated list_folders calls through ASGI with a synthetic IMAP peer."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import logging
import os
import platform
import secrets
import statistics
import tempfile
import time
from contextlib import contextmanager
from importlib.metadata import version
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx2
from mcp_types.version import LATEST_HANDSHAKE_VERSION
from starlette.applications import Starlette

from imap_smtp_mcp.app import create_app
from imap_smtp_mcp.oauth import OAuthService
from imap_smtp_mcp.settings import load_settings

ISSUER = "https://mail-mcp.example.com"
CALLBACK = "https://agent.example.com/callback"
ACCOUNT = "test-mailbox@example.com"


class FixtureMailbox:
    @contextmanager
    def session(self, username, _password):
        assert username == ACCOUNT
        yield self

    def list(self):
        return "OK", [b'(\\HasNoChildren) "/" "INBOX"']


async def check_agents_sdk(app: Starlette, authorization: str) -> None:
    from agents.mcp import MCPServerStreamableHttp

    async with (
        app.router.lifespan_context(app),
        MCPServerStreamableHttp(
            name="Mail MCP fixture",
            params={
                "url": f"{ISSUER}/mcp",
                "headers": {"Authorization": authorization},
                "httpx_client_factory": lambda **options: httpx2.AsyncClient(
                    transport=httpx2.ASGITransport(app=app),
                    base_url=ISSUER,
                    **options,
                ),
            },
        ) as server,
    ):
        tools = await server.list_tools()
        assert "list_folders" in {tool.name for tool in tools}
        result = await server.call_tool("list_folders", {})
        assert result.structured_content == {
            "folders": [{"name": "INBOX", "attributes": [r"\HasNoChildren"]}],
            "truncated": False,
        }
    print(
        json.dumps(
            {"openai_agents": version("openai-agents"), "mcp": version("mcp"), "result": "pass"}
        )
    )


async def run(count: int, agents_sdk_check: bool = False) -> None:
    logging.disable(logging.CRITICAL)
    with tempfile.TemporaryDirectory() as state:
        os.environ.update(
            {
                "APP_DATA_DIR": state,
                "MAIL_STATE_PATH": str(Path(state) / "fixture.sqlite3"),
                "MCP_PUBLIC_BASE_URL": ISSUER,
                "OAUTH_ALLOWED_REDIRECT_URIS": CALLBACK,
                "OAUTH_ALLOWED_EMAILS": ACCOUNT,
                "OAUTH_SIGNING_KEY": secrets.token_urlsafe(32),
                "OAUTH_COOKIE_SECRET": secrets.token_urlsafe(32),
                "OAUTH_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
                "MAIL_ENABLE_ACTIONS": "",
            }
        )
        settings = load_settings()
        oauth = OAuthService(settings.app, imap_verifier=lambda *_: None)
        try:
            client_id = str(oauth.register_client({"redirect_uris": [CALLBACK]})["client_id"])
            verifier = secrets.token_urlsafe(32)
            challenge = (
                base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
                .decode()
                .rstrip("=")
            )
            redirect = oauth.authorize_with_credentials(
                {
                    "client_id": client_id,
                    "redirect_uri": CALLBACK,
                    "scope": "mail.read",
                    "resource": ISSUER + "/mcp",
                    "response_type": "code",
                    "code_challenge": challenge,
                    "code_challenge_method": "S256",
                },
                imap_username=ACCOUNT,
                imap_password="fixture-only",
                smtp_username=ACCOUNT,
                smtp_password="fixture-only",
                sender_display_name="Fixture",
                sender_email=ACCOUNT,
            )
            code = parse_qs(urlsplit(redirect).query)["code"][0]
            grant = oauth.exchange_code(
                {
                    "client_id": client_id,
                    "resource": ISSUER + "/mcp",
                    "grant_type": "authorization_code",
                    "redirect_uri": CALLBACK,
                    "code_verifier": verifier,
                    "code": code,
                }
            )
        finally:
            oauth.store.close()

        app = create_app(settings, imap=FixtureMailbox())
        headers = {
            "authorization": f"Bearer {grant['access_token']}",
            "accept": "application/json, text/event-stream",
            "mcp-protocol-version": LATEST_HANDSHAKE_VERSION,
        }
        if agents_sdk_check:
            await check_agents_sdk(app, headers["authorization"])
            return
        request = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "list_folders", "arguments": {}},
        }
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=ISSUER) as client,
        ):
            samples = []
            for index in range(count + 25):
                started = time.perf_counter_ns()
                response = await client.post("/mcp", headers=headers, json=request)
                assert (
                    response.json()["result"]["structuredContent"]["folders"][0]["name"] == "INBOX"
                )
                if index >= 25:
                    samples.append((time.perf_counter_ns() - started) / 1e6)
        ordered = sorted(samples)
        print(
            json.dumps(
                {
                    "python": platform.python_version(),
                    "system": platform.system(),
                    "machine": platform.machine(),
                    "iterations": count,
                    "median_ms": round(statistics.median(ordered), 3),
                    "p95_ms": round(ordered[(count * 95 + 99) // 100 - 1], 3),
                    "sequential_calls_per_second": round(1000 * count / sum(ordered), 1),
                }
            )
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--agents-sdk-check", action="store_true")
    args = parser.parse_args()
    if args.iterations < 20:
        parser.error("Use at least 20 iterations")
    asyncio.run(run(args.iterations, agents_sdk_check=args.agents_sdk_check))


if __name__ == "__main__":
    main()
