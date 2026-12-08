"""Exercise container startup and its local HTTP boundary without network access."""

from __future__ import annotations

import argparse
import base64
import os
import secrets
import subprocess

SMOKE = """
import json
import os
import subprocess
import time
import urllib.error
import urllib.request

assert os.geteuid() == 10001
with open("/proc/self/mountinfo", encoding="utf-8") as mounts:
    root = next(entry.split() for entry in mounts if entry.split()[4] == "/")
assert "ro" in root[5].split(",")
p = subprocess.Popen(["mail-mcp-server"])
try:
    host = {"Host": "mail-mcp.example.com"}
    for i in range(int(os.environ["MAIL_SMOKE_WAIT"]) * 10):
        try:
            url = "http://127.0.0.1:8000/readyz"
            with urllib.request.urlopen(url, timeout=1) as response:
                assert json.load(response)["ready"]
            break
        except urllib.error.URLError:
            if p.poll() is not None:
                raise RuntimeError("Server exited during startup") from None
            time.sleep(0.1)
    else:
        raise TimeoutError("Server did not become ready")
    request = urllib.request.Request("http://127.0.0.1:8000/mcp", headers=host | {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }, data=b'{"jsonrpc":"2.0","id":1,"method":"tools/list"}')
    try:
        urllib.request.urlopen(request, timeout=2).close()
    except urllib.error.HTTPError as error:
        assert error.code == 401
        assert "/.well-known/oauth-protected-resource/mcp" in error.headers["WWW-Authenticate"]
        error.close()
    else:
        raise AssertionError("MCP accepted a request without OAuth")
    print("Non-root, read-only filesystem, readiness and OAuth discovery passed.")
finally:
    p.terminate()
    p.wait(timeout=10)
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image")
    parser.add_argument("--platform")
    parser.add_argument("--wait", type=int, default=20)
    args = parser.parse_args()
    settings = {
        "MCP_PUBLIC_BASE_URL": "https://mail-mcp.example.com",
        "MCP_HOST": "127.0.0.1",
        "APP_DATA_DIR": "/tmp/mail-state",
        "MAIL_SMOKE_WAIT": str(args.wait),
        "OAUTH_ALLOWED_EMAILS": "test-mailbox@example.com",
        "OAUTH_ALLOWED_REDIRECT_URIS": "https://agent.example.com/callback",
        "OAUTH_SIGNING_KEY": secrets.token_urlsafe(32),
        "OAUTH_COOKIE_SECRET": secrets.token_urlsafe(32),
        "OAUTH_ENCRYPTION_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
    }
    environment_flags = [flag for name in settings for flag in ("--env", name)]
    platform_args = ["--platform", args.platform] if args.platform else []
    subprocess.run(
        [
            "docker",
            "run",
            "--rm",
            *platform_args,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "96",
            "--memory",
            "256m",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,nodev,size=16m",
            *environment_flags,
            args.image,
            "python",
            "-c",
            SMOKE,
        ],
        env={**os.environ, **settings},
        check=True,
        timeout=args.wait + 25,
    )


if __name__ == "__main__":
    main()
