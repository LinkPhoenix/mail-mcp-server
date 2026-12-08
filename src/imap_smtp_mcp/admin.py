"""Local administration. These actions have no HTTP or MCP interface."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
from contextlib import closing
from email.message import MIMEPart
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

from .drafts import Drafts
from .errors import MCPError
from .oauth import OAuthStore
from .settings import load_settings


def _rotate(path: str, current: str, replacement: str) -> None:
    old = Fernet(current.encode("ascii"))
    new = Fernet(replacement.encode("ascii"))
    if current == replacement:
        raise ValueError("The replacement key must differ")
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("BEGIN EXCLUSIVE")
        for session_id, value in db.execute(
            "SELECT session_id, encrypted_credentials FROM credential_sessions"
        ).fetchall():
            ciphertext = new.encrypt(old.decrypt(value.encode("ascii"))).decode("ascii")
            db.execute(
                "UPDATE credential_sessions SET encrypted_credentials = ? WHERE session_id = ?",
                (ciphertext, session_id),
            )
        for draft_id, value in db.execute("SELECT id, ciphertext FROM outbound_drafts").fetchall():
            draft_ciphertext = new.encrypt(old.decrypt(value))
            db.execute(
                """UPDATE outbound_drafts SET ciphertext=?, approved_until=NULL,
                   status=CASE WHEN status='approved' THEN 'pending' ELSE status END WHERE id=?""",
                (draft_ciphertext, draft_id),
            )


def _backup(source: str, destination: Path) -> None:
    # Reserve the path first so operator input cannot overwrite another data file.
    with destination.open("xb"):
        pass
    with closing(sqlite3.connect(source)) as live, closing(sqlite3.connect(destination)) as backup:
        live.backup(backup)


def _require_initialized(path: str) -> None:
    if not Path(path).is_file():
        raise ValueError("The server state database does not exist")


def main() -> None:
    os.umask(0o077)
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("review", "approve"):
        command = commands.add_parser(name)
        command.add_argument("draft_id")
        if name == "approve":
            command.add_argument("review_digest")
    commands.add_parser("revoke-all")
    backup = commands.add_parser("backup")
    backup.add_argument("destination", type=Path)
    rotation = commands.add_parser("rotate-key")
    rotation.add_argument("replacement_key_file", type=Path)
    rotation.add_argument("--offline", action="store_true", required=True)
    args = parser.parse_args()
    settings = load_settings()
    oauth = settings.app.oauth
    try:
        _require_initialized(oauth.store_path)
        drafts = Drafts(oauth.store_path, oauth.encryption_key)
        if args.command == "review":
            status, message, digest = drafts.review(args.draft_id)
            attachment_details = []
            for part in message.iter_attachments():
                payload = part.get_payload(decode=True) or b""
                if not isinstance(payload, bytes):
                    payload = part.as_bytes()
                attachment_details.append(
                    {
                        "filename": part.get_filename(),
                        "size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
            print(
                json.dumps(
                    {
                        **status.model_dump(),
                        "review_digest": digest,
                        "headers": dict(map(lambda item: (item[0], str(item[1])), message.items())),
                        "text": part_text(message.get_body(preferencelist=("plain",))),
                        "html": part_text(message.get_body(preferencelist=("html",))),
                        "attachments": attachment_details,
                    },
                    indent=2,
                    ensure_ascii=True,
                )
            )
        elif args.command == "approve":
            if "send" not in settings.enabled:
                raise ValueError("SMTP submission is disabled")
            print(drafts.approve(args.draft_id, args.review_digest).model_dump_json())
        elif args.command == "revoke-all":
            store = OAuthStore(oauth.store_path, strict=True)
            try:
                with drafts.session() as db:
                    db.execute("UPDATE credential_sessions SET revoked = 1")
                store.cleanup_expired()
            finally:
                store.close()
        elif args.command == "backup":
            _backup(oauth.store_path, args.destination)
        elif args.command == "rotate-key":
            with args.replacement_key_file.open(encoding="ascii") as handle:
                key = handle.read(512).strip()
            _rotate(oauth.store_path, oauth.encryption_key, key)
    except (InvalidToken, OSError, ValueError, sqlite3.Error, MCPError) as exc:
        parser.exit(1, f"Administration action failed ({type(exc).__name__})\n")


def part_text(part: MIMEPart | None) -> str | None:
    return str(part.get_content()) if part is not None else None


if __name__ == "__main__":
    main()
