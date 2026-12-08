"""Encrypted outbound drafts and an operator-approved, single-use submission claim."""

from __future__ import annotations

import hashlib
import re
import secrets
import smtplib
import sqlite3
import time
from contextlib import closing, contextmanager
from email import policy
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import getaddresses, localtime, make_msgid
from typing import Annotated, Iterator, Literal

from cryptography.fernet import Fernet, InvalidToken
from pydantic import BaseModel, ConfigDict, Field

from .errors import InvalidInputError, NotFoundError, PermissionDisabledError
from .mailbox import Mailbox, MessageRef
from .oauth import MailCredentials
from .send_tools import parse_outbound_attachments
from .settings import Settings
from .smtp_adapter import SmtpAdapter, SmtpAdapterError

_Id = Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{16,96}$")]
_Address = Annotated[str, Field(min_length=3, max_length=254)]
_MessageId = re.compile(r"<[^<>\s]+>")
_DRAFT_TTL = 7 * 86400
_APPROVAL_TTL = 15 * 60


class AttachmentInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    filename: Annotated[str, Field(min_length=1, max_length=255)]
    content_type: Annotated[str, Field(min_length=3, max_length=128)]
    content_base64: str


class Composition(BaseModel):
    model_config = ConfigDict(extra="forbid")
    to: Annotated[list[_Address], Field(max_length=25)] = Field(default_factory=list)
    cc: Annotated[list[_Address], Field(max_length=25)] = Field(default_factory=list)
    bcc: Annotated[list[_Address], Field(max_length=25)] = Field(default_factory=list)
    subject: Annotated[str, Field(max_length=512, pattern=r"^[^\x00-\x1f\x7f]*$")] = ""
    text: Annotated[str, Field(max_length=64000)]
    html: Annotated[str, Field(max_length=64000)] | None = None
    attachments: Annotated[list[AttachmentInput], Field(max_length=10)] = Field(
        default_factory=list
    )
    source: MessageRef | None = None
    intent: Literal["new", "reply", "reply_all", "forward"] = "new"


class DraftStatus(BaseModel):
    draft_id: _Id
    revision: int
    status: str
    message_id: str


def _address(value: str) -> Address:
    if not value.isascii() or any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise InvalidInputError("Recipient addresses must be ASCII addr-specs")
    try:
        addr = Address(addr_spec=value)
        if not addr.domain or not addr.username or addr.addr_spec != value:
            raise ValueError
        return addr
    except ValueError as exc:
        raise InvalidInputError("Invalid mailbox address") from exc


class Drafts:
    def __init__(self, path: str, encryption_key: str) -> None:
        self.path = path
        self.vault = Fernet(encryption_key.encode("ascii"))

    def ensure_schema(self) -> None:
        with self.session() as db:
            db.execute("""
                CREATE TABLE IF NOT EXISTS outbound_drafts (
                    id TEXT PRIMARY KEY, owner TEXT NOT NULL, request_key TEXT NOT NULL,
                    revision INTEGER NOT NULL, status TEXT NOT NULL, updated INTEGER NOT NULL,
                    approved_until INTEGER, message_id TEXT NOT NULL, ciphertext BLOB NOT NULL,
                    UNIQUE(owner, request_key)
                )
            """)

    @contextmanager
    def session(self) -> Iterator[sqlite3.Connection]:
        with closing(sqlite3.connect(self.path, timeout=5)) as db, db:
            db.row_factory = sqlite3.Row
            yield db

    @staticmethod
    def _record(db: sqlite3.Connection, draft_id: str, owner: str | None) -> sqlite3.Row:
        if owner is None:
            row = db.execute("SELECT * FROM outbound_drafts WHERE id = ?", (draft_id,)).fetchone()
        else:
            row = db.execute(
                "SELECT * FROM outbound_drafts WHERE id = ? AND owner = ?", (draft_id, owner)
            ).fetchone()
        if row is None:
            raise NotFoundError("Draft is unavailable")
        return row

    @staticmethod
    def _status(row: sqlite3.Row) -> DraftStatus:
        return DraftStatus(
            draft_id=row["id"],
            revision=row["revision"],
            status=row["status"],
            message_id=row["message_id"],
        )

    def _encrypt(self, draft_id: str, owner: str, message: EmailMessage) -> bytes:
        return self.vault.encrypt(
            f"{draft_id}\n{owner}\n".encode() + message.as_bytes(policy=policy.SMTP)
        )

    def _decrypt(self, row: sqlite3.Row) -> EmailMessage:
        try:
            prefix = f"{row['id']}\n{row['owner']}\n".encode()
            raw = self.vault.decrypt(row["ciphertext"])
            if not raw.startswith(prefix):
                raise InvalidToken
            return BytesParser(policy=policy.default).parsebytes(raw[len(prefix) :])
        except InvalidToken as exc:
            raise PermissionDisabledError("Draft cannot be decrypted") from exc

    def prepare(
        self,
        owner: str,
        request_key: str,
        message: EmailMessage,
        draft_id: str | None = None,
        expected_revision: int | None = None,
    ) -> DraftStatus:
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            now = int(time.time())
            db.execute(
                "DELETE FROM outbound_drafts WHERE updated < ? AND status IN ('pending', 'approved')",
                (now - _DRAFT_TTL,),
            )
            previous = db.execute(
                "SELECT * FROM outbound_drafts WHERE owner = ? AND request_key = ?",
                (owner, request_key),
            ).fetchone()
            if draft_id is None:
                if previous is not None:
                    return self._status(previous)
                if db.execute("SELECT COUNT(*) FROM outbound_drafts").fetchone()[0] >= 1024:
                    raise PermissionDisabledError("Draft storage quota reached")
                if (
                    db.execute(
                        "SELECT COUNT(*) FROM outbound_drafts WHERE owner = ?", (owner,)
                    ).fetchone()[0]
                    >= 64
                ):
                    raise PermissionDisabledError("Session draft quota reached")
                draft_id = secrets.token_urlsafe(24)
                db.execute(
                    "INSERT INTO outbound_drafts VALUES (?, ?, ?, 1, 'pending', ?, NULL, ?, ?)",
                    (
                        draft_id,
                        owner,
                        request_key,
                        now,
                        str(message["Message-ID"]),
                        self._encrypt(draft_id, owner, message),
                    ),
                )
            else:
                row = self._record(db, draft_id, owner)
                if (
                    row["request_key"] != request_key
                    or row["revision"] != expected_revision
                    or row["status"] not in ("pending", "approved")
                ):
                    raise InvalidInputError("Draft revision or edit state changed")
                del message["Message-ID"]
                message["Message-ID"] = row["message_id"]
                db.execute(
                    """UPDATE outbound_drafts SET revision=revision+1, status='pending',
                       updated=?, approved_until=NULL, ciphertext=? WHERE id=?""",
                    (now, self._encrypt(draft_id, owner, message), draft_id),
                )
            return self._status(self._record(db, draft_id, owner))

    def status(self, draft_id: str, owner: str) -> DraftStatus:
        with self.session() as db:
            return self._status(self._record(db, draft_id, owner))

    def review(self, draft_id: str) -> tuple[DraftStatus, EmailMessage, str]:
        with self.session() as db:
            row = self._record(db, draft_id, None)
            return (
                self._status(row),
                self._decrypt(row),
                hashlib.sha256(row["ciphertext"]).hexdigest(),
            )

    def approve(self, draft_id: str, expected_digest: str) -> DraftStatus:
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self._record(db, draft_id, None)
            now = int(time.time())
            digest = hashlib.sha256(row["ciphertext"]).hexdigest()
            if (
                not secrets.compare_digest(expected_digest, digest)
                or row["status"] not in ("pending", "approved")
                or row["updated"] < now - _DRAFT_TTL
            ):
                raise PermissionDisabledError("Draft changed, expired or is no longer approvable")
            session = db.execute(
                "SELECT revoked, scopes FROM credential_sessions WHERE session_id=?",
                (row["owner"],),
            ).fetchone()
            if (
                session is None
                or session["revoked"]
                or "mail.send" not in session["scopes"].split()
            ):
                raise PermissionDisabledError("Draft has no live send grant")
            db.execute(
                "UPDATE outbound_drafts SET status='approved', approved_until=? WHERE id=?",
                (now + _APPROVAL_TTL, draft_id),
            )
            return self._status(self._record(db, draft_id, None))

    def claim(self, draft_id: str, owner: str) -> EmailMessage | DraftStatus:
        with self.session() as db:
            db.execute("BEGIN IMMEDIATE")
            row = self._record(db, draft_id, owner)
            if row["status"] not in ("pending", "approved"):
                return self._status(row)
            now = int(time.time())
            session = db.execute(
                "SELECT revoked, scopes FROM credential_sessions WHERE session_id=?", (owner,)
            ).fetchone()
            if (
                session is None
                or session["revoked"]
                or "mail.send" not in session["scopes"].split()
            ):
                raise PermissionDisabledError("Draft has no live send grant")
            if row["status"] != "approved" or row["approved_until"] <= now:
                raise PermissionDisabledError("Operator approval is required or has expired")
            message = self._decrypt(row)
            db.execute(
                "UPDATE outbound_drafts SET status='in_flight', approved_until=NULL, updated=? WHERE id=?",
                (now, draft_id),
            )
            return message

    def finish(self, draft_id: str, owner: str, status: str) -> DraftStatus:
        with self.session() as db:
            db.execute(
                "UPDATE outbound_drafts SET status=?, updated=? WHERE id=? AND owner=? AND status='in_flight'",
                (status, int(time.time()), draft_id, owner),
            )
            return self._status(self._record(db, draft_id, owner))


def compose(
    settings: Settings, mailbox: Mailbox, credentials: MailCredentials, spec: Composition
) -> EmailMessage:
    if not credentials.sender_email:
        raise PermissionDisabledError("Mailbox does not have a bound SMTP sender")
    if (spec.source is None) != (spec.intent == "new"):
        raise InvalidInputError("Replies and forwards require a source message")
    sender = _address(credentials.sender_email)
    to, cc, bcc = list(spec.to), list(spec.cc), list(spec.bcc)
    subject = spec.subject
    body = spec.text
    message = EmailMessage(policy=policy.SMTP)
    if spec.source:
        headers = mailbox.headers(credentials, spec.source)
        parent = BytesParser(policy=policy.default).parsebytes(headers.raw_headers.encode())
        if spec.intent in ("reply", "reply_all"):
            if not to:
                target = str(parent.get("Reply-To", parent.get("From", "")))
                to = [address for _, address in getaddresses([target])]
            if spec.intent == "reply_all":
                cc.extend(
                    address
                    for _, address in getaddresses(
                        [str(parent.get("To", "")), str(parent.get("Cc", ""))]
                    )
                )
            parent_ids = _MessageId.findall(str(parent.get("Message-ID", "")))
            if parent_ids:
                references = _MessageId.findall(str(parent.get("References", "")))[-20:]
                message["In-Reply-To"] = parent_ids[0]
                message["References"] = " ".join(dict.fromkeys([*references, parent_ids[0]]))
            subject = subject or f"Re: {parent.get('Subject', '')}"
        else:
            subject = subject or f"Fwd: {parent.get('Subject', '')}"
            forwarded = mailbox.read(credentials, spec.source)
            body += "\n\n--- Forwarded message ---\n" + forwarded.body_text
    seen = {str(sender).casefold()} if spec.intent == "reply_all" else set()
    for header, candidates in (("To", to), ("Cc", cc), ("Bcc", bcc)):
        accepted: list[Address] = []
        for candidate in candidates:
            address = _address(candidate)
            if str(address).casefold() not in seen:
                accepted.append(address)
                seen.add(str(address).casefold())
        if accepted:
            message[header] = tuple(accepted)
    if not any(key in message for key in ("To", "Cc", "Bcc")) or len(seen) > 50:
        raise InvalidInputError("Specify between 1 and 50 distinct recipients")
    message["From"] = sender
    message["Subject"] = " ".join(subject.splitlines())[:512]
    message["Date"] = localtime()
    message["Message-ID"] = make_msgid(domain=sender.domain)
    message.set_content(body)
    if spec.html is not None:
        message.add_alternative(spec.html, subtype="html")
    attachments = parse_outbound_attachments(
        [item.model_dump() for item in spec.attachments], settings.app
    )
    for attachment in attachments:
        maintype, subtype = attachment.content_type.split("/", 1)
        message.add_attachment(
            attachment.content, maintype=maintype, subtype=subtype, filename=attachment.filename
        )
    if len(message.as_bytes()) > settings.request_bytes:
        raise InvalidInputError("Composed message exceeds the server limit")
    return message


def submit(
    settings: Settings,
    drafts: Drafts,
    smtp: SmtpAdapter,
    mailbox: Mailbox,
    owner: str,
    credentials: MailCredentials,
    draft_id: str,
) -> DraftStatus:
    claimed = drafts.claim(draft_id, owner)
    if isinstance(claimed, DraftStatus):
        return claimed
    try:
        with smtp.session(credentials.smtp_username, credentials.smtp_password) as client:
            # From the first SMTP submission attempt, the outcome can become uncertain.
            refused = client.send_message(claimed)
    except SmtpAdapterError, smtplib.SMTPRecipientsRefused, smtplib.SMTPSenderRefused:
        return drafts.finish(draft_id, owner, "rejected")
    except smtplib.SMTPException, OSError:
        return drafts.finish(draft_id, owner, "delivery_unknown")
    if refused:
        return drafts.finish(draft_id, owner, "partially_submitted")
    if settings.append_sent:
        del claimed["Bcc"]
        try:
            mailbox.append_sent(credentials, claimed)
        except Exception:
            return drafts.finish(draft_id, owner, "submitted_sent_copy_failed")
    return drafts.finish(draft_id, owner, "submitted")
