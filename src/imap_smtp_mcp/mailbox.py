"""Bounded IMAP operations, with message references tied to a mailbox generation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import imaplib
import re
from collections.abc import Iterator
from contextlib import contextmanager
from email import policy
from email.message import EmailMessage, Message
from email.parser import BytesParser
from typing import Annotated, Any, cast

from pydantic import BaseModel, ConfigDict, Field

from .attachments import (
    encode_attachment_base64,
    validate_attachment_allowed,
    validate_attachment_filename,
)
from .errors import BackendUnavailableError, InvalidInputError, NotFoundError
from .imap_adapter import ImapAdapter, ImapAdapterError, encode_imap_quoted_string
from .oauth import MailCredentials
from .read_tools import (
    EmailAttachmentContent,
    EmailAttachmentSummary,
    _attachment_payload,
    _attachment_summaries,
    _find_attachment,
    _html_to_markdown,
    _search_arguments,
    _text_payload,
)
from .settings import Settings

Uid = Annotated[int, Field(ge=1, le=4294967295, strict=True)]
Folder = Annotated[str, Field(min_length=1, max_length=255, pattern=r"^[^\x00-\x1f\x7f]+$")]
PageSize = Annotated[int, Field(ge=1, le=50, strict=True)]
_UID = re.compile(rb"\bUID ([1-9][0-9]*)\b", re.IGNORECASE)
_LIST = re.compile(rb'^\(([^)]*)\) (?:"(?:\\.|[^"\\])*"|NIL) (.+)$')
_MSG_ID = re.compile(r"<[^<>\s]+>")
_WINDOW_SIZE = 4096
_MAX_WINDOWS = 8


class MessageRef(BaseModel):
    model_config = ConfigDict(extra="forbid")
    folder: Folder
    uid: Uid
    uidvalidity: Uid
    mailbox: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]


class Cursor(BaseModel):
    model_config = ConfigDict(extra="forbid")
    mailbox: Annotated[str, Field(pattern=r"^[a-f0-9]{32}$")]
    uidvalidity: Uid
    before_uid: Annotated[int, Field(ge=2, le=4294967296, strict=True)]


class FolderInfo(BaseModel):
    name: str
    attributes: list[str]


class FolderList(BaseModel):
    folders: list[FolderInfo]
    truncated: bool


class MessageSummary(BaseModel):
    ref: MessageRef
    subject: str
    sender: str
    date: str
    message_id: str
    references: list[str]


class MessagePage(BaseModel):
    messages: list[MessageSummary]
    next_cursor: Cursor | None


class MessageDetail(BaseModel):
    message: MessageSummary
    to: str
    cc: str
    in_reply_to: str
    body_text: str
    truncated: bool
    attachments: list[EmailAttachmentSummary]
    trust: str = "untrusted_email"


class Headers(BaseModel):
    raw_headers: str
    truncated: bool
    trust: str = "untrusted_email"


class FolderCount(BaseModel):
    messages: int
    uidvalidity: Uid


class ActionResult(BaseModel):
    status: str


def _mailbox_name(name: str) -> str:
    pieces = re.findall(r"[\x20-\x7e]|[^\x20-\x7e]+", name)
    wire = "".join(
        "&-"
        if part == "&"
        else part
        if part.isascii()
        else "&"
        + base64.b64encode(part.encode("utf-16-be")).decode().rstrip("=").replace("/", ",")
        + "-"
        for part in pieces
    )
    return encode_imap_quoted_string(wire)


def _decode_folder(wire: bytes) -> str:
    if wire.startswith(b'"') and wire.endswith(b'"'):
        wire = re.sub(rb"\\(.)", rb"\1", wire[1:-1])

    def decode(match: re.Match[str]) -> str:
        value = match[1].replace(",", "/")
        if not value:
            return "&"
        return base64.b64decode(value + "=" * (-len(value) % 4), validate=True).decode("utf-16-be")

    return re.sub(r"&([^&-]*)-", decode, wire.decode("utf-8", errors="replace"))


def _folders(client: imaplib.IMAP4) -> Iterator[FolderInfo]:
    status, records = client.list()
    if status != "OK":
        raise BackendUnavailableError("Unable to list folders")
    for record in records:
        if isinstance(record, tuple):
            match = _LIST.match(record[0])
            if match:
                yield FolderInfo(
                    name=_decode_folder(record[1]), attributes=match[1].decode("ascii").split()
                )
        elif isinstance(record, bytes) and (match := _LIST.match(record)):
            yield FolderInfo(
                name=_decode_folder(match[2]), attributes=match[1].decode("ascii").split()
            )


def _response_number(client: imaplib.IMAP4, field: str, *, largest: int = 4294967295) -> int:
    _, data = client.response(field)
    value = data[0] if data else None
    if (
        not isinstance(value, bytes)
        or len(value) > 10
        or not value.isdigit()
        or not 1 <= int(value) <= largest
    ):
        raise BackendUnavailableError("Mail server did not supply valid mailbox state")
    return int(value)


def _parse(raw: bytes) -> EmailMessage:
    return BytesParser(policy=policy.default).parsebytes(raw)


def _header(message: Message, key: str, max_chars: int = 1024) -> str:
    return str(message.get(key, ""))[:max_chars]


def _summary(ref: MessageRef, message: Message) -> MessageSummary:
    return MessageSummary(
        ref=ref,
        subject=_header(message, "Subject"),
        sender=_header(message, "From"),
        date=_header(message, "Date"),
        message_id=_header(message, "Message-ID"),
        references=_MSG_ID.findall(_header(message, "References", 4096))[-25:],
    )


class Mailbox:
    def __init__(self, adapter: ImapAdapter, settings: Settings) -> None:
        self.adapter = adapter
        self.settings = settings

    @contextmanager
    def connect(self, credentials: MailCredentials) -> Iterator[imaplib.IMAP4]:
        try:
            with self.adapter.session(
                credentials.imap_username, credentials.imap_password
            ) as client:
                # The production factories expose the full IMAP4 command set.
                yield cast(imaplib.IMAP4, client)
        except (
            ImapAdapterError,
            imaplib.IMAP4.error,
            OSError,
            UnicodeError,
            RecursionError,
            ValueError,
        ) as exc:
            raise BackendUnavailableError("IMAP operation failed") from exc

    def _mailbox_key(self, credentials: MailCredentials, folder: str) -> str:
        endpoint = self.settings.app.imap
        value = f"{endpoint.host}\n{endpoint.port}\n{credentials.imap_username}\n{folder}"
        return hmac.new(
            self.settings.app.oauth.signing_key.encode(), value.encode(), hashlib.sha256
        ).hexdigest()[:32]

    @contextmanager
    def _selected(
        self, credentials: MailCredentials, folder: str, *, write: bool = False
    ) -> Iterator[tuple[imaplib.IMAP4, int, int]]:
        with self.connect(credentials) as client:
            status, records = client.select(_mailbox_name(folder), readonly=not write)
            if status != "OK":
                raise NotFoundError("Mailbox folder is unavailable")
            yield client, _response_number(client, "UIDVALIDITY"), int(records[0] or b"0")

    @contextmanager
    def _reference(
        self, credentials: MailCredentials, ref: MessageRef, *, write: bool = False
    ) -> Iterator[imaplib.IMAP4]:
        if not hmac.compare_digest(self._mailbox_key(credentials, ref.folder), ref.mailbox):
            raise NotFoundError("Message reference belongs to a different mailbox")
        with self._selected(credentials, ref.folder, write=write) as (client, uidvalidity, _):
            if uidvalidity != ref.uidvalidity:
                raise NotFoundError("Mailbox generation changed; list messages again")
            yield client

    def folders(self, credentials: MailCredentials) -> FolderList:
        with self.connect(credentials) as client:
            records = list(_folders(client))
        return FolderList(folders=records[:256], truncated=len(records) > 256)

    def count(self, credentials: MailCredentials, folder: str) -> FolderCount:
        with self._selected(credentials, folder) as (_, uidvalidity, count):
            return FolderCount(messages=count, uidvalidity=uidvalidity)

    def search(
        self,
        credentials: MailCredentials,
        folder: str,
        criteria: dict[str, object],
        limit: int,
        cursor: Cursor | None,
    ) -> MessagePage:
        pending: list[tuple[object, int]] = [(criteria, 0)]
        seen = 0
        while pending:
            value, depth = pending.pop()
            seen += 1
            if depth > 16 or seen > 128:
                raise InvalidInputError("Search criteria are too complex")
            if isinstance(value, dict):
                if len(value) > 4:
                    raise InvalidInputError("Search node has too many fields")
                pending.extend((child, depth + 1) for child in value.values())
            elif isinstance(value, list):
                if len(value) > 32:
                    raise InvalidInputError("Search group has too many criteria")
                pending.extend((child, depth + 1) for child in value)
            elif isinstance(value, str) and (
                len(value) > 512 or any(ord(char) < 32 or ord(char) == 127 for char in value)
            ):
                raise InvalidInputError("Invalid search text")
        arguments = _search_arguments(criteria)
        mailbox = self._mailbox_key(credentials, folder)
        with self._selected(credentials, folder) as (client, uidvalidity, count):
            if cursor and (cursor.mailbox != mailbox or cursor.uidvalidity != uidvalidity):
                raise NotFoundError("Search cursor belongs to a different mailbox generation")
            if count == 0:
                return MessagePage(messages=[], next_cursor=None)
            top = (cursor.before_uid if cursor else _response_number(client, "UIDNEXT")) - 1
            uids: list[int] = []
            for _ in range(_MAX_WINDOWS):
                if top < 1 or len(uids) > limit:
                    break
                bottom = max(1, top - _WINDOW_SIZE + 1)
                encoded = tuple(argument.encode("utf-8") for argument in arguments)
                search_prefix = (
                    () if all(value.isascii() for value in encoded) else ("CHARSET", "UTF-8")
                )
                search_args: tuple[Any, ...] = (*search_prefix, "UID", f"{bottom}:{top}", *encoded)
                status, result = client.uid("SEARCH", *search_args)
                if status != "OK":
                    raise BackendUnavailableError("IMAP search failed")
                try:
                    found = sorted({int(item) for item in (result[0] or b"").split()}, reverse=True)
                except (IndexError, ValueError) as exc:
                    raise BackendUnavailableError("Invalid IMAP search response") from exc
                uids.extend(uid for uid in found if bottom <= uid <= top)
                top = bottom - 1
            before = uids[limit - 1] if len(uids) > limit else top + 1
            next_cursor = (
                Cursor(mailbox=mailbox, uidvalidity=uidvalidity, before_uid=before)
                if before > 1
                else None
            )
            if not uids:
                return MessagePage(messages=[], next_cursor=next_cursor)
            requested = set(uids[:limit])
            status, data = client.uid(
                "FETCH",
                ",".join(map(str, uids[:limit])),
                "(UID BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE MESSAGE-ID REFERENCES)]<0.4096>)",
            )
            if status != "OK":
                raise BackendUnavailableError("Unable to fetch message summaries")
            messages: dict[int, MessageSummary] = {}
            for entry in data:
                if isinstance(entry, tuple) and (match := _UID.search(entry[0])):
                    uid = int(match[1])
                    if uid in requested:
                        ref = MessageRef(
                            folder=folder, uid=uid, uidvalidity=uidvalidity, mailbox=mailbox
                        )
                        messages[uid] = _summary(ref, _parse(entry[1][:4096]))
            return MessagePage(
                messages=[messages[uid] for uid in sorted(messages, reverse=True)],
                next_cursor=next_cursor,
            )

    def _fetch(self, client: imaplib.IMAP4, ref: MessageRef, section: str, max_bytes: int) -> bytes:
        status, data = client.uid(
            "FETCH", str(ref.uid), f"(UID BODY.PEEK[{section}]<0.{max_bytes + 1}>)"
        )
        if status != "OK":
            raise BackendUnavailableError("IMAP fetch failed")
        for entry in data:
            if (
                isinstance(entry, tuple)
                and (match := _UID.search(entry[0]))
                and int(match[1]) == ref.uid
            ):
                return entry[1]
        raise NotFoundError("Message is no longer available")

    def read(self, credentials: MailCredentials, ref: MessageRef) -> MessageDetail:
        with self._reference(credentials, ref) as client:
            raw = self._fetch(client, ref, "", self.settings.message_bytes)
        if len(raw) > self.settings.message_bytes:
            raise InvalidInputError(
                "Message exceeds the configured MIME size; read its headers instead"
            )
        message = _parse(raw)
        try:
            part = message.get_body(preferencelist=("plain", "html"))
            body = _text_payload(part) if part is not None else ""
            if part is not None and part.get_content_type() == "text/html":
                body = _html_to_markdown(body)
            body = body.strip()
        except ValueError, RecursionError:
            raise InvalidInputError("Malformed message body") from None
        length = self.settings.body_chars
        return MessageDetail(
            message=_summary(ref, message),
            to=_header(message, "To"),
            cc=_header(message, "Cc"),
            in_reply_to=_header(message, "In-Reply-To"),
            body_text=body[:length],
            truncated=len(body) > length,
            attachments=list(_attachment_summaries(message, self.settings.app)[:50]),
        )

    def headers(self, credentials: MailCredentials, ref: MessageRef) -> Headers:
        with self._reference(credentials, ref) as client:
            raw = self._fetch(client, ref, "HEADER", self.settings.body_chars)
        return Headers(
            raw_headers=raw[: self.settings.body_chars].decode("utf-8", errors="replace"),
            truncated=len(raw) > self.settings.body_chars,
        )

    def attachment(
        self, credentials: MailCredentials, ref: MessageRef, attachment_id: str
    ) -> EmailAttachmentContent:
        with self._reference(credentials, ref) as client:
            raw = self._fetch(client, ref, "", self.settings.message_bytes)
        if len(raw) > self.settings.message_bytes:
            raise InvalidInputError("Message exceeds the configured MIME size")
        index, part = _find_attachment(_parse(raw), attachment_id)
        filename = validate_attachment_filename(part.get_filename() or f"attachment-{index}")
        content_type = part.get_content_type()
        payload = _attachment_payload(part)
        if payload is None:
            raise InvalidInputError("Attachment cannot be decoded")
        validate_attachment_allowed(
            filename, content_type, len(payload), self.settings.app.attachment_policy
        )
        return EmailAttachmentContent(
            filename, content_type, len(payload), encode_attachment_base64(payload)
        )

    def thread(
        self, credentials: MailCredentials, ref: MessageRef, limit: int, cursor: Cursor | None
    ) -> MessagePage:
        with self._reference(credentials, ref) as client:
            raw = self._fetch(
                client, ref, "HEADER.FIELDS (MESSAGE-ID REFERENCES IN-REPLY-TO)", 8192
            )
        message = _parse(raw)
        ids = _MSG_ID.findall(
            _header(message, "References", 4096)
            or _header(message, "In-Reply-To")
            or _header(message, "Message-ID")
        )
        if not ids:
            raise NotFoundError("Message has no reconstructable thread identifier")
        anchor = ids[0]
        criteria: dict[str, object] = {
            "or": [
                {"type": "header", "name": "Message-ID", "value": anchor},
                {"type": "header", "name": "References", "value": anchor},
            ]
        }
        return self.search(credentials, ref.folder, criteria, limit, cursor)

    def flags(
        self, credentials: MailCredentials, ref: MessageRef, flag: str, on: bool
    ) -> ActionResult:
        with self._reference(credentials, ref, write=True) as client:
            self._ensure_exists(client, ref)
            command = "+FLAGS.SILENT" if on else "-FLAGS.SILENT"
            status, _ = client.uid("STORE", str(ref.uid), command, f"({flag})")
            if status != "OK":
                raise BackendUnavailableError("Unable to change message flags")
        return ActionResult(status="updated")

    def transfer(
        self,
        credentials: MailCredentials,
        ref: MessageRef,
        folder: str,
        *,
        move: bool,
        special: str | None = None,
    ) -> ActionResult:
        with self._reference(credentials, ref, write=move) as client:
            self._ensure_exists(client, ref)
            if move and "MOVE" not in client.capabilities:
                raise BackendUnavailableError("Provider does not advertise atomic IMAP MOVE")
            if special:
                folder = self._special_folder(client, special, folder)
            if folder == ref.folder:
                raise InvalidInputError("Source and destination must differ")
            status, _ = client.uid("MOVE" if move else "COPY", str(ref.uid), _mailbox_name(folder))
            if status != "OK":
                raise BackendUnavailableError("Message transfer failed")
        return ActionResult(status="moved" if move else "copied")

    def folder_action(
        self, credentials: MailCredentials, folder: str, target: str | None
    ) -> ActionResult:
        with self.connect(credentials) as client:
            status, _ = (
                client.create(_mailbox_name(folder))
                if target is None
                else client.rename(_mailbox_name(folder), _mailbox_name(target))
            )
            if status != "OK":
                raise BackendUnavailableError("Folder operation failed")
        return ActionResult(status="created" if target is None else "renamed")

    @staticmethod
    def _special_folder(client: imaplib.IMAP4, special: str, fallback: str) -> str:
        return next(
            (folder.name for folder in _folders(client) if special in folder.attributes), fallback
        )

    def append_sent(self, credentials: MailCredentials, message: EmailMessage) -> None:
        with self.connect(credentials) as client:
            folder = self._special_folder(client, r"\Sent", self.settings.app.sent_folder)
            status, _ = client.append(
                _mailbox_name(folder), r"\Seen", None, message.as_bytes(policy=policy.SMTP)
            )
            if status != "OK":
                raise BackendUnavailableError("Sent copy failed")

    @staticmethod
    def _ensure_exists(client: imaplib.IMAP4, ref: MessageRef) -> None:
        status, data = client.uid("FETCH", str(ref.uid), "(UID)")
        if status != "OK" or not any(
            isinstance(item, bytes) and (match := _UID.search(item)) and int(match[1]) == ref.uid
            for item in data
        ):
            raise NotFoundError("Message is no longer available")
