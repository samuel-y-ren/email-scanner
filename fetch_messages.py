#!/usr/bin/env python3
"""Download raw IMAP messages into a local mail store, skipping already-stored UIDs."""

from __future__ import annotations

import argparse
import base64
import binascii
import imaplib
import os
import re
import sys
from typing import Sequence

from mailstore import UIDVALIDITY_FILENAME, mailbox_directory, message_path


class ConfigurationError(ValueError):
    """Raised when a required command-line or environment value is invalid."""


class MailboxError(RuntimeError):
    """Raised when an IMAP operation fails."""


def encode_modified_utf7(value: str) -> str:
    result: list[str] = []
    pending: list[str] = []

    def flush_pending() -> None:
        if pending:
            encoded = base64.b64encode("".join(pending).encode("utf-16-be"))
            result.append("&" + encoded.decode("ascii").rstrip("=").replace("/", ",") + "-")
            pending.clear()

    for character in value:
        if 0x20 <= ord(character) <= 0x7E:
            flush_pending()
            result.append("&-" if character == "&" else character)
        else:
            pending.append(character)
    flush_pending()
    return "".join(result)


def decode_modified_utf7(value: bytes) -> str:
    result: list[str] = []
    index = 0
    while index < len(value):
        if value[index] != ord("&"):
            end = value.find(b"&", index)
            if end == -1:
                end = len(value)
            result.append(value[index:end].decode("ascii", errors="strict"))
            index = end
            continue
        end = value.find(b"-", index + 1)
        if end == -1:
            raise MailboxError(f"invalid modified UTF-7 mailbox name: {value!r}")
        encoded = value[index + 1 : end]
        if not encoded:
            result.append("&")
        else:
            encoded = encoded.replace(b",", b"/")
            padding = b"=" * ((4 - len(encoded) % 4) % 4)
            try:
                decoded = base64.b64decode(encoded + padding, validate=True)
                result.append(decoded.decode("utf-16-be", errors="strict"))
            except (binascii.Error, UnicodeError) as error:
                raise MailboxError(f"invalid modified UTF-7 mailbox name: {value!r}") from error
        index = end + 1
    return "".join(result)


def imap_quoted(name: str) -> str:
    """Quote a mailbox name for IMAP; imaplib sends arguments verbatim without quoting."""
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def parse_list_response(raw: bytes) -> tuple[str, str]:
    match = re.match(rb"\(([^)]*)\) (\S+) (.*)$", raw, re.I)
    if not match:
        raise MailboxError(f"cannot parse IMAP LIST response: {raw!r}")
    flags = match.group(1).decode("ascii", errors="strict")
    encoded_name = match.group(3)
    if encoded_name.startswith(b'"'):
        if not encoded_name.endswith(b'"'):
            raise MailboxError(f"unterminated quoted mailbox name: {raw!r}")
        name = encoded_name[1:-1].replace(b'\\"', b'"').replace(b'\\\\', b'\\')
        return flags, decode_modified_utf7(name)
    return flags, decode_modified_utf7(encoded_name)


def list_mailboxes(connection: imaplib.IMAP4) -> list[tuple[str, str]]:
    status, rows = connection.list('""', "*")
    if status != "OK":
        raise MailboxError(f"IMAP LIST failed: {status}: {rows!r}")
    mailboxes: list[tuple[str, str]] = []
    for row in rows:
        if not isinstance(row, bytes):
            raise MailboxError(f"unexpected IMAP LIST response item: {row!r}")
        mailboxes.append(parse_list_response(row))
    if not mailboxes:
        raise MailboxError("IMAP returned no mailboxes")
    return mailboxes


def select_mailbox(connection: imaplib.IMAP4, mailbox: str) -> int:
    status, data = connection.select(imap_quoted(encode_modified_utf7(mailbox)), readonly=True)
    if status != "OK":
        raise MailboxError(f"cannot select mailbox {mailbox!r}: {status}: {data!r}")
    _, values = connection.response("UIDVALIDITY")
    if not values or values[0] is None:
        raise MailboxError(f"server sent no UIDVALIDITY for mailbox {mailbox!r}")
    return int(values[0])


def check_uidvalidity(directory: str, mailbox: str, uidvalidity: int) -> None:
    marker = os.path.join(directory, UIDVALIDITY_FILENAME)
    if os.path.exists(marker):
        with open(marker, encoding="ascii") as handle:
            stored = int(handle.read())
        if stored != uidvalidity:
            raise MailboxError(
                f"UIDVALIDITY for {mailbox!r} changed from {stored} to {uidvalidity}, so stored"
                f" UIDs are stale; delete {directory!r} and rerun"
            )
        return
    with open(marker, "w", encoding="ascii") as handle:
        handle.write(f"{uidvalidity}\n")


def extract_fetched_messages(rows: Sequence[object]) -> dict[str, bytes]:
    result: dict[str, bytes] = {}
    for row in rows:
        if not isinstance(row, tuple) or len(row) != 2 or not isinstance(row[0], bytes) or not isinstance(row[1], bytes):
            continue
        uid_match = re.search(rb"\bUID\s+(\d+)\b", row[0], re.I)
        body_match = re.search(rb"BODY(?:\.PEEK)?\[\]\s*\{\d+\}", row[0], re.I)
        if uid_match and body_match:
            result[uid_match.group(1).decode("ascii")] = row[1]
    return result


def fetch_mailbox(connection: imaplib.IMAP4, mailbox: str, maildir: str, batch_size: int) -> tuple[int, int]:
    uidvalidity = select_mailbox(connection, mailbox)
    directory = mailbox_directory(maildir, mailbox)
    os.makedirs(directory, exist_ok=True)
    check_uidvalidity(directory, mailbox, uidvalidity)
    status, data = connection.uid("SEARCH", None, "ALL")
    if status != "OK" or len(data) != 1 or not isinstance(data[0], bytes):
        raise MailboxError(f"IMAP SEARCH failed for {mailbox!r}: {status}: {data!r}")
    uids = [uid.decode("ascii", errors="strict") for uid in data[0].split()]
    missing = [uid for uid in uids if not os.path.exists(message_path(directory, uid))]
    for start in range(0, len(missing), batch_size):
        batch = missing[start : start + batch_size]
        status, rows = connection.uid("FETCH", ",".join(batch), "(UID BODY.PEEK[])")
        if status != "OK":
            raise MailboxError(f"IMAP FETCH failed for {mailbox!r}: {status}: {rows!r}")
        raw_by_uid = extract_fetched_messages(rows)
        for uid in batch:
            if uid not in raw_by_uid:
                raise MailboxError(f"IMAP FETCH omitted {mailbox!r} UID {uid}")
            path = message_path(directory, uid)
            temporary = path + ".tmp"
            with open(temporary, "wb") as handle:
                handle.write(raw_by_uid[uid])
            os.replace(temporary, path)
    return len(missing), len(uids) - len(missing)


def connect(args: argparse.Namespace) -> imaplib.IMAP4:
    if args.port < 1 or args.port > 65535:
        raise ConfigurationError("--port must be between 1 and 65535")
    if args.tls:
        connection: imaplib.IMAP4 = imaplib.IMAP4_SSL(args.host, args.port, timeout=args.timeout)
    else:
        connection = imaplib.IMAP4(args.host, args.port, timeout=args.timeout)
    try:
        status, data = connection.login(args.username, args.password)
        if status != "OK":
            raise MailboxError(f"IMAP login failed: {status}: {data!r}")
        return connection
    except Exception:
        try:
            connection.logout()
        except OSError:
            pass
        raise


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Download raw IMAP messages into a local mail store for scan_messages.py."
    )
    parser.add_argument("--host", default=os.environ.get("IMAP_HOST"), help="IMAP hostname (or IMAP_HOST)")
    parser.add_argument("--port", type=int, default=int(os.environ.get("IMAP_PORT", "993")), help="IMAP port")
    parser.add_argument("--no-tls", dest="tls", action="store_false", help="use plain IMAP; unsafe on untrusted networks")
    parser.set_defaults(tls=True)
    parser.add_argument("--username", default=os.environ.get("IMAP_USERNAME"), help="IMAP username (or IMAP_USERNAME)")
    parser.add_argument("--password", default=os.environ.get("IMAP_PASSWORD"), help="IMAP password (or IMAP_PASSWORD)")
    parser.add_argument("--timeout", type=float, default=30.0, help="network timeout in seconds")
    parser.add_argument("--batch-size", type=int, default=50, help="messages fetched per IMAP request")
    parser.add_argument("--mailbox", action="append", help="fetch only this mailbox; repeat for multiple mailboxes")
    parser.add_argument("--maildir", default="mail", help="directory for the local mail store")
    return parser


def validate_args(args: argparse.Namespace) -> None:
    if not args.host:
        raise ConfigurationError("--host or IMAP_HOST is required")
    if not args.username:
        raise ConfigurationError("--username or IMAP_USERNAME is required")
    if not args.password:
        raise ConfigurationError("--password or IMAP_PASSWORD is required")
    if args.timeout <= 0:
        raise ConfigurationError("--timeout must be greater than zero")
    if args.batch_size <= 0:
        raise ConfigurationError("--batch-size must be greater than zero")


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        validate_args(args)
        connection = connect(args)
        try:
            available = list_mailboxes(connection)
            if args.mailbox:
                names = set(args.mailbox)
                selected = [(flags, name) for flags, name in available if name in names]
                missing = names - {name for _, name in selected}
                if missing:
                    raise ConfigurationError("mailbox not found: " + ", ".join(sorted(missing)))
            else:
                selected = [(flags, name) for flags, name in available if "\\noselect" not in flags.casefold()]
            if not selected:
                raise ConfigurationError("no selectable mailboxes matched the requested scope")
            for flags, mailbox in selected:
                if "\\noselect" in flags.casefold():
                    raise MailboxError(f"mailbox is not selectable: {mailbox!r}")
                fetched, stored = fetch_mailbox(connection, mailbox, args.maildir, args.batch_size)
                print(f"{mailbox}: fetched {fetched} new messages ({stored} already stored)")
        finally:
            connection.logout()
        return 0
    except (ConfigurationError, MailboxError, imaplib.IMAP4.error, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
