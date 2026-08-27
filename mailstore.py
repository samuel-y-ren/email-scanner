"""Shared on-disk layout for fetched mail: one percent-encoded directory per mailbox."""

from __future__ import annotations

import os
from urllib.parse import quote, unquote

UIDVALIDITY_FILENAME = "uidvalidity"
MESSAGE_SUFFIX = ".eml"


def mailbox_directory(maildir: str, mailbox: str) -> str:
    return os.path.join(maildir, quote(mailbox, safe=""))


def mailbox_name(directory_name: str) -> str:
    return unquote(directory_name)


def message_path(directory: str, uid: str) -> str:
    return os.path.join(directory, uid + MESSAGE_SUFFIX)


def message_uid(filename: str) -> str:
    stem = filename[: -len(MESSAGE_SUFFIX)]
    if not filename.endswith(MESSAGE_SUFFIX) or not stem.isdigit():
        raise ValueError(f"not a stored message filename: {filename!r}")
    return stem
