#!/usr/bin/env python3
"""Report likely email view/link trackers by inspecting a locally stored mail store."""

from __future__ import annotations

import argparse
import email
import html
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
from email.header import decode_header, make_header
from email.message import Message
from html.parser import HTMLParser
from typing import Sequence
from urllib.parse import parse_qsl, unquote, urlsplit

from mailstore import UIDVALIDITY_FILENAME, mailbox_name, message_uid


class ScanError(RuntimeError):
    """Raised when the mail store or a stored message cannot be processed."""


@dataclass(frozen=True)
class Finding:
    kind: str
    url: str
    reason: str
    attribute: str


@dataclass(frozen=True)
class MessageReport:
    mailbox: str
    uid: str
    subject: str
    sender: str
    date: str
    findings: tuple[Finding, ...]


TRACKING_PARAMETER_NAMES = frozenset(
    {
        "dclid",
        "fbclid",
        "gclid",
        "igshid",
        "mc_cid",
        "mc_eid",
        "mkt_tok",
        "msclkid",
        "oly_enc_id",
        "oly_anon_id",
        "rb_clickid",
        "s_cid",
        "vero_conv",
        "vero_id",
        "_hsenc",
        "_hsmi",
        "_ke",
        "_kx",
        "_openstat",
        "_x_tr_sl",
        "_x_tr_tl",
        "trk",
        "trk_email",
        "trk_msg",
        "tracking_id",
        "utm_campaign",
        "utm_content",
        "utm_medium",
        "utm_source",
        "utm_term",
    }
)

TRACKING_PARAMETER_PATTERNS = (
    re.compile(r"(?:^|[_-])(click|open|track|tracking|recipient|subscriber|campaign|message|mailing|member|contact|lead)(?:[_-]|$)", re.I),
    re.compile(r"(?:^|[_-])(?:uid|uuid|rid|eid|mid|emid|cid)(?:[_-]|$)", re.I),
)

REDIRECT_PARAMETER_NAMES = frozenset(
    {"dest", "destination", "link", "redirect", "redirect_uri", "redirect_url", "target", "to", "u", "uri", "url"}
)

URL_RE = re.compile(
    r"(?i)(?:https?://|//)[^\s<>\"'`]+"
)


def decode_header_value(value: str | None) -> str:
    if not value:
        return ""
    try:
        return str(make_header(decode_header(value)))
    except (ValueError, LookupError):
        return value


def normalized_url(raw_url: str) -> str:
    value = html.unescape(raw_url).strip().rstrip(".,;:!?)]}")
    if value.startswith("//"):
        return "https:" + value
    return value


def link_reasons(url: str) -> list[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    if parts.scheme not in {"http", "https"} or not parts.netloc:
        return []

    reasons: list[str] = []
    host = parts.hostname or ""
    path_and_query = unquote(parts.path + "?" + parts.query)
    host_labels = host.split(".")
    if any(
        label in {"click", "clicks", "clk", "open", "opens", "pixel", "pixels", "track", "tracking", "mailer", "redirect", "redir", "beacon"}
        for label in host_labels
    ) or any(
        token in host
        for token in ("sendgrid", "hubspot", "marketo", "mailchimp", "constantcontact", "campaignmonitor", "list-manage", "exacttarget", "sfmc")
    ):
        reasons.append("tracking-like host")
    if re.search(r"(?:/|^)(?:click|open|track|tracking|redirect|redir|beacon|pixel)(?:[/?._-]|$)", path_and_query, re.I):
        reasons.append("tracking-like URL path")
    try:
        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
    except ValueError:
        query_pairs = []
    for key, value in query_pairs:
        lowered_key = key.lower()
        if lowered_key in TRACKING_PARAMETER_NAMES or any(
            pattern.search(lowered_key) for pattern in TRACKING_PARAMETER_PATTERNS
        ):
            reasons.append(f"tracking-like parameter: {lowered_key}")
        if lowered_key in REDIRECT_PARAMETER_NAMES:
            try:
                destination = urlsplit(unquote(value))
            except ValueError:
                destination = None
            if destination and destination.scheme in {"http", "https"} and destination.netloc:
                reasons.append(f"tracking-like redirect parameter: {lowered_key}")
    return list(dict.fromkeys(reasons))


def dimension_is_one(value: str | None) -> bool:
    if value is None:
        return False
    return bool(re.fullmatch(r"\s*(?:0*1(?:\.0*)?|1px)\s*", value, re.I))


def tiny_dimension(value: str | None) -> bool:
    if value is None:
        return False
    match = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*(px)?\s*", value, re.I)
    return bool(match and float(match.group(1)) <= 3)


class HTMLSignalParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.findings: list[Finding] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = {name.lower(): value or "" for name, value in attrs}
        source = attributes.get("src") or attributes.get("data-src")
        if source:
            url = normalized_url(source)
            if dimension_is_one(attributes.get("width")) or dimension_is_one(attributes.get("height")):
                self.findings.append(
                    Finding("single-pixel-image", url, "image has a one-pixel dimension", "src")
                )
            elif tag.lower() in {"img", "iframe", "object", "embed"} and (
                tiny_dimension(attributes.get("width")) or tiny_dimension(attributes.get("height"))
            ):
                self.findings.append(
                    Finding("tiny-remote-resource", url, "remote resource has a dimension of 3px or less", "src")
                )
            if tag.lower() == "img" and attributes.get("style") and re.search(
                r"(?:width|height)\s*:\s*1(?:px)?", attributes["style"], re.I
            ):
                self.findings.append(
                    Finding("single-pixel-image", url, "image style sets a one-pixel dimension", "src")
                )
            for reason in link_reasons(url):
                self.findings.append(Finding("tracking-resource", url, reason, "src"))

        for attribute in ("href", "action", "formaction"):
            value = attributes.get(attribute)
            if not value:
                continue
            url = normalized_url(value)
            for reason in link_reasons(url):
                self.findings.append(Finding("tracking-link", url, reason, attribute))

        style = attributes.get("style", "")
        for url in extract_urls(style):
            for reason in link_reasons(url):
                self.findings.append(Finding("tracking-resource", url, reason, "style"))

        # Trackers also hide in nonstandard attributes, e.g. Gmail's data-saferedirecturl
        # left in forwarded/templated HTML while the visible href is an opaque redirect.
        for name, value in attributes.items():
            if name in {"src", "data-src", "href", "action", "formaction", "style"}:
                continue
            for url in extract_urls(value):
                for reason in link_reasons(url):
                    self.findings.append(Finding("tracking-link", url, reason, name))

    def handle_data(self, data: str) -> None:
        for url in extract_urls(data):
            for reason in link_reasons(url):
                self.findings.append(Finding("tracking-link", url, reason, "text"))


def extract_urls(text: str) -> list[str]:
    return [normalized_url(match) for match in URL_RE.findall(text)]


def decode_part(part: Message) -> str:
    payload = part.get_payload(decode=True)
    if payload is None:
        raw = part.get_payload()
        return raw if isinstance(raw, str) else ""
    charset = part.get_content_charset() or "utf-8"
    try:
        return payload.decode(charset, errors="replace")
    except LookupError as error:
        raise ScanError(f"unsupported message charset: {charset!r}") from error


def inspect_message(raw_message: bytes, mailbox: str, uid: str) -> MessageReport:
    # compat32 keeps headers as raw strings; policy.default's address parser can raise
    # AttributeError on malformed From headers found in real spam (e.g. "From: .:").
    message = email.message_from_bytes(raw_message)
    findings: list[Finding] = []
    for part in message.walk():
        content_type = part.get_content_type().lower()
        if content_type in {"text/html", "text/css", "text/plain"}:
            content = decode_part(part)
            if content_type == "text/html":
                parser = HTMLSignalParser()
                try:
                    parser.feed(content)
                    parser.close()
                except (ValueError, AssertionError):
                    raise ScanError(f"could not parse HTML in {mailbox} UID {uid}")
                findings.extend(parser.findings)
            if content_type != "text/html":
                for url in extract_urls(content):
                    for reason in link_reasons(url):
                        findings.append(Finding("tracking-link", url, reason, content_type))
        elif content_type.startswith("image/"):
            content_id = part.get("Content-ID", "")
            if content_id:
                findings.append(
                    Finding(
                        "embedded-image",
                        f"cid:{content_id.strip('<>')}",
                        "embedded image cannot be classified by dimensions without decoding it",
                        "Content-ID",
                    )
                )

    unique: list[Finding] = []
    seen: set[tuple[str, str, str, str]] = set()
    for finding in findings:
        key = (finding.kind, finding.url, finding.reason, finding.attribute)
        if key not in seen:
            seen.add(key)
            unique.append(finding)
    return MessageReport(
        mailbox=mailbox,
        uid=uid,
        subject=decode_header_value(message.get("Subject")),
        sender=decode_header_value(message.get("From")),
        date=message.get("Date", ""),
        findings=tuple(unique),
    )


def collect_reports(maildir: str) -> tuple[list[MessageReport], list[tuple[str, Exception]]]:
    if not os.path.isdir(maildir):
        raise ScanError(f"mail store directory not found: {maildir!r}")
    reports: list[MessageReport] = []
    errors: list[tuple[str, Exception]] = []
    for entry in sorted(os.listdir(maildir)):
        directory = os.path.join(maildir, entry)
        if not os.path.isdir(directory):
            raise ScanError(f"unexpected file in mail store: {directory!r}")
        mailbox = mailbox_name(entry)
        filenames = [name for name in os.listdir(directory) if name != UIDVALIDITY_FILENAME]
        for filename in sorted(filenames, key=lambda name: int(message_uid(name))):
            path = os.path.join(directory, filename)
            with open(path, "rb") as handle:
                raw = handle.read()
            try:
                reports.append(inspect_message(raw, mailbox, message_uid(filename)))
            # Hostile message bytes can crash stdlib parsers; record the failure loudly
            # at the end of the run instead of aborting the whole scan.
            except Exception as error:
                errors.append((path, error))
    return reports, errors


def output_reports(reports: Sequence[MessageReport], output_format: str) -> None:
    if output_format == "json":
        print(json.dumps([asdict(report) for report in reports], ensure_ascii=False, indent=2))
        return
    findings_count = sum(len(report.findings) for report in reports)
    print(f"Scanned {len(reports)} messages; found {findings_count} possible tracking requests.")
    for report in reports:
        if not report.findings:
            continue
        location = f"{report.mailbox} / UID {report.uid}" if report.uid else report.mailbox
        print(f"\n{location}: {report.subject or '(no subject)'}")
        print(f"  From: {report.sender or '(unknown)'}")
        for finding in report.findings:
            print(f"  - {finding.kind}: {finding.url} [{finding.reason}; {finding.attribute}]")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Statically find likely email view/link trackers in a mail store fetched by fetch_messages.py."
    )
    parser.add_argument("--maildir", default="mail", help="mail store directory written by fetch_messages.py")
    parser.add_argument("--format", choices=("text", "json"), default="text", dest="output_format")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        reports, errors = collect_reports(args.maildir)
    except (ScanError, ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    output_reports(reports, args.output_format)
    for path, error in errors:
        print(f"error: could not scan {path}: {error!r}", file=sys.stderr)
    return 2 if errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
