import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from types import SimpleNamespace
from unittest import mock

import scan_email
from fetch_messages import imap_quoted, parse_list_response, select_mailbox
from mailstore import UIDVALIDITY_FILENAME, mailbox_directory, message_path
from scan_messages import HTMLSignalParser, collect_reports, inspect_message, link_reasons


class ScannerTests(unittest.TestCase):
    def test_one_pixel_and_tracking_links_are_found_without_network_access(self):
        raw = b'''From: sender@example.test
Subject: Test
Content-Type: text/html; charset=utf-8

<html><body>
<img width="1" height="1" src="https://img.example.test/open?id=abc">
<a href="https://click.example.test/r?utm_campaign=welcome">read this</a>
<a data-saferedirecturl="https://final.example.test/video?utm_source=x" href="https://opaque.example.test/aXbYc">go</a>
</body></html>
'''
        report = inspect_message(raw, "INBOX", "7")
        self.assertEqual(report.mailbox, "INBOX")
        self.assertGreaterEqual(
            {finding.kind for finding in report.findings},
            {"single-pixel-image", "tracking-resource", "tracking-link"},
        )
        self.assertTrue(all("example.test" in finding.url for finding in report.findings))
        self.assertIn(
            "data-saferedirecturl",
            {finding.attribute for finding in report.findings},
        )

    def test_html_parser_detects_css_remote_tracker(self):
        parser = HTMLSignalParser()
        parser.feed('<div style="background-image:url(https://t.example.test/pixel.gif)">x</div>')
        self.assertTrue(any(finding.kind == "tracking-resource" for finding in parser.findings))

    def test_tracking_parameters_are_case_insensitive(self):
        self.assertTrue(link_reasons("https://example.test/welcome?UTM_SOURCE=newsletter"))

    def test_malformed_from_header_does_not_crash_inspection(self):
        # "From: .:" makes email.policy.default raise AttributeError deep in
        # _header_value_parser; compat32 parsing must survive it.
        raw = (
            b"From: .:\r\nSubject: =?utf-8?q?hi?=\r\nContent-Type: text/plain\r\n\r\n"
            b"see https://click.example.test/r?uid=1\r\n"
        )
        report = inspect_message(raw, "INBOX", "1")
        self.assertEqual(report.sender, ".:")
        self.assertEqual(report.subject, "hi")
        self.assertTrue(report.findings)

    def test_select_quotes_mailbox_names_for_imaplib(self):
        self.assertEqual(imap_quoted('[Gmail]/All Mail'), '"[Gmail]/All Mail"')
        self.assertEqual(imap_quoted('a"b\\c'), '"a\\"b\\\\c"')

        class FakeConnection:
            def select(self, name, readonly=False):
                self.selected = (name, readonly)
                return "OK", [b"1"]

            def response(self, code):
                return code, [b"7"]

        connection = FakeConnection()
        self.assertEqual(select_mailbox(connection, "[Gmail]/All Mail"), 7)
        self.assertEqual(connection.selected, ('"[Gmail]/All Mail"', True))

    def test_imap_list_parses_quoted_utf7_mailbox(self):
        self.assertEqual(
            parse_list_response(b'(\\HasNoChildren) "/" "[Gmail]/&BCEEPwQwBDw-"'),
            ("\\HasNoChildren", "[Gmail]/\u0421\u043f\u0430\u043c"),
        )
        self.assertEqual(
            parse_list_response(b'(\\HasNoChildren) "/" "INBOX"'),
            ("\\HasNoChildren", "INBOX"),
        )

    def test_scan_reads_mail_store_and_reports_broken_messages(self):
        pixel = (
            b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n"
            b'<img width="1" height="1" src="https://img.example.test/o?id=1">\r\n'
        )
        plain = b"From: b@example.test\r\nContent-Type: text/plain\r\n\r\nno trackers here\r\n"
        broken = (
            b"From: c@example.test\r\nContent-Type: text/html; charset=not-a-charset\r\n\r\nhi\r\n"
        )
        with tempfile.TemporaryDirectory() as maildir:
            inbox = mailbox_directory(maildir, "INBOX")
            spam = mailbox_directory(maildir, "[Gmail]/\u0421\u043f\u0430\u043c")
            for directory in (inbox, spam):
                os.makedirs(directory)
                with open(os.path.join(directory, UIDVALIDITY_FILENAME), "w") as handle:
                    handle.write("1\n")
            for path, raw in (
                (message_path(inbox, "10"), plain),
                (message_path(inbox, "2"), pixel),
                (message_path(spam, "1"), broken),
            ):
                with open(path, "wb") as handle:
                    handle.write(raw)

            reports, errors = collect_reports(maildir)

        self.assertEqual(
            [(report.mailbox, report.uid) for report in reports],
            [("INBOX", "2"), ("INBOX", "10")],
        )
        self.assertEqual(reports[0].findings[0].kind, "single-pixel-image")
        self.assertEqual(reports[1].findings, ())
        self.assertEqual(len(errors), 1)
        self.assertIn("1.eml", errors[0][0])

    def test_scan_email_scans_single_files_and_stdin(self):
        pixel = (
            b"From: a@example.test\r\nContent-Type: text/html\r\n\r\n"
            b'<img width="1" height="1" src="https://img.example.test/o?id=1">\r\n'
        )
        broken = (
            b"From: c@example.test\r\nContent-Type: text/html; charset=not-a-charset\r\n\r\nhi\r\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            good = os.path.join(tmp, "good.eml")
            bad = os.path.join(tmp, "bad.eml")
            for path, raw in ((good, pixel), (bad, broken)):
                with open(path, "wb") as handle:
                    handle.write(raw)

            out = io.StringIO()
            with redirect_stdout(out):
                self.assertEqual(scan_email.main([good, "--format", "json"]), 0)
            report = json.loads(out.getvalue())[0]
            self.assertEqual(report["mailbox"], good)
            self.assertEqual(report["uid"], "")
            self.assertEqual(report["findings"][0]["kind"], "single-pixel-image")

            out, err = io.StringIO(), io.StringIO()
            fake_stdin = SimpleNamespace(buffer=io.BytesIO(pixel))
            with redirect_stdout(out), redirect_stderr(err), mock.patch.object(sys, "stdin", fake_stdin):
                self.assertEqual(scan_email.main(["-", bad, "/does/not/exist.eml"]), 2)
            self.assertIn("<stdin>: (no subject)", out.getvalue())
            self.assertIn("single-pixel-image", out.getvalue())
            self.assertIn("bad.eml", err.getvalue())
            self.assertIn("/does/not/exist.eml", err.getvalue())


if __name__ == "__main__":
    unittest.main()
