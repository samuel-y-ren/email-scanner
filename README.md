# Email tracker scanner

Two scripts split fetching from processing so that a crash while scanning never forces a re-download:

1. `fetch_messages.py` downloads raw messages from an IMAP mailbox into a local mail store (default `mail/`). It is incremental: reruns skip UIDs already on disk and only fetch new mail.
2. `scan_messages.py` reads the stored messages and reports likely email-open and link trackers: remote images with a `1` pixel width or height, tiny remote resources, tracking-like URLs, and common tracking query parameters. It runs fully offline and never contacts any URL.

For one-off messages outside the store, `scan_email.py` runs the same scanner on individual raw email files: `python3 scan_email.py message.eml` (use `-` for stdin, `--format json` for machine-readable output).

Neither script opens URLs, downloads images, renders HTML, or executes JavaScript. Fetching uses IMAP over TLS by default, selects mailboxes read-only with `EXAMINE`, and fetches with `BODY.PEEK[]`, so it does not mark messages read. The default scope is every selectable mailbox the server advertises, which includes Spam/Junk when exposed over IMAP; use `--mailbox` to choose exact folders.

## Usage

Set credentials without putting the password in shell history:

```sh
export IMAP_HOST=imap.example.com
export IMAP_USERNAME=you@example.com
read -r -s IMAP_PASSWORD; export IMAP_PASSWORD
python3 fetch_messages.py --maildir mail
python3 scan_messages.py --maildir mail --format json > tracker-report.json
```

`fetch_messages.py` also accepts `--host`, `--username`, `--password`, `--port`, `--timeout`, `--batch-size`, and repeatable `--mailbox` options. For Gmail, create an app password and use `imap.gmail.com`; note that without `--mailbox`, Gmail's `[Gmail]/All Mail` duplicates most messages. `--no-tls` exists only for a trusted local test server.

## The mail store

The store layout is one directory per mailbox (name percent-encoded) containing `<UID>.eml` files plus a `uidvalidity` marker. Messages are written atomically, so an interrupted fetch can simply be rerun. If the server reports a changed `UIDVALIDITY`, stored UIDs are stale and the fetcher refuses to continue until that mailbox directory is deleted.

**Privacy:** the store contains complete raw copies of your email, unencrypted, on local disk. Delete the directory when you are done.

## Interpretation

A `single-pixel-image` finding is strong evidence of an open-tracking pixel, but the report is heuristic: legitimate analytics, logos, redirects, and marketing links can also match. An image embedded with a `cid:` URL is not a network request and is reported separately only when it has a `Content-ID`. A remote image with an opaque URL may still be a tracker, so no static scanner can guarantee detection. The report only finds request-shaped resources in message source; it never proves a tracker was actually requested by a mail client.

Messages that cannot be parsed (malformed headers can crash Python's modern email parser, unknown charsets, etc.) are reported to stderr at the end of the scan and make `scan_messages.py` exit nonzero; the rest of the report is still produced.

## Tests

The tests use only local bytes and temporary directories, and run without third-party packages:

```sh
python3 -m unittest discover -v
```
