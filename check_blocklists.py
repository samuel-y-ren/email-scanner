"""Cross-reference all report domains against downloaded scam/phishing blocklist feeds."""

import argparse
import json
import re
from datetime import datetime, timezone
from email.utils import parseaddr, parsedate_to_datetime
from urllib.parse import urlsplit

import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=())

FEEDS = {
    "blp-scam": "/tmp/feeds/blp-scam.txt",
    "sfs-toxic": "/tmp/feeds/sfs-toxic.txt",
    "jarell": "/tmp/feeds/jarell.txt",
    "destroy": "/tmp/feeds/destroy.txt",
    "openphish": "/tmp/feeds/openphish.txt",
    "blp-phishing": "/tmp/feeds/blp-phishing.txt",
    "phishdb-active": "/tmp/feeds/phishdb-active.txt",
    "hagezi-tif": "/tmp/feeds/hagezi-tif.txt",
    # Historical feeds contemporaneous with the 2019-2020 scam campaigns (see scam-domains.md).
    "joewein-2019-2020": "/tmp/feeds/hist/joewein-era-union.txt",
    "hphosts-grm-spam": "/tmp/feeds/hist/hphosts-grm-spam.txt",
    "hphosts-fsa-fraud": "/tmp/feeds/hist/hphosts-fsa-fraud.txt",
    "hphosts-psh": "/tmp/feeds/hist/hphosts-psh.txt",
    "hphosts-emd": "/tmp/feeds/hist/hphosts-emd.txt",
    "malwaredomains": "/tmp/feeds/hist/malwaredomains.txt",
    "blackbook": "/tmp/feeds/hist/blackbook-domains.txt",
    "spam404": "/tmp/feeds/hist/spam404.txt",
    "untroubled-campaigns": "/tmp/feeds/hist/trap-domains-flat.txt",
}


def load_domains(path: str) -> set[str]:
    domains: set[str] = set()
    for line in open(path, encoding="utf-8", errors="replace"):
        line = line.strip().lower()
        if not line or line.startswith(("#", "!", ";", "//")):
            continue
        # hosts format: "0.0.0.0 domain" or "domain"
        if " " in line:
            line = line.split()[-1]
        line = line.lstrip("*.").rstrip(".")
        # OpenPhish feed is URLs, not domains
        if line.startswith(("http://", "https://")):
            try:
                host = urlsplit(line).hostname
            except ValueError:
                continue
            if host:
                domains.add(host.lower())
            continue
        if "." in line and not line.endswith(":"):
            domains.add(line)
            # Feeds list full hostnames; index the registrable domain too so
            # "www.evil.com" matches a report entry of "evil.com".
            base = extract(line).top_domain_under_public_suffix
            if base:
                domains.add(base)
    return domains


def base_domain(url_or_host: str) -> str | None:
    try:
        host = urlsplit(url_or_host).hostname
    except ValueError:
        return None
    if not host:
        host = url_or_host
    host = host.lstrip(".").lower()
    if not host or host.startswith("cid:"):
        return None
    ext = extract(host)
    return ext.top_domain_under_public_suffix or host


def message_date(message: dict) -> datetime | None:
    try:
        parsed = parsedate_to_datetime(message["date"])
    except (ValueError, TypeError):
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--since", metavar="YYYY-MM-DD", help="only messages dated on/after this day")
    parser.add_argument("--examples", type=int, default=3, help="example messages shown per hit domain")
    args = parser.parse_args()
    since = datetime.fromisoformat(args.since).replace(tzinfo=timezone.utc) if args.since else None

    data = json.load(open("tracker-report.json"))
    domain_messages: dict[str, list[dict]] = {}
    kept = 0
    for message in data:
        if since:
            parsed = message_date(message)
            if parsed is None or parsed < since:
                continue
        kept += 1
        domains = set()
        _, addr = parseaddr(message["sender"])
        if "@" in addr:
            domains.add(base_domain(addr.split("@")[-1]))
        for finding in message["findings"]:
            domains.add(base_domain(finding["url"]))
        for d in domains - {None}:
            domain_messages.setdefault(d, []).append(message)

    window = f" (since {args.since}: {kept} of {len(data)} messages)" if since else ""
    print(f"our unique domains: {len(domain_messages)}{window}\n")
    for name, path in FEEDS.items():
        feed_domains = load_domains(path)
        hits = sorted(domain_messages.keys() & feed_domains)
        print(f"=== {name}: {len(feed_domains):,} entries, {len(hits)} hits on our domains")
        for hit in hits:
            print(f"    {hit}  ({len(domain_messages[hit])} msgs)")
            for message in domain_messages[hit][: args.examples]:
                print(f"        {message['date'][:26]:26s} {message['sender'][:60]!r} | {message['subject'][:60]!r}")
        print()


if __name__ == "__main__":
    main()
