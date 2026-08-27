"""Show message context (sender, subject, date, urls) for selected base domains."""

import json
import sys
from collections import defaultdict
from urllib.parse import urlsplit

import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=())


def base_domain(url: str) -> str | None:
    try:
        host = urlsplit(url).hostname
    except ValueError:
        return None
    if not host:
        return None
    ext = extract(host.lstrip("."))
    return ext.registered_domain or host


def main() -> None:
    wanted = set(sys.argv[1:])
    with open("tracker-report.json") as handle:
        data = json.load(handle)

    hits: dict[str, list[tuple[dict, dict]]] = defaultdict(list)
    for message in data:
        for finding in message["findings"]:
            domain = base_domain(finding["url"])
            if domain in wanted:
                hits[domain].append((message, finding))

    for domain in sorted(hits):
        print(f"\n{'='*70}\n{domain} ({len(hits[domain])} findings)")
        seen: set[tuple] = set()
        for message, finding in hits[domain]:
            key = (message["sender"], message["subject"], finding["url"][:100])
            if key in seen:
                continue
            seen.add(key)
            print(f"  uid {message['uid']} [{finding['kind']}] {message['date']}")
            print(f"    from: {message['sender']}")
            print(f"    subj: {message['subject']}")
            print(f"    url:  {finding['url'][:160]}")


if __name__ == "__main__":
    main()
