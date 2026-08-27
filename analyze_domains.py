"""Aggregate tracker-report.json findings by registrable domain for classification."""

import json
import sys
from collections import Counter
from urllib.parse import urlsplit

import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=())  # bundled snapshot, offline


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
    with open("tracker-report.json") as handle:
        data = json.load(handle)

    domain_counter: Counter[str] = Counter()
    kind_by_domain: dict[str, Counter[str]] = {}
    for message in data:
        for finding in message["findings"]:
            domain = base_domain(finding["url"])
            if not domain:
                continue
            domain_counter[domain] += 1
            kind_by_domain.setdefault(domain, Counter())[finding["kind"]] += 1

    print(f"unique domains: {len(domain_counter)}")
    for domain, count in domain_counter.most_common():
        kinds = ",".join(f"{k}:{v}" for k, v in kind_by_domain[domain].most_common())
        print(f"{count}\t{domain}\t{kinds}")


if __name__ == "__main__":
    main()
