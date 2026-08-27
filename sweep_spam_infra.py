"""Sweep all raw messages for spam infrastructure signatures in headers."""

import math
import os
import re
from collections import Counter

MAILDIR = "mail/INBOX"

# Legitimate VERP/bounce hostnames where random local parts are normal.
LEGIT_VERP_HOSTS = (
    ".bounces.google.com", "googlegroups.com", "groupsio.com", "yahoogroups.com",
)
PROVIDERS = {"google.com", "facebookmail.com", "paypal.com", "apple.com", "microsoft.com"}

# Display-name obfuscation like Co""ng""rat""""ula""ti""ons! or "Ket""o Slim Diet-.
OBFUSCATED_NAME = re.compile(r'[a-z]""[a-z]', re.I)


def entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def looks_random(domain: str) -> bool:
    sld = domain.split(".")[0]
    if len(sld) < 8:
        return False
    vowels = sum(c in "aeiou" for c in sld)
    if vowels / len(sld) < 0.2:
        return True
    return entropy(sld) / len(sld) > 0.62


def headers_of(path: str) -> dict[str, str]:
    with open(path, "rb") as handle:
        chunk = handle.read(65536)
    head = chunk.split(b"\r\n\r\n", 1)[0].split(b"\n\n", 1)[0]
    text = head.decode("latin-1", errors="replace")
    result: dict[str, str] = {}
    current = None
    for line in text.splitlines():
        if line[:1] in " \t" and current:
            if current not in result:
                result[current] = ""
            result[current] += " " + line.strip()
        elif ":" in line:
            current, _, value = line.partition(":")
            current = current.strip().lower()
            if current in result:  # first header wins; Gmail's Return-Path is at top
                current = None
                continue
            result[current] = value.strip()
    return result


def main() -> None:
    flagged = []
    for name in sorted(os.listdir(MAILDIR), key=lambda n: int(n.split(".")[0]) if n.split(".")[0].isdigit() else 0):
        if not name.endswith(".eml"):
            continue
        uid = name[:-4]
        headers = headers_of(os.path.join(MAILDIR, name))
        from_line = headers.get("from", "")
        return_path = headers.get("return-path", "").strip("<>")
        subject = headers.get("subject", "")

        from_domain = from_line.rsplit("@", 1)[-1].rstrip(">").split()[-1].lower() if "@" in from_line else ""
        rp_domain = return_path.rsplit("@", 1)[-1].lower() if "@" in return_path else ""
        from_base = ".".join(from_domain.split(".")[-2:]) if from_domain else ""
        rp_base = ".".join(rp_domain.split(".")[-2:]) if rp_domain else ""

        reasons = []
        if rp_base in PROVIDERS and from_base != rp_base and not rp_domain.endswith(LEGIT_VERP_HOSTS):
            if not (rp_base == "amazon.com" and from_base in {"imdb.com"}):
                reasons.append(f"forged envelope: Return-Path on {rp_base!r} but From on {from_base!r}")
        if rp_base and from_base and rp_base != from_base:
            if looks_random(rp_base) or looks_random(from_base):
                reasons.append(f"random-looking domain: Return-Path {rp_base!r} vs From {from_base!r}")
        if OBFUSCATED_NAME.search(from_line):
            reasons.append(f"obfuscated display name: {from_line[:60]!r}")

        if reasons:
            flagged.append((int(uid), reasons, from_line[:80], subject[:70], return_path[:70]))

    print(f"flagged: {len(flagged)} messages\n")
    for uid, reasons, from_line, subject, return_path in flagged:
        print(f"uid {uid}")
        print(f"  from:  {from_line}")
        print(f"  subj:  {subject}")
        print(f"  rp:    {return_path}")
        for reason in reasons:
            print(f"  !!  {reason}")
        print()


if __name__ == "__main__":
    main()
