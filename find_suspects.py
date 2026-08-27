"""Flag likely malicious messages: brand impersonation, lookalike domains, scam signals."""

import json
import re
import sys
import unicodedata
from email.utils import parseaddr
from urllib.parse import urlsplit

import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=())

BRANDS = {
    "paypal": {"paypal.com", "paypal.me", "paypalobjects.com"},
    "apple": {"apple.com", "icloud.com", "applecard.apple"},
    "microsoft": {"microsoft.com", "office.com", "office.net", "onedrive.com", "outlook.com", "live.com", "msn.com", "azure.net", "windows.com", "windows.net", "xbox.com"},
    "amazon": {"amazon.com", "amazonaws.com", "media-amazon.com", "ssl-images-amazon.com", "amazonmusic.com", "aboutamazon.com"},
    "google": {"google.com", "gstatic.com", "googleapis.com", "googleusercontent.com", "googletagmanager.com", "google-analytics.com", "youtube.com", "ytimg.com", "forms.gle", "gmail.com", "googlemail.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "facebookmail.com", "fbcdn.net"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "linkedin": {"linkedin.com", "licdn.com"},
    "bank of america": {"bankofamerica.com", "bofa.com"},
    "chase": {"chase.com", "jpmorgan.com"},
    "wells fargo": {"wellsfargo.com"},
    "citibank": {"citi.com", "citibank.com"},
    "capital one": {"capitalone.com"},
    "american express": {"americanexpress.com", "aexp.com"},
    "usps": {"usps.com"},
    "ups": {"ups.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "zoom": {"zoom.us", "zoom.com", "zoomgov.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com", "adobelogin.com", "adobeaemcloud.com"},
    "steam": {"steampowered.com", "steamcommunity.com"},
    "roblox": {"roblox.com"},
    "discord": {"discord.com", "discordapp.com"},
    "snapchat": {"snapchat.com"},
    "tiktok": {"tiktok.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "irs": {"irs.gov"},
    "social security": {"ssa.gov"},
    "geico": {"geico.com"},
    "walmart": {"walmart.com"},
    "target": {"target.com"},
    "costco": {"costco.com"},
    "ebay": {"ebay.com"},
    "starbucks": {"starbucks.com"},
    "uber": {"uber.com"},
    "delta": {"delta.com"},
    "united airlines": {"united.com"},
    "southwest": {"southwest.com"},
    "spectrum": {"spectrum.com"},
    "comcast": {"comcast.net", "xfinity.com"},
    "at&t": {"att.com"},
    "verizon": {"verizon.com", "vzw.com"},
    "t-mobile": {"t-mobile.com"},
}

# Known bulk-sender/ESP and infra domains where a third-party From or asset host is normal.
ESP_DOMAINS = {
    "list-manage.com", "mailchimp.com", "mailchi.mp", "mandrill.com", "sendgrid.net", "sendgrid.com",
    "constantcontact.com", "ccsend.com", "campaigner.com", "sendibt2.com", "sendibt3.com",
    "exacttarget.com", "salesforce.com", "mcsv.net", "mcdlv.net", "rsgsv.net",
    "hubspot.com", "hubspotemail.net", "hsforms.net", "hubspotusercontent-na1.net", "hubspotusercontent-eu1.net", "hubspotusercontent40.net",
    "marketo.com", "eloqua.com", "pardot.com", "act-on.com", "actonsoftware.com",
    "braze.com", "braze-images.com", "appboy-images.com", "iterable.com",
    "customer.io", "campaignmonitor.com", "createsend.com", "createsend1.com", "cmail19.com", "cmail20.com",
    "sparkpost.com", "mailgun.com", "postmarkapp.com", "amazonses.com", "sendinblue.com", "brevo.com", "sp1-brevo.net",
    "technolutions.net", "targetx.com", "summerapply.com", "smapply.io", "webportalapp.com",
    "e2ma.net", "myemma.com", "informz.net", "whatcounts.com", "cvent.com", "cvent.me",
    "emlfiles4.com", "emlcdn.net", "emailimagecdn7um7.com", "emailimagecdntsxk.com", "emailimagecdnlut9.com",
    "spmailtechnolo.com", "sedlv.net", "mon-trk.com", "goamsive.com", "rlcdn.com", "pippio.com",
    "agkn.com", "dotomi.com", "myvisualiq.net", "questionmarket.com", "wisen.space", "realtime.email",
    "sendclubmail.com", "hsctaimages.net", "emailaptitude.com", "etrack05.com", "3ecampaign.com",
    "movable-ink-1645.com", "movable-ink.com", "c3tag.com", "clickdimensions.com",
    "resova.com", "eduyield.com", "capturehighered.net", "scalero.io", "wizrocketmail.net",
    "emsecure.net", "cmail.com", "getmailspring.com",
    "salesloft.com", "outreach.io", "yesware.com", "mixmax.com",
    "bluehornet.com", "zeta.com",
    "cloudfront.net", "akamaihd.net", "akamaized.net", "fastly.net", "stackpath.com", "cdninstagram.com",
    "popmenucloud.com", "alocdn.com", "rackspace.com", "rackcdn.com", "ctfassets.net", "vimeocdn.com",
    "ibb.co", "lumacdn.com", "imgur.com", "giphy.com", "spacergif.org", "email-signature-image.com",
    "app.link", "branch.io", "bitly.com", "bit.ly", "mailtrack.io", "tuilink.io",
}

# Words that, with an impersonated brand, indicate phishing-style intent.
URGENCY = re.compile(
    r"\b(verify|verification|suspend(?:ed|s)?|unlock|locked|disabled|inactive|unusual (?:activity|sign[ -]?in)|"
    r"confirm your|update your (?:account|payment|billing|card)|password|security alert|final notice|"
    r"limited time|act now|immediately|account (?:will be|has been)|login attempt|invoice|past due|"
    r"refund|reward|claim your|you(?:'ve| have) won|winner|gift card)\b",
    re.I,
)

GARBLED = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")

SCAM_SUBJECT = re.compile(
    r"(?:\b(?:viagra|casino|betting|forex|crypto(?:currency)?\s+(?:profit|investment|opportunity)|"
    r"weight\s*loss|keto|cbd(?:\s+oil|\s+gummies)?|detox|supplement|"
    r"singles?|dating|hot\s+(?:girls|singles| moms)|"
    r"work\s+from\s+home|make\s+money|earn\s+\$|no\s+(?:credit\s+)?check|"
    r"pre[ -]?approved|instant\s+approval|debt\s+relief|"
    r"inheritance|beneficiary|next\s+of\s+kin|"
    r"your\s+(?:computer|pc)\s+(?:is|has)|viruses?\s+detected|"
    r"sextortion|i\s+know\s+what\s+you|webcam|"
    r"final\s+(?:warning|notice)|last\s+(?:warning|chance)|"
    r"amazon\s+gift\s+card|steam\s+gift\s+card)\b)",
    re.I,
)


def base_domain(url_or_host: str) -> str | None:
    try:
        host = urlsplit(url_or_host).hostname
    except ValueError:
        return None
    if not host:
        host = url_or_host
    host = host.lstrip(".").lower()
    if not host:
        return None
    ext = extract(host)
    return ext.registered_domain or host


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, char_a in enumerate(a, 1):
        current = [i]
        for j, char_b in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (char_a != char_b)))
        previous = current
    return previous[-1]


def lookalike(domain: str) -> tuple[str, str] | None:
    """Return (brand, note) when a domain is a plausible typosquat of a brand domain."""
    if domain in ESP_DOMAINS:
        return None
    ext = extract(domain)
    sld = (ext.domain or "").lower()
    if not sld:
        return None
    for legit_domains in BRANDS.values():
        for legit_domain in legit_domains:
            if domain == legit_domain:
                return None
            legit_sld = legit_domain.split(".")[0]
            if len(legit_sld) < 5:
                continue
            if sld == legit_sld:
                return None
            skeleton_a = re.sub(r"[aeiou0-9-]", "", sld)
            skeleton_b = re.sub(r"[aeiou0-9-]", "", legit_sld)
            if skeleton_a == skeleton_b:
                return legit_sld, f"consonant skeleton of {legit_domain}"
            if levenshtein(sld, legit_sld) == 1 and len(sld) >= 5:
                return legit_sld, f"one edit from {legit_domain}"
    return None


def brand_word_hits(text: str) -> set[str]:
    """Whole-word brand mentions only, so 'first' never matches 'irs'."""
    hits = set()
    for brand in BRANDS:
        pattern = r"\b" + re.escape(brand).replace(r"\ ", r"[\s-]+") + r"\b"
        if re.search(pattern, text, re.I):
            hits.add(brand)
    return hits


def main() -> None:
    with open("tracker-report.json") as handle:
        data = json.load(handle)

    suspects = []
    for message in data:
        sender = message["sender"]
        subject = message["subject"]
        display, addr = parseaddr(sender)
        sdomain = base_domain(addr) or ""
        reasons: list[str] = []

        hit = lookalike(sdomain)
        if hit:
            reasons.append(f"SENDER LOOKALIKE: {sdomain} ~= {hit[0]} ({hit[1]})")

        # display-name impersonation: brand in display name, foreign + non-ESP sender domain
        display_brands = brand_word_hits(display)
        for brand in display_brands:
            legit = BRANDS[brand]
            if sdomain and sdomain not in legit and sdomain not in ESP_DOMAINS:
                urgent = bool(URGENCY.search(subject))
                reasons.append(
                    f"DISPLAY-NAME IMPERSONATION: {display!r} says {brand!r}, sender domain {sdomain}"
                    + (" + URGENT SUBJECT" if urgent else "")
                )

        # subject impersonation only when it pairs urgency with a brand the sender is not
        subject_brands = brand_word_hits(subject)
        for brand in subject_brands:
            legit = BRANDS[brand]
            if (
                sdomain
                and sdomain not in legit
                and sdomain not in ESP_DOMAINS
                and URGENCY.search(subject)
            ):
                reasons.append(
                    f"PHISHING-PATTERN SUBJECT: subject mentions {brand!r} + urgency, sender domain {sdomain}"
                )

        if GARBLED.search(subject) or GARBLED.search(display):
            reasons.append("GARBLED/CONTROL CHARS in header")

        if SCAM_SUBJECT.search(subject):
            reasons.append(f"SCAM SUBJECT: {SCAM_SUBJECT.search(subject).group(0)!r}")

        for finding in message["findings"]:
            udomain = base_domain(finding["url"]) or ""
            hit = lookalike(udomain)
            if hit:
                reasons.append(f"URL LOOKALIKE: {udomain} ~= {hit[0]} ({hit[1]})")

        if reasons:
            suspects.append((message, reasons))

    print(f"suspects: {len(suspects)} / {len(data)} messages\n")
    for message, reasons in suspects:
        print(f"uid {message['uid']}  {message['date']}")
        print(f"  from: {message['sender']}")
        print(f"  subj: {message['subject'][:120]}")
        for reason in dict.fromkeys(reasons):
            print(f"  !!  {reason}")
        for finding in message["findings"][:3]:
            print(f"      -> {finding['kind']}: {finding['url'][:110]}")
        print()


if __name__ == "__main__":
    main()
