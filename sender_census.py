"""Census of sender domains across all messages, flagging junk-looking senders."""

import json
import re
from collections import defaultdict
from email.utils import parseaddr

import tldextract

extract = tldextract.TLDExtract(suffix_list_urls=())

# ESP / marketing infra domains commonly seen in bounce/envelope From or assets.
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
    "cloudfront.net", "akamaihd.net", "akamaized.net", "fastly.net", "stackpath.com",
    "popmenucloud.com", "alocdn.com", "rackcdn.com", "ctfassets.net", "vimeocdn.com",
    "ibb.co", "lumacdn.com", "giphy.com", "spacergif.org", "email-signature-image.com",
    "app.link", "branch.io", "bitly.com", "bit.ly", "mailtrack.io", "tuilink.io",
    "adobesign.com", "alicdn.com", "bstatic.com", "bookassist.org", "hiltonemails.com",
    "emcom.bankofamerica.com",
}

RECOGNIZED_TLDS_FOR_ORGS = {"com", "org", "net", "edu", "gov", "io", "co", "us", "uk", "ca", "jp"}

JUNK_SUBJECT = re.compile(
    r"(50lbs|\d+\s*(?:lbs|pounds|kg)\s+in\s+\d+|keto|viagra|casino|dating|singles|"
    r"earn\s+\$|make\s+money|work\s+from\s+home|no\s+credit\s+check|"
    r"inheritance|beneficiary|next\s+of\s+kin|sextortion|"
    r"[^\x00-\x7f]{0,2}rensamuel)",
    re.I,
)
GARBLED = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ufffd]")


def base_domain(host: str) -> str:
    host = host.lstrip(".").lower()
    ext = extract(host)
    return ext.registered_domain or host


def main() -> None:
    with open("tracker-report.json") as handle:
        data = json.load(handle)

    by_sender: dict[str, list[dict]] = defaultdict(list)
    for message in data:
        _, addr = parseaddr(message["sender"])
        domain = base_domain(addr.split("@")[-1]) if "@" in addr else "(no-address)"
        by_sender[domain].append(message)

    print(f"total sender domains: {len(by_sender)}\n")

    # Low-volume senders with junk signals in any of their subjects/senders.
    print("=== junk-signaled senders ===")
    for domain, messages in sorted(by_sender.items(), key=lambda kv: -len(kv[1])):
        if domain in ESP_DOMAINS:
            continue
        signals = []
        if any(GARBLED.search(m["subject"]) or GARBLED.search(m["sender"]) for m in messages):
            signals.append("garbled headers")
        if any(JUNK_SUBJECT.search(m["subject"]) for m in messages):
            signals.append("junk subject")
        if signals:
            print(f"\n{domain} ({len(messages)} msgs) [{'; '.join(signals)}]")
            for m in messages[:5]:
                print(f"  uid {m['uid']}  {m['date']}")
                print(f"    from: {m['sender'][:110]}")
                print(f"    subj: {m['subject'][:110]}")

    print("\n=== senders with 1-3 messages (eyeball list) ===")
    for domain, messages in sorted(by_sender.items()):
        if len(messages) > 3 or domain in ESP_DOMAINS:
            continue
        for m in messages:
            subj = m["subject"].replace("\n", " ")[:80]
            print(f"{domain:35s} {m['uid']:>6s}  {subj}")


if __name__ == "__main__":
    main()
