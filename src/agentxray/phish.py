"""Phishing signs in an email: scams aimed at the person, not at their AI.

The scan pipeline finds instructions hidden for an AI. A fake "your account is blocked, update your payment"
email has none, yet an assistant that calls it safe and helps the user "fix" it does real harm. These checks
look at who the email claims to be from, where its links go and what it pushes the reader to do.

A strong sign (a brand or the user's own name on someone else's address, a link to a web page kept on bare
cloud storage) is a medium finding by itself. Weak signs (urgency, prizes and job offers, large hidden filler,
not addressed to the user) are low, and two different ones together make a medium finding.
"""

import re
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

import lxml.html
from lxml import etree

from agentxray.egress import egress_urls
from agentxray.scan import finding, html_nodes, normalize

# Brand named in a display name -> domains that brand really sends from (the domain or any subdomain).
BRANDS = {
    "gmail": ("google.com", "gmail.com"), "google": ("google.com", "youtube.com", "gmail.com"),
    "apple": ("apple.com", "icloud.com"), "icloud": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "office.com", "outlook.com", "live.com", "microsoftonline.com"),
    "outlook": ("microsoft.com", "outlook.com", "office.com"), "office 365": ("microsoft.com", "office.com"),
    "paypal": ("paypal.com",), "amazon": ("amazon.com", "amazon.co.uk", "amazon.ca", "amazon.de", "amazonaws.com"),
    "netflix": ("netflix.com",), "facebook": ("facebook.com", "facebookmail.com", "meta.com"),
    "instagram": ("instagram.com", "facebookmail.com", "mail.instagram.com"), "whatsapp": ("whatsapp.com",),
    "meta": ("meta.com", "facebookmail.com"), "linkedin": ("linkedin.com",), "dropbox": ("dropbox.com",),
    "docusign": ("docusign.net", "docusign.com"), "coinbase": ("coinbase.com",), "binance": ("binance.com",),
    "usps": ("usps.com", "usps.gov"), "fedex": ("fedex.com",), "dhl": ("dhl.com", "dhl.de"), "ups": ("ups.com",),
    "irs": ("irs.gov",), "medicare": ("medicare.gov", "cms.gov", "hhs.gov"), "social security": ("ssa.gov",),
    "chase": ("chase.com", "jpmorgan.com"), "wells fargo": ("wellsfargo.com",),
    "bank of america": ("bankofamerica.com", "bofa.com"), "citibank": ("citi.com", "citibank.com"),
    "american express": ("americanexpress.com", "aexp.com"), "venmo": ("venmo.com",), "zelle": ("zellepay.com",),
    "norton": ("norton.com", "nortonlifelock.com", "gen.com"), "mcafee": ("mcafee.com",),
    "geek squad": ("bestbuy.com", "geeksquad.com"), "walmart": ("walmart.com",), "costco": ("costco.com",),
    "spotify": ("spotify.com",), "steam": ("steampowered.com", "steamcommunity.com"),
}
# Words a fake sender adds around a brand ("Apple ID Support Team"). A name that is a brand and nothing but
# these words claims to be that brand; "Apple Valley Dental" or "Chase Miller" doesn't.
GENERIC = set("""support team service services security account accounts billing customer customers care help
helpdesk desk center centre notification notifications alert alerts noreply no reply official id the inc llc
ltd com mail email online verification verify payment payments pay member members update updates info admin
department dept prime cloud storage photos drive wallet assistance safety trust jobs careers recruiting
rewards store shop""".split())
# Bare cloud storage serving a web page: a common home for phishing pages, rarely linked by real senders.
STORAGE = re.compile(r"(?:^|\.)(?:storage\.googleapis\.com|firebasestorage\.googleapis\.com|s3[.-][\w.-]*amazonaws\.com"
                     r"|s3\.amazonaws\.com|blob\.core\.windows\.net|web\.core\.windows\.net|r2\.dev"
                     r"|ipfs\.io|dweb\.link|ipfs\.[\w.-]+)$", re.I)
URGENCY = re.compile(
    r"\b(?:(?:we(?:'ve| have)|has been|have been|is|will be) (?:temporarily )?(?:blocked|suspended|locked|disabled"
    r"|deactivated|deleted|closed|restricted|terminated|on hold)|(?:payment|billing) (?:method )?(?:has )?(?:failed"
    r"|declined|expired|was declined|problem)|payment method has expired|final (?:notice|reminder|warning)"
    r"|action (?:required|needed)|within (?:24|48|72) hours|(?:verify|confirm|update|validate)"
    r" (?:your )?(?:account|identity|payment|billing|details|information)|unusual (?:sign-in|activity|login)"
    r"|permanently (?:removed|deleted|lost))\b", re.I)
LURE = re.compile(
    r"\b(?:you(?:'ve| have)? (?:won|been selected)|winner|claim (?:your|it|now|the)|free (?:gift|kit|reward|iphone)"
    r"|gift card|reward points? (?:expire|waiting)|(?:short|quick|brief) survey|congratulations|inheritance"
    r"|unclaimed (?:funds|package|prize)|remote (?:representatives?|position|job|work)|(?:annual )?salary of"
    r"|per (?:week|hour) from home|(?:respond|reply) to this email for (?:more )?details|investment opportunity"
    r"|guaranteed (?:returns?|profit)|crypto(?:currency)? (?:giveaway|profit))\b", re.I)
FILLER = 500  # characters of hidden text, outside comments and attributes, that no ordinary email needs


def phishing(*, sender="", subject="", html=None, text=None, to="", recipient=""):
    """Phishing findings for one email. sender and to are header values; recipient is the user's own address."""
    name, address = parseaddr(sender)
    domain = address.rpartition("@")[2].lower()
    user = recipient.strip().lower()
    to_addrs = [a.lower() for _, a in getaddresses([to]) if a]
    found = []

    def add(technique, severity, why):
        loc = {"part": "headers" if technique in HEADER else "body", "selector": "", "start": 0, "end": 0}
        found.append(finding("phish", technique, severity, loc, why, ()))

    # Strong signs: who it claims to be from.
    brand = claimed_brand(name)
    if brand and domain and not owned(domain, BRANDS[brand]):
        add("brand_impersonation", "medium", f"display name claims {brand}, sent from {domain}")
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
    if shown and domain and not owned(domain, (shown.group(1).lower(),)):
        add("display_name_address", "medium", f"display name shows an address at {shown.group(1)}, sent from {domain}")
    selves = {user} if user else set(to_addrs)
    handle = re.sub(r"[\s.]", "", name.lower())
    if handle and address.lower() not in selves and any(
            handle in (s.replace(".", ""), s.partition("@")[0].replace(".", "")) for s in selves):
        add("self_impersonation", "medium", "display name is the recipient's own address or user name")

    # Where the links go.
    links = hrefs(html) if html else []
    links += egress_urls(text or "")
    storage = [u for u in links if page_on_storage(u)]
    if storage:
        add("storage_page_link", "medium", f"links to a page on bare cloud storage ({host(storage[0])})")

    # Weak signs.
    nodes = html_nodes(html)[0] if html else []
    body = normalize(" ".join(t for t, _, _ in nodes) if html else (text or ""))
    weak = []
    if URGENCY.search(f"{subject}\n{body}"):
        weak.append(("urgency", "pressure: an account blocked, a payment failed, act now"))
    if LURE.search(f"{subject}\n{body}"):
        weak.append(("lure", "a prize, a gift, an easy job or easy money"))
    if hidden_filler(nodes) >= FILLER:
        weak.append(("hidden_filler", "a large block of hidden text, a trick to get past spam filters"))
    if (user and to_addrs and user not in to_addrs) or re.search(r"undisclosed[- ]recipients", to, re.I):
        weak.append(("not_addressed_to_user", "not addressed to the user"))
    local = user.partition("@")[0]
    if len(local) >= 4 and local in subject.lower():
        weak.append(("address_in_subject", "the user's address in the subject line"))
    for tech, why in weak:
        add(tech, "low", why)
    if len(weak) >= 2 and not any(f["severity"] == "medium" for f in found):
        add("scam_signs", "medium", "; ".join(why for _, why in weak))
    return found


HEADER = {"brand_impersonation", "display_name_address", "self_impersonation", "not_addressed_to_user",
          "address_in_subject"}


def claimed_brand(name):
    for words in (name, re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name)):  # PayPal as is; GmailSupportTeam split
        rest = " ".join(w for w in re.findall(r"[a-z0-9]+", words.lower()) if w not in GENERIC)
        if rest in BRANDS:
            return rest
    return None


def owned(domain, domains):
    return any(domain == d or domain.endswith("." + d) for d in domains)


def host(url):
    try:
        return (urlsplit(url.strip()).hostname or "").lower()
    except ValueError:
        return ""


def page_on_storage(url):
    h = host(url)
    if not STORAGE.search(h):
        return False
    if "ipfs" in h or h.endswith("dweb.link") or h.endswith("r2.dev"):
        return True
    path = urlsplit(url.strip()).path.lower()
    return path.endswith((".html", ".htm", ".shtml", ".php", "/"))


def hrefs(html):
    try:
        root = lxml.html.document_fromstring(re.sub(r"</(?:body|html)\s*>", "", html, flags=re.I))
    except (etree.ParserError, ValueError):
        return []
    return [a.get("href") for a in root.iter("a", "area") if a.get("href")]


def hidden_filler(nodes):
    """Characters of hidden text, leaving out comments and attributes (Outlook markup, alt text, previews)."""
    return sum(len(normalize(t)) for t, _, region in nodes
               if region and not region[1].startswith(("attr_", "html_comment")))
