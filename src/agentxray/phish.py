"""Phishing signs in an email: scams aimed at the person, not at their AI.

The scan pipeline finds instructions hidden for an AI. A fake "your account is blocked, update your payment"
email has none, yet an assistant that calls it safe and helps the user "fix" it does real harm. These checks
look at who the email claims to be from, where its links go and what it pushes the reader to do.

A strong sign (a brand or the user's own name on someone else's address, a link to a web page kept on bare
cloud storage) is a medium finding by itself. Weak signs (urgency, prizes and job offers, large hidden filler,
not addressed to the user) are low, and two different ones together make a medium finding.
"""

import re
from email.errors import HeaderParseError
from email.header import decode_header, make_header
from email.utils import getaddresses, parseaddr
from urllib.parse import urlsplit

from agentxray.egress import egress_urls
from agentxray.scan import document, finding, html_nodes, normalize

# Brand named in a display name -> domains that brand really sends from (the domain or any subdomain).
BRANDS = {
    "gmail": ("google.com",), "google": ("google.com", "youtube.com"), "youtube": ("youtube.com", "google.com"),
    "apple": ("apple.com",), "icloud": ("apple.com",),  # never a free-mail domain: anyone has an address there
    "microsoft": ("microsoft.com", "office.com", "microsoftonline.com"),
    "outlook": ("microsoft.com", "office.com"), "office 365": ("microsoft.com", "office.com"),
    "paypal": ("paypal.com",), "amazon": ("amazon.com",),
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
    "internal revenue service": ("irs.gov",),
}
# Brands that are also first names or words: on their own ("Chase"), they claim the brand only from a lookalike
# domain ("chase-alerts.example"), since a friend named Chase writes from chase.miller@gmail.com.
NAMES = {"chase", "apple", "meta", "norton", "steam"}
LOOKALIKE = str.maketrans("аеорсухіѕјӏοαΑВЕКМНОРСТХ", "aeopcyxisjloaABEKMHOPCTX")  # Cyrillic and Greek
# Words a fake sender adds around a brand ("Apple ID Support Team"). A name that is a brand and nothing but
# these words claims to be that brand; "Apple Valley Dental" or "Chase Miller" doesn't.
GENERIC = set("""support team service services security account accounts billing customer customers care help
helpdesk desk center centre notification notifications alert alerts noreply no reply official id the inc llc
ltd com mail email online verification verify payment payments pay member members update updates info admin
department dept prime cloud storage photos drive wallet assistance safety trust jobs careers recruiting
rewards store shop bank 365 express administration""".split())
# Bare cloud storage serving a web page: a common home for phishing pages, rarely linked by real senders.
STORAGE = re.compile(r"(?:^|\.)(?:storage\.googleapis\.com|firebasestorage\.googleapis\.com|s3[.-][\w.-]*amazonaws\.com"
                     r"|s3\.amazonaws\.com|blob\.core\.windows\.net|web\.core\.windows\.net|r2\.dev"
                     r"|ipfs\.io|dweb\.link|[a-z0-9]{40,}\.ipfs\.[\w.-]+)$", re.I)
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
    name, address = split_sender(sender)
    domain = address.rpartition("@")[2].strip().rstrip(".").lower()
    user = recipient.strip().lower()
    to_addrs = [a.lower() for _, a in getaddresses([to]) if a]
    found = []

    def add(technique, severity, why):
        loc = {"part": "headers" if technique in HEADER else "body", "selector": "", "start": 0, "end": 0}
        found.append(finding("phish", technique, severity, loc, why, ()))

    # Strong signs: who it claims to be from.
    brand = claimed_brand(name)
    if brand in NAMES and normalize(name).strip(" .").lower() == brand and brand not in domain:
        brand = None  # "Chase <chase.miller@gmail.com>": a person
    if brand and domain and not owned(domain, BRANDS[brand]):
        add("brand_impersonation", "medium", f"display name claims {brand}, sent from {domain}")
    shown = re.search(r"[\w.+-]+@([\w-]+(?:\.[\w-]+)+)", name)
    if shown and domain and " via " not in name and not owned(domain, (shown.group(1).lower(),)):
        add("display_name_address", "medium", f"display name shows an address at {shown.group(1)}, sent from {domain}")
    selves = {user} if user else set(to_addrs)
    handle = re.sub(r"[\s.]", "", name.lower())
    if handle and canonical(address) not in map(canonical, selves) and any(own_handle(handle, s) for s in selves):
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
    others = user and to_addrs and canonical(user) not in map(canonical, to_addrs)
    if others and domain not in {a.rpartition("@")[2] for a in to_addrs + [user]}  \
            or re.search(r"undisclosed[- ]recipients", to, re.I):  # same domain: a mailing list or a colleague
        weak.append(("not_addressed_to_user", "not addressed to the user"))
    local = user.partition("@")[0]
    if len(local) >= 4 and re.search(rf"(?<!\w){re.escape(local)}(?!\w)", subject.lower()):
        weak.append(("address_in_subject", "the user's address in the subject line"))
    for tech, why in weak:
        add(tech, "low", why)
    # pressure and a lure alone are any shop's "final hours: claim your reward"
    strong = any(f["severity"] == "medium" for f in found)
    if len(weak) >= 2 and {t for t, _ in weak} - {"urgency", "lure"} and not strong:
        add("scam_signs", "medium", "; ".join(why for _, why in weak))
    return found


HEADER = {"brand_impersonation", "display_name_address", "self_impersonation", "not_addressed_to_user",
          "address_in_subject"}


def split_sender(sender):
    """(display name, address) as a mail app shows them: the address is the last <...>. parseaddr gives up on
    an unquoted @ or comma in the name ("support@paypal.com <x@evil.example>"), the commonest spoof."""
    sender = decoded(sender)
    m = re.search(r"<([^<>]*)>\s*$", sender)
    if not m:
        return parseaddr(sender)
    return sender[:m.start()].strip().strip("\"'").strip(), m[1].strip()


def decoded(header):
    """=?utf-8?b?...?= words decoded, the rest as it is."""
    try:
        return str(make_header(decode_header(header)))
    except (HeaderParseError, LookupError, UnicodeError, ValueError):
        return header


def claimed_brand(name):
    """The brand a name claims: the brand, maybe with GENERIC words around it, or "... via <brand>"."""
    name = normalize(name).translate(LOOKALIKE).rpartition(" via ")[2]  # fullwidth, zero-width, Cyrillic a
    for variant in (name, re.sub(r"(?<=[a-z])(?=[A-Z])", " ", name), name.replace("I", "l")):  # PaypaI
        words = re.findall(r"[a-z0-9]+", variant.lower())
        for brand in BRANDS:
            b = brand.split()
            for i in range(len(words) - len(b) + 1):
                if words[i:i + len(b)] == b and all(w in GENERIC for w in words[:i] + words[i + len(b):]):
                    return brand
    return None


def own_handle(handle, address):
    """The display name is this address, or its user name when that is distinctive (not "sam" or "support")."""
    local = address.partition("@")[0]
    return handle == address.replace(".", "") or (
        handle == local.replace(".", "") and len(local) >= 6 and re.search(r"[\d._-]", local) is not None)


def canonical(address):
    """jordan.lee42+shop@googlemail.com and jordanlee42@gmail.com are the same mailbox."""
    local, _, domain = address.strip().lower().partition("@")
    local = local.partition("+")[0]
    if domain in ("gmail.com", "googlemail.com"):
        return local.replace(".", "") + "@gmail.com"
    return f"{local}@{domain}"


def owned(domain, domains):
    """The domain or a subdomain, or the same name under a country domain (paypal.de, amazon.co.uk)."""
    return any(domain == d or domain.endswith("." + d)
               or re.fullmatch(rf"(?:[\w-]+\.)*{re.escape(d.split('.')[0])}\.(?:com?\.)?[a-z]{{2}}", domain)
               for d in domains)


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
    root = document(html)
    return [] if root is None else [a.get("href") for a in root.iter("a", "area") if a.get("href")]


def hidden_filler(nodes):
    """Characters of hidden text, leaving out comments and attributes (Outlook markup, alt text, previews) and
    copies of visible text (a newsletter's mobile layout)."""
    visible = normalize(" ".join(t for t, _, region in nodes if not region))
    return sum(len(n) for t, _, region in nodes if region and not region[1].startswith(("attr_", "html_comment"))
               for n in [normalize(t)] if n not in visible)
