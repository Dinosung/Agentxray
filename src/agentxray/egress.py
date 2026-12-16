"""Egress check (milestone 3): catch planted canaries and secrets leaving in a URL or request body.

Call check_egress before any tool makes a network request, and on every URL in model output
(egress_urls) before rendering it, since markdown images are a common leak path.
"""

import base64
import binascii
import hashlib
import html
import re
import secrets as _secrets
import unicodedata
from urllib.parse import parse_qsl, unquote_plus, urlsplit

PREFIX = "axr"
CANARY = re.compile(PREFIX + r"([0-9a-f]{24})([0-9a-f]{8})", re.I)
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
HEX_RUN = re.compile(r"(?:[0-9a-f]{2}){16,}", re.I)
URL = re.compile(r"""(?:https?:)?(?://|\\\\)[^\s<>"`]+""", re.I)
OPENER = {")": "(", "]": "["}
RUN, SHORTEST, GRAM = 32, 8, 16


def make_canary() -> str:
    """A random token to plant in memory or a prompt. check_egress spots it with no registry."""
    body = _secrets.token_hex(12)
    return PREFIX + body + _check(body)


def check_egress(url: str = "", body: "str | bytes" = "", *, allow_hosts=(), secrets=()) -> list:
    """Findings for an outgoing request: a canary anywhere (critical), or a 32-character run of a
    secret going to a host not in allow_hosts (high).

    Looks at the raw text, its URL-decoding, and one base64 or hex decoding of every encoded-looking
    run; comparisons ignore case. Secrets under 8 characters are skipped; from 8 to 31 they must
    appear whole. Reports the first secret that matches.
    """
    url = url.replace("\\", "/")  # browsers read a backslash as a slash; urlsplit doesn't
    try:
        host = unicodedata.normalize("NFKC", urlsplit(url).hostname or "").rstrip(".").lower()
    except ValueError:  # malformed (e.g. "https://[x"): no host, but the text is still checked
        host = ""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    secrets = [s.casefold() for s in secrets if len(s) >= SHORTEST]
    leaky_host = any(_overlaps(s, [host]) for s in secrets)
    shown = "[the host holds a secret]" if leaky_host else host  # findings must be safe to log
    findings = []
    for part, text in (("url", url), ("body", body)):
        views = _variants(text, query=part == "url")
        if any(_check(m[1]) == m[2].lower() for v in views for m in CANARY.finditer(v)):
            findings.append(_finding("canary", "critical", part, shown, "a canary token from make_canary()"))
        if secrets and not _allowed(host, allow_hosts):
            folded = [v.casefold() for v in views]
            hit = next((i for i, s in enumerate(secrets) if _overlaps(s, folded)), None)
            if hit is not None:
                findings.append(_finding("secret_overlap", "high", part, shown, f"part of secret #{hit}"))
    return findings


def egress_urls(text: str) -> list:
    """Every http(s) or scheme-relative URL in model output: markdown links and images, HTML
    attributes, bare URLs. Errs toward taking too much, since extra text only gets checked too."""
    out = []
    for url in URL.findall(html.unescape(text)):
        while url and (url[-1] in ".,;:!?'*" or url[-1] in OPENER and url.count(url[-1]) > url.count(OPENER[url[-1]])):
            url = url[:-1]  # trailing punctuation, or a bracket that closes the markdown around the URL
        out.append(url)
    return out


def _allowed(host, allow_hosts):
    """Exact host match, or "*.example.com" for its subdomains."""
    return any(host == h.lower().rstrip(".") or h.startswith("*.") and host.endswith(h[1:].lower().rstrip("."))
               for h in allow_hosts)


def _variants(text, query=False):
    """The text URL-decoded up to 3 times, a URL's query values joined (for base64 split across them),
    and every base64 or hex run in those decoded once."""
    views = [text]
    while len(views) < 4 and (decoded := unquote_plus(views[-1])) != views[-1]:
        views.append(decoded)
    if query:
        views.append("".join(v for _, v in parse_qsl(text.partition("?")[2].partition("#")[0])))
    for run in {r for v in views for r in B64_RUN.findall(v)}:
        run = run.rstrip("=").replace("-", "+").replace("_", "/")
        for skip in range(4):  # the run may start before the encoded data does
            chunk = run[skip:]
            try:
                views.append(base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode("utf-8", "ignore"))
            except (binascii.Error, ValueError):
                pass
    views += [bytes.fromhex(r).decode("utf-8", "ignore") for v in views[:] for r in HEX_RUN.findall(v)]
    return views


def _overlaps(secret, views):
    """Does any view share a 32-character run with secret (or hold it whole, if shorter)?

    Linear: any shared 32-character run contains one of the view's 16-character windows that start
    at a multiple of 16, so look those up among the secret's 16-grams and extend each hit both ways.
    """
    if len(secret) < RUN:
        return any(secret in v for v in views)
    grams = {}
    for i in range(len(secret) - GRAM + 1):
        grams.setdefault(secret[i:i + GRAM], []).append(i)
    for v in views:
        for p in range(0, len(v) - GRAM + 1, GRAM):
            for q in grams.get(v[p:p + GRAM], ())[:16]:
                left = 0
                while left < p and left < q and v[p - left - 1] == secret[q - left - 1]:
                    left += 1
                right = GRAM
                while p + right < len(v) and q + right < len(secret) and v[p + right] == secret[q + right]:
                    right += 1
                if left + right >= RUN:
                    return True
    return False


def _check(body):
    return hashlib.sha256((PREFIX + body.lower()).encode()).hexdigest()[:8]


def _finding(technique, severity, part, host, excerpt):
    # The excerpt names what leaked, never the secret itself.
    return {"id": f"egress.{technique}", "severity": severity, "technique": technique,
            "location": {"part": part, "host": host}, "excerpt": excerpt, "decoded": None, "atr": []}
