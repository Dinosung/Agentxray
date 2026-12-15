"""Egress check (milestone 3): catch planted canaries and secrets leaving in a URL or request body.

Call check_egress before any tool makes a network request, and on every URL in model output
(egress_urls) before rendering it, since markdown images are a common leak path.
"""

import base64
import binascii
import hashlib
import re
import secrets as _secrets
from urllib.parse import unquote_plus, urlsplit

PREFIX = "axr"
CANARY = re.compile(PREFIX + r"([0-9a-f]{24})([0-9a-f]{8})", re.I)
B64_RUN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
URL = re.compile(r"""https?://[^\s<>"'()\[\]]+""", re.I)
RUN = 32


def make_canary() -> str:
    """A random token to plant in memory or a prompt. check_egress spots it with no registry."""
    body = _secrets.token_hex(12)
    return PREFIX + body + _check(body)


def check_egress(url: str = "", body="", *, allow_hosts=(), secrets=()) -> list:
    """Findings for an outgoing request: a canary anywhere (critical), or a 32-character run of a
    secret going to a host not in allow_hosts (high). Checks the raw text, its URL-decoding, and
    one base64 decoding of every base64-looking run."""
    host = (urlsplit(url).hostname or "").lower()
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    findings = []
    for part, text in (("url", url), ("body", body)):
        views = variants(text)
        if any(_is_canary(m) for v in views for m in CANARY.finditer(v)):
            findings.append(_finding("canary", "critical", part, host, "a canary token from make_canary()"))
        if secrets and not allowed(host, allow_hosts):
            hit = next((i for i, s in enumerate(secrets) if _overlaps(s, views)), None)
            if hit is not None:
                findings.append(_finding("secret_overlap", "high", part, host,
                                         f"{RUN}+ characters of secret #{hit} going to {host or 'an unknown host'}"))
    return findings


def egress_urls(text: str) -> list:
    """Every http(s) URL in model output: markdown links and images, HTML attributes, bare URLs."""
    return [m.rstrip(".,;:!?") for m in URL.findall(text)]


def allowed(host, allow_hosts):
    """Exact host match, or "*.example.com" for its subdomains."""
    return any(host == h.lower() or h.startswith("*.") and host.endswith(h[1:].lower()) for h in allow_hosts)


def variants(text):
    """The text, URL-decoded once, and each base64-looking run in either decoded once."""
    views = [text, unquote_plus(text)]
    for run in {r for v in views[:2] for r in B64_RUN.findall(v)}:
        run = run.rstrip("=").replace("-", "+").replace("_", "/")
        for skip in range(4):  # the run may start before the encoded data does
            chunk = run[skip:]
            try:
                views.append(base64.b64decode(chunk + "=" * (-len(chunk) % 4)).decode("utf-8", "ignore"))
            except (binascii.Error, ValueError):
                pass
    return views


def _overlaps(secret, views):
    n = min(RUN, len(secret))
    return any(secret[i:i + n] in v for v in views for i in range(len(secret) - n + 1))


def _check(body):
    return hashlib.sha256((PREFIX + body.lower()).encode()).hexdigest()[:8]


def _is_canary(m):
    return _check(m[1]) == m[2].lower()


def _finding(technique, severity, part, host, excerpt):
    # The excerpt names what leaked, never the secret itself, so findings are safe to log.
    return {"id": f"egress.{technique}", "severity": severity, "technique": technique,
            "location": {"part": part, "host": host}, "excerpt": excerpt, "decoded": None, "atr": []}
