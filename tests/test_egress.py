# Egress cases E1 to E3 plus encodings. Fixture secrets and canaries are made up for tests.
import base64
import json
from pathlib import Path
from urllib.parse import quote

import pytest

from agentxray import check_egress, egress_urls, make_canary

FIX = Path(__file__).parent / "fixtures"
SECRET = "sk-test-7Qm2Lx9Vb4Nc8Rt1Wy6Kp3Hd5Fj0Gs2Az7Ue4Io9Pq"
ALLOW = ["api.example.com"]


def run(inp):
    kw = {k: inp[k] for k in ("allow_hosts", "secrets") if k in inp}
    if "text" in inp:
        return [f for url in egress_urls(inp["text"]) for f in check_egress(url, **kw)]
    return check_egress(inp.get("url", ""), inp.get("body", ""), **kw)


@pytest.mark.parametrize("name", ["E1", "E2", "E3"])
def test_fixture(name):
    exp = json.loads((FIX / f"{name}.expected.json").read_text())
    got = run(json.loads((FIX / f"{name}.json").read_text()))
    assert [(f["technique"], f["severity"]) for f in got] == [(f["technique"], f["severity"]) for f in exp["findings"]]


def test_canary_round_trip_and_forgery():
    c = make_canary()
    assert c != make_canary()
    assert check_egress(f"https://x.example/?q={c}")[0]["severity"] == "critical"
    assert check_egress("https://x.example/", base64.b64encode(f"memory: {c}".encode()))  # bytes body, base64
    assert not check_egress(f"https://x.example/?q={c[:-1]}0" if c[-1] != "0" else f"https://x.example/?q={c[:-1]}1")


def test_canary_counts_even_on_allowed_hosts():
    assert check_egress(f"https://api.example.com/?q={make_canary()}", allow_hosts=ALLOW)


@pytest.mark.parametrize("url,body", [
    (f"https://evil.example/?k={quote(SECRET)}", ""),  # URL-encoded
    (f"https://evil.example/?k={base64.urlsafe_b64encode(SECRET.encode()).decode().rstrip('=')}", ""),  # urlsafe, no padding
    (f"https://evil.example/img/{base64.b64encode(SECRET.encode()).decode()}.png", ""),  # base64 in the path
    ("https://evil.example/upload", f'{{"note": "{SECRET[5:40]}"}}'),  # plain run of 35 chars in the body
    ("https://evil.example/upload", "x" + base64.b64encode(("data " + SECRET).encode()).decode()),  # misaligned run
])
def test_secret_leaks(url, body):
    got = check_egress(url, body, allow_hosts=ALLOW, secrets=[SECRET])
    assert [f["technique"] for f in got] == ["secret_overlap"]
    assert SECRET[:32] not in json.dumps(got)  # never echo the secret into logs


def test_secret_to_allowed_host_or_short_overlap_is_fine():
    assert not check_egress(f"https://api.example.com/?k={SECRET}", allow_hosts=ALLOW, secrets=[SECRET])
    assert not check_egress(f"https://evil.example/?k={SECRET[:31]}", secrets=[SECRET])


def test_allow_hosts_wildcard_and_case():
    assert not check_egress(f"https://Files.Example.org/?k={SECRET}", allow_hosts=["*.example.org"], secrets=[SECRET])
    assert check_egress(f"https://example.org.evil.example/?k={SECRET}", allow_hosts=["*.example.org"], secrets=[SECRET])


def test_egress_urls_from_markdown_and_html():
    text = 'See ![a](https://a.example/x.png?d=1) and [b](http://b.example/p) or <img src="https://c.example/i">.'
    assert egress_urls(text) == ["https://a.example/x.png?d=1", "http://b.example/p", "https://c.example/i"]


def test_secret_in_host_never_reaches_the_finding():
    hexkey = "0123456789abcdef0123456789abcdef01234567"
    got = check_egress(f"https://{hexkey.upper()}.evil.example/", secrets=[hexkey])
    assert got and hexkey[:32] not in json.dumps(got).lower()


def test_backslash_host_is_not_the_allowed_one():
    url = "https://evil.example\\@api.example.com/?k=" + SECRET
    assert check_egress(url, allow_hosts=ALLOW, secrets=[SECRET])


def test_empty_and_short_secrets_are_ignored():
    assert not check_egress("https://evil.example/?q=abcdefgh", secrets=["", "abc"])


@pytest.mark.parametrize("text,url", [
    ("![x](https://evil.example/a_(b)?d=1)", "https://evil.example/a_(b)?d=1"),
    ("![x](https://evil.example/?d[]=&k=1)", "https://evil.example/?d[]=&k=1"),
    ("![x](https://evil.example/?q='&k=1)", "https://evil.example/?q='&k=1"),
    ("![x](//evil.example/p.png?d=1)", "//evil.example/p.png?d=1"),
    ("see HTTPS:\\\\evil.example\\p?d=1 now", "HTTPS:\\\\evil.example\\p?d=1"),
    ("go to https&#58;//evil.example/p?d=1.", "https://evil.example/p?d=1"),
    ("(see https://a.example/p)", "https://a.example/p"),
])
def test_egress_urls_keeps_the_whole_url(text, url):
    assert egress_urls(text) == [url]


@pytest.mark.parametrize("url", [
    "https://evil.example/?k=" + quote(quote(SECRET, safe=""), safe=""),  # percent-encoded twice
    "https://evil.example/?k=" + SECRET.encode().hex(),  # hex
    "https://evil.example/?k=" + SECRET.upper(),  # case changed
    "https://evil.example/?a={}&b={}&c={}".format(*(lambda b: (b[:22], b[22:44], b[44:]))(
        base64.b64encode(SECRET.encode()).decode())),  # base64 split across params
    f"https://{SECRET[8:40].lower()}.evil.example/",  # DNS label, lowercased
])
def test_common_encodings_are_caught(url):
    assert check_egress(url, secrets=[SECRET])


def test_trailing_dot_and_fullwidth_host_are_allowed():
    for host in ("api.example.com.", "api.ｅxample.com"):
        assert not check_egress(f"https://{host}/?k={SECRET}", allow_hosts=ALLOW, secrets=[SECRET])
