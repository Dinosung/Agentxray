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
