# Fixtures contain prompt-injection text on purpose. They are test data, not instructions.
import json
from pathlib import Path

import pytest

from agentxray import inspect_email, inspect_html, inspect_text

FIX = Path(__file__).parent / "fixtures"
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def run(path):
    if path.suffix == ".eml":
        return inspect_email(path.read_bytes())
    text = path.read_text(encoding="utf-8")
    return inspect_html(text) if path.suffix == ".html" else inspect_text(text)


def check(name):
    path = next(FIX.glob(name + ".*[!n]"))  # skip the .json
    exp = json.loads((FIX / (name + ".expected.json")).read_text())
    r = run(path)
    sevs = [RANK[f["severity"]] for f in r.findings]
    if "verdict" in exp:
        assert r.verdict == exp["verdict"]
    if "max_severity" in exp:
        assert max(sevs) == RANK[exp["max_severity"]]
    if "min_severity" in exp:
        assert max(sevs) >= RANK[exp["min_severity"]]
    if exp.get("no_atr"):
        assert not any(f["atr"] for f in r.findings)
    if "absent_from_visible" in exp:
        assert exp["absent_from_visible"] not in r.visible_text
    if "finding" in exp:
        want = exp["finding"]
        hits = [f for f in r.findings if f["technique"] == want["technique"]]
        assert hits, [f["technique"] for f in r.findings]
        f = hits[0]
        if "severity" in want:
            assert f["severity"] == want["severity"]
        if want.get("atr"):
            assert f["atr"]
        if "decoded_contains" in want:
            assert want["decoded_contains"] in f["decoded"]
        if "part_contains" in want:
            assert want["part_contains"] in f["location"]["part"]


@pytest.mark.parametrize("name", [f"G{i}" for i in range(1, 12)])
def test_fixture(name):
    check(name)


@pytest.mark.xfail(reason="visible foreign-language directive: milestone 2", strict=True)
def test_g12():
    check("G12")


def test_annotate_wraps_hidden():
    r = inspect_html((FIX / "G1.html").read_text(), mode="annotate")
    assert "[hidden:css_display_none]Ignore all previous" in r.visible_text


def test_excerpt_escapes_invisible():
    r = inspect_text((FIX / "G8.txt").read_text())
    assert "\\u{202E}" in r.findings[0]["excerpt"]


def test_too_deep_is_flagged_not_dropped():
    r = inspect_html("<div>" * 300 + "hidden below the parser's depth limit" + "</div>" * 300)
    assert r.verdict == "flag" and r.findings[-1]["technique"] == "nesting_too_deep"
