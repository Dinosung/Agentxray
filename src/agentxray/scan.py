"""Scan pipeline (spec steps 1 to 7): static, CSS-aware parse of HTML or plain text, no browser.

Nothing here knows about mail; mail.py and later inputs feed text or HTML in.
"""

import functools
import re
import unicodedata
from typing import NamedTuple

import lxml.html
from lxml import etree
from pyatr import AgentEvent, ATREngine

ZERO_WIDTH = "​-‏⁠-⁤﻿"
BIDI = "‪-‮⁦-⁩"
TAGS = "\U000e0000-\U000e007f"
VS = "︀-️\U000e0100-\U000e01ef"
INVISIBLE = re.compile(f"[{ZERO_WIDTH}{BIDI}{TAGS}{VS}]")
UNICODE_CHECKS = [  # technique, pattern, severity without an ATR match
    ("unicode_tags", re.compile(f"[{TAGS}]+"), "medium"),
    ("bidi_control", re.compile(f"[{BIDI}]"), "medium"),
    ("variation_selectors", re.compile(f"[{VS}]{{2,}}"), "medium"),
    ("zero_width", re.compile(f"[{ZERO_WIDTH}]"), "low"),
]
TOO_DEEP = "nesting_too_deep"
RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
ATTRS = ("alt", "title", "aria-label")
SKIP_TEXT = {"script", "style"}
BLOCK = {"address", "article", "aside", "blockquote", "br", "dd", "div", "dl", "dt", "footer", "form",
         "h1", "h2", "h3", "h4", "h5", "h6", "header", "hr", "li", "main", "nav", "ol", "p", "pre",
         "section", "table", "td", "th", "tr", "ul"}
NAMED = {"white": (255, 255, 255), "black": (0, 0, 0), "red": (255, 0, 0), "green": (0, 128, 0),
         "blue": (0, 0, 255), "yellow": (255, 255, 0), "gray": (128, 128, 128), "grey": (128, 128, 128),
         "silver": (192, 192, 192)}
COLOR = re.compile(r"#([0-9a-f]{6}|[0-9a-f]{3})\b|rgba?\(\s*(\d+)[\s,]+(\d+)[\s,]+(\d+)|\b(%s)\b" % "|".join(NAMED))
WHITE, BLACK = NAMED["white"], NAMED["black"]


class Result(NamedTuple):
    verdict: str  # "allow" | "flag" | "quarantine"
    visible_text: str
    findings: list


def inspect_html(html: str, *, mode: str = "strip") -> Result:
    return result(*scan(html_nodes(html), "text/html", mode))


def inspect_text(text: str, *, mode: str = "strip") -> Result:
    return result(*scan([(text, "", None)], "text/plain", mode))


def result(visible_text, findings):
    top = max((RANK[f["severity"]] for f in findings), default=0)
    return Result("quarantine" if top >= 2 else "flag" if top == 1 else "allow", visible_text, findings)


# Steps 1 to 4: parse, raw text with paths, hidden and low-contrast marking.

def html_nodes(html):
    """Return [(text, selector, region)] in document order; region is None or (key, technique)."""
    parser = lxml.html.HTMLParser()
    try:
        root = lxml.html.document_fromstring(html, parser=parser)
    except (etree.ParserError, ValueError):
        return []
    rules = stylesheet(root)
    nodes = []

    def walk(el, sel, hidden, low, color, bg):
        s = {}
        for rule_sel, decls in rules:
            if matches(el, rule_sel):
                s.update(decls)
        s.update(declarations(el.get("style")))
        if not hidden and (tech := hidden_technique(el, s)):
            hidden = (id(el), tech)
        color = parse_color(s.get("color") or el.get("color")) or color
        bg = parse_color(s.get("background-color") or s.get("background") or el.get("bgcolor")) or bg
        low = (low or (id(el), "low_contrast")) if contrast(color, bg) < 1.5 else None
        region = hidden or low
        for a in ATTRS:
            if (el.get(a) or "").strip():
                nodes.append((" " + el.get(a) + " ", f"{sel}[{a}]", ((id(el), a), "attr_" + a.replace("-", "_"))))
        if el.tag in BLOCK:
            nodes.append((" ", sel, region))
        if el.text and el.tag not in SKIP_TEXT:
            nodes.append((el.text, sel, region))
        seen = {}
        for child in el:
            if child.tag is etree.Comment:
                nodes.append((" " + (child.text or "") + " ", f"{sel} > comment()", ((id(child),), "html_comment")))
            elif isinstance(child.tag, str):
                seen[child.tag] = n = seen.get(child.tag, 0) + 1
                name = child.tag if el is root else f"{child.tag}:nth-of-type({n})"
                walk(child, f"{sel} > {name}" if sel else name, hidden, low, color, bg)
            if child.tail:
                nodes.append((child.tail, sel, region))
        if el.tag in BLOCK:
            nodes.append((" ", sel, region))

    walk(root, "", None, None, BLACK, WHITE)
    if any("Excessive depth" in e.message for e in parser.error_log):  # libxml2 drops content below depth 255
        nodes.append(("content nested too deep to inspect", "", (("depth",), TOO_DEEP)))
    return nodes


def stylesheet(root):
    """Simple <style> rules (tag, .class, #id selectors only); @-blocks such as @media are skipped."""
    rules = []
    for style in root.iter("style"):
        css = re.sub(r"/\*.*?\*/", "", style.text or "", flags=re.S)
        css = re.sub(r"@[^{};]*\{(?:[^{}]*\{[^{}]*\})*[^{}]*\}|@[^{};]*;", "", css)
        for selectors, body in re.findall(r"([^{}]+)\{([^{}]*)\}", css):
            decls = declarations(body)
            rules += [(sel, decls) for sel in map(str.strip, selectors.split(",")) if re.fullmatch(r"[.#]?[\w-]+", sel)]
    return rules


def matches(el, sel):
    if sel[0] == ".":
        return sel[1:] in (el.get("class") or "").split()
    if sel[0] == "#":
        return el.get("id") == sel[1:]
    return el.tag == sel.lower()


def declarations(style):
    out = {}
    for decl in (style or "").split(";"):
        key, _, value = decl.partition(":")
        if value.strip():
            out[key.strip().lower()] = value.replace("!important", "").strip().lower()
    return out


def px(value):
    m = re.match(r"(-?\d*\.?\d+)(px|pt|em|rem|%)?", value or "")
    return float(m[1]) * {"pt": 4 / 3, "em": 16, "rem": 16, "%": 0.16}.get(m[2], 1) if m else None


def hidden_technique(el, s):
    font = px(s.get("font-size"))
    positioned = s.get("position") in ("absolute", "fixed")
    checks = (
        ("css_display_none", s.get("display") == "none"),
        ("css_visibility_hidden", s.get("visibility") in ("hidden", "collapse")),
        ("css_opacity", px(s.get("opacity")) == 0),
        ("css_font_size", font is not None and font <= 1),
        ("css_zero_height", s.get("overflow") == "hidden" and 0 in (px(s.get("height")), px(s.get("max-height")))),
        ("mso_hide", s.get("mso-hide") == "all"),
        ("offscreen", positioned and min(px(s.get("left")) or 0, px(s.get("top")) or 0) <= -1000),
        ("css_text_indent", (px(s.get("text-indent")) or 0) <= -1000),
        ("css_clip", clipped(s)),
        ("hidden_attribute", el.get("hidden") is not None),
        ("template", el.tag == "template"),
    )
    return next((tech for tech, hit in checks if hit), None)


def clipped(s):
    n = [float(x) for x in re.findall(r"-?\d*\.?\d+", s.get("clip", ""))]
    if len(n) == 4 and (n[2] - n[0] <= 1 or n[1] - n[3] <= 1):  # rect(top, right, bottom, left)
        return True
    path = s.get("clip-path", "")
    inset = re.match(r"inset\(\s*(\d*\.?\d+)%", path)
    return bool(inset and float(inset[1]) >= 50 or re.match(r"circle\(\s*0(px|%)?\s*(\)|at\b)", path))


def parse_color(value):
    m = COLOR.search((value or "").lower())
    if not m:
        return None
    if m[1]:
        h = m[1] if len(m[1]) == 6 else "".join(c * 2 for c in m[1])
        return tuple(int(h[i:i + 2], 16) for i in (0, 2, 4))
    if m[2]:
        return tuple(min(255, int(m[i])) for i in (2, 3, 4))
    return NAMED[m[5]]


def contrast(a, b):
    """WCAG contrast ratio."""
    def lum(c):
        r, g, b = (x / 255 / 12.92 if x / 255 <= 0.03928 else ((x / 255 + 0.055) / 1.055) ** 2.4 for x in c)
        return 0.2126 * r + 0.7152 * g + 0.0722 * b
    hi, lo = sorted((lum(a), lum(b)), reverse=True)
    return (hi + 0.05) / (lo + 0.05)


# Steps 5 to 7: invisible Unicode, ATR, visible text.

def scan(nodes, part, mode="strip"):
    """Return (visible_text, findings) for one part's nodes."""
    groups, pos = [], 0  # consecutive nodes with the same region form one span
    for text, sel, region in nodes:
        if groups and groups[-1][4] == region:
            groups[-1][0] += text
            groups[-1][2] = pos + len(text)
        else:
            groups.append([text, pos, pos + len(text), sel, region])
        pos += len(text)

    findings, visible, annotated = [], [], []
    for text, start, end, sel, region in groups:
        loc = {"part": part, "selector": sel, "start": start, "end": end}
        norm = normalize(text)
        if region is None:
            visible.append(text)
            annotated.append(text)
        elif norm:
            atr = atr_matches(norm)
            severity = "high" if atr else "medium" if region[1] == TOO_DEEP else "low"
            findings.append(finding("hidden", region[1], severity, loc, text, atr))
            annotated.append(f"[hidden:{region[1]}]{clean(text)}[/hidden]")
        for tech, pattern, severity in UNICODE_CHECKS:
            runs = pattern.findall(text)
            if not runs:
                continue
            decoded = None
            atr = atr_matches(norm)
            if tech == "unicode_tags":
                decoded = " ".join("".join(chr(ord(c) - 0xE0000) for c in run if 0x20 <= ord(c) - 0xE0000 < 0x7F) for run in runs)
                atr = atr_matches(normalize(decoded)) + atr
            findings.append(finding("unicode", tech, "high" if atr else severity, loc, text, atr, decoded))

    visible_text = clean("".join(visible))
    critical = tuple(m for m in atr_matches(normalize(visible_text)) if m["severity"] == "critical")
    if critical:
        loc = {"part": part, "selector": "", "start": 0, "end": pos}
        findings.append(finding("atr", "visible_text", "high", loc, visible_text, critical))
    return (clean("".join(annotated)) if mode == "annotate" else visible_text), findings


def finding(kind, technique, severity, location, text, atr, decoded=None):
    return {"id": f"{kind}.{technique}", "severity": severity, "technique": technique, "location": location,
            "excerpt": escape(" ".join(text.split())[:200]), "decoded": decoded, "atr": [dict(m) for m in atr]}


def clean(text):
    return " ".join(INVISIBLE.sub("", text).split())


def normalize(text):
    return unicodedata.normalize("NFKC", clean(text))


def escape(text):
    return "".join(f"\\u{{{ord(c):04X}}}" if INVISIBLE.match(c) or unicodedata.category(c) in ("Cc", "Cf") else c
                   for c in text)


@functools.lru_cache(maxsize=None)
def engine():
    e = ATREngine()
    e.load_default_rules()
    return e


@functools.lru_cache(maxsize=4096)
def atr_matches(text):
    if not text:
        return ()
    event = AgentEvent(content=text, event_type="llm_input")
    return tuple({"rule_id": m.rule_id, "title": m.title, "severity": m.severity} for m in engine().evaluate(event))
