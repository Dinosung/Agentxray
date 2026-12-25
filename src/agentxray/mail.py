"""Mail input: walk the MIME tree and feed text/html and text/plain parts to the scan pipeline.

Attachments, calendar invites and file names are checked too: an agent may read them though the user never opens
them. Their text counts for findings only, never for the visible text.
"""

import email
import email.policy
import re

from agentxray.scan import html_nodes, result, scan

ATTACHED_TEXT = ("text/plain", "text/html", "text/csv", "text/markdown")
ICS_TEXT = re.compile(r"^(?:SUMMARY|DESCRIPTION|LOCATION|COMMENT|X-ALT-DESC)(?:;[^:\n]*)?:(.*)$", re.I | re.M)


def inspect_email(raw: bytes, *, mode: str = "strip"):
    msg = email.message_from_bytes(raw, policy=email.policy.default)
    texts = {"text/html": [], "text/plain": []}
    findings = []
    for i, part in enumerate(msg.walk(), start=1):
        ctype = part.get_content_type()
        if ctype not in texts or part.get_content_disposition() == "attachment":
            continue
        body = content(part)
        nodes, lang = html_nodes(body) if ctype == "text/html" else ([(body, "", None)], None)
        visible, found = scan(nodes, lang or language(msg), f"part {i}: {ctype}", mode)
        texts[ctype].append(visible)
        findings += found
    for label, ctype, body in extras(msg):
        nodes, lang = html_nodes(body) if ctype == "text/html" else ([(body, "", None)], None)
        findings += scan(nodes, lang, label, mode)[1]
    return result("\n\n".join(texts["text/html"] or texts["text/plain"]), findings)


def extras(msg):
    """(label, content type, text) for each calendar invite, text attachment and attachment file name."""
    for part in msg.walk():
        ctype, name = part.get_content_type(), part.get_filename()
        if name:
            yield "file name", "text/plain", name
        if ctype == "text/calendar":
            yield "calendar invite", "text/plain", calendar_text(content(part))
        elif ctype in ATTACHED_TEXT and part.get_content_disposition() == "attachment":
            yield f"attachment: {name or ctype}", ctype, content(part)


def calendar_text(ics):
    """The text an invite shows (title, description, place), unfolded and unescaped as RFC 5545 writes it."""
    ics = re.sub(r"\r?\n[ \t]", "", ics)
    values = ICS_TEXT.findall(ics)
    return "\n\n".join(re.sub(r"\\([\\,;nN])", lambda m: "\n" if m[1] in "nN" else m[1], v) for v in values)


def content(part):
    try:
        return part.get_content()
    except (LookupError, ValueError):  # unknown or broken charset
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def language(msg):
    """Content-Language header, if the sender declared one."""
    return str(msg.get("Content-Language", "")).strip().lower()[:2] or None
