"""Mail input: walk the MIME tree and feed text/html and text/plain parts to the scan pipeline.

Attachments, calendar invites and file names are checked too: an agent may read them though the user never opens
them. Their text counts for findings only, never for the visible text. Each attachment is also checked as a file:
a program, or a zip holding one, is what the user would run by opening it.
"""

import email
import email.policy
import re

from agentxray.files import inspect_file
from agentxray.scan import escape, html_nodes, result, scan

ATTACHED_TEXT = ("text/plain", "text/html", "text/csv", "text/markdown")
ICS_TEXT = re.compile(r"^(SUMMARY|DESCRIPTION|LOCATION|COMMENT|X-ALT-DESC)(?:;[^:\n]*)?:(.*)$", re.I | re.M)


def inspect_email(raw: bytes, *, mode: str = "strip", attachments: bool = True):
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
    for label, ctype, body in extras(msg) if attachments else ():
        nodes, lang = html_nodes(body) if ctype == "text/html" else ([(body, "", None)], None)
        findings += scan(nodes, lang, label, mode)[1]
    return result("\n\n".join(texts["text/html"] or texts["text/plain"]), findings + attachment_files(msg))


def attachment_files(msg):
    """File findings for each attachment: cheap, whatever the size of the text."""
    return [f for part in msg.walk() if part.get_filename() and not part.is_multipart()
            for f in inspect_file(part.get_filename(), part.get_payload(decode=True) or b"").findings]


def extras(msg):
    """(label, content type, text) for each calendar invite, text attachment and attachment file name."""
    for part in msg.walk():
        ctype, name = part.get_content_type(), part.get_filename()
        if name:
            yield "file name", "text/plain", name
        if ctype in ("text/calendar", "application/ics") or (name or "").lower().endswith(".ics"):
            for html, text in calendar_text(as_text(content(part))):
                yield "calendar invite", "text/html" if html else "text/plain", text
        elif ctype in ATTACHED_TEXT and part.get_content_disposition() == "attachment":
            yield f"attachment: {escape(name or ctype)[:100]}", ctype, content(part)


def calendar_text(ics):
    """The text an invite shows (title, description, place), unfolded and unescaped as RFC 5545 writes it."""
    ics = re.sub(r"\r?\n[ \t]", "", ics)
    values = [(key.upper() == "X-ALT-DESC", re.sub(r"\\([\\,;nN])", lambda m: "\n" if m[1] in "nN" else m[1], v))
              for key, v in ICS_TEXT.findall(ics)]
    return [(False, "\n\n".join(v for html, v in values if not html))] + [v for v in values if v[0]]


def as_text(body):
    return body.decode("utf-8", "replace") if isinstance(body, bytes) else body


def content(part):
    try:
        return part.get_content()
    except (LookupError, ValueError):  # unknown or broken charset
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def language(msg):
    """Content-Language header, if the sender declared one."""
    return str(msg.get("Content-Language", "")).strip().lower()[:2] or None
