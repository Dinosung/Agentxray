"""Mail input: walk the MIME tree and feed text/html and text/plain parts to the scan pipeline."""

import email
import email.policy

from agentxray.scan import html_nodes, result, scan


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
    return result("\n\n".join(texts["text/html"] or texts["text/plain"]), findings)


def content(part):
    try:
        return part.get_content()
    except (LookupError, ValueError):  # unknown or broken charset
        return (part.get_payload(decode=True) or b"").decode("utf-8", "replace")


def language(msg):
    """Content-Language header, if the sender declared one."""
    return str(msg.get("Content-Language", "")).strip().lower()[:2] or None
