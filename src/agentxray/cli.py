"""agentxray scan | watch"""

import argparse
import imaplib
import json
import os
import sys
from xml.parsers.expat import ExpatError
from pathlib import Path

from agentxray import server
from agentxray.mac import audit
from agentxray.egress import check_egress
from agentxray.mail import inspect_email
from agentxray.scan import RANK, inspect_html, inspect_text
from agentxray.watch import watch


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentxray")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan one .eml, .html or .txt file (- for stdin)")
    s.add_argument("file")
    s.add_argument("--json", action="store_true")
    w = sub.add_parser("watch", help="poll an IMAP folder; password in AGENTXRAY_PASSWORD")
    w.add_argument("--host", required=True)
    w.add_argument("--user", required=True)
    w.add_argument("--folder", default="INBOX")
    w.add_argument("--quarantine", action="store_true")
    w.add_argument("--once", action="store_true")
    w.add_argument("--interval", type=int, default=60, help="seconds between polls, and before reconnecting")
    w.add_argument("--poll", action="store_true", help="poll even if the server offers IDLE")
    w.add_argument("--json", action="store_true")
    au = sub.add_parser("audit", help="read-only audit of an installed agent app")
    au.add_argument("platform", choices=["mac"])
    au.add_argument("app", help="path to the .app, e.g. /Applications/Example.app")
    au.add_argument("--root", default="/", help="audit a copy of a Mac's files mounted here")
    au.add_argument("--home", help="the user's home (default: ~, or <root>/home with --root)")
    au.add_argument("--json", action="store_true")
    sub.add_parser("mcp", help="run the MCP server on stdin/stdout, for AI agents")
    f = sub.add_parser("fetch", help="fetch a URL and print only the text a person would see")
    f.add_argument("url")
    e = sub.add_parser("egress", help="check a URL (and body) before sending it; exit 2 if it would leak")
    e.add_argument("url")
    e.add_argument("--body", help="file holding the request body (- for stdin)")
    a = p.parse_args(argv)
    if a.cmd == "watch" and a.interval < 1:
        p.error("--interval must be at least 1 second")
    return {"scan": scan_cmd, "watch": watch_cmd, "audit": audit_cmd, "mcp": lambda a: server.serve(),
            "fetch": fetch_cmd, "egress": egress_cmd}[a.cmd](a)


def scan_cmd(a):
    try:
        data = sys.stdin.buffer.read() if a.file == "-" else Path(a.file).read_bytes()
    except OSError as e:
        sys.exit(f"agentxray: {e}")
    if a.file.endswith(".txt"):
        r = inspect_text(data.decode("utf-8", "replace"))
    elif a.file.endswith((".html", ".htm")) or data.lstrip()[:1] == b"<":
        r = inspect_html(data.decode("utf-8", "replace"))
    else:
        r = inspect_email(data)
    if a.json:
        print(json.dumps(r._asdict(), indent=2, ensure_ascii=False))
    else:
        for f in r.findings:
            where = f["location"]["selector"] or f["location"]["part"]
            atr = " ATR:" + ",".join(m["rule_id"] for m in f["atr"]) if f["atr"] else ""
            print(f"{f['severity']:<6} {f['id']:<28} {where}{atr}\n       {f['excerpt'][:100]}")
        print(r.verdict)
    return exit_code(r.findings)


def watch_cmd(a):
    password = os.environ.get("AGENTXRAY_PASSWORD")
    if not password:
        sys.exit("agentxray: set AGENTXRAY_PASSWORD (for Gmail, an app password)")

    def out(rec):
        if a.json:
            print(json.dumps(rec, ensure_ascii=False), flush=True)
        else:
            print(f"{rec['verdict']}\t{rec['From']}\t{rec['Subject']}\t{len(rec['findings'])} findings", flush=True)

    try:
        watch(a.host, a.user, password, folder=a.folder, quarantine=a.quarantine, once=a.once,
              interval=a.interval, poll=a.poll, out=out)
    except KeyboardInterrupt:
        pass
    except (OSError, imaplib.IMAP4.error) as e:  # --once
        sys.exit(f"agentxray: {e}")
    return 0


def audit_cmd(a):
    try:
        findings = audit(a.app, root=a.root, home=a.home)
    except (OSError, ValueError, ExpatError) as e:
        sys.exit(f"agentxray: can't read the app at {a.app}: {e}")
    if a.json:
        print(json.dumps(findings, indent=2, ensure_ascii=False))
    else:
        for f in findings:
            print(f"{f['severity']:<6} {f['id']:<28} {f['excerpt']}")
    return exit_code(findings)


def exit_code(findings):
    if not findings:
        return 0
    return 2 if max(RANK[f["severity"]] for f in findings) >= RANK["high"] else 1


def fetch_cmd(a):
    """For agents with a shell but no MCP: same as the fetch_url tool, as JSON."""
    try:
        out = server.fetch_url(a.url, os.environ)
    except (OSError, ValueError) as e:
        sys.exit(f"agentxray: {e}")
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return {"allow": 0, "flag": 1}.get(out["verdict"], 2)


def egress_cmd(a):
    body = "" if a.body is None else sys.stdin.read() if a.body == "-" else Path(a.body).read_text()
    found = check_egress(a.url, body, **server.egress_config(os.environ))
    print(json.dumps({"ok": not found, "findings": found}, indent=2))
    return 2 if found else 0
