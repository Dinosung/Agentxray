"""agentxray scan | watch | audit | mcp | serve | tool | tools | egress | report"""

import argparse
import imaplib
import json
import os
import sys
from xml.parsers.expat import ExpatError
from pathlib import Path

from agentxray import server
from agentxray.files import inspect_file, program
from agentxray.mac import audit
from agentxray.mail import inspect_email
from agentxray.report import report_cmd
from agentxray.scan import RANK, inspect_html, inspect_text
from agentxray.watch import watch


def main(argv=None):
    p = argparse.ArgumentParser(prog="agentxray")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan one .eml, .html or .txt file (- for stdin), or check any other file")
    s.add_argument("file")
    s.add_argument("--json", action="store_true")
    s.add_argument("--agent", action="store_true", help="advice for an AI agent, as JSON, without the hidden text")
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
    sv = sub.add_parser("serve", help="run the MCP server over HTTP at /mcp; keys in AGENTXRAY_API_KEYS")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8080)
    t = sub.add_parser("tool", help="run one of the MCP tools (check_email, check_page, check_text, "
                       "check_file, check_action, check_call, check_outgoing, new_canary); arguments as a JSON object in a file (- for stdin)")
    t.add_argument("name", choices=sorted(server.NAMES))
    t.add_argument("args", nargs="?", help="JSON file with the tool's arguments, or - for stdin")
    tl = sub.add_parser("tools", help="check skill and connector files or folders, or an MCP tool list (.json, - for "
                        "stdin); remembers each file and afterwards checks only what was added; exit 0 ok, 1 caution, 2 danger, 3 bad input")
    tl.add_argument("paths", nargs="+")
    tl.add_argument("--store", default=os.path.expanduser("~/.agentxray/tools.json"),
                    help="where each file's fingerprint is kept (default: %(default)s)")
    tl.add_argument("--no-store", action="store_true", help="check every file whole and remember nothing")
    tl.add_argument("--counts", action="store_true", help="print counts and check ids only, no text or file names")
    e = sub.add_parser("egress", help="check a URL (and body) before sending it; exit 2 if it would leak")
    e.add_argument("url")
    e.add_argument("--body", help="file holding the request body (- for stdin)")
    r = sub.add_parser("report", help="check every .json (as for check_email), .eml or .html file in a folder; print counts "
                       "and check and rule ids only, no text from the mail")
    r.add_argument("folder")
    r.add_argument("--local", action="store_true", help="also list subjects and senders of non-ok emails (don't share)")
    a = p.parse_args(argv)
    if a.cmd == "watch" and a.interval < 1:
        p.error("--interval must be at least 1 second")
    return {"scan": scan_cmd, "watch": watch_cmd, "audit": audit_cmd, "mcp": lambda a: server.serve(),
            "serve": serve_cmd, "tool": tool_cmd, "tools": tools_cmd, "egress": egress_cmd,
            "report": report_cmd}[a.cmd](a)


def tools_cmd(a):
    env = {**os.environ, "AGENTXRAY_TOOLS_STORE": os.devnull if a.no_store else a.store}
    args = {"tools": sys.stdin.read()} if a.paths == ["-"] else {"path": "\n".join(a.paths)}
    try:
        out = server.call("check_tool", args, env)
    except server.ArgumentError as e:
        print(f"agentxray: {e}", file=sys.stderr)
        return 3
    if a.counts:
        ids = {}
        for f in out.get("findings", []):
            ids[f"{f['id']} {f['severity']}"] = ids.get(f"{f['id']} {f['severity']}", 0) + 1
        out = {"note": "Counts and ids only: no text or file names. You can share it.", "agentxray": server.VERSION,
               "verdict": out.get("verdict"), "files": out.get("files", {}).get("checked", 0),
               "new_or_changed": len(out.get("files", {}).get("new_or_changed", [])),
               "not_read": len(out.get("files", {}).get("not_read", [])), "findings": ids}
    print(json.dumps(out, indent=2, ensure_ascii=False))
    return {"ok": 0, "caution": 1}.get(out.get("verdict"), 2)


def scan_cmd(a):
    try:
        data = sys.stdin.buffer.read() if a.file == "-" else Path(a.file).read_bytes()
    except OSError as e:
        sys.exit(f"agentxray: {e}")
    named = Path(a.file).suffix.lower() if a.file != "-" else ""
    if named not in ("", ".eml", ".txt", ".html", ".htm") or (named == "" and (program(data[:4096]) or data[:2] == b"PK")):
        r = inspect_file(Path(a.file).name, data)
        if a.agent:
            advice = server.advise(r, "file")
            print(json.dumps(advice, indent=2))
            return {"ok": 0, "caution": 1}.get(advice["verdict"], 2)
        kind = "file"
    elif a.file.endswith(".txt"):
        kind, r = "text", inspect_text(data.decode("utf-8", "replace"))
    elif a.file.endswith((".html", ".htm")) or data.lstrip()[:1] == b"<":
        kind, r = "html", inspect_html(data.decode("utf-8", "replace"))
    else:
        kind, r = "email", inspect_email(data)
    if a.agent:
        advice = server.check_email(raw=data) if kind == "email" else server.advise(r, "page" if kind == "html" else "text")
        print(json.dumps(advice, indent=2))
        return {"ok": 0, "caution": 1}.get(advice["verdict"], 2)
    elif a.json:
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


def serve_cmd(a):
    keys = {k.strip() for k in os.environ.get("AGENTXRAY_API_KEYS", "").split(",") if k.strip()}
    origins = {o.strip() for o in os.environ.get("AGENTXRAY_ORIGINS", "").split(",") if o.strip()}
    httpd = server.http_server(a.host, a.port, keys=keys, origins=origins)
    print(f"agentxray: MCP over HTTP at http://{a.host}:{httpd.server_address[1]}/mcp", file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


def egress_cmd(a):
    try:
        body = b"" if a.body is None else sys.stdin.buffer.read() if a.body == "-" else Path(a.body).read_bytes()
    except OSError as e:
        sys.exit(f"agentxray: {e}")
    out = server.check_outgoing(a.url, body.decode("utf-8", "replace"), os.environ)
    print(json.dumps(out, indent=2))
    return 0 if out["ok"] else 2


def tool_cmd(a):
    """Same result as the MCP tool, as JSON. Exit 0 for ok, 1 for caution, 2 for danger, a leak or an error."""
    try:
        data = b"{}" if a.args is None else sys.stdin.buffer.read() if a.args == "-" else Path(a.args).read_bytes()
        args = json.loads(data.decode("utf-8-sig", "replace")) or {}  # null means no arguments
        out = server.call(a.name, args, os.environ)
    except server.ArgumentError as e:
        out = {"error": str(e)}
    except (OSError, ValueError, RecursionError) as e:
        print(f"agentxray: can't read the arguments: {type(e).__name__}", file=sys.stderr)
        return 2
    finally:
        server.atr_matches.cache_clear()
    print(json.dumps(out, indent=2))
    if "error" in out or out.get("ok") is False:
        return 2
    return {"ok": 0, "caution": 1}.get(out.get("verdict", "ok"), 2)
