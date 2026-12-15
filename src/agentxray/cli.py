"""agentxray scan | watch"""

import argparse
import imaplib
import json
import os
import sys
from pathlib import Path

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
    a = p.parse_args(argv)
    if a.cmd == "watch" and a.interval < 1:
        p.error("--interval must be at least 1 second")
    return scan_cmd(a) if a.cmd == "scan" else watch_cmd(a)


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
    if not r.findings:
        return 0
    return 2 if max(RANK[f["severity"]] for f in r.findings) >= RANK["high"] else 1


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
