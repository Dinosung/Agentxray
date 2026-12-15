"""IMAP polling loop: scan new mail, label it, optionally move it to quarantine.

Only CAPABILITY, SELECT, CREATE, UID SEARCH/FETCH (BODY.PEEK)/STORE/MOVE are sent.
Never \\Deleted, EXPUNGE or APPEND.
"""

import email.parser
import email.policy
import imaplib
import json
import sys
import time
from pathlib import Path

from agentxray.mail import inspect_email

LABEL = "Agentxray"
QUARANTINE = "Agentxray Quarantine"
STATE = Path.home() / ".agentxray" / "state.json"


def quote(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def run_pass(conn, folder, state, key, *, quarantine=False, out=print):
    """Scan mail in folder newer than the last seen UID. state[key] holds uidvalidity and last_uid."""
    _, data = conn.capability()  # after login: Gmail and Dovecot list MOVE only then
    caps = set(data[0].decode().upper().split())
    typ, data = conn.select(quote(folder))
    if typ != "OK":
        raise imaplib.IMAP4.error(f"cannot open folder {folder}: {data}")
    validity = conn.response("UIDVALIDITY")[1][-1]
    if validity is None:
        raise imaplib.IMAP4.error(f"server sent no UIDVALIDITY for {folder}")
    validity = int(validity)
    st = state.get(key)
    if not st or st["uidvalidity"] != validity:  # first run, or the server renumbered: rescan once
        st = state[key] = {"uidvalidity": validity, "last_uid": 0}
    _, data = conn.uid("SEARCH", None, f"UID {st['last_uid'] + 1}:*")
    warned = created = False
    for uid in sorted(u for u in map(int, data[0].split()) if u > st["last_uid"]):
        _, data = conn.uid("FETCH", str(uid), "(BODY.PEEK[])")
        raw = next((item[1] for item in data if isinstance(item, tuple)), None)
        if raw is None:  # gone between SEARCH and FETCH
            st["last_uid"] = uid
            continue
        try:
            r = inspect_email(raw)
            verdict, findings = r.verdict, r.findings
        except Exception as e:  # a mail we can't parse must not stop the loop; label it for a person to look at
            verdict, findings = "flag", [{"id": "error.scan", "severity": "medium", "technique": "scan_error",
                                          "location": None, "excerpt": repr(e)[:200], "decoded": None, "atr": []}]
        if verdict != "allow":
            if "X-GM-EXT-1" in caps:
                ok(conn.uid("STORE", str(uid), "+X-GM-LABELS", f"({LABEL})"), "label")
            else:
                ok(conn.uid("STORE", str(uid), "+FLAGS", f"(${LABEL})"), "label")
            if quarantine and verdict == "quarantine":
                if "MOVE" in caps:
                    if not created:
                        conn.create(quote(QUARANTINE))  # NO if it exists already; that's fine
                        created = True
                    ok(conn.uid("MOVE", str(uid), quote(QUARANTINE)), "move")
                elif not warned:
                    print("agentxray: server lacks MOVE; labelled only, nothing quarantined", file=sys.stderr)
                    warned = True
            headers = email.parser.BytesHeaderParser(policy=email.policy.default).parsebytes(raw)
            out({"Message-ID": str(headers.get("Message-ID", "")), "From": str(headers.get("From", "")),
                 "Subject": str(headers.get("Subject", "")), "verdict": verdict, "findings": findings})
        st["last_uid"] = uid


def ok(response, what):
    if response[0] != "OK":
        print(f"agentxray: {what} failed: {response[1]}", file=sys.stderr)


def load_state(path=STATE):
    try:
        return json.loads(path.read_text())
    except FileNotFoundError:
        return {}


def save_state(state, path=STATE):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1))
    tmp.replace(path)


def watch(host, user, password, *, folder="INBOX", quarantine=False, once=False, interval=60, out=print):
    key = f"{user}@{host}/{folder}"
    state = load_state()
    while True:
        try:
            with imaplib.IMAP4_SSL(host, timeout=60) as conn:
                try:
                    conn.login(user, password)
                except imaplib.IMAP4.error as e:  # retrying a bad password risks a lockout
                    raise SystemExit(f"agentxray: login failed: {e}")
                try:
                    run_pass(conn, folder, state, key, quarantine=quarantine, out=out)
                finally:
                    save_state(state)
        except (imaplib.IMAP4.error, OSError) as e:
            if once:
                raise
            print(f"agentxray: {e}; retrying in {interval}s", file=sys.stderr)
        if once:
            return
        time.sleep(interval)
