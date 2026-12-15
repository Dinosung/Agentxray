"""IMAP loop: scan new mail, label it, optionally move it to quarantine; wait with IDLE where offered.

Only CAPABILITY, SELECT, CREATE, IDLE/DONE, UID SEARCH/FETCH (BODY.PEEK)/STORE/MOVE are sent.
Never \\Deleted, EXPUNGE or APPEND.
"""

import email.parser
import email.policy
import imaplib
import json
import select
import sys
import time
from pathlib import Path

from agentxray.mail import inspect_email

LABEL = "Agentxray"
QUARANTINE = "Agentxray Quarantine"
STATE = Path.home() / ".agentxray" / "state.json"
IDLE_MAX = 25 * 60  # servers drop IDLE after about 29 minutes (RFC 2177)


def quote(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def capabilities(conn):
    _, data = conn.capability()  # ask after login: Gmail and Dovecot list MOVE and IDLE only then
    return set(data[0].decode().upper().split())


def run_pass(conn, folder, state, key, *, quarantine=False, out=print):
    """Scan mail in folder newer than the last seen UID. state[key] holds uidvalidity and last_uid."""
    caps = capabilities(conn)
    typ, data = conn.select(quote(folder))
    if typ != "OK":
        raise imaplib.IMAP4.error(f"cannot open folder {folder}: {data}")
    conn.response("EXISTS")  # the count SELECT reports is not news; idle() looks for later ones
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


def idle(conn, timeout, wait=None, readline=None):
    """RFC 2177 IDLE on the selected folder: True if the server reports new mail, False on timeout,
    None if it refuses IDLE.

    Lines are read straight from the socket rather than through imaplib's buffered reader, so select()
    sees everything that hasn't been read yet.
    """
    if conn.untagged_responses.pop("EXISTS", None):  # arrived during the last pass
        return True
    if wait is None:
        pending = getattr(conn.sock, "pending", lambda: 0)  # bytes SSL has already decrypted
        wait = lambda t: pending() or select.select([conn.sock], [], [], t)[0]  # noqa: E731
    readline = readline or (lambda: raw_line(conn.sock))
    tag = conn._new_tag()
    conn.tagged_commands.pop(tag, None)  # we read the reply ourselves
    conn.send(tag + b" IDLE\r\n")
    new, deadline = False, time.monotonic() + timeout
    try:
        while not (line := readline()).startswith(b"+"):  # untagged data may come first
            if line.startswith(tag + b" "):
                return None
            new = new or untagged(line, conn)
        while not new and (left := deadline - time.monotonic()) > 0 and wait(left):
            new = untagged(readline(), conn)
    except BaseException:  # Ctrl-C or a dropped line: leave IDLE so LOGOUT isn't stuck behind it
        try:
            conn.send(b"DONE\r\n")
        except OSError:
            pass
        raise
    conn.send(b"DONE\r\n")
    while not (line := readline()).startswith(tag + b" "):
        new = untagged(line, conn) or new
    return new


def untagged(line, conn):
    """True for "* n EXISTS"; raises on a closed connection or BYE."""
    words = line.upper().split()
    if not line or words[:2] == [b"*", b"BYE"]:
        raise imaplib.IMAP4.abort("server closed the connection during IDLE")
    return words[2:3] == [b"EXISTS"]


def raw_line(sock):
    line = b""
    while not line.endswith(b"\n") and (c := sock.recv(1)):
        line += c
    return line


def load_state(path=None):
    try:
        return json.loads((path or STATE).read_text())
    except FileNotFoundError:
        return {}


def save_state(state, path=None):
    path = path or STATE
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1))
    tmp.replace(path)


def watch(host, user, password, *, folder="INBOX", quarantine=False, once=False, interval=60, poll=False,
          out=print, connect=None):
    """Scan, then wait for new mail with IDLE (or every interval seconds without it), on one connection."""
    connect = connect or (lambda: imaplib.IMAP4_SSL(host, timeout=60))
    key = f"{user}@{host}/{folder}"
    state = load_state()
    while True:
        try:
            with connect() as conn:
                try:
                    conn.login(user, password)
                except imaplib.IMAP4.error as e:  # retrying a bad password risks a lockout
                    raise SystemExit(f"agentxray: login failed: {e}")
                use_idle = not poll and "IDLE" in capabilities(conn)
                while True:
                    try:
                        run_pass(conn, folder, state, key, quarantine=quarantine, out=out)
                    finally:
                        save_state(state)
                    if once:
                        return
                    if use_idle:
                        # Capped as a safety net. None: the server refused IDLE, so poll from now on.
                        use_idle = idle(conn, min(interval, IDLE_MAX)) is not None
                    else:
                        time.sleep(interval)
        except (imaplib.IMAP4.error, OSError) as e:
            if once:
                raise
            print(f"agentxray: {e}; reconnecting in {interval}s", file=sys.stderr)
            time.sleep(interval)
