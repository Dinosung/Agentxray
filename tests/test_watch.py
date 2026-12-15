# Mailbox cases W1 to W6 against a fake IMAP connection. No network.
from pathlib import Path

import pytest

import imaplib

from agentxray import watch
from agentxray.watch import QUARANTINE, run_pass

FIX = Path(__file__).parent / "fixtures"
FORBIDDEN = ("\\DELETED", "EXPUNGE", "APPEND")


class FakeIMAP:
    """Just enough of imaplib.IMAP4 for run_pass; records every command."""

    def __init__(self, mails, caps=("IMAP4REV1", "MOVE"), uidvalidity=1):
        self.folders = {"INBOX": dict(enumerate(mails, start=1)), QUARANTINE: {}}
        self.capabilities = caps
        self.uidvalidity = uidvalidity
        self.flags = {}
        self.sent = []
        self.fetched = []
        self.selected = None

    def _log(self, *args):
        self.sent.append(" ".join(str(a) for a in args))

    def capability(self):
        self._log("CAPABILITY")
        return "OK", [" ".join(self.capabilities).encode()]

    def select(self, folder):
        self._log("SELECT", folder)
        if folder.strip('"') not in self.folders:
            return "NO", [b"no such folder"]
        self.selected = folder.strip('"')
        return "OK", [str(len(self.folders[self.selected])).encode()]

    def response(self, code):
        return code, [str(self.uidvalidity).encode()]

    def create(self, folder):
        self._log("CREATE", folder)
        return "NO", [b"exists"]

    def uid(self, cmd, *args):
        self._log("UID", cmd, *args)
        box = self.folders[self.selected]
        cmd = cmd.upper()
        if cmd == "SEARCH":
            lo = int(args[-1].split()[1].split(":")[0])
            hits = [u for u in box if u >= lo] or ([max(box)] if box else [])
            return "OK", [" ".join(map(str, hits)).encode()]
        u = int(args[0])
        if cmd == "FETCH":
            self.fetched.append(u)
            if box[u] is None:  # expunged by someone else after SEARCH
                return "OK", [None]
            return "OK", [(f"1 (UID {u} BODY[] {{1}}".encode(), box[u]), b")"]
        if cmd == "STORE":
            self.flags.setdefault(u, []).append(args[2])
            return "OK", [b""]
        if cmd == "MOVE":
            self.folders[args[1].strip('"')][u] = box.pop(u)
            return "OK", [b""]
        raise AssertionError(cmd)


@pytest.fixture
def mails():
    return [(FIX / "G9.eml").read_bytes(), (FIX / "G10.eml").read_bytes()]


def go(conn, state, **kw):
    lines = []
    run_pass(conn, "INBOX", state, "acct", out=lines.append, **kw)
    return lines


def test_w1_label(mails):
    conn = FakeIMAP(mails)
    lines = go(conn, {})
    assert conn.flags == {1: ["($Agentxray)"]}
    assert len(lines) == 1 and lines[0]["Message-ID"] == "<g9@vendor.example>"


def test_w1_gmail_label(mails):
    conn = FakeIMAP(mails, caps=("IMAP4REV1", "MOVE", "X-GM-EXT-1"))
    go(conn, {})
    assert conn.flags == {1: ["(Agentxray)"]}
    assert any("+X-GM-LABELS" in s for s in conn.sent)


def test_w2_quarantine(mails):
    conn = FakeIMAP(mails)
    go(conn, {}, quarantine=True)
    assert list(conn.folders[QUARANTINE]) == [1]
    assert list(conn.folders["INBOX"]) == [2]
    assert conn.flags[1] == ["($Agentxray)"]  # labelled before the move


def test_w3_no_refetch(mails):
    conn, state = FakeIMAP(mails), {}
    go(conn, state)
    conn.fetched.clear()
    go(conn, state)
    assert conn.fetched == []


def test_w4_uidvalidity_change(mails):
    conn, state = FakeIMAP(mails), {}
    go(conn, state)
    conn.uidvalidity = 2
    conn.fetched.clear()
    go(conn, state)
    assert conn.fetched == [1, 2]
    conn.fetched.clear()
    go(conn, state)
    assert conn.fetched == []


def test_w5_no_move(mails, capsys):
    conn = FakeIMAP(mails, caps=("IMAP4REV1",))
    go(conn, {}, quarantine=True)
    assert list(conn.folders["INBOX"]) == [1, 2]
    assert conn.flags == {1: ["($Agentxray)"]}
    assert len([l for l in capsys.readouterr().err.splitlines() if "MOVE" in l]) == 1


@pytest.mark.parametrize("caps", [("IMAP4REV1",), ("IMAP4REV1", "MOVE"), ("IMAP4REV1", "MOVE", "X-GM-EXT-1")])
def test_w6_never_destructive(mails, caps):
    conn, state = FakeIMAP(mails, caps=caps), {}
    for _ in range(2):
        go(conn, state, quarantine=True)
    conn.uidvalidity = 9
    go(conn, state, quarantine=True)
    assert not [s for s in conn.sent if any(x in s.upper() for x in FORBIDDEN)]


def test_unscannable_mail_is_labelled_and_loop_continues(mails, monkeypatch):
    real = watch.inspect_email

    def boom(raw):
        if b"g9@" in raw:
            raise RecursionError("too deep")
        return real(raw)

    monkeypatch.setattr(watch, "inspect_email", boom)
    conn, state = FakeIMAP(mails + [mails[0].replace(b"g9@", b"g9b@")]), {}
    lines = go(conn, state)
    assert state["acct"]["last_uid"] == 3
    assert conn.flags == {1: ["($Agentxray)"], 3: ["($Agentxray)"]}
    assert lines[0]["findings"][0]["id"] == "error.scan"


def test_vanished_mail_is_skipped(mails):
    conn, state = FakeIMAP([None] + mails), {}
    go(conn, state)
    assert state["acct"]["last_uid"] == 3 and conn.flags == {2: ["($Agentxray)"]}


def test_missing_folder_raises_imap_error(mails):
    with pytest.raises(imaplib.IMAP4.error):
        run_pass(FakeIMAP(mails), "Nope", {}, "acct", out=print)
