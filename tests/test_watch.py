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
        self.server_lines = []  # what the server sends while idling
        self.tagged_commands = {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        pass

    def login(self, user, password):
        self._log("LOGIN", user, "***")

    def _new_tag(self):
        self.tagged_commands[b"A1"] = None
        return b"A1"

    def send(self, data):
        self._log("SEND", data.decode().strip())
        if data.startswith(b"A1 IDLE"):
            self.server_lines += [b"+ idling\r\n"]
        if data == b"DONE\r\n":
            self.server_lines += [b"A1 OK IDLE terminated\r\n"]

    def readline(self):
        return self.server_lines.pop(0) if self.server_lines else b""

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


def test_w7_idle_wakes_on_new_mail():
    conn = FakeIMAP([], caps=("IMAP4REV1", "IDLE"))
    orig = conn.send

    def send(data):
        orig(data)
        if data.endswith(b"IDLE\r\n"):
            conn.server_lines.insert(1, b"* 3 EXISTS\r\n")

    conn.send = send
    assert watch.idle(conn, 60, wait=lambda t: True) is True
    assert [x for x in conn.sent if x.startswith("SEND")] == ["SEND A1 IDLE", "SEND DONE"]
    assert conn.server_lines == [] and conn.tagged_commands == {}


def test_w8_idle_timeout_ends_with_done():
    conn = FakeIMAP([], caps=("IMAP4REV1", "IDLE"))
    assert watch.idle(conn, 0.01, wait=lambda t: False) is False
    assert conn.sent[-1] == "SEND DONE" and conn.server_lines == []


class Stop(Exception):
    pass


@pytest.mark.parametrize("caps,expect", [(("IMAP4REV1", "IDLE"), "idle"), (("IMAP4REV1",), "sleep")])
def test_w9_idle_or_poll(mails, monkeypatch, tmp_path, caps, expect):
    conn, calls = FakeIMAP(mails, caps=caps), []

    def stop(name):
        def f(*a, **k):
            calls.append(name)
            raise Stop
        return f

    monkeypatch.setattr(watch, "STATE", tmp_path / "state.json")
    monkeypatch.setattr(watch, "idle", stop("idle"))
    monkeypatch.setattr(watch.time, "sleep", stop("sleep"))
    with pytest.raises(Stop):
        watch.watch("h", "u", "p", out=lambda r: None, connect=lambda: conn)
    assert calls == [expect] and conn.fetched == [1, 2]
    assert not [x for x in conn.sent if any(f in x.upper() for f in FORBIDDEN)]
