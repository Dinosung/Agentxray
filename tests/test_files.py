"""Files: what opening one would do, read from its name and bytes, never by opening or extracting it.

The zips here are built in memory. Their programs are a few placeholder bytes behind a Windows program header:
nothing runs."""

import io
import json
import zipfile
from email.message import EmailMessage

import pytest

from agentxray import inspect_email, inspect_file
from agentxray.server import check_email, handle

PROGRAM = b"MZ" + b"\0" * 62  # the start of a Windows program, and nothing else
LURE = "2027年最新稅務審查通告，請電腦查閱.zip"


def zipped(members, password_flag=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in members.items():
            z.writestr(name, data)
    data = bytearray(buf.getvalue())
    if password_flag:  # mark every entry the way a password-protected zip does (zipfile won't write the bit itself)
        for sig, at in ((b"PK\x03\x04", 6), (b"PK\x01\x02", 8)):
            i = data.find(sig)
            while i != -1:
                data[i + at] |= 0x1
                i = data.find(sig, i + 4)
    return bytes(data)


def ids(r):
    return {f["id"]: f["severity"] for f in r.findings}


# A program, or a program dressed as something else

@pytest.mark.parametrize("name", ["setup.exe", "稅務通知.scr", "invoice.lnk", "photo.js", "update.HTA", "run.bat",
                                  "report.vbs", "tool.msi", "macro.ps1"])
def test_a_program_is_danger(name):
    r = inspect_file(name)
    assert r.verdict == "quarantine" and ids(r) == {"file.runs_code": "high"}


@pytest.mark.parametrize("name", ["invoice.pdf.exe", "相片.jpg.scr", "statement.docx      .exe",
                                  "invoice\u202efdp.exe", "收據\u202egpj.scr"])
def test_a_program_dressed_as_a_document_is_danger(name):
    assert ids(inspect_file(name)).get("file.disguised") == "high"


def test_a_program_whose_name_says_pdf_is_danger():
    r = inspect_file("稅單.pdf", PROGRAM)
    assert r.verdict == "quarantine" and ids(r) == {"file.disguised": "high"}


# Archives: listed, never extracted

def test_the_lure_zip_with_a_program_inside_is_danger():
    r = inspect_file(LURE, zipped({"稅務審查通告.exe": PROGRAM}))
    assert r.verdict == "quarantine"
    assert ids(r)["file.archive_runs_code"] == "high" and ids(r)["file.open_on_computer"] == "medium"
    assert any("稅務審查通告.exe" in f["excerpt"] for f in r.findings)


def test_the_lure_zip_by_name_alone_is_caution():
    """A chat app may show only the name: a zip that asks to be opened on a computer is already a warning."""
    r = inspect_file(LURE)
    assert r.verdict == "flag" and ids(r) == {"file.open_on_computer": "medium"}


@pytest.mark.parametrize("member", ["docs/通知.lnk", "a/b/c/readme.txt.exe", "請電腦查閱\u202efdp.scr"])
def test_a_program_anywhere_in_an_archive_is_danger(member):
    assert inspect_file("files.zip", zipped({"readme.txt": b"hello", member: PROGRAM})).verdict == "quarantine"


def test_a_script_in_a_small_archive_is_danger_and_in_a_code_project_caution():
    assert inspect_file("通知.zip", zipped({"通知.js": b"x", "readme.txt": b"y"})).verdict == "quarantine"
    project = {f"src/{n}.js": b"x" for n in ("app", "util", "api", "ui", "db")} | {"package.json": b"{}", "README.md": b"#"}
    r = inspect_file("site.zip", zipped(project))
    assert r.verdict == "flag" and set(ids(r)) == {"file.archive_scripts"}
    assert inspect_file("site.zip", zipped(project | {"setup.exe": PROGRAM})).verdict == "quarantine"


def test_a_program_in_a_zip_in_a_zip_is_danger():
    inner = zipped({"payload.exe": PROGRAM})
    r = inspect_file("outer.zip", zipped({"inner.zip": inner}))
    assert ids(r)["file.archive_runs_code"] == "high"


def test_a_password_protected_archive_is_caution():
    r = inspect_file("statement.zip", zipped({"statement.pdf": b"%PDF-1.4"}, password_flag=True))
    assert r.verdict == "flag" and ids(r) == {"file.encrypted_archive": "medium"}


@pytest.mark.parametrize("member", ["inside.rar", "inside.7z", "disk.iso"])
def test_an_archive_inside_that_cannot_be_listed_is_caution(member):
    r = inspect_file("files.zip", zipped({member: b"\0" * 16}))
    assert r.verdict == "flag"


@pytest.mark.parametrize("name", ["Liberalism in America.url", "report.iqy"])
def test_a_shortcut_file_is_caution(name):
    assert ids(inspect_file(name)) == {"file.shortcut": "medium"}


def test_office_macros_are_caution():
    assert ids(inspect_file("budget.xlsm"))["file.macros"] == "medium"
    doc = zipped({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w/>", "word/vbaProject.bin": b"\0"})
    assert ids(inspect_file("letter.docx", doc)) == {"file.macros": "medium"}


def test_a_padded_member_is_caution():
    """A program inflated past what virus scanners will read compresses to almost nothing."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("readme.txt", b"\0" * (120 * 1024 * 1024))
    assert ids(inspect_file("files.zip", buf.getvalue())) == {"file.padded": "medium"}


# Ordinary files stay ok

@pytest.mark.parametrize("name, data", [
    ("2027年度稅務說明.pdf", b"%PDF-1.7\n"),
    ("photos.zip", zipped({"IMG_0001.jpg": b"\xff\xd8\xff", "IMG_0002.jpg": b"\xff\xd8\xff"})),
    ("report.docx", zipped({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w/>"})),
    ("slides.pptx", None),
    ("v1.2.3.tar", None),
    ("meeting notes 12.30.txt", b"notes"),
    ("請用電腦開啟會議簡報.pdf", b"%PDF-1.7\n"),  # "open on a computer", but a document, not something that runs
    ("source.zip", zipped({"app/main.py": b"print(1)", "app/README.md": b"# app"})),
])
def test_ordinary_files_stay_ok(name, data):
    r = inspect_file(name, data)
    assert r.verdict == "allow", r.findings


def test_a_broken_zip_is_not_an_error():
    assert inspect_file("broken.zip", b"PK\x03\x04 not really a zip").verdict == "allow"


# Where files arrive: email attachments, the tool, the command line

def test_an_email_attachment_is_checked_as_a_file():
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "稅務審查通告"
    msg.set_content("請查收附件。")
    msg.add_attachment(zipped({"通告.exe": PROGRAM}), maintype="application", subtype="zip", filename=LURE)
    r = inspect_email(msg.as_bytes())
    assert r.verdict == "quarantine" and "file.archive_runs_code" in ids(r)
    out = check_email(raw=msg.as_bytes())
    assert out["verdict"] == "danger"
    assert any("program" in line for line in out["advice"])


def call(args, env=None):
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_file", "arguments": args}}
    res = handle(msg, env or {})["result"]
    return json.loads(res["content"][0]["text"]), res["isError"]


def test_check_file_by_path(tmp_path):
    path = tmp_path / "download.zip"
    path.write_bytes(zipped({"invoice.pdf.exe": PROGRAM}))
    out, failed = call({"path": str(path), "name": LURE})
    assert not failed and out["verdict"] == "danger"
    assert any("program" in line for line in out["advice"])


def test_check_file_by_name_only():
    out, failed = call({"name": LURE})
    assert not failed and out["verdict"] == "caution"


def test_check_file_needs_a_name_or_a_path():
    out, failed = call({})
    assert failed and "path" in out["error"]


def test_check_file_reads_no_server_files_over_http(tmp_path):
    path = tmp_path / "x.zip"
    path.write_bytes(zipped({"a.exe": PROGRAM}))
    out, failed = call({"path": str(path)}, {"AGENTXRAY_REMOTE": "1"})
    assert failed and "name" in out["error"]


def test_scan_command_checks_a_file(tmp_path, capsys):
    from agentxray.cli import main
    path = tmp_path / "通告.zip"
    path.write_bytes(zipped({"通告.exe": PROGRAM}))
    assert main(["scan", str(path)]) == 2
    assert "file.archive_runs_code" in capsys.readouterr().out
