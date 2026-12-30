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

PROGRAM = b"MZ" + b"\0" * 58 + b"\x40\0\0\0" + b"PE\0\0" + b"\0" * 20  # a Windows program's headers, nothing else
LURE = "2027年最新稅務審查通告，請電腦查閱.zip"


def zipped(members, method=zipfile.ZIP_STORED, password_flag=False):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", method) as z:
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


# Found in review

def test_trailing_dots_and_spaces_dont_hide_the_type():
    """Windows drops them, so "invoice.pdf.exe . ." runs as an .exe."""
    assert inspect_file("invoice.pdf.exe . .").verdict == "quarantine"
    assert inspect_file("setup.exe.").verdict == "quarantine"


def test_attachment_names_given_to_check_email_are_checked():
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_email", "arguments": {
        "text": "請查收附件。", "attachments": [{"name": "invoice.pdf.exe", "text": ""}]}}}
    out = json.loads(handle(msg, {})["result"]["content"][0]["text"])
    assert out["verdict"] == "danger" and any("program" in line for line in out["advice"])
    assert check_email(text="附件", names=[LURE])["verdict"] == "caution"


def test_a_long_email_still_has_its_attachments_checked():
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "通知"
    msg.set_content("字" * 60_000)
    msg.add_attachment(PROGRAM, maintype="application", subtype="octet-stream", filename="通知.exe")
    out = check_email(raw=msg.as_bytes())
    assert out["verdict"] == "danger" and any("too long" in line or "more than" in line for line in out["advice"])


def test_advice_for_a_dangerous_attachment_doesnt_blame_the_ai():
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "通知"
    msg.set_content("請查收附件。")
    msg.add_attachment(zipped({"通告.exe": PROGRAM}), maintype="application", subtype="zip", filename=LURE)
    advice = " ".join(check_email(raw=msg.as_bytes())["advice"])
    assert "program" in advice and "manipulate" not in advice


def test_a_pipe_is_not_read(tmp_path):
    import os
    pipe = tmp_path / "pipe.zip"
    os.mkfifo(pipe)
    out, failed = call({"path": str(pipe)})
    assert failed and "regular file" in out["error"]
    out, failed = call({"path": str(tmp_path)})
    assert failed


@pytest.mark.parametrize("name, data", [
    ("names.txt", b"MZ is a postcode prefix\n" * 50),
    ("countries.csv", b"MZ,Mozambique\nMW,Malawi\n" * 50),
    ("Hello.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 64),
])
def test_ordinary_files_that_start_like_programs_stay_ok(name, data):
    assert inspect_file(name, data).verdict == "allow"


def test_driver_setup_info_is_not_a_program():
    assert inspect_file("driver.zip", zipped({"driver/usb.inf": b"[Version]", "driver/usb.sys": b"\0"})).verdict == "allow"


def test_a_program_under_another_name_inside_a_zip_is_danger():
    assert ids(inspect_file("files.zip", zipped({"invoice.pdf": PROGRAM})))["file.disguised"] == "high"
    assert inspect_file("files.zip", zipped({"README": PROGRAM})).verdict == "quarantine"


def test_a_zip_too_deep_or_too_big_to_list_is_caution_not_ok():
    deep = zipped({"payload.exe": PROGRAM})
    for _ in range(4):
        deep = zipped({"inner.zip": deep})
    assert inspect_file("outer.zip", deep).verdict in ("flag", "quarantine")
    assert "file.nested_archive" in ids(inspect_file("outer.zip", deep))


def test_a_zip_after_junk_bytes_is_listed():
    """7-Zip and WinRAR open a zip with other bytes in front of it."""
    assert inspect_file("files.zip", b"junk" * 100 + zipped({"setup.exe": PROGRAM})).verdict == "quarantine"


def test_a_zip_of_many_programs_names_a_few():
    r = inspect_file("files.zip", zipped({f"{i}.exe": PROGRAM for i in range(200)}))
    assert r.verdict == "quarantine" and len(r.findings) <= 3


def test_a_small_code_project_is_caution():
    r = inspect_file("site.zip", zipped({"p/index.js": b"x", "p/package.json": b"{}", "p/README.md": b"#"}))
    assert r.verdict == "flag"


def test_ok_file_advice_still_says_to_confirm():
    out, _ = call({"name": "photos.zip"})
    assert out["verdict"] == "ok" and any("confirm" in line for line in out["advice"])


def test_file_objects_and_memoryviews():
    data = zipped({"setup.exe": PROGRAM})
    assert inspect_file("a.zip", io.BytesIO(data)).verdict == inspect_file("a.zip", memoryview(data)).verdict == "quarantine"


def test_scan_command_checks_a_program_with_no_extension(tmp_path):
    from agentxray.cli import main
    path = tmp_path / "invoice"
    path.write_bytes(PROGRAM)
    assert main(["scan", str(path)]) == 2


def test_a_program_after_many_files_is_still_found():
    members = {f"f{i}.txt": b"" for i in range(10_050)} | {"z.exe": PROGRAM}
    assert inspect_file("a.zip", zipped(members)).verdict == "quarantine"


def test_big_decoy_archives_dont_use_up_the_budget():
    big = zipped({"filler.bin": b"\0" * (16 * 1024 * 1024)})
    members = {f"decoy{i}.zip": big for i in range(4)} | {"invoice.zip": zipped({"invoice.pdf.exe": PROGRAM})}
    assert inspect_file("files.zip", zipped(members, zipfile.ZIP_DEFLATED)).verdict == "quarantine"


def test_a_big_raw_email_still_has_its_attachments_checked():
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = "a@example.com", "b@example.com", "通知"
    msg.set_content("請查收附件。")
    msg.add_attachment(PROGRAM + b"\0" * (5 * 1024 * 1024), maintype="application", subtype="octet-stream",
                       filename="通知.exe")
    msg_ = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_email", "arguments": {
        "raw": msg.as_string()}}}
    assert json.loads(handle(msg_, {})["result"]["content"][0]["text"])["verdict"] == "danger"


def test_an_attachment_name_without_text_is_accepted():
    msg = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "check_email", "arguments": {
        "text": "附件", "attachments": [{"name": "setup.exe"}]}}}
    assert json.loads(handle(msg, {})["result"]["content"][0]["text"])["verdict"] == "danger"


@pytest.mark.parametrize("head", [b"\x7fELF" + b"\0" * 60, b"\xcf\xfa\xed\xfe" + b"\0" * 60])
def test_scan_command_checks_linux_and_mac_programs_with_no_extension(tmp_path, head):
    from agentxray.cli import main
    path = tmp_path / "invoice"
    path.write_bytes(head)
    assert main(["scan", str(path)]) == 2
