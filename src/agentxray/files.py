"""Files: what opening one would do, read from its name and first bytes, never by opening or extracting it.

Scams send a program dressed as a document ("invoice.pdf.exe"), or a zip holding one, often with a name that sends
the reader to a computer, where the program can run ("2027年稅務審查通告，請電腦查閱.zip"). Zip archives are listed
from their directory, never extracted; zips inside them are listed too, a few levels deep.
"""

import io
import re
import unicodedata
import zipfile

from agentxray.scan import escape, finding, result

# Opening these runs code on Windows or a Mac, or hands it to something that does
RUNS = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "lnk", "msi", "msp",
        "msix", "appx", "ps1", "psm1", "jar", "cpl", "reg", "inf", "chm", "msc", "gadget", "application", "appref-ms",
        "xll", "sct", "app", "command", "pkg", "apk"}
SCRIPTS = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "bat", "cmd", "ps1", "psm1", "sct"}  # also found in code projects
FEW = 5  # files in an archive: a scam sends a script alone or with a decoy; a code project has many
LINKS = {"url", "iqy", "slk", "scf", "website"}  # shortcuts that open a link, or a program the link points to
UNREAD = {"rar", "7z", "iso", "img", "vhd", "vhdx", "dmg", "cab", "arj", "ace", "lzh", "gz", "tgz", "xz", "bz2"}
MACROS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm"}
ZIPS = {"zip", "docx", "xlsx", "pptx", "jar", "apk"}
SHOWN = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "heic",
         "mp3", "mp4", "mov", "zip", "htm", "html", "odt"}  # what a disguised program claims to be
PROGRAM = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe")  # Windows, Linux, Mac
BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")  # "invoice\u202efdp.exe" shows as "invoiceexe.pdf"
PADDING = re.compile(r"(?:\s{3,}|[._-]{4,})\.\w+$")  # "statement.docx      .exe": the real type is pushed out of view
ON_COMPUTER = re.compile(r"(?:電腦|电脑)\s*(?:版|上)?\s*(?:查閱|查阅|開啟|开启|打開|打开|觀看|观看|閱讀|阅读|下載|下载|執行|执行|安裝|安装)"
                         r"|(?:用|以|使用|在)\s*(?:電腦|电脑)|パソコンで|컴퓨터(?:에서|로)|\bPC\s*(?:で|版|에서)"
                         r"|\b(?:open|view|read|run)\b[^.\n]{0,24}\b(?:on|from|with|using) (?:a |an |your )?"
                         r"(?:pc|computer|desktop|laptop|windows)\b", re.I)
DEPTH = 3  # zips inside zips
NESTED = 20 * 1024 * 1024  # bytes of a zip inside a zip read to list it
MEMBERS = 10_000  # entries listed per archive
PADDED = 100 * 1024 * 1024  # a member this big that compresses 100 to 1: a program inflated past what scanners read


def inspect_file(name, data=None):
    """Findings for a file named name. data: its bytes or a binary file object, or None if only the name is known."""
    findings, part = [], f"file: {escape(name or '')[:100]}"
    source = io.BytesIO(data) if isinstance(data, (bytes, bytearray)) else data
    runs = look(name or "", source, part, findings, 0, FEW)
    if runs and ON_COMPUTER.search(unicodedata.normalize("NFKC", name or "")):
        findings.append(found("open_on_computer", "medium", part, name))
    return result("", findings)


def look(name, source, part, findings, depth, siblings):
    """Add findings for one file or archive member; True if it is something that runs code or holds such things."""
    base = unicodedata.normalize("NFKC", name).replace("\\", "/").rsplit("/", 1)[-1].strip()
    kinds = [k for k in base.lower().split(".")[1:] if k]
    kind = kinds[-1].strip() if kinds else ""
    inside = depth > 0
    risky = False
    if kind in RUNS:
        risky = True
        disguised = BIDI.search(base) or PADDING.search(base) or (len(kinds) > 1 and kinds[-2].strip() in SHOWN)
        tech = "disguised" if disguised else "archive_runs_code" if inside else "runs_code"
        project = inside and kind in SCRIPTS and siblings > FEW and not disguised
        findings.append(found("archive_scripts" if project else tech, "medium" if project else "high", part, name))
    elif BIDI.search(base):
        risky = True
        findings.append(found("disguised", "high", part, name))
    elif kind in LINKS:
        risky = True
        findings.append(found("shortcut", "medium", part, name))
    elif kind in MACROS:
        findings.append(found("macros", "medium", part, name))
    elif kind in UNREAD:
        risky = True
        if inside:
            findings.append(found("nested_archive", "medium", part, name))
    head = peek(source)
    if head.startswith(PROGRAM) and kind not in RUNS | {"dll", "sys", "so", "dylib", "bin", "o"}:
        risky = True
        findings.append(found("disguised", "high", part, f"{name} (a program inside)"))
    if head.startswith(b"PK") or (source is None and kind == "zip"):
        risky = True
        if source is not None:
            listing(source, part, findings, depth)
    return risky


def peek(source):
    if source is None:
        return b""
    try:
        source.seek(0)
        head = source.read(8)
        source.seek(0)
        return head
    except (OSError, ValueError):
        return b""


def listing(source, part, findings, depth):
    try:
        with zipfile.ZipFile(source) as z:
            infos = z.infolist()[:MEMBERS]
            files = sum(not i.is_dir() for i in infos)
            for info in infos:
                member = f"{part} > {escape(info.filename)[:100]}"
                if info.flag_bits & 0x1 and not any(f["technique"] == "encrypted_archive" for f in findings):
                    findings.append(found("encrypted_archive", "medium", part, info.filename))
                if info.file_size > PADDED and info.file_size > 100 * max(info.compress_size, 1):
                    findings.append(found("padded", "medium", member, info.filename))
                if info.filename.rsplit("/", 1)[-1].lower() == "vbaproject.bin":
                    findings.append(found("macros", "medium", member, info.filename))
                inner = None
                kind = info.filename.lower().rsplit(".", 1)[-1]
                if (kind in ZIPS and depth + 1 < DEPTH and not info.flag_bits & 0x1 and info.file_size <= NESTED
                        and not info.is_dir()):
                    inner = io.BytesIO(z.read(info))
                look(info.filename, inner, member, findings, depth + 1, files)
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError, EOFError,
            ValueError, KeyError):
        pass  # not a zip a person could open either


def found(technique, severity, part, text):
    return finding("file", technique, severity, {"part": part, "selector": "", "start": 0, "end": 0}, text, [])
