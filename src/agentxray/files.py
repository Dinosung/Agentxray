"""Files: what opening one would do, read from its name and first bytes, never by opening or extracting it.

Scams send a program dressed as a document ("invoice.pdf.exe"), or a zip holding one, often with a name that sends
the reader to a computer, where the program can run ("2027年稅務審查通告，請電腦查閱.zip"). Zip archives are listed
from their directory, never extracted to disk, and so are disk images (.iso), which Windows opens like a folder; the
first bytes of each member, and zips inside zips, are read in memory within a budget. Of a .rar or .7z only the headers
are read, for the names. Web pages are read for a fake sign-in page, PDFs for what they do when opened, Office files for
macros and for a template fetched from elsewhere.
"""

import bisect
import io
import itertools
import lzma
import re
import struct
import unicodedata
import zipfile
import zlib
from functools import partial
from typing import NamedTuple
from urllib.parse import unquote

import lxml.html
from lxml import etree

from agentxray import binary
from agentxray.links import host
from agentxray.scan import document, escape, finding, result

# Opening these runs code on Windows or a Mac, or hands it to something that does
RUNS = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "wsh", "hta", "lnk", "msi", "msp",
        "msix", "appx", "ps1", "psm1", "jar", "cpl", "reg", "chm", "msc", "gadget", "application", "appref-ms", "xll",
        "sct", "app", "command", "pkg", "apk"}
SCRIPTS = {"js", "jse", "vbs", "vbe", "wsf", "wsh", "bat", "cmd", "ps1", "psm1", "sct"}  # also found in code projects
FEW = 5  # files in an archive: a scam sends a script alone or with a decoy; a code project has many
MANIFESTS = {"package.json", "setup.py", "pyproject.toml", "requirements.txt", "makefile", ".gitignore", "pom.xml",
             "build.gradle", "cargo.toml", "go.mod", "composer.json", "gemfile", "tsconfig.json"}
LINKS = {"url", "iqy", "slk", "scf", "website"}  # shortcuts that open a link, or a program the link points to
UNREAD = {"rar", "7z", "iso", "img", "vhd", "vhdx", "dmg", "cab", "arj", "ace", "lzh", "gz", "tgz", "xz", "bz2"}
MACROS = {"docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "ppsm", "sldm"}
PAGES = {"htm", "html", "shtml", "xhtml", "svg"}  # opened by the browser, from the disk, where no link checker looks
IMAGES = {"iso", "img"}  # of these, the ones with an ISO 9660 directory are listed
RAR = b"Rar!\x1a\x07\x01\0"  # RAR 5 and later; an older one can't be listed
SEVENZIP = b"7z\xbc\xaf\x27\x1c"
LZMA, LZMA2, AES = b"\3\1\1", b"!", b"\6\xf1\7\1"  # methods of a 7z
HEADERS = 4 * 1024 * 1024  # bytes of .rar and .7z headers read and unpacked per file checked
ZIPS = {"zip", "docx", "xlsx", "pptx", "jar", "apk"}
BINARY = RUNS | {"dll", "sys", "so", "dylib", "bin", "o", "node", "pyd", "efi", "drv", "ocx", "jnilib", "bundle"}  # programs by name already
SHOWN = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg", "png", "gif", "heic",
         "mp3", "mp4", "mov", "zip", "htm", "html", "odt"}  # what a disguised program claims to be
BIDI = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")  # "invoice\u202efdp.exe" shows as "invoiceexe.pdf"
PADDING = re.compile(r"(?:\s{3,}|[._-]{4,})\.\w+$")  # "statement.docx      .exe": the real type is pushed out of view
ON_COMPUTER = re.compile(r"(?:電腦|电脑)\s*(?:版|上)?\s*(?:查閱|查阅|開啟|开启|打開|打开|觀看|观看|閱讀|阅读|下載|下载|執行|执行|安裝|安装)"
                         r"|(?:用|以|使用|在)\s*(?:電腦|电脑)|パソコンで|컴퓨터(?:에서|로)|\bPC\s*(?:で|版|에서)"
                         r"|\b(?:open|view|read|run)\b[^.\n]{0,24}\b(?:on|from|with|using) (?:a |an |your )?"
                         r"(?:pc|computer|desktop|laptop|windows)\b", re.I)
# In a file opened from the disk, every address with a scheme or a host is another site
AWAY = re.compile(r"(?:https?:|mailto:|[\\/]{2})", re.I)
QUOTED = r"""["'`]((?:https?:)?(?:\\?/){2}(?!www\.w3\.org)[^"'`\s]+|aHR0c[\w+/=]*)"""  # an address, or base64 of one
ADDRESS = re.compile(QUOTED.replace("(?:https?:)?", "https?:"), re.I)
SENDS = re.compile(r"\bfetch\s*\(|XMLHttpRequest|sendBeacon|\.submit\s*\(\s*\)|\$\.(?:ajax|post)\s*\(|\baxios\b")
UNPACKS = re.compile(r"(?:\bdocument\s*\.\s*write(?:ln)?|\beval)\s*\(\s*(?:(?:window|self)\s*\.\s*|(?:decodeURIComponent|escape|"
                     r"unescape)\s*\(\s*)*atob\s*\("
                     r"|\bunescape\s*\(\s*([\"'`])(?:(?!\1)[\s\S]){400}")  # a shorter one adds a script tag or a mail address
LEAVES = re.compile(r"(?<![\w$.])(?:(?:window|document|self|top|parent)\s*\.\s*)?location\s*(?:(?:\.\s*href\s*)?=|"
                    r"\.\s*(?:replace|assign)\s*\()\s*(?:(?:window\s*\.\s*)?atob\s*\(\s*)?" + QUOTED)
REFRESH = re.compile(r"\s*(\d*)[\d.]*[\s;,]*(?:url\s*=)?[\s\"']*(.*)", re.I | re.S)
SOON = 10  # seconds before a page that leaves for another site has done so at once
SPARSE = 1000  # characters a page shows: one with more, whose script can leave, is a saved page
PAGE = 2 * 1024 * 1024  # bytes of a page that are read
PAGES_BUDGET = 8 * 1024 * 1024  # bytes of pages read per file checked, apart from BUDGET: they can't use it up
PDF_BUDGET = 20 * 1024 * 1024  # bytes of PDFs read and unpacked per file checked, apart from BUDGET for the same reason
PDF_OBJECTS = 200_000  # objects read per PDF: one of this many has only small ones, or is made to keep a reader busy
PDF_OBJECT = re.compile(rb"(?<!\d)(\d{1,10})[\0\s]+\d{1,5}[\0\s]+obj")
PDF_STREAM = re.compile(rb">>[\0\s]*stream(?:\r?\n)?")
PDF_ASIDE = re.compile(rb"%[^\r\n]*|\([^()]*\)|\(")
PDF_PARENS = re.compile(rb"\([^()]*\)|\(+|\)+")
PDF_HINT = re.compile(rb"#|/(?:Launch|J|E[Fm]|Op|AA)")  # of one of PDF_NAMES
PDF_END = rb"(?![^\0\s/<>\[\](){}%])"  # of a name
PDF_NAMES = re.compile(rb"/(Launch|JavaScript|JS|EF|EmbeddedFile|OpenAction|AA)" + PDF_END)
PDF_LEAVES = re.compile(rb"/(?:URI|SubmitForm)" + PDF_END)
PDF_REF = re.compile(rb"(?<!\d)(\d{1,10})[\0\s]+\d{1,5}[\0\s]+R" + PDF_END)
PDF_AUTO = re.compile(rb"/(OpenAction|AA)[\0\s]*(?:(?=<<)|(\d{1,10}[\0\s]+\d{1,5}[\0\s]+R))")
PDF_DICT = re.compile(rb"<<|>>")
PDF_THEN = re.compile(rb"/(?:S|Next)[\0\s]*(\[[^\]]*|\d{1,10}[\0\s]+\d{1,5}[\0\s]+R)")
PDF_TEXT = re.compile(rb"/(?:URI|UF|F)[\0\s]*(?:\(((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\)){0,4096})\)|<([\0\s\da-fA-F]{1,4096})>"
                      rb"|(\d{1,10})[\0\s]+\d{1,5}[\0\s]+R)", re.S)  # a file's name or an address: here, in hex or elsewhere
OLE = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"  # the start of a .doc, .xls or .ppt, and of some other files
OLE_BUDGET = 64 * 1024 * 1024  # bytes of these read per file checked, apart from BUDGET for the same reason
OLE_MACROS = re.compile(rb"(?i:_\0V\0B\0A\0_\0P\0R\0O\0J\0E\0C\0T\0)\0\0.{38}\x1a\0[\x01\x02]"  # an entry of its directory, in use
                        rb"|\x1f\0\xff\x03\x14\0\0\0\x02\0\0\x04\x0c\0\0\0.{4}(?!\0{4})", re.S)  # PowerPoint's note that it has some
RELS = 4 * 1024 * 1024  # bytes read of a list of what a part of an Office file refers to
FETCHED = ("/attachedtemplate", "/oleobject", "/frame")  # what Office gets by itself when the document is opened
# An address on another computer. One of this computer has a drive, no host, or three slashes: file:///Users/kim/a.dotm
REMOTE = re.compile(r"\s*(?:mhtml:\s*)*(?:(https?|ftp):[\\/]*|(?:file:)?(?:[\\/]{4,}|[\\/]{2})(?:[?.][\\/]UNC[\\/])?)"
                    r"(?!localhost(?:[:\\/]|$)|[?.][\\/]|[a-z][:|])([^\\/?#!]+)", re.I)
DAV = re.compile(r"[^\\/]*(?:@(?:ssl|\d+)(?![^\\/])|[\\/]+DavWWWRoot(?![^\\/]))", re.I)  # a website, opened like a shared folder
LINK_SIZE = 64 * 1024  # a shortcut is a few kilobytes
SCAN = 16 * 1024 * 1024  # bytes of a program read for its imports and version strings
HEAD = 4096  # bytes read from the start of a file or member
DEPTH = 3  # zips inside zips that are listed
NESTED = 20 * 1024 * 1024  # largest zip inside a zip that is read to list it
BUDGET = 64 * 1024 * 1024  # bytes inflated in memory per file checked, across all members
SECTOR = 2048  # bytes of an ISO 9660 image that its descriptors and directories are laid out in
DIRECTORIES = 4 * 1024 * 1024  # bytes of an image's directories that are read
ENTRY = 1024  # budget each listed entry costs
CODERS = 64  # steps that pack one part of a .7z, and the streams of each; 7-Zip takes no more
MEMBERS = 10_000  # entries per archive whose first bytes are read (every name is checked)
SAME = 3  # findings of one kind kept per file: a zip of 10,000 programs needs only a few named
PADDED = 100 * 1024 * 1024  # a member this big that compresses 100 to 1: a program inflated past what scanners read


class Member(NamedTuple):
    """A file in an archive or a disk image. read(n, budget): up to n bytes from its start, or None in a .rar or .7z."""
    name: str
    size: int
    packed: int
    locked: bool
    read: object


def inspect_file(name, data=None):
    """Findings for a file named name. data: its bytes or a binary file object, or None if only the name is known."""
    name = name or ""
    findings, part = [], f"file: {escape(name)[:100]}"
    source = io.BytesIO(data) if isinstance(data, (bytes, bytearray, memoryview)) else data
    budget = [BUDGET, PAGES_BUDGET, PDF_BUDGET, OLE_BUDGET, HEADERS]
    risky = look(name, peek(source), source, part, findings, 0, False, budget, lambda n: whole(source, n, budget))
    if risky and ON_COMPUTER.search(unicodedata.normalize("NFKC", name)):
        add(findings, "open_on_computer", "medium", part, name)
    return result("", findings)


def kind_of(name):
    """(file name, last extension, the extension before it), as Windows reads them: trailing dots and spaces dropped."""
    base = unicodedata.normalize("NFKC", name).replace("\\", "/").rsplit("/", 1)[-1].rstrip(" .")
    kinds = [k.strip() for k in base.lower().split(".")[1:]]
    return base, kinds[-1] if kinds else "", kinds[-2] if len(kinds) > 1 else ""


def look(name, head, source, part, findings, depth, project, budget, fetch=None):
    """Add findings for one file or archive member; True if it runs code or holds things that might.
    fetch(n): up to n bytes of it, read only for a shortcut, a program, a web page, a PDF or an old Office file."""
    base, kind, before = kind_of(name)
    label = name or "this file"
    risky = True
    if kind in RUNS:
        disguised = BIDI.search(base) or PADDING.search(base) or before in SHOWN
        if depth and kind in SCRIPTS and project and not disguised:
            add(findings, "archive_scripts", "medium", part, label)
        else:
            add(findings, "disguised" if disguised else "archive_runs_code" if depth else "runs_code", "high", part, label)
    elif BIDI.search(base):
        add(findings, "disguised", "high", part, label)
    elif kind in LINKS:
        add(findings, "shortcut", "medium", part, label)
    elif kind in UNREAD or source is not None and head.startswith((RAR, SEVENZIP)):
        files, more = listed(kind, head, source, budget)
        if files:
            inside(files, part, findings, depth, budget)
        if depth and more:
            add(findings, "nested_archive", "medium", part, label)
    else:
        risky = kind == "zip"
        if kind in MACROS:
            add(findings, "macros", "medium", part, label)
    if program(head) and kind not in BINARY:
        risky = True
        add(findings, "disguised" if kind else "hidden_program", "high", part, label)
    if head.startswith(binary.LNK_HEADER) and kind != "lnk":
        risky = True  # Windows runs a shortcut by its bytes, whatever it's named
        add(findings, "disguised" if kind else "hidden_program", "high", part, label)
    if fetch and (kind == "lnk" or head.startswith(binary.LNK_HEADER)):
        link = binary.shortcut(fetch(LINK_SIZE))
        if link:
            risky = True
            inspect_shortcut(link, label, part, findings)
    if fetch and program(head) and head[:2] == b"MZ":
        facts = binary.program_facts(fetch(SCAN))
        if facts:
            inspect_program(facts, base, label, part, findings)
    if fetch and kind in PAGES and budget[1] > 0:
        page = fetch(min(PAGE, budget[1]))
        budget[0] += len(page)
        budget[1] -= len(page)
        technique, severity, to = login_page(page) or ("", "", "")
        if technique and not (depth and project and severity == "medium"):  # a code project has its own sign-in pages
            risky = True
            to = host(re.sub(r"[\\/]+", "//", to, count=1)) if AWAY.match(to) else ""  # a browser reads "https:/\\" so too
            add(findings, technique, "medium" if depth and project else severity, part, f"{label}: {to}" if to else label)
    held = head.startswith(b"PK")  # a zip can start with a PDF it holds, which is listed below
    if fetch and (kind == "pdf" or b"%PDF-" in head[:1024] and not held) and budget[2] > 0:
        data = fetch(budget[2])
        budget[0] += len(data)
        budget[2] -= len(data)
        for technique, (severity, what) in pdf_actions(data, budget).items():
            risky = True
            add(findings, technique, severity, part, f"{label}: {what}" if what else label)
    if fetch and head.startswith(OLE) and budget[3] > 0 and kind not in MACROS and base.lower() != "vbaproject.bin":
        data = fetch(budget[3])
        budget[0] += len(data)
        budget[3] -= len(data)
        if OLE_MACROS.search(data):
            risky = True
            add(findings, "macros", "medium", part, label)
    if source is not None and (head.startswith(b"PK") or kind in ZIPS):
        risky = listing(source, part, findings, depth, budget) or risky
    return risky


def login_page(data):
    """(technique, severity, address) for a page that asks for a password, unpacks itself or leaves at once, or None."""
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8", "replace").replace("\0", "")
    root = document(text, lxml.html.HTMLParser(huge_tree=True))  # browsers nest deeper than libxml2 does by itself
    if root is None:
        return None
    base, form, sends, asks, scripts, at_once, leaves, shown = "", None, {}, set(), [], [], [], 0
    for n, el in enumerate(root.iter(etree.Element)):
        tag = el.tag.rpartition(":")[2]  # an SVG can write <html:input>
        if tag == "base":
            base = base or address(el.get("href"))
        elif tag == "form":  # open until the next one: browsers keep it so through wrong nesting, libxml2 doesn't
            form = el.get("id") or n
            sends.setdefault(form, []).append(el.get("action"))
        elif tag in ("input", "button"):
            owner = el.get("form") or form
            sends.setdefault(owner, []).append(el.get("formaction"))
            if (el.get("type") or "").strip().lower() == "password":
                asks.add(owner)
        elif tag == "meta" and (el.get("http-equiv") or "").strip().lower() == "refresh":
            seconds, url = REFRESH.match(el.get("content") or "").groups()
            if el.getparent().tag != "noscript" and int(seconds[:9] or 0) <= SOON and address(url):
                leaves.append(address(url))
        if tag == "script":
            at_once.append("".join(el.itertext()))
        elif tag != "style":
            shown += len((el.text or "").strip())
        shown += len((el.tail or "").strip())
        for key, value in el.items():
            if key.startswith("on"):
                (at_once if key in ("onload", "onerror") else scripts).append(value)
    scripts += at_once
    if asks:
        targets = [address(url, base) for owner in asks for url in sends.get(owner, ())]
        for s in scripts:
            if (call := SENDS.search(s)) and (m := ADDRESS.search(s, call.start()) or ADDRESS.search(s)):
                targets.append(m[1])
        if any(targets):
            return "fake_sign_in", "high", next(filter(None, targets))
    if any(map(UNPACKS.search, scripts)):
        return "unpacks_page", "high", ""
    if asks:
        return "asks_password", "medium", ""
    if shown < SPARSE:
        leaves += [m[1] for s in at_once if (m := LEAVES.search(s))]
    return ("redirects", "medium", leaves[0]) if leaves else None


def address(url, base=""):
    """url if it leads to another site, as a browser reads it: by itself, or from the page's <base>. Otherwise ""."""
    url = re.sub(r"[\0-\x20]+", "", url or "")
    return url if AWAY.match(url) else base if url and not re.match(r"[a-z][\w+.-]*:", url, re.I) else ""


def pdf_actions(data, budget):
    """What a PDF does when opened and what it carries: {technique: (severity, file name or site)}."""
    objects, versions = pdf_objects(data, budget)
    texts, todo, seen, found = {}, [], set(), {}

    def text_of(m):
        """What a match of PDF_TEXT says; of the versions a reference has, a program's name first."""
        if not m[3]:
            return pdf_text(m[1], m[2])
        if m[3] not in texts:
            there = (PDF_TEXT.match(b"/F" + objects[i].lstrip(b"\0\t\n\f\r ")[:9999]) for i in versions.get(int(m[3]), ()))
            texts[m[3]] = max((pdf_text(t[1], t[2]) for t in there if t and not t[3]), key=runs, default="")
        return texts[m[3]]

    def named(i):
        return filter(None, map(text_of, PDF_TEXT.finditer(objects[i])))

    for i, text in enumerate(objects):
        if not PDF_HINT.search(text):
            continue
        bare = pdf_bare(text)
        names = set(PDF_NAMES.findall(bare))
        if b"Launch" in names and "pdf_launch" not in found:
            found["pdf_launch"] = "high", next(named(i), "")
        if names & {b"JS", b"JavaScript"}:
            found["pdf_script"] = "medium", ""
        if b"EF" in names and "pdf_program" not in found:
            name = max(named(i), key=runs, default="")
            technique, severity = ("pdf_program", "high") if runs(name) else ("pdf_file", "medium")
            found[technique] = severity, name
        elif b"EmbeddedFile" in names:
            found.setdefault("pdf_file", ("medium", ""))
        at = 0
        while m := PDF_AUTO.search(bare, at):
            at, level = m.end(), 0
            for p in PDF_DICT.finditer(bare, at) if not m[2] else ():
                at = p.end()
                level += 1 if p[0] == b"<<" else -1
                if not level:
                    break
            todo.append((m[1] == b"AA", m[2] or bare[m.end():at], i))
    while todo and "pdf_link" not in found:  # what runs by itself: a link on a page waits for a click
        events, value, i = todo.pop()
        refs = PDF_REF.match(value)
        if refs:
            refs = [refs[1]]
        elif PDF_LEAVES.search(value):
            found["pdf_link"] = "medium", next(filter(None, map(host, named(i))), "")
        else:  # /AA holds an action for each event, and an action the ones after it
            refs, events = PDF_REF.findall(value if events else b" ".join(PDF_THEN.findall(value))), False
        for key in {(int(n), events) for n in refs or ()} - seen:
            seen.add(key)
            todo += [(events, pdf_bare(objects[i]), i) for i in versions.get(key[0], ())]
    if "pdf_program" in found:
        found.pop("pdf_file", None)
    return {k: (severity, what if what.isprintable() else "") for k, (severity, what) in found.items()}  # or encrypted


def pdf_objects(data, budget):
    """(the objects of a PDF, the places of each number's in that list): an old version may be in use, and a damaged
    file opens too, so they're found wherever they stand."""
    objects, versions, packed = [], {}, []
    marks = list(itertools.islice(PDF_OBJECT.finditer(data), PDF_OBJECTS))
    for m, end in zip(marks, [after.start() for after in marks[1:]] + [len(data)]):
        versions.setdefault(int(m[1]), set()).add(len(objects))
        objects.append(data[m.end():end])
        if data.find(b"/First", m.end(), end) >= 0 and (stream := PDF_STREAM.search(data, m.end(), end)):
            first = re.search(rb"/First[\0\s]+(\d{1,9})", data[m.end():stream.start()])
            if first:
                packed.append((int(first[1]), inflate(data, stream.end(), budget) or data[stream.end():end]))
    for first, body in packed:  # a stream of objects: a number and a place for each, then the objects
        if len(objects) > PDF_OBJECTS:
            break
        numbers = [int(m[0]) for m in itertools.islice(re.finditer(rb"(?<!\d)\d{1,10}(?!\d)", body[:first]), 2 * PDF_OBJECTS)]
        places = sorted(set(numbers[1::2]))
        for n, a in zip(numbers[::2], numbers[1::2]):
            versions.setdefault(n, set()).add(len(objects) + bisect.bisect_left(places, a))
        objects += [body[first + a:first + b] for a, b in zip(places, places[1:] + [len(body)])]
    return objects, versions


def pdf_bare(text):
    """An object without its comments, strings and stream, where a name does nothing."""
    kept, at = [], 0
    text = text.replace(b"\\\\", b"").replace(b"\\(", b"").replace(b"\\)", b"")
    while m := PDF_ASIDE.search(text, at):
        kept.append(text[at:m.start()])
        at, level = m.end(), 1
        for p in PDF_PARENS.finditer(text, at) if m[0] == b"(" else ():  # brackets can stand in a string in pairs
            if p[0][:1] == b")":
                level -= len(p[0])
            elif p[0][-1:] == b"(":
                level += len(p[0])
            if level <= 0:
                at = p.end() + level
                break
        else:
            at = at if m[0] != b"(" else len(text)
    text = b" ".join([*kept, text[at:]]).partition(b"stream")[0]
    if b"#" in text:
        text = re.sub(rb"#([\da-fA-F]{2})", lambda m: bytes([int(m[1], 16)]), text)
    return text.strip(b"\0\t\n\f\r ")


def pdf_text(string, digits):
    """A string of a PDF, or one in hex digits, as text."""
    if string is None:
        digits = digits.translate(None, b"\0\t\n\v\f\r ").decode()
        b = bytes.fromhex(digits + "0" * (len(digits) % 2))
    else:
        b = re.sub(rb"\\([0-7]{1,3}|\r\n|.)", lambda m: bytes([int(m[1], 8) & 255]) if m[1][:1] in b"01234567" else
                   {b"n": b"\n", b"r": b"\r", b"t": b"\t"}.get(m[1], m[1].strip(b"\r\n")), string, flags=re.S)
    if b[:2] in (b"\xfe\xff", b"\xff\xfe"):
        return b.decode("utf-16", "replace")
    return b.decode("utf-8-sig" if b[:3] == b"\xef\xbb\xbf" else "latin-1", "replace")


def runs(name):
    return kind_of(name)[1] in RUNS


def inflate(data, at, budget):
    """A Flate-compressed stream of data, as far as it is sound and the budget allows."""
    z, out, at = zlib.decompressobj(-15), [], at + 2  # past its header, whose check a reader forgives
    try:
        while at < len(data) and budget[2] > 0 and not z.eof:
            out.append(z.decompress(data[at:at + HEAD], budget[2]))
            at += HEAD
            budget[2] -= len(out[-1])
    except zlib.error:
        pass
    return b"".join(out)


def remote_targets(data):
    """Where a document gets a template or an object from as soon as it's opened, from a list of what it refers to:
    (host, whether it's a website and not a shared folder, as companies keep their templates in)."""
    try:
        root = etree.fromstring(data, etree.XMLParser(recover=True, resolve_entities=False, no_network=True))
    except etree.XMLSyntaxError:  # empty
        return
    for el in root.iter("{*}Relationship") if root is not None else ():
        if el.get("TargetMode") == "External" and (el.get("Type") or "").lower().endswith(FETCHED):
            if m := REMOTE.match(target := unquote(el.get("Target") or "")):
                yield m[2], bool(m[1] or DAV.match(target, m.start(2)))


def inspect_shortcut(link, label, part, findings):
    """Say what a shortcut would run: the X-ray shows "a shortcut", this shows the command behind it."""
    command = " ".join(f"{link['target']} {link['arguments']}".split())
    why = binary.dangerous_command(link)
    if why:
        add(findings, f"shortcut_{why}", "high", part, f"{label}: {command[:300]}")
    elif command:
        add(findings, "shortcut_target", "low", part, command[:300])
    if link["minimized"] and why:
        add(findings, "shortcut_hidden", "low", part, label)
    document = r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png)\b|acrobat|acrord|winword|excel|powerpnt"
    if re.search(document, link["icon"], re.I) and not re.search(document, link["target"], re.I):
        add(findings, "shortcut_icon", "low", part, f"{label}: {link['icon'][:200]}")


def inspect_program(facts, base, label, part, findings):
    """What a Windows program is and asks for, from its headers; each is a reason, not a verdict."""
    tool = binary.REMOTE_CONTROL.search(" ".join(facts["version"].values()))
    if tool:
        add(findings, "remote_control", "high", part, f"{label}: {tool.group(0)}")
    original = facts["version"].get("OriginalFilename", "")
    if original and kind_of(original)[0].lower() != base.lower() and not tool:
        add(findings, "renamed", "low", part, f"{label}: {original[:100]}")
    for tech, names in (("injects", binary.INJECT), ("downloads", binary.DOWNLOAD), ("keylogger", binary.KEYS)):
        found = sorted(facts["imports"] & names)
        if len(found) >= (2 if tech == "injects" else 1):
            add(findings, tech, "low", part, f"{label}: {', '.join(found[:4])}")
    # A .NET program keeps its pictures in the section its code is in, so a high one says nothing about the code
    packed = facts["packers"] or [
        f"{name if re.fullmatch(r'[a-z0-9_.$-]+', name) else 'code'} {bits:.1f}"  # the name is the program's own text
        for name, bits, runs in facts["entropy"] if runs and bits > binary.SCRAMBLED and not facts["managed"]]
    if packed:
        add(findings, "packed", "low", part, f"{label}: {', '.join(packed[:4])}")
    if facts.get("contacts"):
        add(findings, "contacts", "low", part, f"{label}: {', '.join(facts['contacts'][:3])}")


def whole(source, n, budget):
    data = peek(source, min(n, max(budget[0], 0)))
    budget[0] -= len(data)
    return data


def program(head):
    """A Windows (PE), Linux (ELF) or Mac (Mach-O) program, from its first bytes."""
    if head[:2] == b"MZ" and len(head) >= 0x40:
        at = struct.unpack_from("<I", head, 0x3C)[0]  # where the PE header starts; a text file starting "MZ" has none
        return head[at:at + 4] == b"PE\0\0"
    if head[:4] in (b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xfe\xed\xfa\xce"):
        return True
    # a Mac universal binary: a handful of architectures; a Java class has its version (45 and up) there
    return head[:4] == b"\xca\xfe\xba\xbe" and len(head) >= 8 and 0 < struct.unpack_from(">I", head, 4)[0] < 20


def peek(source, size=HEAD, at=0):
    if source is None or size <= 0:
        return b""
    try:
        source.seek(at)
        head = source.read(size)
        source.seek(0)
        return head
    except (OSError, ValueError):
        return b""


def listing(source, part, findings, depth, budget):
    """List a zip; True if it is one."""
    try:
        with zipfile.ZipFile(source) as z:
            inside([Member(i.filename, i.file_size, i.compress_size, i.flag_bits & 0x1, partial(read, z, i))
                    for i in z.infolist() if not i.is_dir()], part, findings, depth, budget)
        return True
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError, EOFError,
            ValueError, KeyError, struct.error):
        return False  # not a zip a person could open either


def inside(members, part, findings, depth, budget):
    """Check each file of an archive. They are read in memory only as far as the budget allows."""
    names = {kind_of(m.name)[0].lower() for m in members}
    project = len(members) > FEW or bool(names & MANIFESTS)
    budget[0] -= ENTRY * len(members)  # listing costs memory and time per entry, more in zips inside zips
    for n, m in enumerate(sorted(members, key=lambda m: m.size)):  # big decoys can't use up the budget
        member = f"{part} > {escape(m.name)[:100]}"
        if m.locked:
            add(findings, "encrypted_archive", "medium", part, m.name)
        if m.size > PADDED and m.size > 100 * max(m.packed, 1):
            add(findings, "padded", "medium", member, m.name)
        base, kind, _ = kind_of(m.name)
        if base.lower() == "vbaproject.bin":
            add(findings, "macros", "medium", member, m.name)
        fetch = partial(m.read, budget=budget) if m.read and not m.locked and n < MEMBERS else None
        head, inner = b"", None
        if fetch and budget[0] > 0:
            head = fetch(HEAD)
            if (kind in ZIPS | IMAGES or head.startswith((b"PK", RAR, SEVENZIP))) and depth + 1 < DEPTH and m.size <= NESTED:
                whole = fetch(m.size)
                inner = io.BytesIO(whole) if len(whole) == m.size else None  # the budget ran out
        if inner is None and (kind == "zip" or head.startswith(b"PK")) and kind not in ZIPS - {"zip"}:
            add(findings, "nested_archive", "medium", member, m.name)  # too deep, big or locked to list
        if kind == "rels" and fetch:
            for where, web in remote_targets(fetch(RELS)):
                add(findings, *(("remote_template", "high") if web else ("shared_template", "medium")), member, where)
        look(m.name, head, inner, member, findings, depth + 1, project, budget, fetch)


def listed(kind, head, source, budget):
    """(the files of an archive other than a zip, whether it may hold others)."""
    if source is not None and head.startswith(RAR):
        return rar(source, budget)
    if source is not None and head.startswith(SEVENZIP):
        return sevenzip(source, budget)
    return image(source) if source is not None and kind in IMAGES else ([], True)


HIDDEN = [Member("", 0, 0, True, None)]  # for an archive whose names need the password too


def rar(source, budget):
    """The files of a RAR 5 archive, as listed() gives them, from the header before each."""
    members, at = [], len(RAR)
    try:
        while len(members) < MEMBERS and budget[4] > 0:
            start = io.BytesIO(peek(source, 16, at)[4:])  # past its checksum
            if not start.getvalue():
                return members, False
            end = vint(start) + start.tell() + 4
            head = peek(source, min(end, budget[4]), at)
            h = io.BytesIO(head[start.tell() + 4:])
            budget[4] -= max(end, 64)  # a tiny one takes time too
            kind, flags = vint(h), vint(h)
            extra, packed = vint(h) if flags & 1 else 0, vint(h) if flags & 2 else 0
            if kind == 4:
                return HIDDEN, False
            if kind == 5:
                return members, False
            if kind == 2:
                flags, size, _ = vint(h), vint(h), vint(h)
                h.seek(4 * bool(flags & 2) + 4 * bool(flags & 4), 1)  # a time and a checksum
                vint(h), vint(h)
                name = h.read(vint(h)).decode("utf-8", "replace")
                if not flags & 1:  # a directory
                    members.append(Member(name, size, packed, rar_locked(head[max(end - extra, 0):end]), None))
            at += end + packed
    except (IndexError, OverflowError):
        pass  # damaged, or cut off
    return members, True


def rar_locked(extra):
    """Whether one of the records after a file's header says that it's encrypted."""
    h = io.BytesIO(extra)
    try:
        while True:
            end = vint(h) + h.tell()
            if vint(h) == 1:
                return True
            h.seek(end)
    except (IndexError, OverflowError):  # the end of them
        return False


def vint(h):
    """A number of a RAR header: seven bits in each byte, the lowest first."""
    n = 0
    for shift in range(0, 63, 7):
        byte = h.read(1)[0]
        n |= (byte & 127) << shift
        if byte < 128:
            break
    return n


def sevenzip(source, budget):
    """The files of a 7z archive, as listed() gives them, from the database at its end."""
    at, size = struct.unpack("<QQ", peek(source, 32)[12:].ljust(20, b"\0")[:16])
    try:
        data = peek(source, min(size, budget[4]), 32 + at)
        while data:
            budget[4] -= len(data)
            h = io.BytesIO(data)
            kind = h.read(1)
            if kind == b"\1":
                return sevenzip_files(h)
            at, packs, folders, _ = sevenzip_streams(h)
            methods, settings, size, _ = folders[0]
            if AES in methods:
                return HIDDEN, False
            if kind != b"\x17" or methods not in ([LZMA], [LZMA2]):
                break
            raw = {"id": lzma.FILTER_LZMA2, "dict_size": max(4096, min(size, HEADERS))}
            if methods == [LZMA]:
                raw |= {"id": lzma.FILTER_LZMA1, "lc": settings[0] % 9, "lp": settings[0] // 9 % 5, "pb": settings[0] // 45}
            packed = peek(source, min(packs[0], budget[4]), 32 + at)
            data = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=[raw]).decompress(packed, max(min(size, budget[4]), 0))
    except (IndexError, OverflowError, ValueError, struct.error, lzma.LZMAError):
        pass  # damaged, or packed in another way
    return [], size > 0


def sevenzip_files(h):
    """The files that the unpacked database of a 7z lists."""
    kind, streams = h.read(1), []
    if kind == b"\2":  # properties of the archive
        while h.read(1)[0]:
            h.seek(number(h), 1)
        kind = h.read(1)
    if kind == b"\3":  # what its folders need
        sevenzip_streams(h)
        kind = h.read(1)
    if kind == b"\4":
        streams = sevenzip_streams(h)[3]
        kind = h.read(1)
    if kind != b"\5":
        return [], kind != b"\0"
    count, parts = number(h), {}
    while (kind := h.read(1)) not in (b"\0", b""):
        size = number(h)
        parts[kind] = h.read(size)
    names = parts.get(b"\x11", b"\1")
    if names[0]:  # kept elsewhere
        return [], True
    members, empty, streams = [], 0, iter(streams)
    names = names[1:].decode("utf-16-le", "replace").split("\0", min(count, MEMBERS))[:-1]
    for i, name in enumerate(names):
        size, packed, locked = 0, 0, False
        if bit(parts.get(b"\x0e", b""), i):
            empty += 1
            if not bit(parts.get(b"\x0f", b""), empty - 1):  # a directory
                continue
        else:
            size, packed, locked = next(streams, (0, 0, False))
        members.append(Member(name, size, packed, locked, None))
    return members, len(names) < count


def sevenzip_streams(h):
    """(where the packed data starts, its sizes, its folders, (size, packed size, locked) of each file that isn't empty)
    from a part of a 7z's database. A folder is (methods, settings of the last, size, packed streams)."""
    at, packs, folders, defined, streams = 0, [], [], b"", []
    kind = h.read(1)
    if kind == b"\6":
        at, count = number(h), few(h, 4 * MEMBERS)  # a program can take four
        while kind := h.read(1)[0]:
            if kind == 9:
                packs = [number(h) for _ in range(count)]
            else:
                checksums(h, count)
        kind = h.read(1)
    if kind == b"\7":
        h.seek(1, 1)
        count = few(h, MEMBERS)
        if h.read(1)[0]:
            raise ValueError("folders kept elsewhere")
        shapes = [sevenzip_folder(h) for _ in range(count)]
        h.seek(1, 1)
        for methods, settings, last, outs, packed in shapes:
            sizes = [number(h) for _ in range(outs)]
            folders.append((methods, settings, sizes[last], packed))
        while h.read(1)[0]:
            defined = checksums(h, count)
        kind = h.read(1)
    counts, split = [1] * len(folders), kind == b"\x08"  # a folder holds one file unless this part says otherwise
    kind = h.read(1)[0] if split else 0
    if kind == 13:
        counts = [few(h, MEMBERS) for _ in folders]
        if sum(counts) > MEMBERS:
            raise ValueError("too many files")
        kind = h.read(1)[0]
    first = unknown = 0
    for i, ((methods, _, size, packed), count) in enumerate(zip(folders, counts)):
        whole, first = sum(packs[first:first + packed]), first + packed
        if count > 1 and kind != 9:
            raise ValueError("sizes missing")
        for _ in range(count - 1):
            streams.append((number(h), whole, AES in methods))
            size -= streams[-1][0]
        if count:
            streams.append((size, whole, AES in methods))
        unknown += 0 if count == 1 and bit(defined, i) else count
    if kind == 9:
        kind = h.read(1)[0]
    while kind:
        checksums(h, unknown)
        kind = h.read(1)[0]
    h.seek(split, 1)  # the end of the whole after the end of this part
    return at, packs, folders, streams


def sevenzip_folder(h):
    """How a part of a 7z was packed: (methods, settings of the last, which output is the data, outputs, packed streams)."""
    methods, settings, ins, outs = [], b"", 0, 0
    for _ in range(few(h, CODERS)):
        flags = h.read(1)[0]
        methods.append(h.read(flags & 15))
        inputs, outputs = (few(h, CODERS), few(h, CODERS)) if flags & 16 else (1, 1)
        settings = h.read(number(h)) if flags & 32 else b""
        ins, outs = ins + inputs, outs + outputs
    bound = {(number(h), number(h))[1] for _ in range(outs - 1)}
    packed = ins - len(bound)
    if packed > 1:
        for _ in range(packed):
            number(h)
    return methods, settings, next((i for i in range(outs) if i not in bound), 0), outs, packed


def checksums(h, count):
    """Skip the checksums of count things; the bits of those that have one."""
    if h.read(1)[0]:
        h.seek(4 * count, 1)
        return None
    defined = h.read((count + 7) // 8)
    h.seek(4 * int.from_bytes(defined, "big").bit_count(), 1)
    return defined


def bit(bits, i):
    """Bit i of a list of them in a 7z, where None stands for all set."""
    return bits is None or i // 8 < len(bits) and bool(bits[i // 8] & 128 >> i % 8)


def few(h, most):
    """A count of a 7z's database, which can claim far more than it holds."""
    count = number(h)
    if count > most:
        raise ValueError("too many")
    return count


def number(h):
    """A number of a 7z's database: the ones at the start of its first byte say how many bytes follow."""
    first, n = h.read(1)[0], 0
    for i in range(8):
        if not first & 128 >> i:
            return n + ((first & (128 >> i) - 1) << 8 * i)
        n += h.read(1)[0] << 8 * i
    return n


def image(source):
    """(the files of an ISO 9660 disk image, whether it may show others), from its directories alone."""
    root, encoding, unit, hidden = None, "", 0, False
    for at in range(16 * SECTOR, 48 * SECTOR, SECTOR):  # a few descriptors; the Joliet one has the long names
        d = peek(source, SECTOR, at)
        if len(d) < SECTOR or d[1:6] not in (b"CD001", b"BEA01", b"NSR02", b"NSR03"):
            break
        hidden = hidden or d[1:4] == b"NSR"  # a UDF directory beside this one, which Windows shows instead
        joliet = d[:6] == b"\2CD001" and d[88:91] in (b"%/@", b"%/C", b"%/E")
        if joliet or d[:6] == b"\1CD001" and not root:
            root, encoding = d[156:190], "utf-16-be" if joliet else "utf-8"
            unit = int.from_bytes(d[128:130], "little")
    if not root or not unit:
        return [], True
    members, todo, seen, left = [], [(root, "")], set(), DIRECTORIES
    while todo and len(members) < MEMBERS:
        record, folder = todo.pop()
        at, size = place(record, unit)
        if at in seen or left <= 0:
            continue  # a directory that holds itself
        seen.add(at)
        data, i, more = peek(source, min(size, left), at), 0, False
        left -= max(len(data), SECTOR)
        while i < len(data) and len(members) < MEMBERS:
            record = data[i:i + data[i]]
            if not record:  # none crosses from one sector to the next
                i += SECTOR - i % SECTOR
                continue
            i += len(record)
            name = record[33:33 + record[32]] if len(record) > 33 else b"\0"
            if name in (b"\0", b"\1"):  # the directory itself and the one around it
                continue
            path = folder + re.sub(r";\d*$", "", name.decode(encoding, "replace"))
            if record[25] & 2:
                todo.append((record, path + "/"))
            elif not more:
                at, size = place(record, unit)
                members.append(Member(path, size, size, False, partial(read_image, source, at, size)))
            more = record[25] & 0x80  # a file over 4 GB goes on in the next record
    return members, hidden or left <= 0 or len(members) >= MEMBERS


def place(record, unit):
    """Where the file or directory of an ISO 9660 record starts, and its size."""
    return (int.from_bytes(record[2:6], "little") + record[1]) * unit, int.from_bytes(record[10:14], "little")


def read_image(source, at, size, n, budget):
    data = peek(source, min(n, size, budget[0]), at)
    budget[0] -= len(data)
    return data


def read(z, info, size, budget):
    if budget[0] <= 0 or size <= 0:
        return b""
    try:
        with z.open(info) as f:
            data = f.read(min(size, budget[0]))
    except (zipfile.BadZipFile, NotImplementedError, RuntimeError, OSError, EOFError, ValueError):
        return b""
    budget[0] -= len(data)
    return data


def add(findings, technique, severity, part, text):
    if sum(f["technique"] == technique for f in findings) < SAME:
        findings.append(finding("file", technique, severity, {"part": part, "selector": "", "start": 0, "end": 0},
                                text, []))
