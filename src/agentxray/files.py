"""Files: what opening one would do, read from its name and first bytes, never by opening or extracting it.

Scams send a program dressed as a document ("invoice.pdf.exe"), or a zip holding one, often with a name that sends
the reader to a computer, where the program can run ("2027年稅務審查通告，請電腦查閱.zip"). Zip archives are listed
from their directory, never extracted to disk; the first bytes of each member, and zips inside zips, are read in
memory within a budget. Web pages are read for a fake sign-in page.
"""

import io
import re
import struct
import unicodedata
import zipfile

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
LINK_SIZE = 64 * 1024  # a shortcut is a few kilobytes
SCAN = 16 * 1024 * 1024  # bytes of a program read for its imports and version strings
HEAD = 4096  # bytes read from the start of a file or member
DEPTH = 3  # zips inside zips that are listed
NESTED = 20 * 1024 * 1024  # largest zip inside a zip that is read to list it
BUDGET = 64 * 1024 * 1024  # bytes inflated in memory per file checked, across all members
ENTRY = 1024  # budget each listed entry costs
MEMBERS = 10_000  # entries per archive whose first bytes are read (every name is checked)
SAME = 3  # findings of one kind kept per file: a zip of 10,000 programs needs only a few named
PADDED = 100 * 1024 * 1024  # a member this big that compresses 100 to 1: a program inflated past what scanners read


def inspect_file(name, data=None):
    """Findings for a file named name. data: its bytes or a binary file object, or None if only the name is known."""
    name = name or ""
    findings, part = [], f"file: {escape(name)[:100]}"
    source = io.BytesIO(data) if isinstance(data, (bytes, bytearray, memoryview)) else data
    budget = [BUDGET, PAGES_BUDGET]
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
    fetch(n): up to n bytes of it, read only for a shortcut, a program or a web page."""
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
    elif kind in UNREAD:
        if depth:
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
    if facts["packers"]:
        add(findings, "packed", "low", part, f"{label}: {', '.join(facts['packers'])}")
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


def peek(source, size=HEAD):
    if source is None or size <= 0:
        return b""
    try:
        source.seek(0)
        head = source.read(size)
        source.seek(0)
        return head
    except (OSError, ValueError):
        return b""


def listing(source, part, findings, depth, budget):
    """List a zip; True if it is one. Members are read in memory only as far as the budget allows."""
    try:
        with zipfile.ZipFile(source) as z:
            infos = [i for i in z.infolist() if not i.is_dir()]
            names = {kind_of(i.filename)[0].lower() for i in infos}
            project = len(infos) > FEW or bool(names & MANIFESTS)
            budget[0] -= ENTRY * len(infos)  # listing costs memory and time per entry, more in zips inside zips
            for n, info in enumerate(sorted(infos, key=lambda i: i.file_size)):  # big decoys can't use up the budget
                member = f"{part} > {escape(info.filename)[:100]}"
                locked = info.flag_bits & 0x1
                if locked:
                    add(findings, "encrypted_archive", "medium", part, info.filename)
                if info.file_size > PADDED and info.file_size > 100 * max(info.compress_size, 1):
                    add(findings, "padded", "medium", member, info.filename)
                base, kind, _ = kind_of(info.filename)
                if base.lower() == "vbaproject.bin":
                    add(findings, "macros", "medium", member, info.filename)
                head, inner = b"", None
                if not locked and budget[0] > 0 and n < MEMBERS:
                    head = read(z, info, HEAD, budget)
                    if (kind in ZIPS or head.startswith(b"PK")) and depth + 1 < DEPTH and info.file_size <= NESTED:
                        whole = read(z, info, info.file_size, budget)
                        inner = io.BytesIO(whole) if len(whole) == info.file_size else None  # the budget ran out
                if inner is None and (kind == "zip" or head.startswith(b"PK")) and kind not in ZIPS - {"zip"}:
                    add(findings, "nested_archive", "medium", member, info.filename)  # too deep, big or locked to list
                fetch = (lambda size, info=info: read(z, info, size, budget)) if not locked and n < MEMBERS else None
                look(info.filename, head, inner, member, findings, depth + 1, project, budget, fetch)
        return True
    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotImplementedError, RuntimeError, OSError, EOFError,
            ValueError, KeyError, struct.error):
        return False  # not a zip a person could open either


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
