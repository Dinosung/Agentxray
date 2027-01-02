"""Shortcuts and programs, read like a scan: what a Windows shortcut (.lnk) would run, and what a Windows program
(PE) is and asks for, from their bytes, without running anything. Standard library only.

Formats: [MS-SHLLINK] for shortcuts, the PE/COFF specification and VS_VERSIONINFO for programs.
"""

import math
import ntpath
import re
import struct
from collections import Counter

LNK_HEADER = b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"  # header size and the shell link class ID
SW_SHOWMINNOACTIVE = 7  # a shortcut that opens its window minimized, out of sight
# Programs that run what they're handed: a shortcut to one of these runs its arguments, not a document
SHELL = re.compile(r"^(?:powershell|pwsh|powers~\d|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec"
                   r"|curl|wget|conhost|forfiles|schtasks|msbuild|installutil|cmstp|hh|cmd|wmic|bash|wsl|finger"
                   r"|scriptrunner|msdt|pcalua)(?:\.exe)?$|\.(?:bat|cmd|vbs|vbe|js|jse|wsf|hta|ps1|scr)$", re.I)
ENCODED = re.compile(r"(?:^|\s)[-/\u2013\u2014](?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)[\s:]+"
                     r"[A-Za-z0-9+/=]{16,}", re.I)
REMOTE = re.compile(r"\b(?:https?|ftp|file)://[^\s\"'<>|]+|\\\\[\w.-]+(?:@\w+)?\\[^\s\"'|]*|\bvbscript:|\bjavascript:",
                    re.I)
# Remote-control programs scammers rename ("稅務通告.exe") to take over a computer while "helping"
REMOTE_CONTROL = re.compile(r"\b(?:anydesk|teamviewer|screenconnect|connectwise control|rustdesk|ultraviewer|todesk"
                            r"|sunlogin|splashtop|supremo remote|aeroadmin|ammyy|remote utilities|netsupport manager"
                            r"|atera agent|logmein|getscreen\.me|dwservice|radmin viewer|radmin server|quick assist)\b"
                            r"|向日葵", re.I)
PACKERS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".winlice", ".vmp0", ".vmp1", ".mpress1",
           ".mpress2", ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1", "pec2", ".perplex", ".yp", ".boom"}
RUNS, COUNTED = 0x20000000, 4 * 1024 * 1024  # a section Windows runs code from; bytes counted for entropy per program
SCRAMBLED = 7.2  # bits per byte: ordinary code stays under 6.9, packed or encrypted code looks like noise, near 8
INJECT = {"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "zwunmapviewofsection",
          "queueuserapc", "setthreadcontext", "ntwritevirtualmemory", "rtlcreateuserthread"}
DOWNLOAD = {"urldownloadtofilea", "urldownloadtofilew", "internetopenurla", "internetopenurlw", "winhttpopen",
            "internetreadfile", "httpsendrequesta", "httpsendrequestw"}
KEYS = {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate", "registerrawinputdevices"}
VERSION_KEYS = ("OriginalFilename", "InternalName", "ProductName", "FileDescription", "CompanyName")
STEPS = 4096  # import entries walked per program, however the table is laid out
MAX_CONTACT_MATCHES = 200  # cap total regex matches scanned per program
_URL_CHARS = rb"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]"


def _wide_chars(chars, lo, hi):
    return rb"(?:" + chars + rb"\0){" + str(lo).encode() + rb"," + str(hi).encode() + rb"}"


def _wide_lit(text):
    return b"".join(bytes([b, 0]) for b in text)


# Bounded ASCII and UTF-16LE patterns sharing _URL_CHARS.
CONTACTS_ASCII = re.compile(
    rb"https?://" + _URL_CHARS + rb"{4,200}"
    rb"|api\.telegram\.org/bot" + _URL_CHARS + rb"{0,160}"
    rb"|discord(?:app)?\.com/api/webhooks" + _URL_CHARS + rb"{0,160}"
    rb"|pastebin\.com/raw" + _URL_CHARS + rb"{0,160}",
    re.I,
)
CONTACTS_IP = re.compile(rb"(?<![0-9.])[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}:[0-9]{2,5}(?![0-9.])")
_WIDE_HINTS = (_wide_lit(b"http"), _wide_lit(b"HTTP"), _wide_lit(b"telegram"),
               _wide_lit(b"discord"), _wide_lit(b"pastebin"))
CONTACTS_WIDE = re.compile(
    rb"(?:h\0t\0t\0p\0(?:s\0)?:\0/\0/\0" + _wide_chars(_URL_CHARS, 4, 200)
    + rb"|a\0p\0i\0\.\0t\0e\0l\0e\0g\0r\0a\0m\0\.\0o\0r\0g\0/\0b\0o\0t\0" + _wide_chars(_URL_CHARS, 0, 160)
    + rb"|d\0i\0s\0c\0o\0r\0d\0(?:a\0p\0p\0)?\0\.\0c\0o\0m\0/\0a\0p\0i\0/\0w\0e\0b\0h\0o\0o\0k\0s\0"
    + _wide_chars(_URL_CHARS, 0, 160)
    + rb"|p\0a\0s\0t\0e\0b\0i\0n\0\.\0c\0o\0m\0/\0r\0a\0w\0" + _wide_chars(_URL_CHARS, 0, 160) + rb")",
    re.I,
)
NOTABLE_CONTACT = re.compile(
    r"api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|pastebin\.com/raw|^\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}$",
    re.I,
)
BENIGN_CONTACT = re.compile(
    r"^(?:https?://)?(?:[^/]*\.)?(?:digicert\.com|symantec\.com|verisign\.com|globalsign\.com|sectigo\.com"
    r"|thawte\.com|entrust\.net|usertrust\.com|comodoca\.com|godaddy\.com|letsencrypt\.org|identrust\.com"
    r"|w3\.org|xmlsoap\.org|purl\.org|json-schema\.org|openssl\.org|gnu\.org|adobe\.com"
    r"|schemas\.microsoft\.com|go\.microsoft\.com|aka\.ms|crl\.[^/]+|ocsp\.[^/]+"
    r"|microsoft\.com/pki(?:ops)?|www\.microsoft\.com/windows0?$|apple\.com/appleca|localhost|127\.0\.0\.1|0\.0\.0\.0)(?:[:/]|$)",
    re.I,
)


def shortcut(data):
    """What a .lnk would run: {"target", "targets", "arguments", "icon", "minimized"}, or None if it isn't one.
    A shortcut cut short keeps what was read before the cut."""
    if not data.startswith(LNK_HEADER) or len(data) < 0x4C:
        return None
    flags, show = struct.unpack_from("<I", data, 0x14)[0], struct.unpack_from("<I", data, 0x3C)[0]
    targets, strings, at = [], {}, 0x4C
    try:
        if flags & 0x1:  # a target ID list, which Windows resolves first: the names of the shell items in it
            size = struct.unpack_from("<H", data, at)[0]
            targets += idlist_names(data[at + 2:at + 2 + size])
            at += 2 + size
        if flags & 0x2:
            size = struct.unpack_from("<I", data, at)[0]
            targets.append(link_info(data[at:at + size]))
            at += size
        unicode = flags & 0x80
        for bit, key in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"), (0x20, "arguments"), (0x40, "icon")):
            if flags & bit:
                count = struct.unpack_from("<H", data, at)[0]
                size = count * 2 if unicode else count
                raw = data[at + 2:at + 2 + size]
                strings[key] = raw.decode("utf-16-le", "replace") if unicode else raw.decode("latin-1")
                at += 2 + size
        env = data.find(b"\x14\x03\0\0\x01\0\0\xa0", at)  # environment-variable block: a target like %COMSPEC%
        if env != -1:
            targets.append(utf16z(data, env + 8 + 260, 520) or cstr(data, env + 8, 260))
    except (struct.error, IndexError, ValueError):
        pass  # cut short or malformed: what was read so far still counts
    targets = [t.strip() for t in targets + [strings.get("relative", "")] if t and t.strip()]
    return {"target": targets[0] if targets else "", "targets": targets,
            "arguments": strings.get("arguments", "").strip(), "icon": strings.get("icon", ""),
            "minimized": show == SW_SHOWMINNOACTIVE}


def link_info(info):
    """The target path in a LinkInfo structure: a local base path or a network share, plus the common suffix."""
    header, flags = struct.unpack_from("<II", info, 4)
    local, net, suffix = struct.unpack_from("<III", info, 0x10)[0], struct.unpack_from("<I", info, 0x14)[0], \
        struct.unpack_from("<I", info, 0x18)[0]
    wide = header >= 0x24
    if wide:
        local_w, suffix_w = struct.unpack_from("<II", info, 0x1C)
    base = ""
    if flags & 0x1:
        base = utf16z(info, local_w) if wide and local_w else cstr(info, local)
    elif flags & 0x2 and net:  # CommonNetworkRelativeLink: the share's name
        base = cstr(info, net + struct.unpack_from("<I", info, net + 8)[0])
    tail = utf16z(info, suffix_w) if wide and suffix_w else cstr(info, suffix) if suffix else ""
    return ntpath.join(base, tail) if base and tail else base or tail


def utf16z(data, at, limit=2048):
    end = at
    while end + 1 < min(len(data), at + limit) and data[end:end + 2] != b"\0\0":
        end += 2
    return data[at:end].decode("utf-16-le", "replace")


def cstr(data, at, limit=2048):
    end = data.find(b"\0", at, at + limit)
    return data[at:end if end != -1 else min(len(data), at + limit)].decode("latin-1")


def idlist_names(idlist):
    """File names in a target ID list: shell items carry a long name in UTF-16 after a short one in ASCII."""
    wide = [m.decode("utf-16-le") for m in
            re.findall(rb"(?:[\x20-\x7e]\0){1,200}\.\0(?:exe|com|bat|cmd|ps1|vbs|js|hta|dll|scr)\0", idlist, re.I)]
    return wide[-1:] or [m.decode("latin-1") for m in
                          re.findall(rb"[\x20-\x7e]{1,200}\.(?:exe|com|bat|cmd|ps1|vbs|js|hta|dll|scr)", idlist, re.I)][-1:]


def dangerous_command(link):
    """The reason a shortcut's command is dangerous, or None."""
    arguments = link["arguments"].replace("^", "")
    first = arguments.split(None, 1)[0].strip("\"'") if arguments else ""
    if ENCODED.search(arguments):
        return "encoded"
    if REMOTE.search(arguments) or any(REMOTE.search(t) for t in link.get("targets", [link["target"]])):
        return "remote"
    for t in link.get("targets", [link["target"]]) + [first]:
        name = ntpath.basename(t.replace("^", "").strip("\"'"))
        if SHELL.search(name) or re.fullmatch(r"%comspec%", name, re.I):
            return "shell"
    if len(arguments) > 1000 or re.search(r"\s{40,}", arguments):
        return "padded"  # padding pushes the real command out of the Properties box
    return None


def program_facts(data):
    """What a Windows program is and asks for, or None if it isn't one: sections, imports and version strings.
    Verifies nothing, runs nothing."""
    try:
        at = struct.unpack_from("<I", data, 0x3C)[0]
        if data[:2] != b"MZ" or data[at:at + 4] != b"PE\0\0":
            return None
        count, = struct.unpack_from("<H", data, at + 6)
        optional_size, = struct.unpack_from("<H", data, at + 20)
        opt = at + 24
        wide = struct.unpack_from("<H", data, opt)[0] == 0x20B
        dirs = opt + (112 if wide else 96)
        ndirs = struct.unpack_from("<I", data, dirs - 4)[0]
        directory = [struct.unpack_from("<II", data, dirs + 8 * i) for i in range(min(ndirs, 16))]
        sections, traits = [], []
        for i in range(min(count, 96)):
            s = opt + optional_size + 40 * i
            vsize, rva, raw_size, raw_at = struct.unpack_from("<IIII", data, s + 8)
            sections.append((data[s:s + 8].rstrip(b"\0").decode("latin-1").lower(), rva, max(vsize, raw_size),
                             raw_at, raw_size))
            traits.append(struct.unpack_from("<I", data, s + 36)[0])
    except (struct.error, IndexError):
        return None
    return {"packers": sorted({n for n, *_ in sections} & PACKERS),
            "imports": imports(data, directory, sections, wide), "version": version_strings(data),
            "contacts": contact_strings(data), "managed": len(directory) > 14 and directory[14][0] > 0,
            "entropy": [(name, bits, bool(t & RUNS))
                        for (name, *_), bits, t in zip(sections, entropies(data, sections), traits)]}


def entropies(data, sections):
    """Bits per byte (0-8) of each section, from bytes spread evenly over all of it."""
    spans = [(at, max(0, min(at + size, len(data)) - at)) for *_, at, size in sections]
    # Sections can overlap, so what's counted is bounded by the file too. An odd step doesn't fall in with UTF-16.
    step = -(-sum(size for _, size in spans) // max(1, min(COUNTED, len(data)))) | 1
    out = []
    for at, size in spans:
        counts = Counter(data[at:at + size:step])
        total = counts.total()
        out.append(sum(n / total * math.log2(total / n) for n in counts.values()))
    return out


def _valid_ip_port(text):
    host, _, port_s = text.rpartition(":")
    if not port_s.isdigit():
        return False
    port = int(port_s)
    if not (1 <= port <= 65535):
        return False
    parts = host.split(".")
    if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
        return False
    return host not in ("0.0.0.0", "127.0.0.1")


def _format_contact(text):
    """Return a safe host/label representation with no URL path or secret token."""
    lower = text.lower()
    if "api.telegram.org/bot" in lower:
        return "api.telegram.org (Telegram bot)", True
    if "discordapp.com/api/webhooks" in lower:
        return "discordapp.com (Discord webhook)", True
    if "discord.com/api/webhooks" in lower:
        return "discord.com (Discord webhook)", True
    if "pastebin.com/raw" in lower:
        return "pastebin.com (raw paste)", True
    if re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}:\d{2,5}", text):
        return (text, True) if _valid_ip_port(text) else (None, False)
    if re.match(r"https?://", text, re.I):
        authority = text.split("://", 1)[1].split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
        if "@" in authority:
            authority = authority.rsplit("@", 1)[1]
        authority = authority.lower()
        if not re.fullmatch(r"[a-z0-9-]+(?:\.[a-z0-9-]+)+(?::\d{1,5})?", authority):
            return None, False  # only a plain host name (and port) reaches the advice, never other text
        return authority, False
    return None, False


def contact_strings(data, limit=3):
    """Up to limit notable network hosts/labels embedded as ASCII or UTF-16LE strings in data."""
    if not data:
        return []
    candidates = []
    remaining = MAX_CONTACT_MATCHES

    def _collect(regex, encoding):
        nonlocal remaining
        for m in regex.finditer(data):
            if remaining <= 0:
                break
            candidates.append(m.group(0).decode(encoding, "ignore"))
            remaining -= 1

    if remaining > 0 and (b"://" in data or b"telegram" in data or b"discord" in data or b"pastebin" in data):
        _collect(CONTACTS_ASCII, "ascii")
    if remaining > 0:
        _collect(CONTACTS_IP, "ascii")
    if remaining > 0 and any(h in data for h in _WIDE_HINTS):
        _collect(CONTACTS_WIDE, "utf-16-le")

    notable, other, seen = [], [], set()
    for raw in candidates:
        text = raw.strip().rstrip(".,;:'\")>]}")
        if len(text) < 6 or BENIGN_CONTACT.search(text):
            continue
        label, is_notable = _format_contact(text)
        if not label or label in seen:
            continue
        seen.add(label)
        (notable if is_notable else other).append(label[:160])
        if len(notable) >= limit:
            break
    return (notable + other)[:limit]


def imports(data, directory, sections, wide):
    """Names of the functions a program imports, lowercased, walking at most STEPS entries."""
    if len(directory) < 2 or not directory[1][0]:
        return set()

    def offset(rva):
        for _, start, size, raw_at, raw_size in sections:
            if start <= rva < start + size and rva - start < raw_size:
                return raw_at + rva - start
        return None

    found, at, steps = set(), offset(directory[1][0]), STEPS
    step, high = (8, 1 << 63) if wide else (4, 1 << 31)
    try:
        while steps > 0 and at is not None and at + 20 <= len(data):  # one descriptor per DLL, then all zeros
            lookup, _, _, name_rva, thunks = struct.unpack_from("<IIIII", data, at)
            if not (lookup or name_rva or thunks):
                break
            t = offset(lookup or thunks)
            while steps > 0 and t is not None and t + step <= len(data):
                steps -= 1
                entry = struct.unpack_from("<Q" if wide else "<I", data, t)[0]
                if not entry:
                    break
                n = None if entry & high else offset(entry & 0x7FFFFFFF)  # by name, not by ordinal
                end = data.find(b"\0", n + 2, n + 260) if n is not None else -1
                if end != -1:
                    found.add(data[n + 2:end].decode("latin-1").lower())
                t += step
            at += 20
            steps -= 1
    except (struct.error, IndexError):
        pass
    return found


def version_strings(data):
    """The version resource's strings ("OriginalFilename": "AnyDesk.exe"), read from each String structure's
    lengths inside VS_VERSION_INFO: wLength, wValueLength (in characters), wType, key, padding, value."""
    start = data.find("VS_VERSION_INFO".encode("utf-16-le"))
    if start == -1:
        return {}
    start -= 6
    end = start + (struct.unpack_from("<H", data, start)[0] if start >= 0 else 0)
    out = {}
    for key in VERSION_KEYS:
        m = data.find(key.encode("utf-16-le") + b"\0\0", start, end)
        if m < 6:
            continue
        header = m - 6
        chars = struct.unpack_from("<H", data, header + 2)[0]
        value = m + len(key) * 2 + 2
        value += -(value - header) % 4
        out[key] = data[value:value + chars * 2].decode("utf-16-le", "replace").split("\0")[0].strip()
    return {k: v for k, v in out.items() if v}
