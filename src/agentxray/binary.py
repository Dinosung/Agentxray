"""Shortcuts and programs, read like a scan: what a Windows shortcut (.lnk) would run, and what a Windows program
(PE) is and asks for, from their bytes, without running anything. Standard library only.

Formats: [MS-SHLLINK] for shortcuts, the PE/COFF specification for programs.
"""

import re
import struct

LNK_HEADER = b"\x4c\0\0\0\x01\x14\x02\0\0\0\0\0\xc0\0\0\0\0\0\0\x46"  # header size and the shell link class ID
SW_SHOWMINNOACTIVE = 7  # a shortcut that opens its window minimized, out of sight
# What makes a shortcut dangerous: it hands a command to an interpreter, fetches from the internet, or hides code
SHELL = re.compile(r"\b(?:powershell|pwsh|mshta|wscript|cscript|rundll32|regsvr32|certutil|bitsadmin|msiexec|curl|wget"
                   r"|conhost|forfiles|schtasks|msbuild|installutil|cmstp|hh)(?:\.exe)?\b|\bcmd(?:\.exe)?\b[^\n]{0,20}/[ckr]\b",
                   re.I)
REMOTE = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>|]+|\\\\[\w.-]+@?\w*\\[^\s\"'|]+", re.I)
ENCODED = re.compile(r"\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand|ec)\s+[A-Za-z0-9+/=]{16,}", re.I)
# Remote-control programs scammers rename ("稅務通告.exe") to take over a computer while "helping"
REMOTE_CONTROL = re.compile(r"anydesk|teamviewer|screenconnect|connectwise control|rustdesk|ultraviewer|todesk"
                            r"|sunlogin|向日葵|splashtop|supremo|aeroadmin|ammyy|remote ?utilities|netsupport|atera"
                            r"|logmein|getscreen|dwservice|radmin|quick ?assist", re.I)
PACKERS = {"upx0", "upx1", "upx2", ".aspack", ".adata", ".themida", ".winlice", ".vmp0", ".vmp1", ".mpress1",
           ".mpress2", ".enigma1", ".enigma2", ".petite", ".nsp0", ".nsp1", "pec2", ".perplex", ".yp", ".boom"}
INJECT = {"virtualallocex", "writeprocessmemory", "createremotethread", "ntunmapviewofsection", "zwunmapviewofsection",
          "queueuserapc", "setthreadcontext", "ntwritevirtualmemory", "rtlcreateuserthread"}
DOWNLOAD = {"urldownloadtofilea", "urldownloadtofilew", "internetopenurla", "internetopenurlw", "winhttpopen",
            "internetreadfile", "httpsendrequesta", "httpsendrequestw"}
KEYS = {"setwindowshookexa", "setwindowshookexw", "getasynckeystate", "getkeystate", "registerrawinputdevices"}
VERSION_KEYS = ("OriginalFilename", "InternalName", "ProductName", "FileDescription", "CompanyName")
OVERLAY = 1024 * 1024  # bytes after a program's last section: an installer's payload, or a hidden one
MAX_IMPORTS = 4096


def shortcut(data):
    """What a .lnk would run: {"target", "arguments", "icon", "minimized"}, or None if it isn't a shortcut."""
    if not data.startswith(LNK_HEADER):
        return None
    try:
        flags = struct.unpack_from("<I", data, 0x14)[0]
        show = struct.unpack_from("<I", data, 0x3C)[0]
        at = 0x4C
        if flags & 0x1:  # a target ID list: shell items, whose names are read below only as a fallback
            idlist = data[at + 2:at + 2 + struct.unpack_from("<H", data, at)[0]]
            at += 2 + len(idlist)
        else:
            idlist = b""
        target = ""
        if flags & 0x2:  # link info: the target's local path
            size, header = struct.unpack_from("<II", data, at)
            info = data[at:at + size]
            base = struct.unpack_from("<I", info, 0x10)[0]
            if header >= 0x24 and struct.unpack_from("<I", info, 0x1C)[0]:
                target = utf16z(info, struct.unpack_from("<I", info, 0x1C)[0])
            elif base:
                target = info[base:info.find(b"\0", base)].decode("latin-1")
            at += size
        unicode = flags & 0x80
        strings = {}
        for bit, key in ((0x4, "name"), (0x8, "relative"), (0x10, "workdir"), (0x20, "arguments"), (0x40, "icon")):
            if flags & bit:
                count = struct.unpack_from("<H", data, at)[0]
                size = count * 2 if unicode else count
                raw = data[at + 2:at + 2 + size]
                strings[key] = raw.decode("utf-16-le", "replace") if unicode else raw.decode("latin-1")
                at += 2 + size
        env = data.find(b"\x14\x03\0\0\x01\0\0\xa0", at)  # environment-variable block: a target like %COMSPEC%
        if env != -1:
            target = target or utf16z(data, env + 8 + 260) or data[env + 8:data.find(b"\0", env + 8)].decode("latin-1")
        target = target or strings.get("relative", "") or idlist_names(idlist)
    except (struct.error, IndexError, ValueError):
        return None
    return {"target": target.strip(), "arguments": strings.get("arguments", "").strip(), "icon": strings.get("icon", ""),
            "minimized": show == SW_SHOWMINNOACTIVE}


def utf16z(data, at):
    end = at
    while end + 1 < len(data) and data[end:end + 2] != b"\0\0":
        end += 2
    return data[at:end].decode("utf-16-le", "replace")


def idlist_names(idlist):
    """The file names in a target ID list, as a last resort: shell items carry them in ASCII or UTF-16."""
    names = re.findall(rb"[\x20-\x7e]{4,}\.(?:exe|com|bat|cmd|ps1|vbs|js|hta|dll)", idlist, re.I)
    return names[-1].decode("latin-1") if names else ""


def dangerous_command(link):
    """The reason a shortcut's command is dangerous, or None."""
    command = f"{link['target']} {link['arguments']}"
    if ENCODED.search(command):
        return "encoded"
    if REMOTE.search(link["arguments"]):
        return "remote"
    if SHELL.search(command):
        return "shell"
    if len(link["arguments"]) > 1000 or re.search(r"\s{40,}", link["arguments"]):
        return "padded"  # padding pushes the real command out of the Properties box
    return None


def program_facts(data):
    """What a Windows program is and asks for, or None if it isn't one. Reads headers, sections, imports, the
    version strings and whether it carries a signature; verifies nothing, runs nothing."""
    try:
        at = struct.unpack_from("<I", data, 0x3C)[0]
        if data[at:at + 4] != b"PE\0\0":
            return None
        count, = struct.unpack_from("<H", data, at + 6)
        optional_size, characteristics = struct.unpack_from("<HH", data, at + 20)
        opt = at + 24
        magic = struct.unpack_from("<H", data, opt)[0]
        wide = magic == 0x20B
        dirs = opt + (112 if wide else 96)
        ndirs = struct.unpack_from("<I", data, dirs - 4)[0]
        directory = [struct.unpack_from("<II", data, dirs + 8 * i) for i in range(min(ndirs, 16))]
        sections = []
        table = opt + optional_size
        for i in range(min(count, 96)):
            s = table + 40 * i
            name = data[s:s + 8].rstrip(b"\0").decode("latin-1").lower()
            vsize, rva, raw_size, raw_at = struct.unpack_from("<IIII", data, s + 8)
            sections.append((name, rva, max(vsize, raw_size), raw_at, raw_size))
    except (struct.error, IndexError):
        return None
    cert_at, cert_size = directory[4] if len(directory) > 4 else (0, 0)
    end = max((raw_at + raw_size for _, _, _, raw_at, raw_size in sections), default=len(data))
    overlay = max(0, len(data) - end - (cert_size if cert_at >= end else 0))
    return {"dll": bool(characteristics & 0x2000), "signed": cert_size > 0 and cert_at + cert_size <= len(data),
            "packers": sorted({n for n, *_ in sections} & PACKERS), "overlay": overlay,
            "imports": imports(data, directory, sections, wide), "version": version_strings(data)}


def imports(data, directory, sections, wide):
    """Names of the functions a program imports, lowercased."""
    if len(directory) < 2 or not directory[1][0]:
        return set()

    def offset(rva):
        for _, start, size, raw_at, raw_size in sections:
            if start <= rva < start + size and rva - start < raw_size:
                return raw_at + rva - start
        return None

    found, at = set(), offset(directory[1][0])
    try:
        for _ in range(256):  # import descriptors, one per DLL, ending with an all-zero one
            if at is None or at + 20 > len(data):
                break
            lookup, _, _, name_rva, thunks = struct.unpack_from("<IIIII", data, at)
            if not (lookup or name_rva or thunks):
                break
            t = offset(lookup or thunks)
            step, high = (8, 1 << 63) if wide else (4, 1 << 31)
            while t is not None and t + step <= len(data) and len(found) < MAX_IMPORTS:
                entry = struct.unpack_from("<Q" if wide else "<I", data, t)[0]
                if not entry:
                    break
                if not entry & high:  # by name, not by ordinal
                    n = offset(entry & 0x7FFFFFFF)
                    if n is not None:
                        found.add(data[n + 2:data.find(b"\0", n + 2, n + 260)].decode("latin-1").lower())
                t += step
            at += 20
    except (struct.error, IndexError):
        pass
    return found


def version_strings(data):
    """The version resource's strings ("OriginalFilename": "AnyDesk.exe"): UTF-16 key, padding, UTF-16 value."""
    out = {}
    for key in VERSION_KEYS:
        m = re.search(re.escape(key.encode("utf-16-le")) + rb"\0\0(?:\0\0)?((?:[^\0].|\0[^\0]){1,200}?)\0\0", data, re.S)
        if m:
            raw = m.group(1)
            out[key] = raw[: len(raw) // 2 * 2].decode("utf-16-le", "replace").strip()
    return out
