"""Test files built in memory: Windows shortcuts and programs with only the headers the checks read. None of them
runs: the programs' code is a few zero bytes, and the shortcuts point at commands that are never executed."""

import struct

from agentxray.binary import LNK_HEADER


def lnk(target="", arguments="", icon="", minimized=False, relative=""):
    """A shortcut with a local target path (link info), and Unicode strings for arguments and icon."""
    flags = 0x80  # IsUnicode
    body = b""
    if target:
        flags |= 0x2
        path = target.encode("latin-1") + b"\0"
        header = 0x1C
        # LinkInfo: size, header size, flags, volume id offset, local base path offset, net offset, suffix offset
        size = header + len(path) + 1
        info = struct.pack("<IIIIIII", size, header, 1, 0, header, 0, header + len(path)) + path + b"\0"
        body += info
    strings = b""
    for bit, text in ((0x8, relative), (0x20, arguments), (0x40, icon)):
        if text:
            flags |= bit
            strings += struct.pack("<H", len(text)) + text.encode("utf-16-le")
    head = bytearray(LNK_HEADER + b"\0" * (0x4C - len(LNK_HEADER)))
    struct.pack_into("<I", head, 0x14, flags)
    struct.pack_into("<I", head, 0x3C, 7 if minimized else 1)
    return bytes(head) + body + strings + b"\0\0\0\0"


def version_block(strings):
    """A VS_VERSION_INFO resource holding String structures: wLength, wValueLength (characters), wType, the
    UTF-16 key, padding to 4 bytes, then the UTF-16 value."""
    def entry(key, value=b"", chars=0):
        out = struct.pack("<HHH", 0, chars, 1) + key.encode("utf-16-le") + b"\0\0"
        out += b"\0" * (-len(out) % 4) + value
        out += b"\0" * (-len(out) % 4)
        return struct.pack("<H", len(out)) + out[2:]
    body = b"".join(entry(k, v.encode("utf-16-le") + b"\0\0", len(v) + 1) for k, v in strings.items())
    whole = entry("VS_VERSION_INFO") + body
    return struct.pack("<H", len(whole)) + whole[2:]


def pe(imports=(), section_names=(".text", ".rdata"), version=None, signed=False, overlay=0, wide=True, dll=False,
       contents={}, managed=False):
    """A Windows program: DOS header, PE header, sections, an import table and optional version strings.
    contents holds the bytes of sections by name; the first section is the one with the code."""
    file_align = 0x200
    names = list(section_names)
    rdata_index = 1 if len(names) > 1 else 0
    # .rdata holds the import table: descriptors, then lookup entries, then hint/name entries, then DLL names
    rva = 0x1000 * (rdata_index + 1)
    step = 8 if wide else 4
    by_dll = {}
    for dll_name, func in imports:
        by_dll.setdefault(dll_name, []).append(func)
    desc_size = 20 * (len(by_dll) + 1)
    lookups, hints, dll_names = b"", b"", b""
    lookup_at = rva + desc_size
    total_lookups = sum(len(f) + 1 for f in by_dll.values()) * step
    hint_at = lookup_at + total_lookups
    hint_entries = []
    for funcs in by_dll.values():
        for f in funcs:
            entry = struct.pack("<H", 0) + f.encode() + b"\0"
            if len(entry) % 2:
                entry += b"\0"
            hint_entries.append(hint_at + len(hints))
            hints += entry
    name_at = hint_at + len(hints)
    descriptors, i, li = b"", 0, 0
    for dll_name, funcs in by_dll.items():
        first = lookup_at + li * step
        for _ in funcs:
            lookups += struct.pack("<Q" if wide else "<I", hint_entries[i])
            i += 1
            li += 1
        lookups += b"\0" * step
        li += 1
        descriptors += struct.pack("<IIIII", first, 0, 0, name_at + len(dll_names), first)
        dll_names += dll_name.encode() + b"\0"
    descriptors += b"\0" * 20
    rdata = descriptors + lookups + hints + dll_names + (b"\0\0" + version_block(version) if version else b"")
    sections = []
    for n, name in enumerate(names):
        content = rdata if n == rdata_index else contents.get(name, b"\0" * 16)
        raw = content + b"\0" * (-len(content) % file_align or (file_align if not content else 0))
        sections.append((name, 0x1000 * (n + 1), raw))
    opt_size = 240 if wide else 224
    pe_at = 0x40
    headers_end = pe_at + 24 + opt_size + 40 * len(sections)
    raw_at = -(-headers_end // file_align) * file_align
    table, data, cursor = b"", b"", raw_at
    for name, srva, raw in sections:
        table += name.encode("latin-1")[:8].ljust(8, b"\0") + struct.pack("<IIII", len(raw), srva, len(raw), cursor)
        table += b"\0" * 12 + struct.pack("<I", 0x60000020 if srva == 0x1000 else 0x40000040)
        data += raw
        cursor += len(raw)
    dirs = [(0, 0)] * 16
    dirs[14] = (0x1000, 72) if managed else (0, 0)
    dirs[1] = (rva, desc_size) if imports else (0, 0)
    end = cursor + overlay
    cert = b"\0" * 64 if signed else b""
    if signed:
        dirs[4] = (end, len(cert))
    optional = bytearray(opt_size)
    struct.pack_into("<H", optional, 0, 0x20B if wide else 0x10B)
    struct.pack_into("<I", optional, 108 if wide else 92, 16)
    for n, (a, s) in enumerate(dirs):
        struct.pack_into("<II", optional, (112 if wide else 96) + 8 * n, a, s)
    coff = struct.pack("<HHIIIHH", 0x8664 if wide else 0x14C, len(sections), 0, 0, 0, opt_size,
                       0x2022 if dll else 0x22)
    dos = bytearray(pe_at)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, pe_at)
    head = bytes(dos) + b"PE\0\0" + coff + bytes(optional) + table
    return head + b"\0" * (raw_at - len(head)) + data + b"\x07" * overlay + cert
