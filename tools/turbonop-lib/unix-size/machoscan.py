#!/usr/bin/env python3
"""Byte breakdown of Mach-O static libraries (64-bit little-endian members).

    machoscan.py OUT.json LIB.a...
"""
import json, mmap, os, struct, sys, zlib
from concurrent.futures import ProcessPoolExecutor
from compression import zstd

SKIP = (b"__.SYMDEF", b"__.SYMDEF SORTED", b"__.SYMDEF_64", b"__.SYMDEF_64 SORTED")


def members(m):
    pos, n = 8, len(m)
    while pos + 60 <= n:
        hdr = m[pos:pos + 60]
        name = hdr[:16].rstrip()
        size = int(hdr[48:58])
        dpos = pos + 60
        nl = 0
        if name.startswith(b"#1/"):
            nl = int(name[3:])
            name = bytes(m[dpos:dpos + nl]).rstrip(b"\0")
        yield name, pos, dpos + nl, size - nl, 60 + nl
        pos = dpos + size
        pos += pos & 1


def add(d, k, v):
    d[k] = d.get(k, 0) + v


def strings_into(data, seen, acc):
    for s in bytes(data).split(b"\0"):
        ln = len(s) + 1
        acc[0] += ln
        h = hash(s)
        if h not in seen:
            seen.add(h)
            acc[1] += ln


def scan(path):
    r = {"lib": os.path.basename(path), "file": os.path.getsize(path), "bytes": {}, "count": {}, "members": 0,
         "comp": {"in": 0, "zstd3": 0, "zlib6": 0}}
    b = r["bytes"]
    seen_s, seen_n = set(), set()
    acc_s, acc_n = [0, 0], [0, 0]
    zc = zstd.ZstdCompressor(level=3)
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    mv = memoryview(m)
    for name, hpos, dpos, size, hlen in members(m):
        add(b, "archive_headers", hlen)
        if name in SKIP:
            add(b, "archive_index", size)
            continue
        o = mv[dpos:dpos + size]
        if struct.unpack_from("<I", o, 0)[0] != 0xFEEDFACF:
            add(b, "nonmacho", size)
            continue
        r["members"] += 1
        ncmds, szcmds = struct.unpack_from("<II", o, 16)
        add(b, "header+loadcmds", 32 + szcmds)
        used = 32 + szcmds
        p = 32
        for _ in range(ncmds):
            cmd, csz = struct.unpack_from("<II", o, p)
            if cmd == 0x19:
                nsects = struct.unpack_from("<I", o, p + 64)[0]
                for k in range(nsects):
                    s = p + 72 + k * 80
                    sn = bytes(o[s:s + 16]).rstrip(b"\0").decode()
                    seg = bytes(o[s + 16:s + 32]).rstrip(b"\0").decode()
                    size_, off, align, reloff, nreloc, flags = struct.unpack_from("<QIIIII", o, s + 40)
                    typ = flags & 0xFF
                    kind = sn if seg in ("__DWARF", "__LD") or sn.startswith("__apple") else (
                        "__text" if sn == "__text" else "__eh_frame" if sn == "__eh_frame" else
                        "__gcc_except_tab" if sn.startswith("__gcc_except") else
                        "__cstring" if sn == "__cstring" else "__const" if sn == "__const" else
                        "data" if seg == "__DATA" else "text_other")
                    if typ not in (1, 0x0C, 0x12):  # zerofill
                        add(b, kind, size_)
                        used += size_
                    add(r["count"], kind, 1)
                    if nreloc:
                        add(b, "reloc:" + ("debug" if seg == "__DWARF" else kind), nreloc * 8)
                        used += nreloc * 8
                    if seg == "__DWARF":
                        raw = bytes(o[off:off + size_])
                        r["comp"]["in"] += size_
                        r["comp"]["zstd3"] += min(size_, len(zc.compress(raw, mode=zstd.ZstdCompressor.FLUSH_FRAME)) + 24)
                        r["comp"]["zlib6"] += min(size_, len(zlib.compress(raw, 6)) + 24)
                        if sn == "__debug_str":
                            strings_into(raw, seen_s, acc_s)
            elif cmd == 0x2:
                symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", o, p + 8)
                add(b, "symtab", nsyms * 16)
                add(b, "strtab", strsize)
                used += nsyms * 16 + strsize
                strings_into(o[stroff:stroff + strsize], seen_n, acc_n)
            elif cmd == 0xB:
                nind = struct.unpack_from("<I", o, p + 60)[0]
                add(b, "indirectsym", nind * 4)
                used += nind * 4
            elif cmd in (0x29, 0x2E):
                dsz = struct.unpack_from("<I", o, p + 12)[0]
                add(b, "data_in_code" if cmd == 0x29 else "loh", dsz)
                used += dsz
            p += csz
        add(b, "padding", size - used)
    r["dup"] = {"debug_str": acc_s, "strtab": acc_n}
    return r


def main():
    out, libs = sys.argv[1], sorted(sys.argv[2:], key=os.path.getsize, reverse=True)
    res = []
    with ProcessPoolExecutor(int(os.environ.get("JOBS", os.cpu_count()))) as ex:
        for r in ex.map(scan, libs):
            res.append(r)
    T = {"file": 0, "bytes": {}, "comp": {}, "dup": {}}
    for r in res:
        T["file"] += r["file"]
        for k, v in r["bytes"].items():
            add(T["bytes"], k, v)
        for k, v in r["comp"].items():
            add(T["comp"], k, v)
        for k, v in r["dup"].items():
            a = T["dup"].setdefault(k, [0, 0])
            a[0] += v[0]; a[1] += v[1]
    json.dump({"total": T, "libs": res}, open(out, "w"), indent=1)
    print(json.dumps(T, indent=1))


if __name__ == "__main__":
    main()
