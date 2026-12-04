#!/usr/bin/env python3
"""Size of each ELF member's .strtab + .shstrtab against one tail-merged table
of both (as LLVM writes: section names and symbol names in one .strtab).

    tailmerge.py LIB.a...
"""
import mmap, os, struct, sys
from concurrent.futures import ProcessPoolExecutor
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elfscan import members


def strings(b):
    return set(bytes(b).split(b"\0"))


def merged_size(names):
    rs = sorted((s[::-1] for s in names if s), reverse=True)
    size = 1
    prev = b""
    for r in rs:
        if prev.startswith(r):
            continue
        size += len(r) + 1
        prev = r
    return size


def scan(path):
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    before = after = sep = 0
    for name, hpos, dpos, size in members(m):
        if name in (b"/", b"//", b"/SYM64/"):
            continue
        o = m[dpos:dpos + size]
        if o[:4] != b"\x7fELF":
            continue
        shoff, = struct.unpack_from("<Q", o, 0x28)
        shnum, shstrndx = struct.unpack_from("<HH", o, 0x3C)
        if shnum == 0:
            shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
        if shstrndx == 0xFFFF:
            shstrndx = struct.unpack_from("<I", o, shoff + 0x28)[0]
        hd = [struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64) for i in range(shnum)]
        symtab = next(i for i, h in enumerate(hd) if h[1] == 2)
        st = hd[symtab][6]
        tabs = {st, shstrndx}
        names = set()
        for t in tabs:
            h = hd[t]
            before += h[5]
            names |= strings(o[h[4]:h[4] + h[5]])
        after += merged_size(names)
        if len(tabs) == 1:
            sep += 1
    return before, after, sep


if __name__ == "__main__":
    tb = ta = 0
    with ProcessPoolExecutor(8) as ex:
        for b, a, s in ex.map(scan, sorted(sys.argv[1:], key=os.path.getsize, reverse=True)):
            tb += b
            ta += a
    print(f"strtab+shstrtab {tb:,} -> one tail-merged table {ta:,}; saves {tb-ta:,}")
