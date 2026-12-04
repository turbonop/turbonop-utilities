#!/usr/bin/env python3
"""CPU cost of compressing (and decompressing) the .debug_* sections of a library's members.

    compbench.py LIB.a
"""
import mmap, struct, sys, time, zlib
from compression import zstd
sys.path.insert(0, __file__.rsplit("/", 1)[0])
from elfscan import members

secs = []
with open(sys.argv[1], "rb") as f:
    m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
for name, hpos, dpos, size in members(m):
    if name in (b"/", b"//", b"/SYM64/"):
        continue
    o = m[dpos:dpos + size]
    shoff, = struct.unpack_from("<Q", o, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", o, 0x3C)
    if shnum == 0:
        shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
    if shstrndx == 0xFFFF:
        shstrndx = struct.unpack_from("<I", o, shoff + 0x28)[0]
    hd = [struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64) for i in range(shnum)]
    so = hd[shstrndx][4]
    for h in hd:
        nm = o[so + h[0]:so + h[0] + 32].split(b"\0", 1)[0]
        if nm.startswith(b".debug_") and h[1] != 4:
            secs.append(o[h[4]:h[4] + h[5]])
total = sum(map(len, secs))
print(f"{len(secs)} sections, {total/1e6:.1f} MB")
for name, comp, dec in [
    ("zstd1", lambda b: zstd.compress(b, 1), zstd.decompress),
    ("zstd3", lambda b: zstd.compress(b, 3), zstd.decompress),
    ("zstd9", lambda b: zstd.compress(b, 9), zstd.decompress),
    ("zlib1", lambda b: zlib.compress(b, 1), zlib.decompress),
    ("zlib6", lambda b: zlib.compress(b, 6), zlib.decompress),
]:
    t0 = time.process_time()
    out = [comp(s) for s in secs]
    t1 = time.process_time()
    for c in out:
        dec(c)
    t2 = time.process_time()
    cs = sum(map(len, out)) + 24 * len(out)
    print(f"{name}: {cs/1e6:.1f} MB ({cs/total:.3f}); compress {total/1e6/(t1-t0):.0f} MB/s per core; decompress {total/1e6/(t2-t1):.0f} MB/s per core")
