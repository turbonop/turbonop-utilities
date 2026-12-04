#!/usr/bin/env python3
"""Compresses the .debug_* sections of every ELF64 LE member of archives
(SHF_COMPRESSED, Elf64_Chdr; ELFCOMPRESS_ZSTD or ZLIB), laying each member
out afresh, and writes the archive again with llvm-ar (deterministic).

    zcomp.py zstd|zlib LEVEL OUTDIR LIB.a...
"""
import os, shutil, struct, subprocess, sys, tempfile, zlib
from concurrent.futures import ProcessPoolExecutor
from compression import zstd
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from elfscan import members

AR = os.path.expanduser("~/tlcorpus/build-release/bin/llvm-ar")
kind, level, outdir = sys.argv[1], int(sys.argv[2]), sys.argv[3]


def compress_member(o):
    if o[:4] != b"\x7fELF" or o[4] != 2 or o[5] != 1:
        return o
    shoff, = struct.unpack_from("<Q", o, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", o, 0x3C)
    if shnum == 0:
        shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
    if shstrndx == 0xFFFF:
        shstrndx = struct.unpack_from("<I", o, shoff + 0x28)[0]
    hd = [list(struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64)) for i in range(shnum)]
    so = hd[shstrndx][4]
    out = bytearray(o[:64])
    for i, h in enumerate(hd):
        if i == 0 or h[1] == 8:  # NULL, NOBITS
            continue
        data = o[h[4]:h[4] + h[5]]
        nm = o[so + h[0]:so + h[0] + 16].split(b"\0", 1)[0]
        if nm.startswith(b".debug_") and h[1] != 4 and not h[2] & 0x800 and h[5] > 0:
            c = zstd.compress(data, level) if kind == "zstd" else zlib.compress(data, level)
            chdr = struct.pack("<IIQQ", 2 if kind == "zstd" else 1, 0, h[5], max(h[8], 1))
            if len(c) + 24 < h[5]:
                data = chdr + c
                h[2] |= 0x800
                h[5] = len(data)
                h[8] = 8
        al = max(h[8], 1)
        while len(out) % al:
            out.append(0)
        h[4] = len(out)
        out += data
    while len(out) % 8:
        out.append(0)
    newshoff = len(out)
    for h in hd:
        out += struct.pack("<IIQQQQIIQQ", *h)
    struct.pack_into("<Q", out, 0x28, newshoff)
    return bytes(out)


def one(path):
    with open(path, "rb") as f:
        m = f.read()
    tmp = tempfile.mkdtemp(dir=outdir)
    files = []
    for k, (name, hpos, dpos, size) in enumerate(members(m)):
        if name in (b"/", b"//", b"/SYM64/"):
            continue
        nm = name.decode().rstrip("/")
        if nm.startswith("/"):  # long name: look up in //
            j = m.find(b"//", 8)
            lo = m[j + 60:]
            off = int(nm[1:])
            nm = lo[off:lo.index(b"/\n", off)].decode()
        d = os.path.join(tmp, str(k))
        os.mkdir(d)
        p = os.path.join(d, nm)
        with open(p, "wb") as f:
            f.write(compress_member(m[dpos:dpos + size]))
        files.append(p)
    dst = os.path.join(outdir, os.path.basename(path))
    if os.path.exists(dst):
        os.unlink(dst)
    subprocess.run([AR, "qcD", dst] + files, check=True)
    subprocess.run([AR, "sD", dst], check=True)
    shutil.rmtree(tmp)
    return os.path.getsize(path), os.path.getsize(dst)


if __name__ == "__main__":
    os.makedirs(outdir, exist_ok=True)
    a = b = 0
    with ProcessPoolExecutor(8) as ex:
        for x, y in ex.map(one, sorted(sys.argv[4:], key=os.path.getsize, reverse=True)):
            a += x
            b += y
    print(f"{kind} {level}: {a:,} -> {b:,} ({100*(a-b)/a:.1f}% smaller)")
