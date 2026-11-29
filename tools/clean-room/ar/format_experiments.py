#!/usr/bin/env python3
"""Clean-room evidence for docs/clean-room/ar-format.md.

Runs GNU ar/ranlib (binutils) and llvm-ar/llvm-ranlib on inputs this script
builds itself, parses the archives they write, prints the observed facts for
every experiment ID and checks them against the values the specification
states.  Exits non-zero if any check fails.

Only black-box observation is used: no tool source is consulted here.

Usage (inside WSL):  python3 format_experiments.py [--large] [--keep] [IDS...]
  --large   also run E-SYM64-GNU (writes a > 4 GiB archive; needs ~9 GiB free)
  --keep    keep the temporary directory
  IDS       run only these experiment IDs (e.g. E05 E09)

E28 needs g++.

Environment: LLVM_BIN (dir with llvm-ar, llvm-ranlib, llvm-mc, clang; default
~/tlcorpus/build-clang/bin), GNU_AR, GNU_RANLIB, SYS_CLANG (clang
whose bitcode the installed LLVMgold plugin reads; default /usr/bin/clang).
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time

LLVM_BIN = os.environ.get("LLVM_BIN", os.path.expanduser("~/tlcorpus/build-clang/bin"))
GNU_AR = os.environ.get("GNU_AR", "ar")
GNU_RANLIB = os.environ.get("GNU_RANLIB", "ranlib")
LLVM_AR = os.path.join(LLVM_BIN, "llvm-ar")
LLVM_RANLIB = os.path.join(LLVM_BIN, "llvm-ranlib")
LLVM_MC = os.path.join(LLVM_BIN, "llvm-mc")
CLANG = os.path.join(LLVM_BIN, "clang")
SYS_CLANG = os.environ.get("SYS_CLANG", "/usr/bin/clang")
GCC = os.environ.get("GCC", "gcc")
GAS = os.environ.get("GAS", "as")

TOOLS = {"gnu": GNU_AR, "llvm": LLVM_AR}
RANLIBS = {"gnu": GNU_RANLIB, "llvm": LLVM_RANLIB}

FAILURES = []
EXPERIMENTS = []


# --------------------------------------------------------------------------
# reporting


def expect(what, got, want):
    ok = got == want
    tag = "ok  " if ok else "FAIL"
    line = "    [%s] %s: %r" % (tag, what, got)
    if not ok:
        line += "\n           expected: %r" % (want,)
        FAILURES.append((CURRENT[0], what))
    print(line)
    return ok


def note(text):
    print("    " + text)


def experiment(eid, title):
    def deco(fn):
        EXPERIMENTS.append((eid, title, fn))
        return fn
    return deco


CURRENT = [None]


# --------------------------------------------------------------------------
# running tools


def run(cmd, cwd=None, env=None, check=True, inp=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    p = subprocess.run(cmd, cwd=cwd, env=e, input=inp, stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE)
    if check and p.returncode != 0:
        raise RuntimeError("command failed (%d): %s\n%s%s" % (
            p.returncode, " ".join(cmd), p.stdout.decode(errors="replace"),
            p.stderr.decode(errors="replace")))
    return p


def ar(tool, args, cwd, env=None, check=True):
    return run([TOOLS[tool]] + list(args), cwd=cwd, env=env, check=check)


def make(tool, ops, archive, files, cwd, extra=(), env=None):
    """Create `archive` from scratch with `ar <ops> archive files`."""
    path = os.path.join(cwd, archive)
    if os.path.exists(path):
        os.remove(path)
    ar(tool, list(extra) + [ops, archive] + list(files), cwd, env=env)
    return read(path)


def read(path):
    with open(path, "rb") as f:
        return f.read()


def write(path, data, mode=None, mtime=None):
    with open(path, "wb") as f:
        f.write(data if isinstance(data, bytes) else data.encode())
    if mode is not None:
        os.chmod(path, mode)
    if mtime is not None:
        os.utime(path, (mtime, mtime))
    return path


def asm_gas(path, src):
    s = path + ".s"
    write(s, src)
    run([GAS, "-o", path, s])
    return path


def asm_mc(path, src, triple):
    s = path + ".s"
    write(s, src)
    run([LLVM_MC, "-triple", triple, "-filetype=obj", "-o", path, s])
    return path


def hexs(b):
    return b.hex()


# --------------------------------------------------------------------------
# archive parsing (independent reader used to inspect the tools' output)


class Member:
    pass


def dec(field):
    s = field.decode("latin1").strip(" ")
    return s


def parse_archive(data):
    """Parse a GNU/SysV, BSD/Darwin or thin archive into a list of Members.

    Every member records: off (header offset), hdr (the 60 bytes), raw name
    field, date/uid/gid/mode/size field strings, fmag, the resolved name, the
    data offset and its data (None for thin non-special members), and the
    padding bytes that follow the data.
    """
    magic = data[:8]
    assert magic in (b"!<arch>\n", b"!<thin>\n"), magic
    thin = magic == b"!<thin>\n"
    pos = 8
    out = []
    strtab = None
    while pos < len(data):
        h = data[pos:pos + 60]
        assert len(h) == 60, ("short header", pos)
        m = Member()
        m.off = pos
        m.hdr = h
        m.name_field = h[0:16]
        m.date = h[16:28]
        m.uid = h[28:34]
        m.gid = h[34:40]
        m.mode = h[40:48]
        m.size_field = h[48:58]
        m.fmag = h[58:60]
        m.size = int(dec(m.size_field))
        nf = m.name_field.decode("latin1").rstrip(" ")
        m.special = nf in ("/", "//", "/SYM64/", "/<ECSYMBOLS>/")
        m.inline_name_len = 0
        dpos = pos + 60
        if nf.startswith("#1/"):
            n = int(nf[3:])
            m.inline_name_len = n
            m.name = data[dpos:dpos + n].rstrip(b"\0").decode("latin1")
            m.inline_name_raw = data[dpos:dpos + n]
        elif m.special:
            m.name = nf
        elif nf.startswith("/"):
            ref = nf[1:]
            if ":" in ref:  # GNU thin: /<name offset>:<header offset in nested archive>
                ref, nested = ref.split(":", 1)
                m.nested_off = int(nested)
            o = int(ref)
            m.strtab_off = o
            end = o
            while end < len(strtab) and strtab[end:end + 1] not in (b"\n", b"\0"):
                end += 1
            ent = strtab[o:end]
            m.name = ent[:-1].decode("latin1") if ent.endswith(b"/") else ent.decode("latin1")
        else:
            m.name = nf[:-1] if nf.endswith("/") else nf
        m.data_off = dpos
        if thin and not m.special:
            m.data = None
            stored = 0
        else:
            m.data = data[dpos:dpos + m.size]
            stored = m.size
        if nf == "//":
            strtab = m.data
        end = dpos + stored
        # one padding byte after odd-sized data (the next header is 2-aligned)
        npos = end + (end & 1)
        m.pad = data[end:npos]
        out.append(m)
        pos = npos
    return magic, out


def regular(members):
    return [m for m in members if not m.special and not m.name.startswith("__.SYMDEF")]


def parse_gnu_symtab(d, is64=False):
    w = 8 if is64 else 4
    fmt = ">Q" if is64 else ">I"
    n = struct.unpack(fmt, d[:w])[0]
    offs = [struct.unpack(fmt, d[w + i * w:w + (i + 1) * w])[0] for i in range(n)]
    strs = d[w + n * w:]
    names = []
    p = 0
    for _ in range(n):
        e = strs.index(b"\0", p)
        names.append(strs[p:e].decode("latin1"))
        p = e + 1
    return list(zip(names, offs)), strs[p:]


def parse_bsd_symdef(d, is64=False):
    w = 8 if is64 else 4
    fmt = "<Q" if is64 else "<I"
    ranlib_size = struct.unpack(fmt, d[:w])[0]
    n = ranlib_size // (2 * w)
    ents = []
    for i in range(n):
        strx, off = struct.unpack("<QQ" if is64 else "<II", d[w + i * 2 * w:w + (i + 1) * 2 * w])
        ents.append((strx, off))
    p = w + ranlib_size
    strsize = struct.unpack(fmt, d[p:p + w])[0]
    strs = d[p + w:p + w + strsize]
    tail = d[p + w + strsize:]
    out = []
    for strx, off in ents:
        e = strs.index(b"\0", strx)
        out.append((strs[strx:e].decode("latin1"), off))
    return out, ranlib_size, strsize, strs, tail


def index_of(data):
    """Return (kind, [(symbol, member name)], members) for an archive image."""
    magic, ms = parse_archive(data)
    by_off = {m.off: m for m in ms}
    if not ms:
        return None, [], ms
    first = ms[0]
    if first.name == "/" :
        ents, _ = parse_gnu_symtab(first.data)
        return "gnu", [(s, by_off[o].name) for s, o in ents], ms
    if first.name == "/SYM64/":
        ents, _ = parse_gnu_symtab(first.data, True)
        return "gnu64", [(s, by_off[o].name) for s, o in ents], ms
    if first.name in ("__.SYMDEF", "__.SYMDEF SORTED", "__.SYMDEF_64", "__.SYMDEF_64 SORTED"):
        is64 = "_64" in first.name
        ents = parse_bsd_symdef(first.data[first.inline_name_len:] if first.inline_name_len else first.data, is64)[0]
        return first.name, [(s, by_off[o].name) for s, o in ents], ms
    return None, [], ms


def syms(tool, objs, cwd, name="idx.a", ops="rc", extra=()):
    data = make(tool, ops, name, objs, cwd, extra=extra)
    kind, ents, _ = index_of(data)
    return kind, [s for s, _ in ents]


# --------------------------------------------------------------------------
# object file generators (exact control over every symbol attribute)

EM_386, EM_PPC64, EM_ARM, EM_X86_64, EM_AARCH64, EM_RISCV, EM_CSKY = 3, 21, 40, 62, 183, 243, 252
STB = {"LOCAL": 0, "GLOBAL": 1, "WEAK": 2, "GNU_UNIQUE": 10, "LOOS+1": 11, "HIOS": 12, "LOPROC": 13, "HIPROC": 15}
STT = {"NOTYPE": 0, "OBJECT": 1, "FUNC": 2, "SECTION": 3, "FILE": 4, "COMMON": 5, "TLS": 6,
       "GNU_IFUNC": 10, "LOOS+1": 11, "HIOS": 12, "LOPROC": 13, "HIPROC": 15}
STV = {"DEFAULT": 0, "INTERNAL": 1, "HIDDEN": 2, "PROTECTED": 3}
SHNDX = {"UNDEF": 0, "text": 1, "data": 2, "bss": 3, "tbss": 4, "ABS": 0xFFF1, "COMMON": 0xFFF2}


def elf_obj(path, symbols, machine=EM_X86_64, is64=True, little=True, eflags=0):
    """Write an ELF relocatable object.

    symbols: list of (name, bind, type, shndx, vis) using the keys above (or
    ints).  Locals are moved before non-locals (stable), as ELF requires.
    """
    E = "<" if little else ">"
    def i(v, table):
        return table[v] if isinstance(v, str) else v
    sy = [(n, i(b, STB), i(t, STT), i(s, SHNDX), i(v, STV)) for (n, b, t, s, v) in symbols]
    sy = [x for x in sy if x[1] == 0] + [x for x in sy if x[1] != 0]
    strtab = b"\0"
    name_off = {}
    for n, *_ in sy:
        if n == "":
            continue
        if n not in name_off:
            name_off[n] = len(strtab)
            strtab += n.encode() + b"\0"
    symbin = b""
    entsize = 24 if is64 else 16
    symbin += b"\0" * entsize
    for n, b, t, s, v in sy:
        st_name = name_off.get(n, 0)
        info = (b << 4) | t
        value = 0 if s in (0, 0xFFF1) else (16 if s == 0xFFF2 else 0)
        if s == 0xFFF1:
            value = 0x1234
        size = 4
        if is64:
            symbin += struct.pack(E + "IBBHQQ", st_name, info, v, s, value, size)
        else:
            symbin += struct.pack(E + "IIIBBH", st_name, value, size, info, v, s)
    first_global = 1 + sum(1 for x in sy if x[1] == 0)
    shstr = b"\0.text\0.data\0.bss\0.tbss\0.symtab\0.strtab\0.shstrtab\0"
    def sn(s):
        return shstr.index(s.encode() + b"\0")
    ehsize = 64 if is64 else 52
    shentsize = 64 if is64 else 40
    body = bytearray()
    off = ehsize
    text_off = off; body += b"\x90" * 16; off += 16
    data_off = off; body += b"\0" * 16; off += 16
    while off % 8:
        body += b"\0"; off += 1
    sym_off = off; body += symbin; off += len(symbin)
    str_off = off; body += strtab; off += len(strtab)
    shs_off = off; body += shstr; off += len(shstr)
    while off % 8:
        body += b"\0"; off += 1
    shoff = off
    secs = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sn(".text"), 1, 6, text_off, 16, 0, 0, 16, 0),
        (sn(".data"), 1, 3, data_off, 16, 0, 0, 8, 0),
        (sn(".bss"), 8, 3, data_off + 16, 16, 0, 0, 8, 0),
        (sn(".tbss"), 8, 0x403, data_off + 16, 16, 0, 0, 8, 0),
        (sn(".symtab"), 2, 0, sym_off, len(symbin), 6, first_global, 8, entsize),
        (sn(".strtab"), 3, 0, str_off, len(strtab), 0, 0, 1, 0),
        (sn(".shstrtab"), 3, 0, shs_off, len(shstr), 0, 0, 1, 0),
    ]
    sh = b""
    for (name, typ, flags, o, size, link, info, align, es) in secs:
        if is64:
            sh += struct.pack(E + "IIQQQQIIQQ", name, typ, flags, 0, o, size, link, info, align, es)
        else:
            sh += struct.pack(E + "IIIIIIIIII", name, typ, flags, 0, o, size, link, info, align, es)
    ident = b"\x7fELF" + bytes([2 if is64 else 1, 1 if little else 2, 1, 0]) + b"\0" * 8
    if is64:
        eh = ident + struct.pack(E + "HHIQQQIHHHHHH", 1, machine, 1, 0, 0, shoff, eflags, 64, 0, 0, 64, len(secs), 7)
    else:
        eh = ident + struct.pack(E + "HHIIIIIHHHHHH", 1, machine, 1, 0, 0, shoff, eflags, 52, 0, 0, 40, len(secs), 7)
    write(path, eh + bytes(body) + sh)
    return path


N_STAB, N_PEXT, N_EXT = 0xE0, 0x10, 0x01
N_UNDF, N_ABS, N_SECT, N_PBUD, N_INDR = 0x0, 0x2, 0xE, 0xC, 0xA
N_WEAK_REF, N_WEAK_DEF = 0x40, 0x80


def macho_obj(path, symbols, is64=True, cputype=None):
    """Write a Mach-O MH_OBJECT.  symbols: list of (name, n_type, n_sect, n_desc, n_value)."""
    if cputype is None:
        cputype = 0x01000007 if is64 else 7
    strtab = b"\0"
    offs = []
    for n, *_ in symbols:
        if n == "":
            offs.append(0)
            continue
        offs.append(len(strtab))
        strtab += n.encode() + b"\0"
    while len(strtab) % 8:
        strtab += b"\0"
    hdr_size = 32 if is64 else 28
    seg_size = (72 + 80) if is64 else (56 + 68)
    sizeofcmds = seg_size + 24
    text_off = hdr_size + sizeofcmds
    sym_off = text_off + 16
    nl = 16 if is64 else 12
    str_off = sym_off + nl * len(symbols)
    if is64:
        h = struct.pack("<IiiIIIII", 0xFEEDFACF, cputype, 3, 1, 2, sizeofcmds, 0, 0)
        seg = struct.pack("<II16sQQQQiiII", 0x19, seg_size, b"", 0, 16, text_off, 16, 7, 7, 1, 0)
        sec = struct.pack("<16s16sQQIIIIIIII", b"__text", b"__TEXT", 0, 16, text_off, 4, 0, 0, 0x80000400, 0, 0, 0)
    else:
        h = struct.pack("<IiiIIII", 0xFEEDFACE, cputype, 3, 1, 2, sizeofcmds, 0)
        seg = struct.pack("<II16sIIIIiiII", 0x1, seg_size, b"", 0, 16, text_off, 16, 7, 7, 1, 0)
        sec = struct.pack("<16s16sIIIIIIIII", b"__text", b"__TEXT", 0, 16, text_off, 4, 0, 0, 0x80000400, 0, 0)
    st = struct.pack("<IIIIII", 2, 24, sym_off, len(symbols), str_off, len(strtab))
    nls = b""
    for (n, t, s, d, v), o in zip(symbols, offs):
        nls += struct.pack("<IBBHQ" if is64 else "<IBBHI", o, t, s, d, v)
    write(path, h + seg + sec + st + b"\x90" * 16 + nls + strtab)
    return path


# --------------------------------------------------------------------------
# helpers to compare symbol-index predicates


def bind_of(b):
    return STB[b] if isinstance(b, str) else b


def type_of(t):
    return STT[t] if isinstance(t, str) else t


def shndx_of(s):
    return SHNDX[s] if isinstance(s, str) else s


def in_index_llvm_elf(sym, machine=EM_X86_64):
    """F-rule for llvm-ar (ELF): see spec section 'ELF symbol selection'."""
    n, b, t, s, v = sym
    b, t, s = bind_of(b), type_of(t), shndx_of(s)
    if b == 0:
        return False
    if t in (3, 4):
        return False
    if s == 0:
        return False
    if machine in (EM_AARCH64, EM_RISCV) and (n.startswith("$d") or n.startswith("$x")):
        return False
    if machine == EM_RISCV and n == ".L0 ":
        return False
    if machine == EM_ARM and (n == "" or n.startswith("$d") or n.startswith("$t") or n.startswith("$a")):
        return False
    if machine == EM_CSKY and (n.startswith("$d") or n.startswith("$t")):
        return False
    return True


def in_index_gnu_elf(sym, machine=EM_X86_64):
    """F-rule for GNU ar (ELF): see spec section 'ELF symbol selection'."""
    n, b, t, s, v = sym
    b, t, s = bind_of(b), type_of(t), shndx_of(s)
    if s == 0xFFF2 or (machine == EM_X86_64 and s == 0xFF02):
        return True                      # common: any binding, any type
    if s == 0:
        return False
    return b in (1, 2, 10)               # GLOBAL, WEAK, GNU_UNIQUE


def elf_symbols(path):
    """Read an ELF file's .symtab (SHT_SYMTAB) as (name, bind, type, shndx, vis)."""
    d = read(path)
    is64 = d[4] == 2
    E = "<" if d[5] == 1 else ">"
    machine = struct.unpack(E + "H", d[18:20])[0]
    if is64:
        shoff = struct.unpack(E + "Q", d[0x28:0x30])[0]
        shentsize, shnum = struct.unpack(E + "HH", d[0x3A:0x3E])
    else:
        shoff = struct.unpack(E + "I", d[0x20:0x24])[0]
        shentsize, shnum = struct.unpack(E + "HH", d[0x2E:0x32])
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if is64:
            nm, typ, fl, ad, off, size, link, info, al, es = struct.unpack(E + "IIQQQQIIQQ", d[o:o + 64])
        else:
            nm, typ, fl, ad, off, size, link, info, al, es = struct.unpack(E + "IIIIIIIIII", d[o:o + 40])
        secs.append((typ, off, size, link, es))
    out = []
    for typ, off, size, link, es in secs:
        if typ != 2:
            continue
        stro = secs[link][1]
        for k in range(1, size // es):
            o = off + k * es
            if is64:
                st_name, info, other, shndx, val, sz = struct.unpack(E + "IBBHQQ", d[o:o + 24])
            else:
                st_name, val, sz, info, other, shndx = struct.unpack(E + "IIIBBH", d[o:o + 16])
            e = d.index(b"\0", stro + st_name)
            out.append((d[stro + st_name:e].decode("latin1"), info >> 4, info & 15, shndx, other & 3))
    return machine, out


def predicted(tool, path):
    machine, ss = elf_symbols(path)
    f = in_index_gnu_elf if tool == "gnu" else in_index_llvm_elf
    return [s[0] for s in ss if f(s, machine)]


# ==========================================================================
# experiments


def hdr(name, date, uid, gid, mode, size):
    """The 60-byte header a writer produces for the given decimal/octal strings."""
    return (name.ljust(16) + date.ljust(12) + uid.ljust(6) + gid.ljust(6) +
            mode.ljust(8) + str(size).ljust(10) + "`\n").encode("latin1")


def names_of(data):
    return [m.name for m in parse_archive(data)[1]]


def both_tools():
    return ("gnu", "llvm")


def gcc_obj(cwd, name="a.o"):
    write(os.path.join(cwd, "a.c"), "int foo(void){return 1;}\nint bar=3;\n")
    run([GCC, "-c", "-o", os.path.join(cwd, name), os.path.join(cwd, "a.c")])
    return name


def simple(cwd, name, *symnames):
    return elf_obj(os.path.join(cwd, name), [(s, "GLOBAL", "FUNC", "text", "DEFAULT") for s in symnames])


# ---------------------------------------------------------------- E01

@experiment("E01", "global header, member header layout, default output of both tools")
def e01(w):
    gcc_obj(w)
    write(w + "/t.txt", "hello")
    for n in ("abcdefghijklmno", "abcdefghijklmnop", "x234567890123456789.o"):
        write(w + "/" + n, "12345")
    files = ["a.o", "t.txt", "abcdefghijklmno", "abcdefghijklmnop", "x234567890123456789.o"]
    out = {}
    for tool in both_tools():
        data = make(tool, "rc", "x.a", files, w)
        out[tool] = data
        magic, ms = parse_archive(data)
        note("%s: %d bytes, members %r" % (tool, len(data), [m.name for m in ms]))
        expect(tool + " magic", magic, b"!<arch>\n")
        expect(tool + " member order", [m.name for m in ms], ["/", "//"] + files)
        expect(tool + " every header ends with `\\n", {m.fmag for m in ms}, {b"`\n"})
        expect(tool + " every header at even offset", {m.off % 2 for m in ms}, {0})
        a = ms[2]
        expect(tool + " a.o header bytes", a.hdr, hdr("a.o/", "0", "0", "0", "644", a.size))
        expect(tool + " a.o data is the file", a.data, read(w + "/a.o"))
        expect(tool + " 15-char name inline", ms[4].name_field, b"abcdefghijklmno/")
        expect(tool + " 16-char name via //", ms[5].name_field, b"/0".ljust(16))
        expect(tool + " 21-char name via //", ms[6].name_field, b"/18".ljust(16))
    expect("GNU and llvm outputs byte-identical", out["gnu"] == out["llvm"], True)


# ---------------------------------------------------------------- E02

@experiment("E02", "deterministic mode (D) values, and that D is the default for both tools")
def e02(w):
    simple(w, "a.o", "fa")
    write(w + "/x755", "a", mode=0o755, mtime=1234567890)
    write(w + "/x600", "bb", mode=0o600, mtime=1000000000)
    write(w + "/x444", "ccc", mode=0o444, mtime=1)
    write(w + "/x4755", "d", mode=0o4755, mtime=2)
    files = ["a.o", "x755", "x600", "x444", "x4755"]
    for tool in both_tools():
        dflt = make(tool, "rc", "d0.a", files, w)
        det = make(tool, "rcD", "d1.a", files, w)
        expect(tool + " default output == D output", dflt == det, True)
        _, ms = parse_archive(det)
        sym = ms[0]
        expect(tool + " symbol table header", sym.hdr, hdr("/", "0", "0", "0", "0", sym.size))
        for m in ms[1:]:
            expect(tool + " %s date/uid/gid/mode" % m.name, (dec(m.date), dec(m.uid), dec(m.gid), dec(m.mode)), ("0", "0", "0", "644"))


# ---------------------------------------------------------------- E03

@experiment("E03", "non-deterministic mode (U): real date/uid/gid/mode; symbol table date")
def e03(w):
    simple(w, "a.o", "fa")
    os.utime(w + "/a.o", (1500000000, 1500000000))
    write(w + "/x755", "a", mode=0o755, mtime=1234567890)
    write(w + "/x4755", "d", mode=0o4755, mtime=2)
    write(w + "/long_name_member_file", "e", mode=0o640, mtime=3)
    uid, gid = str(os.getuid()), str(os.getgid())
    for tool in both_tools():
        t0 = int(time.time())
        data = make(tool, "rcU", "u.a", ["a.o", "x755", "x4755", "long_name_member_file"], w)
        t1 = int(time.time())
        _, ms = parse_archive(data)
        sym, lnt = ms[0], ms[1]
        note("%s symbol table header %r" % (tool, sym.hdr))
        expect(tool + " symtab date is the current time", t0 <= int(dec(sym.date)) <= t1, True)
        expect(tool + " symtab uid/gid/mode", (dec(sym.uid), dec(sym.gid), dec(sym.mode)), ("0", "0", "0"))
        expect(tool + " // header", lnt.hdr, hdr("//", "", "", "", "", lnt.size))
        got = [(m.name, dec(m.date), dec(m.uid), dec(m.gid), dec(m.mode)) for m in ms[2:]]
        if tool == "gnu":
            want = [("a.o", "1500000000", uid, gid, "100644"), ("x755", "1234567890", uid, gid, "100755"),
                    ("x4755", "2", uid, gid, "104755"), ("long_name_member_file", "3", uid, gid, "100640")]
        else:
            want = [("a.o", "1500000000", uid, gid, "644"), ("x755", "1234567890", uid, gid, "755"),
                    ("x4755", "2", uid, gid, "4755"), ("long_name_member_file", "3", uid, gid, "640")]
        expect(tool + " member fields (name, date, uid, gid, mode)", got, want)


# ---------------------------------------------------------------- E04

@experiment("E04", "size field and the \\n padding byte after odd-sized data")
def e04(w):
    for n in range(5):
        write(w + "/s%d" % n, "x" * n)
    files = ["s%d" % n for n in range(5)]
    for tool in both_tools():
        data = make(tool, "rc", "p.a", files, w)
        _, ms = parse_archive(data)
        expect(tool + " no index for non-objects", [m.name for m in ms], files)
        expect(tool + " (size field, padding) per member",
               [(dec(m.size_field), m.pad) for m in ms],
               [("0", b""), ("1", b"\n"), ("2", b""), ("3", b"\n"), ("4", b"")])
        expect(tool + " file length", len(data), 8 + 5 * 60 + 10 + 2)


# ---------------------------------------------------------------- E05

@experiment("E05", "member-name threshold: inline `name/` up to 15 bytes, else `//`")
def e05(w):
    files = []
    for n in range(1, 21):
        nm = ("n%02d" % n + "abcdefghijklmnopqrstuvwxyz")[:n] if n >= 3 else "q" * n
        write(w + "/" + nm, "z")
        files.append(nm)
    for tool in both_tools():
        _, ms = parse_archive(make(tool, "rc", "n.a", files, w))
        regs = [m for m in ms if not m.special]
        inline = [len(m.name) for m in regs if not m.name_field.startswith(b"/")]
        expect(tool + " inline name lengths", inline, list(range(1, 16)))
        expect(tool + " inline form is name + '/' + spaces",
               all(m.name_field == (m.name + "/").ljust(16).encode() for m in regs if len(m.name) <= 15), True)
        expect(tool + " names resolved", [m.name for m in regs], files)
        lnt = [m for m in ms if m.name == "//"][0]
        want = b"".join(f.encode() + b"/\n" for f in files if len(f) >= 16)
        expect(tool + " // contents", lnt.data, want)
    write(w + "/a b.o", "x")
    for tool in both_tools():
        _, ms = parse_archive(make(tool, "rc", "sp.a", ["a b.o"], w))
        expect(tool + " name with a space stays inline", ms[0].name_field, b"a b.o/          ")


# ---------------------------------------------------------------- E06

@experiment("E06", "long-name table `//`: layout, padding, position, duplicates")
def e06(w):
    os.makedirs(w + "/d1")
    os.makedirs(w + "/d2")
    write(w + "/d1/longname_abcdefgh.o", "1")
    write(w + "/d2/longname_abcdefgh.o", "22")
    write(w + "/d1/s.o", "1")
    write(w + "/oddname_abcdefghi", "1")
    files = ["d1/longname_abcdefgh.o", "d2/longname_abcdefgh.o", "d1/s.o", "oddname_abcdefghi"]
    for tool in both_tools():
        data = make(tool, "qc", "l.a", files, w)
        _, ms = parse_archive(data)
        lnt = ms[0]
        expect(tool + " // is first when there is no index", lnt.name, "//")
        expect(tool + " // header", lnt.hdr, hdr("//", "", "", "", "", lnt.size))
        if tool == "gnu":
            body = b"longname_abcdefgh.o/\nlongname_abcdefgh.o/\noddname_abcdefghi/\n"
            refs = ["/0", "/21", "s.o/", "/42"]
        else:
            body = b"longname_abcdefgh.o/\noddname_abcdefghi/\n"
            refs = ["/0", "/0", "s.o/", "/21"]
        padded = body + (b"\n" if len(body) % 2 else b"")
        if tool == "gnu":
            expect(tool + " // data is odd before padding", len(body) % 2, 1)
        expect(tool + " // data (padding \\n counted in size)", lnt.data, padded)
        expect(tool + " no padding after //", lnt.pad, b"")
        expect(tool + " name fields", [dec(m.name_field) for m in ms[1:]], refs)


# ---------------------------------------------------------------- E07

@experiment("E07", "GNU-style `/` symbol index: layout, order, duplicates, padding")
def e07(w):
    elf_obj(w + "/m1.o", [("zeta", "GLOBAL", "FUNC", "text", "DEFAULT"), ("alpha", "WEAK", "OBJECT", "data", "DEFAULT"),
                          ("dup", "GLOBAL", "FUNC", "text", "DEFAULT"), ("dup", "GLOBAL", "FUNC", "text", "DEFAULT")])
    write(w + "/t.txt", "abc")
    elf_obj(w + "/m2_with_long_name.o", [("dup", "GLOBAL", "FUNC", "text", "DEFAULT"), ("b", "GLOBAL", "OBJECT", "COMMON", "DEFAULT")])
    files = ["m1.o", "t.txt", "m2_with_long_name.o"]
    outs = {}
    for tool in both_tools():
        data = make(tool, "rc", "s.a", files, w)
        outs[tool] = data
        _, ms = parse_archive(data)
        sym = ms[0]
        by = {m.name: m.off for m in ms}
        strs = b"zeta\0alpha\0dup\0dup\0dup\0b\0"
        body = struct.pack(">I", 6) + b"".join(struct.pack(">I", by[x]) for x in ["m1.o"] * 4 + ["m2_with_long_name.o"] * 2) + strs
        body += b"\0" * (len(body) % 2)
        expect(tool + " / data (BE count, BE header offsets, strings, NUL pad)", sym.data, body)
        expect(tool + " / header", sym.hdr, hdr("/", "0", "0", "0", "0", len(body)))
        expect(tool + " order: / then // then members", [m.name for m in ms], ["/", "//"] + files)
    expect("GNU and llvm byte-identical", outs["gnu"] == outs["llvm"], True)


# ---------------------------------------------------------------- E08

@experiment("E08", "when the index is written or omitted")
def e08(w):
    elf_obj(w + "/noglob.o", [("l1", "LOCAL", "FUNC", "text", "DEFAULT"), ("u", "GLOBAL", "NOTYPE", "UNDEF", "DEFAULT")])
    simple(w, "a.o", "fa")
    write(w + "/t.txt", "x")
    write(w + "/e.txt", "")
    for tool in both_tools():
        _, ms = parse_archive(make(tool, "rc", "a1.a", ["t.txt", "e.txt"], w))
        expect(tool + " only non-object members: no index", [m.name for m in ms], ["t.txt", "e.txt"])
        _, ms = parse_archive(make(tool, "rc", "a2.a", ["t.txt", "noglob.o"], w))
        want = b"\0\0\0\0" if tool == "gnu" else b"\0" * 8
        expect(tool + " object without indexable symbols: / data", (ms[0].name, ms[0].data), ("/", want))
        _, ms = parse_archive(make(tool, "rcS", "a3.a", ["a.o"], w))
        expect(tool + " S: no index", [m.name for m in ms], ["a.o"])
        p = w + "/e.a"
        if os.path.exists(p):
            os.remove(p)
        ar(tool, ["rc", "e.a"], w)
        expect(tool + " no members: magic only", read(p), b"!<arch>\n")
        _, ms = parse_archive(make(tool, "rc", "a4.a", ["t.txt", "a.o"], w))
        expect(tool + " index points past leading non-object", parse_gnu_symtab(ms[0].data)[0], [("fa", ms[2].off)])


# ---------------------------------------------------------------- E09

@experiment("E09", "ELF symbol selection matrix (x86-64 ELF64, one symbol per object)")
def e09(w):
    cases = [(b, t, s, v) for b in STB for t in STT for s in SHNDX for v in ("DEFAULT", "HIDDEN")]
    bad = {"gnu": [], "llvm": []}
    counts = {"gnu": 0, "llvm": 0}
    for i, (b, t, s, v) in enumerate(cases):
        sym = ("s%d" % i, b, t, s, v)
        elf_obj(w + "/o.o", [sym])
        for tool in both_tools():
            _, got = syms(tool, ["o.o"], w)
            counts[tool] += sym[0] in got
            pred = (in_index_gnu_elf if tool == "gnu" else in_index_llvm_elf)(sym)
            if (sym[0] in got) != pred:
                bad[tool].append((b, t, s, v, sym[0] in got))
    note("%d cases (binding x type x section x visibility); indexed: %r" % (len(cases), counts))
    for tool in both_tools():
        expect(tool + " cases disagreeing with the spec's rule", bad[tool], [])


# ---------------------------------------------------------------- E10

@experiment("E10", "ELF edge cases: reserved section indexes, visibility, names, order, classes")
def e10(w):
    def t(label, symbols, want, **kw):
        elf_obj(w + "/o.o", symbols, **kw)
        for tool in both_tools():
            expect("%s %s" % (tool, label), syms(tool, ["o.o"], w)[1], want[tool] if isinstance(want, dict) else want)
    for sh in (0xFF00, 0xFF1F, 0xFF20, 0xFF3F, 0xFFF0, 0xFFF3, 0xFFFE, 99):
        t("shndx %#x" % sh, [("l", "LOCAL", "OBJECT", sh, "DEFAULT"), ("g", "GLOBAL", "OBJECT", sh, "DEFAULT")], ["g"])
    t("x86-64 shndx 0xff02 (LARGE_COMMON)", [("l", "LOCAL", "OBJECT", 0xFF02, "DEFAULT"), ("g", "GLOBAL", "OBJECT", 0xFF02, "DEFAULT")],
      {"gnu": ["l", "g"], "llvm": ["g"]})
    t("i386 shndx 0xff02", [("l", "LOCAL", "OBJECT", 0xFF02, "DEFAULT"), ("g", "GLOBAL", "OBJECT", 0xFF02, "DEFAULT")],
      ["g"], machine=EM_386, is64=False)
    t("visibility", [(n, "GLOBAL", "FUNC", "text", v) for n, v in (("d", "DEFAULT"), ("i", "INTERNAL"), ("h", "HIDDEN"), ("p", "PROTECTED"))],
      ["d", "i", "h", "p"])
    t("empty-named global", [("", "GLOBAL", "FUNC", "text", "DEFAULT"), ("x", "GLOBAL", "FUNC", "text", "DEFAULT")], ["", "x"])
    t("symbol-table order kept", [("zeta", "GLOBAL", "FUNC", "text", "DEFAULT"), ("alpha", "WEAK", "OBJECT", "data", "DEFAULT"),
                                   ("mid", "GLOBAL", "OBJECT", "COMMON", "DEFAULT"), ("loc", "LOCAL", "OBJECT", "COMMON", "DEFAULT"),
                                   ("u", "GLOBAL", "NOTYPE", "UNDEF", "DEFAULT"), ("beta", "GLOBAL", "OBJECT", "ABS", "DEFAULT")],
      {"gnu": ["loc", "zeta", "alpha", "mid", "beta"], "llvm": ["zeta", "alpha", "mid", "beta"]})
    t("duplicates within one object", [("dup", "GLOBAL", "FUNC", "text", "DEFAULT"), ("dup", "WEAK", "OBJECT", "data", "DEFAULT")], ["dup", "dup"])
    t("ELF32 x86", [("a", "GLOBAL", "FUNC", "text", "DEFAULT"), ("b", "WEAK", "OBJECT", "COMMON", "DEFAULT")], ["a", "b"], machine=EM_386, is64=False)
    t("ELF64 big-endian ppc64", [("a", "GLOBAL", "FUNC", "text", "DEFAULT"), ("b", "WEAK", "OBJECT", "data", "DEFAULT")], ["a", "b"],
      machine=EM_PPC64, little=False)
    t("no symbols at all", [], [])


# ---------------------------------------------------------------- E11

@experiment("E11", "mapping-symbol names by machine (global symbols named $x, $d, ...)")
def e11(w):
    names = ["$x", "$d", "$a", "$t", "$x.foo", "$d.1", "$a.b", "$t.c", ".L0 ", "$xyz", "$m", "", "plain"]
    for mach, label, is64 in ((EM_X86_64, "x86-64", True), (EM_386, "i386", False), (EM_AARCH64, "aarch64", True),
                              (EM_ARM, "arm", False), (EM_RISCV, "riscv", True), (EM_CSKY, "csky", False)):
        symbols = [(n, "GLOBAL", "NOTYPE", "text", "DEFAULT") for n in names]
        elf_obj(w + "/o.o", symbols, machine=mach, is64=is64)
        for tool in both_tools():
            want = [s[0] for s in symbols if (in_index_gnu_elf if tool == "gnu" else in_index_llvm_elf)(s, mach)]
            expect("%s %s" % (tool, label), syms(tool, ["o.o"], w)[1], want)
    # and as locals (the normal form): never indexed
    elf_obj(w + "/o.o", [(n, "LOCAL", "NOTYPE", "text", "DEFAULT") for n in names], machine=EM_AARCH64)
    for tool in both_tools():
        expect(tool + " local mapping symbols", syms(tool, ["o.o"], w)[1], [])


# ---------------------------------------------------------------- E12

GAS_SRC = r"""
	.text
	.globl	g_func
	.type	g_func, @function
g_func:	ret
	.weak	w_func
	.type	w_func, @function
w_func:	ret
l_func:	ret
	.globl	h_func
	.hidden	h_func
h_func:	ret
	.globl	p_func
	.protected p_func
p_func:	ret
	.globl	i_func
	.type	i_func, @gnu_indirect_function
i_func:	ret
	.data
	.globl	g_obj
	.type	g_obj, @object
g_obj:	.long	1
	.globl	u_obj
	.type	u_obj, @gnu_unique_object
u_obj:	.long	2
	.section .tbss,"awT",@nobits
	.globl	t_var
	.type	t_var, @tls_object
t_var:	.zero	4
	.section .text.special,"ax",@progbits
	.globl	s_func
s_func:	ret
	.comm	c_sym,8,8
	.lcomm	lc_sym,8
	.local	lc2_sym
	.comm	lc2_sym,4,4
	.globl	a_sym
	.set	a_sym, 0x1234
	.weak	wu_sym
	.text
	call	undef_func
	call	wu_sym
"""


@experiment("E12", "assembler-built ELF object: every common symbol kind")
def e12(w):
    asm_gas(w + "/g.o", GAS_SRC)
    _, ss = elf_symbols(w + "/g.o")
    note("symtab: " + ", ".join("%s(b%d,t%d,sh%#x)" % s[:4] for s in ss if s[0]))
    want = ["g_func", "w_func", "h_func", "p_func", "i_func", "g_obj", "u_obj", "t_var", "s_func", "c_sym", "a_sym"]
    for tool in both_tools():
        got = syms(tool, ["g.o"], w)[1]
        note("%s: %r" % (tool, got))
        expect(tool + " index == rule applied to .symtab", got, predicted(tool, w + "/g.o"))
        expect(tool + " index as a set", sorted(got), sorted(want))
    gcc_obj(w, "c.o")
    for tool in both_tools():
        expect(tool + " gcc object", syms(tool, ["c.o"], w)[1], predicted(tool, w + "/c.o"))


# ---------------------------------------------------------------- E13

@experiment("E13", "ELF shared objects and executables as members (.symtab only, not .dynsym)")
def e13(w):
    write(w + "/s.c", "int sfunc(void){return 2;}\nint sdata=1;\nstatic int st(void){return 0;}\n"
          "__attribute__((visibility(\"hidden\"))) int hid(void){return 3;}\nextern int ext(void);\nint callext(void){return ext()+st();}\n")
    run([GCC, "-shared", "-fPIC", "-o", w + "/libs.so", w + "/s.c"])
    shutil.copy(w + "/libs.so", w + "/libstrip.so")
    run(["strip", w + "/libstrip.so"])
    write(w + "/m.c", "int g=1; int main(void){return g;}\n")
    run([GCC, "-o", w + "/exe", w + "/m.c"])
    for f in ("libs.so", "exe"):
        for tool in both_tools():
            got = syms(tool, [f], w)[1]
            note("%s %s: %r" % (tool, f, got))
            expect(tool + " " + f + " index == rule applied to .symtab", got, predicted(tool, w + "/" + f))
    for tool in both_tools():
        _, ms = parse_archive(make(tool, "rc", "st.a", ["libstrip.so"], w))
        expect(tool + " stripped .so (no .symtab): empty index member", (ms[0].name, ms[0].data),
               ("/", b"\0" * 4 if tool == "gnu" else b"\0" * 8))


# ---------------------------------------------------------------- E14

LTO_SRC = ("int lto_func(void){return 4;}\nint lto_data=5;\nint lto_common;\nstatic int lto_static(void){return 1;}\n"
           "__attribute__((weak)) int lto_weak(void){return 0;}\n__attribute__((visibility(\"hidden\"))) int lto_hidden(void){return 1;}\n"
           "extern int lto_ext(void); int lto_call(void){return lto_ext()+lto_static();}\n")


@experiment("E14", "LTO members: GCC slim/fat LTO objects and LLVM bitcode")
def e14(w):
    write(w + "/l.c", LTO_SRC)
    run([GCC, "-flto", "-fcommon", "-c", "-o", w + "/slim.o", w + "/l.c"])
    run([GCC, "-flto", "-ffat-lto-objects", "-fcommon", "-c", "-o", w + "/fat.o", w + "/l.c"])
    run([CLANG, "-flto", "-fcommon", "-c", "-o", w + "/bc24.o", w + "/l.c"])
    run([SYS_CLANG, "-flto", "-fcommon", "-c", "-o", w + "/bc21.o", w + "/l.c"])
    run([CLANG, "-flto", "-fcommon", "-c", "--target=x86_64-apple-macos11", "-o", w + "/bcmac.o", w + "/l.c"])
    run([CLANG, "-flto", "-c", "--target=x86_64-pc-windows-msvc", "-o", w + "/bcwin.o", w + "/l.c"])
    gcc_plugin = ["lto_func", "lto_weak", "lto_hidden", "lto_call", "lto_common", "lto_data"]
    ir = ["lto_func", "lto_weak", "lto_hidden", "lto_call", "lto_data", "lto_common"]
    expect("gnu slim (via liblto_plugin)", syms("gnu", ["slim.o"], w), ("gnu", gcc_plugin))
    expect("llvm slim (ELF .symtab only)", syms("llvm", ["slim.o"], w), ("gnu", predicted("llvm", w + "/slim.o")))
    expect("llvm slim lists only __gnu_lto_slim", syms("llvm", ["slim.o"], w)[1], ["__gnu_lto_slim"])
    expect("gnu fat (plugin, not .symtab)", syms("gnu", ["fat.o"], w), ("gnu", gcc_plugin))
    expect("llvm fat (ELF .symtab)", syms("llvm", ["fat.o"], w), ("gnu", predicted("llvm", w + "/fat.o")))
    for f in ("bc24.o", "bc21.o"):
        for tool in both_tools():
            expect("%s %s" % (tool, f), syms(tool, [f], w), ("gnu", ir))
    expect("gnu Mach-O bitcode", syms("gnu", ["bcmac.o"], w), ("gnu", ["_" + s for s in ir]))
    expect("llvm Mach-O bitcode: darwin format", syms("llvm", ["bcmac.o"], w), ("__.SYMDEF", ["_" + s for s in ir]))
    expect("gnu Windows bitcode: empty index", syms("gnu", ["bcwin.o"], w), ("gnu", []))
    data = make("llvm", "rc", "win.a", ["bcwin.o"], w)
    expect("llvm Windows bitcode: COFF format (two / members)", names_of(data), ["/", "/", "bcwin.o"])
    expect("llvm Windows bitcode first-member symbols", index_of(data)[1], [(s, "bcwin.o") for s in ir])


# ---------------------------------------------------------------- E15

MACHO_SYMS = [("_loc", N_SECT, 1, 0, 0), ("_glob", N_SECT | N_EXT, 1, 0, 0), ("_pext", N_SECT | N_EXT | N_PEXT, 1, 0, 4),
              ("_undef", N_UNDF | N_EXT, 0, 0, 0), ("_comm", N_UNDF | N_EXT, 0, 0, 8), ("_abs", N_ABS | N_EXT, 0, 0, 5),
              ("_indr", N_INDR | N_EXT, 0, 0, 1), ("_stab", 0x24, 1, 0, 0), ("_wdef", N_SECT | N_EXT, 1, N_WEAK_DEF, 0),
              ("_wref", N_UNDF | N_EXT, 0, N_WEAK_REF, 0), ("_pbud", N_PBUD | N_EXT, 0, 0, 0),
              ("_pextcomm", N_UNDF | N_EXT | N_PEXT, 0, 0, 8), ("_pextonly", N_SECT | N_PEXT, 1, 0, 0), ("_abslocal", N_ABS, 0, 0, 1)]
MACHO_WANT = ["_glob", "_pext", "_comm", "_abs", "_indr", "_wdef", "_pbud", "_pextcomm"]


@experiment("E15", "Mach-O members: which nlist entries are indexed; GNU does not index them")
def e15(w):
    macho_obj(w + "/m64.o", MACHO_SYMS)
    macho_obj(w + "/m32.o", MACHO_SYMS, is64=False)
    asm_mc(w + "/mc.o", ".globl _f\n_f: ret\n.private_extern _p\n_p: ret\n.comm _c,4\n.weak_definition _w\n.globl _w\n_w: ret\n_l: ret\n",
           "x86_64-apple-macos11")
    for f in ("m64.o", "m32.o"):
        expect("llvm " + f, syms("llvm", [f], w), ("__.SYMDEF", MACHO_WANT))
        data = make("gnu", "rc", "g.a", [f], w)
        expect("gnu " + f + ": stored, no index", names_of(data), [f])
    got = syms("llvm", ["mc.o"], w)
    note("llvm-mc object: %r" % (got,))
    expect("llvm llvm-mc object (set)", (got[0], sorted(got[1])), ("__.SYMDEF", ["_c", "_f", "_p", "_w"]))


# ---------------------------------------------------------------- E16 / E17

def bsd_checks(fmt, w, darwin):
    simple(w, "a.o", "fa", "fb")
    write(w + "/odd.txt", "abc")
    write(w + "/long_member_name_here.txt", "abcd")
    files = ["a.o", "odd.txt", "long_member_name_here.txt", "a.o"]
    data = make("llvm", "qc", "b.a", files, w, extra=["--format=" + fmt])
    magic, ms = parse_archive(data)
    expect("magic", magic, b"!<arch>\n")
    expect("member names", [m.name for m in ms], ["__.SYMDEF"] + files)
    for m in ms:
        n = len(m.name)
        pad = (-(m.off + 60 + n)) % 8
        expect("%s @%d: name field #1/<len+pad>, inline name NUL-padded, content 8-aligned" % (m.name, m.off),
               (m.name_field, m.inline_name_raw, (m.data_off + m.inline_name_len) % 8),
               (("#1/%d" % (n + pad)).encode().ljust(16), m.name.encode() + b"\0" * pad, 0))
    sym = ms[0]
    expect("__.SYMDEF header fields", (dec(sym.date), dec(sym.uid), dec(sym.gid), dec(sym.mode)), ("0", "0", "0", "0"))
    body = sym.data[sym.inline_name_len:]
    ents, rsize, strsize, strs, tail = parse_bsd_symdef(body)
    a_offs = [m.off for m in ms if m.name == "a.o"]
    expect("ranlib entries (name, member header offset), not sorted", ents,
           [("fa", a_offs[0]), ("fb", a_offs[0]), ("fa", a_offs[1]), ("fb", a_offs[1])])
    expect("ranlib_size = 8 * n", rsize, 32)
    expect("strx values", [struct.unpack("<I", body[4 + 8 * i:8 + 8 * i])[0] for i in range(4)], [0, 3, 6, 9])
    expect("string table (strsize excludes padding)", (strsize, strs), (12, b"fa\0fb\0fa\0fb\0"))
    expect("zero padding to 8 after strings, inside member size (data after the name is a multiple of 8)", (tail, len(body) % 8),
           (b"\0" * ((-(4 + 32 + 4 + 12)) % 8), 0))
    odd = ms[2]
    if darwin:
        expect("darwin: data padded with \\n to 8, counted in size",
               (odd.size - odd.inline_name_len, odd.data[odd.inline_name_len + 3:], odd.pad), (8, b"\n" * 5, b""))
    else:
        expect("bsd: odd data padded with one \\n outside size", (odd.size - odd.inline_name_len, odd.pad), (3, b"\n"))
    return data


@experiment("E16", "llvm-ar --format=bsd layout (#1/ names, __.SYMDEF)")
def e16(w):
    bsd_checks("bsd", w, False)
    write(w + "/t.txt", "x")
    ar("llvm", ["--format=bsd", "rc", "e.a"], w)
    expect("bsd empty archive: magic only", read(w + "/e.a"), b"!<arch>\n")
    expect("bsd non-objects only: no __.SYMDEF", names_of(make("llvm", "rc", "n.a", ["t.txt"], w, extra=["--format=bsd"])), ["t.txt"])
    expect("bsd thin rejected", ar("llvm", ["--format=bsd", "--thin", "rc", "th.a", "t.txt"], w, check=False).returncode, 1)


@experiment("E17", "llvm-ar --format=darwin: 8-byte member padding, unique timestamps, empty archive; default kind")
def e17(w):
    bsd_checks("darwin", w, True)
    os.makedirs(w + "/x")
    os.makedirs(w + "/y")
    macho_obj(w + "/x/m.o", [("_m1", N_SECT | N_EXT, 1, 0, 0)])
    macho_obj(w + "/y/m.o", [("_m2", N_SECT | N_EXT, 1, 0, 0)])
    simple(w, "u.o", "fu")
    _, ms = parse_archive(make("llvm", "qc", "dd.a", ["x/m.o", "y/m.o", "x/m.o", "u.o"], w))
    expect("D mode: duplicate names get dates 1,2,3; unique names 0", [(m.name, dec(m.date)) for m in ms],
           [("__.SYMDEF", "0"), ("m.o", "1"), ("m.o", "2"), ("m.o", "3"), ("u.o", "0")])
    ar("llvm", ["--format=darwin", "rc", "e.a"], w)
    expect("darwin empty archive has a __.SYMDEF", read(w + "/e.a"),
           b"!<arch>\n" + hdr("#1/12", "0", "0", "0", "0", 20) + b"__.SYMDEF\0\0\0" + b"\0" * 8)
    write(w + "/t.txt", "x")
    _, ms = parse_archive(make("llvm", "rc", "n.a", ["t.txt"], w, extra=["--format=darwin"]))
    expect("darwin non-objects only: still an empty __.SYMDEF", [(m.name, m.data) for m in ms],
           [("__.SYMDEF", b"__.SYMDEF\0\0\0" + b"\0" * 8), ("t.txt", b"t.txt" + b"\0" * 7 + b"x" + b"\n" * 7)])
    expect("default: first member Mach-O -> darwin", index_of(make("llvm", "rc", "k1.a", ["x/m.o", "u.o"], w))[0], "__.SYMDEF")
    m2 = parse_archive(read(w + "/k1.a"))[1][2]
    expect("default darwin pads ELF member data to 8", (m2.name, (m2.size - m2.inline_name_len) % 8), ("u.o", 0))
    expect("default: first member ELF -> gnu", index_of(make("llvm", "rc", "k2.a", ["u.o", "x/m.o"], w))[0], "gnu")
    expect("default: first member text -> gnu (host)", index_of(make("llvm", "rc", "k3.a", ["t.txt", "x/m.o"], w))[0], "gnu")
    ar("llvm", ["r", "k1.a", "t.txt"], w)
    expect("existing darwin archive keeps its kind", index_of(read(w + "/k1.a"))[0], "__.SYMDEF")


# ---------------------------------------------------------------- E18

@experiment("E18", "64-bit indexes in llvm-ar (SYM64_THRESHOLD forces the switch)")
def e18(w):
    simple(w, "a.o", "fa")
    write(w + "/t.txt", "x")
    env = {"SYM64_THRESHOLD": "100"}
    _, ms = parse_archive(make("llvm", "rc", "g.a", ["a.o", "t.txt"], w, env=env))
    expect("gnu -> /SYM64/ header", ms[0].hdr, hdr("/SYM64/", "0", "0", "0", "0", 20))
    expect("/SYM64/ data: u64 BE count, u64 BE offsets, strings, pad to 2",
           ms[0].data, struct.pack(">QQ", 1, ms[1].off) + b"fa\0\0")
    _, ms = parse_archive(make("llvm", "rc", "d.a", ["a.o", "t.txt"], w, extra=["--format=darwin"], env=env))
    expect("darwin -> __.SYMDEF_64 (12-byte name, no pad)", (ms[0].name_field, ms[0].inline_name_raw),
           (b"#1/12".ljust(16), b"__.SYMDEF_64"))
    expect("__.SYMDEF_64 data: u64 LE ranlib bytes, (u64 strx, u64 off), u64 strsize, strings, pad 8",
           ms[0].data[12:], struct.pack("<QQQQ", 16, 0, ms[1].off, 3) + b"fa\0" + b"\0" * 5)
    _, ms = parse_archive(make("llvm", "rc", "b.a", ["a.o", "t.txt"], w, extra=["--format=bsd"], env=env))
    expect("bsd -> /SYM64/ GNU-style table followed by #1/ members", [m.name_field.rstrip()[:3] for m in ms],
           [b"/SY", b"#1/", b"#1/"])
    expect("bsd /SYM64/ offsets point at #1/ headers", parse_gnu_symtab(ms[0].data, True)[0], [("fa", ms[1].off)])
    expect("gnu ar ignores SYM64_THRESHOLD", names_of(make("gnu", "rc", "x.a", ["a.o"], w, env=env)), ["/", "a.o"])


@experiment("E19", "real > 4 GiB archives (only with --large)")
def e19(w):
    if not LARGE:
        note("skipped (pass --large)")
        return
    simple(w, "a.o", "fa")
    simple(w, "z.o", "fzzzzz")
    write(w + "/z.txt", "z")
    with open(w + "/filler.bin", "wb") as f:
        f.truncate((1 << 32) + 100)

    def head(tool, files):
        p = w + "/big.a"
        if os.path.exists(p):
            os.remove(p)
        ar(tool, ["rc", "big.a"] + files, w)
        with open(p, "rb") as f:
            h = f.read(200)
        os.remove(p)
        return h
    asz = os.path.getsize(w + "/a.o")
    for tool, tab in (("gnu", 40), ("llvm", 34)):
        aoff = 8 + 60 + tab
        zoff = aoff + 60 + asz + 60 + (1 << 32) + 100
        h = head(tool, ["a.o", "filler.bin", "z.o"])
        expect(tool + ": indexed member past 4 GiB -> /SYM64/ (table %d bytes)" % tab, h[8:8 + 60 + tab],
               hdr("/SYM64/", "0", "0", "0", "0", tab) + struct.pack(">QQQ", 2, aoff, zoff) + b"fa\0fzzzzz\0" + b"\0" * (tab - 34))
        expect(tool + ": last member starts below 4 GiB -> 32-bit /", head(tool, ["a.o", "filler.bin"])[8:24].rstrip(), b"/")
    expect("gnu: only a non-indexed member past 4 GiB -> 32-bit /", head("gnu", ["a.o", "filler.bin", "z.txt"])[8:24].rstrip(), b"/")
    expect("llvm: any member header past 4 GiB -> /SYM64/", head("llvm", ["a.o", "filler.bin", "z.txt"])[8:24].rstrip(), b"/SYM64/")


# ---------------------------------------------------------------- E20

@experiment("E20", "thin archives")
def e20(w):
    for dd in ("sub/deep", "lib", "other"):
        os.makedirs(w + "/" + dd)
    simple(w, "a.o", "fa")
    simple(w, "sub/b.o", "fb")
    simple(w, "sub/deep/c_very_long_name_x.o", "fc")
    simple(w, "other/o.o", "fo")
    write(w + "/t.txt", "abc")
    files = ["a.o", "sub/b.o", "sub/deep/c_very_long_name_x.o", "t.txt", "other/o.o", w + "/a.o"]
    names = ["../a.o", "../sub/b.o", "../sub/deep/c_very_long_name_x.o", "../t.txt", "../other/o.o", w + "/a.o"]
    outs = {}
    for tool in both_tools():
        for how in (["--thin", "rc"], ["rcT"]):
            p = w + "/lib/t.a"
            if os.path.exists(p):
                os.remove(p)
            ar(tool, how + ["lib/t.a"] + files, w)
            outs[(tool, how[0])] = read(p)
        data = outs[(tool, "--thin")]
        expect(tool + " T == --thin", outs[(tool, "rcT")] == data, True)
        magic, ms = parse_archive(data)
        expect(tool + " magic", magic, b"!<thin>\n")
        expect(tool + " names (relative to archive dir; absolute kept)", [m.name for m in ms], ["/", "//"] + names)
        body = b"".join(n.encode() + b"/\n" for n in names)
        expect(tool + " // data", ms[1].data, body + b"\n" * (len(body) % 2))
        expect(tool + " every member name via //", all(m.name_field.startswith(b"/") for m in ms[2:]), True)
        expect(tool + " size field = file size", [m.size for m in ms[2:]], [os.path.getsize(os.path.join(w, f)) for f in files])
        expect(tool + " no data: headers back-to-back", [ms[i + 1].off - ms[i].off for i in range(2, len(ms) - 1)], [60] * (len(ms) - 3))
        expect(tool + " index", parse_gnu_symtab(ms[0].data)[0],
               [(s, ms[i].off) for s, i in (("fa", 2), ("fb", 3), ("fc", 4), ("fo", 6), ("fa", 7))])
        p = w + "/here.a"
        if os.path.exists(p):
            os.remove(p)
        ar(tool, ["--thin", "rc", "here.a", "a.o"], w)
        _, ms = parse_archive(read(p))
        expect(tool + " short name in the archive's directory still via //", (ms[1].data, ms[2].name_field), (b"a.o/\n\n", b"/0".ljust(16)))
        for f in ("lib/n.a", "lib/r.a", "lib/t2.a", "lib/t3.a"):
            if os.path.exists(w + "/" + f):
                os.remove(w + "/" + f)
        ar(tool, ["--thin", "rc", "lib/n.a", "a.o", "sub/b.o"], w)
        ar(tool, ["--thin", "rc", "lib/t2.a", "lib/n.a", "t.txt"], w)
        expect(tool + " thin-in-thin flattened", names_of(read(w + "/lib/t2.a")), ["/", "//", "../a.o", "../sub/b.o", "../t.txt"])
        ar(tool, ["rc", "lib/r.a", "other/o.o"], w)
        ar(tool, ["--thin", "rc", "lib/t3.a", "lib/r.a"], w)
        _, ms = parse_archive(read(w + "/lib/t3.a"))
        if tool == "gnu":
            expect("gnu regular archive in thin: /<name off>:<member header off> + index",
                   [(m.name, dec(m.name_field), m.size) for m in ms], [("/", "/", 12), ("//", "//", 6), ("r.a", "/0:80", 712)])
            expect("gnu // data", ms[1].data, b"r.a/\n\n")
            expect("gnu index points at the thin header", parse_gnu_symtab(ms[0].data)[0], [("fo", ms[2].off)])
        else:
            expect("llvm regular archive in thin: one member, no index", [(m.name, dec(m.name_field), m.size) for m in ms],
                   [("//", "//", 6), ("r.a", "/0", os.path.getsize(w + "/lib/r.a"))])
    expect("GNU and llvm thin archives byte-identical", outs[("gnu", "--thin")] == outs[("llvm", "--thin")], True)


# ---------------------------------------------------------------- E21

def parse_archive_coff(data):
    """Like parse_archive but tolerant of NUL-terminated // entries (COFF dialect)."""
    pos = 8
    out = []
    while pos < len(data):
        m = Member()
        h = data[pos:pos + 60]
        m.off, m.hdr, m.name_field = pos, h, h[:16]
        m.size = int(dec(h[48:58]))
        m.data = data[pos + 60:pos + 60 + m.size]
        out.append(m)
        pos = pos + 60 + m.size
        pos += pos & 1
    return data[:8], out


@experiment("E21", "COFF members: llvm-ar's COFF format vs GNU")
def e21(w):
    asm_mc(w + "/c1.o", ".globl zfunc\nzfunc: ret\n.globl afunc\nafunc: ret\n", "x86_64-pc-windows-msvc")
    asm_mc(w + "/c2_long_name_member.o", ".globl mfunc\nmfunc: ret\n.globl afunc2\nafunc2: ret\n.comm ccomm,4,2\n", "x86_64-pc-windows-msvc")
    files = ["c1.o", "c2_long_name_member.o"]
    data = make("llvm", "rc", "c.a", files, w)
    _, ms = parse_archive_coff(data)
    expect("llvm member order", [dec(m.name_field) for m in ms], ["/", "/", "//", "c1.o/", "/0"])
    off1, off2 = ms[3].off, ms[4].off
    order = [("zfunc", 1), ("afunc", 1), ("mfunc", 2), ("afunc2", 2), ("ccomm", 2)]
    first = struct.pack(">I", 5) + b"".join(struct.pack(">I", off1 if i == 1 else off2) for _, i in order)
    first += b"".join(n.encode() + b"\0" for n, _ in order)
    first += b"\0" * (len(first) % 2)
    expect("first linker member (= GNU /)", ms[0].data, first)
    names = sorted(order)
    second = struct.pack("<I", 2) + struct.pack("<2I", off1, off2) + struct.pack("<I", 5) + b"".join(struct.pack("<H", i) for _, i in names)
    second += b"".join(n.encode() + b"\0" for n, _ in names)
    second += b"\0" * (len(second) % 2)
    expect("second linker member (LE, sorted by name, 1-based u16 member indexes)", ms[1].data, second)
    expect("second linker header", ms[1].hdr, hdr("/", "0", "0", "0", "0", len(second)))
    expect("// entries NUL-terminated", ms[2].data, b"c2_long_name_member.o\0")
    g = make("gnu", "rc", "g.a", files, w)
    expect("gnu: ordinary GNU layout", names_of(g), ["/", "//", "c1.o", "c2_long_name_member.o"])
    expect("gnu index", index_of(g)[1], [(n, "c1.o" if i == 1 else "c2_long_name_member.o") for n, i in order])


# ---------------------------------------------------------------- E22

@experiment("E22", "ranlib: building, rebuilding, timestamps")
def e22(w):
    simple(w, "a.o", "fa")
    write(w + "/t.txt", "abc", mtime=1600000000)
    os.utime(w + "/a.o", (1500000000, 1500000000))
    for tool in both_tools():
        rl = RANLIBS[tool]
        make(tool, "rcS", "s.a", ["a.o", "t.txt"], w)
        run([rl, "s.a"], cwd=w)
        expect(tool + " ranlib on index-less archive == ar rc", read(w + "/s.a") == make(tool, "rc", "r.a", ["a.o", "t.txt"], w), True)
        data = bytearray(make(tool, "rc", "st.a", ["a.o"], w))
        _, ms = parse_archive(bytes(data))
        i = data.index(b"fa\0", ms[1].data_off)
        data[i:i + 2] = b"fz"
        write(w + "/st.a", bytes(data))
        before = read(w + "/st.a")
        run([rl, "st.a"], cwd=w)
        after = read(w + "/st.a")
        if tool == "gnu":
            expect("gnu ranlib rebuilds a stale index", index_of(after)[1], [("fz", "a.o")])
        else:
            expect("llvm-ranlib leaves an existing (stale) index alone", after == before, True)
        u = make(tool, "rcU", "u.a", ["a.o", "t.txt"], w)
        _, mu = parse_archive(u)
        for opts in ([], ["-D"], ["-U"]):
            shutil.copy(w + "/u.a", w + "/u2.a")
            t0 = int(time.time())
            run([rl] + opts + ["u2.a"], cwd=w)
            t1 = int(time.time())
            r = read(w + "/u2.a")
            _, ms = parse_archive(r)
            expect("%s ranlib %s keeps member headers" % (tool, opts), [m.hdr for m in ms[1:]], [m.hdr for m in mu[1:]])
            if tool == "gnu":
                d = int(dec(ms[0].date))
                expect("gnu ranlib %s symtab date %s" % (opts, "current" if opts == ["-U"] else "0"),
                       (t0 - 1 <= d <= t1) if opts == ["-U"] else d == 0, True)
            else:
                expect("llvm-ranlib %s is a no-op on an indexed archive" % opts, r == u, True)
    expect("gnu ranlib accepts -t", run([GNU_RANLIB, "-t", "u2.a"], cwd=w, check=False).returncode, 0)
    expect("llvm-ranlib rejects -t", run([LLVM_RANLIB, "-t", "u2.a"], cwd=w, check=False).returncode, 1)


# ---------------------------------------------------------------- E23

@experiment("E23", "member order after r and q (bytes only)")
def e23(w):
    outs = {}
    for tool in both_tools():
        simple(w, "a.o", "fa")
        simple(w, "b.o", "fb")
        simple(w, "c.o", "fc")
        make(tool, "rc", "q.a", ["a.o", "b.o"], w)
        ar(tool, ["q", "q.a", "a.o"], w)
        d1 = read(w + "/q.a")
        expect(tool + " q appends a duplicate and re-indexes", (names_of(d1), [s for s, _ in index_of(d1)[1]]),
               (["/", "a.o", "b.o", "a.o"], ["fa", "fb", "fa"]))
        simple(w, "a.o", "fa2")
        ar(tool, ["r", "q.a", "a.o", "c.o"], w)
        d2 = read(w + "/q.a")
        expect(tool + " r replaces the first same-named member in place, appends new",
               (names_of(d2), [s for s, _ in index_of(d2)[1]]), (["/", "a.o", "b.o", "a.o", "c.o"], ["fa2", "fb", "fa", "fc"]))
        outs[tool] = d2
    expect("GNU and llvm byte-identical", outs["gnu"] == outs["llvm"], True)


# ---------------------------------------------------------------- E24

@experiment("E24", "P (full path names) and f (truncate) modifiers")
def e24(w):
    os.makedirs(w + "/d1")
    os.makedirs(w + "/d2")
    write(w + "/d1/longname_abcdefgh.o", "1")
    write(w + "/d2/s.o", "22")
    write(w + "/abcdefghijklmnop", "3")
    _, ms = parse_archive(make("gnu", "rcP", "p.a", ["d1/longname_abcdefgh.o", "d2/s.o"], w))
    expect("gnu P: path stored; inline when <= 15", [(dec(m.name_field), m.name) for m in ms],
           [("//", "//"), ("/0", "d1/longname_abcdefgh.o"), ("d2/s.o/", "d2/s.o")])
    _, ms = parse_archive(make("llvm", "rcP", "p.a", ["d1/longname_abcdefgh.o", "d2/s.o"], w))
    expect("llvm P: basename only in a regular archive", [m.name for m in ms], ["//", "longname_abcdefgh.o", "s.o"])
    _, ms = parse_archive(make("gnu", "rcf", "f.a", ["d1/longname_abcdefgh.o", "abcdefghijklmnop"], w))
    expect("gnu f: names truncated to 15 bytes", [m.name_field for m in ms], [b"longname_abcdef/", b"abcdefghijklmno/"])
    expect("llvm f: rejected", ar("llvm", ["rcf", "f2.a", "d2/s.o"], w, check=False).returncode, 1)


# ---------------------------------------------------------------- E25

@experiment("E25", "GNU --record-libdeps: the __.LIBDEP member")
def e25(w):
    simple(w, "a.o", "fa")
    data = make("gnu", "rc", "l.a", ["a.o"], w, extra=["--record-libdeps", "-L/opt/x -lfoo"])
    _, ms = parse_archive(data)
    expect("members", [m.name for m in ms], ["/", "a.o", "__.LIBDEP"])
    m = ms[2]
    expect("__.LIBDEP header", m.hdr, hdr("__.LIBDEP/", "0", "0", "0", "644", 15))
    expect("__.LIBDEP data: text + NUL, odd -> \\n pad", (m.data, m.pad), (b"-L/opt/x -lfoo\0", b"\n"))
    expect("index does not mention __.LIBDEP", index_of(data)[1], [("fa", "a.o")])


# ---------------------------------------------------------------- E26

@experiment("E26", "reading: what `ar t` accepts")
def e26(w):
    simple(w, "a.o", "fa")
    write(w + "/t.txt", "abc")
    write(w + "/a_long_member_name.txt", "hello")
    files = ["a.o", "t.txt", "a_long_member_name.txt"]
    base = make("gnu", "rc", "base.a", files, w)
    for fmt in ("bsd", "darwin"):
        make("llvm", "rc", fmt + ".a", files, w, extra=["--format=" + fmt])
    _, ms = parse_archive(base)
    a = ms[2]
    lm = ms[4]

    def patch(off, new):
        b = bytearray(base)
        b[off:off + len(new)] = new
        return bytes(b)
    OK3 = b"a.o\nt.txt\na_long_member_name.txt\n"
    cases = [
        ("bsd archive", read(w + "/bsd.a"), (0, b"__.SYMDEF\n" + OK3), (0, OK3)),
        ("darwin archive", read(w + "/darwin.a"), (0, b"__.SYMDEF\n" + OK3), (0, OK3)),
        ("magic only", b"!<arch>\n", (0, b""), (0, b"")),
        ("empty file", b"", (1, b""), (1, b"")),
        ("bad magic", b"!<arcx>\n" + base[8:], (1, b""), (1, b"")),
        ("bad terminator", patch(a.off + 58, b"xx"), (1, b""), (1, b"")),
        ("non-numeric size", patch(a.off + 48, b"12a4      "), (1, b""), (1, b"")),
        ("negative size", patch(a.off + 48, b"-1        "), (1, b""), (1, b"")),
        ("size past EOF", patch(a.off + 48, b"99999     "), (0, b"a.o\n"), (1, b"a.o\n")),
        ("non-octal mode", patch(a.off + 40, b"999     "), (0, OK3), (0, OK3)),
        ("non-numeric date", patch(a.off + 16, b"abc         "), (0, OK3), (0, OK3)),
        ("blank uid", patch(a.off + 28, b"      "), (0, OK3), (0, OK3)),
        ("truncated last member", base[:-10], (0, b"a.o\nt.txt\n"), (1, b"a.o\nt.txt\n")),
        ("truncated inside a header", base[:a.off + 30], (0, b""), (1, b"")),
        ("long-name offset past //", patch(lm.off, b"/999".ljust(16)), (1, b""), (1, b"a.o\nt.txt\n")),
        ("long-name offset not decimal", patch(lm.off, b"/9x9".ljust(16)), (0, b"a.o\nt.txt\nmber_name.txt\n"), (1, b"a.o\nt.txt\n")),
        ("missing odd padding byte", base[:lm.off - 1] + base[lm.off:], (1, b""), (1, b"a.o\nt.txt\n")),
        ("symbol count larger than /", patch(ms[0].data_off, b"\x00\x00\xff\xff"), (1, b""), (0, OK3)),
        ("index-less archive", make("gnu", "rcS", "ns.a", ["a.o"], w), (0, b"a.o\n"), (0, b"a.o\n")),
        ("trailing garbage", base + b"garbage", (0, OK3), (1, OK3)),
        ("one trailing \\n", base + b"\n", (0, OK3), (1, OK3)),
        ("name field without /", patch(a.off, b"a.o".ljust(16)), (0, OK3), (0, OK3)),
    ]
    for label, data, g, l in cases:
        write(w + "/r.a", data)
        for tool, want in (("gnu", g), ("llvm", l)):
            r = ar(tool, ["t", "r.a"], w, check=False)
            expect("%s %s (exit, listing)" % (tool, label), (r.returncode, r.stdout), want)
    os.makedirs(w + "/lib")
    ar("gnu", ["rc", "lib/r.a", "a.o"], w)
    ar("gnu", ["--thin", "rc", "lib/t.a", "lib/r.a"], w)
    for tool in both_tools():
        r = ar(tool, ["t", "lib/t.a"], w, check=False)
        if tool == "gnu":
            expect("gnu reads its /off:hdr thin entries", (r.returncode, r.stdout), (0, b"a.o\n"))
        else:
            expect("llvm rejects /off:hdr thin entries", (r.stdout, b"not all decimal numbers: '0:" in r.stderr), (b"", True))


# ---------------------------------------------------------------- E27

@experiment("E27", "a regular archive stored as a member of a regular archive")
def e27(w):
    simple(w, "a.o", "fa")
    simple(w, "b.o", "fb")
    for tool in both_tools():
        make(tool, "rc", "inner.a", ["a.o"], w)
        d = make(tool, "rc", "outer.a", ["inner.a", "b.o"], w)
        expect(tool + " nested archive: not indexed, not flattened", (names_of(d), index_of(d)[1]),
               (["/", "inner.a", "b.o"], [("fb", "b.o")]))


# ---------------------------------------------------------------- E28

LTO_CXX_SRC = ("inline int inl(int x) { return x + 1; }\nint use_inl(int y) { return inl(y); }\n"
               "__attribute__((weak)) extern int wref(void);\nint callw(void) { return wref ? wref() : 0; }\n"
               "__thread int tvar = 3;\nstatic int sdat = 7;\nint getsdat(void) { return sdat; }\nint ucommon[4];\n")


def elf_sections(path):
    """An ELF file's sections: (name, data) in order."""
    d = read(path)
    is64 = d[4] == 2
    E = "<" if d[5] == 1 else ">"
    if is64:
        shoff = struct.unpack(E + "Q", d[0x28:0x30])[0]
        shentsize, shnum, shstrndx = struct.unpack(E + "HHH", d[0x3A:0x40])
    else:
        shoff = struct.unpack(E + "I", d[0x20:0x24])[0]
        shentsize, shnum, shstrndx = struct.unpack(E + "HHH", d[0x2E:0x34])
    heads = []
    for i in range(shnum):
        o = shoff + i * shentsize
        if is64:
            nm, typ, fl, ad, off, size = struct.unpack(E + "IIQQQQ", d[o:o + 40])
        else:
            nm, typ, fl, ad, off, size = struct.unpack(E + "IIIIII", d[o:o + 24])
        heads.append((nm, typ, off, size))
    names = heads[shstrndx]
    out = []
    for nm, typ, off, size in heads:
        s0 = names[2] + nm
        name = d[s0:d.index(b"\0", s0)].decode("latin1")
        out.append((name, d[off:off + size] if typ != 8 else b""))
    return out


def lto_entries(data):
    """The entries of a .gnu.lto_.symtab section, as measured: name\\0, comdat\\0,
    kind (1 byte), visibility (1 byte), size (8 bytes), slot (4 bytes)."""
    out = []
    p = 0
    while p < len(data):
        e = data.index(b"\0", p)
        name = data[p:e].decode("latin1")
        p = e + 1
        e = data.index(b"\0", p)
        comdat = data[p:e].decode("latin1")
        p = e + 1
        kind, vis = data[p], data[p + 1]
        size = struct.unpack("<Q", data[p + 2:p + 10])[0]
        p += 14
        out.append((name, comdat, kind, vis, size))
    return out


@experiment("E28", "GCC LTO objects' symbol table (.gnu.lto_.symtab.*), and what GNU ar's index takes from it")
def e28(w):
    write(w + "/l.c", LTO_SRC)
    run([GCC, "-flto", "-fcommon", "-c", "-o", w + "/slim.o", w + "/l.c"])
    run([GCC, "-flto", "-ffat-lto-objects", "-fcommon", "-c", "-o", w + "/fat.o", w + "/l.c"])
    write(w + "/m.cc", LTO_CXX_SRC)
    run(["g++", "-flto", "-fcommon", "-c", "-o", w + "/m.o", w + "/m.cc"])
    c_entries = [("lto_func", "", 0, 0), ("lto_weak", "", 1, 0), ("lto_hidden", "", 0, 0), ("lto_call", "", 0, 0),
                 ("lto_common", "", 4, 4), ("lto_data", "", 0, 0), ("lto_ext", "", 2, 0)]
    cxx_entries = [("_Z3inli", "_Z3inli", 1, 0), ("_Z7use_inli", "", 0, 0), ("_Z5callwv", "", 0, 0),
                   ("_Z7getsdatv", "", 0, 0), ("ucommon", "", 0, 0), ("tvar", "", 0, 0), ("_Z4wrefv", "", 3, 0)]
    for f, want in (("slim.o", c_entries), ("fat.o", c_entries), ("m.o", cxx_entries)):
        tables = [d for n, d in elf_sections(w + "/" + f) if n.startswith(".gnu.lto_.symtab.")]
        expect(f + ": one .gnu.lto_.symtab.<id> section", len(tables), 1)
        ents = [e for d in tables for e in lto_entries(d)]
        expect(f + ": entries (name, comdat, kind, size)", [(n, c, k, sz) for n, c, k, v, sz in ents], want)
        got = syms("gnu", [f], w)[1]
        expect(f + ": GNU index = the names of kinds 0, 1, 4, in order", got,
               [n for n, c, k, v, sz in ents if k in (0, 1, 4)])


# ---------------------------------------------------------------- E29

@experiment("E29", "GNU thin archives: a long name the member before has too is in // once")
def e29(w):
    os.makedirs(w + "/lib")
    simple(w, "a.o", "fa")
    simple(w, "b.o", "fb")
    simple(w, "d.o", "fd")

    def thin(args, setup=()):
        p = w + "/x.a"
        if os.path.exists(p):
            os.remove(p)
        for s in setup:
            ar("gnu", s, w)
        ar("gnu", args, w)
        _, ms = parse_archive(read(p))
        return ms[1].data, [dec(m.name_field) for m in ms[2:]]
    expect("a.o a.o", thin(["qcT", "x.a", "a.o", "a.o"]), (b"a.o/\n\n", ["/0", "/0"]))
    expect("a.o b.o a.o", thin(["qcT", "x.a", "a.o", "b.o", "a.o"]), (b"a.o/\nb.o/\na.o/\n\n", ["/0", "/5", "/10"]))
    expect("a.o, then a.o again", thin(["qcT", "x.a", "a.o"], [["qcT", "x.a", "a.o"]]), (b"a.o/\n\n", ["/0", "/0"]))
    if os.path.exists(w + "/lib/y.a"):
        os.remove(w + "/lib/y.a")
    data, names = thin(["rcT", "x.a", "lib/y.a", "d.o"], [["rc", "lib/y.a", "a.o", "b.o"]])
    expect("a regular archive's members: its path once", (data, [n.split(":")[0] for n in names]),
           (b"lib/y.a/\nd.o/\n", ["/0", "/0", "/9"]))
    for tool in both_tools():
        p = w + "/l.a"
        if os.path.exists(p):
            os.remove(p)
        ar(tool, ["qcT", "l.a", "a.o", "a.o"], w)
        note("%s qcT a.o a.o: // = %r" % (tool, parse_archive(read(p))[1][1].data))


# ==========================================================================

LARGE = False


def versions():
    out = []
    for cmd in ([GNU_AR, "--version"], [GNU_RANLIB, "--version"], [LLVM_AR, "--version"], [GCC, "--version"],
                [GAS, "--version"], [CLANG, "--version"], [SYS_CLANG, "--version"]):
        p = run(cmd, check=False)
        lines = p.stdout.decode(errors="replace").splitlines()
        extra = (" / " + lines[1].strip()) if cmd[0] == LLVM_AR and len(lines) > 1 else ""
        out.append(" ".join(cmd) + ": " + (lines[0] if lines else "?") + extra)
    plugins = sorted(os.listdir("/usr/lib/bfd-plugins")) if os.path.isdir("/usr/lib/bfd-plugins") else []
    out.append("bfd plugins: %r" % plugins)
    return out


def main(argv):
    global LARGE
    keep = "--keep" in argv
    LARGE = "--large" in argv
    only = [a for a in argv if not a.startswith("--")]
    for v in versions():
        print(v)
    root = os.path.expanduser("~/dev/cleanroom-ar")
    base = tempfile.mkdtemp(prefix="arfmt-", dir=root if os.path.isdir(root) else None)
    print("work dir:", base)
    try:
        for eid, title, fn in EXPERIMENTS:
            if only and eid not in only:
                continue
            CURRENT[0] = eid
            print("\n== %s: %s" % (eid, title))
            w = os.path.join(base, eid)
            os.makedirs(w)
            try:
                fn(w)
            except Exception as e:
                FAILURES.append((eid, "exception"))
                print("    [FAIL] exception: %s" % e)
    finally:
        if not keep:
            shutil.rmtree(base, ignore_errors=True)
    print("\n%d failure(s)" % len(FAILURES))
    for f in FAILURES:
        print("  ", f)
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
