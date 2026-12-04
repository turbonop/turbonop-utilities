#!/usr/bin/env python3
"""Byte breakdown of ELF static libraries, with compression and CREL estimates.

    elfscan.py OUT.json LIB.a...

One worker per library (largest first, every core). Per library:
  - bytes by section kind (file bytes; NOBITS excluded), section counts,
    ELF headers, section header tables, padding, archive overhead;
  - .debug_* (not relocation) sections compressed: zstd 1/3/9, zlib 1/6
    (ELF64 Chdr of 24 bytes added; a section only when smaller);
  - every SHT_RELA section's size as CREL (LLVM's encodeCrel, with addends);
  - .rela.debug_* entries by target kind (debug section symbol, code
    section symbol, other);
  - cross-member duplication: .debug_str / .debug_line_str strings,
    .strtab/.shstrtab names, .eh_frame CIEs, .comment contents.
"""
import json, mmap, os, struct, sys, zlib
from concurrent.futures import ProcessPoolExecutor
from compression import zstd

SHT_NOBITS, SHT_RELA, SHT_GROUP, SHT_SYMTAB = 8, 4, 17, 2
LEVELS = [("zstd1", 1), ("zstd3", 3), ("zstd9", 9), ("zlib1", 1), ("zlib6", 6)]


def members(m):
    if m[:8] != b"!<arch>\n":
        raise ValueError("not a GNU archive")
    pos, n = 8, len(m)
    while pos + 60 <= n:
        hdr = m[pos:pos + 60]
        name = hdr[:16].rstrip()
        size = int(hdr[48:58])
        yield name, pos, pos + 60, size
        pos = pos + 60 + size
        pos += pos & 1


def uleb_len(v):
    n = 1
    while v >= 0x80:
        v >>= 7
        n += 1
    return n


def sleb_len(v):
    n = 1
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and not b & 0x40) or (v == -1 and b & 0x40):
            return n
        n += 1


def crel_size(data):
    """Size of LLVM's CREL encoding (64-bit, with addends) of RELA bytes."""
    cnt = len(data) // 24
    if cnt == 0:
        return 1
    ents = list(struct.iter_unpack("<QQq", data))
    mask = 8
    for o, _, _ in ents:
        mask |= o
    shift = (mask & -mask).bit_length() - 1
    size = uleb_len(cnt * 8 + 4 + shift)
    off = add = sym = typ = 0
    M64 = (1 << 64) - 1
    for o, info, a in ents:
        d = ((o - off) & M64) >> shift
        off = o
        size += 1 if d < 0x10 else 1 + uleb_len(d >> 4)
        s, t = info >> 32, info & 0xFFFFFFFF
        if s != sym:
            dd = (s - sym) & 0xFFFFFFFF
            if dd >= 1 << 31:
                dd -= 1 << 32
            size += sleb_len(dd)
            sym = s
        if t != typ:
            dd = (t - typ) & 0xFFFFFFFF
            if dd >= 1 << 31:
                dd -= 1 << 32
            size += sleb_len(dd)
            typ = t
        if a != add:
            size += sleb_len(a - add)
            add = a
    return size


DEBUG_KINDS = {".debug_info", ".debug_str", ".debug_line", ".debug_line_str", ".debug_abbrev",
               ".debug_rnglists", ".debug_loclists", ".debug_str_offsets", ".debug_addr",
               ".debug_aranges", ".debug_frame", ".debug_names", ".debug_ranges", ".debug_loc",
               ".debug_macro", ".debug_types"}


def kind(name, typ):
    if typ == SHT_GROUP:
        return "group"
    if typ == SHT_RELA or name.startswith(".rela"):
        base = name[5:]
        if base.startswith(".debug_"):
            return "rela.debug_info" if base == ".debug_info" else "rela.debug_other"
        k = kind(base, 0)
        return "rela." + k
    if name.startswith(".debug_"):
        return name[1:] if name in DEBUG_KINDS else "debug_other"
    for p, k in ((".text", "text"), (".rodata", "rodata"), (".data.rel.ro", "data.rel.ro"),
                 (".data", "data"), (".tdata", "tdata"), (".bss", "bss"), (".tbss", "tbss"),
                 (".eh_frame", "eh_frame"), (".gcc_except_table", "gcc_except_table"),
                 (".init_array", "init_array"), (".fini_array", "init_array")):
        if name == p or name.startswith(p + "."):
            return k
    if name in (".symtab", ".strtab", ".shstrtab", ".symtab_shndx", ".comment", ".note.GNU-stack",
                ".note.gnu.property", ".llvm_addrsig", ".group"):
        return name[1:]
    return "other"


def add(d, k, v):
    d[k] = d.get(k, 0) + v


def strings_into(data, seen, acc):
    total = uniq = 0
    for s in data.split(b"\0")[:-1] if data.endswith(b"\0") else data.split(b"\0"):
        ln = len(s) + 1
        total += ln
        h = hash(s)
        if h not in seen:
            seen.add(h)
            uniq += ln
    acc[0] += total
    acc[1] += uniq


def eh_cies(data, seen, acc):
    pos, n = 0, len(data)
    while pos + 8 <= n:
        ln = struct.unpack_from("<I", data, pos)[0]
        if ln == 0:
            break
        cid = struct.unpack_from("<I", data, pos + 4)[0]
        rec = bytes(data[pos:pos + 4 + ln])
        if cid == 0:
            acc[0] += len(rec)
            acc[2] += 1
            h = hash(rec)
            if h not in seen:
                seen.add(h)
                acc[1] += len(rec)
        else:
            acc[3] += len(rec)
        pos += 4 + ln


def scan(path):
    r = {"lib": os.path.basename(path), "file": os.path.getsize(path), "bytes": {}, "count": {},
         "comp": {k: 0 for k, _ in LEVELS}, "comp_in": 0, "comp_bykind": {}, "crel": {},
         "rela_targets": {}, "other_names": {}, "members": 0, "nonelf": 0}
    b, c = r["bytes"], r["count"]
    seen_str, seen_lstr, seen_names, seen_cie, seen_cmt = set(), set(), set(), set(), set()
    acc_str, acc_lstr, acc_names, acc_cie, acc_cmt = [0, 0], [0, 0], [0, 0], [0, 0, 0, 0], [0, 0]
    zc = {lv: zstd.ZstdCompressor(level=lv) for _, lv in LEVELS[:3]}
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    mv = memoryview(m)
    archive_meta = 8
    for name, hpos, dpos, size in members(m):
        archive_meta += 60 + ((dpos + size) & 1)
        if name in (b"/", b"/SYM64/", b"//", b"__.SYMDEF", b"__.SYMDEF SORTED"):
            add(b, "archive_index" if name != b"//" else "archive_longnames", size)
            continue
        r["members"] += 1
        o = mv[dpos:dpos + size]
        if bytes(o[:4]) != b"\x7fELF" or o[4] != 2 or o[5] != 1:
            r["nonelf"] += 1
            add(b, "nonelf_member", size)
            continue
        shoff, = struct.unpack_from("<Q", o, 0x28)
        shentsize, shnum, shstrndx = struct.unpack_from("<HHH", o, 0x3A)
        if shnum == 0 and shoff:
            shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
        if shstrndx == 0xFFFF:
            shstrndx = struct.unpack_from("<I", o, shoff + 0x28)[0]
        add(b, "elf_header", 64)
        add(b, "section_headers", shnum * shentsize)
        add(c, "sections", shnum)
        secs = []
        for i in range(shnum):
            nm, ty, fl, ad, of, sz, lk, inf, al, es = struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64)
            secs.append((nm, ty, fl, of, sz, lk, inf))
        so = secs[shstrndx][3]
        names = []
        for (nm, ty, fl, of, sz, lk, inf) in secs:
            end = bytes(o[so + nm:so + nm + 256]).split(b"\0", 1)[0]
            names.append(end.decode("latin-1"))
        used = 64 + shnum * shentsize
        symkinds = None
        for i, (nm, ty, fl, of, sz, lk, inf) in enumerate(secs):
            if i == 0:
                continue
            nmx = names[i]
            k = kind(nmx, ty)
            add(c, k, 1)
            if ty == SHT_NOBITS:
                continue
            add(b, k, sz)
            used += sz
            data = o[of:of + sz]
            if k == "other":
                add(r["other_names"], nmx if not nmx.startswith(".") or nmx.count(".") < 3 else "." + nmx.split(".")[1], sz)
            if nmx.startswith(".debug_") and ty != SHT_RELA:
                raw = bytes(data)
                r["comp_in"] += sz
                kb = r["comp_bykind"].setdefault(k, {"in": 0, **{kk: 0 for kk, _ in LEVELS}})
                kb["in"] += sz
                for key, lv in LEVELS:
                    if key.startswith("zstd"):
                        cs = len(zc[lv].compress(raw, mode=zstd.ZstdCompressor.FLUSH_FRAME)) + 24
                    else:
                        cs = len(zlib.compress(raw, lv)) + 24
                    cs = min(cs, sz)
                    r["comp"][key] += cs
                    kb[key] += cs
                if nmx == ".debug_str":
                    strings_into(raw, seen_str, acc_str)
                elif nmx == ".debug_line_str":
                    strings_into(raw, seen_lstr, acc_lstr)
            if ty == SHT_RELA:
                add(r["crel"], k, crel_size(data))
                if k.startswith("rela.debug"):
                    if symkinds is None:
                        symkinds = []
                        st = secs[lk]
                        for j in range(st[4] // 24):
                            info = o[st[3] + j * 24 + 4]
                            shn = struct.unpack_from("<H", o, st[3] + j * 24 + 6)[0]
                            if (info & 0xF) == 3 and 0 < shn < len(names):
                                n2 = names[shn]
                                symkinds.append("sym_debug_str" if n2 in (".debug_str", ".debug_line_str") else
                                                "sym_debug" if n2.startswith(".debug") else "sym_section")
                            else:
                                symkinds.append("sym_named")
                    rt = r["rela_targets"].setdefault(k, {})
                    for (_, info, _) in struct.iter_unpack("<QQq", data):
                        s = info >> 32
                        add(rt, symkinds[s] if s < len(symkinds) else "?", 1)
            if nmx in (".strtab", ".shstrtab"):
                strings_into(bytes(data), seen_names, acc_names)
            elif nmx == ".eh_frame":
                eh_cies(data, seen_cie, acc_cie)
            elif nmx == ".comment":
                raw = bytes(data)
                acc_cmt[0] += sz
                if hash(raw) not in seen_cmt:
                    seen_cmt.add(hash(raw))
                    acc_cmt[1] += sz
        add(b, "padding", size - used)
    add(b, "archive_headers", archive_meta)
    r["dup"] = {"debug_str": acc_str, "debug_line_str": acc_lstr, "strtab_names": acc_names,
                "eh_cie": acc_cie, "comment": acc_cmt}
    return r


def main():
    out, libs = sys.argv[1], sys.argv[2:]
    libs.sort(key=os.path.getsize, reverse=True)
    res = []
    with ProcessPoolExecutor(max_workers=int(os.environ.get("JOBS", os.cpu_count()))) as ex:
        for i, r in enumerate(ex.map(scan, libs)):
            res.append(r)
            print(f"{i+1}/{len(libs)} {r['lib']}", file=sys.stderr, flush=True)
    json.dump(res, open(out, "w"))


if __name__ == "__main__":
    main()
