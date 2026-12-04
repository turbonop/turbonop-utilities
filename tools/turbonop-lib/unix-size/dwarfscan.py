#!/usr/bin/env python3
"""DWARF redundancy across archive members (estimates for turbonop-lib).

    dwarfscan.py types OUT.json LIB.a...          ELF (x86-64 RELA) or Mach-O (64-bit LE) members
    dwarfscan.py lost OUT.json ORIG.a FOLDED.a ... (pairs; ELF only)

types: every named class/struct/union/enum definition at namespace scope
(not in an anonymous namespace) is a "type root". Its subtree's bytes in
.debug_info and the relocations inside it are recorded with two keys: by
name (tag + qualified name) and by name and structure (a hash of the
subtree: tags, attributes with strings resolved, references inside the
subtree by relative offset and outside it by the target's tag and name,
decl_file left out). Duplicates (all but the first of a key) are summed per
library (archive-level dedup) and across all libraries given.

Also: type units (DW_UT_type, in COMDAT groups) by signature.

lost: for each member of ORIG that lost COMDAT groups in FOLDED, the DWARF
still describing the lost code: subprogram DIE subtrees whose low_pc is in a
lost section (bytes and relocations), line-table sequences starting at a
lost section (bytes from its DW_LNE_set_address to the next), and other
debug relocations naming lost sections (aranges, rnglists, addr entries).
"""
import json, mmap, os, struct, sys
from concurrent.futures import ProcessPoolExecutor

# --- archives -------------------------------------------------------------

def members(m):
    pos, n = 8, len(m)
    while pos + 60 <= n:
        hdr = m[pos:pos + 60]
        name = hdr[:16].rstrip()
        size = int(hdr[48:58])
        dpos = pos + 60
        if name.startswith(b"#1/"):
            ln = int(name[3:])
            nm = bytes(m[dpos:dpos + ln]).rstrip(b"\0")
            yield nm, dpos + ln, size - ln
        else:
            yield name, dpos, size
        pos = dpos + size
        pos += pos & 1


SKIP = (b"/", b"/SYM64/", b"//", b"__.SYMDEF", b"__.SYMDEF SORTED", b"__.SYMDEF_64", b"__.SYMDEF_64 SORTED")

# --- object readers -> (sections{name: memoryview}, relocs{name: {off: (target, addend)}}, groups, secname_by_index)

def read_elf(o):
    shoff, = struct.unpack_from("<Q", o, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", o, 0x3C)
    if shnum == 0:
        shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
    if shstrndx == 0xFFFF:
        shstrndx = struct.unpack_from("<I", o, shoff + 0x28)[0]
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64) for i in range(shnum)]
    so = hdrs[shstrndx][4]

    def cstr(base, off):
        b = bytes(o[base + off:base + off + 512])
        return b.split(b"\0", 1)[0]

    names = [cstr(so, h[0]).decode("latin-1") for h in hdrs]
    secs = {}
    for i, h in enumerate(hdrs):
        if names[i].startswith(".debug") and h[1] != 4:
            secs.setdefault(names[i], []).append(i)
    # symbols
    symtab = next((i for i, h in enumerate(hdrs) if h[1] == 2), None)
    syms = []
    if symtab is not None:
        st = hdrs[symtab]
        stro = hdrs[st[6]][4]
        for j in range(st[5] // 24):
            nm, info, oth, shn, val, sz = struct.unpack_from("<IBBHQQ", o, st[4] + j * 24)
            syms.append((nm, info, shn, val))
    sec_of_sym = [(s[2] if 0 < s[2] < 0xFF00 else None) for s in syms]
    groups = {}
    for i, h in enumerate(hdrs):
        if h[1] == 17:
            sig = cstr(stro, syms[h[7]][0]) if syms else b""
            ent = struct.unpack_from("<%dI" % (h[5] // 4), o, h[4])
            groups[i] = (sig, ent[1:])
    relocs = {}
    for i, h in enumerate(hdrs):
        if h[1] == 4 and names[h[7]].startswith(".debug"):
            d = {}
            for off, info, add in struct.iter_unpack("<QQq", o[h[4]:h[4] + h[5]]):
                s = info >> 32
                ss = sec_of_sym[s] if s < len(sec_of_sym) else None
                d[off] = (ss, add)
            relocs[h[7]] = d
    return hdrs, names, secs, relocs, groups


class Unit:
    pass


FORM_FIXED = {0x0b: 1, 0x05: 2, 0x06: 4, 0x07: 8, 0x1e: 16, 0x11: 1, 0x12: 2, 0x13: 4, 0x14: 8,
              0x0c: 1, 0x19: 0, 0x21: 0, 0x0e: 4, 0x1f: 4, 0x17: 4, 0x10: 4, 0x20: 8,
              0x25: 1, 0x26: 2, 0x27: 3, 0x28: 4, 0x29: 1, 0x2a: 2, 0x2b: 3, 0x2c: 4, 0x1c: 4, 0x1d: 4}
# addr (0x01) variable; strings 0x08; LEB: 0x0d sdata,0x0f udata,0x15 ref_udata,0x1a strx,0x1b addrx,0x22 loclistx,0x23 rnglistx
# blocks: 0x0a block1, 0x03 block2, 0x04 block4, 0x09 block, 0x18 exprloc; 0x16 indirect


def uleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        if x < 0x80:
            return r, p
        s += 7


def sleb(b, p):
    r = s = 0
    while True:
        x = b[p]
        p += 1
        r |= (x & 0x7F) << s
        s += 7
        if x < 0x80:
            if x & 0x40:
                r -= 1 << s
            return r, p


def parse_abbrevs(ab, off):
    res = {}
    p = off
    while True:
        code, p = uleb(ab, p)
        if code == 0:
            return res
        tag, p = uleb(ab, p)
        ch = ab[p]
        p += 1
        specs = []
        while True:
            at, p = uleb(ab, p)
            fm, p = uleb(ab, p)
            ic = None
            if fm == 0x21:
                ic, p = sleb(ab, p)
            if at == 0 and fm == 0:
                break
            specs.append((at, fm, ic))
        res[code] = (tag, ch, specs)


TYPE_TAGS = {0x02, 0x13, 0x17, 0x04}  # class, struct, union, enum
NS = 0x39
DW_AT_name, DW_AT_decl, DW_AT_decl_file, DW_AT_sibling = 0x03, 0x3c, 0x3a, 0x01
REF_FORMS = {0x11, 0x12, 0x13, 0x14, 0x15}


def walk_info(info, abbrev, rel_info, strsec, stroffs, rel_stroffs, elf, _unused=None, _unused2=None, rel_addr=None):
    """Walks every unit; returns, per unit, its DIEs as parallel lists (offsets, tags, depths, attribute values, names, declarations, low_pc, strings)."""
    p, n = 0, len(info)
    out = []
    abcache = {}
    while p + 11 <= n:
        ustart = p
        ln = struct.unpack_from("<I", info, p)[0]
        if ln == 0xFFFFFFFF:
            break
        end = p + 4 + ln
        ver = struct.unpack_from("<H", info, p + 4)[0]
        sig = None
        if ver >= 5:
            ut = info[p + 6]
            asz = info[p + 7]
            aoff_at = p + 8
            q = p + 12
            if ut in (2, 6):
                sig = bytes(info[q:q + 8])
                q += 12
            elif ut in (4, 5):
                q += 8
        else:
            ut = 1
            aoff_at = p + 6
            asz = info[p + 10]
            q = p + 11
        aoff = struct.unpack_from("<I", info, aoff_at)[0]
        if elf and aoff_at in rel_info:
            aoff = rel_info[aoff_at][1]
        abbr = abcache.get(aoff)
        if abbr is None:
            abbr = abcache[aoff] = parse_abbrevs(abbrev, aoff)
        # DIEs
        offs, tags, depths, vals, names, decl, lowpc, strl = [], [], [], [], [], [], [], []
        depth = 0
        str_base = 8
        addr_base = 8
        while q < end:
            doff = q
            code, q = uleb(info, q)
            if code == 0:
                depth -= 1
                continue
            tag, ch, specs = abbr[code]
            v = []
            nm = None
            isdecl = False
            lp = None
            sl = []
            for at, fm, ic in specs:
                if fm == 0x16:
                    fm, q = uleb(info, q)
                a0 = q
                if fm in FORM_FIXED:
                    sz = FORM_FIXED[fm]
                    if fm == 0x0e or fm == 0x1f:  # strp / line_strp
                        if elf:
                            r = rel_info.get(a0)
                            so = r[1] if r else struct.unpack_from("<I", info, a0)[0]
                        else:
                            so = struct.unpack_from("<I", info, a0)[0]
                        val = cstr_at(strsec if fm == 0x0e else None, so)
                        if fm == 0x0e:
                            sl.append(so)
                    elif fm in (0x25, 0x26, 0x27, 0x28):
                        idx = int.from_bytes(info[a0:a0 + sz], "little")
                        val = ("strx", idx)
                    elif fm in (0x29, 0x2a, 0x2b, 0x2c):
                        val = ("addrx", int.from_bytes(info[a0:a0 + sz], "little"))
                    elif fm in REF_FORMS:
                        val = ("ref", ustart + int.from_bytes(info[a0:a0 + sz], "little"))
                    elif fm == 0x21:
                        val = ic
                    elif fm == 0x19:
                        val = True
                    elif fm == 0x17 or fm == 0x10:
                        val = ("off",)
                    elif fm == 0x20:
                        val = ("sig", bytes(info[a0:a0 + 8]))
                    else:
                        val = bytes(info[a0:a0 + sz])
                    q += sz
                elif fm == 0x01:
                    val = ("addr",)
                    if elf and a0 in rel_info:
                        val = ("addr", rel_info[a0][0])
                    q += asz
                elif fm == 0x08:
                    e = q
                    while info[e]:
                        e += 1
                    val = bytes(info[q:e])
                    q = e + 1
                elif fm in (0x0d,):
                    val, q = sleb(info, q)
                elif fm in (0x0f, 0x22, 0x23):
                    val, q = uleb(info, q)
                    if fm != 0x0f:
                        val = ("list",)
                elif fm == 0x15:
                    x, q = uleb(info, q)
                    val = ("ref", ustart + x)
                elif fm == 0x1a:
                    x, q = uleb(info, q)
                    val = ("strx", x)
                elif fm == 0x1b:
                    x, q = uleb(info, q)
                    val = ("addrx", x)
                elif fm in (0x0a, 0x03, 0x04, 0x09, 0x18):
                    if fm == 0x0a:
                        l = info[q]; q += 1
                    elif fm == 0x03:
                        l = struct.unpack_from("<H", info, q)[0]; q += 2
                    elif fm == 0x04:
                        l = struct.unpack_from("<I", info, q)[0]; q += 4
                    else:
                        l, q = uleb(info, q)
                    val = bytes(info[q:q + l])
                    q += l
                else:
                    raise ValueError("form %x" % fm)
                if at == 0x72 and tag in (0x11, 0x41):  # str_offsets_base
                    str_base = val if isinstance(val, int) else 8
                if at == 0x73 and tag in (0x11, 0x41):
                    addr_base = val if isinstance(val, int) else 8
                if isinstance(val, tuple) and val[0] == "strx":
                    so_at = str_base + val[1] * 4
                    if elf and so_at in rel_stroffs:
                        sl.append(rel_stroffs[so_at][1])
                        val = cstr_at(strsec, rel_stroffs[so_at][1])
                    elif stroffs is not None and so_at + 4 <= len(stroffs):
                        sl.append(struct.unpack_from("<I", stroffs, so_at)[0])
                        val = cstr_at(strsec, sl[-1])
                if at == 0x11 and isinstance(val, tuple) and val[0] == "addrx" and rel_addr is not None:
                    r = rel_addr.get(addr_base + val[1] * 8)
                    val = ("addr", r[0] if r else None)
                if at == DW_AT_name:
                    nm = val
                elif at == DW_AT_decl:
                    isdecl = True
                elif at == 0x11:
                    lp = val
                if at not in (DW_AT_decl_file, DW_AT_sibling):
                    v.append((at, val))
            offs.append(doff)
            tags.append(tag)
            depths.append(depth)
            vals.append(v)
            names.append(nm)
            decl.append(isdecl)
            lowpc.append(lp)
            strl.append(sl)
            if ch:
                depth += 1
        offs.append(end)
        depths.append(-1)
        out.append((ustart, end, ut, sig, offs, tags, depths, vals, names, decl, lowpc, strl))
        p = end
    return out




def cstr_at(sec, off):
    if sec is None:
        return ("line_strp", off)
    e = off
    b = sec
    try:
        e = bytes(b[off:off + 4096]).index(b"\0")
    except ValueError:
        return bytes(b[off:off + 4096])
    return bytes(b[off:off + e])


def subtree_end(depths, i):
    d = depths[i]
    j = i + 1
    while depths[j] > d:
        j += 1
    return j


def count_relocs(sorted_offs, lo, hi):
    import bisect
    return bisect.bisect_left(sorted_offs, hi) - bisect.bisect_left(sorted_offs, lo)


def type_roots(unit, rel_sorted, outside=None):
    ustart, end, ut, sig, offs, tags, depths, vals, names, decl, lowpc, strl = unit
    res = []
    off_index = {o: k for k, o in enumerate(offs[:-1])}
    # parent chain: stack of (depth -> index)
    stack = []
    n = len(tags)
    i = 0
    while i < n:
        d = depths[i]
        while stack and depths[stack[-1]] >= d:
            stack.pop()
        t = tags[i]
        if t in TYPE_TAGS and names[i] is not None and not decl[i]:
            scope = [tags[k] for k in stack[1:]]
            if all(s == NS for s in scope) and all(names[k] is not None for k in stack[1:]):
                j = subtree_end(depths, i)
                lo, hi = offs[i], offs[j] if j < len(offs) else end
                qual = b"::".join([names[k] if isinstance(names[k], bytes) else repr(names[k]).encode() for k in stack[1:]] + [names[i] if isinstance(names[i], bytes) else repr(names[i]).encode()])
                h = []
                for k in range(i, j):
                    vv = []
                    for at, val in vals[k]:
                        if isinstance(val, tuple) and val[0] == "ref":
                            tgt = val[1]
                            if lo <= tgt < hi:
                                val = ("in", tgt - lo)
                            else:
                                ti = off_index.get(tgt)
                                val = ("out", tags[ti], names[ti]) if ti is not None else ("out?",)
                        vv.append((at, val))
                    h.append((depths[k] - d, tags[k], tuple(vv)))
                sh = hash(tuple(h))
                nr = count_relocs(rel_sorted, lo, hi) if rel_sorted is not None else 0
                ss = set()
                for k in range(i, j):
                    ss.update(strl[k])
                res.append((hash((t, qual)), hash((t, qual, sh)), hi - lo, nr, tuple(ss)))
                i = j
                continue
        if outside is not None:
            outside.update(strl[i])
        if depths[i + 1] > d if i + 1 < len(depths) else False:
            stack.append(i)
        i += 1
    return res


def obj_dwarf_elf(o):
    hdrs, names, secs, relocs, groups = read_elf(o)
    def sec(nm):
        l = secs.get(nm)
        return [o[hdrs[i][4]:hdrs[i][4] + hdrs[i][5]] for i in l] if l else []
    def sidx(nm):
        return secs.get(nm, [])
    return hdrs, names, secs, relocs, groups, sec, sidx


def member_types(o, fmt):
    res, tus = [], []
    outside = set()
    if fmt == "elf":
        hdrs, names, secs, relocs, groups, sec, sidx = obj_dwarf_elf(o)
        abbrev = sec(".debug_abbrev")
        strs = sec(".debug_str")
        stroffs_i = sidx(".debug_str_offsets")
        stroffs = sec(".debug_str_offsets")
        addr_i = sidx(".debug_addr")
        if not abbrev:
            return res, tus, {}
        ab = abbrev[0]
        st = strs[0] if strs else None
        rso = relocs.get(stroffs_i[0], {}) if stroffs_i else {}
        rad = relocs.get(addr_i[0], {}) if addr_i else None
        for i in sidx(".debug_info"):
            info = o[hdrs[i][4]:hdrs[i][4] + hdrs[i][5]]
            rel = relocs.get(i, {})
            rs = sorted(rel)
            for u in walk_info(info, ab, rel, st, stroffs[0] if stroffs else None, rso, True, None, None, rad):
                if u[2] in (2, 6):
                    tus.append((u[3], u[1] - u[0], count_relocs(rs, u[0], u[1])))
                else:
                    res.extend(type_roots(u, rs, outside))
        strsec = st
    else:
        secs = macho_sections(o)
        if "__debug_info" not in secs:
            return res, tus, {}
        info = secs["__debug_info"]
        for u in walk_info(info, secs["__debug_abbrev"], {}, secs.get("__debug_str"), secs.get("__debug_str_offs"), {}, False, None):
            res.extend(type_roots(u, None, outside))
        strsec = secs.get("__debug_str")
    # strings: lengths of those type roots name, and which are also named outside them
    lens = {}
    if strsec is not None:
        for r in res:
            for so in r[4]:
                if so not in lens:
                    lens[so] = len(cstr_at(strsec, so)) + 1
    res = [(a, b, c, d, tuple(x for x in e if x not in outside)) for a, b, c, d, e in res]
    return res, tus, lens


def macho_sections(o):
    magic, cpu, sub, ft, ncmds, szcmds, flags, _ = struct.unpack_from("<IiiIIIII", o, 0)
    if magic != 0xFEEDFACF:
        return {}
    p = 32
    res = {}
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", o, p)
        if cmd == 0x19:
            nsects = struct.unpack_from("<I", o, p + 64)[0]
            for k in range(nsects):
                s = p + 72 + k * 80
                sn = bytes(o[s:s + 16]).rstrip(b"\0").decode()
                size, off = struct.unpack_from("<QI", o, s + 40)
                res[sn] = o[off:off + size]
        p += csz
    return res


def scan_types(path):
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    mv = memoryview(m)
    recs, tus = [], []
    info_total = 0
    nm = 0
    errs = 0
    for name, dpos, size in members(m):
        if name in SKIP:
            continue
        o = mv[dpos:dpos + size]
        fmt = "elf" if bytes(o[:4]) == b"\x7fELF" else "macho" if bytes(o[:4]) == b"\xcf\xfa\xed\xfe" else None
        if fmt is None:
            continue
        nm += 1
        try:
            r, t, lens = member_types(o, fmt)
        except Exception as e:
            errs += 1
            print("ERR", path, name, repr(e)[:200], file=sys.stderr)
            continue
        recs.append((r, lens))
        tus.append(t)
    return {"lib": os.path.basename(path), "file": os.path.getsize(path), "members": nm, "errors": errs,
            "types": recs, "tus": [[(s.hex(), a, b) for s, a, b in t] for t in tus]}


def summarize_types(results):
    glob_name, glob_struct = {}, {}
    out = {"libs": [], "total": {}}
    T = {"type_bytes": 0, "type_relocs": 0, "roots": 0, "dup_name_bytes": 0, "dup_name_relocs": 0,
         "dup_struct_bytes": 0, "dup_struct_relocs": 0, "dup_struct_roots": 0, "file": 0, "dup_struct_str_bytes": 0,
         "tu_bytes": 0, "tu_relocs": 0, "tu_count": 0, "tu_dup_bytes": 0, "tu_dup_relocs": 0, "tu_dup_count": 0,
         "xlib_dup_struct_bytes": 0, "xlib_dup_struct_relocs": 0, "xlib_tu_dup_bytes": 0, "xlib_tu_dup_relocs": 0}
    gtu = set()
    for r in results:
        L = {k: 0 for k in T}
        L["lib"] = r["lib"]
        L["file"] = r["file"]
        seen_n, seen_s, seen_tu = set(), set(), set()
        for mem, lens in r["types"]:
            keep, drop = set(), set()
            for kn, ks, sz, nr, ss in mem:
                (drop if ks in seen_s else keep).update(ss)
            L["dup_struct_str_bytes"] += sum(lens.get(x, 0) for x in drop - keep)
            for kn, ks, sz, nr, ss in mem:
                L["type_bytes"] += sz; L["type_relocs"] += nr; L["roots"] += 1
                if kn in seen_n:
                    L["dup_name_bytes"] += sz; L["dup_name_relocs"] += nr
                seen_n.add(kn)
                if ks in seen_s:
                    L["dup_struct_bytes"] += sz; L["dup_struct_relocs"] += nr; L["dup_struct_roots"] += 1
                seen_s.add(ks)
                if ks in glob_struct:
                    L["xlib_dup_struct_bytes"] += sz; L["xlib_dup_struct_relocs"] += nr
                glob_struct[ks] = 1
        for mem in r["tus"]:
            for s, sz, nr in mem:
                L["tu_bytes"] += sz; L["tu_relocs"] += nr; L["tu_count"] += 1
                if s in seen_tu:
                    L["tu_dup_bytes"] += sz; L["tu_dup_relocs"] += nr; L["tu_dup_count"] += 1
                seen_tu.add(s)
                if s in gtu:
                    L["xlib_tu_dup_bytes"] += sz; L["xlib_tu_dup_relocs"] += nr
                gtu.add(s)
        for k in T:
            T[k] += L[k]
        out["libs"].append(L)
    out["total"] = T
    return out


# --- lost DWARF -------------------------------------------------------------

def elf_groups_by_member(path):
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    mv = memoryview(m)
    res = {}
    for name, dpos, size in members(m):
        if name in SKIP:
            continue
        o = mv[dpos:dpos + size]
        if bytes(o[:4]) != b"\x7fELF":
            continue
        hdrs, names, secs, relocs, groups = read_elf_groups_only(o)
        res.setdefault(name, []).append(set(g[0] for g in groups.values()))
    return res


def read_elf_groups_only(o):
    shoff, = struct.unpack_from("<Q", o, 0x28)
    shnum, shstrndx = struct.unpack_from("<HH", o, 0x3C)
    if shnum == 0:
        shnum = struct.unpack_from("<Q", o, shoff + 0x20)[0]
    hdrs = [struct.unpack_from("<IIQQQQIIQQ", o, shoff + i * 64) for i in range(shnum)]
    groups = {}
    symtab = next((i for i, h in enumerate(hdrs) if h[1] == 2), None)
    if symtab is None:
        return hdrs, None, None, None, groups
    st = hdrs[symtab]
    stro = hdrs[st[6]][4]
    for i, h in enumerate(hdrs):
        if h[1] == 17:
            nmo = struct.unpack_from("<I", o, st[4] + h[7] * 24)[0]
            sig = bytes(o[stro + nmo:stro + nmo + 4096]).split(b"\0", 1)[0]
            ent = struct.unpack_from("<%dI" % (h[5] // 4), o, h[4])
            groups[i] = (sig, ent[1:])
    return hdrs, None, None, None, groups


def lost_member(args):
    path, dpos, size, lost_sigs = args
    with open(path, "rb") as f:
        m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
    o = memoryview(m)[dpos:dpos + size]
    hdrs, names, secs, relocs, groups = read_elf(o)
    lost = set()
    for gi, (sig, ents) in groups.items():
        if sig in lost_sigs:
            lost.update(ents)
    R = {"sub_bytes": 0, "sub_relocs": 0, "subs": 0, "line_bytes": 0, "seqs": 0, "other_relocs": {}, "lost_sections": len(lost)}
    if not lost:
        return R
    def sidx(nm):
        return secs.get(nm, [])
    def sec(i):
        return o[hdrs[i][4]:hdrs[i][4] + hdrs[i][5]]
    if not sidx(".debug_info") or not sidx(".debug_abbrev"):
        return R
    ab = sec(sidx(".debug_abbrev")[0])
    st = sec(sidx(".debug_str")[0]) if sidx(".debug_str") else None
    so_i = sidx(".debug_str_offsets")
    ad_i = sidx(".debug_addr")
    rso = relocs.get(so_i[0], {}) if so_i else {}
    rad = relocs.get(ad_i[0], {}) if ad_i else None
    for i in sidx(".debug_info"):
        info = sec(i)
        rel = relocs.get(i, {})
        rs = sorted(rel)
        for u in walk_info(info, ab, rel, st, sec(so_i[0]) if so_i else None, rso, True, None, None, rad):
            ustart, end, ut, sig, offs, tags, depths, vals, nms, decl, lowpc, strl = u
            k = 0
            n = len(tags)
            while k < n:
                if tags[k] == 0x2e and isinstance(lowpc[k], tuple) and lowpc[k][0] == "addr" and lowpc[k][1] in lost:
                    j = subtree_end(depths, k)
                    lo, hi = offs[k], offs[j] if j < len(offs) else end
                    R["sub_bytes"] += hi - lo
                    R["sub_relocs"] += count_relocs(rs, lo, hi)
                    R["subs"] += 1
                    k = j
                    continue
                k += 1
    # line sequences: relocations in .debug_line naming code sections, sorted
    for i in sidx(".debug_line"):
        rel = relocs.get(i, {})
        starts = sorted((off, t[0]) for off, t in rel.items() if t[0] is not None and t[0] >= 0 and not names[t[0]].startswith(".debug"))
        ln = hdrs[i][5]
        for k, (off, s) in enumerate(starts):
            nxt = starts[k + 1][0] if k + 1 < len(starts) else ln
            if s in lost:
                R["line_bytes"] += nxt - off + 3  # + the set_address opcode's own prefix
                R["seqs"] += 1
    for i, rel in relocs.items():
        nm = names[i]
        if nm in (".debug_info", ".debug_line"):
            continue
        c = sum(1 for t in rel.values() if t[0] in lost)
        if c:
            R["other_relocs"][nm] = R["other_relocs"].get(nm, 0) + c
    return R


def main():
    mode, out = sys.argv[1], sys.argv[2]
    jobs = int(os.environ.get("JOBS", os.cpu_count()))
    if mode == "types":
        libs = sorted(sys.argv[3:], key=os.path.getsize, reverse=True)
        res = []
        with ProcessPoolExecutor(jobs) as ex:
            for i, r in enumerate(ex.map(scan_types, libs)):
                res.append(r)
                print(f"{i+1}/{len(libs)} {r['lib']} errors={r['errors']}", file=sys.stderr, flush=True)
        s = summarize_types(res)
        json.dump(s, open(out, "w"), indent=1)
        print(json.dumps(s["total"], indent=1))
    elif mode == "lost":
        pairs = sys.argv[3:]
        tasks = []
        for a, b in zip(pairs[::2], pairs[1::2]):
            folded = elf_groups_by_member(b)
            with open(a, "rb") as f:
                m = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            mv = memoryview(m)
            seen = {}
            for name, dpos, size in members(m):
                if name in SKIP:
                    continue
                o = mv[dpos:dpos + size]
                if bytes(o[:4]) != b"\x7fELF":
                    continue
                k = seen.get(name, 0)
                seen[name] = k + 1
                hdrs, _, _, _, groups = read_elf_groups_only(o)
                orig = set(g[0] for g in groups.values())
                fl = folded.get(name, [set()])
                have = fl[k] if k < len(fl) else set()
                lostsig = orig - have
                if lostsig:
                    tasks.append((a, dpos, size, lostsig))
        tasks.sort(key=lambda t: -t[2])
        T = {"sub_bytes": 0, "sub_relocs": 0, "subs": 0, "line_bytes": 0, "seqs": 0, "other_relocs": {}, "lost_sections": 0, "givers": len(tasks)}
        with ProcessPoolExecutor(jobs) as ex:
            for r in ex.map(lost_member, tasks, chunksize=1):
                for k, v in r.items():
                    if k == "other_relocs":
                        for kk, vv in v.items():
                            T[k][kk] = T[k].get(kk, 0) + vv
                    else:
                        T[k] += v
        json.dump(T, open(out, "w"), indent=1)
        print(json.dumps(T, indent=1))


if __name__ == "__main__":
    main()
