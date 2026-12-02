"""link.exe's incremental links, transition by transition: which changes
of a library between two links it relinks incrementally, and which it
refuses (a full link, and why, or an error).

    python probes.py [--only NAME...] [--kinds code rdata data bss] [--json FILE]

Each probe writes x64 objects itself (a minimal COFF writer: sections,
COMDATs, external, weak (alias) and absolute symbols, relocations, the
header's stamp), archives them with lib.exe, links them with main.obj
(/DEBUG /INCREMENTAL /VERBOSE:INCR, no CRT: /ENTRY:main /NODEFAULTLIB),
then writes the second state (a member's stamp changes whenever its
contents do, as a compiler's would), archives again, waits 1.5 s (see
docs/turbolib.md: a library rewritten within the second goes unnoticed),
and relinks. The relink's outcome: incremental (and the modules read
again), full (link.exe's reasons), or failed (the error).

A name is one of four kinds of COMDAT (--kinds): code (a function), rdata
(a string literal's kind of section), data, and bss. "alias" is how
turbolib's givers keep a name they gave up: a weak external (search kind
3) whose default is __ImageBase, then a plain undefined record of the
name. A "synthesized" member defines the copy and an absolute anchor its
givers refer to.
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402  (vs_env, vs_path, ROOT)

WORK = os.path.join(fixture.ROOT, "target", "fixtures", "turbolib-probes")

# Section characteristics.
CODE = 0x60500020  # code, execute, read, align 16
RDATA = 0x40300040  # initialized data, read, align 4
DATA = 0xC0300040  # initialized data, read, write, align 4
BSS = 0xC0300080  # uninitialized data, read, write, align 4
COMDAT = 0x00001000
INFO = 0x00000A00  # LNK_INFO | LNK_REMOVE (.drectve)

EXTERNAL, STATIC, WEAK = 2, 3, 105
# Write big-obj objects (/bigobj, as LLVM's), not regular ones (--bigobj).
BIGOBJ = False
ANY, LARGEST, ASSOCIATIVE = 2, 6, 5
REL32, ADDR64 = 4, 1

KINDS = {
    "code": (CODE, b"\xB8\x2A\x00\x00\x00\xC3" + b"\xCC" * 10, 0x20),
    "rdata": (RDATA, b"probe string\0\0\0\0", 0),
    "data": (DATA, b"\x01\x02\x03\x04\x05\x06\x07\x08", 0),
    "bss": (BSS, None, 0),
    "dyninit": None,
}


class Obj:
    """A COFF object being written."""

    def __init__(self, stamp):
        self.stamp = stamp
        self.sections = []  # [name, characteristics, data or size, relocations]
        self.symbols = []  # (name, value, section, type, class, aux bytes list)

    def symbol(self, name, value, section, klass, type_=0, aux=()):
        self.symbols.append((name, value, section, type_, klass, list(aux)))
        return len(self.symbols) - 1 + sum(len(s[5]) for s in self.symbols[:-1])

    def find(self, name):
        i = 0
        for s in self.symbols:
            if s[0] == name and s[2] != 0 and s[4] != WEAK:
                return i
            i += 1 + len(s[5])
        # (Not the weak record: a giver's relocations name its plain
        # undefined record.)
        i = 0
        for s in self.symbols:
            if s[0] == name and s[4] != WEAK:
                return i
            i += 1 + len(s[5])
        return self.undefined(name)

    def undefined(self, name):
        return self.symbol(name, 0, 0, EXTERNAL)

    def section(self, name, characteristics, data, selection=None, associate=0,
                relocations=()):
        """A section (its symbol too); `data` is bytes, or a size for
        uninitialized data."""
        self.sections.append([name, characteristics | (COMDAT if selection else 0), data,
                              list(relocations)])
        n = len(self.sections)
        size = data if isinstance(data, int) else len(data)
        aux = struct.pack("<IHHIHB3x", size, len(relocations), 0, 0,
                          associate if selection == ASSOCIATIVE else 0, selection or 0)
        self.symbol(name, 0, n, STATIC, aux=[aux])
        return n

    def comdat(self, kind, name, selection=ANY, extra=b""):
        if kind == "dyninit":
            # Data with a dynamic initializer: the data, then (associative)
            # its initializer and the .CRT$XCU entry that points to it.
            n = self.comdat("data", name, selection, extra)
            init = self.section(b".text$di", CODE, b"\xC3" + b"\xCC" * 15,
                                selection=ASSOCIATIVE, associate=n)
            init_name = b"??__E" + name
            self.symbol(init_name, 0, init, STATIC, 0x20)
            self.section(b".CRT$XCU", RDATA, b"\0" * 8, selection=ASSOCIATIVE, associate=n,
                         relocations=[(0, init_name, ADDR64)])
            return n
        characteristics, data, type_ = KINDS[kind]
        if data is None:
            data = 8
        else:
            data = data + extra
        sname = {"code": b".text$mn", "rdata": b".rdata", "data": b".data", "bss": b".bss"}[kind]
        n = self.section(sname, characteristics, data, selection=selection)
        self.symbol(name, 0, n, EXTERNAL, type_)
        return n

    def alias(self, name, default=b"__ImageBase", search=3):
        """turbolib's alias: the weak external, then a plain undefined record."""
        d = self.find(default) if any(s[0] == default for s in self.symbols) else \
            self.undefined(default)
        aux = struct.pack("<II10x", d, search)
        self.symbol(name, 0, 0, WEAK, aux=[aux])
        self.undefined(name)

    def absolute(self, name, value=0):
        self.symbol(name, value, -1 & 0xFFFF, EXTERNAL)

    def bytes(self):
        strings = bytearray(4)

        def put_name(name):
            if len(name) <= 8:
                return name.ljust(8, b"\0")
            off = len(strings)
            strings.extend(name + b"\0")
            return struct.pack("<II", 0, off)

        n = len(self.sections)
        big = BIGOBJ
        at = (56 if big else 20) + 40 * n
        headers, body = bytearray(), bytearray()
        for name, characteristics, data, relocations in self.sections:
            if isinstance(data, int):
                size, raw = data, b""
            else:
                size, raw = len(data), data
            pointer = at + len(body) if raw else 0
            body.extend(raw)
            rel_at = at + len(body) if relocations else 0
            for offset, symbol, kind in relocations:
                body.extend(struct.pack("<IIH", offset, self.find(symbol), kind))
            headers.extend(put_name(name) + struct.pack("<IIIIIIHHI", 0, 0, size, pointer,
                                                        rel_at, 0, len(relocations), 0,
                                                        characteristics))
        table_at = at + len(body)
        table = bytearray()
        count = 0
        for name, value, section, type_, klass, aux in self.symbols:
            if big:
                if section == 0xFFFF:
                    section = -1
                table.extend(put_name(name) + struct.pack("<IiHBB", value, section, type_, klass,
                                                          len(aux)))
            else:
                if section < 0:
                    section &= 0xFFFF
                table.extend(put_name(name) + struct.pack("<IHHBB", value, section, type_,
                                                          klass, len(aux)))
            count += 1
            for a in aux:
                table.extend(a.ljust(20 if big else 18, b"\0"))
                count += 1
        struct.pack_into("<I", strings, 0, len(strings))
        if big:
            class_id = bytes.fromhex("c7a1bad1eebaa94baf20faf66aa4dcb8")
            header = struct.pack("<HHHHI", 0, 0xFFFF, 2, 0x8664, self.stamp) + class_id + \
                struct.pack("<IIIIIII", 0, 0, 0, 0, n, table_at, count)
        else:
            header = struct.pack("<HHIIIHH", 0x8664, n, self.stamp, table_at, count, 0, 0)
        return bytes(header + headers + body + table + strings)


def main_obj(code_refs, data_refs, stamp=1):
    """main: calls each of `code_refs`, takes the address of each of
    `data_refs`, returns."""
    o = Obj(stamp)
    text = bytearray()
    relocations = []
    for name in code_refs:
        relocations.append((len(text) + 1, name, REL32))
        text.extend(b"\xE8\0\0\0\0")
    for name in data_refs:
        relocations.append((len(text) + 3, name, REL32))
        text.extend(b"\x48\x8D\x05\0\0\0\0")
    text.extend(b"\xC3")
    for name in code_refs + data_refs:
        o.undefined(name)
    n = o.section(b".text", CODE, bytes(text), relocations=relocations)
    o.symbol(b"main", 0, n, EXTERNAL, 0x20)
    return o


def member(stamp, kind, strong=(), aliases=(), refs=(), absolutes=(), own=None,
           selection=ANY, extra=b"", uses=()):
    """A library member: COMDAT definitions (`strong`), turbolib's aliases,
    undefined references, absolute symbols, and a non-COMDAT function of
    its own (`own`) that main calls, so that a link loads it, and that
    refers to `uses` (through their last records: a giver's plain
    undefined one)."""
    o = Obj(stamp)
    for name in strong:
        o.comdat(kind, name, selection=selection, extra=extra)
    for name in aliases:
        o.alias(name)
    for name in refs:
        o.undefined(name)
    for name, value in absolutes:
        o.absolute(name, value)
    if own:
        text = bytearray()
        relocations = []
        for name in uses:
            relocations.append((len(text) + 3, name, REL32))
            text.extend(b"\x48\x8D\x05\0\0\0\0")
        text.extend(b"\x31\xC0\xC3")
        n = o.section(b".text", CODE, bytes(text), relocations=relocations)
        o.symbol(own, 0, n, EXTERNAL, 0x20)
    return o


# --- Running a probe ---------------------------------------------------------

def write_state(d, state, env):
    """Writes each library's members and archives it (lib.exe), and the
    filler library (once: it never changes)."""
    libs = dict(state["libs"])
    if not os.path.exists(os.path.join(d, "filler.lib")):
        libs["filler.lib"] = [(f"f{i}.obj", member(1000 + i, "code", own=name))
                              for i, name in enumerate(FILLER)]
    for lib, members in libs.items():
        names = []
        for name, obj in members:
            path = os.path.join(d, name)
            with open(path, "wb") as f:
                f.write(obj.bytes())
            names.append(name)
        out = os.path.join(d, lib)
        if os.path.exists(out):
            os.remove(out)
        r = subprocess.run(["lib", "/nologo", f"/OUT:{lib}"] + names, cwd=d, env=env,
                           capture_output=True, text=True, shell=True)
        if r.returncode:
            raise RuntimeError(f"lib {lib}: {r.stdout}{r.stderr}")
    with open(os.path.join(d, "main.obj"), "wb") as f:
        f.write(state["main"].bytes())


def link(d, env, libs):
    args = ["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR", "/NODEFAULTLIB",
            "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "/OUT:p.exe", "main.obj"] + list(libs)
    r = subprocess.run(args, cwd=d, env=env, capture_output=True, text=True, errors="replace",
                       shell=True)
    return r.returncode, r.stdout + r.stderr


def outcome(rc, text):
    lines = [l.strip() for l in text.splitlines() if l.strip()]
    full = [l for l in lines if "performing full link" in l]
    errors = [l for l in lines if "error LNK" in l]
    changed = next((l for l in lines if "modules have changed" in l), None)
    if rc:
        return {"result": "failed", "why": errors[:3] or lines[-3:]}
    if full:
        return {"result": "full", "why": full}
    if changed:
        return {"result": "incremental", "why": [changed]}
    return {"result": "full", "why": ["(no incremental state)"] + lines[:3]}


def run_probe(name, kind, before, after, env):
    d = os.path.join(WORK, f"{name}-{kind}")
    if os.path.exists(d):
        shutil.rmtree(d)
    os.makedirs(d)
    libs = list(before["libs"]) + ["filler.lib"]
    write_state(d, before, env)
    rc, text = link(d, env, libs)
    if rc:
        return {"probe": name, "kind": kind, "result": "first link failed",
                "why": text.strip().splitlines()[-3:]}
    time.sleep(1.5)
    for lib in libs:
        if lib not in after["libs"]:
            os.remove(os.path.join(d, lib))
    write_state(d, after, env)
    rc, text = link(d, env, list(after["libs"]) + ["filler.lib"])
    return {"probe": name, "kind": kind, **outcome(rc, text)}


# --- The probes --------------------------------------------------------------
#
# Names: X is the COMDAT that moves; p, q, k, n are members' own functions
# (main calls them, so that the link loads their members); A an anchor.
# Stamps: a member that changes gets a new one.

X, A = b"probe_X", b"__turbolib$anchor$probe"
P, Q, K, N, S = b"own_p", b"own_q", b"own_k", b"own_n", b"own_s"


# Unchanging members main calls (in a library of their own), so that a
# probe's few changed modules are few of the link's: link.exe refuses an
# incremental link when too many changed ("too many modules have
# changed").
FILLER = [f"own_f{i}".encode() for i in range(60)]


def refs_main(kind, extra=()):
    code = [P, Q, K] + list(extra) + FILLER
    data = []
    if kind == "code":
        code.append(X)
    else:
        data.append(X)
    return main_obj(code, data)


def probes(kind):
    m = refs_main(kind)
    out = {}

    def mem(stamp, **k):
        return member(stamp, kind, **k)

    k_alone = ("k.obj", mem(30, own=K))
    # 1. X moves from P to Q, both changed.
    out["moves between changed members"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, own=P)), ("q.obj", mem(21, strong=[X], own=Q)),
                            k_alone]}, "main": m})
    # 2. Two copies; the changed member drops its copy.
    out["changed member drops a copy another holds"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m})
    # 3. A changed member gains a copy another holds.
    out["changed member gains a copy another holds"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, strong=[X], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m})
    # 4. Folded: both copies become aliases, a new synthesized member holds X.
    out["copies folded into a new synthesized member"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)), k_alone,
                            ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]}, "main": m})
    folded = [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
              ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)), k_alone,
              ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]
    # 5. Unfolded: the reverse.
    out["folded copies unfolded"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, strong=[X], own=P)),
                            ("q.obj", mem(22, strong=[X], own=Q)), k_alone,
                            ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]}, "main": m})
    # 6. A partial fold: P gives X up, Q keeps its copy (same library).
    out["one member folds, another keeps a copy (same library)"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone,
                            ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]}, "main": m})
    partial = [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
               ("q.obj", mem(20, strong=[X], own=Q)), k_alone,
               ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]
    # 7. The partial fold, P read again (only its stamp changes).
    out["alias read again, another member of its library keeps a copy"] = (
        {"libs": {"l.lib": partial}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P))] + partial[1:]},
         "main": m})
    # 8. The same, the copy kept in another library.
    out["alias read again, a member of another library keeps a copy"] = (
        {"libs": {"l.lib": [partial[0], k_alone, partial[3]],
                  "o.lib": [("q.obj", mem(20, strong=[X], own=Q))]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P)), k_alone,
                            partial[3]],
                  "o.lib": [("q.obj", mem(20, strong=[X], own=Q))]}, "main": m})
    # 8b. The same, the other library searched first (its copy is the one
    # the link keeps).
    out["alias read again, a library searched before keeps the copy taken"] = (
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "l.lib": [partial[0], k_alone, partial[3]]}, "main": m},
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P)), k_alone,
                            partial[3]]}, "main": m})
    # 8c. Copies kept in two libraries searched first, and the giver's code
    # refers to the name (through its plain undefined record, as
    # turbolib's givers' relocations do).
    out["alias read again, its code uses it, two libraries before keep copies"] = (
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "o2.lib": [("k.obj", mem(30, strong=[X], own=K))],
                  "l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P, uses=[X])),
                            partial[3]]}, "main": m},
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "o2.lib": [("k.obj", mem(30, strong=[X], own=K))],
                  "l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P, uses=[X])),
                            partial[3]]}, "main": m})
    # 8d. The same, one library before.
    out["alias read again, its code uses it, a library before keeps a copy"] = (
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P, uses=[X])),
                            k_alone, partial[3]]}, "main": m},
        {"libs": {"o.lib": [("q.obj", mem(20, strong=[X], own=Q))],
                  "l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P, uses=[X])),
                            k_alone, partial[3]]}, "main": m})
    # 8e. The giver's code uses it, nothing else defines it.
    out["alias read again, its code uses it, every copy folded"] = (
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P, uses=[X])),
                            folded[1], k_alone, folded[3]]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P, uses=[X])),
                            folded[1], k_alone, folded[3]]}, "main": m})
    # 8f. A copy read again (its member's stamp changes) while a member of
    # another library holds an alias of the name; each order.
    for first, label in ((True, "searched before"), (False, "searched after")):
        before = {"o.lib": [("q.obj", mem(20, strong=[X], own=Q, uses=[X]))],
                  "l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P, uses=[X])),
                            k_alone, partial[3]]}
        after = {"o.lib": [("q.obj", mem(21, strong=[X], own=Q, uses=[X]))],
                 "l.lib": before["l.lib"]}
        order = ["o.lib", "l.lib"] if first else ["l.lib", "o.lib"]
        out[f"a copy read again, an alias in another library, the copy's library {label}"] = (
            {"libs": {k: before[k] for k in order}, "main": m},
            {"libs": {k: after[k] for k in order}, "main": m})
    # 8g. Several libraries, each with an alias of X and a synthesized
    # member defining it, and a library with a plain copy; one member read
    # again: the plain copy, or an alias.
    def lib_with_alias(i, stamp):
        anchor = f"__turbolib$anchor$probe{i}".encode()
        own = f"own_l{i}".encode()
        return [(f"p{i}.obj", mem(stamp, aliases=[X], refs=[anchor], own=own, uses=[X])),
                (f"s{i}.obj", mem(70 + i, strong=[X], absolutes=[(anchor, 0)]))]
    m_many = refs_main(kind, [b"own_l1", b"own_l2", b"own_l3"])
    for count in (2, 3):
        for reread in ("copy", "alias"):
            plain_p = ("pp.obj", mem(5, own=P))
            before = {"o.lib": [("q.obj", mem(20, strong=[X], own=Q, uses=[X])), k_alone,
                                plain_p]}
            after = {"o.lib": [("q.obj", mem(21 if reread == "copy" else 20, strong=[X], own=Q,
                                             uses=[X])), k_alone, plain_p]}
            for i in range(1, count + 1):
                before[f"l{i}.lib"] = lib_with_alias(i, 10 * i)
                after[f"l{i}.lib"] = lib_with_alias(i, 10 * i + (1 if reread == "alias" and i == 1
                                                                 else 0))
            if count == 2:
                before["l3.lib"] = [("p3.obj", mem(33, own=b"own_l3"))]
                after["l3.lib"] = before["l3.lib"]
            out[f"{count} libraries with an alias and a synthesized member, a {reread} read again"] = (
                {"libs": before, "main": m_many}, {"libs": after, "main": m_many})
    # 8h. At scale: a library of many givers of X and its synthesized
    # member, another library of many copies; one giver read again.
    for givers, copies in ((42, 20), (42, 0), (2, 20)):
        own_g = [f"own_g{i}".encode() for i in range(givers)]
        own_c = [f"own_c{i}".encode() for i in range(copies)]
        m_scale = refs_main(kind, own_g + own_c)
        lib_g = [(f"g{i}.obj", mem(200 + i, aliases=[X], refs=[A], own=own_g[i]))
                 for i in range(givers)] + [partial[3]]
        lib_c = [(f"c{i}.obj", mem(400 + i, strong=[X], own=own_c[i])) for i in range(copies)]
        before = {"g.lib": lib_g, "o.lib": [k_alone, ("pp.obj", mem(5, own=P)),
                                            ("qq.obj", mem(6, own=Q))] + lib_c}
        after = {"g.lib": [(f"g0.obj", mem(299, aliases=[X], refs=[A], own=own_g[0]))]
                 + lib_g[1:], "o.lib": before["o.lib"]}
        out[f"at scale, {givers} givers, {copies} copies in another library, a giver read again"] = (
            {"libs": before, "main": m_scale}, {"libs": after, "main": m_scale})
    # 8i. main.obj (an object on the command line, not a library member)
    # holds a copy too; a giver read again.
    m_with = main_obj([P, Q, K] + FILLER + ([X] if kind == "code" else []),
                      [] if kind == "code" else [X])
    m_with.comdat(kind, X)
    out["alias read again, an object on the command line holds a copy"] = (
        {"libs": {"l.lib": folded}, "main": m_with},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P))] + folded[1:]},
         "main": m_with})
    # 8j. Copies in many libraries, each its own; a giver read again.
    for libraries in (5, 40):
        own_c = [f"own_c{i}".encode() for i in range(libraries)]
        m_many = refs_main(kind, own_c)
        before = {f"c{i}.lib": [(f"c{i}.obj", mem(400 + i, strong=[X], own=own_c[i]))]
                  for i in range(libraries)}
        before["l.lib"] = folded
        after = dict(before)
        after["l.lib"] = [("p.obj", mem(12, aliases=[X], refs=[A], own=P))] + folded[1:]
        out[f"alias read again, copies in {libraries} libraries"] = (
            {"libs": before, "main": m_many}, {"libs": after, "main": m_many})
    # 8k. One giver of many names (as a big object of LLVM's gives
    # thousands), each also copied in another library.
    for count in (100, 3000):
        many = [f"probe_X{i}".encode() for i in range(count)]
        m_n = main_obj([P, Q, K] + FILLER, [])
        giver = lambda stamp: ("p.obj", member(stamp, kind, aliases=many, refs=[A], own=P))
        synth = ("s.obj", member(40, kind, strong=many, absolutes=[(A, 0)]))
        other = ("q.obj", member(20, kind, strong=many, own=Q))
        out[f"alias read again, {count} names aliased, copies in another library"] = (
            {"libs": {"o.lib": [other, k_alone], "l.lib": [giver(10), synth]}, "main": m_n},
            {"libs": {"o.lib": [other, k_alone], "l.lib": [giver(11), synth]}, "main": m_n})
    # 8l. The synthesized member's copy of X refers to Y, a COMDAT the
    # giver keeps (and another library has both); the giver read again.
    Y = b"probe_Y"

    def with_use(stamp, strong=(), aliases=(), refs=(), absolutes=(), own=None, calls=()):
        o = member(stamp, kind, aliases=aliases, refs=refs, absolutes=absolutes, own=own)
        for name in strong:
            if name == X and calls:
                n = o.section(b".text$mn", CODE, b"\xE8\0\0\0\0\xC3", selection=ANY,
                              relocations=[(1, c, REL32) for c in calls])
                o.symbol(X, 0, n, EXTERNAL, 0x20)
            else:
                o.comdat("code", name)
        return o
    for count in (1, 4):
        xs = [X] + [f"probe_X{i}".encode() for i in range(1, count)]
        ys = [Y] + [f"probe_Y{i}".encode() for i in range(1, count)]

        def synth_s(stamp):
            o = member(stamp, kind, absolutes=[(A, 0)])
            for x, y in zip(xs, ys):
                n = o.section(b".text$mn", CODE, b"\xE8\0\0\0\0\xC3", selection=ANY,
                              relocations=[(1, y, REL32)])
                o.symbol(x, 0, n, EXTERNAL, 0x20)
            return o

        def giver(stamp):
            o = member(stamp, kind, aliases=xs, refs=[A], own=P)
            for y in ys:
                o.comdat("code", y)
            return o

        def holder(stamp):
            o = member(stamp, kind, own=Q)
            for x, y in zip(xs, ys):
                n = o.section(b".text$mn", CODE, b"\xE8\0\0\0\0\xC3", selection=ANY,
                              relocations=[(1, y, REL32)])
                o.symbol(x, 0, n, EXTERNAL, 0x20)
                o.comdat("code", y)
            return o
        m_xy = main_obj([P, Q, K] + FILLER + xs, [])
        out[f"alias read again, the copy refers to a COMDAT the giver keeps, {count} names"] = (
            {"libs": {"o.lib": [("q.obj", holder(20)), k_alone],
                      "l.lib": [("p.obj", giver(10)), ("s.obj", synth_s(40))]}, "main": m_xy},
            {"libs": {"o.lib": [("q.obj", holder(20)), k_alone],
                      "l.lib": [("p.obj", giver(11)), ("s.obj", synth_s(40))]}, "main": m_xy})
    # 8m. The giver's own code calls several folded names, each copied in
    # another library too.
    for count in (1, 3, 4, 8):
        xs = [f"probe_X{i}".encode() for i in range(count)]
        m_c = main_obj([P, Q, K] + FILLER + xs, [])
        synth_n = ("s.obj", member(40, kind, strong=xs, absolutes=[(A, 0)]))
        other_n = ("q.obj", member(20, kind, strong=xs, own=Q))
        out[f"alias read again, its code calls {count} folded names copied elsewhere"] = (
            {"libs": {"o.lib": [other_n, k_alone],
                      "l.lib": [("p.obj", member(10, kind, aliases=xs, refs=[A], own=P,
                                                 uses=xs)), synth_n]}, "main": m_c},
            {"libs": {"o.lib": [other_n, k_alone],
                      "l.lib": [("p.obj", member(11, kind, aliases=xs, refs=[A], own=P,
                                                 uses=xs)), synth_n]}, "main": m_c})
    # 8n. As the real case reduced: names only the synthesized member
    # defines (the givers' alone), and one copied elsewhere too; two givers.
    for unique, calls in ((3, True), (3, False), (1, True)):
        only = [f"probe_U{i}".encode() for i in range(unique)]
        xs = only + [X]
        m_u = main_obj([P, Q, K] + FILLER + xs, [])
        s_u = ("s.obj", member(40, kind, strong=xs, absolutes=[(A, 0)]))

        def giver_u(stamp, own, xs=xs, calls=calls):
            return member(stamp, kind, aliases=xs, refs=[A], own=own,
                          uses=xs if calls else ())
        out[f"alias read again, {unique} names only folded, one copied elsewhere, calls {calls}"] = (
            {"libs": {"o.lib": [("q.obj", member(20, kind, strong=[X], own=Q)), k_alone],
                      "l.lib": [("p.obj", giver_u(10, P)), ("r.obj", giver_u(50, b"own_r")), s_u]},
             "main": main_obj([P, Q, K, b"own_r"] + FILLER + xs, [])},
            {"libs": {"o.lib": [("q.obj", member(20, kind, strong=[X], own=Q)), k_alone],
                      "l.lib": [("p.obj", giver_u(11, P)), ("r.obj", giver_u(50, b"own_r")), s_u]},
             "main": main_obj([P, Q, K, b"own_r"] + FILLER + xs, [])})
    # 9. Folded completely, an alias read again.
    out["alias read again, every copy folded"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P))] + folded[1:]},
         "main": m})
    # 10. Folded completely, the synthesized member read again.
    out["synthesized member read again"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": folded[:3] + [("s.obj", mem(41, strong=[X], absolutes=[(A, 0)]))]},
         "main": m})
    # 11. X moves from one synthesized member to another (givers re-anchored).
    A2 = b"__turbolib$anchor$probe2"
    out["copy moves to another synthesized member"] = (
        {"libs": {"l.lib": folded + [("t.obj", mem(50, absolutes=[(A2, 0)], own=S))]},
         "main": refs_main(kind, [S])},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A2], own=P)),
                            ("q.obj", mem(22, aliases=[X], refs=[A2], own=Q)), k_alone,
                            ("s.obj", mem(41, absolutes=[(A, 0)])),
                            ("t.obj", mem(51, strong=[X], absolutes=[(A2, 0)], own=S))]},
         "main": refs_main(kind, [S])})
    # 12. A synthesized member no longer needed (no giver refers to it).
    out["synthesized member no longer loaded"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, strong=[X], own=P)),
                            ("q.obj", mem(22, strong=[X], own=Q)), k_alone]}, "main": m})
    # 13. An anchor's value changes.
    out["anchor's value changes"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": folded[:3] + [("s.obj", mem(41, strong=[X], absolutes=[(A, 1)]))]},
         "main": m})
    # 14. A member added and loaded (a changed member refers to it).
    out["member added and loaded"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, strong=[X], refs=[N], own=P)),
                            ("q.obj", mem(20, own=Q)), k_alone,
                            ("n.obj", mem(60, own=N))]}, "main": m})
    # 15. A member no longer loaded, and removed.
    out["member no longer loaded, removed"] = (
        {"libs": {"l.lib": [("p.obj", mem(11, strong=[X], refs=[N], own=P)),
                            ("q.obj", mem(20, own=Q)), k_alone,
                            ("n.obj", mem(60, own=N))]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m})
    # 16. A loaded member renamed.
    out["loaded member renamed"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q2.obj", mem(20, own=Q)),
                            k_alone]}, "main": m})
    # 17. A COMDAT's selection changes (any to largest) in a changed member.
    out["selection changes"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, strong=[X], own=P, selection=LARGEST)),
                            ("q.obj", mem(20, own=Q)), k_alone]}, "main": m})
    # 18. The copy's size changes in a changed member.
    out["size changes"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)), ("q.obj", mem(20, own=Q)),
                            k_alone]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, strong=[X], own=P, extra=b"\0" * 16)),
                            ("q.obj", mem(20, own=Q)), k_alone]}, "main": m})
    # 19. Folded into a synthesized member that already exists (and changes).
    Y = b"probe_Y"
    m_y = main_obj([P, Q, K] + FILLER + ([X] if kind == "code" else []) + [Y],
                   [] if kind == "code" else [X])
    s_y = ("s.obj", member(40, "code", strong=[Y], absolutes=[(A, 0)]))

    def both(stamp):
        o = member(stamp, "code", strong=[Y], absolutes=[(A, 0)])
        o.comdat(kind, X)
        return o
    out["copies folded into an existing synthesized member"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], refs=[A], own=P)),
                            ("q.obj", mem(20, strong=[X], refs=[A], own=Q)), k_alone, s_y]},
         "main": m_y},
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)), k_alone,
                            ("s.obj", both(41))]}, "main": m_y})
    # 20. A changed member gains an alias of a folded name (absent to weak).
    out["changed member gains an alias"] = (
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)),
                            ("k.obj", mem(30, own=K)),
                            ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)),
                            ("k.obj", mem(31, aliases=[X], refs=[A], own=K)),
                            ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]}, "main": m})
    # 21. A changed member loses its alias (weak to absent).
    out["changed member loses an alias"] = (
        {"libs": {"l.lib": folded}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, refs=[A], own=P))] + folded[1:]}, "main": m})
    # 22. Two synthesized members of one library define X (two groups);
    # an alias read again.
    A2 = b"__turbolib$anchor$probe2"
    two = [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
           ("q.obj", mem(21, aliases=[X], refs=[A2], own=Q)), k_alone,
           ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)])),
           ("t.obj", mem(50, strong=[X], absolutes=[(A2, 0)]))]
    out["alias read again, two synthesized members define it"] = (
        {"libs": {"l.lib": two}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P))] + two[1:]},
         "main": m})
    # 23. The same, the second synthesized member in another library.
    out["alias read again, another library's synthesized member defines it"] = (
        {"libs": {"l.lib": [two[0], k_alone, two[3]], "o.lib": [two[1], two[4]]}, "main": m},
        {"libs": {"l.lib": [("p.obj", mem(12, aliases=[X], refs=[A], own=P)), k_alone, two[3]],
                  "o.lib": [two[1], two[4]]}, "main": m})
    # 24. Folded into a synthesized member that exists but the link didn't
    # load (nothing referred to its anchor), as a fixed set of buckets
    # would have it.
    unloaded = ("s.obj", member(40, "code", strong=[Y], absolutes=[(A, 0)]))
    out["copies folded into an existing synthesized member the link hadn't loaded"] = (
        {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P)),
                            ("q.obj", mem(20, strong=[X], own=Q)), k_alone, unloaded]},
         "main": m},
        {"libs": {"l.lib": [("p.obj", mem(11, aliases=[X], refs=[A], own=P)),
                            ("q.obj", mem(21, aliases=[X], refs=[A], own=Q)), k_alone,
                            ("s.obj", both(41))]}, "main": m})
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--kinds", nargs="+", default=list(KINDS))
    ap.add_argument("--json")
    ap.add_argument("--bigobj", action="store_true")
    a = ap.parse_args()
    global BIGOBJ
    BIGOBJ = a.bigobj
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    rows = []
    for kind in a.kinds:
        for name, (before, after) in probes(kind).items():
            if a.only and not any(o in name for o in a.only):
                continue
            row = run_probe(name.replace(" ", "-").replace(",", "").replace("(", "")
                            .replace(")", ""), kind, before, after, env)
            row["probe"] = name
            rows.append(row)
            print(f"{kind:6} {row['result']:12} {name}: {row['why'][:2]}", flush=True)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
