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
# The libraries' index: lib.exe's, or turbolib's under pull=preserve (--index).
INDEX = "lib.exe"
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


# --- Archives with turbolib's index ------------------------------------------
#
# lib.exe lets a later member's definition take an alias's index entry;
# a library turbolib folds under pull=preserve keeps each moved name sent
# to the member it was sent to before folding (the first to define it),
# its alias counting as a definition, and lists a synthesized member for
# its anchors alone (docs/turbolib.md, "The alias technique"). --index
# preserve writes the archives that way.

def is_synthesized(o):
    return any(s[0].startswith(b"__turbolib$anchor") and s[2] != 0 and s[4] == EXTERNAL
               for s in o.symbols)


def preserve_index(members):
    """[(name, member)] in archive order: each name once, sent to its first
    definer (a definition, absolute, or turbolib's alias), a synthesized
    member listed for its anchors alone."""
    index, seen = [], set()
    for member_name, o in members:
        synthesized = is_synthesized(o)
        for name, value, section, type_, klass, aux in o.symbols:
            defined = (klass == EXTERNAL and section != 0) or klass == WEAK
            if not defined or name in seen:
                continue
            if synthesized and not name.startswith(b"__turbolib$anchor"):
                continue
            seen.add(name)
            index.append((name, member_name))
    return index


def archive_header(name, size):
    return (name.ljust(16) + "0".ljust(12) + "".ljust(6) + "".ljust(6) + "644".ljust(8)
            + str(size).ljust(10) + "`\n").encode()


def write_archive(path, members, index):
    """A Microsoft archive of `members` ([(name, bytes)], names of at most
    15 characters) whose linker members list `index` ([(symbol, member
    name)], the first in that order, the second sorted)."""
    order = [n for n, _ in members]
    nul = bytes(1)
    count = len(index)
    first_size = 4 + 4 * count + sum(len(s) + 1 for s, _ in index)
    second_size = 4 + 4 * len(members) + 4 + 2 * count + sum(len(s) + 1 for s, _ in index)
    pos = 8 + 60 + first_size + (first_size & 1) + 60 + second_size + (second_size & 1)
    offsets = {}
    for n, data in members:
        offsets[n] = pos
        pos += 60 + len(data) + (len(data) & 1)
    first = struct.pack(">I", count) + b"".join(struct.pack(">I", offsets[m]) for _, m in index) \
        + b"".join(s + nul for s, _ in index)
    by_name = sorted(index)
    second = struct.pack("<I", len(members)) \
        + b"".join(struct.pack("<I", offsets[n]) for n in order) \
        + struct.pack("<I", count) \
        + b"".join(struct.pack("<H", order.index(m) + 1) for _, m in by_name) \
        + b"".join(s + nul for s, _ in by_name)
    out = bytearray(b"!<arch>\n")
    for body in (first, second):
        out += archive_header("/", len(body)) + body + (b"\n" if len(body) & 1 else b"")
    for n, data in members:
        out += archive_header(n + "/", len(data)) + data + (b"\n" if len(data) & 1 else b"")
    with open(path, "wb") as f:
        f.write(out)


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
        if INDEX == "preserve" and lib != "filler.lib":
            write_archive(out, [(name, obj.bytes()) for name, obj in members],
                          preserve_index(members))
            continue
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
    # 25. Folded, main doesn't refer to X: only the givers do (so the link
    # loads the synthesized member for them alone, as LLVM's members'
    # own names); a giver read again. Variants: the giver's code calls X
    # or not; its records are turbolib's alias or a plain undefined one;
    # one or two givers.
    m_no_x = main_obj([P, Q, K] + FILLER, [])
    for calls in (True, False):
        for records in ("alias", "undefined"):
            for count in (1, 2):
                def giver_n(stamp, own, calls=calls, records=records):
                    if records == "alias":
                        return member(stamp, kind, aliases=[X], refs=[A], own=own,
                                      uses=[X] if calls else ())
                    return member(stamp, kind, refs=[X, A], own=own, uses=[X] if calls else ())
                synth_x = ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))
                second = [("q.obj", giver_n(20, Q))] if count == 2 else [("q.obj", mem(20, own=Q))]
                out[f"only givers refer to X, {count} giver(s), {records}, calls {calls}, "
                    f"a giver read again"] = (
                    {"libs": {"l.lib": [("p.obj", giver_n(10, P))] + second + [k_alone, synth_x]},
                     "main": m_no_x},
                    {"libs": {"l.lib": [("p.obj", giver_n(11, P))] + second + [k_alone, synth_x]},
                     "main": m_no_x})
    # 26. Folded, and what calls X is a COMDAT Y both givers keep (as a
    # DenseMap's members call getNumBuckets): the link takes one giver's
    # copy of Y; either giver read again. Variants: main calls Y or only
    # the givers' own functions do; which giver changes.
    W = b"probe_W"

    def giver_y(stamp, own, folded=True):
        o = member(stamp, "code", aliases=[X], refs=[A]) if folded else \
            member(stamp, "code", strong=[X])
        n = o.section(b".text$mn", CODE, b"\xE8\0\0\0\0\xC3", selection=ANY,
                      relocations=[(1, X, REL32)])
        o.symbol(W, 0, n, EXTERNAL, 0x20)
        n = o.section(b".text", CODE, b"\xE8\0\0\0\0\x31\xC0\xC3",
                      relocations=[(1, W, REL32)])
        o.symbol(own, 0, n, EXTERNAL, 0x20)
        return o
    if kind == "code":
        synth_x = ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))
        for main_calls in (True, False):
            m_w = main_obj([P, Q, K] + FILLER + ([W] if main_calls else []), [])
            for changed in ("p", "q"):
                before = [("p.obj", giver_y(10, P)), ("q.obj", giver_y(20, Q)), k_alone, synth_x]
                after = [("p.obj", giver_y(11 if changed == "p" else 10, P)),
                         ("q.obj", giver_y(21 if changed == "q" else 20, Q)), k_alone, synth_x]
                out[f"only a COMDAT both givers keep calls X, main calls it {main_calls}, "
                    f"giver {changed} read again"] = (
                    {"libs": {"l.lib": before}, "main": m_w},
                    {"libs": {"l.lib": after}, "main": m_w})
                # The same unfolded (lib.exe's library): X a copy in each.
                before = [("p.obj", giver_y(10, P, False)), ("q.obj", giver_y(20, Q, False)),
                          k_alone]
                after = [("p.obj", giver_y(11 if changed == "p" else 10, P, False)),
                         ("q.obj", giver_y(21 if changed == "q" else 20, Q, False)), k_alone]
                out[f"unfolded, a COMDAT both members keep calls X, main calls it {main_calls}, "
                    f"member {changed} read again"] = (
                    {"libs": {"l.lib": before}, "main": m_w},
                    {"libs": {"l.lib": after}, "main": m_w})
    # 27. The first definer keeps its copy (the member the index sends X
    # to), the later givers alias X into the synthesized member; main
    # doesn't refer to X. Each member read again.
    R_ = b"own_r"
    m_r = main_obj([P, Q, K, R_] + FILLER, [])

    def first_keeps(bumped):
        return [("p.obj", mem(10 + (bumped == "p"), strong=[X], own=P, uses=[X])),
                ("q.obj", mem(20 + (bumped == "q"), aliases=[X], refs=[A], own=Q, uses=[X])),
                ("r.obj", mem(50 + (bumped == "r"), aliases=[X], refs=[A], own=R_, uses=[X])),
                ("k.obj", mem(30 + (bumped == "k"), own=K)),
                ("s.obj", mem(40 + (bumped == "s"), strong=[X], absolutes=[(A, 0)]))]
    for bumped in ("p", "q", "k", "s"):
        out[f"the first definer keeps its copy, later givers alias, {bumped} read again"] = (
            {"libs": {"l.lib": first_keeps(None)}, "main": m_r},
            {"libs": {"l.lib": first_keeps(bumped)}, "main": m_r})
    # 28. The same, and another member (after the first definer) keeps a
    # copy too (a partial fold beside the first definer's).
    def also_kept(bumped):
        return [("p.obj", mem(10 + (bumped == "p"), strong=[X], own=P, uses=[X])),
                ("q.obj", mem(20 + (bumped == "q"), strong=[X], own=Q, uses=[X])),
                ("r.obj", mem(50 + (bumped == "r"), aliases=[X], refs=[A], own=R_, uses=[X])),
                ("k.obj", mem(30 + (bumped == "k"), own=K)),
                ("s.obj", mem(40 + (bumped == "s"), strong=[X], absolutes=[(A, 0)]))]
    for bumped in ("p", "q", "r"):
        out[f"the first definer and another member keep copies, a giver aliases, "
            f"{bumped} read again"] = (
            {"libs": {"l.lib": also_kept(None)}, "main": m_r},
            {"libs": {"l.lib": also_kept(bumped)}, "main": m_r})
    # 29. Two libraries, each folded alone: each one's first definer keeps
    # its copy, its other givers alias into its own synthesized member.
    A2 = b"__turbolib$anchor$probe2"
    R2 = b"own_r2"
    m_two = main_obj([P, Q, K, R_, R2] + FILLER, [])

    def two_libs(bumped):
        return {
            "l.lib": [("p.obj", mem(10 + (bumped == "p"), strong=[X], own=P, uses=[X])),
                      ("q.obj", mem(20 + (bumped == "q"), aliases=[X], refs=[A], own=Q,
                                    uses=[X])),
                      ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))],
            "o.lib": [("r.obj", mem(50 + (bumped == "r"), strong=[X], own=R_, uses=[X])),
                      ("r2.obj", mem(60 + (bumped == "r2"), aliases=[X], refs=[A2], own=R2,
                                     uses=[X])),
                      ("k.obj", mem(30, own=K)),
                      ("t.obj", mem(70, strong=[X], absolutes=[(A2, 0)]))]}
    for bumped in ("p", "q", "r", "r2"):
        out[f"two libraries, each first definer keeps its copy, {bumped} read again"] = (
            {"libs": two_libs(None), "main": m_two}, {"libs": two_libs(bumped), "main": m_two})
    # 30. Fold decisions changing, the first definer (p) keeping its copy
    # throughout; main refers to X only through the members.
    P0 = b"own_p0"
    m_t = main_obj([P, Q, K, R_, P0] + FILLER, [])

    def lay(p="strong", q="strong", r="strong", s=None, stamps=(10, 20, 50, 40), p0=None):
        def one(name, own, how, stamp):
            if how == "strong":
                return (name, mem(stamp, strong=[X], own=own, uses=[X]))
            return (name, mem(stamp, aliases=[X], refs=[A], own=own, uses=[X]))
        members = []
        if p0:
            members.append(one("p0.obj", P0, p0, 5))
        else:
            members.append(("p0.obj", mem(5, own=P0)))
        members += [one("p.obj", P, p, stamps[0]), one("q.obj", Q, q, stamps[1]),
                    one("r.obj", R_, r, stamps[2]), ("k.obj", mem(30, own=K))]
        if s == "x":
            members.append(("s.obj", mem(stamps[3], strong=[X], absolutes=[(A, 0)])))
        elif s == "y":
            # The synthesized member holds another name only (no giver
            # refers to its anchor: the link doesn't load it).
            members.append(("s.obj", member(stamps[3], "code", strong=[b"probe_Y"],
                                            absolutes=[(A, 0)])))
        elif s == "xy":
            o = member(stamps[3], "code", strong=[b"probe_Y"], absolutes=[(A, 0)])
            o.comdat(kind, X)
            members.append(("s.obj", o))
        return {"libs": {"l.lib": members}, "main": m_t}
    out["first definer keeps: q, r fold into a new synthesized member"] = (
        lay(), lay(q="alias", r="alias", s="x", stamps=(10, 21, 51, 40)))
    out["first definer keeps: q, r unfold, the synthesized member gone"] = (
        lay(q="alias", r="alias", s="x"), lay(stamps=(10, 21, 51, 40)))
    out["first definer keeps: r joins q's fold"] = (
        lay(q="alias", s="x"), lay(q="alias", r="alias", s="x", stamps=(10, 20, 51, 40)))
    out["first definer keeps: r leaves the fold"] = (
        lay(q="alias", r="alias", s="x"), lay(q="alias", s="x", stamps=(10, 20, 51, 40)))
    out["first definer keeps: q, r fold into a synthesized member the link hadn't loaded"] = (
        lay(s="y"), lay(q="alias", r="alias", s="xy", stamps=(10, 21, 51, 41)))
    out["first definer keeps: a new first definer added before it, which keeps"] = (
        lay(q="alias", r="alias", s="x"),
        lay(p="alias", q="alias", r="alias", s="x", p0="strong", stamps=(11, 20, 50, 40)))
    # 31. Two libraries folded alone, each first definer keeping its copy;
    # members of both read again at once (as LLVM's AsmPrinter.cpp.obj, a
    # giver, and IRSymtab.cpp.obj, a copy, at every commit), in each order
    # of the libraries.
    A1, A2b = b"__turbolib$anchor$probe1", b"__turbolib$anchor$probe2"
    own = {n: f"own_{n}".encode() for n in ("p1", "q1", "r1", "p2", "q2", "r2")}
    m_31 = main_obj(list(own.values()) + [K] + FILLER, [])

    def lib31(i, anchor, bumped):
        def g(n, how, stamp):
            b = n in bumped
            if how == "strong":
                return (f"{n}.obj", mem(stamp + b, strong=[X], own=own[n], uses=[X]))
            return (f"{n}.obj", mem(stamp + b, aliases=[X], refs=[anchor], own=own[n],
                                    uses=[X]))
        return [g(f"p{i}", "strong", 100 * i), g(f"q{i}", "alias", 100 * i + 10),
                g(f"r{i}", "strong", 100 * i + 20),
                (f"s{i}.obj", mem(100 * i + 40, strong=[X], absolutes=[(anchor, 0)]))]
    for bumped in (("q1", "p2"), ("q1", "r2"), ("q1", "q2"), ("p1", "q2"), ("q1",), ("p2",)):
        for first in ("1", "2"):
            libs = {"l1.lib": lib31(1, A1, ()), "l2.lib": lib31(2, A2b, ())}
            after = {"l1.lib": lib31(1, A1, bumped), "l2.lib": lib31(2, A2b, bumped)}
            order = ["l1.lib", "l2.lib"] if first == "1" else ["l2.lib", "l1.lib"]
            libs = {k: libs[k] for k in order}
            after = {k: after[k] for k in order}
            libs["k.lib"] = after["k.lib"] = [k_alone]
            out[f"two libraries, first definers keep, {'+'.join(bumped)} read again, "
                f"l{first} first"] = ({"libs": libs, "main": m_31},
                                      {"libs": after, "main": m_31})
    # 32. A member that only refers to X (no definition of it: a plain
    # undefined record, or turbolib's alias), read again, while X is a
    # COMDAT of two members of its library and, or not, of a member of
    # another library too (issue #156: std::num_put<char>::id, also in
    # libcpmt.lib's locale.obj; a turbolib-made member refers to it).
    O = b"own_o"
    m_32 = main_obj([P, Q, R_, O, K] + FILLER, [])
    for records in ("undefined", "alias"):
        for other in ("none", "before", "after"):
            def state32(stamp_r, records=records, other=other):
                r = (mem(stamp_r, refs=[X], own=R_, uses=[X]) if records == "undefined"
                     else mem(stamp_r, aliases=[X], own=R_, uses=[X]))
                lib = [("p.obj", mem(10, strong=[X], own=P, uses=[X])),
                       ("q.obj", mem(20, strong=[X], own=Q, uses=[X])),
                       ("r.obj", r), k_alone]
                o = [("o.obj", mem(70, strong=[X] if other != "none" else [], own=O,
                                   uses=[X] if other != "none" else []))]
                if other == "before":
                    return {"libs": {"o.lib": o, "l.lib": lib}, "main": m_32}
                return {"libs": {"l.lib": lib, "o.lib": o}, "main": m_32}
            out[f"a member that only refers to X read again, {records}, "
                f"another library's copy: {other}"] = (state32(50), state32(51))
    # 33. The same, one library: which copies of X it holds (p's; p's and
    # q's; p's and a synthesized member's), and whether the member read
    # again also refers to an absolute (an anchor: the synthesized
    # member's, or k's).
    for copies in ("p", "pq", "ps"):
        for records in ("undefined", "alias"):
            for anchored in (False, True):
                def state33(stamp_r, copies=copies, records=records, anchored=anchored):
                    refs = [A] if anchored else []
                    r = (mem(stamp_r, refs=refs + [X], own=R_, uses=[X])
                         if records == "undefined"
                         else mem(stamp_r, aliases=[X], refs=refs, own=R_, uses=[X]))
                    lib = [("p.obj", mem(10, strong=[X], own=P, uses=[X])),
                           ("q.obj", mem(20, strong=[X] if copies == "pq" else [], own=Q,
                                         uses=[X] if copies == "pq" else [])),
                           ("r.obj", r)]
                    if copies == "ps":
                        lib += [("k.obj", mem(30, own=K)),
                                ("s.obj", mem(40, strong=[X], absolutes=[(A, 0)]))]
                    else:
                        lib += [("k.obj", mem(30, own=K, absolutes=[(A, 0)]))]
                    return {"libs": {"l.lib": lib, "o.lib": [("o.obj", mem(70, own=O))]},
                            "main": m_32}
                out[f"only refers, copies {copies}, {records}, anchor {anchored}, "
                    f"r read again"] = (state33(50), state33(51))
    # 34. Whose copy the link uses against whom the index names: X a
    # COMDAT of p and q (lib.exe's index names q, the later on its command
    # line: its archive holds the members last first), r only refers to
    # it and is read again; main loads p first, or q first.
    for first in ("p", "q"):
        refs = [P, Q] if first == "p" else [Q, P]
        m_34 = main_obj(refs + [R_, K] + FILLER, [])

        def state34(stamp_r, m_34=m_34):
            return {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P, uses=[X])),
                                       ("q.obj", mem(20, strong=[X], own=Q, uses=[X])),
                                       ("r.obj", mem(stamp_r, refs=[X], own=R_, uses=[X])),
                                       k_alone]}, "main": m_34}
        # 35. The same, r defining X itself (a copy of its own, the same
        # bytes, or a stub of other bytes): does the rule spare a module
        # that defines the name? (Option 1's premise.)
        for r_def in ("same", "stub"):
            def state35(stamp_r, m_34=m_34, r_def=r_def):
                o = mem(stamp_r, own=R_, uses=[X])
                if r_def == "same":
                    o.comdat(kind, X)
                else:
                    n = o.section(b".text$mn", CODE, b"\xE9\0\0\0\0" + b"\xCC" * 11,
                                  selection=ANY, relocations=[(1, b"probe_body", REL32)])
                    o.symbol(X, 0, n, EXTERNAL, 0x20)
                return {"libs": {"l.lib": [("p.obj", mem(10, strong=[X], own=P, uses=[X])),
                                           ("q.obj", mem(20, strong=[X], own=Q, uses=[X])),
                                           ("r.obj", o),
                                           ("k.obj", mem(30, own=K, strong=[b"probe_body"]))]},
                        "main": m_34}
            if kind == "code":
                out[f"r defines X ({r_def}), main loads {first} first, r read again"] = (
                    state35(50), state35(51))
        out[f"copy used against the index: main loads {first} first, r read again"] = (
            state34(50), state34(51))
    # 36. Option 1: the givers keep X as a stub (a COMDAT of X's name that
    # jumps to the body, which the synthesized member defines under a
    # private name, beside the anchor); the first definer keeps its copy
    # or (all) is a stub too; another library's copy, before or none.
    # main loads p or q first; each member read again.
    B = b"__turbolib$body$probe_X"

    def stub(stamp, own, anchored=True):
        o = probes_obj(stamp)
        if anchored:
            o.undefined(A)
        n = o.section(b".text$mn", CODE, b"\xE9\0\0\0\0" + b"\xCC" * 11, selection=ANY,
                      relocations=[(1, B, REL32)])
        o.symbol(X, 0, n, EXTERNAL, 0x20)
        t = o.section(b".text", CODE, b"\xE8\0\0\0\0\x31\xC0\xC3", relocations=[(1, X, REL32)])
        o.symbol(own, 0, t, EXTERNAL, 0x20)
        return o

    def body(stamp):
        o = probes_obj(stamp)
        n = o.section(b".text$mn", CODE, b"\x8D\x04\x09\x83\xC0\x07\xC3" + b"\xCC" * 9,
                      selection=ANY)
        o.symbol(B, 0, n, EXTERNAL, 0x20)
        o.absolute(A, 0)
        return o
    if kind == "code":
        for p_is in ("copy", "stub"):
            for other in ("none", "before"):
                for first in ("p", "q"):
                    refs = [P, Q] if first == "p" else [Q, P]
                    m_36 = main_obj(refs + [R_, K, O] + FILLER, [])
                    for bumped in ("p", "q", "s"):
                        def state36(b, p_is=p_is, other=other, m_36=m_36):
                            pm = mem(10 + (b == "p"), strong=[X], own=P, uses=[X]) \
                                if p_is == "copy" else stub(10 + (b == "p"), P)
                            lib = [("p.obj", pm), ("q.obj", stub(20 + (b == "q"), Q)),
                                   ("r.obj", stub(50, R_)), k_alone,
                                   ("s.obj", body(40 + (b == "s")))]
                            o = [("o.obj", mem(70, strong=[X] if other != "none" else [],
                                               own=O, uses=[X] if other != "none" else []))]
                            libs = {"o.lib": o, "l.lib": lib} if other == "before" else \
                                {"l.lib": lib, "o.lib": o}
                            return {"libs": libs, "main": m_36}
                        out[f"option 1: p {p_is}, other library {other}, main loads {first} "
                            f"first, {bumped} read again"] = (state36(None), state36(bumped))
    # 37. Option 2: the givers keep a one-byte copy of X, selection
    # largest; the synthesized member a whole one, largest; the first
    # definer's copy any (the compiler's) or largest (rewritten); another
    # library's copy (any) or none. Is it accepted, and incremental?
    LARGE = 6

    def small(stamp, own, anchored=True):
        o = probes_obj(stamp)
        if anchored:
            o.undefined(A)
        characteristics, data, type_ = KINDS["code" if kind == "code" else "data"]
        n = o.section(b".text$mn" if kind == "code" else b".data", characteristics, b"\xC3",
                      selection=LARGE)
        o.symbol(X, 0, n, EXTERNAL, type_)
        t = o.section(b".text", CODE, b"\x48\x8D\x05\0\0\0\0\x31\xC0\xC3",
                      relocations=[(3, X, REL32)])
        o.symbol(own, 0, t, EXTERNAL, 0x20)
        return o
    if kind in ("code", "data"):
        for p_sel in ("any", "largest"):
            for other in ("none", "after"):
                m_37 = main_obj([P, Q, R_, K, O] + FILLER, [])
                for bumped in ("q", "s"):
                    def state37(b, p_sel=p_sel, other=other):
                        pm = mem(10, strong=[X], own=P, uses=[X],
                                 selection=ANY if p_sel == "any" else LARGE)
                        sm = mem(40 + (b == "s"), strong=[X], absolutes=[(A, 0)],
                                 selection=LARGE)
                        lib = [("p.obj", pm), ("q.obj", small(20 + (b == "q"), Q)),
                               ("r.obj", small(50, R_)), k_alone, ("s.obj", sm)]
                        o = [("o.obj", mem(70, strong=[X] if other != "none" else [], own=O,
                                           uses=[X] if other != "none" else []))]
                        return {"libs": {"l.lib": lib, "o.lib": o}, "main": m_37}
                    out[f"option 2: p {p_sel}, other library {other}, {bumped} read again"] = (
                        state37(None), state37(bumped))
        # 38. Option 2 with an object on the command line (main.obj) that
        # holds its own copy of X (any), as a program's objects hold the
        # inline functions they use: every giver small, the synthesized
        # member whole, all largest; a giver, the synthesized member, or
        # main.obj read again. And the same with lib.exe's library.
        for layout in ("option 2", "option 2, whole copy any", "lib.exe"):
            for bumped in ("q", "s", "main"):
                def state38(b, layout=layout):
                    m = main_obj([P, Q, R_, K] + FILLER + ([X] if kind == "code" else []),
                                 [] if kind == "code" else [X], stamp=1 + (b == "main"))
                    m.comdat(kind, X)
                    if layout == "lib.exe":
                        lib = [("p.obj", mem(10, strong=[X], own=P, uses=[X])),
                               ("q.obj", mem(20 + (b == "q"), strong=[X], own=Q, uses=[X])),
                               ("r.obj", mem(50, strong=[X], own=R_, uses=[X])), k_alone]
                    else:
                        lib = [("p.obj", small(10, P)), ("q.obj", small(20 + (b == "q"), Q)),
                               ("r.obj", small(50, R_)), k_alone,
                               ("s.obj", mem(40 + (b == "s"), strong=[X], absolutes=[(A, 0)],
                                             selection=ANY if "any" in layout else LARGE))]
                    return {"libs": {"l.lib": lib}, "main": m}
                if layout == "lib.exe" and bumped == "s":
                    continue
                out[f"{layout}, main.obj holds a copy too, {bumped} read again"] = (
                    state38(None), state38(bumped))
    # 39. Givers keep each moved name as a common symbol (undefined, its
    # value a size: a definition that never wins over a real one), the
    # synthesized member its whole copy (any); main.obj with a copy of its
    # own (any) or not; another library's copy or not; each member read
    # again.
    def common(stamp, own):
        o = probes_obj(stamp)
        o.undefined(A)
        o.symbol(X, 1, 0, EXTERNAL, 0x20 if kind == "code" else 0)
        t = o.section(b".text", CODE, b"\x48\x8D\x05\0\0\0\0\x31\xC0\xC3",
                      relocations=[(3, X, REL32)])
        o.symbol(own, 0, t, EXTERNAL, 0x20)
        return o
    for main_copy in (False, True):
        for other in ("none", "after"):
            for bumped in ("p", "q", "s", "main"):
                def state39(b, main_copy=main_copy, other=other):
                    m = main_obj([P, Q, R_, K, O] + FILLER, [], stamp=1 + (b == "main"))
                    if main_copy:
                        m.comdat(kind, X)
                    lib = [("p.obj", common(10 + (b == "p"), P)),
                           ("q.obj", common(20 + (b == "q"), Q)),
                           ("r.obj", common(50, R_)), k_alone,
                           ("s.obj", mem(40 + (b == "s"), strong=[X], absolutes=[(A, 0)]))]
                    o = [("o.obj", mem(70, strong=[X] if other != "none" else [], own=O,
                                       uses=[X] if other != "none" else []))]
                    return {"libs": {"l.lib": lib, "o.lib": o}, "main": m}
                out[f"commons, main.obj copy {main_copy}, other library {other}, "
                    f"{bumped} read again"] = (state39(None), state39(bumped))
    return out


def probes_obj(stamp):
    return Obj(stamp)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--only", nargs="*")
    ap.add_argument("--kinds", nargs="+", default=list(KINDS))
    ap.add_argument("--json")
    ap.add_argument("--bigobj", action="store_true")
    ap.add_argument("--index", choices=["lib.exe", "preserve"], default="lib.exe",
                    help="the libraries' index: lib.exe's, or turbolib's under pull=preserve")
    a = ap.parse_args()
    global BIGOBJ, INDEX
    BIGOBJ = a.bigobj
    INDEX = a.index
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    rows = []
    for kind in a.kinds:
        for name, (before, after) in probes(kind).items():
            if a.only and not any(o in name for o in a.only):
                continue
            directory = "".join(c if c.isalnum() else "-" for c in name)
            row = run_probe(directory, kind, before, after, env)
            row["probe"] = name
            rows.append(row)
            print(f"{kind:6} {row['result']:12} {name}: {row['why'][:2]}", flush=True)
    if a.json:
        with open(a.json, "w") as f:
            json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
