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
        i = 0
        for s in self.symbols:
            if s[0] == name:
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
        at = 20 + 40 * n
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
            if section < 0:
                section &= 0xFFFF
            table.extend(put_name(name) + struct.pack("<IHHBB", value, section, type_, klass,
                                                      len(aux)))
            count += 1
            for a in aux:
                table.extend(a.ljust(18, b"\0"))
                count += 1
        struct.pack_into("<I", strings, 0, len(strings))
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
           selection=ANY, extra=b""):
    """A library member: COMDAT definitions (`strong`), turbolib's aliases,
    undefined references, absolute symbols, and a non-COMDAT function of
    its own (`own`) that main calls, so that a link loads it."""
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
        n = o.section(b".text", CODE, b"\x31\xC0\xC3")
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
    a = ap.parse_args()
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
