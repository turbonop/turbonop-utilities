"""Commons (`--moved-names=commons`): X's bytes in the image after each
transition of a library's fold decisions, linked incrementally and in
full, /OPT:REF and NOREF, each load order, with and without a copy of X
in main.obj; and a control: a giver's common with no definition of X in
the link, which link.exe resolves to zeroed storage (what must never
happen with turbolib's libraries).

The library: p, q, r define X (whole copy A, any) or keep it as a common
(size 1) and refer to the anchor; s (the synthesized member) holds the
whole copy A and defines the anchor. Each state is linked; X's address
comes from the map file, its first bytes from the image: "A" (A's), or
the zeros of storage a common made.

    python commons.py
"""
import os
import re
import shutil
import struct
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probes  # noqa: E402
from probes import Obj, CODE, DATA, ANY, REL32, EXTERNAL, main_obj  # noqa: E402

WORK = os.path.join(probes.fixture.ROOT, "target", "fixtures", "turbolib-commons")
X = b"probe_X"
COPY = b"AAAA" * 8
# The body after a header edit: every copy changed, all alike.
COPY_B = b"BBBB" * 8


def member(stamp, own, how, anchor=None, defines_anchor=None, kind="code", extra=None):
    """how: "whole" (X, any), "common" (X a common of size 1), None."""
    o = Obj(stamp)
    if anchor:
        o.undefined(anchor)
    if how in ("whole", "whole B"):
        ch = CODE if kind == "code" else DATA
        n = o.section(b".text$mn" if kind == "code" else b".data", ch,
                      COPY if how == "whole" else COPY_B, selection=ANY)
        o.symbol(X, 0, n, EXTERNAL, 0x20 if kind == "code" else 0)
    elif how == "common":
        o.symbol(X, 1, 0, EXTERNAL, 0x20 if kind == "code" else 0)
    if extra:
        n = o.section(b".text$mn", CODE, b"\xC3" * 8, selection=ANY)
        o.symbol(extra, 0, n, EXTERNAL, 0x20)
    if defines_anchor:
        o.absolute(defines_anchor, 0)
    if own:
        t = o.section(b".text", CODE, b"\x48\x8D\x05\0\0\0\0\x31\xC0\xC3",
                      relocations=[(3, X, REL32)])
        o.symbol(own, 0, t, EXTERNAL, 0x20)
    return o


A1, A2 = b"__turbolib$anchor$one", b"__turbolib$anchor$two"


def state(p="whole", q="whole", r="whole", s=None, anchor=A1, stamps=(10, 20, 30, 40)):
    """The library's members: p, q, r as given (a common refers to the
    anchor), and the synthesized member: None, "x" (X and the anchor),
    "y" (another name and the anchor: no giver refers to it), "xy"."""
    def g(name, own, how, stamp):
        return (name, member(stamp, own, how, anchor if how == "common" else None))
    out = [g("p.obj", b"own_p", p, stamps[0]), g("q.obj", b"own_q", q, stamps[1]),
           g("r.obj", b"own_r", r, stamps[2]), ("k.obj", member(90, b"own_k", None))]
    name = "s.obj" if anchor == A1 else "t.obj"
    if s == "x":
        out.append((name, member(stamps[3], None, "whole", defines_anchor=anchor)))
    elif s == "x B":
        out.append((name, member(stamps[3], None, "whole B", defines_anchor=anchor)))
    elif s == "y":
        out.append((name, member(stamps[3], None, None, defines_anchor=anchor,
                                 extra=b"probe_Y")))
    elif s == "xy":
        out.append((name, member(stamps[3], None, "whole", defines_anchor=anchor,
                                 extra=b"probe_Y")))
    if os.environ.get("SYNTH_FIRST") and out[-1][0] in ("s.obj", "t.obj"):
        # The synthesized member first in the archive.
        out = [out[-1]] + out[:-1]
    return out


TRANSITIONS = {
    "nothing (q read again)": (state(q="common", r="common", s="x"),
                               state(q="common", r="common", s="x", stamps=(10, 21, 30, 40))),
    "q, r fold into a new synthesized member": (
        state(), state(q="common", r="common", s="x", stamps=(10, 21, 31, 40))),
    "q, r unfold, the synthesized member removed": (
        state(q="common", r="common", s="x"), state(stamps=(10, 21, 31, 40))),
    "the synthesized member renamed (new anchor)": (
        state(q="common", r="common", s="x"),
        state(q="common", r="common", s="x", anchor=A2, stamps=(10, 21, 31, 41))),
    "r joins the fold": (state(q="common", s="x"),
                         state(q="common", r="common", s="x", stamps=(10, 20, 31, 40))),
    "r leaves the fold": (state(q="common", r="common", s="x"),
                          state(q="common", s="x", stamps=(10, 20, 31, 40))),
    "q, r fold into a synthesized member the link hadn't loaded": (
        state(s="y"), state(q="common", r="common", s="xy", stamps=(10, 21, 31, 41))),
    "a header edit: every giver and the synthesized member read again, its body B": (
        state(p="common", q="common", r="common", s="x"),
        state(p="common", q="common", r="common", s="x B", stamps=(11, 21, 31, 41))),
    "the synthesized member alone read again, its body B": (
        state(p="common", q="common", r="common", s="x"),
        state(p="common", q="common", r="common", s="x B", stamps=(10, 20, 30, 41))),
    "every copy folded, p too": (state(q="common", r="common", s="x"),
                                 state(p="common", q="common", r="common", s="x",
                                       stamps=(11, 20, 30, 40))),
    # Hot members unfold: a recompiled giver is written with its own copy
    # again; the other givers keep their commons, the synthesized member
    # its body.
    "hot: q unfolds, p and r keep commons": (
        state(p="common", q="common", r="common", s="x"),
        state(p="common", q="whole", r="common", s="x", stamps=(10, 21, 30, 40))),
    "hot: q edited again, still unfolded": (
        state(p="common", q="whole", r="common", s="x"),
        state(p="common", q="whole", r="common", s="x", stamps=(10, 22, 30, 40))),
    "hot: q and r unfold, p keeps its common": (
        state(p="common", q="common", r="common", s="x"),
        state(p="common", q="whole", r="whole", s="x", stamps=(10, 21, 31, 40))),
    "hot: every giver unfolds, the synthesized member stays": (
        state(p="common", q="common", r="common", s="x"),
        state(p="whole", q="whole", r="whole", s="x", stamps=(11, 21, 31, 40))),
    "hot: q unfolds with its own body B (ODR-differing)": (
        state(p="common", q="common", r="common", s="x"),
        state(p="common", q="whole B", r="common", s="x", stamps=(10, 21, 30, 40))),
    # The baseline: lib.exe's plain library (every member its own copy, no
    # synthesized member), q's body becoming B.
    "baseline (plain): q recompiled with its own body B (ODR-differing)": (
        state(), state(q="whole B", stamps=(10, 21, 30, 40))),
}


def x_bytes(d):
    text = open(os.path.join(d, "p.map"), errors="replace").read()
    m = re.search(r"\s(\w{4}):(\w{8})\s+probe_X\s+(\w{16})\s+(?:f\s+)?(?:i\s+)?(\S+)", text)
    if not m:
        return "X not in the map", ""
    va, module = int(m.group(3), 16), m.group(4)
    pe = open(os.path.join(d, "p.exe"), "rb").read()
    e = struct.unpack_from("<I", pe, 0x3C)[0]
    nsec = struct.unpack_from("<H", pe, e + 6)[0]
    opt = struct.unpack_from("<H", pe, e + 20)[0]
    base = struct.unpack_from("<Q", pe, e + 24 + 24)[0]
    rva = va - base
    for i in range(nsec):
        h = e + 24 + opt + 40 * i
        name = pe[h:h + 8].rstrip(b"\0").decode()
        vsize, vaddr, rsize, raw = struct.unpack_from("<IIII", pe, h + 8)
        if vaddr <= rva < vaddr + max(vsize, rsize):
            if rva - vaddr >= rsize:
                return f"zeros (uninitialized, {name})", module
            b = pe[raw + rva - vaddr: raw + rva - vaddr + 4]
            return ({b"AAAA": "A", b"BBBB": "B"}.get(b, f"other bytes {b.hex()} ({name})"),
                    module)
    return "outside every section", module


def write(d, members, env):
    for n, o in members:
        open(os.path.join(d, n), "wb").write(o.bytes())
    out = os.path.join(d, "l.lib")
    if os.path.exists(out):
        os.remove(out)
    subprocess.run(["lib", "/nologo", "/OUT:l.lib"] + [n for n, _ in members], cwd=d, env=env,
                   check=True, capture_output=True, shell=True)


def filler(d, env):
    """probes.py's filler library: 60 unchanging members main calls, so
    that the few changed modules are few of the link's (link.exe refuses
    an incremental link when too many changed)."""
    names = []
    for i, nm in enumerate(probes.FILLER):
        with open(os.path.join(d, f"f{i}.obj"), "wb") as f:
            f.write(probes.member(1000 + i, "code", own=nm).bytes())
        names.append(f"f{i}.obj")
    subprocess.run(["lib", "/nologo", "/OUT:filler.lib"] + names, cwd=d, env=env, check=True,
                   capture_output=True, shell=True)


def link(d, env, flags):
    r = subprocess.run(["link", "/nologo", "/DEBUG", "/WX", "/VERBOSE:INCR", "/NODEFAULTLIB",
                        "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "/MAP:p.map", "/OUT:p.exe",
                        "main.obj", "l.lib", "filler.lib"] + flags, cwd=d, env=env, capture_output=True, text=True, errors="replace",
                       shell=True)
    lines = [l.strip() for l in (r.stdout + r.stderr).splitlines()]
    said = [l for l in lines if "warning" in l or "error" in l]
    full = [l for l in lines if "performing full link" in l]
    changed = [l for l in lines if "modules have changed" in l]
    return r.returncode, said, full, changed


def main():
    env = probes.fixture.vs_env(probes.fixture.vs_path(), "amd64")
    bad = 0
    runs = 0
    incremental_runs = 0
    refused = 0
    for kind in ("code", "data"):
        for label, (before, after) in TRANSITIONS.items():
            if os.environ.get("ONLY") and os.environ["ONLY"] not in label:
                continue
            for order in ("pqrk", "qrpk", "rk", "k"):
                for main_copy in (False, True):
                    for mode in ("incremental", "full REF", "full NOREF"):
                        d = os.path.join(WORK, "".join(c if c.isalnum() else "-" for c in
                                                       f"{kind}-{label}-{order}-{main_copy}-{mode}"))
                        shutil.rmtree(d, ignore_errors=True)
                        os.makedirs(d)
                        refs = [f"own_{c}".encode() for c in order] + probes.FILLER
                        m = main_obj(refs, [])
                        filler(d, env)
                        if main_copy:
                            n = m.section(b".text$mn" if kind == "code" else b".data",
                                          CODE if kind == "code" else DATA, COPY, selection=ANY)
                            m.symbol(X, 0, n, EXTERNAL, 0x20 if kind == "code" else 0)
                        open(os.path.join(d, "main.obj"), "wb").write(m.bytes())
                        flags = ["/INCREMENTAL"] if mode == "incremental" else \
                            ["/INCREMENTAL:NO", "/OPT:REF" if "REF" == mode[-3:] else "/OPT:NOREF"]
                        if mode == "full NOREF":
                            flags = ["/INCREMENTAL:NO", "/OPT:NOREF"]
                        if kind != "code":
                            pass
                        write(d, [(n, o) for n, o in before], env)
                        rc1, said1, _, _ = link(d, env, flags)
                        x1 = x_bytes(d) if rc1 == 0 else ("first link failed", "")
                        time.sleep(1.5)
                        write(d, [(n, o) for n, o in after], env)
                        rc2, said2, full, changed = link(d, env, flags)
                        x2 = x_bytes(d) if rc2 == 0 else ("relink failed", "")
                        runs += 1
                        want = "B" if "its body B" in label and not main_copy else "A"
                        # ODR-differing: either copy is lib.exe-like; which
                        # one link.exe keeps is reported, not judged.
                        wants = ("A", "B") if "ODR-differing" in label else (want,)
                        ok = x1[0] == "A" and x2[0] in wants and not said1 and not said2
                        bad += not ok
                        if mode == "incremental":
                            incremental_runs += 1
                            refused += bool(full)
                        verdict = ("full: " + full[0][:90]) if full else \
                            (changed[0][:60] if changed else "")
                        print(f"{'ok ' if ok else 'BAD'} {kind} {label} | main loads {order} | "
                              f"main.obj copy {main_copy} | {mode}: X {x1[0]} then {x2[0]} "
                              f"({x2[1]}) {verdict} {said1[:1]} {said2[:1]}", flush=True)
    # The control: a common with no definition of X anywhere in the link.
    d = os.path.join(WORK, "control")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    open(os.path.join(d, "main.obj"), "wb").write(main_obj([b"own_q"] + probes.FILLER,
                                                           []).bytes())
    filler(d, env)
    write(d, [("q.obj", member(20, b"own_q", "common"))], env)
    rc, said, _, _ = link(d, env, ["/INCREMENTAL:NO"])
    print(f"control (a common, no definition): link exit {rc}, said {said[:2]}, X "
          f"{x_bytes(d) if rc == 0 else '-'}")
    print(f"{runs - bad} of {runs} runs: X is A's copy, before and after, no warning under /WX")
    print(f"{refused} of {incremental_runs} incremental relinks refused (performing full link)")


if __name__ == "__main__":
    main()
