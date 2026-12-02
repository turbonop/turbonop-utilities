"""How a turbolib's fold decisions move from one version of a library to
the next: the experiments behind compact's design for incremental links,
without links.

    python decisions.py --history DIR --turbolib EXE [--options "..."] [--json FILE]

DIR is campaign.py's history (lib.exe's libraries, DIR/<step>/before and
DIR/<step>/after, each one a step archived again). Each pair is archived
again by the turbolib (lib personality, /TURBOLIB:compact unless
--options say otherwise, TURBOLIB_OPTIONS), and the two results compared,
member by member:

- recompiled: members whose own stamp changed (their objects were
  compiled again);
- flips: names a member defined strongly (a copy it holds) in one
  version and weakly (an alias of a copy it gave up) in the other, or
  the other way: link.exe can't relink such a member incrementally
  ("was previously strong but is now weak"), so each step with one is a
  full link;
- churn: members that weren't compiled again whose stamps changed
  (link.exe reads them again);
- the members turbolib made that were added and removed;
- the libraries' sizes (lib.exe's, turbolib's).
"""
import argparse
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from campaign import member_stamps  # noqa: E402

IMAGE_SYM_CLASS_EXTERNAL = 2
IMAGE_SYM_CLASS_WEAK_EXTERNAL = 105


def members(lib_path):
    """Each member of a COFF library: (name, data)."""
    out = []
    with open(lib_path, "rb") as f:
        data = f.read()
    if data[:8] != b"!<arch>\n":
        return out
    long_names = b""
    pos = 8
    while pos + 60 <= len(data):
        header = data[pos:pos + 60]
        name = header[:16].decode("latin-1").rstrip()
        size = int(header[48:58].decode().strip() or 0)
        body = data[pos + 60:pos + 60 + size]
        if name == "//":
            long_names = body
        elif name not in ("/", "/<ECSYMBOLS>/"):
            if name.startswith("/") and name[1:].isdigit():
                off = int(name[1:])
                end = long_names.find(b"\0", off)
                name = long_names[off:end if end >= 0 else None].decode("latin-1")
            out.append((name.rstrip("/"), body))
        pos += 60 + size + (size & 1)
    return out


def symbols(obj):
    """An object's external names: {name: "strong" | "weak"} (defined in a
    section, or a weak external). Empty for what isn't a COFF object."""
    if len(obj) < 20:
        return {}
    big = obj[0:2] == b"\0\0" and obj[2:4] == b"\xff\xff"
    if big:
        if len(obj) < 56:
            return {}
        table, count = struct.unpack_from("<II", obj, 48)
        record = 20
    else:
        if obj[0:2] == b"\0\0":
            return {}  # an import object
        table, count = struct.unpack_from("<II", obj, 8)
        record = 18
    strings = table + count * record
    out = {}
    i = 0
    while i < count:
        at = table + i * record
        if at + record > len(obj):
            break
        raw = obj[at:at + 8]
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            end = obj.find(b"\0", strings + off)
            name = obj[strings + off:end]
        else:
            name = raw.rstrip(b"\0")
        if big:
            section = struct.unpack_from("<i", obj, at + 12)[0]
            klass, aux = obj[at + 18], obj[at + 19]
        else:
            section = struct.unpack_from("<h", obj, at + 12)[0]
            klass, aux = obj[at + 16], obj[at + 17]
        value = struct.unpack_from("<I", obj, at + 8)[0]
        if klass == IMAGE_SYM_CLASS_EXTERNAL and section > 0:
            out[name] = "strong"
        elif klass == IMAGE_SYM_CLASS_WEAK_EXTERNAL:
            out[name] = "weak"
        elif klass == IMAGE_SYM_CLASS_EXTERNAL and section == 0 and value > 0:
            # A common: how --moved-names=commons keeps a name it gave up.
            out[name] = "weak"
        i += 1 + aux
    return out


def compact(turbolib, lib, out, options):
    env = dict(os.environ)
    env["TURBOLIB_OPTIONS"] = options
    os.makedirs(os.path.dirname(out), exist_ok=True)
    r = subprocess.run([turbolib, "lib", "/nologo", "/Brepro", f"/OUT:{out}", lib],
                       env=env, capture_output=True, text=True, errors="replace")
    if r.returncode:
        raise SystemExit(f"{lib}: {r.stdout}{r.stderr}")
    return r.stdout


def compare(before_lib, after_lib, before_in, after_in):
    """The two compacted versions' differences (see the module's notes)."""
    recompiled = set()
    bi, ai = dict(member_stamps(before_in)), dict(member_stamps(after_in))
    for name in ai:
        if name in bi and ai[name] != bi[name]:
            recompiled.add(name)
    b = {n: d for n, d in members(before_lib)}
    a = {n: d for n, d in members(after_lib)}
    bs, as_ = dict(member_stamps(before_lib)), dict(member_stamps(after_lib))
    flips = []
    churn = []
    for name in a:
        if name not in b:
            continue
        if as_.get(name) != bs.get(name) and name not in recompiled \
                and not name.startswith("turbolib"):
            churn.append(name)
        sb, sa = symbols(b[name]), symbols(a[name])
        for sym in sa.keys() & sb.keys():
            if sa[sym] != sb[sym]:
                flips.append((name, sym.decode("latin-1"), sb[sym], sa[sym]))
    # C1: an alias of a name another original member, or a second
    # synthesized member, of the library defines (link.exe can't read
    # such a member again incrementally: "multiple definitions found").
    strong_by = {}
    sym_a = {name: symbols(data) for name, data in a.items()}
    for name, syms in sym_a.items():
        for sym, how in syms.items():
            if how == "strong":
                strong_by.setdefault(sym, []).append(name)
    c1_members = set()
    c1_names = 0
    for name, syms in sym_a.items():
        if name.startswith("turbolib"):
            continue
        for sym, how in syms.items():
            if how != "weak":
                continue
            definers = strong_by.get(sym, [])
            made = [d for d in definers if d.startswith("turbolib")]
            others = [d for d in definers if not d.startswith("turbolib")]
            if others or len(made) > 1:
                c1_members.add(name)
                c1_names += 1
    # C2: a name a new synthesized member defines that was defined (by
    # anyone) before: link.exe doesn't count a new member among the
    # modified objects that may take a name over.
    sym_b = {name: symbols(data) for name, data in b.items()}
    defined_before = {sym for syms in sym_b.values() for sym, how in syms.items()
                      if how == "strong"}
    c2 = 0
    for name in set(a) - set(b):
        if name.startswith("turbolib"):
            c2 += sum(1 for sym, how in sym_a[name].items()
                      if how == "strong" and sym in defined_before)
    made_b = {n for n in b if n.startswith("turbolib")}
    made_a = {n for n in a if n.startswith("turbolib")}
    made_changed = sorted(n for n in made_a & made_b if as_.get(n) != bs.get(n))
    return {
        "recompiled": len(recompiled),
        "c1_members": len(c1_members),
        "c1_names": c1_names,
        "c1_recompiled": len(c1_members & recompiled),
        "c2_names": c2,
        "flips": len(flips),
        "flipping_members": len({f[0] for f in flips}),
        "flips_in_recompiled": sum(1 for f in flips if f[0] in recompiled),
        "churn": len(churn),
        "made_added": len(made_a - made_b),
        "made_removed": len(made_b - made_a),
        "made_changed": len(made_changed),
        "size_lib_exe": os.path.getsize(after_in),
        "size_turbolib": os.path.getsize(after_lib),
        "examples": [list(f) for f in flips[:5]],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--history", required=True)
    ap.add_argument("--turbolib", required=True)
    ap.add_argument("--options", default="--compact")
    ap.add_argument("--json")
    ap.add_argument("--keep", help="a directory to keep the compacted libraries in")
    a = ap.parse_args()
    work = a.keep or tempfile.mkdtemp(prefix="decisions-")
    rows = []
    steps = sorted((d for d in os.listdir(a.history) if d.isdigit()), key=int)
    for step in steps:
        before_root = os.path.join(a.history, step, "before")
        for root, _, files in os.walk(os.path.join(a.history, step, "after")):
            for f in files:
                after_in = os.path.join(root, f)
                rel = os.path.relpath(after_in, os.path.join(a.history, step, "after"))
                before_in = os.path.join(before_root, rel)
                if not os.path.exists(before_in):
                    continue
                # Under the library's own file name, as the build archives it.
                ob = os.path.join(work, step, "before", rel)
                oa = os.path.join(work, step, "after", rel)
                compact(a.turbolib, before_in, ob, a.options)
                compact(a.turbolib, after_in, oa, a.options)
                row = {"step": int(step), "library": rel, **compare(ob, oa, before_in, after_in)}
                rows.append(row)
                print(json.dumps(row), flush=True)
    steps_with_flips = len({r["step"] for r in rows if r["flips"]})
    total = {
        "libraries": len(rows),
        "steps": len(steps),
        "steps_with_flips": steps_with_flips,
        "flips": sum(r["flips"] for r in rows),
        "c1_members": sum(r["c1_members"] for r in rows),
        "steps_with_c1_recompiled": len({r["step"] for r in rows if r["c1_recompiled"]}),
        "steps_with_c2": len({r["step"] for r in rows if r["c2_names"]}),
        "churn": sum(r["churn"] for r in rows),
        "made_added": sum(r["made_added"] for r in rows),
        "made_removed": sum(r["made_removed"] for r in rows),
        "size_lib_exe": sum(r["size_lib_exe"] for r in rows),
        "size_turbolib": sum(r["size_turbolib"] for r in rows),
    }
    print(json.dumps({"total": total}))
    if a.json:
        with open(a.json, "w") as f:
            json.dump({"rows": rows, "total": total}, f, indent=1)
    if not a.keep:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
