"""The edit loop, timed on opt: lib.exe's libraries (A) against turbolib's
(B, folded from A's with `previous` and the variant's options), a first
link, then edits of the members a commit changes (AsmPrinter.cpp.obj,
DXContainerInfo.cpp.obj, IRSymtab.cpp.obj): each edit gives the members
new stamps in A's libraries, and B's are folded again from those with
`previous` (the members written unfolded), as a build would; both
programs relinked /INCREMENTAL after each. Prints per relink the wall
time, link.exe's /TIME+ phases, the modules changed and in all, and the
image, .ilk and .pdb sizes; then the first edit and the edit loop (the
edits after it) A against B.

    python edit_loop.py LABEL [--edits N] [--debug-none] [--options "OPT ..."]
                        [--sides AB] [--members LIB:MEMBER,...]

Uses opt_timing.py's copies (Z:\\jm\\tmp\\incr-time\\A and B); A's
libraries there are the inputs (their members bumped by each edit).
"""
import argparse
import concurrent.futures
import os
import re
import shutil
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import opt_timing as timing  # noqa: E402

W = timing.W
TL = r"Z:\jm\cargo-targets\incremental-copies\release\turbolib.exe"
PCH = [r"lib\Support\CMakeFiles\LLVMSupport.dir\cmake_pch.cxx.obj",
       r"lib\IR\CMakeFiles\LLVMCore.dir\cmake_pch.cxx.obj",
       r"lib\CodeGen\CMakeFiles\LLVMCodeGen.dir\cmake_pch.cxx.obj"]


def fold(lib, options):
    """B's `lib` folded from A's, with `previous` (its own output) unless
    `options` says `no-previous` (each archiving folded afresh)."""
    a = os.path.join(W, "A", "lib", lib)
    out = os.path.join(W, "B", "lib", lib)
    previous = [] if "no-previous" in options else ["/TURBOLIB:previous"]
    options = [o for o in options if o != "no-previous"]
    flags = ["/TURBOLIB:compact"] + previous + \
        [f"/TURBOLIB:pch={os.path.join(timing.SRC['A'], p)}" for p in PCH] + \
        [f"/TURBOLIB:{o}" for o in options]
    e = dict(timing.env)
    e["TURBOLIB_OPTIONS"] = "--stats"
    t = time.perf_counter()
    r = subprocess.run([TL, "lib", "/nologo", "/OUT:" + out, a] + flags, env=e,
                       capture_output=True, text=True, errors="replace")
    said = [l.strip() for l in r.stdout.splitlines() if "previous:" in l or "warning" in l]
    if r.returncode:
        sys.exit(f"turbolib {lib}: {r.returncode} {(r.stdout + r.stderr)[-1500:]}")
    return lib, time.perf_counter() - t, said


def relink(d, rsp):
    start = time.perf_counter()
    r = subprocess.run([timing.link, "@" + rsp], cwd=d, env=timing.env, capture_output=True,
                       text=True, errors="replace")
    wall = time.perf_counter() - start
    text = r.stdout + r.stderr
    phases = [l.strip() for l in text.splitlines() if l.startswith("Linker:")]
    changed = re.search(r"(\d+) \(out of (\d+)\) modules have changed", text)
    full = [l.strip() for l in text.splitlines() if "performing full link" in l]
    errors = [l.strip() for l in text.splitlines() if "fatal error" in l]
    sizes = {n: os.path.getsize(os.path.join(d, "bin", n)) >> 20
             for n in ("opt.exe", "opt.ilk", "opt.pdb") if os.path.exists(os.path.join(d, "bin", n))}
    return r.returncode, wall, phases, changed.groups() if changed else None, full, errors, sizes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("label")
    ap.add_argument("--edits", type=int, default=5)
    ap.add_argument("--debug-none", action="store_true")
    ap.add_argument("--options", default="")
    ap.add_argument("--sides", default="AB")
    ap.add_argument("--members", default="",
                    help="the members each edit changes, LIB:MEMBER,... (default: step 132's)")
    ap.add_argument("--snapshot", default="",
                    help="a directory to copy each side's .pdb to, after the first link "
                         "and the first two edits")
    a = ap.parse_args()
    edited = (dict(m.split(":", 1) for m in a.members.split(",")) if a.members
              else timing.CHANGED)
    options = a.options.split()
    rsp = "opt.rsp"
    if a.debug_none:
        rsp = "opt-nodebug.rsp"
        for side in "AB":
            text = open(os.path.join(W, side, "opt.rsp")).read()
            text = re.sub(r"(?i)/debug\S*", "/DEBUG:NONE", text)
            text = re.sub(r"(?i)/pdb:\S+", "", text)
            open(os.path.join(W, side, rsp), "w").write(text)
    libs = sorted(os.path.basename(p) for p in os.listdir(os.path.join(W, "A", "lib"))
                  if p.lower().endswith(".lib") and p.startswith("LLVM"))
    if "B" in a.sides:
        for lib in libs:
            out = os.path.join(W, "B", "lib", lib)
            if os.path.exists(out):
                os.remove(out)
        t = time.perf_counter()
        with concurrent.futures.ThreadPoolExecutor(16) as pool:
            folded = list(pool.map(lambda l: fold(l, options), libs))
        total_b = sum(os.path.getsize(os.path.join(W, "B", "lib", l)) for l in libs)
        total_a = sum(os.path.getsize(os.path.join(W, "A", "lib", l)) for l in libs)
        print(f"{a.label}: {len(libs)} libraries folded in {time.perf_counter() - t:.1f} s; "
              f"A {total_a >> 20} MiB, B {total_b >> 20} MiB "
              f"({100 * (1 - total_b / total_a):.2f}% saved)", flush=True)
    results = {}
    for side in a.sides:
        d = os.path.join(W, side)
        for n in ("opt.exe", "opt.ilk", "opt.pdb"):
            p = os.path.join(d, "bin", n)
            if os.path.exists(p):
                os.remove(p)
        rc, wall, phases, changed, full, errors, sizes = relink(d, rsp)
        print(f"{a.label} {side} first link: {rc} {wall:.2f} s {sizes}", flush=True)

        def snapshot(step):
            if a.snapshot:
                os.makedirs(a.snapshot, exist_ok=True)
                shutil.copy(os.path.join(d, "bin", "opt.pdb"),
                            os.path.join(a.snapshot, f"{side}-{step}.pdb"))
        snapshot(0)
        results[side] = []
        for k in range(a.edits):
            time.sleep(2.2)
            refolds = []
            for lib, member in edited.items():
                # A's library: the member recompiled (a new stamp); B's,
                # folded again from it.
                # (B's inputs are A's libraries; another side, its own.)
                timing.bump(os.path.join(W, "A" if side in "AB" else side, "lib", lib), member)
                if side == "B":
                    refolds.append(fold(lib, options))
            if side == "A":
                # (B's inputs are A's libraries: put back the stamps for B.)
                pass
            rc, wall, phases, changed, full, errors, sizes = relink(d, rsp)
            results[side].append(wall)
            if k < 2:
                snapshot(k + 1)
            print(f"{a.label} {side} edit {k + 1}: {rc} {wall:.2f} s, changed {changed}, "
                  f"full {full[:1]}, errors {errors[:1]}, {sizes}", flush=True)
            for r in refolds:
                print(f"      fold {r[0]} {r[1]:.2f} s {r[2][:1]}", flush=True)
            for p in phases:
                print(f"      {p[:150]}", flush=True)
    for side, ts in results.items():
        if ts:
            loop = ts[1:]
            print(f"{a.label} {side}: first edit {ts[0]:.2f} s; edit loop mean "
                  f"{statistics.mean(loop):.2f}, median {statistics.median(loop):.2f} s "
                  f"over {len(loop)}", flush=True)


if __name__ == "__main__":
    main()
