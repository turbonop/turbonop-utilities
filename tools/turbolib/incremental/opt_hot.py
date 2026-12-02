"""Hot members unfold, timed on opt: B's three libraries folded with
commons and `previous` (L0, folded afresh), then folded again with
`previous` from L0 after the member a commit changes was recompiled (its
input's stamp bumped: L1, that member written unfolded, everything else
L0's): a first link with L0, the first edit (L1 in place: the member read
again goes from commons to its own copies), then two more edits of the same
member (its stamp bumped: no commons left). A (lib.exe's libraries) gets
the same first link and three bumps. SPLICE=1 makes L1 by splicing the
member's original object into L0 instead (`splice.py`).

    python opt_hot.py [LABEL]
"""
import os
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import opt_timing as timing  # noqa: E402

W = timing.W
TL = r"Z:\jm\cargo-targets\incremental-copies\release\turbolib.exe"
A = r"Z:\jm\tmp\incr\A"
PCH = [r"lib\Support\CMakeFiles\LLVMSupport.dir\cmake_pch.cxx.obj",
       r"lib\IR\CMakeFiles\LLVMCore.dir\cmake_pch.cxx.obj",
       r"lib\CodeGen\CMakeFiles\LLVMCodeGen.dir\cmake_pch.cxx.obj"]
FLAGS = ["/TURBOLIB:compact", "/TURBOLIB:moved-names=commons"] + \
    [f"/TURBOLIB:pch={os.path.join(A, p)}" for p in PCH]
OUT = os.path.join(W, "hot-libs")


def fold(lib, out, edited=None, previous=None):
    """`lib` (A's) folded into `out`; with `edited`, that member's stamp
    bumped first (a copy of the library), folded from `previous`."""
    source = os.path.join(A, "lib", lib)
    if edited:
        source = os.path.join(OUT, "edited-" + lib)
        shutil.copyfile(os.path.join(A, "lib", lib), source)
        timing.bump(source, edited)
    if os.path.exists(out):
        os.remove(out)
    flags = FLAGS + ([f"/TURBOLIB:previous={previous}"] if previous else
                     ["/TURBOLIB:previous"])
    r = subprocess.run([TL, "lib", "/nologo", "/OUT:" + out, source] + flags,
                       env=timing.env, capture_output=True, text=True, errors="replace")
    if r.returncode or "warning" in r.stdout:
        print(f"turbolib {lib} edited={edited}: {r.returncode} "
              f"{(r.stdout + r.stderr)[-2000:]}", flush=True)
        sys.exit(1)


def show(label, side, what, d):
    rc, wall, phases, changed, full = timing.relink(d)
    print(f"{label} {side} {what}: {rc} {wall:.2f} s, changed {changed}, full {full[:1]}",
          flush=True)
    # link.exe's /TIME+ phases of each relink (the first edit, where the
    # members read again drop their commons, and the edits after it).
    if what != "first link":
        for name, _ in phases:
            if any(k in name for k in ("Pass1", "Pass2", "IncrPass", "Total", "DelExt",
                                       "IncrBuildImage", "Final")):
                print(f"      {name}", flush=True)
    return rc


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "hot"
    # The same file names (turbolib names its own members from them).
    os.makedirs(os.path.join(OUT, "L0"), exist_ok=True)
    os.makedirs(os.path.join(OUT, "L1"), exist_ok=True)
    for lib, member in timing.CHANGED.items():
        fold(lib, os.path.join(OUT, "L0", lib))
        if os.environ.get("SPLICE"):
            # The hot member's original object spliced into L0: the
            # synthesized members, the other givers, the types member and
            # the index exactly as before.
            subprocess.run([sys.executable, os.path.join(os.path.dirname(os.path.abspath(__file__)), "splice.py"),
                            os.path.join(OUT, "L0", lib), os.path.join(A, "lib", lib), member,
                            os.path.join(OUT, "L1", lib)], check=True)
        else:
            fold(lib, os.path.join(OUT, "L1", lib), member, os.path.join(OUT, "L0", lib))
        print(f"{lib}: L0 {os.path.getsize(os.path.join(OUT, 'L0', lib))}, "
              f"L1 {os.path.getsize(os.path.join(OUT, 'L1', lib))}", flush=True)
    for side in ("A", "B"):
        d = os.path.join(W, side)
        if side == "B":
            for lib in timing.CHANGED:
                shutil.copyfile(os.path.join(OUT, "L0", lib), os.path.join(d, "lib", lib))
        for n in ("opt.exe", "opt.ilk", "opt.pdb"):
            p = os.path.join(d, "bin", n)
            if os.path.exists(p):
                os.remove(p)
        show(label, side, "first link", d)
        for k in range(3):
            time.sleep(2.2)
            for lib, member in timing.CHANGED.items():
                path = os.path.join(d, "lib", lib)
                if side == "B" and k == 0:
                    shutil.copyfile(os.path.join(OUT, "L1", lib), path)
                else:
                    timing.bump(path, member)
            show(label, side, f"edit {k + 1}", d)


if __name__ == "__main__":
    main()
