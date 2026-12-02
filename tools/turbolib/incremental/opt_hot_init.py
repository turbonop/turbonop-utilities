"""The initializer tables of the image an incremental relink after a hot
member's first edit makes (B: a first link with L0, then L1), against
those of A's incremental link: the same entries in the same order.

    python opt_hot_init.py
"""
import os
import shutil
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import opt_timing as timing  # noqa: E402
import initorder  # noqa: E402

W = timing.W
OUT = os.path.join(W, "hot-libs")


def linked(side, d):
    rsp = open(os.path.join(d, "opt.rsp")).read().strip() + r" /MAP:bin\opt.map" + "\n"
    open(os.path.join(d, "opt-map.rsp"), "w").write(rsp)
    for n in ("opt.exe", "opt.ilk", "opt.pdb", "opt.map"):
        p = os.path.join(d, "bin", n)
        if os.path.exists(p):
            os.remove(p)
    if side == "B":
        for lib in timing.CHANGED:
            shutil.copyfile(os.path.join(OUT, "L0-" + lib), os.path.join(d, "lib", lib))

    def go():
        r = timing.subprocess.run([timing.link, "@opt-map.rsp"], cwd=d, env=timing.env,
                                  capture_output=True, text=True, errors="replace")
        full = [l for l in (r.stdout + r.stderr).splitlines() if "performing full link" in l]
        print(f"{side}: {r.returncode} full {full[:1]}", flush=True)
    go()
    time.sleep(2.2)
    for lib, member in timing.CHANGED.items():
        path = os.path.join(d, "lib", lib)
        if side == "B":
            shutil.copyfile(os.path.join(OUT, "L1-" + lib), path)
        else:
            timing.bump(path, member)
    go()
    return initorder.tables(os.path.join(d, "bin", "opt.exe"), os.path.join(d, "bin", "opt.map"))


ta = linked("A", os.path.join(W, "A"))
tb = linked("B", os.path.join(W, "B"))
for t in initorder.TABLES:
    same = ta[t] == tb[t]
    n = len(ta[t]) if ta[t] is not None else "no table"
    print(f"{'ok ' if same else 'BAD'} incremental relink .CRT$X{t[1].upper()}*: {n} entries, "
          f"the same order: {same}", flush=True)
