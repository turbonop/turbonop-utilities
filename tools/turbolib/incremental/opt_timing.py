"""Why B's incremental relinks of opt are slower: opt's inputs copied
from each build (A: lib.exe's libraries; B: turbolib's), a first
incremental link, then three relinks, each after the members a commit
changes (AsmPrinter.cpp.obj, DXContainerInfo.cpp.obj, IRSymtab.cpp.obj)
get new stamps, with /TIME+. Prints each relink's wall time, link.exe's
phase times, and the .ilk and .pdb sizes.

    python opt_timing.py copy          (copy A's and B's inputs)
    python opt_timing.py run [LABEL] [SWAP...]   (SWAP: a library of A's put in B's copy)
"""
import os
import re
import shlex
import shutil
import struct
import subprocess
import sys
import time

sys.path.insert(0, r"Z:\jm\dev\turbonop-utilities-incremental\tools\turbolib\proof")
import proof  # noqa: E402

env = proof.vs_env()
link = proof.tool("link", env)
SRC = {"A": r"Z:\jm\tmp\incr\A", "B": r"Z:\jm\tmp\incr\B"}
W = r"Z:\jm\tmp\incr-time"
CHANGED = {"LLVMAsmPrinter.lib": "AsmPrinter.cpp.obj", "LLVMMC.lib": "DXContainerInfo.cpp.obj",
           "LLVMObject.lib": "IRSymtab.cpp.obj"}


def copy(side):
    # Both from A's build: B's libraries are turbolib's folds of A's (put
    # in place after), and the command line's objects (opt.cpp.obj, the
    # PCH objects) must be those A's members were compiled with: a PCH's
    # symbol names its build directory, so B's own would leave A's members'
    # /INCLUDE of A's unresolved, and the link would load the library's
    # copy of the PCH object, which A's doesn't.
    src, dst = SRC["A"], os.path.join(W, side)
    shutil.rmtree(dst, ignore_errors=True)
    os.makedirs(os.path.join(dst, "bin"))
    rsp = open(os.path.join(src, "campaign-opt.exe.rsp")).read()
    for w in shlex.split(rsp, posix=False):
        w = w.strip('"')
        if w.startswith("/") or w.startswith("-") or os.path.isabs(w):
            continue
        if os.path.isfile(os.path.join(src, w)):
            os.makedirs(os.path.dirname(os.path.join(dst, w)), exist_ok=True)
            shutil.copyfile(os.path.join(src, w), os.path.join(dst, w))
    if os.environ.get("NODEBUG"):
        rsp = re.sub(r"(?i)/debug\S*", "/DEBUG:NONE", rsp)
        rsp = re.sub(r"(?i)/pdb:\S+", "", rsp)
    open(os.path.join(dst, "opt.rsp"), "w").write(rsp.strip() + " /TIME+\n")


def bump(path, member):
    data = bytearray(open(path, "rb").read())
    pos, long_names = 8, b""
    while pos + 60 <= len(data):
        name = data[pos:pos + 16].decode("latin-1").rstrip()
        size = int(data[pos + 48:pos + 58].decode().strip())
        body = pos + 60
        if name == "//":
            long_names = bytes(data[body:body + size])
        elif name.startswith("/") and name[1:].isdigit():
            o = int(name[1:])
            name = long_names[o:long_names.find(b"\0", o)].decode("latin-1")
        if os.path.basename(name.rstrip("/")) == member:
            at = body + (8 if data[body + 2:body + 4] == b"\xff\xff" else 4)
            v = struct.unpack_from("<I", data, at)[0]
            struct.pack_into("<I", data, at, (v + 1) & 0xFFFFFFFF)
        pos = body + size + (size & 1)
    open(path, "wb").write(data)


def relink(d):
    start = time.perf_counter()
    r = subprocess.run([link, "@opt.rsp"], cwd=d, env=env, capture_output=True, text=True,
                       errors="replace")
    wall = time.perf_counter() - start
    text = r.stdout + r.stderr
    phases = [(l.strip(), "") for l in text.splitlines() if re.search(r"[Tt]ime|: \d+\.\d+", l)]
    changed = re.search(r"(\d+) \(out of (\d+)\) modules have changed", text)
    full = [l for l in text.splitlines() if "performing full link" in l]
    return r.returncode, wall, phases, changed.groups() if changed else None, full


def run(label, swaps):
    for side in ("A", "B"):
        d = os.path.join(W, side)
        for s in swaps if side == "B" else []:
            shutil.copyfile(os.path.join(SRC["A"], "lib", s), os.path.join(d, "lib", s))
        for n in ("opt.exe", "opt.ilk", "opt.pdb"):
            p = os.path.join(d, "bin", n)
            if os.path.exists(p):
                os.remove(p)
        rc, wall, _, _, _ = relink(d)
        print(f"{label} {side}: first link {rc} {wall:.1f} s", flush=True)
        for k in range(3):
            time.sleep(2.2)
            for lib, member in CHANGED.items():
                bump(os.path.join(d, "lib", lib), member)
            rc, wall, phases, changed, full = relink(d)
            ilk = os.path.getsize(os.path.join(d, "bin", "opt.ilk"))
            p = os.path.join(d, "bin", "opt.pdb")
            pdb = os.path.getsize(p) if os.path.exists(p) else 0
            print(f"{label} {side} relink {k}: {rc} {wall:.2f} s, changed {changed}, full {full[:1]}, "
                  f"ilk {ilk >> 20} MiB, pdb {pdb >> 20} MiB", flush=True)
            if k == 2:
                for name, t in phases:
                    print(f"      {name}", flush=True)


if __name__ == "__main__":
    if sys.argv[1] == "copy":
        copy("A")
        copy("B")
    else:
        run(sys.argv[2] if len(sys.argv) > 2 else "base", sys.argv[3:])
