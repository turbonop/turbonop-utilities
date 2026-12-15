# SPDX-License-Identifier: Apache-2.0
"""Two roads, one image: shuffling a program's objects and linking them,
and shuffling the image linked from them, must give the same bytes.

    python tools/shuffle/roads.py --work <dir> [--seeds 1,2,3] [--arch x64,arm64,x86]

Each of run.py's MSVC builds (eh.cpp with FH4 and FH3, seh.c; /O2 /Zi and
/Od /Z7) is linked with /NODEFAULTLIB and the static CRT's libraries by
path (so that road 1 shuffles them too), /DEBUGTYPE:CV,FIXUP, /Brepro,
/OPT:REF and /OPT:NOICF. For each seed:

- road 1: `turbonop-shuffle link --libraries` shuffles the objects and the
  libraries' members and links them with turbonop-link;
- road 2: the originals linked by turbonop-link, the image shuffled
  (`turbonop-shuffle <image>`), raised from its PDB's FIXUP stream.

The two images must be byte-identical. Road 2 is also taken from
link.exe's link of the same objects. Every road 2 image is checked
(`turbonop-shuffle check`: every moved instruction unwinds as the
original's does, with its line and inline frames; x86's frames by the
PDB's frame data), x64's and x86's are run and must print what the
original prints (ARM64's are checked statically, unless this machine runs
ARM64 code), and seed 0 must give the original's bytes. Prints a line per link, and exits 1 if anything failed.
"""

import argparse
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from run import ROOT, builds, run, vs_environment  # noqa: E402

# The static CRT's and C++ library's libraries, found on LIB, and the import
# library the CRT needs.
LIBRARIES = ["libcmt.lib", "libcpmt.lib", "libvcruntime.lib", "libucrt.lib", "kernel32.lib"]


def find_library(name, env):
    for d in (env.get("LIB") or "").split(os.pathsep):
        p = os.path.join(d, name)
        if d and os.path.isfile(p):
            return p
    raise RuntimeError(f"{name} isn't on LIB")


def runs_arm64():
    """Whether this machine runs ARM64 code (an ARM64 Windows)."""
    arch = os.environ.get("PROCESSOR_ARCHITECTURE", "")
    return arch.upper() == "ARM64"


def check(shuffle, original, image, moves, env, d, expected):
    """`turbonop-shuffle check`, and the program's output if it can run:
    the statuses, and whether any failed."""
    status, failed = [], False
    if expected is not None:
        got = run([image], env, d, capture=True)
        same = got.stdout == expected and got.returncode == 0
        status.append("same output" if same else f"OUTPUT DIFFERS (exit {got.returncode})")
        failed |= not same
    c = run([shuffle, "check", original, image, moves], env, d, capture=True)
    status.append(c.stdout.splitlines()[0] if c.stdout else c.stderr.strip())
    if c.returncode != 0:
        status.append("CHECK FAILED")
        failed = True
    return status, failed


def summary(stderr):
    lines = [l for l in stderr.splitlines() if l.startswith("turbonop-shuffle:")]
    kept = [l.strip() for l in stderr.splitlines() if l.startswith("  kept")]
    text = lines[-1].split(": ", 1)[1] if lines else ""
    return "; ".join([text, *kept]) if text else "; ".join(kept)


def fresh(directory):
    """`directory`, made if need be, without a program and PDB from a run
    before (a link onto a PDB counts its age up)."""
    os.makedirs(directory, exist_ok=True)
    for name in ("prog.exe", "prog.pdb"):
        path = os.path.join(directory, name)
        if os.path.exists(path):
            os.remove(path)


def program(arch, name, d, link_args, env, shuffle, turbonop_link, seeds, runs):
    """One build's roads, for every seed. Whether any failed."""
    failed = False
    originals = {}
    for linker_name, linker in [("turbonop-link", turbonop_link), ("link.exe", "link.exe")]:
        tag = "tlink" if linker_name == "turbonop-link" else "link"
        out = os.path.join(d, f"{tag}-original")
        fresh(out)
        image = os.path.join(out, "prog.exe")
        run([linker, *link_args, f"/OUT:{image}", f"/PDB:{os.path.join(out, 'prog.pdb')}"],
            env, d)
        originals[tag] = image
    expected = run([originals["tlink"]], env, d).stdout if runs else None
    for seed in [0] + seeds:
        status = []
        # Road 1: the objects and libraries shuffled, linked.
        road1 = os.path.join(d, f"road1-seed{seed}")
        fresh(road1)
        image1 = os.path.join(road1, "prog.exe")
        r = run([shuffle, "link", "--libraries", "--seed", str(seed),
                 "--out", os.path.join(road1, "objects"), "--", turbonop_link, *link_args,
                 f"/OUT:{image1}", f"/PDB:{os.path.join(road1, 'prog.pdb')}"],
                env, d, capture=True)
        if r.returncode != 0:
            status.append("ROAD 1 FAILED: " + (r.stdout + r.stderr)[-400:])
        else:
            status.append(f"(road 1: {summary(r.stderr)})")
        # Road 2, from each linker's image.
        images2 = {}
        for tag, original in originals.items():
            road2 = os.path.join(d, f"road2-{tag}-seed{seed}")
            fresh(road2)
            moves = road2 + ".moves"
            r2 = run([shuffle, "--seed", str(seed), "--out", road2, "--moves", moves, original],
                     env, d, capture=True)
            if r2.returncode != 0:
                status.append(f"ROAD 2 ({tag}) FAILED: " + r2.stderr[-400:])
                continue
            image2 = os.path.join(road2, "prog.exe")
            images2[tag] = image2
            note = summary(r2.stderr)
            if seed == 0:
                same = open(original, "rb").read() == open(image2, "rb").read()
                status.append(f"{tag} seed 0 " + ("identical" if same else "DIFFERS"))
            else:
                s, f = check(shuffle, original, image2, moves, env, d, expected)
                status.append(f"{tag}: " + "; ".join(s))
                failed |= f
            status.append(f"({tag}: {note})")
        if r.returncode == 0 and "tlink" in images2:
            same = open(image1, "rb").read() == open(images2["tlink"], "rb").read()
            status.insert(0, "two roads, one image" if same else "ROADS DIFFER")
        print(f"{arch:6} {name:16} seed {seed}: " + "\n        ".join(status), flush=True)
        if any("FAILED" in s or "DIFFER" in s for s in status):
            failed = True
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", required=True)
    parser.add_argument("--seeds", default="1,2,3")
    parser.add_argument("--arch", default="x64,arm64")
    parser.add_argument("--only", help="only the programs whose names start so")
    parser.add_argument("--no-build", action="store_true", help="use the tools as built")
    args = parser.parse_args()
    seeds = [int(s) for s in args.seeds.split(",")]
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(ROOT, "target")
    if not args.no_build:
        subprocess.check_call(
            ["cargo", "build", "--release", "-p", "turbonop-shuffle", "-p", "turbonop-link"],
            cwd=ROOT,
        )
    shuffle = os.path.join(target, "release", "turbonop-shuffle.exe")
    turbonop_link = os.path.join(target, "release", "turbonop-link.exe")
    failed = False
    for arch in args.arch.split(","):
        env = vs_environment({"x64": "amd64", "arm64": "amd64_arm64", "x86": "amd64_x86"}[arch])
        # (x86 runs here too, under WOW64.)
        runs = arch in ("x64", "x86") or runs_arm64()
        libraries = [find_library(n, env) for n in LIBRARIES]
        for name, compiler, source, flags in builds(arch, None):
            if args.only and not name.startswith(args.only):
                continue
            d = os.path.join(work, arch, name)
            os.makedirs(d, exist_ok=True)
            obj = os.path.join(d, os.path.splitext(source)[0] + ".obj")
            run([compiler, "/nologo", "/c", "/Brepro", *flags, f"/Fd{d}\\vc.pdb",
                 f"/Fo{obj}", os.path.join(HERE, source)], env, d)
            link_args = ["/nologo", "/DEBUG:FULL", "/DEBUGTYPE:CV,FIXUP", "/INCREMENTAL:NO",
                         "/Brepro", "/OPT:REF", "/OPT:NOICF", "/NODEFAULTLIB",
                         "/PDBALTPATH:prog.pdb", obj, *libraries]
            failed |= program(arch, name, d, link_args, env, shuffle, turbonop_link, seeds, runs)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
