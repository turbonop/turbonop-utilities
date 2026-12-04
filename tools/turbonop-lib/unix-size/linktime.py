#!/usr/bin/env python3
"""Links llvm-nm and llvm-readobj of a corpus build with each linker against
the build's libraries and against replacement libraries (each variant a
directory of libraries under the build's names), timing each link
(wall, user, sys, peak RSS; median of N rounds, variants interleaved), and
checks each program's output and the image's DWARF against the plain link.

    linktime.py BUILD OUTDIR ROUNDS VARIANT=DIR... [--linkers bfd,gold,lld,mold]
"""
import os, shlex, statistics, subprocess, sys

build, outdir, rounds = sys.argv[1], os.path.abspath(sys.argv[2]), int(sys.argv[3])
linkers = ["bfd", "gold", "lld", "mold"]
variants = [("plain", None)]
for a in sys.argv[4:]:
    if a.startswith("--linkers="):
        linkers = a.split("=", 1)[1].split(",")
    else:
        k, d = a.split("=", 1)
        variants.append((k, os.path.abspath(d)))
programs = ["llvm-nm", "llvm-readobj"]
NINJA = os.path.expanduser("~/tlcorpus/tools/ninja")
DD = os.path.expanduser("~/tlcorpus/build-release/bin/llvm-dwarfdump")
os.makedirs(outdir, exist_ok=True)


def link_command(program):
    text = subprocess.run([NINJA, "-C", build, "-t", "commands", "bin/" + program],
                          capture_output=True, text=True, check=True).stdout.strip().splitlines()[-1]
    parts = [p.strip() for p in text.split("&&")]
    return shlex.split([p for p in parts if p and p != ":"][-1])


def for_linker(argv, linker, out, libdir):
    res = []
    for a in argv:
        if a.startswith("-fuse-ld="):
            a = "-fuse-ld=" + linker
        if a.startswith("-Wl,--dependency-file=") or a == "-Wl,--color-diagnostics":
            continue
        if linker == "gold" and a == "-Wl,-z,pack-relative-relocs":
            continue
        if libdir and a.startswith("lib/lib") and a.endswith(".a"):
            f = os.path.join(libdir, os.path.basename(a))
            if os.path.exists(f):
                a = f
        res.append(a)
    if not any(x.startswith("-fuse-ld=") for x in res):
        res.insert(1, "-fuse-ld=" + linker)
    if linker == "mold":
        res.append("-Wl,--no-fork")  # else /usr/bin/time sees only mold's parent process
    i = res.index("-o")
    res[i + 1] = out
    return res


cmds = {p: link_command(p) for p in programs}
times = {}
for r in range(rounds):
    for p in programs:
        for ld in linkers:
            vs = variants[r % len(variants):] + variants[:r % len(variants)]
            for v, d in vs:
                out = os.path.join(outdir, f"{p}-{ld}-{v}")
                argv = for_linker(cmds[p], ld, out, d)
                tf = out + ".time"
                res = subprocess.run(["/usr/bin/time", "-f", "%e %U %S %M", "-o", tf] + argv, cwd=build,
                                     capture_output=True, text=True)
                if res.returncode:
                    print(f"FAIL {p} {ld} {v}: {res.stderr[-500:]}", flush=True)
                    continue
                e, u, s, m = open(tf).read().split()[-4:]
                times.setdefault((p, ld, v), []).append((float(e), float(u), float(s), int(m)))
                print(f"round {r} {p} {ld} {v}: {e}s {u}u {s}s {int(m)//1024}MiB", flush=True)

print("\nprogram linker variant: median wall, user, sys, peak RSS MiB; size; output and DWARF vs plain")
for p in programs:
    for ld in linkers:
        ref = os.path.join(outdir, f"{p}-{ld}-plain")
        for v, d in variants:
            t = times.get((p, ld, v))
            if not t:
                print(p, ld, v, "FAILED")
                continue
            med = [statistics.median(x[i] for x in t) for i in range(4)]
            out = os.path.join(outdir, f"{p}-{ld}-{v}")
            same = ""
            if v != "plain" and os.path.exists(ref):
                o1 = subprocess.run([ref, "--version"], capture_output=True).stdout
                o2 = subprocess.run([out, "--version"], capture_output=True).stdout
                ident = subprocess.run(["cmp", "-s", ref, out]).returncode == 0
                if ident:
                    same = "image identical"
                else:
                    a = subprocess.run(f"{DD} --debug-info --debug-line {ref} | tail -n +2 | md5sum", shell=True, capture_output=True, text=True).stdout
                    b = subprocess.run(f"{DD} --debug-info --debug-line {out} | tail -n +2 | md5sum", shell=True, capture_output=True, text=True).stdout
                    same = ("output same" if o1 == o2 else "OUTPUT DIFFERS") + (", DWARF same" if a == b else ", DWARF DIFFERS")
            print(f"{p} {ld} {v}: {med[0]:.2f}s {med[1]:.2f}u {med[2]:.2f}s {med[3]/1024:.0f}MiB; {os.path.getsize(out)}; {same}", flush=True)
