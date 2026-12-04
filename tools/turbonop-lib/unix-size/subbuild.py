#!/usr/bin/env python3
"""Recompiles the llvm-nm/llvm-readobj library subset (macho/members) with
extra flags, and archives each variant and the baseline the same way.

    subbuild.py COMPILER VARIANT [FLAGS...]     (COMPILER gcc|clang; VARIANT base = no recompile)

Out: ~/tlcorpus/study/sub/<compiler>-<variant>/{obj/...,lib/<lib>.a}
"""
import json, os, shlex, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

H = Path.home() / "tlcorpus"
AR = str(H / "build-release/bin/llvm-ar")
comp, variant, flags = sys.argv[1], sys.argv[2], sys.argv[3:]
build = H / f"build-{comp}"
out = H / "study/sub" / f"{comp}-{variant}"
libs = {}
for f in sorted((H / "macho/members").glob("*.txt")):
    libs[f.name[:-4]] = f.read_text().split()
cc = {e["output"]: e for e in json.load(open(build / "compile_commands.json"))}


def compile_one(o):
    dst = out / "obj" / o
    if variant == "base":
        return str(build / o)
    if dst.exists():
        return str(dst)
    dst.parent.mkdir(parents=True, exist_ok=True)
    e = cc[o]
    argv = shlex.split(e["command"])
    i = argv.index("-o")
    argv[i + 1] = str(dst)
    argv[1:1] = flags
    r = subprocess.run(["nice", "-n", "19"] + argv, cwd=e["directory"], capture_output=True, text=True)
    if r.returncode:
        print("FAILED", o, r.stderr[-2000:], file=sys.stderr, flush=True)
        return None
    return str(dst)


allobjs = [o for ms in libs.values() for o in ms]
with ThreadPoolExecutor(8) as ex:
    paths = dict(zip(allobjs, ex.map(compile_one, allobjs)))
(out / "lib").mkdir(parents=True, exist_ok=True)
for lib, ms in libs.items():
    a = out / "lib" / lib
    if a.exists():
        a.unlink()
    subprocess.run([AR, "qcD", str(a)] + [paths[o] for o in ms if paths[o]], check=True)
    subprocess.run([AR, "sD", str(a)], check=True)
print("DONE", comp, variant, sum((out / "lib" / l).stat().st_size for l in libs))
