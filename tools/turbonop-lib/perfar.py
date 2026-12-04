#!/usr/bin/env python3
"""Times archiving without folding: the corpus's own archiver commands, run
with real tools and with turbonop-lib in their place, in interleaved rounds, and
checks that every output is byte for byte the real tool's (Linux or WSL).

    perfar.py --corpus macho|elf --turbonop-lib PATH --real NAME=DIR... [--build DIR]
              [--top N] [--rounds 3] [--threads N] [--kinds K,...] [--json FILE]

--corpus macho: the Mach-O corpus's commands (macho-corpus/build.py:
`llvm-ar qc` then `llvm-ranlib`, `llvm-libtool-darwin -static` per
architecture, and of both architectures, a universal file). --corpus elf:
the commands of the build in --build (`ninja -t commands`: `ar qc` then
`ranlib`, or llvm-ar's).

--real NAME=DIR (repeatable): a set of real tools, each the tools of DIR
named as the commands name them (llvm-ar, llvm-ranlib, llvm-libtool-darwin;
ar, ranlib). turbonop-lib runs from links of those names to --turbonop-lib. Each
round runs every library's commands with every tool set, the order of the
sets rotated from library to library and round to round, and writes each
set's output to its own file, compared with the first set's.

Per run: wall time, CPU (user + system, all of a library's commands), peak
resident set (VmHWM; mapped input pages count) and peak private memory
(RssAnon), both sampled every millisecond (so a peak shorter than that can
be missed). Reported: each
library's median over the rounds, the totals of those medians, and the load
average before and after. --threads N gives turbonop-lib --threads=N (through wrappers named as the tools).
"""

import argparse
import json
import os
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent


def macho_jobs(top, kinds, work):
    sys.path.insert(0, str(HERE / "macho-corpus"))
    import build  # noqa: E402

    libs, _ = build.ninja_libs()
    wanted = sorted(f"lib/{p.name}" for p in (build.OUT / "lib" / "llvm-ar" / "arm64").glob("*.a"))
    jobs = []
    # Commands with a placeholder tool directory and output, filled per set.
    proto = str(work / "proto")
    ph = lambda x: str(x).replace(proto, "@OUT@")  # noqa: E731
    for kind, path, cmds in build.archive_jobs(wanted, libs, Path("@BIN@"), work / "proto"):
        if kinds and kind not in kinds:
            continue
        orig = build.OUT / "lib" / kind / path.name
        jobs.append({"name": f"{kind}/{path.name}", "size": orig.stat().st_size, "cwd": None,
                     "out": ph(path), "cmds": [[ph(a) for a in c] for c in cmds if c[0] != "rm"]})
    return pick(jobs, top)


def elf_jobs(build_dir, top):
    sys.path.insert(0, str(HERE / "elf-corpus"))
    import relib  # noqa: E402

    libs = relib.library_commands(build_dir)
    jobs = []
    for lib, cmds in libs.items():
        target = "@OUT@/" + os.path.basename(lib)
        cmds = [[target if a == lib else a for a in c] for c in cmds]
        cmds = [["@BIN@/" + os.path.basename(c[0])] + c[1:] for c in cmds]
        jobs.append({"name": lib, "size": os.path.getsize(os.path.join(build_dir, lib)), "cwd": build_dir,
                     "out": target, "cmds": cmds})
    return pick(jobs, top)


def pick(jobs, top):
    jobs.sort(key=lambda j: -j["size"])
    return jobs[:top] if top else jobs


def fill(x, bin_dir, out_dir):
    return x.replace("@BIN@", bin_dir).replace("@OUT@", out_dir)


def status_kib(pid, exe):
    """RssAnon and VmHWM (KiB) of `pid` once it runs `exe` (0, 0 before:
    the forked interpreter's pages aren't the tool's)."""
    anon = hwm = 0
    try:
        if os.readlink(f"/proc/{pid}/exe") != exe:
            return 0, 0
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("RssAnon:"):
                    anon = int(line.split()[1])
                elif line.startswith("VmHWM:"):
                    hwm = int(line.split()[1])
    except OSError:
        pass
    return anon, hwm


def measure(argv, cwd, env):
    """Wall seconds, CPU seconds, peak RSS KiB, peak RssAnon KiB, exit status, stderr.
    (Both peaks sampled: wait4's ru_maxrss counts the forked interpreter's
    pages from before the exec.)"""
    exe = os.path.realpath(argv[0])
    start = time.perf_counter()
    p = subprocess.Popen(argv, cwd=cwd, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    peak = [0, 0]
    done = threading.Event()

    def sample():
        while not done.is_set():
            a, h = status_kib(p.pid, exe)
            peak[0] = max(peak[0], a)
            peak[1] = max(peak[1], h)
            done.wait(0.001)

    t = threading.Thread(target=sample)
    t.start()
    err = p.stderr.read()
    _, status, ru = os.wait4(p.pid, 0)
    wall = time.perf_counter() - start
    done.set()
    t.join()
    p.returncode = os.waitstatus_to_exitcode(status)
    return wall, ru.ru_utime + ru.ru_stime, peak[1], peak[0], p.returncode, err


def run_job(job, bin_dir, out_dir, env):
    out = fill(job["out"], bin_dir, out_dir)
    if os.path.exists(out):
        os.remove(out)
    wall = cpu = 0.0
    rss = anon = 0
    for c in job["cmds"]:
        argv = [fill(a, bin_dir, out_dir) for a in c]
        w, u, r, a, code, err = measure(argv, job["cwd"], env)
        if code != 0:
            sys.exit(f"{job['name']}: {' '.join(argv[:2])} exited {code}: {err.decode(errors='replace')[:300]}")
        wall += w
        cpu += u
        rss = max(rss, r)
        anon = max(anon, a)
    return {"wall": wall, "cpu": cpu, "rss": rss, "anon": anon, "out": out}


def same_file(a, b):
    if os.path.getsize(a) != os.path.getsize(b):
        return False
    with open(a, "rb") as fa, open(b, "rb") as fb:
        while True:
            x, y = fa.read(1 << 22), fb.read(1 << 22)
            if x != y:
                return False
            if not x:
                return True


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--corpus", choices=["macho", "elf"], required=True)
    ap.add_argument("--build", help="--corpus elf: the build directory")
    ap.add_argument("--turbonop-lib", required=True)
    ap.add_argument("--real", action="append", default=[], help="NAME=DIR")
    ap.add_argument("--top", type=int, default=0)
    ap.add_argument("--rounds", type=int, default=3)
    ap.add_argument("--threads", type=int)
    ap.add_argument("--kinds", default="", help="macho: llvm-ar/arm64,libtool/universal,...")
    ap.add_argument("--work", default=str(Path.home() / "tlcorpus" / "tmp" / "perfar"))
    ap.add_argument("--json")
    a = ap.parse_args()

    work = Path(a.work)
    sets = []
    for spec in a.real:
        name, d = spec.split("=", 1)
        sets.append((name, os.path.abspath(d)))
    tl = work / "bin-turbonop-lib"
    tl.mkdir(parents=True, exist_ok=True)
    for n in ("llvm-ar", "llvm-ranlib", "llvm-libtool-darwin", "ar", "ranlib"):
        p = tl / n
        if p.is_symlink() or p.exists():
            p.unlink()
        if a.threads:
            # (turbonop-lib's personality for n, with --threads: a script.)
            p.write_text(f'#!/bin/sh\nexec "{os.path.abspath(a.turbonop_lib)}" {n} --threads={a.threads} "$@"\n')
            p.chmod(0o755)
        else:
            p.symlink_to(os.path.abspath(a.turbonop_lib))
    sets.append(("turbonop-lib", str(tl)))
    if a.corpus == "macho":
        jobs = macho_jobs(a.top, set(filter(None, a.kinds.split(","))), work)
    else:
        jobs = elf_jobs(os.path.abspath(a.build), a.top)
    env = dict(os.environ)
    tl_env = dict(env)
    for name, _ in sets:
        for j in jobs:
            d = Path(fill(j["out"], "", str(work / ("out-" + name)))).parent
            d.mkdir(parents=True, exist_ok=True)

    results = {name: {j["name"]: [] for j in jobs} for name, _ in sets}
    loads = []
    differ = []
    for rnd in range(a.rounds):
        loads.append(os.getloadavg()[0])
        for k, j in enumerate(jobs):
            order = sets[(k + rnd) % len(sets):] + sets[:(k + rnd) % len(sets)]
            outs = {}
            for name, d in order:
                r = run_job(j, d, str(work / ("out-" + name)), tl_env if name == "turbonop-lib" else env)
                results[name][j["name"]].append(r)
                outs[name] = r["out"]
            first = sets[0][0]
            for name, _ in sets[1:]:
                if not same_file(outs[first], outs[name]):
                    differ.append((rnd, j["name"], name))
        loads.append(os.getloadavg()[0])

    size = sum(j["size"] for j in jobs)
    print(f"{len(jobs)} archives, {size / 2**30:.2f} GiB, {a.rounds} rounds, "
          f"turbonop-lib threads {a.threads or 'default'}; load average (1 min) "
          f"{', '.join(f'{x:.2f}' for x in loads)}")
    summary = {}
    for name, _ in sets:
        med = {jn: {m: statistics.median(r[m] for r in rs) for m in ("wall", "cpu", "rss", "anon")}
               for jn, rs in results[name].items()}
        summary[name] = {
            "wall": sum(m["wall"] for m in med.values()),
            "cpu": sum(m["cpu"] for m in med.values()),
            "rss": max(m["rss"] for m in med.values()),
            "anon": max(m["anon"] for m in med.values()),
            "per": med,
        }
    base = summary[sets[0][0]]
    print(f"{'':12} {'wall s':>9} {'ratio':>6} {'CPU s':>9} {'ratio':>6} {'peak RSS MiB':>13} {'peak anon MiB':>14}")
    for name, _ in sets:
        s = summary[name]
        print(f"{name:12} {s['wall']:9.3f} {s['wall'] / base['wall']:6.2f} {s['cpu']:9.3f} "
              f"{s['cpu'] / base['cpu']:6.2f} {s['rss'] / 1024:13.1f} {s['anon'] / 1024:14.1f}")
    if len(jobs) <= 12:
        for j in jobs:
            line = f"  {j['name']} ({j['size'] / 2**20:.0f} MiB):"
            for name, _ in sets:
                m = summary[name]["per"][j["name"]]
                line += f"  {name} {m['wall']:.3f}s/{m['cpu']:.3f}s/{m['rss'] / 1024:.0f}/{m['anon'] / 1024:.0f}M"
            print(line)
    print(f"outputs differing from {sets[0][0]}'s: {len(differ)}" + (f" (first: {differ[:5]})" if differ else ""))
    if a.json:
        Path(a.json).write_text(json.dumps({"loads": loads, "differ": differ, "summary": summary}, indent=1))
    sys.exit(1 if differ else 0)


if __name__ == "__main__":
    main()
