"""PCH objects outside the library (turbonop-lib's pch=) on a Ninja build of
LLVM: the build's PCH objects archived into one library, as a build that
keeps its PCH objects apart has them; every library archived again by its
own archiver command with turbonop-lib and options; their sizes and turbonop-lib's
per-PCH report; and programs linked against each set of libraries.

    python pchlib.py pchs <build dir> <out.lib>
    python pchlib.py archive <build dir> <turbonop-lib.exe> <out dir> [--option O]...
                     [--jobs N] [--threads T] [--only LIBRARY...]
    python pchlib.py sizes <build dir> <out dir>...
    python pchlib.py report <out dir>
    python pchlib.py link <build dir> <libs dir> <work dir> <out dir> <target>...

`pchs` archives the build's PCH objects (CMake's cmake_pch.cxx.obj, but
the NATIVE subbuild's) with the build's lib.exe, /Brepro.

`archive` runs `<turbonop-lib> lib` as the build ran its archiver for each
library (relib.py's reading of build.ninja), with each --option (a
/TURBONOP: option, e.g. --option compact --option pch=Z:\\x\\pchs.lib) and
/TURBONOP:stats, writing <out dir>\\<library path> and its stats beside it
(.stats.txt). At most --jobs (8) at once, each with /TURBONOP:threads=T
(2), at below-normal priority: 16 threads, leaving the rest of the machine
to others.

`sizes` prints the total bytes of each directory's libraries (the build's
own first) and how many differ in size from the build's. `report` sums the
stats' `turbonop-lib: pch:` lines: PCH objects used and not, by reason, with
their cost and saving, per PCH object (by signature).

`link` links each target as its build links it (proof.py's relink: the
command with its response file expanded, without the manifest step), with
/INCREMENTAL:NO, run in <work dir>, whose `lib` is a junction to <libs
dir>\\lib, and the objects' paths made absolute: so that two links against
two sets of libraries have the same command line and directory, and the
linker's own records in their PDBs are the same. The image and PDB are
moved to <out dir>.
"""
import argparse
import collections
import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "proof"))
import relib  # noqa: E402
import proof  # noqa: E402

LOW = subprocess.BELOW_NORMAL_PRIORITY_CLASS


def build_lib_exe(build_dir):
    rules = relib.read_rules(os.path.join(build_dir, "CMakeFiles", "rules.ninja"))
    for r in rules.values():
        m = re.search(r"&& (\S+?lib\.exe) ", relib.unescape(r.get("command", "")), re.I)
        if m:
            return m.group(1)
    raise SystemExit("no lib.exe in rules.ninja")


def pchs(a):
    objs = sorted(os.path.join(d, f) for d, _, fs in os.walk(a.build_dir)
                  for f in fs if f.lower() == "cmake_pch.cxx.obj"
                  and os.sep + "NATIVE" + os.sep not in d + os.sep)
    for o in objs:
        print(o)
    p = subprocess.run([build_lib_exe(a.build_dir), "/nologo", "/Brepro", f"/OUT:{a.out}"] + objs,
                       capture_output=True, text=True)
    print(p.stdout + p.stderr, end="")
    print(f"{len(objs)} PCH objects in {a.out}: {os.path.getsize(a.out)} bytes")
    sys.exit(p.returncode)


def archive(a):
    rules = relib.read_rules(os.path.join(a.build_dir, "CMakeFiles", "rules.ninja"))
    libs = [l for l in relib.read_libraries(a.build_dir, rules)
            if os.path.exists(os.path.join(a.build_dir, l["out"]))
            and (not a.only or l["out"] in a.only)]
    env = dict(os.environ)
    env.pop("TURBOLIB_OPTIONS", None)
    env["TURBONOP_THREADS"] = str(a.threads)
    extra = [f"/TURBONOP:{o}" for o in a.option] + ["/TURBONOP:stats", f"/TURBONOP:threads={a.threads}"]
    # The largest first, so that the last ones aren't the slow ones.
    libs.sort(key=lambda l: -os.path.getsize(os.path.join(a.build_dir, l["out"])))

    def one(lib):
        out = os.path.abspath(os.path.join(a.out_dir, lib["out"]))
        os.makedirs(os.path.dirname(out), exist_ok=True)
        rsp_path = out + ".rsp"
        args, rsp = relib.archiver_args(lib, rules, out, rsp_path)
        if rsp is not None:
            with open(rsp_path, "w", encoding="utf-8") as f:
                f.write(rsp)
        p = subprocess.run([a.turbonop_lib, "lib"] + args + extra, cwd=a.build_dir, capture_output=True,
                           env=env, creationflags=LOW)
        if rsp is not None:
            os.remove(rsp_path)
        text = (p.stdout + p.stderr).decode(errors="replace")
        with open(out + ".stats.txt", "w", encoding="utf-8") as f:
            f.write(text)
        return lib["out"], p.returncode, text

    bad = 0
    with ThreadPoolExecutor(a.jobs) as pool:
        for name, rc, text in pool.map(one, libs):
            warn = [l for l in text.splitlines() if "warning" in l or "error" in l]
            if rc or warn:
                bad += 1
                print(f"{name}: exit {rc}: {' | '.join(warn[:3])}", flush=True)
    print(f"{len(libs)} libraries archived, {bad} with an error or a warning")
    sys.exit(1 if bad else 0)


def libraries(root):
    out = {}
    for d, _, fs in os.walk(root):
        for f in fs:
            if f.lower().endswith(".lib"):
                p = os.path.join(d, f)
                out[os.path.relpath(p, root).lower()] = os.path.getsize(p)
    return out


def sizes(a):
    rules = relib.read_rules(os.path.join(a.build_dir, "CMakeFiles", "rules.ninja"))
    names = [l["out"].lower().replace("/", "\\") for l in relib.read_libraries(a.build_dir, rules)
             if os.path.exists(os.path.join(a.build_dir, l["out"]))]
    base = {n: os.path.getsize(os.path.join(a.build_dir, n)) for n in names}
    total = sum(base.values())
    print(f"{'the build (lib.exe)':40} {total:16,} bytes {total / 2**30:8.3f} GiB  {len(base)} libraries")
    for d in a.out_dirs:
        got = libraries(d)
        missing = [n for n in base if n not in got]
        t = sum(got.get(n, base[n]) for n in base)
        changed = sum(1 for n in base if n in got and got[n] != base[n])
        print(f"{os.path.basename(os.path.normpath(d)):40} {t:16,} bytes {t / 2**30:8.3f} GiB  "
              f"{100 * (1 - t / total):6.2f}% smaller; {changed} changed, {len(missing)} missing")


PCH_LINE = re.compile(
    r"turbonop-lib: pch: signature (0x[0-9a-f]+), (.*?): (\d+) user\(s\) \((\d+) naming it, (\d+) /Yl-\); "
    r"its records (\d+) bytes; cost (\d+) bytes, saving (\d+) bytes \((\d+) of it folding's, estimated\), "
    r"net (-?\d+); (.*)")


def report(a):
    per = collections.defaultdict(lambda: collections.Counter())
    reasons = collections.Counter()
    libs_with = 0
    for d, _, fs in os.walk(a.out_dir):
        for f in fs:
            if not f.endswith(".stats.txt"):
                continue
            seen = False
            for line in open(os.path.join(d, f), encoding="utf-8", errors="replace"):
                m = PCH_LINE.match(line.strip())
                if not m:
                    continue
                seen = True
                sig, place, users, named, unnamed, size, cost, saving, fold, net, why = m.groups()
                used = why.startswith("used")
                c = per[(sig, place.rsplit("(", 1)[-1].rstrip(")"))]
                c["libraries"] += 1
                c["used"] += used
                c["users"] += int(users)
                c["named"] += int(named)
                c["unnamed"] += int(unnamed)
                c["cost"] += int(cost)
                c["saving"] += int(saving)
                c["fold"] += int(fold)
                c["net used"] += int(net) if used else 0
                c["net unused"] += int(net) if not used else 0
                c["records"] = int(size)
                reasons[why] += 1
            libs_with += seen
    print(f"{libs_with} libraries name a PCH object of the pch= files")
    for why, n in reasons.most_common():
        print(f"  {n:5}  {why}")
    print(f"{'signature':12} {'member':60} {'libs':>5} {'used':>5} {'users':>6} {'/Yl-':>5} "
          f"{'records':>11} {'cost':>13} {'saving':>13} {'net used':>13} {'net unused':>11}")
    for (sig, member), c in sorted(per.items(), key=lambda x: -x[1]["net used"]):
        print(f"{sig:12} {member[-60:]:60} {c['libraries']:5} {c['used']:5} {c['users']:6} "
              f"{c['unnamed']:5} {c['records']:11,} {c['cost']:13,} {c['saving']:13,} "
              f"{c['net used']:13,} {c['net unused']:11,}")
    if a.json:
        with open(a.json, "w") as f:
            json.dump({f"{s} {m}": dict(c) for (s, m), c in per.items()}, f, indent=1)


def link(a):
    env = proof.vs_env()
    out = subprocess.run([proof.tool("ninja", env), "-C", a.build_dir, "-t", "compdb", "-x"],
                         env=env, capture_output=True, check=True).stdout
    entries = {e["output"].replace("/", "\\"): e
               for e in json.loads(out.decode("utf-8", errors="surrogateescape"))}
    work = os.path.abspath(a.work_dir)
    os.makedirs(work, exist_ok=True)
    junction = os.path.join(work, "lib")
    if os.path.lexists(junction):
        os.rmdir(junction)
    subprocess.run(["cmd", "/c", "mklink", "/J", junction,
                    os.path.join(os.path.abspath(a.libs_dir), "lib")], check=True,
                   capture_output=True)
    os.makedirs(a.out_dir, exist_ok=True)
    build = os.path.abspath(a.build_dir)
    for t in a.targets:
        e = entries[t.replace("/", "\\")]
        command = e["command"].split(" -- ", 1)[1].split(" && ", 1)[0]
        name = os.path.splitext(os.path.basename(t))[0]

        def place(m):
            return f"{m.group(1)}{name}{m.group(3)}"
        command = re.sub(r"(/out:)(\S+?)(\.exe|\.dll)", place, command, flags=re.I)
        command = re.sub(r"(/pdb:)(\S+?)(\.pdb)", place, command, flags=re.I)
        command = re.sub(r"(/implib:)(\S+?)(\.lib)", place, command, flags=re.I)
        command = re.sub(r"/INCREMENTAL(?=\s)", "/INCREMENTAL:NO", command)
        # Objects and everything else the build names relatively, absolute
        # (but the libraries, found through the junction).
        words = command.split(" ")
        for i, w in enumerate(words[1:], 1):
            if not w or w.startswith("/") or w.startswith("-") or ":" in w[:3]:
                continue
            if w.lower().startswith("lib\\") and w.lower().endswith(".lib"):
                continue
            if os.path.exists(os.path.join(build, w)):
                words[i] = os.path.join(build, w)
        command = " ".join(words)
        for ext in (".exe", ".dll", ".pdb", ".ilk", ".lib", ".exp"):
            p = os.path.join(work, name + ext)
            if os.path.exists(p):
                os.remove(p)
        script = os.path.join(work, name + ".link.cmd")
        with open(script, "w") as f:
            f.write(f"@cd /d {work}\n{command}\n")
        with open(os.path.join(a.out_dir, name + ".log"), "w") as log:
            seconds, rc, peak, _ = proof.run_in_job(["cmd", "/c", script], env, stdout=log)
        for ext in (".exe", ".dll", ".pdb"):
            p = os.path.join(work, name + ext)
            if os.path.exists(p):
                os.replace(p, os.path.join(a.out_dir, name + ext))
        print(json.dumps({"target": t, "libs": a.libs_dir, "seconds": round(seconds, 2), "exit": rc,
                          "peak_process_commit": peak}), flush=True)


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("pchs")
    p.add_argument("build_dir")
    p.add_argument("out")
    p = sub.add_parser("archive")
    p.add_argument("build_dir")
    p.add_argument("turbonop-lib")
    p.add_argument("out_dir")
    p.add_argument("--option", action="append", default=[])
    p.add_argument("--jobs", type=int, default=8)
    p.add_argument("--threads", type=int, default=2)
    p.add_argument("--only", nargs="*", help="library paths to archive (as build.ninja names them)")
    p = sub.add_parser("sizes")
    p.add_argument("build_dir")
    p.add_argument("out_dirs", nargs="+")
    p = sub.add_parser("report")
    p.add_argument("out_dir")
    p.add_argument("--json")
    p = sub.add_parser("link")
    p.add_argument("build_dir")
    p.add_argument("libs_dir")
    p.add_argument("work_dir")
    p.add_argument("out_dir")
    p.add_argument("targets", nargs="+")
    a = ap.parse_args()
    {"pchs": pchs, "archive": archive, "sizes": sizes, "report": report, "link": link}[a.cmd](a)


if __name__ == "__main__":
    main()
