#!/usr/bin/env python3
"""Runs every experiment of format_experiments.py and command_experiments.py
twice: against the real tools (GNU ar/ranlib 2.46, llvm-ar/llvm-ranlib 24)
and against turbonop-lib in each of their personalities, and reports where the
two runs differ.

turbonop-lib stands in for each tool as a copy of its binary named for the tool
(a copy named ar or ranlib is GNU's tool whatever argv[0] the experiment
gives it; one named llvm-ar is LLVM's program, which argv[0] selects, as the
real llvm-ar is): bin/gnu/ar, bin/gnu/ranlib, bin/llvm/llvm-ar (and
llvm-ranlib a symbolic link to it) in a scratch directory. The format
experiments' llvm-mc and clang are the real ones, linked beside them.

Then a few scenarios (SCENARIOS): command lines run by GNU ar and by
turbonop-lib's ar in two copies of one directory of gcc-built objects, every
file compared byte for byte afterwards.

Passing means: the turbonop-lib runs fail no check, and every experiment's
observed output is the real tools' (after masking what can't repeat: work
directories, the current time, the tools' version lines). The intended
differences: turbonop-lib prints its own version banner, not the real tools'
(E-VER checks each run for its own), and its help sends bug reports to
turbonop-lib's issues, not GNU's bugzilla (E-HELP likewise).

Usage (inside WSL):
    python3 compare.py --turbonop-lib PATH [--large] [--keep] [-k SUBSTRING]

Environment as the experiment scripts take it: LLVM_BIN for the format
experiments' LLVM (default ~/tlcorpus/build-clang/bin), LLVM_RELEASE_BIN
for the command experiments' (default ~/tlcorpus/build-release/bin).
"""
import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
FORMAT = os.path.join(HERE, "format_experiments.py")
COMMAND = os.path.join(HERE, "command_experiments.py")
HOME = os.path.expanduser("~")
LLVM_FORMAT_BIN = os.environ.get("LLVM_BIN", os.path.join(HOME, "tlcorpus/build-clang/bin"))
LLVM_COMMAND_BIN = os.environ.get("LLVM_RELEASE_BIN", os.path.join(HOME, "tlcorpus/build-release/bin"))


def stand_ins(turbonop_lib, root):
    """bin/gnu/{ar,ranlib} and bin/llvm/{llvm-ar,llvm-ranlib,llvm-mc,clang}."""
    gnu = os.path.join(root, "gnu")
    llvm = os.path.join(root, "llvm")
    os.makedirs(gnu)
    os.makedirs(llvm)
    def place(to):
        # (A hard link is the binary under another name; else a copy.)
        try:
            os.link(turbonop_lib, to)
        except OSError:
            shutil.copy2(turbonop_lib, to)
    for name in ("ar", "ranlib"):
        place(os.path.join(gnu, name))
    place(os.path.join(llvm, "llvm-ar"))
    os.symlink("llvm-ar", os.path.join(llvm, "llvm-ranlib"))
    for name in ("llvm-mc", "clang"):
        os.symlink(os.path.join(LLVM_FORMAT_BIN, name), os.path.join(llvm, name))
    return gnu, llvm


def start(cmd, env=None):
    e = dict(os.environ)
    if env:
        e.update(env)
    return subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=e, cwd=HERE)


def format_sections(text):
    """The format experiments' output, by experiment: its lines, masked."""
    sections = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"== (E\d+): ", line)
        if m:
            current = m.group(1)
            sections[current] = []
            continue
        if current is None:
            continue
        if re.match(r"\d+ failure\(s\)", line):
            current = None
            continue
        # What can't repeat: dates of now, and the scratch directories.
        line = re.sub(r"/[^ '\"]*/(arfmt-[^/ '\"]+)/", "WORK/", line)
        if "symbol table header" in line:
            line = re.sub(r"\d{9,}", "NOW", line)
        sections[current].append(line)
    return sections


def command_results(text):
    """The command experiments' results: id -> (status, detail)."""
    out = {}
    current = None
    for line in text.splitlines():
        m = re.match(r"(ok|FAIL)\s+(\S+)$", line)
        if m:
            current = m.group(2)
            out[current] = [m.group(1), []]
            continue
        if re.match(r"\d+ passed, \d+ failed", line):
            current = None
            continue
        if current and out[current][0] == "FAIL":
            out[current][1].append(line)
    return out


# Command lines run by GNU ar and turbonop-lib's ar in two copies of one directory
# of gcc-built objects, every file compared byte for byte afterwards (C107,
# C109, F54a, F56).
SCENARIOS = [
    [["rc", "x.a", "c_long_name_object_file.o", "sub/c_long_name_object_file.o", "sub/a.o", "a.o"]],
    [["qcT", "x.a", "a.o", "a.o"]],
    [["rc", "lib/y.a", "a.o", "b.o"], ["rcT", "x.a", "lib/y.a", "d.o"]],
    [["rc", "--record-libdeps", "-lfoo -lbar", "x.a", "a.o", "b.o"]],
    [["rc", "x.a", "a.o", "b.o"], ["rca", "a.o", "x.a", "d.o", "sub/a.o"]],
]


def objects(d):
    """A directory of objects: same-named ones in sub/, a long name, lib/."""
    os.makedirs(os.path.join(d, "sub"))
    os.makedirs(os.path.join(d, "lib"))
    for i, name in enumerate(["a.o", "b.o", "d.o", "sub/a.o", "c_long_name_object_file.o",
                              "sub/c_long_name_object_file.o"]):
        src = os.path.join(d, "s.c")
        with open(src, "w") as f:
            f.write("int f%d(void){return %d;}\nint g%d = %d;\n" % (i, i, i, i))
        subprocess.run(["gcc", "-c", "-o", os.path.join(d, name), src], check=True)
        os.remove(src)


def files(d):
    out = {}
    for dp, _, fs in os.walk(d):
        for f in fs:
            p = os.path.join(dp, f)
            with open(p, "rb") as h:
                out[os.path.relpath(p, d)] = h.read()
    return out


def scenarios(gnu_ar, root):
    """The scenarios' differences, as lines."""
    out = []
    for n, commands in enumerate(SCENARIOS):
        base = os.path.join(root, "scenario%d" % n)
        dirs = {"real": base + "-real", "turbonop-lib": base + "-turbonop-lib"}
        os.makedirs(dirs["real"])
        objects(dirs["real"])
        shutil.copytree(dirs["real"], dirs["turbonop-lib"], symlinks=True)
        results = {}
        for who, d in dirs.items():
            prog = "ar" if who == "real" else gnu_ar
            printed = []
            for c in commands:
                p = subprocess.run([prog] + c, cwd=d, capture_output=True,
                                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "TZ": "UTC"})
                printed.append((p.returncode, p.stdout, p.stderr.replace(prog.encode(), b"ar")))
            results[who] = (printed, files(d))
        what = " ; ".join("ar " + " ".join(c) for c in commands)
        if results["real"] == results["turbonop-lib"]:
            out.append("  same  %s" % what)
            continue
        out.append("  DIFF  %s" % what)
        (pr, fr), (pt, ft) = results["real"], results["turbonop-lib"]
        if pr != pt:
            out.append("        printed: real %r, turbonop-lib %r" % (pr, pt))
        for f in sorted(set(fr) | set(ft)):
            if fr.get(f) != ft.get(f):
                out.append("        %s: real %s bytes, turbonop-lib %s bytes" %
                           (f, len(fr.get(f, b"")) if f in fr else "no", len(ft.get(f, b"")) if f in ft else "no"))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--turbonop-lib", required=True, help="the turbonop-lib binary")
    ap.add_argument("--large", action="store_true", help="also E19 (archives past 4 GiB)")
    ap.add_argument("--keep", action="store_true", help="keep the stand-ins' directory")
    ap.add_argument("-k", default="", help="only command experiments whose id holds this")
    a = ap.parse_args()
    scratch = os.path.join(HOME, "dev")
    root = tempfile.mkdtemp(prefix="ar-compare-", dir=scratch if os.path.isdir(scratch) else None)
    try:
        gnu, llvm = stand_ins(os.path.abspath(a.turbonop_lib), root)
        large = ["--large"] if a.large else []
        k = ["-k", a.k] if a.k else []
        runs = {
            "format/real": start([sys.executable, FORMAT] + large,
                                 {"GNU_AR": "ar", "GNU_RANLIB": "ranlib", "LLVM_BIN": LLVM_FORMAT_BIN}),
            "format/turbonop-lib": start([sys.executable, FORMAT] + large,
                                     {"GNU_AR": os.path.join(gnu, "ar"), "GNU_RANLIB": os.path.join(gnu, "ranlib"),
                                      "LLVM_BIN": llvm}),
            "command/real": start([sys.executable, COMMAND, "--llvm-bin", LLVM_COMMAND_BIN] + k),
            "command/turbonop-lib": start([sys.executable, COMMAND, "--turbonop-lib", "--llvm-bin", llvm,
                                       "--gnu-ar", os.path.join(gnu, "ar"),
                                       "--gnu-ranlib", os.path.join(gnu, "ranlib")] + k),
        }
        outputs = {}
        for name, p in runs.items():
            out, _ = p.communicate()
            outputs[name] = (p.returncode, out.decode("utf-8", "replace"))
        problems = 0
        # The format experiments: every observed line the same.
        real = format_sections(outputs["format/real"][1])
        ours = format_sections(outputs["format/turbonop-lib"][1])
        print("format experiments (%d):" % len(real))
        for eid in sorted(set(real) | set(ours), key=lambda e: int(e[1:])):
            r, t = real.get(eid), ours.get(eid)
            failed = [l for l in (t or []) if "[FAIL]" in l]
            if r == t and not failed:
                print("  same  %s (%d lines)" % (eid, len(r)))
                continue
            problems += 1
            print("  DIFF  %s" % eid)
            if r is None or t is None:
                print("        missing from the %s run" % ("real" if r is None else "turbonop-lib"))
                continue
            for i in range(max(len(r), len(t))):
                x = r[i] if i < len(r) else "(none)"
                y = t[i] if i < len(t) else "(none)"
                if x != y:
                    print("        real:     %s\n        turbonop-lib: %s" % (x, y))
        # The command experiments: each passes in both runs.
        real = command_results(outputs["command/real"][1])
        ours = command_results(outputs["command/turbonop-lib"][1])
        print("command experiments (%d):" % len(real))
        for eid in sorted(set(real) | set(ours)):
            r, t = real.get(eid, ["missing", []]), ours.get(eid, ["missing", []])
            if r[0] == t[0] == "ok":
                print("  same  %s" % eid)
                continue
            problems += 1
            print("  DIFF  %s: real %s, turbonop-lib %s" % (eid, r[0], t[0]))
            for l in (t[1] or r[1])[:12]:
                print("        " + l)
        lines = scenarios(os.path.join(gnu, "ar"), root)
        print("scenarios (%d):" % len(lines))
        for l in lines:
            print(l)
            if l.startswith("  DIFF"):
                problems += 1
        for name, (code, out) in outputs.items():
            # A run that stopped early leaves its later experiments out of
            # both lists, so it isn't a difference above: count it here.
            if "Traceback (most recent call last)" in out:
                problems += 1
                print("CRASH  the %s run:\n%s" % (name, out[out.index("Traceback"):]))
            elif code != 0 and name.endswith("/real"):
                print("note: the %s run exited %d" % (name, code))
        print("\n%d difference(s)" % problems)
        sys.exit(1 if problems else 0)
    finally:
        if a.keep:
            print("kept " + root)
        else:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
