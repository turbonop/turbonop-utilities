# SPDX-License-Identifier: Apache-2.0
"""The archives of turbonop-lib's defaults test (testdata/turbonop-lib/defaults).

    archives.py make --tools windows|gnu
    archives.py check --turbonop-lib PATH [--require TOOL...]

`make` runs the commands of archives.txt with the real tools, and writes
each archive into testdata/turbonop-lib/defaults: `windows` the ones of
lib.exe (on PATH: run from a Visual Studio command prompt), llvm-lib,
llvm-ar, llvm-ranlib, and llvm-libtool-darwin (LLVM_BIN, else PATH);
`gnu` the ones of GNU ar and ranlib (PATH; in Linux). build.cmd and
build.sh call it once the objects are made.

`check` runs every command with turbonop-lib (as `turbonop-lib <tool> ...`, no
options, TURBOLIB_OPTIONS unset), and compares what it wrote with the
committed archive; and, for each `live` archive whose real tool is on
this machine, runs the real tool too and compares turbonop-lib's archive
with its. Found: lib.exe by vswhere (or on PATH), GNU ar and ranlib on
PATH; LLVM's tools only from LLVM_BIN (a runner's LLVM is another
version than the one turbonop-lib's LLVM personalities follow, LLVM 24: the
committed archives are that one's). `--require` makes a tool's absence
a failure. Prints one line per archive and tool, and exits with 1 if
any archive differs, naming the first differing byte.
"""

import argparse
import os
import platform
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", "..", ".."))
DATA = os.path.join(ROOT, "testdata", "turbonop-lib", "defaults")

WINDOWS_TOOLS = {"lib", "llvm-lib", "llvm-ar", "llvm-ranlib", "llvm-libtool-darwin"}
GNU_TOOLS = {"ar", "ranlib"}
LLVM_TOOLS = {"llvm-lib", "llvm-ar", "llvm-ranlib", "llvm-libtool-darwin"}


def entries():
    """archives.txt's entries: (archive, live, [[tool, args...]...])."""
    out = []
    with open(os.path.join(DATA, "archives.txt"), encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            archive, live, commands = (p.strip() for p in line.split("|"))
            assert live in ("live", "golden"), line
            cmds = [c.split() for c in commands.split(";")]
            out.append((archive, live == "live", cmds))
    return out


def exe(name):
    return name + ".exe" if os.name == "nt" else name


def find_lib_exe():
    """lib.exe: on PATH, else the latest Visual Studio's (vswhere)."""
    on_path = shutil.which("lib.exe") if os.name == "nt" else None
    if on_path:
        return on_path
    if os.name != "nt":
        return None
    vswhere = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        "Microsoft Visual Studio",
        "Installer",
        "vswhere.exe",
    )
    if not os.path.isfile(vswhere):
        return None
    r = subprocess.run(
        [vswhere, "-latest", "-products", "*", "-property", "installationPath"],
        capture_output=True,
        text=True,
    )
    vs = r.stdout.strip().splitlines()
    if r.returncode != 0 or not vs:
        return None
    vc = os.path.join(vs[0], "VC")
    try:
        with open(os.path.join(vc, "Auxiliary", "Build", "Microsoft.VCToolsVersion.default.txt")) as f:
            version = f.read().strip()
    except OSError:
        return None
    host = "Hostarm64" if platform.machine().lower() in ("arm64", "aarch64") else "Hostx64"
    for target in ("x64", "arm64", "x86"):
        p = os.path.join(vc, "Tools", "MSVC", version, "bin", host, target, "lib.exe")
        if os.path.isfile(p):
            return p
    return None


def find_gnu(name):
    """GNU ar or ranlib on PATH (not LLVM's, BSD's, or Apple's)."""
    p = shutil.which(name)
    if not p:
        return None
    r = subprocess.run([p, "--version"], capture_output=True, text=True)
    return p if r.returncode == 0 and r.stdout.startswith("GNU ") else None


def find_llvm(name, path_too):
    """An LLVM tool: in LLVM_BIN, else (if `path_too`) on PATH."""
    bin_dir = os.environ.get("LLVM_BIN")
    if bin_dir:
        p = os.path.join(bin_dir, exe(name))
        return p if os.path.isfile(p) else None
    return shutil.which(name) if path_too else None


def real_tool(name, making):
    if name == "lib":
        return shutil.which("lib.exe") if making else find_lib_exe()
    if name in GNU_TOOLS:
        return find_gnu(name)
    return find_llvm(name, making)


def run_commands(archive, cmds, tools, work):
    """Runs `cmds` in `work` (a copy of the archive's directory's objects),
    `tools` giving each tool's command prefix; returns the archive's
    bytes, or raises with what the tool printed."""
    src = os.path.join(DATA, os.path.dirname(archive))
    for name in os.listdir(src):
        if name.endswith((".obj", ".o")):
            shutil.copy(os.path.join(src, name), work)
    out = os.path.basename(archive)
    env = dict(os.environ)
    env.pop("TURBOLIB_OPTIONS", None)
    for cmd in cmds:
        argv = tools[cmd[0]] + [a.replace("{out}", out) for a in cmd[1:]]
        r = subprocess.run(argv, cwd=work, env=env, capture_output=True, text=True)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(argv)}: exit {r.returncode}\n{r.stdout}{r.stderr}")
    with open(os.path.join(work, out), "rb") as f:
        return f.read()


def first_difference(a, b):
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return min(len(a), len(b))


def make(which):
    names = WINDOWS_TOOLS if which == "windows" else GNU_TOOLS
    failed = 0
    for archive, _live, cmds in entries():
        used = {c[0] for c in cmds}
        if not used <= names:
            continue
        tools = {}
        for t in used:
            p = real_tool(t, making=True)
            if not p:
                print(f"{archive}: {t} not found", file=sys.stderr)
                return 1
            tools[t] = [p]
        with tempfile.TemporaryDirectory() as work:
            try:
                data = run_commands(archive, cmds, tools, work)
            except RuntimeError as e:
                print(f"{archive}: {e}", file=sys.stderr)
                failed = 1
                continue
        with open(os.path.join(DATA, archive), "wb") as f:
            f.write(data)
        print(f"made  {archive} ({len(data)} bytes)")
    return failed


def check(turbonop_lib, required):
    turbonop_lib = os.path.abspath(turbonop_lib)
    if not os.path.isfile(turbonop_lib) and os.path.isfile(turbonop_lib + ".exe"):
        turbonop_lib += ".exe"
    if not os.path.isfile(turbonop_lib):
        print(f"{turbonop_lib}: not found", file=sys.stderr)
        return 1
    failed = 0
    found = {}
    for archive, live, cmds in entries():
        used = sorted({c[0] for c in cmds})
        mine = {t: [turbonop_lib, t] for t in used}
        with tempfile.TemporaryDirectory() as work:
            try:
                ours = run_commands(archive, cmds, mine, work)
            except RuntimeError as e:
                print(f"FAIL  {archive}: turbonop-lib: {e}")
                failed = 1
                continue
        with open(os.path.join(DATA, archive), "rb") as f:
            golden = f.read()
        if ours == golden:
            print(f"same  {archive}: turbonop-lib = the committed archive ({len(ours)} bytes)")
        else:
            at = first_difference(ours, golden)
            print(
                f"FAIL  {archive}: turbonop-lib's archive ({len(ours)} bytes) isn't the committed one "
                f"({len(golden)} bytes): they differ from byte {at:#x}. A default changed bytes."
            )
            failed = 1
        if not live:
            print(f"skip  {archive}: compared with the committed archive only")
            continue
        tools = {}
        for t in used:
            if t not in found:
                found[t] = real_tool(t, making=False)
            if found[t]:
                tools[t] = [found[t]]
        missing = [t for t in used if t not in tools]
        if missing:
            print(f"skip  {archive}: no {', '.join(missing)} here")
            continue
        with tempfile.TemporaryDirectory() as work:
            try:
                real = run_commands(archive, cmds, tools, work)
            except RuntimeError as e:
                print(f"FAIL  {archive}: the real tool: {e}")
                failed = 1
                continue
        names = ", ".join(tools[t][0] for t in used)
        if ours == real:
            print(f"same  {archive}: turbonop-lib = {names}")
        else:
            at = first_difference(ours, real)
            print(
                f"FAIL  {archive}: turbonop-lib's archive ({len(ours)} bytes) isn't {names}'s "
                f"({len(real)} bytes): they differ from byte {at:#x}."
            )
            failed = 1
    for t in required:
        if not found.get(t):
            print(f"FAIL  {t}: required, and not found here")
            failed = 1
    return failed


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    m = sub.add_parser("make")
    m.add_argument("--tools", choices=("windows", "gnu"), required=True)
    c = sub.add_parser("check")
    c.add_argument("--turbonop-lib", required=True)
    c.add_argument("--require", nargs="*", default=[])
    a = ap.parse_args()
    if a.command == "make":
        return make(a.tools)
    return check(a.turbonop_lib, a.require)


if __name__ == "__main__":
    sys.exit(main())
