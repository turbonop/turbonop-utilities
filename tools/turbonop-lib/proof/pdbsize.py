"""What folding does to a program's PDB: folds the libraries one link
command names with turbonop-lib, links the program against them, and reports
the image's and the PDB's sizes, with `hexcavator dump pdb --sizes` (where the
PDB's bytes go: types, ids, modules, synthesized members' modules apart).

    python pdbsize.py <link.cmd> <out dir> [--options="--fold=identical ..."]
                      [--turbonop-lib EXE] [--hexcavator EXE] [--lld-link] [--libs DIR] [--drop END]

<link.cmd> is a link command as proof.py's relinks save it: `@cd /d <build
dir>`, then the link.exe line. Each `lib\\<name>.lib` it names is folded
from the build's library (lib.exe's) into <out dir>\\lib with the options
(given in _LIB_), every library at once, at below-normal priority; with
no --options they are copied, for the baseline. The program is linked into
<out dir> (/OUT, /PDB, /IMPLIB replaced), by link.exe or, with --lld-link,
by lld-link with the same arguments. Results go to <out dir>\\result.json
and <out dir>\\sizes.txt. Nothing is written in the build directory.
"""
import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from proof import LLD, REPO, vs_env  # noqa: E402


def lib_env(options):
    """turbonop-lib's options, given as --name[=value] words (and -j N), as
    _LIB_ holds them for the lib personality: /TURBONOP:name[=value]."""
    words, out = options.split(), []
    i = 0
    while i < len(words):
        w = words[i]
        if w == "-j" and i + 1 < len(words):
            out.append("/TURBONOP:threads=" + words[i + 1])
            i += 2
            continue
        out.append("/TURBONOP:threads=" + w[2:] if w.startswith("-j")
                   else "/TURBONOP:" + w[2:] if w.startswith("--") else w)
        i += 1
    return " ".join(out)

BELOW_NORMAL = 0x00004000


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd")
    ap.add_argument("out")
    ap.add_argument("--options", default=None)
    ap.add_argument("--turbonop-lib", default=os.path.join(REPO, "target", "release", "turbonop-lib.exe"))
    ap.add_argument("--hexcavator", default=os.path.join(REPO, "target", "release", "hexcavator.exe"))
    ap.add_argument("--lld-link", action="store_true")
    ap.add_argument("--libs", help="link against this directory's libraries (an earlier run's "
                    "<out dir>/lib) instead of folding them again")
    ap.add_argument("--drop", action="append", default=[],
                    help="leave out the command line's words ending so (lld-link refuses a PCH "
                    "object both on the command line and in a library: --drop cmake_pch.cxx.obj)")
    ap.add_argument("-j", type=int, default=4, help="libraries folded at once")
    a = ap.parse_args()

    text = open(a.cmd, encoding="utf-8").read()
    m = re.match(r"@cd /d (\S+)\s*\n(.*)", text, re.S)
    if not m:
        raise SystemExit(f"{a.cmd}: not `@cd /d <dir>` and a command")
    build, line = m.group(1), m.group(2).strip()
    out = os.path.abspath(a.out)
    os.makedirs(out, exist_ok=True)
    libdir = os.path.abspath(a.libs) if a.libs else os.path.join(out, "lib")
    libs = sorted(set(re.findall(r"(?<= )lib\\([^ ]+?\.lib)(?= )", line)))
    env = vs_env()
    env.pop("_LIB_", None)

    fold_seconds = 0.0
    if not a.libs:
        os.makedirs(libdir, exist_ok=True)
        start = time.time()

        def one(name):
            src = os.path.join(build, "lib", name)
            dst = os.path.join(libdir, name)
            if a.options is None:
                shutil.copyfile(src, dst)
                return name, 0, ""
            e = dict(env)
            e["_LIB_"] = lib_env(a.options)
            r = subprocess.run([a.turbonop_lib, "lib", "/nologo", f"/out:{dst}", src], env=e,
                               capture_output=True, text=True, creationflags=BELOW_NORMAL,
                               timeout=1800)
            return name, r.returncode, r.stdout + r.stderr

        with concurrent.futures.ThreadPoolExecutor(a.j) as pool:
            for name, rc, msg in pool.map(one, libs):
                if rc != 0 or "warning" in msg:
                    print(f"pdbsize: {name}: exit {rc}: {msg.strip()}", flush=True)
                if rc != 0:
                    raise SystemExit(1)
        fold_seconds = time.time() - start

    # The link, against the folded libraries, its outputs in <out>.
    line = re.sub(r"(?<= )lib\\", lambda _: libdir + "\\", line)
    for opt in ("out", "pdb", "implib"):
        line = re.sub(rf"/{opt}:(\S+)",
                      lambda m, opt=opt: f"/{opt}:" + os.path.join(out, os.path.basename(m.group(1))),
                      line, flags=re.I)
    if a.drop:
        line = " ".join(w for w in line.split(" ") if not any(w.endswith(d) for d in a.drop))
    if a.lld_link:
        exe, rest = line.split(" ", 1)
        line = f'"{LLD}" {rest}'
    exe_path = os.path.join(out, os.path.basename(re.search(r"/out:(\S+)", line, re.I).group(1)))
    pdb_path = os.path.splitext(exe_path)[0] + ".pdb"
    for p in (exe_path, pdb_path):
        if os.path.exists(p):
            os.remove(p)
    with open(os.path.join(out, "link.cmd"), "w", encoding="utf-8") as f:
        f.write(f"@cd /d {build}\n{line}\n")
    start = time.time()
    r = subprocess.run(line, cwd=build, env=env, shell=True, capture_output=True, text=True,
                       creationflags=BELOW_NORMAL, timeout=3600)
    link_seconds = time.time() - start
    with open(os.path.join(out, "link.log"), "w", encoding="utf-8") as f:
        f.write(r.stdout + r.stderr)
    if r.returncode != 0:
        raise SystemExit(f"pdbsize: link failed ({r.returncode}); see {out}\\link.log")
    sizes = subprocess.run([a.hexcavator, "dump", "pdb", "--sizes", pdb_path], capture_output=True,
                           text=True, timeout=1800).stdout
    with open(os.path.join(out, "sizes.txt"), "w", encoding="utf-8") as f:
        f.write(sizes)
    result = {
        "options": a.options,
        "linker": "lld-link" if a.lld_link else "link",
        "libraries": len(libs),
        "library_bytes": sum(os.path.getsize(os.path.join(libdir, n)) for n in libs),
        "fold_seconds": round(fold_seconds, 1),
        "link_seconds": round(link_seconds, 1),
        "exe_bytes": os.path.getsize(exe_path),
        "pdb_bytes": os.path.getsize(pdb_path),
    }
    with open(os.path.join(out, "result.json"), "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result), flush=True)


if __name__ == "__main__":
    main()
