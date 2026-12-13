# SPDX-License-Identifier: Apache-2.0
"""Builds turbonop-shuffle's test programs, shuffles them, and checks them.

    python tools/shuffle/run.py --work <dir> [--seeds 1,2,3] [--arch x64,arm64]

Each program (eh.cpp, seh.c here) is compiled with cl.exe at /O2 (with /Zi)
and /Od (with /Z7), eh.cpp with FH4 (the default) and FH3 (/d2FH4-), and,
with LLVM_BIN set to a directory with clang-cl.exe, with clang-cl too
(x64). Each build is linked with link.exe and with turbonop-link
(target/release/turbonop-link.exe, which this builds), and then, for each
seed, through `turbonop-shuffle link` with its objects shuffled. For each:

- seed 0 must link to the same image as the original (turbonop-link's,
  byte for byte; link.exe's too, with /Brepro);
- an x64 program must print what the original prints (ARM64 programs
  aren't run: this checks them statically);
- `turbonop-shuffle check` must find every moved instruction unwinding
  as the original's does, and with its line and inline frames.

Visual Studio is found by vswhere. Everything is written under --work;
nothing in the repository changes. Prints a table, and exits 1 if
anything failed.
"""

import argparse
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))


def vs_environment(target):
    """The environment vcvarsall.bat sets for `target` (amd64, amd64_arm64)."""
    vswhere = os.path.join(
        os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
        r"Microsoft Visual Studio\Installer\vswhere.exe",
    )
    vs = subprocess.check_output(
        [vswhere, "-latest", "-property", "installationPath"], text=True
    ).strip()
    vcvars = os.path.join(vs, r"VC\Auxiliary\Build\vcvarsall.bat")
    env = dict(os.environ)
    env["PATH"] = os.path.dirname(vswhere) + os.pathsep + env.get("PATH", "")
    out = subprocess.check_output(
        f'cmd /s /c ""{vcvars}" {target} >nul && set"', text=True, shell=True, env=env
    )
    env = {}
    for line in out.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            env[k] = v
    return env


def run(command, env, cwd, capture=False):
    # (Found on the environment's PATH, not this process's.)
    found = shutil.which(command[0], path=env.get("PATH") or env.get("Path"))
    command = [found or command[0], *command[1:]]
    r = subprocess.run(command, env=env, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0 and not capture:
        raise RuntimeError(f"{' '.join(command)}\n{r.stdout}\n{r.stderr}")
    return r


def builds(arch, llvm_bin):
    """(name, compiler, source, flags) of each build."""
    out = []
    for source in ["eh.cpp", "seh.c"]:
        stem = os.path.splitext(source)[0]
        ehs = [("fh4", []), ("fh3", ["/d2FH4-"])] if source == "eh.cpp" else [("", [])]
        for opt, debug in [("O2", "/Zi"), ("Od", "/Z7")]:
            for eh, eh_flags in ehs:
                name = "-".join(x for x in [stem, "cl", opt, eh] if x)
                flags = [f"/{opt}", debug, "/EHsc", "/GS-"] + eh_flags
                out.append((name, "cl.exe", source, flags))
            if llvm_bin and arch == "x64":
                name = "-".join([stem, "clang", opt])
                clang = os.path.join(llvm_bin, "clang-cl.exe")
                out.append((name, clang, source, [f"/{opt}", "/Z7", "/EHsc", "/GS-"]))
    return out


def rust_link_arguments(d, opt, env):
    """panic.rs compiled by rustc (at -C opt-level=`opt`) in `d`: its link
    arguments, as rustc gives them (the objects kept), with /Brepro."""
    import re
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    r = run(["rustc", f"-Copt-level={opt}", "-Cdebuginfo=2", "-Csave-temps",
             "-Ccodegen-units=4", "--print", "link-args", os.path.join(HERE, "panic.rs"),
             "-o", "rustc.exe"], env, d)
    line = next(l for l in r.stdout.splitlines() if l.startswith('"'))
    words = [re.sub(r"\\(.)", r"\1", w) for w in re.findall(r'"((?:[^"\\]|\\.)*)"', line)]
    # (Without folding: a shuffle changes which functions are identical,
    # and so which copy of one the image has.)
    words = ["/OPT:REF" if w.upper() == "/OPT:REF,ICF" else w for w in words[1:]]
    return [w for w in words if not w.upper().startswith("/OUT:")] + ["/OPT:NOICF", "/Brepro"]


def links(arch, name, d, link_args, shuffle_options, env, shuffle, turbonop_link, seeds):
    """Links `link_args` with each linker, as they are and with their
    inputs shuffled for each seed, and checks each. Whether any failed."""
    failed = False
    for linker_name, linker in [("link.exe", "link.exe"), ("turbonop-link", turbonop_link)]:
        tag = "link" if linker_name == "link.exe" else "tlink"
        os.makedirs(os.path.join(d, f"{tag}-original"), exist_ok=True)
        original = os.path.join(d, f"{tag}-original", "prog.exe")
        run([linker, *link_args, f"/OUT:{original}"], env, d)
        expected = None
        if arch == "x64":
            expected = run([original], env, d).stdout
        for seed in [0] + seeds:
            out_dir = os.path.join(d, f"{tag}-seed{seed}", "objects")
            os.makedirs(os.path.join(d, f"{tag}-seed{seed}"), exist_ok=True)
            image = os.path.join(d, f"{tag}-seed{seed}", "prog.exe")
            moves = os.path.join(d, f"{tag}-seed{seed}.moves")
            r = run([shuffle, "link", *shuffle_options, "--seed", str(seed), "--out", out_dir,
                     "--moves", moves, "--", linker, *link_args, f"/OUT:{image}"],
                    env, d, capture=True)
            summary = [l for l in r.stderr.splitlines() if l.startswith("turbonop-shuffle:")]
            kept = [l.strip() for l in r.stderr.splitlines() if l.startswith("  kept")]
            status = []
            if r.returncode != 0:
                status.append("link failed: " + r.stdout[-300:] + r.stderr[-300:])
            elif seed == 0:
                same = open(original, "rb").read() == open(image, "rb").read()
                status.append("identical" if same else "DIFFERS")
            else:
                if expected is not None:
                    got = run([image], env, d, capture=True)
                    status.append("same output" if got.stdout == expected and got.returncode == 0
                                  else f"OUTPUT DIFFERS (exit {got.returncode})")
                c = run([shuffle, "check", original, image, moves], env, d, capture=True)
                status.append(c.stdout.splitlines()[0] if c.stdout else c.stderr)
                if c.returncode != 0:
                    status.append("CHECK FAILED")
                    for l in c.stdout.splitlines()[1:6]:
                        status.append(l)
            line = f"{arch:6} {name:22} {linker_name:14} seed {seed}: " + "; ".join(status)
            if summary:
                line += "\n        " + summary[0].split(": ", 1)[1]
            for k in kept:
                line += "\n        " + k
            print(line, flush=True)
            if any(s.isupper() or "failed" in s for s in status if s):
                failed = True
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", required=True)
    parser.add_argument("--seeds", default="1,2,3")
    parser.add_argument("--arch", default="x64,arm64")
    parser.add_argument("--rust", action="store_true",
                        help="also panic.rs, built by rustc, with std's libraries shuffled (x64)")
    parser.add_argument("--only", help="only the programs whose names start so")
    parser.add_argument("--no-build", action="store_true", help="use the tools as built")
    args = parser.parse_args()
    seeds = [int(s) for s in args.seeds.split(",")]
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    if not args.no_build:
        subprocess.check_call(
            ["cargo", "build", "--release", "-p", "turbonop-shuffle", "-p", "turbonop-link"],
            cwd=ROOT,
        )
    shuffle = os.path.join(ROOT, "target", "release", "turbonop-shuffle.exe")
    turbonop_link = os.path.join(ROOT, "target", "release", "turbonop-link.exe")
    llvm_bin = os.environ.get("LLVM_BIN")
    failed = False
    for arch in args.arch.split(","):
        env = vs_environment({"x64": "amd64", "arm64": "amd64_arm64"}[arch])
        for name, compiler, source, flags in builds(arch, llvm_bin):
            if args.only and not name.startswith(args.only):
                continue
            d = os.path.join(work, arch, name)
            os.makedirs(d, exist_ok=True)
            obj = os.path.join(d, os.path.splitext(source)[0] + ".obj")
            run(
                [compiler, "/nologo", "/c", "/Brepro", *flags, f"/Fd{d}\\vc.pdb",
                 f"/Fo{obj}", os.path.join(HERE, source)],
                env, d,
            )
            link_args = ["/nologo", "/DEBUG", "/INCREMENTAL:NO", "/Brepro", "/OPT:REF",
                         "/OPT:NOICF", "/PDBALTPATH:prog.pdb", obj]
            failed |= links(arch, name, d, link_args, [], env, shuffle, turbonop_link, seeds)
        if arch == "x64" and args.rust:
            for opt in ["2", "0"]:
                name = f"panic-rust-O{opt}"
                if args.only and not name.startswith(args.only):
                    continue
                d = os.path.join(work, arch, name)
                link_args = rust_link_arguments(d, opt, env)
                failed |= links(arch, name, d, link_args, ["--libraries"], env, shuffle,
                                turbonop_link, seeds)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
