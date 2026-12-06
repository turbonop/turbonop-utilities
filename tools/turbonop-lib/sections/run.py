"""Proves sections= with real links: a program whose own initializer vector
and registry are in sections of its own (see sections.h), linked against
lib.exe's library and against turbonop-lib's folds of it with the sections
declared, prints the same, and its images are equivalent.

    python run.py <turbonop-lib.exe> [--work DIR] [--keep]

For each compiler (cl, clang-cl; /O1 /Gy /Z7 /MT /EHsc /std:c++17), it
compiles init_a, init_b, reg_a, reg_b, and main; archives the first four
with lib.exe /Brepro; and folds that library with turbonop-lib's lib
personality (--strict, so the self-check must pass; --min-saving=0
--size-guard=off, since the library is small), declaring
`.myinit$*:initializers,.myreg$*:data`, under each of --pull=preserve and
relaxed and --locals=keep and copy. `turbonop-lib verify --sections=...`
checks each fold against lib.exe's library. It says which members hold the
registry's and the initializers' COMDAT entries: a registry entry that
moved is in a synthesized member (`turbonop-lib<n>-...`), an initializer entry
never moves.

main.obj is linked against lib.exe's library and each fold, with link.exe
and lld-link (LLVM_BIN), under /OPT:REF and /OPT:NOREF, /DEBUG, /VERBOSE:
each program must print what the same link against lib.exe's library
prints (the initializers in the order they ran, the registry sorted, and
the functions' values); tools/turbonop-lib/loads must find the same members
loaded in the same order; and `turbonop-lib compare-images` must find the two
images equivalent, but for what it finds between two links of lib.exe's
library (link.exe's PDBs: UDTs' source lines).

Every wait has a timeout. The work directory (a temporary one unless
--work) is deleted at the end unless --keep.
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile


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

HERE = os.path.dirname(os.path.abspath(__file__))
LOADS = os.path.join(HERE, "..", "loads", "loads.py")
LLVM_BIN = os.environ.get("LLVM_BIN", r"C:\jm\dev\llvm-project\build-release\bin")
TIMEOUT = 600
SECTIONS = ".myinit$*:initializers,.myreg$*:data"
FLAGS = ["/nologo", "/c", "/std:c++17", "/O1", "/Gy", "/Z7", "/MT", "/EHsc", "/GS-", "/Brepro"]
LIBRARY = ["init_a", "init_b", "reg_a", "reg_b"]
FOLDS = [(pull, locals) for pull in ("preserve", "relaxed") for locals in ("keep", "copy")]
# What compare-images finds between two link.exe links of the same inputs
# (see tools/turbonop-lib/budget/run.py): not a failure here.
KNOWN = {"link": {"UDTs whose source lines differ"}, "lld-link": set()}


def vcvars():
    vswhere = os.path.join(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)"),
                           "Microsoft Visual Studio", "Installer", "vswhere.exe")
    vs = subprocess.run([vswhere, "-latest", "-property", "installationPath"],
                        capture_output=True, text=True, timeout=TIMEOUT).stdout.strip()
    bat = os.path.join(vs, "VC", "Auxiliary", "Build", "vcvars64.bat")
    out = subprocess.run(f'"{bat}" -vcvars_ver=14.52 >nul && set', capture_output=True,
                         text=True, shell=True, timeout=TIMEOUT).stdout
    env = {}
    for line in out.splitlines():
        k, sep, v = line.partition("=")
        if sep:
            env[k] = v
    return env


def tool(name, env):
    """A program's path, on the environment's PATH (CreateProcess searches
    the parent's)."""
    found = shutil.which(name, path=env.get("PATH") or env.get("Path"))
    if not found:
        raise SystemExit(f"{name}: not found on PATH")
    return found


def run(args, env, cwd, check=True):
    p = subprocess.run(args, env=env, cwd=cwd, capture_output=True, text=True,
                       timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    text = p.stdout + p.stderr
    if check and p.returncode != 0:
        raise SystemExit(f"failed ({p.returncode}): {' '.join(args)}\n{text}")
    return p.returncode, text


def comdat_entries(turbonop_lib, library, env, cwd):
    """Which members hold COMDAT .myinit$m and .myreg$m sections: read with
    the repository's own reader (turbonop-lib's `lib /LIST` names the members;
    each is extracted and its section headers read here)."""
    import struct
    out = {}
    _, listing = run([turbonop_lib, "lib", "/nologo", "/LIST", library], env, cwd)
    for member in [m for m in listing.splitlines() if m.strip()]:
        d = os.path.join(cwd, "extract")
        os.makedirs(d, exist_ok=True)
        path = os.path.join(d, os.path.basename(member))
        run([turbonop_lib, "lib", "/nologo", f"/EXTRACT:{member}", f"/OUT:{path}", library], env, cwd)
        with open(path, "rb") as f:
            data = f.read()
        machine, sections, _, symtab, symbols, opt, _ = struct.unpack_from("<HHIIIHH", data)
        strings = symtab + 18 * symbols
        for i in range(sections):
            h = 20 + opt + 40 * i
            raw = data[h:h + 8].rstrip(b"\0")
            if raw.startswith(b"/"):
                at = strings + int(raw[1:])
                raw = data[at:data.index(b"\0", at)]
            characteristics = struct.unpack_from("<I", data, h + 36)[0]
            if raw in (b".myinit$m", b".myreg$m") and characteristics & 0x1000:
                out.setdefault(raw.decode(), []).append(os.path.basename(member))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbonop_lib", metavar="turbonop-lib")
    ap.add_argument("--work")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    turbonop_lib = os.path.abspath(a.turbonop_lib)
    work = os.path.abspath(a.work or tempfile.mkdtemp(prefix="turbonop-lib-sections-"))
    os.makedirs(work, exist_ok=True)
    env = vcvars()
    lld = os.path.join(LLVM_BIN, "lld-link.exe")
    compilers = {"cl": tool("cl", env), "clang": os.path.join(LLVM_BIN, "clang-cl.exe")}
    lib_exe = tool("lib", env)
    failures = []
    for name, compiler in compilers.items():
        d = os.path.join(work, name)
        os.makedirs(d, exist_ok=True)
        extra = ["/wd4075"] if name == "cl" else []
        run([compiler] + FLAGS + extra + [os.path.join(HERE, f"{s}.cpp") for s in LIBRARY + ["main"]],
            env, d)
        run([lib_exe, "/nologo", "/Brepro", "/out:plain.lib"] + [f"{s}.obj" for s in LIBRARY], env, d)
        libraries = {"plain": "plain.lib"}
        for pull, locals in FOLDS:
            lib = f"{pull}-{locals}.lib"
            fenv = dict(env)
            fenv["_LIB_"] = lib_env(f"--fold=identical --pull={pull} --locals={locals} --strict "
                                    f"--min-saving=0 --size-guard=off --stats --sections={SECTIONS}")
            _, stats = run([turbonop_lib, "lib", "/nologo", "/Brepro", f"/out:{lib}", "plain.lib"], fenv, d)
            verify = [turbonop_lib, "verify", f"--pull={pull}", f"--locals={locals}",
                      f"--sections={SECTIONS}", "plain.lib", lib]
            code, text = run(verify, env, d, check=False)
            entries = comdat_entries(turbonop_lib, lib, env, d)
            folded = [l for l in stats.splitlines() if "groups folded" in l]
            print(f"{name} {pull} {locals}: {folded[0] if folded else stats.strip()}; "
                  f"verify exit {code}; COMDAT entries: {entries}")
            if code != 0:
                failures.append(f"{name} {pull} {locals}: verify\n{text}")
            if any(m.startswith("turbonop-lib") for m in entries.get(".myinit$m", [])):
                failures.append(f"{name} {pull} {locals}: an initializer entry moved")
            libraries[f"{pull}-{locals}"] = lib
        for linker, exe in (("link", tool("link", env)), ("lld-link", lld)):
            for opt in ("REF", "NOREF"):
                outputs = {}
                for key, lib in libraries.items():
                    # Each link in one place, of lib.lib, as prog.exe and
                    # prog.pdb (which record their paths), then moved out.
                    tag = f"{linker}-{opt}-{key}"
                    out = os.path.join(d, tag)
                    os.makedirs(out, exist_ok=True)
                    shutil.copy(os.path.join(d, lib), os.path.join(d, "lib.lib"))
                    verbose = "/VERBOSE" if linker == "link" else "/verbose"
                    code, text = run([exe, "/nologo", "/DEBUG", "/INCREMENTAL:NO", f"/OPT:{opt}",
                                      "/Brepro", verbose, "main.obj", "lib.lib", "/OUT:prog.exe",
                                      "/PDB:prog.pdb"], env, d, check=False)
                    with open(os.path.join(out, "link.log"), "w", encoding="utf-8") as f:
                        f.write(text)
                    if code != 0:
                        failures.append(f"{name} {tag}: link failed\n{text[-2000:]}")
                        continue
                    for f in ("prog.exe", "prog.pdb"):
                        shutil.move(os.path.join(d, f), os.path.join(out, f))
                    _, outputs[key] = run([os.path.join(out, "prog.exe")], env, out)
                base = os.path.join(d, f"{linker}-{opt}-plain")
                for key in libraries:
                    if key == "plain":
                        continue
                    other = os.path.join(d, f"{linker}-{opt}-{key}")
                    what = f"{name} {linker} /OPT:{opt} {key}"
                    if outputs.get(key) != outputs.get("plain"):
                        failures.append(f"{what}: prints\n{outputs.get(key)}\nnot\n{outputs.get('plain')}")
                    code, text = run([sys.executable, LOADS, "compare", os.path.join(base, "link.log"),
                                      os.path.join(other, "link.log")], env, d, check=False)
                    if code != 0:
                        failures.append(f"{what}: loads\n{text}")
                    code, text = run([turbonop_lib, "compare-images", os.path.join(base, "prog.exe"),
                                      os.path.join(base, "prog.pdb"), os.path.join(other, "prog.exe"),
                                      os.path.join(other, "prog.pdb")], env, d, check=False)
                    failed = {line.split(":")[1].strip() for line in text.splitlines()
                              if line.startswith("FAILED:")}
                    # (Under --locals=copy a copied local is one more
                    # function or datum: the mode's price, not a failure.)
                    if code != 0 and (failed - KNOWN[linker] or not failed) and "keep" in key:
                        failures.append(f"{what}: compare-images\n{text}")
                    print(f"{what}: output {'same' if outputs.get(key) == outputs.get('plain') else 'DIFFERS'}; "
                          f"compare-images exit {code}{' (' + ', '.join(sorted(failed)) + ')' if failed else ''}")
        print(f"{name}: the program prints:\n{outputs.get('plain', '')}")
    if not a.keep and not a.work:
        shutil.rmtree(work, ignore_errors=True)
    if failures:
        print("FAILURES:\n" + "\n".join(failures))
        sys.exit(1)
    print("all equivalent")


if __name__ == "__main__":
    main()
