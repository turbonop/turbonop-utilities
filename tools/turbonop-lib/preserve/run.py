"""Red-teams `--pull=preserve` with real links: members with initializers
that a program loads only through a name turbonop-lib folds must load (and
their initializers run, in the same order) against turbonop-lib's fold as
against lib.exe's library.

    python run.py <turbonop-lib.exe> [--work DIR] [--keep] [-j N]

The library's members (see rt.h): a_init and c_init have an initializer
and a copy of every shared COMDAT (an inline function of a template, an
inline function's guarded static and its guard variable, a template's
static data members, a class's vftable and inline virtual functions);
b_plain has the copies and no initializer, and calls d_ref's function;
d_ref and e_init_ref refer to Box<int>::get without a copy of their own
(`extern template`), e_init_ref with an initializer; f_vt constructs a V
(its vftable and functions) and nothing else shared. Built with cl 14.52
(/Z7 /Gy /MT /EHsc /std:c++17) at /Od and at /O2.

Layouts: one library, in two orders (so that each initializer member is
first, the definer the index names for every shared name, in one of
them), and two libraries, X (a_init, b_plain, f_vt) and Y (c_init, d_ref,
e_init_ref), both of which define the shared names, linked X Y and Y X.
lib.exe archives each library (/Brepro); turbonop-lib folds each alone with
`--fold=identical --pull=preserve --strict --min-saving=0
--size-guard=off` (--strict: the self-check must pass), and with
--pull=relaxed, for contrast: relaxed is allowed to change what loads, and
a case that it changes is one that tells.

Programs: one calling each member's function, one calling Box<int>::get
through `extern template` alone, one calling everything, and, for each
external COMDAT name that two or more members define (the names folding
moves), one whose only reference to the library is an /INCLUDE of that
name. Each prints the initializers that ran, in order, and what it
computed.

Links: link.exe /OPT:REF, /OPT:NOREF, and /INCREMENTAL (with /DEBUG);
lld-link (LLVM_BIN) /OPT:REF and /OPT:NOREF; all with /VERBOSE. Each
program linked against turbonop-lib's preserve fold must link as it does
against lib.exe's libraries, print the same, and load the same original
members in the same order (tools/turbonop-lib/loads). Prints a summary;
exits with 1 on any failure under preserve.

Every wait has a timeout. The work directory (a temporary one unless
--work) is deleted at the end unless --keep.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor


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
MEMBERS = ["a_init", "b_plain", "c_init", "d_ref", "e_init_ref", "f_vt"]
CONFIGS = {"Od": ["/Od"], "O2": ["/O2"]}
FLAGS = ["/nologo", "/c", "/std:c++17", "/Z7", "/Gy", "/MT", "/EHsc", "/GS-", "/Brepro"]
# The layouts: libraries in archive order, and the order the link names them.
LAYOUTS = {
    "one": [("L", MEMBERS)],
    "one-reversed": [("L", MEMBERS[::-1])],
    "XY": [("X", ["a_init", "b_plain", "f_vt"]), ("Y", ["c_init", "d_ref", "e_init_ref"])],
    "YX": [("Y", ["c_init", "d_ref", "e_init_ref"]), ("X", ["a_init", "b_plain", "f_vt"])],
}
FOLDS = {
    "preserve": "--fold=identical --pull=preserve --strict --min-saving=0 --size-guard=off",
    "relaxed": "--fold=identical --pull=relaxed --strict --min-saving=0 --size-guard=off",
}
LINKS = {
    "link-ref": ("link", ["/DEBUG", "/INCREMENTAL:NO", "/OPT:REF"]),
    "link-noref": ("link", ["/DEBUG", "/INCREMENTAL:NO", "/OPT:NOREF"]),
    "link-incremental": ("link", ["/DEBUG", "/INCREMENTAL"]),
    "lld-ref": ("lld-link", ["/DEBUG", "/INCREMENTAL:NO", "/OPT:REF"]),
    "lld-noref": ("lld-link", ["/DEBUG", "/INCREMENTAL:NO", "/OPT:NOREF"]),
}
MAIN = r"""#include <cstdio>
#include <cstring>
static char record[4096];
static size_t used;
void note(const char* what) {
    size_t n = strlen(what);
    memcpy(record + used, what, n);
    used += n;
    record[used++] = ';';
}
%(declarations)s
int main() {
    int r = 0;
%(calls)s
    printf("%%.*s | %%d\n", (int)used, record, r);
    return 0;
}
"""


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
    found = shutil.which(name, path=env.get("PATH") or env.get("Path"))
    if not found:
        raise SystemExit(f"{name}: not found on PATH")
    return found


def run(args, env, cwd, check=True):
    p = subprocess.run(args, env=env, cwd=cwd, capture_output=True, text=True, errors="replace",
                       timeout=TIMEOUT, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    text = p.stdout + p.stderr
    if check and p.returncode != 0:
        raise SystemExit(f"failed ({p.returncode}): {' '.join(args)}\n{text}")
    return p.returncode, text


def comdat_symbols(path):
    """The external symbols an object defines in COMDAT sections, and those
    it refers to (undefined)."""
    with open(path, "rb") as f:
        data = f.read()
    _, sections, _, symtab, count, opt, _ = struct.unpack_from("<HHIIIHH", data)
    strings = symtab + 18 * count
    characteristics = [struct.unpack_from("<I", data, 20 + opt + 40 * i + 36)[0]
                       for i in range(sections)]
    defined, undefined = set(), set()
    i = 0
    while i < count:
        at = symtab + 18 * i
        raw, _, number, _, storage, aux = struct.unpack_from("<8sIhHBB", data, at)
        if raw[:4] == b"\0\0\0\0":
            offset = struct.unpack_from("<I", raw, 4)[0]
            name = data[strings + offset:data.index(b"\0", strings + offset)]
        else:
            name = raw.rstrip(b"\0")
        if storage == 2:
            if number > 0 and characteristics[number - 1] & 0x1000:
                defined.add(name.decode())
            elif number == 0:
                undefined.add(name.decode())
        i += 1 + aux
    return defined, undefined


def programs(objects):
    """Each program: (name, declarations, calls, /INCLUDE names)."""
    out = [
        ("call-a", "int a_entry();", "r += a_entry();", []),
        ("call-b", "int b_entry();", "r += b_entry();", []),
        ("call-c", "int c_entry();", "r += c_entry();", []),
        ("call-d", "int d_strong();", "r += d_strong();", []),
        ("call-e", "int e_entry();", "r += e_entry();", []),
        ("call-f", "int f_entry();", "r += f_entry();", []),
        ("extern-get", '#include "rt.h"\nextern template struct Box<int>;', "r += Box<int>::get(2);",
         []),
        ("call-all", "int a_entry(); int b_entry(); int c_entry(); int d_strong(); int e_entry(); "
         "int f_entry();", "r += f_entry() + e_entry() + d_strong() + c_entry() + b_entry() + "
         "a_entry();", []),
    ]
    count = {}
    for m in MEMBERS:
        for n in objects[m][0]:
            count[n] = count.get(n, 0) + 1
    shared = sorted(n for n, c in count.items() if c >= 2)
    for k, n in enumerate(shared):
        out.append((f"include-{k}", "", "", [n]))
    return out, shared


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbonop_lib", metavar="turbonop-lib")
    ap.add_argument("--work")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("-j", type=int, default=os.cpu_count())
    a = ap.parse_args()
    turbonop_lib = os.path.abspath(a.turbonop_lib)
    work = os.path.abspath(a.work or tempfile.mkdtemp(prefix="turbonop-lib-preserve-"))
    os.makedirs(work, exist_ok=True)
    env = vcvars()
    exes = {"link": tool("link", env), "lld-link": os.path.join(LLVM_BIN, "lld-link.exe")}
    cl, lib_exe = tool("cl", env), tool("lib", env)
    failures, relaxed_differences, results = [], [], []

    for config, opt in CONFIGS.items():
        d = os.path.join(work, config)
        os.makedirs(d, exist_ok=True)
        run([cl] + FLAGS + opt + [os.path.join(HERE, f"{m}.cpp") for m in MEMBERS], env, d)
        objects = {m: comdat_symbols(os.path.join(d, f"{m}.obj")) for m in MEMBERS}
        for m in ("d_ref", "e_init_ref"):
            get = [n for n in objects[m][1] if n.startswith("?get@?$Box@H@@")]
            print(f"{config} {m}: refers to Box<int>::get without a copy: {bool(get)}")
        progs, shared = programs(objects)
        print(f"{config}: {len(shared)} names two or more members define: {' '.join(shared)}")
        for name, declarations, calls, includes in progs:
            src = os.path.join(d, f"{name}.cpp")
            with open(src, "w", encoding="utf-8") as f:
                f.write(MAIN % {"declarations": declarations, "calls": calls})
                for n in includes:
                    f.write(f'#pragma comment(linker, "/INCLUDE:{n}")\n')
            run([cl] + FLAGS + opt + [f"/I{HERE}", f"/Fo{name}.obj", src], env, d)

        # The libraries: lib.exe's (it writes its command line's objects
        # last first) and turbonop-lib's folds of each.
        variants = ["plain"] + list(FOLDS)
        for layout, libs in LAYOUTS.items():
            for lib, members in libs:
                ld = os.path.join(d, layout)
                for v in variants:
                    os.makedirs(os.path.join(ld, v), exist_ok=True)
                plain = os.path.join(ld, "plain", f"{lib}.lib")
                run([lib_exe, "/nologo", "/Brepro", f"/out:{plain}"]
                    + [os.path.join(d, f"{m}.obj") for m in members[::-1]], env, d)
                for fold, options in FOLDS.items():
                    fenv = dict(env)
                    fenv["_LIB_"] = lib_env(options + " --stats")
                    out = os.path.join(ld, fold, f"{lib}.lib")
                    _, stats = run([turbonop_lib, "lib", "/nologo", "/Brepro", f"/out:{out}", plain],
                                   fenv, d)
                    code, text = run([turbonop_lib, "verify", f"--pull={fold}", plain, out], env, d,
                                     check=False)
                    folded = [l for l in stats.splitlines() if "groups folded" in l]
                    print(f"{config} {layout} {lib} {fold}: "
                          f"{folded[0] if folded else stats.strip()}; verify exit {code}")
                    if code != 0:
                        failures.append(f"{config} {layout} {lib} {fold}: verify\n{text}")

        jobs = []
        for layout, libs in LAYOUTS.items():
            for name, _, _, _ in progs:
                for link in LINKS:
                    jobs.append((layout, libs, name, link))

        def one(job):
            layout, libs, name, link = job
            linker, flags = LINKS[link]
            outs = {}
            for v in variants:
                out = os.path.join(d, layout, v, f"{name}-{link}")
                os.makedirs(out, exist_ok=True)
                verbose = "/VERBOSE" if linker == "link" else "/verbose"
                code, text = run([exes[linker], "/nologo", verbose, "/Brepro"] + flags
                                 + [os.path.join(d, f"{name}.obj")]
                                 + [os.path.join(d, layout, v, f"{lib}.lib") for lib, _ in libs]
                                 + [f"/OUT:{out}\\p.exe", f"/PDB:{out}\\p.pdb"], env, out,
                                 check=False)
                with open(os.path.join(out, "link.log"), "w", encoding="utf-8") as f:
                    f.write(text)
                printed = run([os.path.join(out, "p.exe")], env, out, check=False)[1] \
                    if code == 0 else f"link failed ({code}): {text[-600:]}"
                outs[v] = (out, printed)
            verdicts = {}
            for v in FOLDS:
                same_output = outs[v][1] == outs["plain"][1]
                code, text = run([sys.executable, LOADS, "compare",
                                  os.path.join(outs["plain"][0], "link.log"),
                                  os.path.join(outs[v][0], "link.log")], env, d, check=False)
                verdicts[v] = (same_output, code == 0, text, outs[v][1])
            return job, outs["plain"][1], verdicts

        with ThreadPoolExecutor(a.j) as ex:
            for (layout, _, name, link), printed, verdicts in ex.map(one, jobs):
                what = f"{config} {layout} {name} {link}"
                results.append((what, printed))
                for v, (same_output, same_loads, text, got) in verdicts.items():
                    if same_output and same_loads:
                        continue
                    why = (("prints\n  " + got.strip() + "\nnot\n  " + printed.strip() + "\n")
                           if not same_output else "") + ("" if same_loads else text)
                    if v == "preserve":
                        failures.append(f"{what} preserve: {why}")
                    else:
                        relaxed_differences.append(f"{what} relaxed: {why}")

    initializers = sum(1 for _, p in results if "_init" in p or "e_init_ref" in p)
    print(f"\n{len(results)} links against lib.exe's libraries, {initializers} of which ran a "
          f"member's initializer; each linked against turbonop-lib's preserve and relaxed folds")
    print(f"relaxed: {len(relaxed_differences)} links differ (allowed)")
    for r in relaxed_differences[:12]:
        print("  " + r.replace("\n", "\n    "))
    if not a.keep and not a.work:
        shutil.rmtree(work, ignore_errors=True)
    if failures:
        print(f"preserve: {len(failures)} FAILURES:\n" + "\n".join(failures))
        sys.exit(1)
    print("preserve: every link the same (output, members loaded, and their order)")


if __name__ == "__main__":
    main()
