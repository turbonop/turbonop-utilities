"""--max-members (partial folding to a budget of synthesized members) and
what merging synthesized members of different giver sets would do.

    python run.py <turbonop-lib.exe> [--work DIR] [--keep]

**Partial folds** (this directory's p1.cpp to p5.cpp, whose inline
functions are held by nested sets of members, each calling a function of
its own in i1.cpp to i5.cpp, which have the initializers, and y.cpp in a
second library): for each compiler set (cl /Od, clang-cl /Od; /Gy /Z7),
the ten objects are archived by lib.exe and folded by turbonop-lib with --min-saving=0
--strict at --max-members=auto,min=0 with caps of 0, 10, 20, and 30% (0
to 3 members) and none, at auto (nothing here saves 256 KiB), and with
no budget. Each fold must
pass `turbonop-lib verify` against lib.exe's library. Seven programs (main.cpp
with WHICH=1..7: each of f1 to f5 alone, f4 then fy from the second
library, all five) are linked against each library with link.exe and
lld-link, /OPT:REF and /OPT:NOREF, /VERBOSE: each must print what it prints
against lib.exe's library (the members' initializers, in load order, and
the result), load the same original members in the same order (from
/VERBOSE), and `turbonop-lib compare-images` must find the two images
equivalent.

**Merging** (merge/): a hand-made "merged" synthesized member, an object
holding two giver sets' COMDATs and an anchor that one set's member (a.obj)
refers to, as a merged member's givers would. xk.obj merges S1's f1 with
S2's k (which calls helper, in e.obj, which has an initializer); xm.obj
merges f1 with S3's m (which calls missing_fn, defined nowhere). Each
program is linked against the original library (L0) and the merged ones
(L2: xk, L3: xm), with both linkers under /OPT:REF and /OPT:NOREF, and the
script prints what each link did: whether it linked, what it printed,
which members it loaded, and whether k's code is in the image (the map).

Every wait has a timeout. The work directory (a temporary one unless
--work) is deleted at the end unless --keep or something failed.
"""
import argparse
import os
import re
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
MERGE = os.path.join(HERE, "merge")
VS = r"C:\Program Files\Microsoft Visual Studio\18\Enterprise"
LLVM_BIN = os.environ.get("LLVM_BIN", r"C:\jm\dev\llvm-project\build-release\bin")
TIMEOUT = 600

COMMON = ["/nologo", "/c", "/std:c++17", "/EHsc", "/GS-", "/Brepro", "/Z7", "/Gy"]
SETS = {
    "msvc-od": ("cl", ["/Od", "/Ob0"]),
    "clang-od": ("clang-cl", ["/Od", "-fno-addrsig"]),
}
# (min=0: the fixtures' members are small; the caps of the ten members
# give 0, 1, 2, and 3 synthesized members.)
BUDGETS = ["auto,min=0,cap=0%", "auto,min=0,cap=10%", "auto,min=0,cap=20%",
           "auto,min=0,cap=30%", "auto,min=0,cap=none", "auto", "none"]
PROGRAMS = range(1, 8)


def vcvars():
    bat = os.path.join(VS, r"VC\Auxiliary\Build\vcvars64.bat")
    out = subprocess.run(f'"{bat}" >nul && set', shell=True, capture_output=True, text=True,
                         timeout=TIMEOUT)
    env = {}
    for line in out.stdout.splitlines():
        k, eq, v = line.partition("=")
        if eq:
            env[k] = v
    return env


class Runner:
    def __init__(self, work, env):
        self.work, self.env = work, env
        self.log = os.path.join(work, "log.txt")

    def run(self, args, env=None, cwd=None):
        """Runs a tool with its output in the log (a file, not a pipe:
        link.exe's mspdbsrv keeps any pipe it inherits open)."""
        out = os.path.join(self.work, "last.txt")
        for _ in range(2):
            with open(out, "wb") as f:
                p = subprocess.run(args, cwd=cwd or self.work, env=env or self.env, stdout=f,
                                   stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                   timeout=TIMEOUT)
            if p.returncode != 0xC0000142:  # STATUS_DLL_INIT_FAILED: once more
                break
        text = open(out, "rb").read().decode("utf-8", "replace")
        with open(self.log, "a", encoding="utf-8") as f:
            f.write("> " + " ".join(args) + "\n" + text)
        return p.returncode, text

    def must(self, args, env=None, cwd=None):
        code, text = self.run(args, env, cwd)
        if code != 0:
            raise SystemExit(f"failed ({code}): {' '.join(args)}\n{text}")
        return text


def loaded(text, libs):
    """The members of `libs` (file names, lowercase) a /VERBOSE link
    loaded, in order (turbonop-lib's own left out)."""
    out = []
    for m in re.finditer(r"Loaded (\S+?\.lib)\((\S+?\.obj)\)", text):
        lib = os.path.basename(m.group(1)).lower()
        if lib in libs and not m.group(2).lower().startswith("turbonop-lib"):
            out.append(f"{lib}({m.group(2)})")
    return out


# What compare-images finds between two link.exe links of the same inputs
# (which UDTs' source lines a PDB records changes from link to link; see
# TODO.md's refold notes): not a failure here.
KNOWN = {"link": {"UDTs whose source lines differ"}, "lld-link": set()}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbonop_lib", metavar="turbonop-lib")
    ap.add_argument("--work")
    ap.add_argument("--keep", action="store_true")
    a = ap.parse_args()
    turbonop_lib_exe = os.path.abspath(a.turbonop_lib)
    if not os.path.isfile(turbonop_lib_exe):
        raise SystemExit(f"{turbonop_lib_exe}: not found")
    work = os.path.abspath(a.work or tempfile.mkdtemp(prefix="turbonop-lib-budget-"))
    os.makedirs(work, exist_ok=True)
    env = vcvars()
    path = next(v for k, v in env.items() if k.upper() == "PATH")
    tools = {t: shutil.which(t + ".exe", path=path) for t in ("cl", "lib", "link")}
    tools["clang-cl"] = os.path.join(LLVM_BIN, "clang-cl.exe")
    tools["lld-link"] = os.path.join(LLVM_BIN, "lld-link.exe")
    for t, p in tools.items():
        if not p or not os.path.isfile(p):
            raise SystemExit(f"{t}: not found")
    turbonop_lib = os.path.join(work, "lib.exe")  # the lib personality
    shutil.copyfile(turbonop_lib_exe, turbonop_lib)
    r = Runner(work, env)
    bad = 0
    rows = []

    def link(linker, opt, objs, libs, cwd, out="p"):
        verbose = "/VERBOSE" if linker == "link" else "/verbose"
        return r.run([tools[linker], "/nologo", "/DEBUG", "/INCREMENTAL:NO", f"/OPT:{opt}",
                      verbose, f"/MAP:{out}.map", f"/OUT:{out}.exe", f"/PDB:{out}.pdb",
                      *objs, *libs], cwd=cwd)

    # Partial folds.
    for set_name, (compiler, flags) in SETS.items():
        d = os.path.join(work, set_name)
        os.makedirs(d, exist_ok=True)
        objs = {}
        for m in ["p1", "p2", "p3", "p4", "p5", "i1", "i2", "i3", "i4", "i5", "y"]:
            obj = os.path.join(d, f"{m}.obj")
            r.must([tools[compiler], *COMMON, *flags, os.path.join(HERE, f"{m}.cpp"), f"/Fo{obj}"])
            objs[m] = obj
        for w in PROGRAMS:
            obj = os.path.join(d, f"main{w}.obj")
            r.must([tools[compiler], *COMMON, *flags, f"/DWHICH={w}",
                    os.path.join(HERE, "main.cpp"), f"/Fo{obj}"])
        original = os.path.join(d, "original.lib")
        r.must([tools["lib"], "/nologo", "/Brepro", f"/out:{original}",
                *(objs[f"{x}{k}"] for x in "pi" for k in range(1, 6))])
        second = os.path.join(d, "y.lib")
        r.must([tools["lib"], "/nologo", "/Brepro", f"/out:{second}", objs["y"]])
        for budget in BUDGETS:
            tag = re.sub(r"[^a-z0-9]", "_", budget)
            folded = os.path.join(d, f"fold-{tag}.lib")
            options = "--fold=identical --min-saving=0 --strict --stats"
            if budget != "none":
                options += f" --max-members={budget}"
            text = r.must([turbonop_lib, "/nologo", "/Brepro", f"/out:{folded}",
                           *(objs[f"{x}{k}"] for x in "pi" for k in range(1, 6))],
                          env=dict(env, _LIB_=lib_env(options)))
            synth = re.search(r"(\d+) synthesized", text)
            kept = re.search(r"keeping (\d+) copies", text)
            removed = re.search(r"(\d+) copies removed", text)
            rows.append((set_name, budget, synth.group(1) if synth else "0",
                         removed.group(1) if removed else "0", kept.group(1) if kept else "-",
                         os.path.getsize(original), os.path.getsize(folded)))
            code, vtext = r.run([turbonop_lib_exe, "verify", original, folded])
            if code != 0:
                print(f"{set_name} {budget}: verify FAILED\n{vtext}")
                bad += 1
            for w in PROGRAMS:
                for linker in ("link", "lld-link"):
                    for opt in ("REF", "NOREF"):
                        got = {}
                        for which, library in (("original", original), ("folded", folded)):
                            # Each link in one directory, of the same file names,
                            # so that command lines and module paths are the same.
                            here = os.path.join(d, "link")
                            shutil.rmtree(here, ignore_errors=True)
                            os.makedirs(here)
                            shutil.copyfile(os.path.join(d, f"main{w}.obj"),
                                            os.path.join(here, "main.obj"))
                            shutil.copyfile(library, os.path.join(here, "lib.lib"))
                            shutil.copyfile(second, os.path.join(here, "y.lib"))
                            code, ltext = link(linker, opt, ["main.obj"], ["lib.lib", "y.lib"],
                                               here)
                            if code != 0:
                                print(f"{set_name} {budget} main{w} {linker} /OPT:{opt} "
                                      f"{which}: link FAILED\n{ltext[-2000:]}")
                                bad += 1
                                break
                            stem = os.path.join(d, f"{tag}-{w}-{linker}-{opt}-{which}")
                            for ext in (".exe", ".pdb"):
                                os.replace(os.path.join(here, "p" + ext), stem + ext)
                            p = subprocess.run([stem + ".exe"], capture_output=True, text=True,
                                               timeout=TIMEOUT)
                            got[which] = (p.returncode, p.stdout,
                                          loaded(ltext, {"lib.lib", "y.lib"}), stem)
                        if len(got) < 2:
                            continue
                        o, f = got["original"], got["folded"]
                        what = f"{set_name} {budget} main{w} {linker} /OPT:{opt}"
                        if o[:2] != f[:2]:
                            print(f"{what}: output DIFFERS\n  {o[:2]}\n  {f[:2]}")
                            bad += 1
                        if o[2] != f[2]:
                            print(f"{what}: members loaded DIFFER\n  {o[2]}\n  {f[2]}")
                            bad += 1
                        code, ctext = r.run([turbonop_lib_exe, "compare-images", o[3] + ".exe",
                                             o[3] + ".pdb", f[3] + ".exe", f[3] + ".pdb"])
                        failed = {line.split(":")[1].strip() for line in ctext.splitlines()
                                  if line.startswith("FAILED:")}
                        if code != 0 and (failed - KNOWN[linker] or not failed):
                            print(f"{what}: compare-images FAILED: {sorted(failed)}")
                            bad += 1
        print(f"{set_name}: partial folds done", flush=True)
    print(f"{'set':9} {'budget':7} {'members':>7} {'removed':>7} {'kept':>5} "
          f"{'lib.exe':>8} {'folded':>8}")
    for s, b, n, removed, kept, o, f in rows:
        print(f"{s:9} {b:7} {n:>7} {removed:>7} {kept:>5} {o:8} {f:8}")

    # Merging (approach B), with cl /Od.
    d = os.path.join(work, "merge")
    os.makedirs(d, exist_ok=True)
    compiler, flags = SETS["msvc-od"]

    def cc(src, out, *defs):
        obj = os.path.join(d, out + ".obj")
        r.must([tools[compiler], *COMMON, *flags, *defs, os.path.join(MERGE, src), f"/Fo{obj}"])
        return obj

    o = {m: cc(f"{m}.cpp", m) for m in ["a", "b", "c", "d", "e", "g", "h", "xk", "xm", "y"]}
    o["a_k"] = cc("a.cpp", "a_k", "/DANCHOR=anchor_k")
    o["a_m"] = cc("a.cpp", "a_m", "/DANCHOR=anchor_m")
    mains = {w: cc("main.cpp", f"main{w}", f"/DWHICH={w}") for w in (1, 2)}
    libs = {
        "L0 (original)": ["a", "b", "c", "d", "e", "g", "h"],
        "L2 (f1+k merged)": ["a_k", "b", "c", "d", "e", "g", "h", "xk"],
        "L3 (f1+m merged)": ["a_m", "b", "c", "d", "e", "g", "h", "xm"],
    }
    paths = {}
    for name, members in libs.items():
        p = os.path.join(d, name.split()[0] + ".lib")
        r.must([tools["lib"], "/nologo", "/Brepro", f"/out:{p}", *(o[m] for m in members)])
        paths[name] = p
    ylib = os.path.join(d, "Y.lib")
    r.must([tools["lib"], "/nologo", "/Brepro", f"/out:{ylib}", o["y"]])
    k_name = "?k@@YAHH@Z"
    print("\nMerging two giver sets' COMDATs into one synthesized member:")
    for w, libset in ((1, ["L0 (original)", "L2 (f1+k merged)", "L3 (f1+m merged)"]),
                      (2, ["L0 (original)", "L2 (f1+k merged)"])):
        for linker in ("link", "lld-link"):
            for opt in ("REF", "NOREF"):
                for name in libset:
                    extra = [ylib] if w == 2 else []
                    code, text = link(linker, opt, [mains[w]], [paths[name], *extra], d,
                                      out=f"m{w}")
                    if code != 0:
                        err = re.findall(r"(LNK\d+|undefined symbol)[^\n]*", text)
                        print(f"  main{w} {linker:8} /OPT:{opt:5} {name:17}: link fails "
                              f"({code}): {err[:2]}")
                        continue
                    p = subprocess.run([os.path.join(d, f"m{w}.exe")], capture_output=True,
                                       text=True, timeout=TIMEOUT)
                    mp = open(os.path.join(d, f"m{w}.map"), encoding="utf-8",
                              errors="replace").read()
                    has_k = k_name in mp
                    members = [x.split("(")[1][:-1] for x in
                               loaded(text, {"l0.lib", "l2.lib", "l3.lib", "y.lib"})]
                    print(f"  main{w} {linker:8} /OPT:{opt:5} {name:17}: prints "
                          f"{p.stdout.split()!r}, loads {members}, k in the image: {has_k}")
    print(f"\n{len(rows)} libraries, {bad} failures; log: {r.log}")
    if not a.keep and bad == 0 and not a.work:
        shutil.rmtree(work, ignore_errors=True)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
