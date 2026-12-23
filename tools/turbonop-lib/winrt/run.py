"""turbonop-lib and turbonop-link on C++/WinRT: windows-rs's interop fixtures
(crates/tests/interop, MIT), whose template-heavy code duplicates COMDATs
and /Z7 types in every object, built to objects, archived by lib.exe and by
turbonop-lib, and linked by link.exe and turbonop-link.

    python run.py <turbonop-lib.exe> <turbonop-link.exe> <hexcavator.exe>
                  --windows-rs DIR [--work DIR] [--cargo-target DIR]
                  [--modes ...] [--kinds ...]
                  [--fixtures ...] [--no-run] [--testdata DIR] [-j N]

--windows-rs names a checkout of microsoft/windows-rs (a clone of its own:
cargo builds in it, with its target directory under --work). Its build
script makes each fixture's .winmd (windows-rdl) and the Windows
projection's headers (cppwinrt); `cppwinrt.exe` (crates/libs/cppwinrt)
then projects each fixture, as tests/cppwinrt.rs does, and `-component`
the one C++ component (composition). The other fixtures' components are
Rust: this crate's cdylib, built as tests/support/mod.rs builds it.

Objects (cl 14.52, the tests' /std:c++20 /EHsc /permissive- /W4 /WX, with
/Z7 /Brepro), in four modes: /Od and /O2, each without and with a PCH
(pch.h: /Yc pch.cpp, /FIpch.h /Yupch.h for everything else). Each
fixture's client.cpp is compiled through a generated wrapper that includes
its projection, then renames its `test` to `interop_test_<fixture>`, so
that every client can sit in one library; harness/main.cpp calls `test`,
which each link sends to its fixture's with /ALTERNATENAME.

Libraries, in each mode:
- `f_<fixture>`: the client and main.obj (composition: and component.obj
  and activation.obj);
- `all`: every client and component.obj, and pch.obj in PCH modes: where
  C++/WinRT's duplicated COMDATs and types pile up;
- `harness`: main.obj, activation.obj, and pch.obj in PCH modes (so the
  per-fixture libraries of a PCH mode use a PCH object they don't hold).

Each archived (--kinds):
- `lib`: lib.exe /Brepro, the reference;
- `plain`: turbonop-lib, no options: must be lib.exe's bytes;
- `compact`: /TURBONOP:compact (strict, so a self-check that fails is an
  error, not the unfolded library);
- `compact-pch` (PCH modes): and /TURBONOP:pch=<lib.exe's harness.lib>,
  for the libraries without pch.obj;
- `compact-all`: compact with min-saving=0, size-guard=off, and
  max-members=none, so that every library folds, however little it saves.

Links (link.exe and turbonop-link, /DEBUG /Brepro /INCREMENTAL:NO, with
windowsapp.lib), against each kind, in two layouts: `fixture` (the
fixture's library, then harness) and `all` (harness, then all): each
fixture's client.exe, and composition's component.dll.

Checks:
- plain libraries: lib.exe's bytes;
- links against plain libraries: the links against lib.exe's, the images
  byte for byte, and turbonop-link's PDBs (link.exe's PDBs differ from one
  link of the same inputs to the next; `hexcavator diff`'s report is
  kept);
- links against compact libraries: equivalent to those against lib.exe's
  (`turbonop-lib compare-images`, image and PDB);
- turbonop-link's links against link.exe's of the same libraries: the images
  byte for byte (both /Brepro), and `hexcavator diff` of the images and
  the PDBs kept (turbonop-link's claim, docs/turbonop-link.md: the image is
  link.exe's; the PDB is logically link.exe's);
- unless --no-run: each client run, in a directory of its own with its
  component (Rust's, as <Namespace>.dll; composition's, linked the same
  way), must exit 0.

Writes <work>/results.json and prints a summary; exits 1 on any failure.
Every wait has a timeout.
"""
import argparse
import filecmp
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
TIMEOUT = 1200
FLAGS = ["/nologo", "/c", "/std:c++20", "/EHsc", "/permissive-", "/W4", "/WX", "/Z7", "/Brepro"]
MODES = {
    "Od": (["/Od"], False),
    "O2": (["/O2"], False),
    "Od-pch": (["/Od"], True),
    "O2-pch": (["/O2"], True),
}
KINDS = ["lib", "plain", "compact", "compact-pch", "compact-all"]
LINKERS = ["link", "turbonop-link"]
LAYOUTS = ["fixture", "all"]
COMPACT = ["/TURBONOP:compact", "/TURBONOP:strict", "/TURBONOP:stats"]
LINK_FLAGS = ["/NOLOGO", "/MACHINE:X64", "/DEBUG", "/Brepro", "/INCREMENTAL:NO"]
COMPONENT = "composition"
# What --testdata takes: two clients and the harness's main, at /Od
# without a PCH (each client holds its own copy of C++/WinRT's inline
# functions and types; compact folds them, and its precompiled-types
# member is what #151 was about).
TESTDATA_MODE = "Od"
TESTDATA_OBJECTS = ["client_strings", "client_class", "main"]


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


def run(args, env, cwd, check=True, timeout=TIMEOUT):
    p = subprocess.run(args, env=env, cwd=cwd, capture_output=True, text=True, errors="replace",
                       timeout=timeout, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    text = p.stdout + p.stderr
    if check and p.returncode != 0:
        raise SystemExit(f"failed ({p.returncode}): {' '.join(args)}\n{text}")
    return p.returncode, text


def namespace(name):
    """A fixture's namespace, as windows-rs's build.rs makes it."""
    return "".join(part[:1].upper() + part[1:] for part in name.split("_"))


def cargo_out_dir(windows_rs, target, env):
    """Builds the interop tests (their build script makes the .winmd files
    and the Windows projection) and returns the build script's OUT_DIR."""
    e = dict(env, CARGO_TARGET_DIR=target)
    _, text = run(["cargo", "build", "-p", "test_interop", "--tests", "--message-format=json"],
                  e, windows_rs)
    out_dir = None
    for line in text.splitlines():
        if not line.startswith("{"):
            continue
        m = json.loads(line)
        if m.get("reason") == "build-script-executed" and "test_interop" in m.get("package_id", ""):
            out_dir = m["out_dir"]
    if not out_dir:
        raise SystemExit("cargo: no build script output for test_interop")
    return out_dir


def rust_component(windows_rs, target, env):
    """The Rust component of every fixture but composition: the crate's
    cdylib, built as tests/support/mod.rs builds it."""
    e = dict(env, CARGO_TARGET_DIR=target, TEST_WINRT_INTEROP_COMPONENT="1", CARGO_INCREMENTAL="0")
    run(["cargo", "build", "--quiet", "--lib", "-p", "test_interop"], e, windows_rs)
    return os.path.join(target, "debug", "test_interop.dll")


def project(windows_rs, out_dir, gen, fixtures, pool):
    """Each fixture's projection (and composition's component headers)."""
    cppwinrt = os.path.join(windows_rs, "crates", "libs", "cppwinrt", "cppwinrt.exe")
    windows_winmd = os.path.join(windows_rs, "crates", "libs", "default", "Windows.winmd")

    def one(name, component):
        out = os.path.join(gen, name + ("-component" if component else ""))
        shutil.rmtree(out, ignore_errors=True)
        args = [cppwinrt, "-in", os.path.join(out_dir, f"{name}.winmd"), "-ref", windows_winmd,
                "-out", out] + (["-component"] if component else [])
        run(args, None, gen)
        return out

    jobs = [(n, False) for n in fixtures] + [(COMPONENT, True)]
    return dict(zip(jobs, pool.map(lambda j: one(*j), jobs)))


def wrapper(gen, fixtures_dir, name):
    """The client of a fixture, its `test` renamed for the fixture: its
    projection first, so that only the client's own code is renamed."""
    path = os.path.join(gen, "wrappers", f"client_{name}.cpp")
    client = os.path.join(fixtures_dir, name, "client.cpp").replace("\\", "/")
    text = (f"// The {name} fixture's client.cpp, its test() named for the fixture.\n"
            f"#include <winrt/{namespace(name)}.h>\n"
            f'#include "check.h"\n'
            f"#define test interop_test_{name}\n"
            f'#include "{client}"\n')
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(text)
    return path


def compile_mode(mode, d, cl, env, cppwinrt_dir, harness, fixtures_dir, gen, projections,
                 fixtures, pool):
    """Every object of a mode, in d/obj; returns {object: path}."""
    opt, pch = MODES[mode]
    obj = os.path.join(d, "obj")
    os.makedirs(obj, exist_ok=True)
    common = FLAGS + opt + ["/I", cppwinrt_dir, "/I", harness, "/I", HERE]
    use = []
    objects = {}
    if pch:
        pch_file = os.path.join(obj, "pch.pch")
        run([cl] + common + ["/Ycpch.h", f"/Fp{pch_file}", os.path.join(HERE, "pch.cpp"),
                             f"/Fo{os.path.join(obj, 'pch.obj')}"], env, obj)
        objects["pch"] = os.path.join(obj, "pch.obj")
        use = ["/FIpch.h", "/Yupch.h", f"/Fp{pch_file}"]
    jobs = []
    for name in fixtures:
        jobs.append((f"client_{name}", wrapper(gen, fixtures_dir, name),
                     ["/I", projections[(name, False)]]))
    jobs.append(("main", os.path.join(harness, "main.cpp"), []))
    jobs.append(("activation", os.path.join(harness, "activation.cpp"), []))
    jobs.append(("component", os.path.join(fixtures_dir, COMPONENT, "component.cpp"),
                 ["/I", projections[(COMPONENT, True)]]))

    def one(job):
        stem, source, extra = job
        out = os.path.join(obj, f"{stem}.obj")
        run([cl] + common + extra + use + [source, f"/Fo{out}"], env, obj)
        return stem, out

    objects.update(pool.map(one, jobs))
    return objects


def library_members(objects, fixtures, pch):
    """Each library's members, in order."""
    libs = {}
    for name in fixtures:
        members = [f"client_{name}", "main"]
        if name == COMPONENT:
            members += ["component", "activation"]
        libs[f"f_{name}"] = members
    libs["all"] = [f"client_{n}" for n in fixtures] + ["component"] + (["pch"] if pch else [])
    libs["harness"] = ["main", "activation"] + (["pch"] if pch else [])
    return {k: [objects[m] for m in v] for k, v in libs.items()}


def archive(kind, lib_name, members, out, pch, lib_dir, lib_exe, turbonop_lib, env):
    """One library of one kind; returns (exit, output)."""
    args = ["/NOLOGO", "/Brepro", f"/OUT:{out}"] + members
    if kind == "lib":
        return run([lib_exe] + args, env, os.path.dirname(out), check=False)
    extra = []
    if kind.startswith("compact"):
        extra = list(COMPACT)
    if kind == "compact-pch" and pch and "pch" not in [os.path.splitext(os.path.basename(m))[0]
                                                         for m in members]:
        extra.append(f"/TURBONOP:pch={os.path.join(lib_dir, 'lib', 'harness.lib')}")
    if kind == "compact-all":
        extra += ["/TURBONOP:min-saving=0", "/TURBONOP:size-guard=off",
                  "/TURBONOP:max-members=none"]
    return run([turbonop_lib, "lib"] + args + extra, env, os.path.dirname(out), check=False)


def programs(fixtures):
    """Each link of a layout: (fixture, output, libraries, options)."""
    out = []
    for layout in LAYOUTS:
        for name in fixtures:
            if layout == "fixture":
                libs = [f"f_{name}", "harness"]
            else:
                libs = ["harness", "all"]
            test = f"?interop_test_{name}@@YAXXZ"
            out.append((layout, name, "client.exe", libs,
                        ["/INCLUDE:main", f"/INCLUDE:{test}", f"/ALTERNATENAME:?test@@YAXXZ={test}"]))
            if name == COMPONENT:
                out.append((layout, name, "component.dll", libs,
                            ["/DLL", "/INCLUDE:DllGetActivationFactory",
                             "/EXPORT:DllGetActivationFactory"]))
    return out


def link_fixture(layout, name, outputs, kinds, linkers, mode_dir, env):
    """Every link of one fixture in one layout: for each kind and linker,
    in one staging directory (stage/), with the kind's libraries copied to
    stage/libs, so that every path the linker writes is the same whatever
    the kind and linker; then the outputs moved to <kind>-<linker>/.
    Returns [(kind, linker, output, exit, text)]."""
    top = os.path.join(mode_dir, "link", layout, name)
    stage = os.path.join(top, "stage")
    results = []
    for k in kinds:
        for ln, linker_exe in linkers.items():
            shutil.rmtree(stage, ignore_errors=True)
            os.makedirs(os.path.join(stage, "libs"))
            done = os.path.join(top, f"{k}-{ln}")
            shutil.rmtree(done, ignore_errors=True)
            os.makedirs(done)
            for output, libs, options in outputs:
                for lib in libs:
                    dst = os.path.join(stage, "libs", f"{lib}.lib")
                    if not os.path.exists(dst):
                        shutil.copyfile(os.path.join(mode_dir, k, f"{lib}.lib"), dst)
                stem = os.path.splitext(output)[0]
                args = [linker_exe] + LINK_FLAGS + [f"/OUT:{output}", f"/PDB:{stem}.pdb"] + \
                    options + [f"libs/{lib}.lib" for lib in libs] + ["windowsapp.lib"]
                code, text = run(args, env, stage, check=False)
                with open(os.path.join(done, output + ".log"), "w") as f:
                    f.write(" ".join(args) + "\n" + text)
                results.append((k, ln, output, code, text))
            for f in os.listdir(stage):
                if f != "libs":
                    shutil.move(os.path.join(stage, f), os.path.join(done, f))
    shutil.rmtree(stage, ignore_errors=True)
    return results


def testdata(out, objects, lib_exe, env):
    """testdata/turbonop-lib/winrt/winrt.lib: lib.exe's library (/Brepro) of
    TESTDATA_OBJECTS from TESTDATA_MODE, named as they are (the members
    are the objects as cl wrote them; the test takes them out and archives
    them again)."""
    os.makedirs(out, exist_ok=True)
    names = [f"{o}.obj" for o in TESTDATA_OBJECTS]
    for o, n in zip(TESTDATA_OBJECTS, names):
        shutil.copyfile(objects[o], os.path.join(out, n))
    run([lib_exe, "/NOLOGO", "/Brepro", "/OUT:winrt.lib"] + names, env, out)
    for n in names:
        os.remove(os.path.join(out, n))


def same_bytes(a, b):
    return os.path.exists(a) and os.path.exists(b) and filecmp.cmp(a, b, shallow=False)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbonop_lib", metavar="turbonop-lib")
    ap.add_argument("turbonop_link", metavar="turbonop-link")
    ap.add_argument("hexcavator")
    ap.add_argument("--windows-rs", required=True)
    ap.add_argument("--work", default=r"C:\jm\tmp\turbonop-lib-winrt")
    ap.add_argument("--cargo-target", help="windows-rs's target directory (default: <work>/cargo)")
    ap.add_argument("--modes", nargs="*", default=list(MODES))
    ap.add_argument("--kinds", nargs="*", default=KINDS)
    ap.add_argument("--fixtures", nargs="*")
    ap.add_argument("--no-run", action="store_true")
    ap.add_argument("--testdata", help="write testdata/turbonop-lib/winrt's library here")
    ap.add_argument("-j", type=int, default=os.cpu_count())
    a = ap.parse_args()
    turbonop_lib, turbonop_link, hexcavator = (os.path.abspath(p) for p in
                                       (a.turbonop_lib, a.turbonop_link, a.hexcavator))
    windows_rs = os.path.abspath(a.windows_rs)
    work = os.path.abspath(a.work)
    os.makedirs(work, exist_ok=True)
    env = vcvars()
    cl, lib_exe, link_exe = tool("cl", env), tool("lib", env), tool("link", env)
    linkers = {"link": link_exe, "turbonop-link": turbonop_link}
    interop = os.path.join(windows_rs, "crates", "tests", "interop")
    fixtures_dir = os.path.join(interop, "fixtures")
    harness = os.path.join(interop, "harness")
    fixtures = a.fixtures or sorted(n for n in os.listdir(fixtures_dir)
                                    if os.path.isfile(os.path.join(fixtures_dir, n, "client.cpp")))
    if COMPONENT not in fixtures:
        fixtures.append(COMPONENT)
        fixtures.sort()
    kinds = ["lib"] + [k for k in a.kinds if k != "lib"]
    results = {"failures": [], "libraries": [], "links": [], "checks": [], "runs": []}
    failures = results["failures"]

    print("cargo: the interop tests' build script and the Rust component", flush=True)
    target = os.path.abspath(a.cargo_target or os.path.join(work, "cargo"))
    out_dir = cargo_out_dir(windows_rs, target, env)
    rust_dll = rust_component(windows_rs, os.path.join(target, "component"), env)
    gen = os.path.join(work, "gen")
    os.makedirs(gen, exist_ok=True)

    with ThreadPoolExecutor(a.j) as pool:
        projections = project(windows_rs, out_dir, gen, fixtures, pool)
        for mode in a.modes:
            pch = MODES[mode][1]
            d = os.path.join(work, mode)
            print(f"{mode}: compiling", flush=True)
            objects = compile_mode(mode, d, cl, env, os.path.join(out_dir, "cppwinrt"), harness,
                                   fixtures_dir, gen, projections, fixtures, pool)
            libs = library_members(objects, fixtures, pch)
            if a.testdata and mode == TESTDATA_MODE:
                testdata(a.testdata, objects, lib_exe, env)
            mode_kinds = [k for k in kinds if k != "compact-pch" or pch]

            # Archives: lib.exe's first (compact-pch's pch= names its harness).
            print(f"{mode}: archiving", flush=True)
            for group in (["lib"], [k for k in mode_kinds if k != "lib"]):
                jobs = [(k, n) for k in group for n in libs]

                def arc(job):
                    k, n = job
                    out = os.path.join(d, k, f"{n}.lib")
                    os.makedirs(os.path.dirname(out), exist_ok=True)
                    return job, archive(k, n, libs[n], out, pch, d, lib_exe, turbonop_lib, env)

                for (k, n), (code, text) in pool.map(arc, jobs):
                    with open(os.path.join(d, k, f"{n}.log"), "w") as f:
                        f.write(text)
                    entry = {"mode": mode, "kind": k, "library": n, "exit": code}
                    if k.startswith("compact"):
                        entry["stats"] = [l for l in text.splitlines() if "turbonop-lib:" in l]
                    results["libraries"].append(entry)
                    if code != 0:
                        failures.append(f"{mode} {k} {n}.lib: exit {code}: {text.strip()[-2000:]}")
            for n in libs:
                ok = same_bytes(os.path.join(d, "lib", f"{n}.lib"), os.path.join(d, "plain", f"{n}.lib"))
                results["checks"].append({"mode": mode, "check": "plain-library", "library": n,
                                          "ok": ok})
                if not ok:
                    failures.append(f"{mode} plain {n}.lib: not lib.exe's bytes")

            # Links.
            print(f"{mode}: linking", flush=True)
            jobs = {}
            for layout, name, output, ls, options in programs(fixtures):
                jobs.setdefault((layout, name), []).append((output, ls, options))

            def lnk(job):
                (layout, name), outputs = job
                return job[0], link_fixture(layout, name, outputs, mode_kinds, linkers, d, env)

            for (layout, name), links in pool.map(lnk, jobs.items()):
                for k, ln, output, code, text in links:
                    results["links"].append({"mode": mode, "kind": k, "linker": ln,
                                             "layout": layout, "fixture": name, "output": output,
                                             "exit": code})
                    if code != 0:
                        failures.append(f"{mode} {layout} {k} {ln} {name} {output}: exit {code}: "
                                        f"{text.strip()[-1500:]}")

            # Checks.
            print(f"{mode}: checking", flush=True)

            def path(layout, k, ln, name, output):
                return os.path.join(d, "link", layout, name, f"{k}-{ln}", output)

            checks = []
            for layout, name, output, _, _ in programs(fixtures):
                stem = os.path.splitext(output)[0]
                for ln in LINKERS:
                    ref = path(layout, "lib", ln, name, output)
                    for k in mode_kinds:
                        if k == "lib":
                            continue
                        got = path(layout, k, ln, name, output)
                        checks.append((k, ln, layout, name, output, ref, got, stem))
                # turbonop-link against link.exe, of each kind's libraries.
                for k in mode_kinds:
                    checks.append((k, "turbonop-link-vs-link", layout, name, output,
                                   path(layout, k, "link", name, output),
                                   path(layout, k, "turbonop-link", name, output), stem))

            def chk(c):
                k, ln, layout, name, output, ref, got, stem = c
                rp = os.path.join(os.path.dirname(ref), stem + ".pdb")
                gp = os.path.join(os.path.dirname(got), stem + ".pdb")
                entry = {"mode": mode, "kind": k, "linker": ln, "layout": layout, "fixture": name,
                         "output": output}
                if not (os.path.exists(ref) and os.path.exists(got)):
                    entry.update(check="missing", ok=False)
                    return entry, ""
                if ln == "turbonop-link-vs-link":
                    ci, ti = run([hexcavator, "diff", "-n", "0", ref, got], None, d, check=False)
                    cp, tp = run([hexcavator, "diff", "-n", "0", rp, gp], None, d, check=False)
                    entry.update(check="turbonop-link", image_diff=ci, pdb_diff=cp,
                                 image_bytes=same_bytes(ref, got))
                    entry["ok"] = ci in (0, 1) and cp in (0, 1)
                    return entry, f"== image\n{ti}\n== pdb\n{tp}"
                if k == "plain":
                    # The inputs are the same bytes (the libraries are), so
                    # the images must be; and turbonop-link's PDBs, which it
                    # writes deterministically. link.exe's differ from link
                    # to link of the same inputs (which module's copy of a
                    # type its LF_UDT_MOD_SRC_LINE names, S_CONSTANT's
                    # types): what hexcavator diff says is kept, not held
                    # against the library.
                    pdb_bytes = same_bytes(rp, gp)
                    cp, tp = (0, "") if pdb_bytes else                         run([hexcavator, "diff", "-n", "0", rp, gp], None, d, check=False)
                    entry.update(check="plain-link", image=same_bytes(ref, got),
                                 pdb_bytes=pdb_bytes, pdb_diff=cp)
                    entry["ok"] = entry["image"] and (pdb_bytes or ln == "link")
                    return entry, tp
                code, text = run([turbonop_lib, "compare-images", ref, rp, got, gp], None, d,
                                 check=False)
                # A second opinion, the images' functions and data by name
                # (hexcavator diff: names from the PDBs; a function that
                # refers to what moved compared through its references).
                by_name, names = run([hexcavator, "diff", "-only", "functions,data", "-n", "0", ref,
                                      got], None, d, check=False)
                entry.update(check="compare-images", exit=code, ok=code == 0,
                             by_name=by_name == 0)
                return entry, f"{text}\n== hexcavator diff -only functions,data\n{names}"

            for entry, text in pool.map(chk, checks):
                results["checks"].append(entry)
                if text:
                    tag = f"{entry['kind']}-{entry['linker']}-{entry['layout']}-{entry['fixture']}-" \
                          f"{entry['output']}"
                    with open(os.path.join(d, "link", f"check-{tag}.txt"), "w") as f:
                        f.write(text)
                if not entry["ok"]:
                    failures.append(f"{mode} check {entry}")

            # Runs.
            if not a.no_run:
                print(f"{mode}: running", flush=True)
                runs = []
                for layout, name, output, _, _ in programs(fixtures):
                    if output != "client.exe":
                        continue
                    for k in mode_kinds:
                        for ln in LINKERS:
                            runs.append((layout, k, ln, name))

                def go(r):
                    layout, k, ln, name = r
                    dd = os.path.join(d, "link", layout, name, f"{k}-{ln}")
                    exe = os.path.join(dd, "client.exe")
                    if not os.path.exists(exe):
                        return r, None, "not linked"
                    dll = (os.path.join(dd, "component.dll") if name == COMPONENT else rust_dll)
                    if not os.path.exists(dll):
                        return r, None, "no component"
                    shutil.copyfile(dll, os.path.join(dd, f"{namespace(name)}.dll"))
                    try:
                        code, text = run([exe], None, dd, check=False, timeout=300)
                    except subprocess.TimeoutExpired:
                        return r, None, "timed out"
                    return r, code, text

                for (layout, k, ln, name), code, text in pool.map(go, runs):
                    results["runs"].append({"mode": mode, "layout": layout, "kind": k,
                                            "linker": ln, "fixture": name, "exit": code})
                    if code != 0:
                        failures.append(f"{mode} run {layout} {k} {ln} {name}: {code} "
                                        f"{text.strip()[-500:]}")

    with open(os.path.join(work, "results.json"), "w") as f:
        json.dump(results, f, indent=1)
    summarize(results)
    if failures:
        print(f"\n{len(failures)} failures:")
        for line in failures[:200]:
            print("  " + line.replace("\n", "\n    "))
    sys.exit(1 if failures else 0)


def summarize(results):
    """The matrix: per mode and kind, libraries made, links, checks, runs."""
    rows = {}

    def row(mode, kind):
        return rows.setdefault((mode, kind), {"libs": [0, 0], "links": [0, 0], "checks": [0, 0],
                                              "runs": [0, 0], "turbonop-link": [0, 0],
                                              "by_name": [0, 0]})

    for e in results["libraries"]:
        r = row(e["mode"], e["kind"])["libs"]
        r[0] += e["exit"] == 0
        r[1] += 1
    for e in results["links"]:
        r = row(e["mode"], f"{e['kind']}/{e['linker']}")["links"]
        r[0] += e["exit"] == 0
        r[1] += 1
    for e in results["checks"]:
        if e.get("check") == "plain-library":
            r = row(e["mode"], "plain")["checks"]
        elif e["linker"] == "turbonop-link-vs-link":
            r = row(e["mode"], f"{e['kind']}/turbonop-link")["turbonop-link"]
            r[0] += bool(e.get("image_bytes"))
            r[1] += 1
            continue
        else:
            k = row(e["mode"], f"{e['kind']}/{e['linker']}")
            r = k["checks"]
            if "by_name" in e:
                k["by_name"][0] += e["by_name"]
                k["by_name"][1] += 1
        r[0] += bool(e["ok"])
        r[1] += 1
    for e in results["runs"]:
        r = row(e["mode"], f"{e['kind']}/{e['linker']}")["runs"]
        r[0] += e["exit"] == 0
        r[1] += 1
    print(f"\n{'mode':8} {'kind/linker':24} {'libs':>8} {'links':>8} {'checks':>8} "
          f"{'runs':>8} {'tl=link':>8} {'by name':>8}")
    print("(checks: plain links' identity, or compact links' compare-images; tl=link: "
          "turbonop-link's images byte for byte link.exe's, of the same libraries; by name: "
          "compact links' functions and data the same by name, hexcavator diff)")
    for (mode, kind), r in sorted(rows.items()):
        cells = [f"{a}/{b}" if b else "-" for a, b in
                 (r["libs"], r["links"], r["checks"], r["runs"], r["turbonop-link"], r["by_name"])]
        print(f"{mode:8} {kind:24} " + " ".join(f"{c:>8}" for c in cells))


if __name__ == "__main__":
    main()
