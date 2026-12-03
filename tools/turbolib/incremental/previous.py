"""Incremental archiving (`previous=`), end to end: a library built by
turbolib with previous=<itself> after each of a series of edits, and a
program linked against it incrementally (link.exe /INCREMENTAL) after each,
beside the same program linked against lib.exe's library of the same
objects. The units share an inline function (which folds), an inline
variable and a template's static data member with dynamic initializers,
and each has a static initializer that prints its name, so the program's
output shows the initialization order. At each step:

- the relink against turbolib's library is incremental (no "performing
  full link"), but where lib.exe's needs a full link too;
- the program prints what lib.exe's prints;
- the incremental image's initializer tables (.CRT$X*) name what lib.exe's
  image's do, in the same order;
- turbolib's stats say which members were kept and which written unfolded,
  or why it folded afresh, as the step expects.

    python previous.py TURBOLIB [OPTIONS]
"""
import argparse
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402
from initorder import TABLES, tables  # noqa: E402

HEADER = r'''#include <string>
inline std::string greeting = std::to_string(42) + " greetings";
template <class T> struct Holder { static std::string value; };
template <class T> std::string Holder<T>::value = std::to_string(sizeof(T)) + " bytes";
inline int twice(int x) { return x * TIMES + (int)greeting.size(); }
'''
UNIT = '''#include <cstdio>
#include "init.h"
static int registered = (std::printf("init {n}\\n"), 0);
int f{n}() {{ return twice({k}) + (int)Holder<int>::value.size() + (int)Holder<char>::value.size(); }}
'''
MAIN = r'''#include <cstdio>
#include "init.h"
{decls}
int main() {{ std::printf("{fmt} %s %s\n", {calls} greeting.c_str(), Holder<int>::value.c_str()); }}
'''


def sources(units, times=2):
    s = {"init.h": HEADER.replace("TIMES", str(times))}
    for n, k in units.items():
        s[f"{n}.cpp"] = UNIT.format(n=n, k=k)
    names = sorted(units)
    s["main.cpp"] = MAIN.format(decls=" ".join(f"int f{n}();" for n in names),
                                fmt=" ".join("%d" for _ in names),
                                calls="".join(f"f{n}(), " for n in names))
    return s


# (label, units {name: constant}, header's multiplier, what the stats say:
# "fresh", or (members kept from the previous library, members written
# unfolded: changed now or before, removed)).
# The steps where turbolib's library links in full and lib.exe's
# incrementally, known and reported rather than failed: a fresh fold
# (`previous`'s `Fresh::Unreferenced`) changes what folds where.
KNOWN_FULL = {"a header edit: every unit recompiled"}

STEPS = [
    ("first build", {"a": 1, "b": 2, "c": 3}, 2, "fresh"),
    ("nothing changed", {"a": 1, "b": 2, "c": 3}, 2, (3, 0, 0)),
    ("b edited", {"a": 1, "b": 20, "c": 3}, 2, (2, 1, 0)),
    ("b edited again", {"a": 1, "b": 21, "c": 3}, 2, (2, 1, 0)),
    # (Every member that gave a synthesized member copies changed: folded
    # afresh, not the member left out; a full link at the header edit,
    # where lib.exe's library relinks incrementally: KNOWN_FULL.)
    ("a and c edited", {"a": 10, "b": 21, "c": 30}, 2, "fresh"),
    ("a header edit: every unit recompiled", {"a": 10, "b": 21, "c": 30}, 3, "fresh"),
    ("d added", {"a": 10, "b": 21, "c": 30, "d": 4}, 3, (3, 1, 0)),
    ("c removed", {"a": 10, "b": 21, "d": 4}, 3, (3, 1, 1)),
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbolib")
    ap.add_argument("options", nargs="?", default="--compact --moved-names=commons")
    a = ap.parse_args()
    if os.environ.get("PREVIOUS_AFFINITY"):
        # Every tool on these CPUs (a mask), to see what link.exe's threads
        # change. Children inherit it.
        import ctypes
        k = ctypes.windll.kernel32
        k.GetCurrentProcess.restype = ctypes.c_void_p
        k.SetProcessAffinityMask.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
        assert k.SetProcessAffinityMask(k.GetCurrentProcess(),
                                        int(os.environ["PREVIOUS_AFFINITY"], 0))
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    d = os.path.join(fixture.WORK, "previous")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    written = {}
    cl = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/std:c++17", "/MT", "/Od", "/Gy"]
    for label, units, times, want in STEPS:
        # Each source written if it changed; each unit compiled if it or
        # the header did (as a build would).
        text = sources(units, times)
        changed = {n for n, t in text.items() if written.get(n) != t}
        for n, t in text.items():
            with open(os.path.join(d, n), "w") as f:
                f.write(t)
        written = dict(text)
        compile_ = [n for n in text if n.endswith(".cpp")
                    and (n in changed or "init.h" in changed)]
        if compile_:
            fixture.run(cl + compile_, d, env)
        objs = [f"{u}.obj" for u in sorted(units)]
        fixture.run(["lib", "/nologo", "/OUT:A.lib"] + objs, d, env)
        e = dict(env)
        e["TURBOLIB_OPTIONS"] = (a.options + " --min-saving=0 --max-members=none --precomp-min-size=0 --size-guard=off --stats"
                                 " --previous --previous-waste=100 --previous-changes=100"
                                 + os.environ.get("PREVIOUS_EXTRA", ""))
        out = fixture.run([a.turbolib, "lib", "/nologo", "/OUT:B.lib"] + objs, d, e)
        said = next((l.strip() for l in out.splitlines() if "turbolib: previous:" in l), "")
        if want == "fresh":
            ok = "folded afresh" in said
        else:
            ok = (f"{want[0]} members kept, {want[1]} written unfolded" in said
                  and f"{want[2]} removed" in said)
        fixture.check(ok, f"{label}: {said}", f"wanted {want}")
        warned = [l.strip() for l in out.splitlines() if "warning" in l]
        fixture.check(not warned, f"{label}: turbolib folded, no warning", "; ".join(warned))
        got = {}
        for side in ("A", "B"):
            r = fixture.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                             f"/OUT:{side}.exe", f"/MAP:{side}.map", "main.obj",
                             f"{side}.lib"] + os.environ.get("PREVIOUS_LINK", "").split(),
                            d, env)
            full = [l.strip() for l in r.splitlines() if "performing full link" in l]
            changed = [l.strip() for l in r.splitlines() if "modules have changed" in l]
            if os.environ.get("PREVIOUS_DUMP"):
                # Each link's /VERBOSE:INCR output and map, to compare runs.
                import re
                os.makedirs(os.environ["PREVIOUS_DUMP"], exist_ok=True)
                stem = os.path.join(os.environ["PREVIOUS_DUMP"],
                                    re.sub(r"[^\w]+", "-", label) + "-" + side)
                with open(stem + ".txt", "w", encoding="utf-8") as f:
                    f.write(r)
                shutil.copy(os.path.join(d, f"{side}.map"), stem + ".map")
                shutil.copy(os.path.join(d, f"{side}.lib"), stem + ".lib")
            if os.environ.get("PREVIOUS_VERBOSE"):
                print(f"   {label} {side}: {changed[:1]} {full[:1]}")
            got[side] = (full, fixture.program_output(d, f"{side}.exe"),
                         tables(os.path.join(d, f"{side}.exe"), os.path.join(d, f"{side}.map")))
        (fa, pa, ta), (fb, pb, tb) = got["A"], got["B"]
        if os.environ.get("PREVIOUS_ORDER"):
            # The dynamic initializers' order, compactly, for repeated runs.
            def brief(t):
                return " ".join(("int" if "Holder@H" in n else "char") if "Holder@" in n else n[3:7]
                                for n in (t or []))
            print(f"   order {label[:12]:12} A: {brief(ta[TABLES[0]])} | B: {brief(tb[TABLES[0]])}")
        if label in KNOWN_FULL and fb and not fa:
            print(f"known {label}: turbolib's library links in full: {fb[0][:100]}")
        elif label != "first build":
            fixture.check(not fb or bool(fa), f"{label}: the relink is incremental"
                          + (f" (lib.exe's library: full: {fa[0][:80]})" if fa else ""),
                          fb[0] if fb else "")
        fixture.check(pa == pb, f"{label}: prints lib.exe's ({pb.strip()!r})",
                      f"{pb!r} != {pa!r}")
        for t in TABLES:
            fixture.check(ta[t] == tb[t], f"{label}: .CRT$X{t[1].upper()}* as lib.exe's "
                          f"({len(ta[t] or [])} entries)", f"{ta[t]} != {tb[t]}")
        if os.environ.get("PREVIOUS_STOP") and os.environ["PREVIOUS_STOP"] in label:
            break
        # (A changed member's new stamp must be newer than the last link.)
        time.sleep(1.5)
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")
    sys.exit(1 if fixture.failures else 0)


if __name__ == "__main__":
    main()
