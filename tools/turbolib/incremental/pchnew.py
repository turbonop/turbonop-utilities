"""A /Yu member added to (or recompiled in) a compact library made with
`previous` (the LLVM replay's step 204, LNK1235 in B, and step 224's add
back, LNK1236): a library of a PCH object and its /Yu users, archived by
turbolib (`--compact --previous`, everything folding), a program linked
/INCREMENTAL; then a user added (new) or recompiled to grow, the library
archived again with `previous`, and the program relinked. The member
written unfolded must not name the library's PCH object (link.exe reads a
changed member's PCH object again at its new offset but within the old
library's size): its types are shared with turbolib's precompiled-types
member instead. Both orders of the PCH object among the inputs; lib.exe's
library alongside: turbolib's has no link.exe failure lib.exe's doesn't,
and relinks incrementally wherever lib.exe's doesn't fail (lib.exe's: a
full link, "precompiled types found", or LNK1235).

    python pchnew.py TURBOLIB

(With `previous-share-types=on`, which writes the member against the
types member; off by default.)
"""
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402

PCH_H = "#include <string>\n#include <vector>\n#include <map>\n"
USER = '''#include "pch.h"
int user{n}() {{ std::map<int, std::string> m; m[{n}] = std::to_string({n}); return (int)m.size(); }}
'''
GROWN = USER + "struct Wide{n} {{ {fields} }};\nint used{n}(Wide{n}* w) {{ return w != nullptr; }}\n"


def main_cpp(units):
    decls = " ".join(f"int user{n}();" for n in units)
    calls = " + ".join(f"user{n}()" for n in units)
    return f"{decls}\nint main() {{ return {calls}; }}\n"


def run_case(env, turbolib, label, pch_first, change):
    d = os.path.join(fixture.WORK, "pchnew", label)
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "pch.h"), "w") as f:
        f.write(PCH_H)
    with open(os.path.join(d, "pch.cpp"), "w") as f:
        f.write('#include "pch.h"\n')
    for n in (1, 2, 3, 4):
        with open(os.path.join(d, f"u{n}.cpp"), "w") as f:
            f.write(USER.format(n=n))
    common = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/MT", "/Od", "/Gy"]
    fixture.run(common + ["/Ycpch.h", "pch.cpp"], d, env)
    fixture.run(common + ["/Yupch.h", "u1.cpp", "u2.cpp", "u3.cpp", "u4.cpp"], d, env)
    e = dict(env)
    e["TURBOLIB_OPTIONS"] = ("--compact --previous --previous-share-types=on --min-saving=0 "
                             "--max-members=none --size-guard=off --stats")
    first = (1, 2, 3) if change == "add" else (1, 2, 3, 4)
    said = []
    for k, units in enumerate((first, (1, 2, 3, 4))):
        if k:
            time.sleep(1.5)
            if change == "grow":
                with open(os.path.join(d, "u4.cpp"), "w") as f:
                    f.write(GROWN.format(n=4, fields=" ".join(f"int f{i};" for i in range(400))))
            fixture.run(common + ["/Yupch.h", "u4.cpp"], d, env)
        with open(os.path.join(d, "main.cpp"), "w") as f:
            f.write(main_cpp(units))
        fixture.run(["cl", "/nologo", "/c", "/Z7", "/MT", "/Od", "main.cpp"], d, env)
        members = [f"u{n}.obj" for n in units]
        objs = ["pch.obj"] + members if pch_first else members + ["pch.obj"]
        if turbolib:
            out = fixture.run([turbolib, "lib", "/nologo", "/OUT:l.lib"] + objs, d, e)
            prev = [l.strip() for l in out.splitlines() if "previous:" in l or "warning" in l]
        else:
            if os.path.exists(os.path.join(d, "l.lib")):
                os.remove(os.path.join(d, "l.lib"))
            fixture.run(["lib", "/nologo", "/OUT:l.lib"] + objs, d, env)
            prev = []
        out = fixture.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                           "/OUT:p.exe", "main.obj", "l.lib"], d, env,
                          ok_codes=(0, 1235, 1236))
        lines = [l.strip() for l in out.splitlines()
                 if "performing full link" in l or "fatal error" in l]
        said.append((lines, prev))
    fatal = any("fatal" in l for l in said[1][0])
    print(f"{label}: relink {said[1][0] or ['incremental']} {said[1][1][:1]}", flush=True)
    return fatal, said[1][0]


def main():
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    for change in ("add", "grow"):
        for pch_first in (True, False):
            tag = f"{change}-pch-{'first' if pch_first else 'last'}"
            plain, _ = run_case(env, None, f"lib.exe-{tag}", pch_first, change)
            fatal, lines = run_case(env, sys.argv[1], f"turbolib-{tag}", pch_first, change)
            # No more link.exe failures than lib.exe's library has. (Where
            # both fail, a member added before the library's PCH object moves
            # it past the old library's end, and the new member's /INCLUDE of
            # its PCH symbol reads it there.)
            fixture.check(not fatal or plain, f"turbolib, {tag}: no link.exe failure lib.exe's "
                          "library doesn't have", str(lines))
            if not plain:
                fixture.check(not lines, f"turbolib, {tag}: incremental", str(lines))
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")
    sys.exit(1 if fixture.failures else 0)


if __name__ == "__main__":
    main()
