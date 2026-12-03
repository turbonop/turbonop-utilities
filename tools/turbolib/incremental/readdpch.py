"""A /Yu member removed and added again (the LLVM replay's
`remove-member-b` and `add-member-b-again`, where B's llvm-tblgen relink
failed with LNK1236 on the member added again): a library of a PCH object
and four /Yu users, archived by lib.exe and by turbolib (`--compact
--previous`, everything folding), a program linked /INCREMENTAL, then u4
removed (the program no longer calls it), then u4 added again; relinked
after each. Prints what link.exe says.

    python readdpch.py TURBOLIB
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


def main_cpp(units):
    decls = " ".join(f"int user{n}();" for n in units)
    calls = " + ".join(f"user{n}()" for n in units)
    return f"{decls}\nint main() {{ return {calls}; }}\n"


def run_case(env, turbolib, label):
    d = os.path.join(fixture.WORK, "readdpch", label)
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
    e["TURBOLIB_OPTIONS"] = ("--compact --previous --min-saving=0 --max-members=none "
                             "--size-guard=off --stats")
    said = []
    for k, units in enumerate(((1, 2, 3, 4), (1, 2, 3), (1, 2, 3, 4))):
        if k:
            time.sleep(1.5)
        if k == 2:
            # u4 compiled again (a new stamp), as the build compiles it.
            fixture.run(common + ["/Yupch.h", "u4.cpp"], d, env)
        with open(os.path.join(d, "main.cpp"), "w") as f:
            f.write(main_cpp(units))
        fixture.run(["cl", "/nologo", "/c", "/Z7", "/MT", "/Od", "main.cpp"], d, env)
        objs = ["pch.obj"] + [f"u{n}.obj" for n in units]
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
        said.append(f"[{'; '.join(lines) or 'incremental'}]" + (f" {prev[0][:60]}" if prev else ""))
    print(f"{label}: " + " | ".join(said), flush=True)
    return any("fatal" in s for s in said)


def main():
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    a = run_case(env, None, "lib.exe")
    b = run_case(env, sys.argv[1], "turbolib")
    print(f"link.exe failed: lib.exe's library {a}, turbolib's {b}")


if __name__ == "__main__":
    main()
