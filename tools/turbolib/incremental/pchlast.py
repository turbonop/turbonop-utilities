"""LNK1235 with lib.exe's own libraries: a library of a PCH object (/Yc)
and its /Yu users, a program linked /INCREMENTAL, then a user edited so
that the library grows (its debug information alone, within the image's
padding), the library archived again, and the program relinked.

- The PCH object stored last (named first: lib.exe stores the members in
  the reverse of the command line's order; as LLVM's LLVMAnalysis.lib has
  its cmake_pch.cxx.obj): link.exe reads the user's PCH object again at its
  new offset but within the old library's size
  (`CObjFileT<IMAGE_FILE>::ReadSymbolTable`, from `MOD::Pass2` in
  `IncrBuildImage`), and fails: "corrupt or invalid COFF symbol table"
  (LNK1235). It deletes its state; the link after it is a full one.
- The PCH object stored first: "precompiled types found; performing full
  link" (link.exe relinks no /Yu member whose PCH object is in a library
  incrementally).

Either way lib.exe's library costs a full link at such an edit (the LLVM
replay's step 192: LNK1235 on LLVMAnalysis.lib, then a full link).

    python pchlast.py
"""
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402

PCH_H = "#include <string>\n#include <vector>\n#include <map>\n"
PCH_CPP = '#include "pch.h"\n'
USER = '''#include "pch.h"
int user{n}() {{ std::map<int, std::string> m; m[{n}] = "x"; return (int)m.size(); }}
'''
# The edit: the user grows, in its debug information alone (a type of its
# own with many fields, used through a pointer: a few bytes of code, so the
# image's padding holds them).
GROWN = USER + "struct Wide{n} {{ {fields} }};\nint used{n}(Wide{n}* w) {{ return w != nullptr; }}\n"
MAIN = '''int user1(); int user2(); int user3();
int main() { return user1() + user2() + user3(); }
'''


def run_case(env, stored_last):
    d = os.path.join(fixture.WORK, "pchlast", "last" if stored_last else "first")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    files = {"pch.h": PCH_H, "pch.cpp": PCH_CPP, "main.cpp": MAIN}
    for n in (1, 2, 3):
        files[f"u{n}.cpp"] = USER.format(n=n)
    for name, text in files.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(text)
    common = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/MT", "/Od"]
    fixture.run(common + ["/Yc" + "pch.h", "pch.cpp"], d, env)
    fixture.run(common + ["/Yu" + "pch.h", "u1.cpp", "u2.cpp", "u3.cpp"], d, env)
    fixture.run(common + ["main.cpp"], d, env)
    # (lib.exe stores the members in the reverse of this order.)
    order = ["pch.obj", "u1.obj", "u2.obj", "u3.obj"] if stored_last else \
        ["u1.obj", "u2.obj", "u3.obj", "pch.obj"]

    def archive():
        if os.path.exists(os.path.join(d, "l.lib")):
            os.remove(os.path.join(d, "l.lib"))
        fixture.run(["lib", "/nologo", "/OUT:l.lib"] + order, d, env)

    def link():
        return fixture.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                            "/OUT:p.exe", "main.obj", "l.lib"], d, env, ok_codes=(0, 1235))

    archive()
    link()
    time.sleep(1.5)
    with open(os.path.join(d, "u1.cpp"), "w") as f:
        f.write(GROWN.format(n=1, fields=" ".join(f"int f{i};" for i in range(400))))
    fixture.run(common + ["/Yu" + "pch.h", "u1.cpp"], d, env)
    before = os.path.getsize(os.path.join(d, "l.lib"))
    archive()
    grew = os.path.getsize(os.path.join(d, "l.lib")) - before
    out = link()
    failed = "LNK1235" in out
    full = [l.strip() for l in out.splitlines() if "performing full link" in l]
    return grew, failed, full


def main():
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    grew, failed, full = run_case(env, stored_last=True)
    fixture.check(failed, f"the PCH object stored last, the library {grew} bytes larger: "
                  "LNK1235", str(full))
    grew, failed, full = run_case(env, stored_last=False)
    fixture.check(not failed and any("precompiled types found" in l for l in full),
                  f"the PCH object stored first, the library {grew} bytes larger: a full link "
                  "(precompiled types found)", f"LNK1235 {failed}, {full}")
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")
    sys.exit(1 if fixture.failures else 0)


if __name__ == "__main__":
    main()
