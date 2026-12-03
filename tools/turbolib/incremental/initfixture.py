"""Dynamic initializers never move into a synthesized member, and their
order is lib.exe's: three translation units sharing an inline variable
with a dynamic initializer, a template's static data member with one, and
an inline function (which folds), archived by lib.exe and by turbolib
(TURBOLIB_OPTIONS as given), linked in full with link.exe and lld-link,
/OPT:REF and NOREF. Checks:

- no synthesized member holds a .CRT$ section, or a definition of the
  variables or their initializers (??__E...);
- the initializer tables (.CRT$XC*, XI*, XP*, XT*, XL*) are lib.exe's,
  entry by entry (initorder.py's comparison);
- the program prints what lib.exe's prints.

Also issue #156's repro (relinks.py's sources), the same comparison.

    python initfixture.py TURBOLIB [OPTIONS] [--lld LLD_LINK]
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402
from decisions import members  # noqa: E402
from initorder import TABLES, tables  # noqa: E402
from relinks import ISSUE_156  # noqa: E402

HEADER = r'''#include <string>
inline std::string greeting = std::to_string(42) + " greetings";
template <class T> struct Holder { static std::string value; };
template <class T> std::string Holder<T>::value = std::to_string(sizeof(T)) + " bytes";
inline int twice(int x) { return x * 2 + (int)greeting.size(); }
'''
UNIT = '''#include "init.h"
int f{n}() {{ return twice({k}) + (int)Holder<int>::value.size() + (int)Holder<char>::value.size(); }}
'''
MAIN = r'''#include <cstdio>
#include "init.h"
int fa(); int fb(); int fc();
int main() { std::printf("%d %d %d %s %s\n", fa(), fb(), fc(), greeting.c_str(),
                         Holder<int>::value.c_str()); }
'''
PROGRAMS = {
    "initializers": ({"init.h": HEADER, "a.cpp": UNIT.format(n="a", k=1),
                      "b.cpp": UNIT.format(n="b", k=2), "c.cpp": UNIT.format(n="c", k=3), "main.cpp": MAIN},
                     ["a", "b", "c"]),
    "issue 156": (ISSUE_156, ["a", "b", "c", "d", "e"]),
}


def records(obj):
    big = obj[2:4] == b"\xff\xff"
    if big:
        nsec = struct.unpack_from("<I", obj, 44)[0]
        tab, count = struct.unpack_from("<II", obj, 48)
        sh, rec = 56, 20
    else:
        nsec = struct.unpack_from("<H", obj, 2)[0]
        tab, count = struct.unpack_from("<II", obj, 8)
        sh, rec = 20 + struct.unpack_from("<H", obj, 16)[0], 18
    strings = tab + count * rec
    sections = []
    for i in range(nsec):
        raw = obj[sh + 40 * i:sh + 40 * i + 8]
        if raw[:1] == b"/":
            off = int(raw[1:].rstrip(b"\0"))
            sections.append(obj[strings + off:obj.find(b"\0", strings + off)])
        else:
            sections.append(raw.rstrip(b"\0"))
    defined = set()
    i = 0
    while i < count:
        at = tab + i * rec
        raw = obj[at:at + 8]
        if raw[:4] == b"\0\0\0\0":
            off = struct.unpack_from("<I", raw, 4)[0]
            nm = obj[strings + off:obj.find(b"\0", strings + off)]
        else:
            nm = raw.rstrip(b"\0")
        sec = struct.unpack_from("<i" if big else "<h", obj, at + 12)[0]
        cls, aux = (obj[at + 18], obj[at + 19]) if big else (obj[at + 16], obj[at + 17])
        if cls in (2, 3) and sec > 0:
            defined.add(nm)
        i += 1 + aux
    return sections, defined


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbolib")
    ap.add_argument("options", nargs="?", default="--compact --moved-names=commons")
    ap.add_argument("--lld")
    a = ap.parse_args()
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    for label, (sources, units) in PROGRAMS.items():
        d = os.path.join(fixture.WORK, "initfixture", label.replace(" ", "-"))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        for n, text in sources.items():
            with open(os.path.join(d, n), "w") as f:
                f.write(text)
        cl = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/std:c++17", "/MT", "/Od", "/Gy"]
        fixture.run(cl + [f"{u}.cpp" for u in units] + ["main.cpp"], d, env)
        objs = [f"{u}.obj" for u in units]
        fixture.run(["lib", "/nologo", "/OUT:A.lib"] + objs, d, env)
        e = dict(env)
        e["TURBOLIB_OPTIONS"] = a.options + " --min-saving=0 --precomp-min-size=0 --size-guard=off --stats"
        out = fixture.run([a.turbolib, "lib", "/nologo", "/OUT:B.lib"] + objs, d, e)
        folded = next((l for l in out.splitlines() if "groups folded" in l), "")
        print(f"== {label}: {folded.strip()}")
        bad = []
        for name, obj in members(os.path.join(d, "B.lib")):
            if not os.path.basename(name).startswith("turbolib"):
                continue
            sections, defined = records(obj)
            crt = [s for s in sections if s.startswith(b".CRT$")]
            init = [n for n in defined if n.startswith(b"??__E") or b"greeting" in n
                    or b"value@?$Holder" in n]
            if crt or init:
                bad.append((name, crt, init))
        fixture.check(not bad, f"{label}: no synthesized member holds an initializer", str(bad))
        for linker in ["link"] + ([a.lld] if a.lld else []):
            for opt in ("REF", "NOREF"):
                got = {}
                for side in ("A", "B"):
                    exe = f"{side}-{os.path.basename(linker)}-{opt}"
                    fixture.run([linker, "/nologo", "/DEBUG", "/INCREMENTAL:NO", f"/OPT:{opt}",
                                 f"/OUT:{exe}.exe", f"/MAP:{exe}.map", "main.obj",
                                 f"{side}.lib"], d, env)
                    got[side] = (tables(os.path.join(d, f"{exe}.exe"),
                                        os.path.join(d, f"{exe}.map")),
                                 fixture.program_output(d, f"{exe}.exe"))
                tag = f"{label}: {os.path.basename(linker)} /OPT:{opt}"
                for t in TABLES:
                    fixture.check(got["A"][0][t] == got["B"][0][t],
                                  f"{tag}: .CRT$X{t[1].upper()}* in lib.exe's order "
                                  f"({len(got['A'][0][t] or [])} entries)",
                                  f"{got['A'][0][t]} != {got['B'][0][t]}")
                fixture.check(got["A"][1] == got["B"][1], f"{tag}: prints lib.exe's",
                              f"{got['B'][1]!r} != {got['A'][1]!r}")
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")
    sys.exit(1 if fixture.failures else 0)


if __name__ == "__main__":
    main()
