"""Synthesized members whose givers all changed at once, under `previous`
(the LLVM replay's run 3, steps 229 and 230: 12 and 11 of them, and opt's
relink failed, LNK1236 and LNK1107, where lib.exe's libraries' was
incremental). Eight units, each pair sharing an inline function of its
own, so that the library has a synthesized member for each pair; the
program linked /INCREMENTAL; then four units edited together (every
member made of their pairs alone loses its givers), the library archived
again with `previous`, and the program relinked; then the four edited
again. lib.exe's library alongside: every relink of turbolib's must
succeed, incrementally where lib.exe's is, and print what lib.exe's
prints. (Those synthesized members' givers all changed: the library is
folded afresh, `previous`'s `Fresh::Unreferenced`, not the members left
out, which link.exe's relink failed on at LLVM's scale.)

    python synthdrop.py TURBOLIB
"""
import argparse
import os
import shutil
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402

N = 8


def header():
    lines = ["#pragma once"]
    for i in range(N):
        for j in range(i + 1, N):
            # (Large enough that folding its copies saves more than the
            # synthesized member costs.)
            body = " ".join(f"s += (x ^ {t}) * {i + 1} + {j} * (s >> {t % 7});" for t in range(60))
            lines.append(f"inline int pair_{i}_{j}(int x) {{ int s = 0; {body} return s; }}")
    return "\n".join(lines) + "\n"


def unit(n, version):
    calls = " + ".join(f"pair_{min(n, m)}_{max(n, m)}({version} + {m})"
                       for m in range(N) if m != n)
    return f'#include "pairs.h"\nint u{n}() {{ return {calls}; }}\n'


MAIN = ("#include <cstdio>\n" + "".join(f"int u{n}();\n" for n in range(N))
        + "int main() { std::printf(\"" + " ".join("%d" for _ in range(N)) + "\\n\", "
        + ", ".join(f"u{n}()" for n in range(N)) + "); }\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbolib")
    a = ap.parse_args()
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    d = os.path.join(fixture.WORK, "synthdrop")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    with open(os.path.join(d, "pairs.h"), "w") as f:
        f.write(header())
    with open(os.path.join(d, "main.cpp"), "w") as f:
        f.write(MAIN)
    cl = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/MT", "/Od", "/Gy"]
    versions = {n: 1 for n in range(N)}
    # (Then seven of the eight: the members written unfolded give back
    # most of the saving, and the folded library is no smaller than
    # lib.exe's; under `previous` it must stay folded from the previous
    # one, the size guard notwithstanding.)
    steps = [("first build", []), ("four units edited", [0, 1, 2, 3]),
             ("the four edited again", [0, 1, 2, 3]),
             ("seven units edited", [0, 1, 2, 3, 4, 5, 6]),
             ("the seven edited again", [0, 1, 2, 3, 4, 5, 6]),
             # (One unit alone, written unfolded: its own copies; then
             # every unit, as a header edit: the others give again, and it
             # keeps its own copies of what they give.)
             ("u7 edited alone", [7]),
             ("every unit edited", list(range(8)))]
    objs = [f"u{n}.obj" for n in range(N)]
    for k, (label, edited) in enumerate(steps):
        for n in edited:
            versions[n] += 10
        for n in range(N):
            if k == 0 or n in edited:
                with open(os.path.join(d, f"u{n}.cpp"), "w") as f:
                    f.write(unit(n, versions[n]))
        fixture.run(cl + ([f"u{n}.cpp" for n in range(N)] + ["main.cpp"] if k == 0
                          else [f"u{n}.cpp" for n in edited]), d, env)
        fixture.run(["lib", "/nologo", "/OUT:A.lib"] + objs, d, env)
        e = dict(env)
        e["TURBOLIB_OPTIONS"] = ("--compact --previous --min-saving=0 --max-members=none "
                                 "--precomp-min-size=0 --stats")
        out = fixture.run([a.turbolib, "lib", "/nologo", "/OUT:B.lib"] + objs, d, e)
        said = next((l.strip() for l in out.splitlines() if "turbolib: previous:" in l), "")
        print(f"   {label}: {said[:160]}")
        guard = [l.strip() for l in out.splitlines() if "turbolib: size guard:" in l]
        fixture.check(not guard, f"{label}: no size guard in place of the folded library",
                      " ".join(guard))
        got = {}
        for side in "AB":
            r = fixture.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                             f"/OUT:{side}.exe", "main.obj", f"{side}.lib"], d, env,
                            ok_codes=range(-(1 << 31), 1 << 32))
            fatal = [l.strip() for l in r.splitlines() if "fatal error" in l]
            full = [l.strip() for l in r.splitlines() if "performing full link" in l]
            printed = "" if fatal else fixture.program_output(d, f"{side}.exe")
            got[side] = (fatal, full, printed)
        (fa, ula, pa), (fb, ulb, pb) = got["A"], got["B"]
        fixture.check(not fb, f"{label}: turbolib's library links", "; ".join(fb))
        if k:
            fixture.check(not ulb or bool(ula), f"{label}: incremental where lib.exe's is",
                          ulb[0] if ulb else "")
        fixture.check(pa == pb, f"{label}: prints lib.exe's ({pb.strip()!r})", f"{pb!r} != {pa!r}")
        # (An edited member's new stamp must be newer than the last link.)
        time.sleep(1.5)
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")


if __name__ == "__main__":
    main()
