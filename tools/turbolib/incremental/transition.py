"""A library's precompiled-types member coming or going between two
incremental links: `previous.py`'s fixture (three units and a program),
the library folded one way and the program linked /INCREMENTAL, then the
library folded another way (afresh: nothing of it changed but the
settings) and the program relinked. link.exe reads every
precompiled-types module of the image again at each relink, from where
the .ilk says it was, and fails (LNK1107, "cannot read at", or LNK1236)
when it went away: so a library whose shared types fall below
`precomp-min-size` keeps its types member, empty. Every relink must
succeed, and the library hold a types member whenever an earlier one did.

    python transition.py TURBOLIB
"""
import argparse
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import previous  # noqa: E402
import run as fixture  # noqa: E402

BASE = "--compact --min-saving=0 --max-members=none --size-guard=off --stats"
WITH = BASE + " --precomp-min-size=0"
WITHOUT = BASE + " --precomp-min-size=100m"
CASES = [
    ("types kept", WITH, WITH),
    ("types member gone", WITH, WITHOUT),
    ("types member came", WITHOUT, WITH),
    ("no types either time", WITHOUT, WITHOUT),
    # (The LLVM replay's run 3: `previous`, its settings changed, so folded
    # afresh.)
    ("previous, types member gone", WITH + " --previous", WITHOUT + " --previous"),
    # (The library folded from the previous one refused by the self-check:
    # folded afresh, not written unfolded, which would take every member
    # turbolib made out of it.)
    ("previous, self-check refused", WITH + " --previous",
     WITH + " --previous --inject-failure=verify-reuse"),
]


def types_members(path):
    data = open(path, "rb").read()
    return data.count(b"turbolib-types-") > 0


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbolib")
    a = ap.parse_args()
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    results = []
    for label, first, second in CASES:
        d = os.path.join(fixture.WORK, "transition", label.replace(" ", "-"))
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        for n, t in previous.sources({"a": 1, "b": 2, "c": 3}).items():
            with open(os.path.join(d, n), "w") as f:
                f.write(t)
        cl = ["cl", "/nologo", "/c", "/Z7", "/EHsc", "/std:c++17", "/MT", "/Od", "/Gy"]
        fixture.run(cl + ["a.cpp", "b.cpp", "c.cpp", "main.cpp"], d, env)
        said = []
        for k, options in enumerate((first, second)):
            e = dict(env)
            e["TURBOLIB_OPTIONS"] = options
            out = fixture.run([a.turbolib, "lib", "/nologo", "/OUT:B.lib", "a.obj", "b.obj",
                               "c.obj"], d, e)
            types = [l.strip() for l in out.splitlines() if "turbolib: types:" in l]
            if "verify-reuse" in options:
                fixture.check("so it was folded afresh" in out,
                              f"{label}: refused, folded afresh", out[-400:])
            r = fixture.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                             "/OUT:B.exe", "main.obj", "B.lib"], d, env, ok_codes=range(-(1 << 31), 1 << 32))
            lines = [l.strip() for l in r.splitlines()
                     if "LNK" in l or "full link" in l or "modules have changed" in l]
            said.append((types[:1], lines[:3], types_members(os.path.join(d, "B.lib"))))
        results.append((label, said))
        print(f"== {label}")
        for k, (types, lines, member) in enumerate(said):
            print(f"   link {k + 1}: types member {member}, {types[:1] and types[0][:60]} {lines}")
        failed = [l for _, lines, _ in said for l in lines if "fatal error" in l]
        fixture.check(not failed, f"{label}: both links succeed", "; ".join(failed))
        fixture.check(said[1][2] or not said[0][2], f"{label}: a types member while there was one")
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")


if __name__ == "__main__":
    main()
