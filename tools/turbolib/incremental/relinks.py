"""Incremental relinks against a folded library, edit by edit: the
regression test of turbolib's stable member names and stamps (see
docs/turbolib.md, "Incremental linking").

    python relinks.py [--turbolib PATH] [--config od o2]

On this directory's sources (run.py's fixture, x64): the library is
archived by lib.exe (unfolded.lib) and by turbolib, folding everything
(folded.lib), and main.obj is linked against each with /INCREMENTAL. Then,
one edit at a time, the edited objects are compiled again, both libraries
archived again, and both programs relinked incrementally:

- main.cpp (outside the library);
- c.cpp, then b.cpp (a /Yu member), each with its own function's body;
- nothing: the libraries archived again unchanged;
- a.cpp, with an instantiation c.cpp also has, so that a folded group
  gains a member and c.obj gives up its copy.

After each relink:
- link.exe never fails on the folded library where it doesn't on lib.exe's
  (the stable names: LNK1236 came of renamed members), and never says
  "multiple definitions found" (the stamps: a member whose copies moved
  kept its stamp);
- where lib.exe's library relinks incrementally, so does the folded one,
  except where a member's definition of a name went from strong to weak or
  back (an edit that changes which copies fold: link.exe can't relink such
  a member incrementally), which is reported;
- it reads again no more modules than lib.exe's, plus the members
  turbolib made whose stamps changed;
- the program prints what a full link against lib.exe's library prints,
  and its PDB reads the same through DIA.

Prints one line for each check and exits with 1 if any failed.
"""
import argparse
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import run as fixture  # noqa: E402
from campaign import member_stamps, stamp_changes  # noqa: E402

LINE = re.compile(r"(\d+) new modules and (\d+) \(out of (\d+)\) modules have changed")


def facts(text):
    m = LINE.search(text)
    full = [line.strip() for line in text.splitlines() if "performing full link" in line]
    return {"changed": int(m.group(2)) if m else None, "full": full,
            "incremental": bool(m) and not full}


def relink(d, env, name, library):
    """An incremental relink: (facts, error), after a pause, so that the
    library's time is in another second than the last link's (link.exe
    compares them at that resolution, and a library rewritten within the
    same second goes unnoticed: a stale program)."""
    time.sleep(1.5)
    inc = ["/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR"]
    try:
        return facts(fixture.link(d, env, "X64", name, ["main.obj", library], inc)), None
    except RuntimeError as e:
        m = re.search(r"LNK\d+", str(e))
        return None, m.group(0) if m else "error"


def one(config, turbolib, diadump):
    d = os.path.join(fixture.WORK, f"relinks-x64-{config}")
    os.makedirs(d, exist_ok=True)
    env = fixture.vs_env(fixture.vs_path(), "amd64")
    tag = f"x64 {config}"
    print(f"== {tag}")
    fixture.compile_all(d, env, config)
    fixture.run(["lib", "/nologo", "/MACHINE:X64",
                 f"/DEF:{os.path.join(HERE, 'kernel32.def')}", "/OUT:imports.lib"], d, env)
    members = ["pch.obj", "a.obj", "b.obj", "c.obj", "zi.obj", "imports.lib"]

    def libs():
        fixture.archive(d, env, "X64", "lib", "unfolded.lib", members, False)
        before = member_stamps(os.path.join(d, "folded.lib"))
        fixture.archive(d, env, "X64", turbolib, "folded.lib", members, True)
        changed, added, removed = stamp_changes(before,
                                                member_stamps(os.path.join(d, "folded.lib")))
        made = [n for n in changed + added if n.startswith("turbolib")]
        return made, added, removed

    def reference():
        """A full link against lib.exe's library: what the program must be."""
        for ext in (".exe", ".ilk", ".pdb"):
            p = os.path.join(d, "ref" + ext)
            if os.path.exists(p):
                os.remove(p)
        fixture.link(d, env, "X64", "ref", ["main.obj", "unfolded.lib"],
                     ["/DEBUG", "/INCREMENTAL:NO"])

    def same_program(what):
        reference()
        want = fixture.program_output(d, "ref.exe")
        for name in ("inc", "incu"):
            got = fixture.program_output(d, f"{name}.exe")
            fixture.check(got == want, f"{tag}: {what}: {name} runs as a full link does",
                          f"{got!r} != {want!r}")
        fixture.compare_dia(f"{tag}: {what}: inc", diadump, os.path.join(d, "ref.pdb"),
                            os.path.join(d, "inc.pdb"))

    libs()
    for name in ("inc", "incu"):
        for ext in (".exe", ".ilk", ".pdb"):
            p = os.path.join(d, name + ext)
            if os.path.exists(p):
                os.remove(p)
    fixture.link(d, env, "X64", "inc", ["main.obj", "folded.lib"],
                 ["/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR"])
    fixture.link(d, env, "X64", "incu", ["main.obj", "unfolded.lib"],
                 ["/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR"])

    def step(what, edit, may_flip=False):
        edit()
        made, added, removed = libs()
        got, error = relink(d, env, "inc", "folded.lib")
        gotu, erroru = relink(d, env, "incu", "unfolded.lib")
        fixture.check(not error or erroru, f"{tag}: {what}: the folded library's relink fails "
                      f"only where lib.exe's does", f"{error} against {erroru}")
        if got:
            fixture.check(not any("multiple definitions" in f for f in got["full"]),
                          f"{tag}: {what}: no member keeps a copy it gave up", str(got["full"]))
        flipped = bool(got) and any("strong but is now weak" in f or "weak but is now strong" in f
                                    for f in got["full"])
        if got and gotu and gotu["incremental"]:
            if flipped and may_flip:
                fixture.known(f"{tag}: {what}: a full link",
                              "a member's copy moved to a synthesized member: its definition "
                              "went from strong to weak, which link.exe can't relink")
            else:
                fixture.check(got["incremental"], f"{tag}: {what}: an incremental relink, as "
                              f"against lib.exe's library", str(got["full"]))
                if got["incremental"]:
                    fixture.check(got["changed"] <= gotu["changed"] + len(made),
                                  f"{tag}: {what}: modules read again: no more than lib.exe's "
                                  f"plus turbolib's members whose stamps changed",
                                  f"{got['changed']} > {gotu['changed']} + {made}")
        print(f"     {what}: folded {got or error}, unfolded {gotu or erroru}; "
              f"turbolib's members changed: {made}, added {added}, removed {removed}")
        if error:
            # link.exe deleted its state: the next link is a full one.
            relink(d, env, "inc", "folded.lib")
        if erroru:
            relink(d, env, "incu", "unfolded.lib")
        same_program(what)

    step("main.cpp", lambda: fixture.compile_all(d, env, config, main_version=2, only=["main"]))

    def edit_c():
        fixture.CL_EXTRA.append("/DEXTRA_C=1")
        fixture.compile_all(d, env, config, main_version=2, only=["c"])
        fixture.CL_EXTRA.pop()
    step("c.cpp's body", edit_c)

    def edit_b():
        fixture.CL_EXTRA.append("/DEXTRA_B=1")
        fixture.compile_all(d, env, config, main_version=2, only=["b"])
        fixture.CL_EXTRA.pop()
    step("b.cpp's body (a /Yu member)", edit_b)
    step("nothing (archived again)", lambda: None)
    step("a.cpp: an instantiation c.cpp has too",
         lambda: fixture.compile_all(d, env, config, version=2, main_version=2, only=["a"]),
         may_flip=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--turbolib", default=os.path.join(fixture.ROOT, "target", "release",
                                                       "turbolib.exe"))
    ap.add_argument("--config", nargs="+", choices=list(fixture.CONFIGS), default=["od", "o2"])
    a = ap.parse_args()
    os.makedirs(fixture.WORK, exist_ok=True)
    diadump = fixture.build_diadump(fixture.vs_env(fixture.vs_path(), "amd64"))
    for config in a.config:
        one(config, os.path.abspath(a.turbolib), diadump)
    print("all passed" if not fixture.failures else f"{len(fixture.failures)} failed")
    sys.exit(1 if fixture.failures else 0)


if __name__ == "__main__":
    main()
