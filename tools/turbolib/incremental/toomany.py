"""Where link.exe's incremental relink gives up for "too many modules
changed": a program of N modules (main.obj and N - 1 library members, each
a function main calls), linked /INCREMENTAL, then k members changed (a new
stamp and other code) and the program relinked; the smallest k that
link.exe refuses, by bisection, for several N. Prints k and k / N.

    python toomany.py [N...]
"""
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probes  # noqa: E402

WORK = os.path.join(probes.fixture.ROOT, "target", "fixtures", "turbolib-toomany")


def names(n):
    return [f"own_m{i}".encode() for i in range(n)]


def write_library(d, env, n, changed, generation):
    objs = []
    for i, nm in enumerate(names(n)):
        stamp = 1000 + i + (100000 * generation if i < changed else 0)
        o = probes.member(stamp, "code", own=nm,
                          extra=bytes([generation if i < changed else 0]) * 4)
        path = os.path.join(d, f"m{i}.obj")
        with open(path, "wb") as f:
            f.write(o.bytes())
        objs.append(f"m{i}.obj")
    rsp = os.path.join(d, "objs.rsp")
    with open(rsp, "w") as f:
        f.write("\n".join(objs))
    if os.path.exists(os.path.join(d, "l.lib")):
        os.remove(os.path.join(d, "l.lib"))
    subprocess.run(["lib", "/nologo", "/OUT:l.lib", "@objs.rsp"], cwd=d, env=env, check=True,
                   capture_output=True, shell=True)


def link(d, env):
    r = subprocess.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                        "/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "/OUT:p.exe",
                        "main.obj", "l.lib"], cwd=d, env=env, capture_output=True, text=True,
                       errors="replace", shell=True)
    text = r.stdout + r.stderr
    full = [l.strip() for l in text.splitlines() if "performing full link" in l
            or "too many" in l.lower()]
    return r.returncode, full


def refused(env, n, k):
    """Whether relinking after k of the n - 1 members changed is refused for
    too many changed modules (and the reason given, if another)."""
    d = os.path.join(WORK, f"n{n}")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    m = probes.main_obj(names(n - 1), [])
    with open(os.path.join(d, "main.obj"), "wb") as f:
        f.write(m.bytes())
    write_library(d, env, n - 1, 0, 0)
    rc, _ = link(d, env)
    assert rc == 0
    time.sleep(1.5)
    write_library(d, env, n - 1, k, 1)
    rc, full = link(d, env)
    assert rc == 0, full
    too_many = any("too many" in l.lower() for l in full)
    other = [l for l in full if "too many" not in l.lower()]
    return too_many, other


def main():
    env = probes.fixture.vs_env(probes.fixture.vs_path(), "amd64")
    for n in [int(a) for a in sys.argv[1:]] or [20, 50, 100, 200, 400, 800]:
        lo, hi = 0, n - 1  # lo: accepted; hi: refused (if at all)
        top, other = refused(env, n, hi)
        if not top:
            print(f"N={n}: every member changed is accepted {other[:1]}", flush=True)
            continue
        while hi - lo > 1:
            mid = (lo + hi) // 2
            r, other = refused(env, n, mid)
            if other:
                print(f"   N={n} k={mid}: {other[0][:100]}")
            if r:
                hi = mid
            else:
                lo = mid
        print(f"N={n}: refused from k={hi} ({100 * hi / n:.1f}% of the modules)", flush=True)


if __name__ == "__main__":
    main()
