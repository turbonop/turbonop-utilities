"""What a member read again costs an incremental relink when it keeps N
names as commons (folded: a synthesized member holds the copies) against
keeping its own COMDAT copies of them (unfolded), for several N, in a
link of a few thousand other members, which call 20 of the names each
(REFERS=1, as a program's objects use the inline functions a library's
members gave up) or none. Each relink is timed.

    python commons_cost.py
"""
import os
import shutil
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import probes  # noqa: E402
from probes import Obj, CODE, ANY, REL32, EXTERNAL, main_obj  # noqa: E402

WORK = os.path.join(probes.fixture.ROOT, "target", "fixtures", "turbolib-commons-cost")
A = b"__turbolib$anchor$cost"
OTHERS = 3000
CALL = bytes([0xE8, 0, 0, 0, 0])
RET0 = bytes([0x31, 0xC0, 0xC3])
BODY = bytes([0xC3]) + bytes([0xCC]) * 15


def giver(stamp, names, folded):
    o = Obj(stamp)
    if folded:
        o.undefined(A)
    relocations = []
    text = bytearray()
    for nm in names:
        if folded:
            o.symbol(nm, 1, 0, EXTERNAL, 0x20)
        else:
            n = o.section(b".text$mn", CODE, BODY, selection=ANY)
            o.symbol(nm, 0, n, EXTERNAL, 0x20)
        relocations.append((len(text) + 1, nm, REL32))
        text.extend(CALL)
    text.extend(RET0)
    t = o.section(b".text", CODE, bytes(text), relocations=relocations)
    o.symbol(b"own_g", 0, t, EXTERNAL, 0x20)
    return o


def synth(names):
    o = Obj(40)
    for nm in names:
        n = o.section(b".text$mn", CODE, BODY, selection=ANY)
        o.symbol(nm, 0, n, EXTERNAL, 0x20)
    o.absolute(A, 0)
    return o


def other(stamp, own, uses):
    o = Obj(stamp)
    text = bytearray()
    relocations = []
    for u in uses:
        o.undefined(u)
        relocations.append((len(text) + 1, u, REL32))
        text.extend(CALL)
    text.extend(RET0)
    t = o.section(b".text", CODE, bytes(text), relocations=relocations)
    o.symbol(own, 0, t, EXTERNAL, 0x20)
    return o


def run(n, folded, env):
    d = os.path.join(WORK, f"{n}-{'folded' if folded else 'unfolded'}")
    shutil.rmtree(d, ignore_errors=True)
    os.makedirs(d)
    names = [f"cost_name_{i}".encode() for i in range(n)]
    others = [f"own_o{i}".encode() for i in range(OTHERS)]
    for i, nm in enumerate(others):
        uses = [names[(i * 20 + k) % n] for k in range(20)] if os.environ.get("REFERS") else []
        with open(os.path.join(d, f"o{i}.obj"), "wb") as f:
            f.write(other(1000 + i, nm, uses).bytes())
    with open(os.path.join(d, "others.rsp"), "w") as f:
        f.write(" ".join(f"o{i}.obj" for i in range(OTHERS)))
    subprocess.run(["lib", "/nologo", "/OUT:others.lib", "@others.rsp"], cwd=d, env=env,
                   check=True, capture_output=True, shell=True)
    with open(os.path.join(d, "main.obj"), "wb") as f:
        f.write(main_obj([b"own_g"] + others, []).bytes())

    def library(stamp):
        objs = [("g.obj", giver(stamp, names, folded))]
        if folded:
            objs.append(("s.obj", synth(names)))
        for name, o in objs:
            with open(os.path.join(d, name), "wb") as f:
                f.write(o.bytes())
        if os.path.exists(os.path.join(d, "l.lib")):
            os.remove(os.path.join(d, "l.lib"))
        subprocess.run(["lib", "/nologo", "/OUT:l.lib"] + [x for x, _ in objs], cwd=d, env=env,
                       check=True, capture_output=True, shell=True)

    def link():
        start = time.perf_counter()
        r = subprocess.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                            "/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE", "/OUT:p.exe",
                            "main.obj", "l.lib", "others.lib"], cwd=d, env=env,
                           capture_output=True, text=True, errors="replace", shell=True)
        return time.perf_counter() - start, [l for l in r.stdout.splitlines()
                                             if "full link" in l or "changed" in l]
    library(10)
    link()
    times = []
    said = []
    for k in range(3):
        time.sleep(1.5)
        library(11 + k)
        t, said = link()
        times.append(t)
    print(f"{n:6} names, {'commons (folded)' if folded else 'own copies (unfolded)':22}: "
          f"relinks {' '.join(f'{t:.2f}' for t in times)} s  {said[:2]}", flush=True)


def curve(givers, n, env):
    """`givers` members each keep the same `n` names as commons (or, for
    the baseline, their own copies); one of them is read again."""
    for folded in (False, True):
        d = os.path.join(WORK, f"curve-{givers}-{n}-{'folded' if folded else 'unfolded'}")
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
        names = [f"cost_name_{i}".encode() for i in range(n)]

        def write(bumped):
            objs = []
            for g in range(givers):
                o = giver(10 + 7 * g + bumped * (g == 0), names, folded)
                o.symbols = [(b"own_g%d" % g if x[0] == b"own_g" else x[0],) + x[1:]
                             for x in o.symbols]
                objs.append((f"g{g}.obj", o))
            if folded:
                objs.append(("s.obj", synth(names)))
            for name, o in objs:
                with open(os.path.join(d, name), "wb") as f:
                    f.write(o.bytes())
            if os.path.exists(os.path.join(d, "l.lib")):
                os.remove(os.path.join(d, "l.lib"))
            with open(os.path.join(d, "l.rsp"), "w") as f:
                f.write(" ".join(x for x, _ in objs))
            subprocess.run(["lib", "/nologo", "/OUT:l.lib", "@l.rsp"], cwd=d, env=env,
                           check=True, capture_output=True, shell=True)
        with open(os.path.join(d, "main.obj"), "wb") as f:
            f.write(main_obj([b"own_g%d" % g for g in range(givers)], []).bytes())

        def link():
            start = time.perf_counter()
            r = subprocess.run(["link", "/nologo", "/DEBUG", "/INCREMENTAL", "/VERBOSE:INCR",
                                "/NODEFAULTLIB", "/ENTRY:main", "/SUBSYSTEM:CONSOLE",
                                "/OUT:p.exe", "main.obj", "l.lib"], cwd=d, env=env,
                               capture_output=True, text=True, errors="replace", shell=True)
            return time.perf_counter() - start, [l for l in r.stdout.splitlines()
                                                 if "full link" in l or "changed" in l]
        write(0)
        link()
        times = []
        for k in range(3):
            time.sleep(1.5)
            write(k + 1)
            t, said = link()
            times.append(t)
        print(f"givers {givers:4}, names {n:5}, {'commons' if folded else 'own copies':10}: "
              f"median {sorted(times)[1]:.3f} s {said[:1]}", flush=True)


def main():
    env = probes.fixture.vs_env(probes.fixture.vs_path(), "amd64")
    if os.environ.get("CURVE"):
        for n in (100, 1000):
            for givers in (1, 10, 100, 400):
                curve(givers, n, env)
        return
    for n in (500, 2000, 8000):
        for folded in (False, True):
            run(n, folded, env)


if __name__ == "__main__":
    main()
