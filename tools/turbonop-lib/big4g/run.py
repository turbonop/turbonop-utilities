"""A library past 4 GiB unfolded that folding brings under it: turbonop-lib's
rescue of a library that lib.exe can't write (LNK1248).

    python run.py <turbonop-lib.exe> [--work DIR] [--keep] [--copies N] [--mib M]

It writes one x64 COFF object holding a COMDAT function of M MiB (64 by
default) of `int3`s, `big`, and N hard links to it (68 by default: 4.25
GiB of members, but one file's worth of disk), then makes a library of
the links with turbonop-lib:

    plain    no folding: fails, LNK1248, as lib.exe does
    folded   --fold=identical (the self-check on, by default): written,
             one copy of `big`, under 4 GiB, and the self-check passed
             against the original read member by member
    links    the same with verify=links
    failed   --inject-failure=verify: no fallback can be written, so it
             fails with LNK1248, saying why the folded library wasn't used

Every run has a timeout; the work directory (a temporary one unless
--work) is deleted at the end unless --keep. Nothing it makes is kept in
the repository: the generator is all there is.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile

TIMEOUT = 1800
GIB4 = 0xFFFFFFFF


def obj(mib):
    """An x64 object: `.text$mn`, a COMDAT (any) of `mib` MiB, defining `big`."""
    code = b"\xcc" * (mib << 20)
    sections = 1
    header_size = 20 + 40 * sections
    data_at = header_size
    symtab_at = data_at + len(code)
    # Symbols: the section symbol (with its definition), then `big`.
    strings = b""
    def name8(n):
        nonlocal strings
        if len(n) <= 8:
            return n.ljust(8, b"\0")
        off = 4 + len(strings)
        strings += n + b"\0"
        return struct.pack("<II", 0, off)
    characteristics = 0x60000020 | 0x1000 | 0x00500000  # code, rx, COMDAT, align 16
    header = struct.pack("<HHIIIHH", 0x8664, sections, 0, symtab_at, 3, 0, 0)
    section = name8(b".text$mn") + struct.pack(
        "<IIIIIIHHI", 0, 0, len(code), data_at, 0, 0, 0, 0, characteristics)
    sym = name8(b".text$mn") + struct.pack("<IhHBB", 0, 1, 0, 3, 1)
    aux = struct.pack("<IHHIHBB", len(code), 0, 0, 0, 0, 2, 0) + b"\0" * 2
    big = name8(b"big") + struct.pack("<IhHBB", 0, 1, 0x20, 2, 0)
    table = struct.pack("<I", 4 + len(strings)) + strings
    return header + section + code + sym + aux + big + table


def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=TIMEOUT, **kw)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("turbonop_lib", metavar="turbonop-lib")
    ap.add_argument("--work")
    ap.add_argument("--keep", action="store_true")
    ap.add_argument("--copies", type=int, default=68)
    ap.add_argument("--mib", type=int, default=64)
    a = ap.parse_args()
    if not os.path.isfile(a.turbonop_lib):
        sys.exit(f"{a.turbonop_lib}: not found")
    work = a.work or tempfile.mkdtemp(prefix="turbonop-lib-big4g-")
    os.makedirs(work, exist_ok=True)
    bad = 0
    try:
        first = os.path.join(work, "m0.obj")
        with open(first, "wb") as f:
            f.write(obj(a.mib))
        names = ["m0.obj"]
        for i in range(1, a.copies):
            n = f"m{i}.obj"
            p = os.path.join(work, n)
            if os.path.exists(p):
                os.remove(p)
            os.link(first, p)
            names.append(n)
        total = sum(os.path.getsize(os.path.join(work, n)) for n in names)
        print(f"{len(names)} members, {total} bytes ({total / 2**30:.2f} GiB)")
        if total <= GIB4:
            sys.exit("the members fit in 4 GiB: raise --copies or --mib")

        def lib(out, *options):
            env = dict(os.environ)
            env.pop("_LIB_", None)
            cmd = [a.turbonop_lib, "lib", "/nologo", "/Brepro", "/MACHINE:X64", f"/OUT:{out}", *names,
                   *[f"/TURBONOP:{o}" for o in options]]
            r = run(cmd, cwd=work, env=env)
            path = os.path.join(work, out)
            size = os.path.getsize(path) if os.path.exists(path) else None
            return r, size

        def check(what, ok, r):
            nonlocal bad
            print(f"{what}: {'ok' if ok else 'FAILED'}")
            if not ok:
                bad += 1
                print(r.stdout + r.stderr)

        r, size = lib("plain.lib")
        check("plain: LNK1248, nothing written", r.returncode != 0 and "LNK1248" in r.stdout
              and size is None, r)
        for mode in ["full", "links"]:
            out = f"folded-{mode}.lib"
            r, size = lib(out, "fold=identical", f"verify={mode}", "stats")
            ok = (r.returncode == 0 and size is not None and size < GIB4
                  and "warning" not in r.stdout and "self-check" in r.stdout)
            check(f"folded, verify={mode}: written, {size} bytes", ok, r)
            if size is not None:
                listed = run([a.turbonop_lib, "lib", "/nologo", "/LIST", out], cwd=work).stdout.split()
                check(f"folded, verify={mode}: {len(listed)} members, one synthesized",
                      len(listed) == len(names) + 1
                      and sum(n.startswith("turbonop-lib") for n in listed) == 1, r)
                os.remove(os.path.join(work, out))
        r, size = lib("failed.lib", "fold=identical", "inject-failure=verify")
        check("self-check failed: LNK1248, why, nothing written",
              r.returncode != 0 and "LNK1248" in r.stdout and "injected failure" in r.stdout
              and size is None, r)
        r, size = lib("failed.lib", "fold=identical", "inject-failure=panic")
        check("folding panicked: LNK1248, why, nothing written",
              r.returncode != 0 and "LNK1248" in r.stdout and "injected panic" in r.stdout
              and size is None, r)
    finally:
        if not a.keep:
            shutil.rmtree(work, ignore_errors=True)
    print(f"{bad} failures")
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
