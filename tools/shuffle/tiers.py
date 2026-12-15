# SPDX-License-Identifier: Apache-2.0
"""Images shuffled in tiers A, B, and C (docs/raising-images.md, *Moving
in tiers B and C*): how much of each moves, whether it still works, and
whether tiers B and C move it as tier A does.

    python tools/shuffle/tiers.py --work <dir> [--seeds 1,2] [--arch x64,arm64,x86]
    python tools/shuffle/tiers.py --work <dir> --images <image>... [--no-run]

Without --images, each of run.py's MSVC builds (eh.cpp with FH4 and FH3,
seh.c; /O2 /Zi and /Od /Z7) is linked as roads.py links it (the static
CRT's libraries by path, /Brepro, /OPT:REF, /OPT:NOICF), by link.exe and
by turbonop-link, with /DEBUGTYPE:CV,FIXUP, and by link.exe without the
FIXUP stream. With --images, the images given (each with its PDB beside
it, if it has one).

Each image is shuffled (`turbonop-shuffle --tier T`) in tier A where its
PDB has a FIXUP stream, in tier B where it has a PDB, and in tier C, with
seed 0 and each seed given. Seed 0 must give the image's bytes. For each
other seed, `turbonop-shuffle check` must find no difference (unwinding,
and, with a PDB, lines and inline frames), and a program built here
must print what the original prints (x64's and x86's, x86's under WOW64;
with --images, nothing is run unless
--run says how: `--run "<arguments>"`, run in the image's directory; never
use it for programs not built here). Each tier B or C shuffle is compared
with tier A's of the same image and seed: of the functions both moved,
how many moved the same way (their code in the same order). Tier B, with
the PDB, must leave at least as large a share of its code free to move as
tier C (docs/raising-images.md, *Free to move*). Prints a line per
shuffle, then per tier the share of code bytes and blocks free to move
and of the reorderable functions reordered, and exits 1 if anything
failed.
"""

import argparse
import os
import shlex
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from roads import LIBRARIES, find_library, fresh  # noqa: E402
from run import ROOT, builds, run, vs_environment  # noqa: E402


def has_fixup(pdb):
    """Whether the PDB `pdb` has a FIXUP stream: its DBI's optional debug
    header's slot 2 names a stream. (Read with the MSF's directory.)"""
    import struct

    try:
        data = open(pdb, "rb").read()
    except OSError:
        return False
    if not data.startswith(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0"):
        return False
    block_size, _, _, directory_size, _, map_block = struct.unpack_from("<6I", data, 32)

    def block(b):
        return data[b * block_size:(b + 1) * block_size]

    n = (directory_size + block_size - 1) // block_size
    blocks = struct.unpack_from(f"<{n}I", block(map_block))
    directory = b"".join(block(b) for b in blocks)[:directory_size]
    streams = struct.unpack_from("<I", directory)[0]
    sizes = struct.unpack_from(f"<{streams}I", directory, 4)
    at = 4 + 4 * streams
    stream_blocks = []
    for size in sizes:
        k = 0 if size == 0xFFFFFFFF else (size + block_size - 1) // block_size
        stream_blocks.append(struct.unpack_from(f"<{k}I", directory, at))
        at += 4 * k
    if len(sizes) <= 3 or sizes[3] == 0xFFFFFFFF:
        return False
    dbi = b"".join(block(b) for b in stream_blocks[3])[: sizes[3]]
    # (The header's substream sizes: modules, contributions, section map,
    # sources, type server map, then the optional debug header's at 48 and
    # the EC substream's at 52; the debug header follows the EC substream.)
    modules, contributions, section_map, sources, type_servers = struct.unpack_from(
        "<5i", dbi, 24)
    optional, ec = struct.unpack_from("<2i", dbi, 48)
    start = 64 + modules + contributions + section_map + sources + type_servers + ec
    if optional < 6:
        return False
    return struct.unpack_from("<H", dbi, start + 4)[0] != 0xFFFF


def moves_of(path):
    """A moves file's functions: old RVA -> its pieces (old, new, length)."""
    out = {}
    if not os.path.exists(path):
        return out
    for line in open(path, encoding="utf-8", errors="replace"):
        f = line.rstrip("\n").split("\t")
        if len(f) == 11:
            out[int(f[9], 16)] = f[7]
    return out


def numbers(stderr):
    """(functions, moved) from turbonop-shuffle's summary."""
    import re

    for line in stderr.splitlines():
        m = re.search(r"tier (\w): (\d+) functions, (\d+) moved", line)
        if m:
            return int(m.group(2)), int(m.group(3))
    return None, None


def freedom(stderr):
    """How free the shuffle was, from turbonop-shuffle's lines: (free code
    bytes, code bytes, free blocks, blocks, reorderable functions, those
    reordered); None without them (seed 0)."""
    import re

    a = re.search(r"free to move: \S+ of code bytes \((\d+) of (\d+)\), \S+ of blocks "
                  r"\((\d+) of (\d+)\)", stderr)
    b = re.search(r"reorderable functions: (\d+), \d+ free, (\d+) reordered", stderr)
    if not a or not b:
        return None
    return tuple(int(x) for x in a.groups() + b.groups())


def shuffle_tiers(shuffle, image, pdb, out, seeds, expected, run_args, env, rows, name):
    """Shuffles `image` in each tier it allows, for seed 0 and `seeds`.
    Whether any failed."""
    failed = False
    tiers = (["A"] if pdb and has_fixup(pdb) else []) + (["B"] if pdb else []) + ["C"]
    for seed in [0] + seeds:
        a_moves = None
        free = {}
        for tier in tiers:
            d = os.path.join(out, f"{tier}-seed{seed}")
            os.makedirs(d, exist_ok=True)
            base = os.path.basename(image)
            shuffled = os.path.join(d, base)
            moves = os.path.join(d, base + ".moves")
            command = [shuffle, "--seed", str(seed), "--tier", tier, "--out", d,
                       "--moves", moves, image]
            if pdb and tier != "C":
                command += ["--pdb", pdb]
            r = subprocess.run(command, capture_output=True, text=True)
            status = []
            functions, moved = numbers(r.stderr)
            f = freedom(r.stderr)
            if f is not None:
                free[tier] = f
                status.append(f"free: {100.0 * f[0] / max(f[1], 1):.1f}% of code bytes, "
                              f"{100.0 * f[2] / max(f[3], 1):.1f}% of blocks; "
                              f"{f[5]} of {f[4]} reorderable reordered")
            if r.returncode != 0:
                status.append("SHUFFLE FAILED: " + r.stderr.strip()[-300:])
                failed = True
            elif seed == 0:
                same = open(image, "rb").read() == open(shuffled, "rb").read()
                status.append("identical" if same else "DIFFERS")
                failed |= not same
            else:
                if expected is not None:
                    got = subprocess.run([shuffled, *run_args], capture_output=True, text=True,
                                         cwd=os.path.dirname(image), env=env)
                    same = got.stdout == expected[0] and got.returncode == expected[1]
                    status.append("same output" if same
                                  else f"OUTPUT DIFFERS (exit {got.returncode})")
                    failed |= not same
                c = subprocess.run([shuffle, "check", image, shuffled, moves],
                                   capture_output=True, text=True)
                status.append(c.stdout.splitlines()[0] if c.stdout else c.stderr.strip())
                if c.returncode != 0:
                    status.append("CHECK FAILED")
                    failed = True
                m = moves_of(moves)
                if tier == "A":
                    a_moves = m
                elif a_moves is not None:
                    both = [rva for rva in m if rva in a_moves]
                    same = sum(1 for rva in both if m[rva] == a_moves[rva])
                    status.append(f"against tier A: {len(both)} moved by both, {same} the same "
                                  f"way, {len(m) - len(both)} by this tier alone")
            # (As shares: tier C may take for code what tier B knows is data.)
            if (tier == "C" and "B" in free and "C" in free
                    and free["B"][0] * free["C"][1] < free["C"][0] * free["B"][1]):
                status.append("TIER B LEAVES LESS FREE THAN TIER C")
                failed = True
            rows.append((name, tier, seed, functions, moved, free.get(tier)))
            print(f"{name:32} tier {tier} seed {seed}: {functions} functions, {moved} moved; "
                  + "; ".join(status), flush=True)
    return failed


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--work", required=True)
    parser.add_argument("--seeds", default="1,2")
    parser.add_argument("--arch", default="x64,arm64")
    parser.add_argument("--images", nargs="*")
    parser.add_argument("--run", help="with --images: the arguments to run each shuffled "
                        "image with, and compare its output with the original's")
    parser.add_argument("--only", help="only the programs whose names start so")
    parser.add_argument("--no-build", action="store_true", help="use the tools as built")
    args = parser.parse_args()
    seeds = [int(s) for s in args.seeds.split(",") if s]
    work = os.path.abspath(args.work)
    os.makedirs(work, exist_ok=True)
    target = os.environ.get("CARGO_TARGET_DIR") or os.path.join(ROOT, "target")
    build = ["-p", "turbonop-shuffle"] + ([] if args.images else ["-p", "turbonop-link"])
    if not args.no_build:
        subprocess.check_call(["cargo", "build", "--release", *build], cwd=ROOT)
    shuffle = os.path.join(target, "release", "turbonop-shuffle.exe")
    turbonop_link = os.path.join(target, "release", "turbonop-link.exe")
    failed = False
    rows = []
    if args.images:
        run_args = shlex.split(args.run) if args.run is not None else None
        for image in args.images:
            image = os.path.abspath(image)
            pdb = os.path.splitext(image)[0] + ".pdb"
            pdb = pdb if os.path.exists(pdb) else None
            expected = None
            if run_args is not None:
                r = subprocess.run([image, *run_args], capture_output=True, text=True,
                                   cwd=os.path.dirname(image))
                expected = (r.stdout, r.returncode)
            out = os.path.join(work, os.path.basename(image))
            shutil.rmtree(out, ignore_errors=True)
            failed |= shuffle_tiers(shuffle, image, pdb, out, seeds, expected, run_args or [],
                                    None, rows, os.path.basename(image))
    else:
        for arch in args.arch.split(","):
            env = vs_environment(
                {"x64": "amd64", "arm64": "amd64_arm64", "x86": "amd64_x86"}[arch])
            runs = arch in ("x64", "x86")
            libraries = [find_library(n, env) for n in LIBRARIES]
            for name, compiler, source, flags in builds(arch, None):
                if args.only and not name.startswith(args.only):
                    continue
                d = os.path.join(work, arch, name)
                os.makedirs(d, exist_ok=True)
                obj = os.path.join(d, os.path.splitext(source)[0] + ".obj")
                run([compiler, "/nologo", "/c", "/Brepro", *flags, f"/Fd{d}\\vc.pdb",
                     f"/Fo{obj}", os.path.join(HERE, source)], env, d)
                common = ["/nologo", "/DEBUG:FULL", "/INCREMENTAL:NO", "/Brepro", "/OPT:REF",
                          "/OPT:NOICF", "/NODEFAULTLIB", "/PDBALTPATH:prog.pdb", obj, *libraries]
                for tag, linker, debugtype in [
                    ("link", "link.exe", ["/DEBUGTYPE:CV,FIXUP"]),
                    ("tlink", turbonop_link, ["/DEBUGTYPE:CV,FIXUP"]),
                    ("link-nofixup", "link.exe", []),
                ]:
                    out = os.path.join(d, tag)
                    fresh(out)
                    image = os.path.join(out, "prog.exe")
                    pdb = os.path.join(out, "prog.pdb")
                    run([linker, *common, *debugtype, f"/OUT:{image}", f"/PDB:{pdb}"], env, d)
                    expected = None
                    if runs:
                        r = run([image], env, d, capture=True)
                        expected = (r.stdout, r.returncode)
                    failed |= shuffle_tiers(shuffle, image, pdb, os.path.join(d, tag + "-tiers"),
                                            seeds, expected, [], env, rows,
                                            f"{arch} {name} {tag}")
    # Per tier, over every shuffle with a seed: the code free to move, the
    # reorderable functions reordered, and the functions moved.
    totals = {}
    for _, tier, seed, functions, moved, free in rows:
        if seed != 0 and functions is not None:
            t = totals.setdefault(tier, [0] * 8)
            t[0] += functions
            t[1] += moved
            for k, v in enumerate(free or ()):
                t[2 + k] += v

    def share(part, whole):
        return 100.0 * part / whole if whole else 0.0

    for tier, t in sorted(totals.items()):
        print(f"tier {tier}: free to move {share(t[2], t[3]):.1f}% of code bytes "
              f"({t[2]} of {t[3]}), {share(t[4], t[5]):.1f}% of blocks; "
              f"{t[7]} of {t[6]} reorderable functions reordered ({share(t[7], t[6]):.1f}%); "
              f"{t[1]} of {t[0]} functions moved ({share(t[1], t[0]):.1f}%)")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
