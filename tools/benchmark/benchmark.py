#!/usr/bin/env python3
"""Two builds of Hexcavator timed on the same images, in turn.

    python tools/benchmark/benchmark.py <before> <after> <image>...

Each command runs with each build, one after the other, several times; what
is compared is each build's fastest run, which other work on the machine
disturbs least. The exit code is 1 if a command became slower by more than
a quarter and by more than 50 ms, or fails and didn't. (Both are timed on one machine because
two machines, or one on two days, differ by more than that.)

.github/workflows/nightly.yml runs it, with the build of a week before.
"""

import argparse
import os
import subprocess
import sys
import time

# What is asked of each image; `{}` is it. (The images are builds of
# Hexcavator itself, so they have its `main`.)
COMMANDS = [
    ["info", "{}"],
    ["size", "{}"],
    ["size", "-d", "compileunits,symbols", "-n", "0", "{}"],
    ["symbols", "{}", "kind=function sort by file desc limit 20"],
    ["about", "{}", "hexcavator::main"],
    ["disasm", "{}", "hexcavator::main"],
    ["types", "{}"],
    ["inlines", "{}"],
    ["sourcefiles", "{}"],
    ["refs", "{}"],
    ["findings", "{}"],
    ["recommend", "{}"],
]
SLOWER = 1.25
SECONDS = 0.05


def run(program, command, image):
    """How long it took (seconds), or None if it failed."""
    arguments = [a.replace("{}", image) for a in command]
    began = time.perf_counter()
    done = subprocess.run(
        [program, *arguments], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
    )
    took = time.perf_counter() - began
    # (1: the answer is no.)
    return took if done.returncode in (0, 1) else None


def fastest(programs, command, image, times):
    """Each program's fastest run, the programs taking turns; None for one
    that failed."""
    best = [None, None]
    failed = [False, False]
    for turn in range(times + 1):
        for i, program in enumerate(programs):
            if failed[i]:
                continue
            took = run(program, command, image)
            if took is None:
                failed[i] = True
            # (The first reads the files into memory.)
            elif turn > 0:
                best[i] = took if best[i] is None else min(best[i], took)
    return [None if f else b for f, b in zip(failed, best)]


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("images", nargs="+")
    parser.add_argument("--times", type=int, default=7, help="runs of each (default: 7)")
    options = parser.parse_args()
    programs = [os.path.abspath(options.before), os.path.abspath(options.after)]
    slower = []
    print("| Image | Command | Before | After | |")
    print("| --- | --- | ---: | ---: | ---: |")
    for image in options.images:
        name = os.path.basename(image)
        for command in COMMANDS:
            shown = " ".join(a for a in command if a != "{}")
            before, after = fastest(programs, command, image, options.times)
            cells = [f"{t * 1000:.0f} ms" if t is not None else "fails" for t in (before, after)]
            note = ""
            if before is not None and after is not None:
                note = f"{after / before:.2f}×"
                if after > before * SLOWER and after - before > SECONDS:
                    note = f"**{note}**"
                    slower.append(f"{name}: {shown}: {cells[0]} before, {cells[1]} after")
            elif before is not None:
                note = "**fails**"
                slower.append(f"{name}: {shown}: fails now")
            print(f"| {name} | `{shown}` | {cells[0]} | {cells[1]} | {note} |", flush=True)
    for s in slower:
        print(f"worse: {s}", file=sys.stderr)
    return 1 if slower else 0


if __name__ == "__main__":
    sys.exit(main())
