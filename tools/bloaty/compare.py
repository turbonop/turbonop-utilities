"""Compares hexcavator size with bloaty, report by report, on the ELF, Mach-O, and
WebAssembly fixtures in testdata, or on the files given.

Usage: python compare.py <bloaty> <hexcavator> [--show] [--sources a;b,c]
                         [--debug-file file] [file ...]
(see README.md)

With files (real programs), each source prints how many bytes both give the
same row, both tools' times, and the rows that differ the most.

For each fixture and data source, both write CSV (every row, -n 0); rows
are compared as sets. Prints, per (fixture, sources), "same", "differs"
(with the rows only one side has, with --show), or why one side failed.
Where we differ on purpose, the size modules' docs say why (bloaty's bugs
are not copied: see baseline-divergence in the notes).
"""

import pathlib
import csv
import io
import subprocess
import sys
import time

arguments = sys.argv[1:]
show = "--show" in arguments
if show:
    arguments.remove("--show")
chosen = None
if "--sources" in arguments:
    at = arguments.index("--sources")
    chosen = arguments[at + 1].split(";")
    del arguments[at : at + 2]
debug_file = None
if "--debug-file" in arguments:
    at = arguments.index("--debug-file")
    debug_file = arguments[at + 1]
    del arguments[at : at + 2]
bloaty, hexcavator, *given = arguments
root = pathlib.Path(__file__).resolve().parents[2] / "testdata"

FILES = sorted(
    [p for p in (root / "elf").iterdir() if p.suffix in ("", ".o", ".a", ".so", ".debug", ".zlib", ".zstd", ".zdebug")]
    + [p for p in (root / "macho").iterdir() if p.suffix in ("", ".o", ".a", ".dylib", ".dwarf")]
    + [root / "wasm" / "module.wasm"]
)
SOURCES = [
    "segments", "sections", "symbols", "rawsymbols", "fullsymbols", "compileunits", "inlines",
    "armembers", "inputfiles", "sections,symbols", "segments,sections",
]


def run(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    if p.returncode != 0:
        return None, (p.stderr.strip().splitlines() or ["?"])[-1]
    rows = [line for line in p.stdout.splitlines()[1:] if line]
    return set(rows), None


def sizes(cmd):
    """The report's rows: label (a tuple, a level each) to (vm, file) bytes."""
    start = time.perf_counter()
    p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    took = time.perf_counter() - start
    if p.returncode != 0:
        return None, (p.stderr.strip().splitlines() or ["?"])[-1], took
    rows = {}
    for row in list(csv.reader(io.StringIO(p.stdout)))[1:]:
        # (Two rows of one label are possible once names are CSV-escaped.)
        vm, file = rows.get(tuple(row[:-2]), (0, 0))
        rows[tuple(row[:-2])] = (vm + int(row[-2]), file + int(row[-1]))
    return rows, None, took


def compare_program(file, source):
    debug = [f"--debug-file={debug_file}"] if debug_file else []
    b, be, bt = sizes([bloaty, *debug, file, "-d", source, "-n", "0", "--csv"])
    debug = ["-debug-file", debug_file] if debug_file else []
    h, he, ht = sizes([hexcavator, "size", *debug, file, "-d", source, "-n", "0", "-csv"])
    name = f"{pathlib.Path(file).name} {source}"
    if be or he:
        print(f"{name}: bloaty: {be or 'ok'}; hexcavator: {he or 'ok'}")
        return
    differences = []
    agree = [0, 0]
    total = [sum(v[i] for v in b.values()) for i in (0, 1)]
    for label in b.keys() | h.keys():
        x, y = b.get(label, (0, 0)), h.get(label, (0, 0))
        for i in (0, 1):
            agree[i] += min(x[i], y[i])
        if x != y:
            differences.append((max(abs(x[0] - y[0]), abs(x[1] - y[1])), label, x, y))
    percent = [100 * a / t if t else 100 for a, t in zip(agree, total)]
    print(
        f"{name}: {len(b)} rows, {len(h)} ours, {len(differences)} differ; "
        f"the same: {percent[0]:.2f}% of memory, {percent[1]:.2f}% of file; "
        f"{bt:.2f} s, {ht:.2f} s ours"
    )
    differences.sort(key=lambda d: (-d[0], d[1]))
    shown = differences if show else differences[:12]
    for _, label, x, y in shown:
        print(f"    bloaty {x[0]:>9} {x[1]:>9}   ours {y[0]:>9} {y[1]:>9}   {' | '.join(label)}")
    if len(shown) < len(differences):
        print(f"    and {len(differences) - len(shown)} more (--show)")


if given:
    for file in given:
        for source in chosen or [s for s in SOURCES if s != "inputfiles"]:
            compare_program(file, source)
    sys.exit()

counts = {"same": 0, "differs": 0, "bloaty refuses": 0, "hexcavator fails": 0, "both fail": 0}
for f in FILES:
    for s in chosen or SOURCES:
        b, be = run([bloaty, str(f), "-d", s, "-n", "0", "--csv"])
        r, re_ = run([hexcavator, "size", str(f), "-d", s, "-n", "0", "-csv"])
        name = f"{f.parent.name}/{f.name} {s}"
        if be and re_:
            counts["both fail"] += 1
            continue
        if be:
            counts["bloaty refuses"] += 1
            continue
        if re_:
            counts["hexcavator fails"] += 1
            print(f"{name}: hexcavator fails ({re_})")
            continue
        if b == r:
            counts["same"] += 1
            continue
        counts["differs"] += 1
        print(f"{name}: differs ({len(b - r)} rows only bloaty's, {len(r - b)} only ours)")
        if show:
            for row in sorted(b - r):
                print(f"    bloaty: {row}")
            for row in sorted(r - b):
                print(f"    hexcavator:   {row}")
print(counts)
