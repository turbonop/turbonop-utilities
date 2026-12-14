"""What turbonop-link's tests never run: the lines missed in each of the
linker's files, and the runs of lines missed with the functions they're in.

    python -I coverage.py --llvm-tools <dir> --target <dir> [--test <name> ...]
                          [--at-least N] [file.rs ...]

Builds the linker's tests with `-Cinstrument-coverage` into `--target` (a
directory of its own, outside the repository), runs them, and reads the
profiles with rustc's own LLVM tools: `--llvm-tools` is the directory with
llvm-cov and llvm-profdata of the toolchain's `llvm-tools` component (its
version must be rustc's LLVM's).

`--test` runs only those test binaries (`rules`, `relinks`, `it`, or `lib`,
the unit tests): what each covers alone. Files named list their runs of at
least N lines missed (6); with none named, only the table is printed.

A test's links in processes of their own count. The program itself
(`turbonop-link.exe`) ends without cleaning up, so what only it runs (its
`main.rs`) always reads as missed.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys

REPOSITORY = pathlib.Path(__file__).resolve().parents[2]
SOURCES = REPOSITORY / "crates" / "link" / "linker" / "src"
FUNCTION = re.compile(r"\s*(?:pub(?:\([^)]*\))? )?(?:const )?(?:unsafe )?fn (\w+)")


def run_tests(target, tests):
    """Builds and runs the tests: their executables, their profiles' directory."""
    profiles = target / "profiles"
    shutil.rmtree(profiles, ignore_errors=True)
    profiles.mkdir(parents=True)
    environment = dict(
        os.environ,
        CARGO_TARGET_DIR=str(target),
        RUSTFLAGS="-Cinstrument-coverage",
        # (A file for each process, up to 8 of them merged into each.)
        LLVM_PROFILE_FILE=str(profiles / "%p-%8m.profraw"),
    )
    command = ["cargo", "test", "-p", "turbonop-linker"]
    for test in tests:
        command += ["--lib"] if test == "lib" else ["--test", test]
    build = subprocess.run(
        command + ["--no-run", "--message-format=json"],
        cwd=REPOSITORY, env=environment, stdout=subprocess.PIPE, check=True,
    )
    messages = [json.loads(line) for line in build.stdout.splitlines() if line.startswith(b"{")]
    programs = [m["executable"] for m in messages if m.get("executable") and m["profile"]["test"]]
    for program in programs:
        # (Where cargo runs a test: in its package's directory.)
        subprocess.run([program, "-q"], cwd=SOURCES.parent, env=environment, check=True,
                       stdout=subprocess.DEVNULL)
    return programs, profiles


def coverage(tools, target, programs, profiles):
    """llvm-cov's account of the linker's files: {name: file}."""
    merged = target / "coverage.profdata"
    inputs = target / "profiles.txt"
    inputs.write_text("\n".join(str(p) for p in profiles.glob("*.profraw")))
    subprocess.run([tools / "llvm-profdata", "merge", "-sparse", "-f", inputs, "-o", merged], check=True)
    objects = [programs[0]] + [word for p in programs[1:] for word in ("-object", p)]
    out = subprocess.run(
        [tools / "llvm-cov", "export", "-format=text", f"-instr-profile={merged}", *objects],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True,
    )
    files = {}
    for file in json.loads(out.stdout)["data"][0]["files"]:
        path = pathlib.Path(file["filename"])
        if path.is_relative_to(SOURCES):
            files[path.relative_to(SOURCES).as_posix()] = file
    return files


def missed_runs(name, file):
    """The runs of lines of `file` never run: (first, last, how many)."""
    source = (SOURCES / name).read_text(encoding="utf-8").splitlines()
    most = {}
    segments = file["segments"]
    # (A segment: line, column, count, whether it has one, whether a region
    # starts, whether it's a gap between two.)
    for this, after in zip(segments, segments[1:] + segments[-1:]):
        if this[3] and not this[5]:
            for line in range(this[0], after[0] + 1):
                most[line] = max(most.get(line, 0), this[2])
    runs = []
    for line in sorted(most):
        if most[line] or source[line - 1].strip() in ("", "{", "}"):
            continue
        if runs and line - runs[-1][1] <= 3:
            runs[-1][1] = line
            runs[-1][2] += 1
        else:
            runs.append([line, line, 1])
    return source, runs


def function_at(source, line):
    """The name of the function that line `line` (from 1) is in."""
    for text in reversed(source[:line]):
        if found := FUNCTION.match(text):
            return found[1]
    return "?"


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    parser.add_argument("--llvm-tools", type=pathlib.Path, required=True)
    parser.add_argument("--target", type=pathlib.Path, required=True)
    parser.add_argument("--test", action="append", default=[])
    parser.add_argument("--at-least", type=int, default=6)
    parser.add_argument("files", nargs="*")
    options = parser.parse_args()
    target = options.target.resolve()
    if target.is_relative_to(REPOSITORY):
        sys.exit("--target is inside the repository")
    programs, profiles = run_tests(target, options.test)
    files = coverage(options.llvm_tools.resolve(), target, programs, profiles)
    unknown = [name for name in options.files if name not in files]
    if unknown:
        sys.exit(f"no such file of the linker's: {', '.join(unknown)}")

    rows = []
    for name, file in files.items():
        lines = file["summary"]["lines"]
        rows.append((lines["count"] - lines["covered"], lines["count"], name))
    rows.append((sum(r[0] for r in rows), sum(r[1] for r in rows), "all of them"))
    print(f"{'missed':>7} {'of':>7} {'run':>7}")
    for missed, count, name in sorted(rows, reverse=True):
        print(f"{missed:7} {count:7} {100 - 100 * missed / max(count, 1):6.1f}%  {name}")

    for name in options.files:
        source, runs = missed_runs(name, files[name])
        print(f"\n{name}")
        for first, last, count in runs:
            if count >= options.at_least:
                text = source[first - 1].strip()[:70]
                print(f"  {first}-{last} ({count}) in {function_at(source, first)}: {text}")


if __name__ == "__main__":
    main()
