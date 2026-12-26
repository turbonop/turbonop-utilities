#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/rust/paths-x86_64-linux, a Linux program of two crates as
Cargo builds one with `debug = "line-tables-only"` and `incremental = true`:
its debug information has the last part of each function's name alone, and
its units don't name their crates. Its symbols have whole names. Identical
functions are folded.

Needs rustc, with its x86_64-unknown-linux-musl target and its linker
(rust-lld).

    python tools/rust/build_paths.py
"""

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "tools/rust/paths"
WORK = ROOT / "target/fixtures/rust-paths"
OUT = ROOT / "testdata/rust/paths-x86_64-linux"


def output(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def main():
    sysroot = Path(output("rustc", "--print", "sysroot").strip())
    host = next(
        line.split()[1]
        for line in output("rustc", "-vV").splitlines()
        if line.startswith("host:")
    )
    lld = next((sysroot / "lib/rustlib" / host / "bin").glob("rust-lld*"))
    # (To map paths needs a compiler's unstable options.)
    environment = dict(os.environ, RUSTC_BOOTSTRAP="1")
    shutil.rmtree(WORK, ignore_errors=True)
    # (Each crate's root in a package of its own, as Cargo has them.)
    for crate in ["shelf", "paths"]:
        (WORK / crate / "src").mkdir(parents=True)
        shutil.copyfile(SOURCES / f"{crate}.rs", WORK / crate / "src/lib.rs")

    def rustc(crate, *options):
        command = ["rustc", "--edition", "2024", "--crate-name", crate]
        command += ["--target", "x86_64-unknown-linux-musl", "-L", "."]
        command += ["-Cdebuginfo=line-tables-only", "-Copt-level=1", "-Cpanic=abort"]
        command += [f"-Cincremental=incremental-{crate}", "-Zunstable-options"]
        command += ["-Csymbol-mangling-version=v0"]
        command += [f"--remap-path-prefix={sysroot}=/rustc"]
        command += [f"--remap-path-prefix={WORK}=/build"]
        command += [*options, f"{crate}/src/lib.rs"]
        subprocess.run(command, check=True, cwd=WORK, env=environment)

    rustc("shelf", "--crate-type=rlib")
    rustc("paths", "--crate-type=staticlib", "--extern=shelf=libshelf.rlib")
    command = [str(lld), "-flavor", "gnu", "-static", "--build-id=sha1", "-e", "start"]
    command += ["--gc-sections", "--icf=all", "-u", "start"]
    command += ["libpaths.a", "--unresolved-symbols=ignore-all", "-o", "program"]
    subprocess.run(command, check=True, cwd=WORK)
    shutil.copyfile(WORK / "program", OUT)


main()
