#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/rust/statics-x86_64-linux, for the tests of whose a Rust
static is where only line tables say what is in a unit: a Linux program of
three crates, linked with nothing else. `prices` is one codegen unit; `stock`
is several, one of them of statics only, which has no debug information;
`statics` is the program. statics-legacy-x86_64-linux is the same, with
legacy mangled names.

Needs rustc, with its x86_64-unknown-linux-musl target and its linker
(rust-lld). `--map` also writes the linker's maps, which say whose each static
is, to its work directory, target/fixtures/rust-statics.

    python tools/rust/build_statics.py [--map]
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SOURCES = ROOT / "tools/rust/statics"
WORK = ROOT / "target/fixtures/rust-statics"
OUT = ROOT / "testdata/rust"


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
    # (Legacy names need a compiler's unstable options.)
    environment = dict(os.environ, RUSTC_BOOTSTRAP="1")
    for name, mangling in [("statics", "v0"), ("statics-legacy", "legacy")]:
        work = WORK / name
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)

        def rustc(crate, units, *options):
            command = ["rustc", "--edition", "2024", "--crate-name", crate]
            command += ["--target", "x86_64-unknown-linux-musl", "-L", "."]
            command += ["-Cdebuginfo=line-tables-only", "-Copt-level=1", "-Cpanic=abort"]
            command += [f"-Ccodegen-units={units}", "-Zunstable-options"]
            command += [f"-Csymbol-mangling-version={mangling}"]
            command += [f"--remap-path-prefix={sysroot}=/rustc"]
            command += [f"--remap-path-prefix={SOURCES}=.", f"--remap-path-prefix={work}=."]
            command += [*options, str(SOURCES / f"{crate}.rs")]
            subprocess.run(command, check=True, cwd=work, env=environment)

        rustc("prices", 1, "--crate-type=rlib")
        rustc("stock", 4, "--crate-type=rlib")
        uses = ["--extern=prices=libprices.rlib", "--extern=stock=libstock.rlib"]
        rustc("statics", 1, "--emit=obj", *uses)
        command = [str(lld), "-flavor", "gnu", "-static", "--build-id=sha1", "-e", "start"]
        command += ["statics.o", "libstock.rlib", "libprices.rlib"]
        command += ["--unresolved-symbols=ignore-all", "-o", "program"]
        if "--map" in sys.argv:
            command.append("-Map=program.map")
        subprocess.run(command, check=True, cwd=work)
        shutil.copyfile(work / "program", OUT / f"{name}-x86_64-linux")


main()
