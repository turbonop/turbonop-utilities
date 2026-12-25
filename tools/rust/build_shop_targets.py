#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds the Rust program of shop/ for other instruction sets into
testdata/rust (shop-<name>), for the tests of generic functions and panics:
Linux programs, without debug information, linked with nothing but the core
library, which is compiled here for each (rustc comes with no compiled one
of most).

Needs rustc with its sources (`rustup component add rust-src`), and
ld.lld, from LLVM_BIN's directory or the path. Its work directory is
target/fixtures/rust-shop-targets.

    LLVM_BIN=... python tools/rust/build_shop_targets.py [name...]
"""

import os
import subprocess
import sys
from pathlib import Path

TARGETS = {
    "riscv64": "riscv64gc-unknown-linux-gnu",
    "t32": "thumbv7neon-unknown-linux-gnueabihf",
    "x86": "i686-unknown-linux-gnu",
    "mipsel": "mipsel-unknown-linux-gnu",
    "ppc64le": "powerpc64le-unknown-linux-gnu",
    "ppc": "powerpc-unknown-linux-gnu",
    "loongarch64": "loongarch64-unknown-linux-gnu",
}

ROOT = Path(__file__).resolve().parents[2]
SHOP = ROOT / "tools/rust/shop"
WORK = ROOT / "target/fixtures/rust-shop-targets"
OUT = ROOT / "testdata/rust"
REGISTRY = "/home/user/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f"

# The crate rustc has every program use, for the functions its code calls
# (none here).
BUILTINS = """#![feature(compiler_builtins, no_core)]
#![allow(internal_features)]
#![compiler_builtins]
#![no_core]
"""


def output(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def build(name, target):
    work = WORK / name
    (work / "core").mkdir(parents=True, exist_ok=True)
    sysroot = Path(output("rustc", "--print", "sysroot").strip())
    library = sysroot / "lib/rustlib/src/rust/library"
    commit = next(
        line.split()[1]
        for line in output("rustc", "-vV").splitlines()
        if line.startswith("commit-hash:")
    )

    def rustc(source, crate, *options, moved=(), unstable=False):
        env = dict(os.environ)
        if unstable:
            env["RUSTC_BOOTSTRAP"] = "1"
        remaps = [(library.parent, f"/rustc/{commit}"), (work, "."), *moved]
        command = ["rustc", "--edition", "2024", "--target", target]
        command += ["--crate-name", crate, "--cap-lints", "allow"]
        command += ["-Cpanic=abort", "-Cdebuginfo=0", "-Ccodegen-units=1"]
        for old, new in remaps:
            command.append(f"--remap-path-prefix={old}={new}")
        subprocess.run([*command, *options, source], check=True, cwd=work, env=env)

    def rlib(file, crate, source, home, *options):
        rustc(source, crate, "--crate-type=rlib", "-Copt-level=1", "-Lcore",
              f"-olib{file}.rlib", *options, moved=[(SHOP, home)])

    if not (work / "core/libcore.rlib").exists():
        rustc(library / "core/src/lib.rs", "core", "--crate-type=rlib",
              "-Copt-level=s", "--out-dir=core", unstable=True)
    (work / "builtins.rs").write_text(BUILTINS)
    rustc("builtins.rs", "compiler_builtins", "--crate-type=rlib",
          "--out-dir=core", unstable=True)
    rlib("old_money", "money", SHOP / "money.rs", f"{REGISTRY}/money-0.1.4/src",
         "-Cmetadata=old")
    rlib("new_money", "money", SHOP / "money.rs", f"{REGISTRY}/money-0.2.0/src",
         "-Cmetadata=new", "--cfg=new")
    rlib("sorting", "sorting", SHOP / "sorting.rs", f"{REGISTRY}/sorting-1.4.2/src")
    rlib("pricing", "pricing", SHOP / "pricing.rs", "/home/user/shop/pricing/src",
         "--extern=money=libnew_money.rlib", "--extern=sorting=libsorting.rlib")
    libraries = ["pricing", "old_money", "new_money", "sorting"]
    rustc(SHOP / "main.rs", "shop", "--crate-type=bin", "-Copt-level=1", "-Lcore",
          "-L.", "--emit=obj", "-omain.o",
          *[f"--extern={n}=lib{n}.rlib" for n in libraries],
          moved=[(SHOP, "/home/user/shop/src")])
    lld = str(Path(os.environ["LLVM_BIN"]) / "ld.lld") if "LLVM_BIN" in os.environ else "ld.lld"
    subprocess.run(
        [lld, "-static", "--gc-sections", "--build-id=sha1", "-estart",
         "--unresolved-symbols=ignore-all", "main.o",
         *[f"lib{n}.rlib" for n in libraries], "core/libcore.rlib",
         "-o", OUT / f"shop-{name}"],
        check=True, cwd=work)


for name in sys.argv[1:] or TARGETS:
    build(name, TARGETS[name])
