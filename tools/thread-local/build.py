#!/usr/bin/env python3
"""Builds testdata/thread-local: thread_local.c as an object of every format
and of ELF's instruction sets, not linked, some with debug information.

Run it anywhere clang is (Linux: LLVM 21 was used)."""

import os
import subprocess

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "..", "..", "testdata", "thread-local")

# Each object: its target, and what else it is built with.
OBJECTS = {
    "elf-x64": ["x86_64-linux-gnu", "-fPIC"],
    "elf-x64-debug": ["x86_64-linux-gnu", "-fPIC", "-g"],
    # (The program's own, whose offsets its linker knows.)
    "elf-x64-fixed": ["x86_64-linux-gnu", "-fno-pic"],
    "elf-x86": ["i386-linux-gnu", "-fPIC"],
    "elf-arm64": ["aarch64-linux-gnu", "-fPIC"],
    "elf-arm64-debug": ["aarch64-linux-gnu", "-fPIC", "-g"],
    "elf-arm": ["armv7-linux-gnueabihf", "-fPIC"],
    "elf-riscv64": ["riscv64-linux-gnu", "-fPIC"],
    "elf-loongarch64": ["loongarch64-linux-gnu", "-fPIC"],
    "elf-ppc64le": ["powerpc64le-linux-gnu", "-fPIC"],
    "elf-mips": ["mips-linux-gnu", "-fPIC"],
    "coff-x64": ["x86_64-pc-windows-msvc"],
    "coff-x64-debug": ["x86_64-pc-windows-msvc", "-g", "-gcodeview"],
    "coff-x86": ["i686-pc-windows-msvc"],
    "coff-arm64": ["aarch64-pc-windows-msvc"],
    "macho-arm64": ["arm64-apple-macos11"],
    "macho-arm64-debug": ["arm64-apple-macos11", "-g"],
    "macho-x64": ["x86_64-apple-macos11"],
    "wasm32": ["wasm32-unknown-unknown", "-matomics", "-mbulk-memory"],
    "wasm32-debug": ["wasm32-unknown-unknown", "-matomics", "-mbulk-memory", "-g"],
}

os.makedirs(OUT, exist_ok=True)
for name, (target, *options) in OBJECTS.items():
    # (From its own directory, by its name alone, and with no directory of
    # the debug information's: so the objects say nothing of where they were
    # built. CodeView has whole paths all the same.)
    subprocess.run(
        ["clang", f"--target={target}", *options, "-ffreestanding", "-fno-ident", "-O2",
         "-fdebug-compilation-dir=.", "-Xclang", f"-object-file-name={name}.o", "-c", "thread_local.c",
         "-o", os.path.join(OUT, f"{name}.o")],
        cwd=HERE, check=True)
