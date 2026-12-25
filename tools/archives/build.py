#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/archives: main.c linked with two archives (libshapes.a of
areas.c and ledger.c; libwords.a of words.c and unused.c), for ELF, Mach-O,
and WebAssembly, with the linker's map of each, which says what is from
where. The programs have their symbols (but `-stripped`); `-debug` also debug
information, of main.c alone.

    python3 tools/archives/build.py

clang and lld are run from the PATH (LLVM 21 was used), and llvm-ar, or what
LLVM_AR names."""

import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "archives")

# Each program: its target, the compiler's options, the linker and its.
ELF = ["ld.lld", "-e", "run", "--build-id=none", "-Map=map"]
MACHO = ["ld64.lld", "-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-dylib",
         "-undefined", "dynamic_lookup", "-map", "map"]
PROGRAMS = {
    "elf-x64": ["x86_64-linux-gnu", ["-fPIC", "-ffunction-sections"], ELF],
    "elf-x64-stripped": ["x86_64-linux-gnu", ["-fPIC"], [*ELF, "-s"]],
    "elf-x64-debug": ["x86_64-linux-gnu", ["-fno-pic"], ELF],
    "elf-arm64": ["aarch64-linux-gnu", ["-fPIC"], ELF],
    # (Its linker makes code shorter.)
    "elf-riscv64": ["riscv64-linux-gnu", ["-march=rv64gc", "-fno-pic", "-mcmodel=medany"], ELF],
    "macho-arm64": ["arm64-apple-macos11", [], MACHO],
    "wasm32": ["wasm32-unknown-unknown", [],
               ["wasm-ld", "--no-entry", "--export=run", "-Map=map"]],
}


def main(work):
    os.makedirs(OUT, exist_ok=True)

    def tool(*args):
        subprocess.run(args, check=True, cwd=work)

    for source in ["main.c", "areas.c", "ledger.c", "words.c", "unused.c"]:
        shutil.copy(os.path.join(HERE, source), work)
    for name, (target, options, linker) in PROGRAMS.items():
        def compiled(source, to, *more):
            tool("clang", f"--target={target}", "-ffreestanding", "-fno-ident", "-O2",
                 "-fdebug-compilation-dir=.", *options, *more, "-c", source, "-o", to)
            return to

        def archive(name, *members):
            if os.path.exists(os.path.join(work, name)):
                os.remove(os.path.join(work, name))
            tool(os.environ.get("LLVM_AR", "llvm-ar"), "rcsD", name, *members)
            shutil.copy(os.path.join(work, name), out)

        out = os.path.join(OUT, name)
        os.makedirs(out, exist_ok=True)
        compiled("main.c", "main.o", *(["-g"] if name.endswith("debug") else []))
        archive("libshapes.a", compiled("areas.c", "areas.o"), compiled("ledger.c", "ledger.o"))
        archive("libwords.a", compiled("words.c", "words.o"), compiled("unused.c", "unused.o"))
        tool(*linker, "main.o", "libshapes.a", "libwords.a", "-o", "program")
        shutil.copy(os.path.join(work, "program"), out)
        shutil.copy(os.path.join(work, "map"), os.path.join(out, "program.map.txt"))
        archive("libwords-later.a", compiled("words.c", "words.o", "-DLATER"), "unused.o")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        main(directory)
