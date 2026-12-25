#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/arm32's mixed-* (mixed.c): an ELF program of A32 and T32
functions, whose symbols say which each is (the tests take them away). Two:
one whose addresses are relative, with unwind tables (-pic), one whose aren't (-fixed).

    LLVM_BIN=... python tools/arm32/build_mixed.py
"""

import os
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parents[1] / "testdata/arm32"
BIN = os.environ.get("LLVM_BIN", "")

LIBRARY = """int outside(const char *text, unsigned long size) { return 0; }
int elsewhere = 1;
"""


def main(work):
    def tool(name, *args):
        subprocess.run([os.path.join(BIN, name), *args], check=True, cwd=work)

    def compile(source, to, *flags):
        tool("clang", "--target=armv7a-linux-gnueabihf", "-marm", "-O2", "-ffreestanding",
             "-fno-ident", "-fno-stack-protector",
             *flags, "-c", source, "-o", to)

    (Path(work) / "library.c").write_text(LIBRARY)
    compile("library.c", "library.o", "-fPIC")
    tool("ld.lld", "--build-id=none", "-shared", "-soname", "liboutside.so", "library.o", "-o", "library.so")
    none = ["-fno-asynchronous-unwind-tables", "-fno-unwind-tables"]
    for name, code, kind in [("pic", ["-fPIC", "-funwind-tables"], "-pie"),
                             ("fixed", ["-fno-pic", *none], "-no-pie")]:
        compile(HERE / "mixed.c", "mixed.o", *code)
        tool("ld.lld", "--build-id=none", kind, "-e", "_start", "mixed.o", "library.so", "-o", OUT / f"mixed-{name}")


with tempfile.TemporaryDirectory() as work:
    main(work)
