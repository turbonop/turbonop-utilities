# SPDX-License-Identifier: Apache-2.0
"""Builds the fixtures of testdata/alike: alike.c, for every instruction set,
as an ELF program linked with a library (a stand-in of ours); and again with
a function, a constant, and a datum added (`-v2`), after which everything
has moved.

    python3 tools/alike/build.py

LLVM's clang and ld.lld are run from LLVM_BIN, or the PATH."""

import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "alike")
BIN = os.environ.get("LLVM_BIN", "")

PIC, FIXED = (["-fPIC"], ["-pie"]), (["-fno-pic"], ["-no-pie"])

# Each one's name, target, how it is linked, and more of clang's options.
TARGETS = [
    ("x64", "x86_64-linux-gnu", PIC, []),
    ("x64-fixed", "x86_64-linux-gnu", FIXED, []),
    ("x86", "i686-linux-gnu", PIC, []),
    ("x86-fixed", "i686-linux-gnu", FIXED, []),
    ("arm64", "aarch64-linux-gnu", PIC, []),
    ("a32", "armv7a-linux-gnueabihf", PIC, ["-marm"]),
    ("a32-fixed", "armv7a-linux-gnueabihf", FIXED, ["-marm"]),
    ("a32-v5", "armv5te-linux-gnueabi", FIXED, ["-marm"]),
    ("a32-be8", "armebv7a-linux-gnueabihf", PIC, ["-marm"]),
    ("t32", "armv7a-linux-gnueabihf", PIC, ["-mthumb"]),
    ("t32-fixed", "armv7a-linux-gnueabihf", FIXED, ["-mthumb"]),
    ("mips", "mips-linux-gnu", PIC, ["-mips32r2"]),
    ("mipsel-fixed", "mipsel-linux-gnu", FIXED, ["-mips32r2"]),
    ("mips64el", "mips64el-linux-gnuabi64", PIC, ["-mips64r2"]),
    ("ppc", "powerpc-linux-gnu", PIC, []),
    ("ppc-fixed", "powerpc-linux-gnu", FIXED, []),
    ("ppc64", "powerpc64-linux-musl", PIC, []),
    ("ppc64le", "powerpc64le-linux-gnu", PIC, []),
    ("ppc64le-p10", "powerpc64le-linux-gnu", PIC, ["-mcpu=pwr10"]),
    ("riscv64", "riscv64-linux-gnu", PIC, ["-march=rv64gc"]),
    ("riscv64-fixed", "riscv64-linux-gnu", FIXED, ["-march=rv64gc"]),
    ("riscv32", "riscv32-linux-gnu", PIC, ["-march=rv32gc"]),
    ("loongarch64", "loongarch64-linux-gnu", PIC, []),
    ("loongarch64-fixed", "loongarch64-linux-gnu", FIXED, []),
]

LIBRARY = """int outside(const char *text, unsigned long size) { return 0; }
int elsewhere = 1;
"""


def main(work):
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)

    def tool(name, *args):
        subprocess.run([os.path.join(BIN, name) if BIN else name, *args], check=True, cwd=work)

    with open(os.path.join(work, "library.c"), "w") as f:
        f.write(LIBRARY)
    # (By a relative name: no path of this machine's in what is built.)
    shutil.copy(os.path.join(HERE, "alike.c"), work)

    for name, target, (code, kind), more in TARGETS:
        def compile(source, to, *flags):
            tool("clang", f"--target={target}", "-ffreestanding", "-fno-ident", "-fno-stack-protector",
                 "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-O2", *more, *flags,
                 "-c", source, "-o", to)

        be8 = ["--be8"] if name.endswith("be8") else []
        compile("library.c", "library.o", "-fPIC")
        tool("ld.lld", "--build-id=none", "-shared", "-soname", "liboutside.so", *be8, "library.o", "-o", "library.so")
        for version, flags in [("", []), ("-v2", ["-DCHANGED"])]:
            compile("alike.c", "alike.o", *code, *flags)
            tool("ld.lld", "--build-id=none", *kind, "--strip-debug", "-dynamic-linker", "/lib/ld.so", "-e", "_start",
                 *be8, "alike.o", "library.so", "-o", os.path.join(OUT, f"{name}{version}.elf"))


with tempfile.TemporaryDirectory() as work:
    main(work)
