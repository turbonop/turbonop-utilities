# SPDX-License-Identifier: Apache-2.0
"""Builds the fixtures of testdata/alike: alike.c, for every instruction set,
as an ELF program linked with a library (a stand-in of ours); and again with
a function, a constant, and a datum added (`-v2`), after which everything
has moved. And its objects (`objects`), not linked, for COFF and Mach-O too;
and each ELF one with its relocations applied by ld.lld where Hexcavator lays
it out (`-placed`).

    python3 tools/alike/build.py

LLVM's clang and ld.lld are run from LLVM_BIN, or the PATH."""

import os
import re
import shutil
import struct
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
    ("ppc", "powerpc-linux-musl", PIC, []),
    ("ppc-fixed", "powerpc-linux-musl", FIXED, []),
    ("ppc64", "powerpc64-linux-musl", PIC, []),
    ("ppc64le", "powerpc64le-linux-gnu", PIC, []),
    ("ppc64le-p10", "powerpc64le-linux-gnu", PIC, ["-mcpu=pwr10"]),
    ("riscv64", "riscv64-linux-gnu", PIC, ["-march=rv64gc"]),
    ("riscv64-fixed", "riscv64-linux-gnu", FIXED, ["-march=rv64gc"]),
    ("riscv32", "riscv32-linux-gnu", PIC, ["-march=rv32gc"]),
    ("loongarch64", "loongarch64-linux-gnu", PIC, []),
    ("loongarch64-fixed", "loongarch64-linux-gnu", FIXED, []),
]

# Objects of formats whose programs aren't built (COFF's, Mach-O's,
# WebAssembly's), and more of clang's options.
OBJECTS = [
    ("coff-x64", "x86_64-pc-windows-msvc", []),
    ("coff-x86", "i686-pc-windows-msvc", []),
    ("coff-arm64", "aarch64-pc-windows-msvc", []),
    ("coff-t32", "thumbv7-pc-windows-msvc", []),
    ("macho-x64", "x86_64-apple-macos11", []),
    ("macho-arm64", "arm64-apple-macos11", []),
    ("wasm32", "wasm32-unknown-unknown", []),
    ("wasm32-pic", "wasm32-unknown-emscripten", ["-fPIC"]),
    ("wasm64", "wasm64-unknown-unknown", []),
]

LIBRARY = """int outside(const char *text, unsigned long size) { return 0; }
int elsewhere = 1;
"""


def place(tool, source, to, work, x86):
    """Links `source` as Hexcavator lays it out: each loaded section where it
    puts it, in order from 0x1000, then what isn't defined, 64 bytes apart,
    and the global offset table, each from the next 64 KiB."""
    out = subprocess.run([os.path.join(BIN, "llvm-readelf"), "-S", "-s", "-W", source],
                         check=True, capture_output=True, text=True).stdout
    at, script, undefined = 0x1000, [], []
    for line in out.splitlines():
        section = re.match(r"\s*\[\s*(\d+)\] (\S+)\s+(\S+)\s+[0-9a-f]+ [0-9a-f]+ ([0-9a-f]+) \S+\s+(\S*)\s+\d+\s+\d+\s+(\d+)$", line)
        if section:
            _, name, _, size, flags, align = section.groups()
            if "A" in flags:
                align = max(int(align), 1)
                at = (at + align - 1) // align * align
                # (ld.lld adds an entry to ARM's index, which has no room for it.)
                where = 0x100000 if name == ".ARM.exidx" else at
                script.append(f"  {name} {where:#x} : {{ *({name}) }}")
                at += int(size, 16)
        symbol = line.split()
        if len(symbol) == 8 and symbol[6] == "UND" and symbol[7] not in ("_gp_disp", ".TOC.", "_GLOBAL_OFFSET_TABLE_"):
            undefined.append(symbol[7])
    page = 0x10000
    at = (at + page - 1) // page * page
    names = [f"--defsym={n}={at + 64 * i:#x}" for i, n in enumerate(undefined)]
    table = (at + 64 * len(undefined) + page - 1) // page * page
    # (x86's symbol for the table is at its second section, the others' at its
    # first.)
    first, second = (".got.plt", ".got") if x86 else (".got", ".got.plt")
    script.append(f"  {first} {table:#x} : {{ *({first}) }}")
    script.append(f"  {second} {table + 0x1000:#x} : {{ *({second}) }}")
    if "loongarch" in source:
        # (ld.lld takes out the filler before each aligned loop even if told
        # not to relax; without its marker, R_LARCH_ALIGN, it stays.)
        with open(source, "rb") as f:
            data = bytearray(f.read())
        relocations = re.search(r"\] \.rela\.text\s+RELA\s+\S+ (\S+) (\S+) 18", out)
        offset, size = (int(n, 16) for n in relocations.groups())
        for entry in range(offset, offset + size, 24):
            if struct.unpack_from("<I", data, entry + 8)[0] == 102:
                struct.pack_into("<I", data, entry + 8, 0)
        source = os.path.join(work, "unmarked.o")
        with open(source, "wb") as f:
            f.write(data)
    with open(os.path.join(work, "placed.ld"), "w") as f:
        f.write("SECTIONS {\n" + "\n".join(script) + "\n}\n")
    tool("ld.lld", "--build-id=none", "-no-pie", "--no-relax", "--no-toc-optimize", "--no-eh-frame-hdr", "-e", "_start",
         "-T", "placed.ld", *names, source, "-o", to)


def main(work):
    os.makedirs(OUT, exist_ok=True)

    def tool(name, *args):
        subprocess.run([os.path.join(BIN, name) if BIN else name, *args], check=True, cwd=work)

    with open(os.path.join(work, "library.c"), "w") as f:
        f.write(LIBRARY)
    # (By a relative name: no path of this machine's in what is built.)
    shutil.copy(os.path.join(HERE, "alike.c"), work)

    def objects(*names):
        path = os.path.join(OUT, "objects", *names)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        return path

    for name, target, more in OBJECTS:
        tool("clang", f"--target={target}", "-ffreestanding", "-fno-ident", "-fno-stack-protector", "-O2",
             *more, "-c", "alike.c", "-o", objects(f"{name}.o"))

    for name, target, (code, kind), more in TARGETS:
        def compile(source, to, *flags):
            tool("clang", f"--target={target}", "-ffreestanding", "-fno-ident", "-fno-stack-protector",
                 "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-O2", *more, *flags,
                 "-c", source, "-o", to)

        # (With unwind tables, as compilers make them unless told not to.)
        compile("alike.c", objects(f"{name}.o"), *code, "-funwind-tables")
        place(tool, objects(f"{name}.o"), objects("placed", f"{name}.elf"), work, name.startswith("x"))

        be8 = ["--be8"] if name.endswith("be8") else []
        compile("library.c", "library.o", "-fPIC")
        tool("ld.lld", "--build-id=none", "-shared", "-soname", "liboutside.so", *be8, "library.o", "-o", "library.so")
        for version, flags in [("", []), ("-v2", ["-DCHANGED"])]:
            compile("alike.c", "alike.o", *code, *flags)
            tool("ld.lld", "--build-id=none", *kind, "--strip-debug", "-dynamic-linker", "/lib/ld.so", "-e", "_start",
                 *be8, "alike.o", "library.so", "-o", os.path.join(OUT, f"{name}{version}.elf"))


with tempfile.TemporaryDirectory() as work:
    main(work)
