#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/dwarf-tables: main.c and counts.c, linked for x86-64
Linux, their DWARF with macros and indexes in each form that clang and GCC
write; and `-later`, another version (-DLATER, and counts.c with a line
more). `.txt` beside each but those: its macros and indexes, as
llvm-dwarfdump writes them.

    python3 tools/dwarf-tables/build.py

clang, gcc, and ld.lld are run from the PATH (LLVM 21 and GCC 15 were used),
and llvm-dwarfdump, or what LLVM_DWARFDUMP names."""

import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "dwarf-tables")

CLANG = ["clang", "--target=x86_64-linux-gnu", "-fdebug-macro", "-gdwarf-aranges",
         "-fdebug-compilation-dir=."]
GCC = ["gcc", "-g3", "-fno-pic", "-fcf-protection=none", "-fdebug-prefix-map={work}=."]
PROGRAMS = {
    # .debug_macro (by index), MD5 sums, .debug_names, .debug_aranges.
    "clang5": [*CLANG, "-gdwarf-5", "-gpubnames"],
    "clang5-later": [*CLANG, "-gdwarf-5", "-gpubnames", "-DLATER"],
    # .debug_macinfo, .debug_pubnames and .debug_pubtypes.
    "clang4": [*CLANG, "-gdwarf-4", "-gpubnames"],
    "clang4-later": [*CLANG, "-gdwarf-4", "-gpubnames", "-DLATER"],
    # .debug_macro (by offset, imported), .debug_gnu_pubnames.
    "gcc5": [*GCC, "-gdwarf-5", "-ggnu-pubnames"],
    "gcc5-later": [*GCC, "-gdwarf-5", "-ggnu-pubnames", "-DLATER"],
    # GNU's .debug_macro before DWARF 5, and .debug_macinfo.
    "gcc4": [*GCC, "-gdwarf-4", "-ggnu-pubnames"],
    "gcc4-strict": [*GCC, "-gdwarf-4", "-gstrict-dwarf", "-ggnu-pubnames"],
}
SHOWN = ["--debug-macro", "--debug-aranges", "--debug-names", "--debug-pubnames",
         "--debug-pubtypes", "--debug-gnu-pubnames", "--debug-gnu-pubtypes"]


def main(work):
    os.makedirs(OUT, exist_ok=True)
    for source in ["settings.h", "main.c", "counts.c"]:
        shutil.copy(os.path.join(HERE, source), work)

    def tool(*args):
        return subprocess.run(args, check=True, cwd=work, stdout=subprocess.PIPE).stdout

    for name, compiler in PROGRAMS.items():
        options = [o.format(work=work) for o in compiler]
        if name.endswith("-later"):
            with open(os.path.join(work, "counts.c"), "a", newline="") as f:
                f.write("// Later.\n")
        else:
            shutil.copy(os.path.join(HERE, "counts.c"), work)
        for unit in ["main", "counts"]:
            tool(*options, "-O1", "-ffreestanding", "-fno-ident", "-fno-asynchronous-unwind-tables",
                 "-c", f"{unit}.c", "-o", f"{unit}.o")
        tool("ld.lld", "-e", "run", "--build-id=none", "main.o", "counts.o", "-o", name)
        shutil.copy(os.path.join(work, name), OUT)
        if name.endswith("-later"):
            continue
        shown = tool(os.environ.get("LLVM_DWARFDUMP", "llvm-dwarfdump"), *SHOWN, name)
        with open(os.path.join(OUT, f"{name}.txt"), "wb") as f:
            f.write(shown.replace(b"\r\n", b"\n"))
    # Apple's tables, of a program that another script builds.
    apple = "shop.macho.dwarf"
    shutil.copy(os.path.join(os.path.dirname(OUT), "four-formats", apple), work)
    shown = tool(os.environ.get("LLVM_DWARFDUMP", "llvm-dwarfdump"), "--apple-names",
                 "--apple-types", "--apple-namespaces", "--apple-objc", apple)
    with open(os.path.join(OUT, "apple.txt"), "wb") as f:
        f.write(shown.replace(b"\r\n", b"\n"))


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as work:
        main(work)
