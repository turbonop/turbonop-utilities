# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/wasm/library.a, a static library of two WebAssembly
objects (library-one.c and library-two.c) that refer to each other's.

    python3 tools/wasm/build-library.py

LLVM's clang and llvm-ar are run from LLVM_BIN, or the PATH."""

import os
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "wasm", "library.a")
BIN = os.environ.get("LLVM_BIN", "")


def main():
    with tempfile.TemporaryDirectory() as at:
        for name in ["one", "two"]:
            subprocess.run(
                [os.path.join(BIN, "clang"), "--target=wasm32-unknown-unknown", "-O2",
                 "-c", "-o", f"{name}.o", os.path.join(HERE, f"library-{name}.c")],
                cwd=at, check=True)
        if os.path.exists(OUT):
            os.remove(OUT)
        # (D: no times or users.)
        subprocess.run(
            [os.path.join(BIN, "llvm-ar"), "rcsD", OUT, "one.o", "two.o"], cwd=at, check=True)


if __name__ == "__main__":
    main()
