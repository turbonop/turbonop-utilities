"""Writes the oracles' outputs for the bitcode fixtures in a directory.

    python oracle.py <LLVM bin directory> <testdata/llvm-bitcode>

For each bitcode file there: llvm-dis's IR (<file>.ll), llvm-bcanalyzer's
dump and per-block summary (<file>.dump.txt, without the per-record
histogram; other options' in <file>.<variant>.txt), and for those with a
symbol table, llvm-lto2's view of it
(<file>.symtab.txt); and llvm-nm's list of symbols (<file>.nm.txt). Line endings are \\n; the tools run in the directory,
on bare file names, so no path but the fixtures' own is recorded.
"""

import subprocess
import sys
from pathlib import Path

# The plain bitcode files (the objects and the archive hold theirs).
BITCODE = [
    "kinds.bc",
    "shapes-linux.bc",
    "shapes-windows.bc",
    "kinds-thin.bc",
    "every.bc",
    "embed-darwin.bc",
]
# Those of text or types: the IR only.
TEXT = ["rare.bc", "constructors.bc", "layouts.bc", "enums.bc", "linked.bc",
        "summary.bc", "vtables.bc", "vtables-full.bc"]
# Files with more than one module, and other bitstreams: the dump only
# (llvm-dis writes one module).
MULTI = ["multi.bc", "warn.dia", "embed.opt.bitstream"]
# Dumps with other options: (file, suffix, options).
VARIANTS = [
    ("kinds-thin.bc", ".stats.txt", []),
    ("every.bc", ".nonsymbolic.txt", ["--dump", "--non-symbolic", "--disable-histogram"]),
    ("every.bc", ".blockinfo.txt", ["--dump", "--dump-blockinfo", "--show-binary-blobs", "--disable-histogram"]),
    ("warn.dia", ".blockinfo.txt", ["--dump", "--dump-blockinfo", "--show-binary-blobs"]),
]
# Files with an irsymtab (a SYMTAB block).
SYMTAB = ["kinds-thin.bc", "every.bc", "embed-darwin.bc"]


def run(tool: Path, args: list[str], cwd: Path) -> str:
    out = subprocess.run(
        [str(tool), *args], cwd=cwd, capture_output=True, check=True
    )
    return out.stdout.decode("utf-8").replace("\r\n", "\n")


def write(path: Path, text: str) -> None:
    path.write_bytes(text.encode("utf-8"))


def main() -> int:
    bin_dir = Path(sys.argv[1])
    out = Path(sys.argv[2])
    for name in BITCODE + TEXT:
        subprocess.run(
            [str(bin_dir / "llvm-dis.exe"), name, "-o", name + ".ll"],
            cwd=out,
            check=True,
        )
        ll = out / (name + ".ll")
        write(ll, ll.read_bytes().decode("utf-8").replace("\r\n", "\n"))
    for name in BITCODE + MULTI:
        dump = run(
            bin_dir / "llvm-bcanalyzer.exe",
            ["--dump", "--disable-histogram", name],
            out,
        )
        write(out / (name + ".dump.txt"), dump)
    for name, suffix, options in VARIANTS:
        dump = run(bin_dir / "llvm-bcanalyzer.exe", [*options, name], out)
        write(out / (name + suffix), dump)
    for name in BITCODE:
        symbols = run(bin_dir / "llvm-nm.exe", ["--format=just-symbols", name], out)
        kinds = run(bin_dir / "llvm-nm.exe", [name], out)
        kinds = "".join(line[17:18] + " " + s + "\n" for line, s in zip(kinds.splitlines(), symbols.splitlines()))
        write(out / (name + ".nm.txt"), kinds)
    for name in SYMTAB:
        symtab = run(bin_dir / "llvm-lto2.exe", ["dump-symtab", name], out)
        write(out / (name + ".symtab.txt"), symtab)
    return 0


if __name__ == "__main__":
    sys.exit(main())
