# SPDX-License-Identifier: Apache-2.0
"""Builds what `hexcavator deps --run`'s tests run (testdata/deps/run): run.c's
program and its libraries, for Windows and Linux.

    python3 tools/deps/run.py

LLVM's clang, ld.lld, and lld-link are run from LLVM_BIN, or the PATH. The
system's libraries are stand-ins."""

import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "deps", "run")
BIN = os.environ.get("LLVM_BIN", "")

# (32-bit x86's names say how many bytes of arguments each takes.)
KERNEL32 = {"LoadLibraryA": 4, "GetProcAddress": 8, "GetCommandLineA": 0, "Sleep": 4, "ExitProcess": 4}

LIBC = """void *dlopen(const char *n, int f) { return 0; }
void *dlsym(void *l, const char *n) { return 0; }
int usleep(unsigned n) { return 0; }
void _exit(int n) { for (;;); }
"""


def hidden(name):
    """`name`, with its end, each character one more than it is."""
    return "-DHIDDEN=" + ",".join(str(b + 1) for b in name.encode() + b"\0")


def main(work):
    shutil.rmtree(OUT, ignore_errors=True)

    def tool(name, *args):
        subprocess.run([os.path.join(BIN, name) if BIN else name, *args], check=True, cwd=work)

    with open(os.path.join(work, "libc.c"), "w") as f:
        f.write(LIBC)
    # (By a relative name: no path of this machine's in what is built.)
    shutil.copy(os.path.join(HERE, "run.c"), work)

    def compile(target, name, *flags, source="run.c"):
        tool("clang", f"--target={target}", "-ffreestanding", "-fno-builtin", "-fno-ident", "-fno-stack-protector",
             "-O1", *flags, "-c", source, "-o", name + ".o")
        return name + ".o"

    # PE.
    for arch, vendor in [("x64", "x86_64"), ("x86", "i686"), ("arm64", "aarch64")]:
        target = f"{vendor}-pc-windows-msvc"
        out = os.path.join(OUT, f"windows-{arch}")
        os.makedirs(out)
        link = ["/nologo", "/Brepro", "/nodefaultlib", "/dynamicbase"]
        with open(os.path.join(work, f"{arch}.def"), "w") as f:
            f.write("LIBRARY kernel32.dll\nEXPORTS\n")
            f.writelines(f"  {name}\n" for name in KERNEL32)
        tool("lld-link", "/lib", "/nologo", f"/machine:{arch}", f"/def:{arch}.def", f"/out:{arch}.lib")
        names = [f"/alternatename:__imp__{n}@{b}=__imp__{n}" for n, b in KERNEL32.items()] if arch == "x86" else []
        for library, flags, more in [
            ("linked", [], ["/noentry"]),
            ("plugin", [hidden("computed.dll")], ["/noentry", *names, f"{arch}.lib"]),
            ("computed", [], ["/noentry"]),
            ("refuses", [], ["/entry:refuse"]),
        ]:
            o = compile(target, f"{library}-{arch}", f"-D{library.upper()}", *flags)
            tool("lld-link", *link, "/dll", f"/implib:{library}-{arch}.lib", o, *more, f"/out:{os.path.join(out, library + '.dll')}")
        o = compile(target, f"run-{arch}")
        tool("lld-link", *link, "/subsystem:console", "/entry:_start", *names, o, f"{arch}.lib", f"linked-{arch}.lib",
             f"/out:{os.path.join(out, 'run.exe')}")

    # ELF.
    for arch, machine, loader in [
        ("x64", "x86_64", "/lib64/ld-linux-x86-64.so.2"),
        ("arm64", "aarch64", "/lib/ld-linux-aarch64.so.1"),
    ]:
        target = f"{machine}-linux-gnu"
        out = os.path.join(OUT, f"linux-{arch}")
        os.makedirs(out)
        link = ["--build-id=none", "-z", "max-page-size=4096", "-rpath", "$ORIGIN"]
        libc = compile(target, f"libc-{arch}", "-fPIC", source="libc.c")
        tool("ld.lld", "--build-id=none", "-shared", "-soname", "libc.so.6", libc, "-o", f"libc-{arch}.so")
        for library, flags in [("linked", []), ("plugin", [hidden("libcomputed.so")]), ("computed", [])]:
            o = compile(target, f"{library}-{arch}", "-fPIC", "-fvisibility=hidden", f"-D{library.upper()}", *flags)
            tool("ld.lld", *link, "-shared", "-soname", f"lib{library}.so", o, f"libc-{arch}.so",
                 "-o", os.path.join(out, f"lib{library}.so"))
        o = compile(target, f"run-{arch}", "-fPIE")
        program = os.path.join(out, "run")
        tool("ld.lld", *link, "-pie", "-dynamic-linker", loader, "-e", "_start", o,
             os.path.join(out, "liblinked.so"), f"libc-{arch}.so", "-o", program)
        os.chmod(program, 0o755)


with tempfile.TemporaryDirectory() as work:
    main(work)
