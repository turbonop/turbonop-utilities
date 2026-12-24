# SPDX-License-Identifier: Apache-2.0
"""Builds the fixtures of the libraries a program loads by name as it runs
(testdata/deps/dynamic): dynamic.c for every platform, and the library it
loads by a constant name, `plugin`, for one of each format.

    python3 tools/deps/dynamic.py

LLVM's clang, ld.lld, ld64.lld, lld-link, and wasm-ld are run from
LLVM_BIN, or the PATH. The system's libraries are stand-ins."""

import os
import shutil
import subprocess
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(os.path.dirname(os.path.dirname(HERE)), "testdata", "deps", "dynamic")
BIN = os.environ.get("LLVM_BIN", "")

# (32-bit x86's names say how many bytes of arguments each takes.)
KERNEL32 = {"LoadLibraryA": 4, "LoadLibraryW": 4, "LoadLibraryExA": 12, "GetModuleHandleA": 4, "GetProcAddress": 8}

PLUGIN = """__attribute__((visibility("default"))) int plugin_start(void) { return 1; }
"""
LIBC = """void *dlopen(const char *n, int f) { return 0; }
void *dlsym(void *l, const char *n) { return 0; }
void *NSAddImage(const char *n, unsigned f) { return 0; }
#if defined(__APPLE__)
void binder(void) __asm("dyld_stub_binder");
void binder(void) {}
#endif
"""


def main(work):
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)

    def out(name):
        return os.path.join(OUT, name)

    def tool(name, *args):
        subprocess.run([os.path.join(BIN, name) if BIN else name, *args], check=True, cwd=work)

    for name, text in [("plugin.c", PLUGIN), ("libc.c", LIBC)]:
        with open(os.path.join(work, name), "w") as f:
            f.write(text)
    # (By a relative name: no path of this machine's in what is built.)
    shutil.copy(os.path.join(HERE, "dynamic.c"), work)

    def compile(target, source, name, *flags):
        tool("clang", f"--target={target}", "-ffreestanding", "-fno-ident", "-fno-stack-protector",
             "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", *(flags or ["-O1"]),
             "-c", source, "-o", name + ".o")
        return name + ".o"

    # PE.
    link = ["/nologo", "/Brepro", "/nodefaultlib"]
    for arch, vendor in [("x64", "x86_64"), ("x86", "i686"), ("arm64", "aarch64"), ("arm", "thumbv7")]:
        with open(os.path.join(work, f"{arch}.def"), "w") as f:
            f.write("LIBRARY kernel32.dll\nEXPORTS\n")
            f.writelines(f"  {name}\n" for name in KERNEL32)
        tool("lld-link", "/lib", "/nologo", f"/machine:{arch}", f"/def:{arch}.def", f"/out:{arch}.lib")
        o = compile(f"{vendor}-pc-windows-msvc", "dynamic.c", f"pe-{arch}")
        names = [f"/alternatename:__imp__{n}@{b}=__imp__{n}" for n, b in KERNEL32.items()] if arch == "x86" else []
        tool("lld-link", *link, "/subsystem:console", "/entry:_start", *names, o, f"{arch}.lib", f"/out:{out(arch + '.exe')}")
    o = compile("x86_64-pc-windows-msvc", "dynamic.c", "pe-debug", "-O0")
    tool("lld-link", *link, "/subsystem:console", "/entry:_start", o, "x64.lib", f"/out:{out('x64-debug.exe')}")
    o = compile("x86_64-pc-windows-msvc", "plugin.c", "pe-plugin")
    tool("lld-link", *link, "/dll", "/noentry", "/export:plugin_start", "/implib:plugin.lib", o, f"/out:{out('plugin.dll')}")

    # ELF.
    for arch, target in [("x64", "x86_64"), ("x86", "i686"), ("arm64", "aarch64"), ("riscv64", "riscv64"),
                         ("arm", "armv7a"), ("thumb", "armv7a"), ("mips", "mips"), ("mips64el", "mips64el"),
                         ("ppc", "powerpc"), ("ppc64", "powerpc64"), ("ppc64le", "powerpc64le"),
                         ("loongarch64", "loongarch64")]:
        # (Of PowerPC, musl's: ELFv2 for big-endian 64-bit code too, and for
        # 32-bit code the calls through the linker's own stubs that lld makes.)
        target += {"armv7a": "-linux-gnueabihf", "powerpc": "-linux-musl", "powerpc64": "-linux-musl"}.get(target, "-linux-gnu")
        libc = compile(target, "libc.c", f"libc-{arch}", "-O1", "-fPIC")
        tool("ld.lld", "--build-id=none", "-shared", "-soname", "libc.so.6", libc, "-o", f"libc-{arch}.so")
        # (T32's is linked for one address, which its code has as constants.)
        code, kind = (["-mthumb", "-fno-pic"], "-no-pie") if arch == "thumb" else (["-fPIC"], "-pie")
        o = compile(target, "dynamic.c", f"elf-{arch}", "-O1", *code)
        # (One without its symbols.)
        strip = "--strip-all" if arch == "x64" else "--strip-debug"
        tool("ld.lld", "--build-id=none", kind, strip, "-dynamic-linker", "/lib/ld.so", "-e", "_start",
             o, f"libc-{arch}.so", "-o", out(f"{arch}.elf"))
    o = compile("x86_64-linux-gnu", "plugin.c", "elf-plugin", "-O1", "-fPIC")
    tool("ld.lld", "--build-id=none", "-shared", "-soname", "libplugin.so", o, "-o", out("libplugin.so"))

    # Mach-O.
    for arch, name in [("arm64", "arm64"), ("x64", "x86_64")]:
        target = f"{name}-apple-macos11"
        link = ["-arch", name, "-platform_version", "macos", "11.0", "11.0"]
        system = compile(target, "libc.c", f"system-{arch}")
        tool("ld64.lld", *link, "-dylib", "-install_name", "/usr/lib/libSystem.B.dylib", system, "-o", f"system-{arch}.dylib")
        o = compile(target, "dynamic.c", f"macho-{arch}")
        tool("ld64.lld", *link, "-e", "__start", "-rpath", "@executable_path", o, f"system-{arch}.dylib", "-o", out(f"{arch}.macho"))
        if arch == "arm64":
            o = compile(target, "plugin.c", "macho-plugin")
            tool("ld64.lld", *link, "-dylib", "-install_name", "@rpath/libplugin.dylib", o, f"system-{arch}.dylib", "-o", out("libplugin.dylib"))

    # WebAssembly.
    o = compile("wasm32-unknown-unknown", "dynamic.c", "wasm")
    tool("wasm-ld", "--no-entry", "--export=_start", "--allow-undefined", o, "-o", out("wasm32.wasm"))


with tempfile.TemporaryDirectory() as work:
    main(work)
