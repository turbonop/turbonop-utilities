# SPDX-License-Identifier: Apache-2.0
"""Builds the dependency test's images that need more than build.cmd and
build-unix.cmd: what a process gets by all its modules' marks (testdata/
deps/process), and one image for each rule of a loader's search (testdata/
deps/search), which the tests put where the rule looks.

    python tools/deps/build.py

LLVM_BIN names LLVM's bin directory (clang, lld). Each image is a few
functions, linked by nothing of the system's: C libraries, loaders, and
Windows' own DLLs are stand-ins of the same names.

- process/elf: x86-64 programs and libraries with and without the marks of
  shadow stacks and branch tracking, one library that has no PT_GNU_STACK,
  needs x86-64-v3, and uses static thread-local storage; the same program
  for musl; an ARM64 one with BTI, PAC, and GCS and a library without.
- process/pe: programs and DLLs with and without /CETCOMPAT, /guard:cf,
  and /DYNAMICBASE.
- process/macho: a program with the hardened runtime, signed for a team
  (which no one has), and libraries of its team, of another, signed ad hoc,
  and not signed. The signatures' hashes are right; there is no
  certificate.
- search/pe: a DLL, programs and DLLs that import it (by its name, an API
  set's, delay-loaded, from an assembly, with /DEPENDENTLOADFLAG), and
  forwarders of every kind. The tests put manifests beside them, and other
  names of the same length in the file. And a servicing stack's wcp.dll,
  whose base manifest policy.dcm is compressed from (by Windows).
- search/elf: a library, one that needs it, programs that need them by
  every kind of run path, filters, versions, packed relocations; a loader
  with its built-in directories, and musl's.
"""

import hashlib
import os
import shutil
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "msdelta"))
from fixtures import create  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(HERE))
BIN = os.environ.get("LLVM_BIN") or sys.exit("set LLVM_BIN to LLVM's bin directory")
WORK = os.path.join(ROOT, "target", "fixtures", "deps-more")
OUT = os.path.join(ROOT, "testdata", "deps")


def tool(name, *args):
    r = subprocess.run([os.path.join(BIN, name + ".exe"), *args], cwd=WORK, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{name} {' '.join(args)}\n{r.stdout}{r.stderr}")


def fresh(name):
    out = os.path.join(OUT, name)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    return out


_count = 0


def compile(source, target, *flags, kind="c"):
    """An object of `source`, for `target`."""
    global _count
    _count += 1
    name = os.path.join(WORK, f"o{_count}")
    with open(f"{name}.{kind}", "w", newline="\n") as f:
        f.write(source)
    tool("clang", f"--target={target}", "-O1", "-ffreestanding", "-fno-ident",
         "-fno-stack-protector", "-fno-asynchronous-unwind-tables", *flags,
         "-c", f"{name}.{kind}", "-o", f"{name}.o")
    return f"{name}.o"


class Elf:
    """Links ELF images of one machine."""

    def __init__(self, target, flags=()):
        self.target, self.flags = target, list(flags)

    def image(self, out, source, *link, flags=(), extra=()):
        os.makedirs(os.path.dirname(out), exist_ok=True)
        objects = [compile(source, self.target, "-fPIC", *self.flags, *flags), *extra]
        tool("ld.lld", "--build-id=none", "--hash-style=gnu", "-z", "norelro", "-z", "max-page-size=4096",
             "-z", "noseparate-code", *objects, *link, "-o", out)
        return out

    def library(self, out, source, *link, **more):
        return self.image(out, source, "-shared", "-soname", os.path.basename(out), *link, **more)

    def program(self, out, source, interpreter, *link, **more):
        return self.image(out, source, "-pie", "-e", "_start", "-dynamic-linker", interpreter, *link, **more)

    def libc(self, out, newest, **more):
        """A C library of glibc's name, whose versions go to 2.`newest`."""
        script = os.path.join(WORK, "libc.map")
        names = {2: "old_function", 34: "libc_function", newest: "new_function"}
        with open(script, "w") as f:
            for minor, name in names.items():
                f.write(f"GLIBC_2.{minor} {{ global: {name}; }};\n")
        source = "".join(f"int {n}(void) {{ return 0; }}\n" for n in names.values())
        return self.library(out, source, f"--version-script={script}", **more)


def process_elf():
    out = fresh("process/elf")
    x64 = Elf("x86_64-linux-gnu")
    marked = ["-fcf-protection=full"]
    loader = "/lib64/ld-linux-x86-64.so.2"
    root = f"{out}/sysroot"
    x64.library(root + loader, "int loader(void) { return 0; }")
    x64.library(f"{root}/lib/ld-musl-x86_64.so.1", "int loader(void) { return 0; }")
    libc = x64.libc(f"{root}/lib/x86_64-linux-gnu/libc.so.6", 41)
    good = x64.library(f"{out}/lib/libgood.so", "int good(void) { return 1; }", flags=marked)
    # No PT_GNU_STACK, no marks, x86-64-v3, static thread-local storage.
    needs_v3 = compile(
        '.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4, 16, 5\n.asciz "GNU"\n'
        ".long 0xc0008002, 4, 4, 0\n", x64.target, kind="s").replace("\\", "/")
    tool("llvm-objcopy", "--rename-section", ".note.gnu.property=.note.needs", needs_v3)
    old = x64.library(f"{out}/lib/libold.so",
                      '__attribute__((tls_model("initial-exec"))) __thread int counter[25] = {1};\n'
                      "int old(void) { return counter[0]; }", "-z", "nognustack", extra=[needs_v3])
    middle = x64.library(f"{out}/lib/libmiddle.so",
                         "int old(void);\nint middle(void) { return old(); }", old, "-rpath", "$ORIGIN", flags=marked)
    start = "int {0}(void);\nint libc_function(void);\nvoid _start(void) {{ {0}(); libc_function(); }}"
    rpath = ["-rpath", "$ORIGIN/lib"]
    x64.program(f"{out}/clean", start.format("good"), loader, good, libc, *rpath, flags=marked)
    x64.program(f"{out}/mixed", start.format("middle"), loader, middle, libc, *rpath, flags=marked)
    x64.program(f"{out}/musl", "int old(void);\nvoid _start(void) { old(); }",
                "/lib/ld-musl-x86_64.so.1", old, *rpath, flags=marked)
    # ARM64.
    arm = Elf("aarch64-linux-gnu")
    loader = "/lib/ld-linux-aarch64.so.1"
    guarded = ["-mbranch-protection=bti+pac-ret+gcs"]
    arm.library(root + loader, "int loader(void) { return 0; }")
    libc = arm.libc(f"{out}/arm64/libc.so.6", 41, flags=guarded)
    plain = arm.library(f"{out}/arm64/libplain.so", "int plain(void) { return 0; }")
    arm.program(f"{out}/arm64/main", start.format("plain"), loader, plain, libc, "-rpath", "$ORIGIN", flags=guarded)


def search_elf():
    out = fresh("search/elf")
    x64 = Elf("x86_64-linux-gnu")
    loader = "/lib64/ld-linux-x86-64.so.2"
    # (The directories built in, as Debian's loader has them: strings one
    # after another.)
    x64.library(f"{out}/ld-linux-x86-64.so.2",
                'extern const char directories[];\n__asm__(".section .rodata\\n.globl directories\\ndirectories:'
                '.asciz \\"/lib/built-in/\\"\\n.asciz \\"/usr/lib/built-in/\\"\\n.asciz \\"/lib/\\"\\n.asciz \\"/usr/lib/\\"\\n.text");\n'
                "const char *loader(void) { return directories; }")
    x64.library(f"{out}/ld-musl-x86_64.so.1",
                'const char *loader(void) { return "/lib:/usr/local/lib:/usr/lib"; }')
    x = x64.library(f"{out}/libx.so", "int x(void) { return 1; }")
    libc = x64.libc(f"{out}/libc.so.6", 41)
    use = "int x(void);\nint y(void) { return x(); }"
    y = x64.library(f"{out}/liby.so", use, x)
    x64.library(f"{out}/liby-runpath.so", use, x, "-soname", "liby.so", "-rpath", "$ORIGIN/of-y")
    x64.library(f"{out}/liby-rpath.so", use, x, "-soname", "liby.so", "-rpath", "$ORIGIN/of-y", "--disable-new-dtags")
    plain = "int x(void);\nvoid _start(void) { x(); }"
    both = "int x(void);\nint y(void);\nvoid _start(void) { y(); x(); }"
    old = "--disable-new-dtags"
    for name, link in {
        "plain": [],
        "rpath": ["-rpath", "$ORIGIN/one:/opt/two", old],
        "runpath": ["-rpath", "$ORIGIN/one:/opt/two"],
        "empty-entry": ["-rpath", ":/opt/two"],
        "token": ["-rpath", "/opt/$LIB:/opt/$ORIGINAL:/opt/${NONE}"],
        "nodefaultlib": ["-z", "nodefaultlib"],
    }.items():
        # (Linked by soname, so that no path is recorded.)
        x64.program(f"{out}/{name}", plain, loader, x, *link)
    # (lld has no --audit: a needed library's tag, changed.)
    audit = x64.library(f"{out}/libaudit.so", "unsigned la_version(unsigned v) { return v; }")
    program = x64.program(f"{out}/audit", plain, loader, audit, x)
    data = bytearray(open(program, "rb").read())
    at = data.index(struct.pack("<Q", 1), data.index(b"libaudit.so"))
    while at % 8 or struct.unpack_from("<Q", data, at + 16)[0] != 1:
        at = data.index(struct.pack("<Q", 1), at + 1)
    struct.pack_into("<Q", data, at, 0x6FFFFEFC)
    with open(program, "wb") as f:
        f.write(data)
    x64.program(f"{out}/both-rpath", both, loader, y, x, "-rpath", "$ORIGIN/one", old)
    x64.program(f"{out}/musl", both, "/lib/ld-musl-x86_64.so.1", y, x, "-rpath", "$ORIGIN/one:/opt/$NONE")
    x64.program(f"{out}/musl-plain", plain, "/lib/ld-musl-x86_64.so.1", x, libc)
    # Filters: libf.so stands for libx.so, or takes its symbols first.
    for kind in ("filter", "auxiliary"):
        f = x64.library(f"{out}/lib{kind}.so", "int x(void) { return 0; }", f"--{kind}=libx.so")
        x64.program(f"{out}/{kind}", plain, loader, f)
    # Versions: a program of libv.so's V2, and a libv.so with V1 only, and
    # one without versions.
    def versioned(path, names):
        script = f"{WORK}/v.map"
        with open(script, "w") as f:
            f.write("".join(f"{v} {{ global: {n}; }};\n" for v, n in names))
        return x64.library(path, "".join(f"int {n}(void) {{ return 0; }}\n" for _, n in names), f"--version-script={script}")
    os.makedirs(f"{WORK}/v")
    new = versioned(f"{WORK}/v/libv.so", [("V1", "one"), ("V2", "two")])
    versioned(f"{out}/libv.so", [("V1", "one")])
    x64.library(f"{out}/libv-none.so", "int one(void) { return 0; }\nint two(void) { return 0; }", "-soname", "libv.so")
    x64.program(f"{out}/versions", "int one(void);\nint two(void);\nvoid _start(void) { one(); two(); }", loader, new)
    # Packed relocations, without and with what says so.
    data = ("int libc_function(void);\nextern int a, b, c;\nint a, b, c;\nint *all[] = {&a, &b, &c, &a, &b, &c};\n"
            "void _start(void) { libc_function(); }")
    x64.program(f"{out}/relr", data, loader, libc, "--pack-dyn-relocs=relr", "-Bsymbolic")
    x64.program(f"{out}/relr-said", data, loader, relr_libc(x64), "-z", "pack-relative-relocs")


def relr_libc(x64):
    """A libc that says it knows packed relocations."""
    script = f"{WORK}/relr.map"
    with open(script, "w") as f:
        f.write("GLIBC_2.34 { global: libc_function; };\nGLIBC_ABI_DT_RELR { };\n")
    os.makedirs(f"{WORK}/relr", exist_ok=True)
    return x64.library(f"{WORK}/relr/libc.so.6", "int libc_function(void) { return 0; }", f"--version-script={script}")


def pe(out, source, *link, flags=(), dll=False):
    obj = compile(source, "x86_64-pc-windows-msvc", *flags)
    link = [f for f in link if f]
    os.makedirs(os.path.dirname(out), exist_ok=True)
    name = os.path.splitext(os.path.basename(out))[0]
    kind = ["/dll", "/noentry", f"/implib:{name}.lib"] if dll else ["/entry:start", "/subsystem:console"]
    tool("lld-link", "/nologo", "/nodefaultlib", "/Brepro", *kind, obj, *link, f"/out:{out}")


# What the loader reads of a load configuration: its size, and (at 0x70) the
# Control Flow Guard's tables, which the linker fills in. (In assembly: the
# linker's symbols are numbers, or an address's low half, which C can't say.)
LOAD_CONFIG = r"""
__asm__(".section .rdata,\"dr\"\n.globl _load_config_used\n.p2align 3\n_load_config_used:\n"
  ".long 0x130\n.space 0x6c\n.quad 0\n.quad 0\n.quad __guard_fids_table\n.quad __guard_fids_count\n"
  ".long __guard_flags\n.space 0x9c\n.text\n");
"""


def process_pe():
    out = fresh("process/pe")
    guard = "__declspec(dllexport) int {0}(int x) {{ return x; }}\n"
    pe(f"{out}/marked.dll", guard.format("marked") + LOAD_CONFIG, "/guard:cf", "/cetcompat", dll=True,
       flags=["-Xclang", "-cfguard"])
    pe(f"{out}/plain.dll", guard.format("plain"), "/dynamicbase:no", "/fixed", dll=True)
    use = "__declspec(dllimport) int {0}(int);\n"
    body = "int start(void) {{ return {0}; }}\n"
    pe(f"{out}/main.exe", use.format("marked") + use.format("plain") + body.format("marked(1) + plain(2)") + LOAD_CONFIG,
       "/guard:cf", "/cetcompat", "marked.lib", "plain.lib", flags=["-Xclang", "-cfguard"])
    pe(f"{out}/unmarked.exe", use.format("marked") + body.format("marked(1)"), "marked.lib", "/highentropyva:no")


def resource(manifest, name, kind=24):
    """A .res file: `manifest`, as the resource `name` of type `kind` (RT_MANIFEST)."""
    global _count
    _count += 1
    path = os.path.join(WORK, f"m{_count}.res")
    data = manifest.encode()
    head = struct.pack("<II4H", 0, 32, 0xFFFF, 0, 0xFFFF, 0) + bytes(16)
    head += struct.pack("<II4H", len(data), 32, 0xFFFF, kind, 0xFFFF, name) + struct.pack("<IHHII", 0, 0x1030, 1033, 0, 0)
    with open(path, "wb") as f:
        f.write(head + data + bytes(-len(data) % 4))
    return path


def depends_on(name):
    return ('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><dependency><dependentAssembly>'
            f'<assemblyIdentity type="win32" name="{name}" version="1.0.0.0" processorArchitecture="amd64"/>'
            '</dependentAssembly></dependency></assembly>')


# A load configuration for the linker to put /DEPENDENTLOADFLAG in.
FLAGS_CONFIG = r"""
__asm__(".section .rdata,\"dr\"\n.globl _load_config_used\n.p2align 3\n_load_config_used:\n"
  ".long 0x130\n.space 0x12c\n.text\n");
"""


def search_pe():
    out = fresh("search/pe")
    pe(f"{out}/who.dll", "__declspec(dllexport) int who(void) { return 1; }", dll=True)
    who = "__declspec(dllimport) int who(void);\n"
    start = "int start(void) {{ return {0}; }}\n"
    pe(f"{out}/plain.exe", who + start.format("who()"), "who.lib")
    for name in (1, 2, 3):
        pe(f"{out}/manifest{name}.exe", who + start.format("who()"), "who.lib", resource(depends_on("Asm"), name))
    # An assembly with its manifest in its DLL, by an ID no program's has.
    asm = ('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity type="win32" name="Asm"'
           ' version="1.0.0.0" processorArchitecture="amd64"/><file name="who.dll"/></assembly>')
    pe(f"{out}/asm-manifest3.dll", "int none;", resource(asm, 3), dll=True)
    delay = "int __delayLoadHelper2(void) { return 0; }\n"
    pe(f"{out}/delay.exe", who + delay + start.format("who()"), "who.lib", "/delayload:who.dll")
    # DLLs between: one with a manifest, and some with load flags. (Each of
    # one name: mid.dll.)
    middle = who + "__declspec(dllexport) int mid(void) { return who(); }\n"
    for name, link in {
        "mid": [],
        "mid-manifest1": [resource(depends_on("Asm"), 1)],
        "mid-manifest2": [resource(depends_on("Asm"), 2)],
        "mid-100": ["/dependentloadflag:0x100"],
        "mid-200": ["/dependentloadflag:0x200"],
        "mid-800": ["/dependentloadflag:0x800"],
        "mid-1000": ["/dependentloadflag:0x1000"],
    }.items():
        os.makedirs(f"{WORK}/{name}")
        pe(f"{WORK}/{name}/mid.dll", middle + (FLAGS_CONFIG if "0" in name else ""), "who.lib", *link, dll=True)
        shutil.copy(f"{WORK}/{name}/mid.dll", f"{out}/{name}.dll")
    pe(f"{out}/flags-800.exe", who + start.format("who()") + FLAGS_CONFIG, "who.lib", "/dependentloadflag:0x800")
    mid = "__declspec(dllimport) int mid(void);\n"
    pe(f"{out}/mid.exe", mid + start.format("mid()"), "mid.lib")
    pe(f"{out}/delay-mid.exe", mid + delay + start.format("mid()"), "mid.lib", "/delayload:mid.dll")
    pe(f"{out}/mid-who.exe", mid + who + start.format("mid() + who()"), "mid.lib", "who.lib")
    pe(f"{out}/who-mid.exe", mid + who + start.format("who() + mid()"), "who.lib", "mid.lib")
    # An API set's name (tools/deps/schema.py's).
    pe(f"{WORK}/api-ms-win-test-l1-1-0.dll", "__declspec(dllexport) int ApiFunc(void) { return 1; }", dll=True)
    pe(f"{out}/api.exe", "__declspec(dllimport) int ApiFunc(void);\n" + start.format("ApiFunc()"),
       "api-ms-win-test-l1-1-0.lib")
    pe(f"{out}/api-delay.exe", "__declspec(dllimport) int ApiFunc(void);\n" + delay + start.format("ApiFunc()"),
       "api-ms-win-test-l1-1-0.lib", "/delayload:api-ms-win-test-l1-1-0.dll")
    # A driver, of the kernel's and HAL's functions (one forwarded to the
    # kernel by a name without an extension), a library of drivers, and an
    # optional API set without a host. And a control panel item.
    native = "/subsystem:native"
    pe(f"{out}/ntoskrnl.exe", "__declspec(dllexport) int kernel_function(void) { return 1; }", native, dll=True)
    pe(f"{out}/hal.dll", "int none;", "/export:hal_function=ntoskrnl.kernel_function", native, dll=True)
    pe(f"{out}/library.sys", "__declspec(dllexport) int library_function(void) { return 1; }", native, dll=True)
    pe(f"{WORK}/ext-ms-win-test-l1-1-0.dll", "__declspec(dllexport) int optional_function(void) { return 1; }", dll=True)
    drives = ("kernel_function", "hal_function", "library_function", "optional_function")
    pe(f"{out}/driver.sys", "".join(f"__declspec(dllimport) int {f}(void);\n" for f in drives)
       + start.format(" + ".join(f"{f}()" for f in drives)), "ntoskrnl.lib", "hal.lib", "library.lib",
       "ext-ms-win-test-l1-1-0.lib", native)
    pe(f"{out}/item.cpl", who + "__declspec(dllexport) int CPlApplet(void) { return who(); }", "who.lib",
       resource(depends_on("Asm"), 123), dll=True)
    # Forwarders: one there, one not, one to no DLL, one round to itself.
    forwards = {"go": "who.who", "nogo": "who.nothere", "lost": "nodll.f", "round": "forward.back", "back": "forward.round"}
    pe(f"{out}/forward.dll", "int none;", *[f"/export:{k}={v}" for k, v in forwards.items()], dll=True)
    for name in ("go", "nogo", "lost", "round"):
        pe(f"{out}/forward-{name}.exe", f"__declspec(dllimport) int {name}(void);\n" + start.format(f"{name}()"), "forward.lib")
    pe(f"{out}/forward-delay.exe", "__declspec(dllimport) int lost(void);\n" + delay + start.format("lost()"), "forward.lib",
       "/delayload:forward.dll")
    # WinSxS's compressed manifests: the servicing stack's DLL, with the base
    # they are deltas from, and a policy.
    base = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">\r\n'
    base += '<assemblyIdentity type="win32" name="base" version="1.0.0.0" processorArchitecture="amd64"/><dependency><dependentAssembly>'
    pe(f"{out}/wcp.dll", "int none;", resource(base, 1, 614), dll=True)
    policy = ('<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">'
              '<assemblyIdentity type="win32" name="policy.9.0.Asm" version="9.0.3.0" processorArchitecture="amd64"/>'
              '<dependency><dependentAssembly><assemblyIdentity name="Asm" publicKeyToken="0123456789abcdef"/>'
              '<bindingRedirect oldVersion="9.0.0.0-9.0.1.0" newVersion="9.0.2.0"/></dependentAssembly></dependency></assembly>')
    with open(f"{out}/policy.dcm", "wb") as f:
        f.write(b"DCM\x01" + create(base.encode(), policy.encode()))


def blob(magic, data):
    return struct.pack(">II", magic, len(data) + 8) + data


ENTITLEMENTS = """<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>{}</dict></plist>
"""


def sign(path, team, flags, entitlements=None):
    """Signs the Mach-O image at `path` for `team` (with no certificate):
    in place of the linker's ad hoc signature."""
    data = bytearray(open(path, "rb").read())
    commands, at = struct.unpack_from("<I", data, 16)[0], 32
    linkedit = signature = None
    for _ in range(commands):
        cmd, size = struct.unpack_from("<II", data, at)
        if cmd == 0x19 and data[at + 8:at + 24].rstrip(b"\0") == b"__LINKEDIT":
            linkedit = at
        if cmd == 0x1D:
            signature = at
        at += size
    offset = struct.unpack_from("<I", data, signature + 8)[0]
    identifier = os.path.basename(path).encode() + b"\0"
    name = team.encode() + b"\0"
    pages = (offset + 4095) // 4096
    special = 5
    xml = ENTITLEMENTS.format("".join(f"<key>{e}</key><true/>" for e in entitlements or [])).encode()
    rights = blob(0xFADE7171, xml)
    head = 52
    hashes = head + len(identifier) + len(name) + special * 32
    size = head + len(identifier) + len(name) + (special + pages) * 32
    total = 12 + 2 * 8 + size + len(rights)
    # (The commands say where the signature ends: before it is hashed.)
    struct.pack_into("<I", data, signature + 12, total)
    start = struct.unpack_from("<Q", data, linkedit + 40)[0]
    struct.pack_into("<Q", data, linkedit + 48, offset + total - start)
    struct.pack_into("<Q", data, linkedit + 32, (offset + total - start + 4095) // 4096 * 4096)
    body = bytes(data[:offset])
    directory = (struct.pack(">IIIII", 0x20200, flags, hashes, head, special)
                 + struct.pack(">II", pages, offset) + bytes([32, 2, 0, 12])
                 + struct.pack(">III", 0, 0, head + len(identifier)))
    assert len(directory) == head - 8, len(directory)
    slots = [hashlib.sha256(rights).digest()] + [bytes(32)] * (special - 1)
    slots += [hashlib.sha256(body[i:i + 4096]).digest() for i in range(0, offset, 4096)]
    code = blob(0xFADE0C02, directory + identifier + name + b"".join(slots))
    index = struct.pack(">IIIII", 2, 0, 28, 5, 28 + len(code))
    with open(path, "wb") as f:
        f.write(body + blob(0xFADE0CC0, index + code + rights))
    assert len(code) == size and 12 + 16 + len(code) + len(rights) == total


def process_macho():
    out = fresh("process/macho")
    target = "x86_64-apple-macos13"

    def image(path, source, *link, minimum="13.0", signed=True):
        obj = compile(source, target)
        tool("ld64.lld", "-arch", "x86_64", "-platform_version", "macos", minimum, "14.0",
             "-adhoc_codesign" if signed else "-no_adhoc_codesign", "-no_uuid", obj, *link, "-o", path)
        return path

    system = image(f"{WORK}/libSystem.B.dylib", "int system_function(void) { return 0; }",
                   "-dylib", "-install_name", "/usr/lib/libSystem.B.dylib")
    libraries = []
    for name, minimum, signed in [("same", "14.0", True), ("other", "13.0", True), ("adhoc", "13.0", True), ("unsigned", "13.0", False)]:
        libraries.append(image(f"{out}/lib{name}.dylib", f"int {name}_function(void) {{ return 1; }}",
                               "-dylib", "-install_name", f"@rpath/lib{name}.dylib", system, minimum=minimum, signed=signed))
    uses = "".join(f"int {n}_function(void);\n" for n in ("same", "other", "adhoc", "unsigned", "system"))
    calls = " + ".join(f"{n}_function()" for n in ("same", "other", "adhoc", "unsigned", "system"))
    image(f"{out}/main", f"{uses}int main(void) {{ return {calls}; }}", *libraries, system, "-rpath", "@executable_path")
    runtime = 0x10000
    shutil.copy(f"{out}/main", f"{out}/open")
    sign(f"{out}/main", "TESTTEAM01", runtime)
    sign(f"{out}/open", "TESTTEAM01", runtime, ["com.apple.security.cs.disable-library-validation"])
    sign(f"{out}/libsame.dylib", "TESTTEAM01", 0)
    sign(f"{out}/libother.dylib", "TESTTEAM02", 0)


def main():
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    process_elf()
    process_pe()
    process_macho()
    search_elf()
    search_pe()


if __name__ == "__main__":
    main()
