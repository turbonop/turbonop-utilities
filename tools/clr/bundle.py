# SPDX-License-Identifier: Apache-2.0
"""Builds testdata/clr/bundle: .NET applications in one file each.

    python tools/clr/bundle.py

The .NET SDK's own bundler (Microsoft.NET.HostModel, which `dotnet publish
/p:PublishSingleFile=true` runs) puts them together, through Bundle.cs, around
hosts of ours (tools/deps/dotnet/host.c, of which .NET's bundler asks only the
marker that .NET's hosts have); its libraries are testdata/deps/dotnet's.
None of these programs runs. The ELF and Mach-O hosts are built in WSL, by its
clang and lld.

- app.exe: as .NET 6 and later have it (version 6 of the format).
- compressed.exe: the same, its files compressed.
- net5.exe, core3.exe: as .NET 5 (version 2) and .NET Core 3 (version 1).
- app-linux: with an ELF host.
- app-macos: with a Mach-O one, which the bundler signs, ad hoc.
- *.txt: what the bundler says it put where: each file's type, offset, size,
  size compressed (0: it isn't), and name.
"""

import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
WORK = os.path.join(ROOT, "target", "fixtures", "clr-bundle")
OUT = os.path.join(ROOT, "testdata", "clr", "bundle")
LIBRARIES = os.path.join(ROOT, "testdata", "deps", "dotnet")
# What is in each, and the fixture it is.
FILES = {
    "app.dll": "app.dll",
    "app.deps.json": "app.deps.json",
    "app.runtimeconfig.json": "app.runtimeconfig.json",
    "Lib.dll": "Lib-2.dll",
    "nat.dll": "nat.dll",
}


def run(*command):
    r = subprocess.run(command, cwd=WORK, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{' '.join(command)}\n{r.stdout}{r.stderr}")
    return r.stdout


def bundler():
    """Bundle.dll, compiled, with what it needs beside it."""
    dotnet = os.path.dirname(os.path.realpath(shutil.which("dotnet") or sys.exit("no dotnet on PATH")))
    sdk = sorted(glob.glob(os.path.join(dotnet, "sdk", "*")))[-1]
    model = os.path.join(sdk, "Microsoft.NET.HostModel.dll")
    # (Compiled with the assemblies of the runtime the SDK itself runs on.)
    with open(os.path.join(sdk, "dotnet.runtimeconfig.json")) as f:
        configuration = f.read()
    with open(os.path.join(WORK, "Bundle.runtimeconfig.json"), "w") as f:
        f.write(configuration)
    runtime = sorted(glob.glob(os.path.join(dotnet, "shared", "Microsoft.NETCore.App", "*")),
                     key=lambda d: int(os.path.basename(d).split(".")[0]))[-1]
    references = [r for r in glob.glob(os.path.join(runtime, "*.dll")) if os.path.basename(r).startswith("System.")
                  and "Native" not in r]
    out = os.path.join(WORK, "Bundle.dll")
    run("dotnet", os.path.join(sdk, "Roslyn", "bincore", "csc.dll"), "/nologo", "/noconfig", "/nostdlib+",
        f"/out:{out}", f"/r:{model}", *[f"/r:{r}" for r in references], os.path.join(HERE, "Bundle.cs"))
    shutil.copy(model, WORK)
    return out


def elf_host():
    shutil.copy(os.path.join(ROOT, "tools", "deps", "dotnet", "host.c"), WORK)
    run("wsl.exe", "-e", "clang", "-O1", "-ffreestanding", "-fno-ident", "-fno-asynchronous-unwind-tables", "-static",
        "-nostdlib", "-fuse-ld=lld", "-Wl,-e,start", "-Wl,--build-id=none", "host.c", "-o", "app-linux")
    return os.path.join(WORK, "app-linux")


def macho_host():
    shutil.copy(os.path.join(ROOT, "tools", "deps", "dotnet", "host.c"), WORK)
    run("wsl.exe", "-e", "clang", "--target=x86_64-apple-macos13", "-O1", "-ffreestanding", "-fno-stack-protector",
        "-fno-ident", "-c", "host.c", "-o", "app-macos.o")
    run("wsl.exe", "-e", "ld64.lld", "-arch", "x86_64", "-platform_version", "macos", "13.0", "13.0", "-e", "_start",
        "app-macos.o", "-o", "app-macos")
    return os.path.join(WORK, "app-macos")


def main():
    for d in (WORK, OUT):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    tool = bundler()
    pe = os.path.join(LIBRARIES, "host.exe")
    for name, host, version, system, options in [
        ("app.exe", pe, "8.0", "WINDOWS", []),
        ("compressed.exe", pe, "8.0", "WINDOWS", ["compressed"]),
        ("net5.exe", pe, "5.0", "WINDOWS", []),
        ("core3.exe", pe, "3.1", "WINDOWS", []),
        ("app-linux", elf_host(), "8.0", "LINUX", []),
        ("app-macos", macho_host(), "8.0", "OSX", []),
    ]:
        files = os.path.join(WORK, f"in-{name}")
        os.makedirs(os.path.join(files, "data"))
        # (The bundler knows an application's configuration by its host's name.)
        program = "app.exe" if system == "WINDOWS" else "app"
        shutil.copy(host, os.path.join(files, program))
        for file, fixture in FILES.items():
            shutil.copy(os.path.join(LIBRARIES, fixture), os.path.join(files, file))
        with open(os.path.join(files, "data", "notes.txt"), "w", newline="\n") as f:
            f.write("Neither an assembly nor a library. " * 8 + "\n")
        made = os.path.join(WORK, f"out-{name}")
        said = run("dotnet", tool, files, program, made, version, system, *options)
        shutil.copy(os.path.join(made, program), os.path.join(OUT, name))
        with open(os.path.join(OUT, f"{name}.txt"), "w", newline="\n") as f:
            f.write(said)


if __name__ == "__main__":
    main()
