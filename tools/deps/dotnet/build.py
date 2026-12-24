# SPDX-License-Identifier: Apache-2.0
"""Builds the .NET programs of the dependency tests (testdata/deps/dotnet).

    python tools/deps/dotnet/build.py

LLVM_BIN names LLVM's bin directory (clang, lld); the C# compiler is the .NET
SDK's (`dotnet` on PATH). Nothing of .NET's own is referred to: the libraries
that a runtime has are stand-ins of the same names and versions, with the few
types a C# program needs (corlib.cs, facade.cs). None of these programs runs.

- System.Private.CoreLib.dll, System.Runtime.dll, netstandard.dll: .NET 8's.
- app.dll: a program for .NET 8; app-x64.dll, the same for x64 alone;
  Lib-1.dll, Lib-2.dll, Lib-3.dll: versions of the library it refers to (the
  second); User.dll, a library that uses what the first hasn't.
- standard.dll: a library for .NET Standard.
- mscorlib.dll, framework.exe, framework-x86.exe, signed.exe, Lib-net-2.dll,
  Lib-signed-1.dll, Lib-signed-2.dll: a program for .NET Framework, one for
  x86, one that refers to a library with a public key (tools/clr/sample.pub;
  no one has signed them), and the library's versions.
- app.runtimeconfig.json, app.deps.json, signed.exe.config: what may stand
  beside those programs (the fuzzer's seeds).
- nat.dll, nat32.dll: the native library; needs.dll, one that needs inner.dll;
  host.exe: a native host's stand-in.
"""

import glob
import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
BIN = os.environ.get("LLVM_BIN") or sys.exit("set LLVM_BIN to LLVM's bin directory")
WORK = os.path.join(ROOT, "target", "fixtures", "deps-dotnet")
OUT = os.path.join(ROOT, "testdata", "deps", "dotnet")
KEY = os.path.join(ROOT, "tools", "clr", "sample.pub")


def run(*command):
    r = subprocess.run(command, cwd=WORK, capture_output=True, text=True)
    if r.returncode:
        sys.exit(f"{' '.join(command)}\n{r.stdout}{r.stderr}")


def compiler():
    dotnet = os.path.dirname(os.path.realpath(shutil.which("dotnet") or sys.exit("no dotnet on PATH")))
    found = sorted(glob.glob(os.path.join(dotnet, "sdk", "*", "Roslyn", "bincore", "csc.dll")))
    return found[-1] if found else sys.exit("no C# compiler in the .NET SDK")


CSC = compiler()


def assembly(name, sources, references=(), version=None, target="library", file=None, options=(),
             fixture=True):
    """The assembly `name`, copied to the fixtures (if it is one) as `file`."""
    sources = [os.path.join(HERE, s) for s in sources]
    if version:
        about = os.path.join(WORK, "version.cs")
        with open(about, "w", newline="\n") as f:
            if "lib.cs" in sources[0] and "corlib" not in sources[0]:
                f.write(f'class Number {{ public const string Version = "{version}"; }}\n')
            else:
                f.write(f'[assembly: System.Reflection.AssemblyVersion("{version}")]\n')
        sources.append(about)
    directory = os.path.join(WORK, file or name)
    os.makedirs(directory, exist_ok=True)
    out = os.path.join(directory, name)
    run("dotnet", CSC, "/nologo", "/noconfig", "/nostdlib+", "/deterministic", "/optimize+", "/debug-",
        "/nowarn:8021,1685,0626,0169,1701,1702", f"/pathmap:{ROOT}=/src", f"/target:{target}", f"/out:{out}",
        *[f"/r:{r}" for r in references], *options, *sources)
    if fixture:
        shutil.copy(out, os.path.join(OUT, file or name))
    return out


def native(name, source, *flags, target="x86_64", libraries=()):
    """The native image `name`; an import library beside it."""
    made = os.path.join(WORK, name)
    run(os.path.join(BIN, "clang.exe"), f"--target={target}-pc-windows-msvc", "-O1", "-ffreestanding", "-fno-ident",
        "-c", os.path.join(HERE, source), "-o", made + ".o")
    run(os.path.join(BIN, "lld-link.exe"), "/nologo", "/nodefaultlib", "/Brepro", *flags, made + ".o", *libraries,
        f"/out:{made}", f"/implib:{made}.lib")
    shutil.copy(made, os.path.join(OUT, name))


CONFIGURATIONS = {
    "app.runtimeconfig.json": """{
  "runtimeOptions": {
    "tfm": "net8.0",
    "rollForward": "Minor", // The same as without.
    "frameworks": [
      { "name": "Microsoft.NETCore.App", "version": "8.0.0" },
      { "name": "Other.Framework", "version": "8.0.0-rc.1", "rollForward": "LatestPatch" }
    ],
    "additionalProbingPaths": [ "packages" ]
  }
}
""",
    "app.deps.json": """{
  "runtimeTarget": { "name": ".NETCoreApp,Version=v8.0", "signature": "" },
  "targets": {
    ".NETCoreApp,Version=v8.0": {
      "app/1.0.0": { "dependencies": { "Lib": "2.0.0" }, "runtime": { "app.dll": {} } },
      "Lib/2.0.0": {
        "runtime": { "lib/net8.0/Lib.dll": { "assemblyVersion": "2.0.0.0", "fileVersion": "2.0.0.0" } },
        "runtimeTargets": {
          "runtimes/win-x64/native/nat.dll": { "rid": "win-x64", "assetType": "native", "fileVersion": "0.0.0.0" }
        }
      }
    }
  },
  "libraries": {
    "app/1.0.0": { "type": "project", "serviceable": false, "sha512": "" },
    "Lib/2.0.0": { "type": "package", "serviceable": true, "sha512": "", "path": "lib/2.0.0" }
  }
}
""",
    "signed.exe.config": """<?xml version="1.0"?>
<configuration>
  <startup><supportedRuntime version="v4.0"/></startup>
  <runtime>
    <assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">
      <publisherPolicy apply="no"/>
      <probing privatePath="bin;more"/>
      <dependentAssembly>
        <assemblyIdentity name="Lib" publicKeyToken="3c2bcf978d667749" culture="neutral"/>
        <bindingRedirect oldVersion="0.0.0.0-2.0.0.0" newVersion="1.0.0.0"/>
        <codeBase version="1.0.0.0" href="one/Lib.dll"/>
      </dependentAssembly>
    </assemblyBinding>
  </runtime>
</configuration>
""",
}


def main():
    for d in (WORK, OUT):
        shutil.rmtree(d, ignore_errors=True)
        os.makedirs(d)
    for name, text in CONFIGURATIONS.items():
        with open(os.path.join(OUT, name), "w", newline="\n") as f:
            f.write(text)
    core = assembly("System.Private.CoreLib.dll", ["corlib.cs"], version="8.0.0.0")
    assembly("System.Runtime.dll", ["facade.cs"], [core], version="8.0.0.0")
    assembly("netstandard.dll", ["facade.cs"], [core], version="2.1.0.0")
    # What a program is compiled with: the types in the assembly it refers to.
    made_with = {n: assembly(f"{n}.dll", ["corlib.cs"], version=v, file=f"reference-{n}.dll", fixture=False)
                 for n, v in (("System.Runtime", "8.0.0.0"), ("netstandard", "2.1.0.0"))}
    net8 = [made_with["System.Runtime"]]
    lib = {n: assembly("Lib.dll", ["lib.cs"], net8, version=f"{n}.0.0.0", file=f"Lib-{n}.dll",
                       options=["/define:OLD"] if n == 1 else []) for n in (1, 2, 3)}
    assembly("app.dll", ["app.cs"], [*net8, lib[2]], target="exe", options=["/define:CORE"])
    assembly("app.dll", ["app.cs"], [*net8, lib[2]], target="exe", options=["/define:CORE", "/platform:x64"],
             file="app-x64.dll")
    assembly("User.dll", ["user.cs"], [*net8, lib[2]])
    assembly("standard.dll", ["lib.cs"], [made_with["netstandard"]], version="1.0.0.0")

    mscorlib = assembly("mscorlib.dll", ["corlib.cs"], version="4.0.0.0", options=["/runtimemetadataversion:v4.0.30319"])
    plain = assembly("Lib.dll", ["lib.cs"], [mscorlib], version="2.0.0.0", file="Lib-net-2.dll")
    assembly("framework.exe", ["app.cs"], [mscorlib, plain], target="exe")
    assembly("framework-x86.exe", ["app.cs"], [mscorlib, plain], target="exe", options=["/platform:x86"])
    signed = {n: assembly("Lib.dll", ["lib.cs"], [mscorlib], version=f"{n}.0.0.0", file=f"Lib-signed-{n}.dll",
                          options=[f"/keyfile:{KEY}", "/publicsign+"]) for n in (1, 2)}
    assembly("signed.exe", ["app.cs"], [mscorlib, signed[2]], target="exe")

    dll = ("/dll", "/noentry")
    native("nat.dll", "native.c", *dll, "/machine:x64")
    native("nat32.dll", "native.c", *dll, "/machine:x86", target="i686")
    native("inner.dll", "inner.c", *dll, "/machine:x64")
    native("needs.dll", "needs.c", *dll, "/machine:x64", libraries=[os.path.join(WORK, "inner.dll.lib")])
    native("host.exe", "host.c", "/entry:start", "/subsystem:console", "/machine:x64")


if __name__ == "__main__":
    main()
