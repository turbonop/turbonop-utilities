"""Makes the small workloads of gate.py: programs compiled here with cl.exe
for each machine, and the workload file that names them.

    python -I small_workloads.py <Visual Studio directory> <directory> <workloads.json>

The directory is emptied first. The workload file is written, or, if it is
there, its workloads of these names replaced.
"""

import json
import os
import shutil
import subprocess
import sys

HELLO = '#include <stdio.h>\nint main(void) { return puts("hello") < 0; }\n'
CXX = """#include <stdexcept>
#include <string>
#include <vector>
#include <windows.h>
struct Shape { virtual ~Shape() {} virtual int area() const = 0; };
template <int N> struct Square : Shape { int area() const override { return N * N; } };
inline int twice(int n) { return 2 * n; }
thread_local int calls = 7;
int checked(int n) { if (n < 0) throw std::runtime_error("negative: " + std::to_string(n)); return twice(n); }
extern "C" __declspec(dllexport) int total(int n) {
    ++calls;
    Square<3> a; Square<4> b;
    std::vector<const Shape*> shapes{&a, &b};
    int sum = calls;
    try { sum += checked(n); } catch (const std::exception&) { sum = -1; }
    for (auto s : shapes) sum += s->area();
    return sum;
}
"""
CXX_MAIN = """extern "C" int total(int n);
int main(int argc, char**) { return total(argc - 2); }
"""

# A COFF object's machine (its first two bytes), by vcvarsall's argument.
MACHINES = {"x64": 0x8664, "x64_x86": 0x014C, "x64_arm64": 0xAA64}

# Name, vcvarsall's argument, cl's options, sources, whether it is a DLL,
# and the linker's options.
PROGRAMS = [
    ("x64-c", "x64", ["/O2", "/MT"], {"hello.c": HELLO}, False, []),
    ("x64-debug", "x64", ["/O2", "/Z7", "/EHsc", "/MT", "/Gy", "/guard:cf"],
     {"total.cpp": CXX, "main.cpp": CXX_MAIN}, False,
     ["/DEBUG", "/OPT:REF", "/OPT:ICF", "/GUARD:CF", "/MAP"]),
    ("x64-dll", "x64", ["/O2", "/Zi", "/EHsc", "/MD"], {"total.cpp": CXX}, True, ["/DEBUG"]),
    ("x64-ltcg", "x64", ["/O2", "/GL", "/EHsc", "/MT"],
     {"total.cpp": CXX, "main.cpp": CXX_MAIN}, False, ["/LTCG"]),
    ("x86-debug", "x64_x86", ["/O2", "/Z7", "/EHsc", "/MT"],
     {"total.cpp": CXX, "main.cpp": CXX_MAIN}, False, ["/DEBUG", "/OPT:REF", "/OPT:ICF"]),
    ("arm64-debug", "x64_arm64", ["/O2", "/Z7", "/EHsc", "/MT"],
     {"total.cpp": CXX, "main.cpp": CXX_MAIN}, False, ["/DEBUG", "/OPT:REF", "/OPT:ICF"]),
]


def developer_environment(studio, target):
    """The environment vcvarsall.bat makes for `target`."""
    script = os.path.join(studio, "VC", "Auxiliary", "Build", "vcvarsall.bat")
    # (From C:\\: the script fails where the current directory is a Dev Drive.)
    out = subprocess.run(f'cmd /d /s /c ""{script}" {target} >nul && set"', cwd="C:\\",
                         capture_output=True, text=True, check=True).stdout
    return dict(line.split("=", 1) for line in out.splitlines() if "=" in line[1:])


def main():
    studio, directory, file = sys.argv[1:]
    directory = os.path.abspath(directory)
    # (Read before the directory is emptied: it may be in it.)
    made = {"work": os.path.join(directory, "work"), "workloads": []}
    if os.path.exists(file):
        with open(file, encoding="utf-8") as f:
            made = json.load(f)
    if os.path.isdir(directory):
        shutil.rmtree(directory)
    workloads = []
    for name, target, flags, sources, library, options in PROGRAMS:
        home = os.path.join(directory, name)
        os.makedirs(home)
        for source, text in sources.items():
            with open(os.path.join(home, source), "w", encoding="utf-8") as f:
                f.write(text)
        environment = developer_environment(studio, target)
        compiler = shutil.which("cl", path=environment.get("Path", environment.get("PATH")))
        said = subprocess.run([compiler, "/nologo", "/c", *flags, *sources], cwd=home,
                              env=environment, capture_output=True, text=True)
        if said.returncode:
            print(f"{name}: not made, its compiler failed:\n{said.stdout}{said.stderr}")
            continue
        # (Where a target's compiler isn't installed, another's answers. An
        # LTCG object has no machine here.)
        if "/GL" not in flags:
            with open(os.path.join(home, os.path.splitext(next(iter(sources)))[0] + ".obj"), "rb") as f:
                machine = int.from_bytes(f.read(2), "little")
            if machine != MACHINES[target]:
                print(f"{name}: not made, no compiler for {target} (its object's machine is 0x{machine:04X})")
                continue
        paths = [p for p in environment["LIB"].split(";") if p]
        lines = [os.path.splitext(s)[0] + ".obj" for s in sources]
        lines += [f'/LIBPATH:"{p}"' for p in paths]
        with open(os.path.join(home, "response.rsp"), "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        w = {"name": name, "directory": home, "response": os.path.join(home, "response.rsp"),
             "options": ["/Brepro", "/INCREMENTAL:NO", *options, *(["/DLL"] if library else [])],
             "image": name + (".dll" if library else ".exe"), "gates": ["identity"]}
        if "/DEBUG" in options:
            w["debug"] = True
        if library:
            w["library"] = True
        if "/LTCG" in options:  # (c2.dll, beside the compiler.)
            w["environment"] = {"PATH": os.path.dirname(compiler)}
        if name == "x64-c":  # What every link costs, however small.
            w.update(gates=["identity", "performance"], pairs=20, repeat=20)
        workloads.append(w)
    names = {p[0] for p in PROGRAMS}
    made["workloads"] = workloads + [w for w in made["workloads"] if w["name"] not in names]
    with open(file, "w", encoding="utf-8") as f:
        json.dump(made, f, indent=2)
    print(f"{file}: {len(workloads)} small workloads")


if __name__ == "__main__":
    main()
