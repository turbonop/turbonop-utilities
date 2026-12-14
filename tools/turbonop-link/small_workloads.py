"""Makes the small workloads of gate.py: programs compiled here with cl.exe
for each machine, and one with rustc, and the workload file that names them.

    python -I small_workloads.py <Visual Studio directory> <directory> <workloads.json>

The directory is emptied first. The workload file is written, or, if it is
there, its workloads of these names replaced.
"""

import json
import os
import re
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
CXX_MORE = """#include <cstdio>
#include <memory>
static int kept[16];
extern "C" __declspec(dllimport) unsigned long __stdcall GetCurrentThreadId();
extern "C" __declspec(dllexport) int more = 3;
extern "C" __declspec(dllexport) int print(int n) {
    auto p = std::make_unique<int[]>(n + 1);
    kept[n & 15] += static_cast<int>(GetCurrentThreadId()) + more;
    return std::printf("%d %d", p[n], kept[n & 15]);
}
"""
CXX_MAIN = """extern "C" int total(int n);
int main(int argc, char**) { return total(argc - 2); }
"""

# A driver: code and data in sections of their own, some of them pageable, and
# some thrown away once it has started.
DRIVER = """int counted;
#pragma data_seg("PAGEDATA")
int paged = 5;
#pragma data_seg()
#pragma bss_seg("PAGEBSS")
int cleared[40];
#pragma bss_seg()
#pragma const_seg("PAGECONS")
extern const int table[4] = {3, 1, 4, 1};
#pragma const_seg()
#pragma code_seg("PAGE")
__declspec(noinline) int pageable(int n) { return cleared[n & 31] + table[n & 3] + paged; }
#pragma code_seg("INIT")
__declspec(noinline) int once(int n) { return cleared[n & 7] = n; }
#pragma code_seg()
int DriverEntry(void* driver, void* registry) {
    counted += once(driver != registry);
    return pageable(counted);
}
"""
DRIVER_MORE = """extern int counted;
#pragma code_seg("PAGE")
int more(int n) { return counted * n; }
"""
DRIVER_OPTIONS = ["/DRIVER", "/SUBSYSTEM:NATIVE", "/NODEFAULTLIB", "/ENTRY:DriverEntry", "/DEBUG",
                  "/OPT:REF", "/OPT:ICF", "/MERGE:PAGECONS=PAGEDATA", "/SECTION:INIT,ERD"]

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
    ("x64-ltcg-dll", "x64", ["/O2", "/GL", "/Z7", "/EHsc", "/MT"],
     {"total.cpp": CXX, "more.cpp": CXX_MORE}, True,
     ["/LTCG", "/DEBUG", "/OPT:REF", "/OPT:ICF", "/GUARD:CF"]),
    ("x64-driver", "x64", ["/O2", "/Z7", "/GS-", "/kernel"],
     {"driver.c": DRIVER, "more.c": DRIVER_MORE}, False, DRIVER_OPTIONS),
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


RUST = """use std::collections::HashMap;
fn main() {
    let mut seen = HashMap::new();
    for word in std::env::args() {
        *seen.entry(word).or_insert(0) += 1;
    }
    println!("{seen:?}");
    std::thread::spawn(|| panic!("caught")).join().unwrap_err();
}
"""


def rust_workload(directory, studio):
    """A Rust program's link, its inputs kept as rustc gave them to its linker."""
    name = "x64-rust"
    rustc = shutil.which("rustc")
    if not rustc:
        print(f"{name}: not made, no rustc")
        return None
    home = os.path.join(directory, name)
    os.makedirs(home)
    with open(os.path.join(home, "words.rs"), "w", encoding="utf-8") as f:
        f.write(RUST)
    environment = developer_environment(studio, "x64")
    said = subprocess.run(
        [rustc, "words.rs", "--target", "x86_64-pc-windows-msvc", "-Copt-level=2", "-Cdebuginfo=2",
         "-Csave-temps", "--print", "link-args"],
        cwd=home, env=environment, capture_output=True, text=True)
    if said.returncode:
        print(f"{name}: not made, its compiler failed:\n{said.stdout}{said.stderr}")
        return None
    # (Each word quoted, as Rust writes a string; the linker the first.)
    words = [re.sub(r"\\(.)", r"\1", w) for w in re.findall(r'"((?:[^"\\]|\\.)*)"', said.stdout)][1:]
    words = [w for w in words if not w.upper().startswith("/OUT:")]
    words += [f"/LIBPATH:{p}" for p in environment["LIB"].split(";") if p]
    with open(os.path.join(home, "response.rsp"), "w", encoding="utf-8") as f:
        f.write("".join(f'"{w}"\n' for w in words))
    return {"name": name, "directory": home, "response": os.path.join(home, "response.rsp"),
            "options": ["/Brepro", "/INCREMENTAL:NO"], "image": name + ".exe", "debug": True,
            "gates": ["identity", "like"]}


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
             "image": name + (".dll" if library else ".exe"), "gates": ["identity", "like"]}
        if "/DEBUG" in options:
            w["debug"] = True
        if library:
            w["library"] = True
        if "/LTCG" in options:  # (c2.dll, beside the compiler.)
            w["environment"] = {"PATH": os.path.dirname(compiler)}
        if name == "x64-c":  # What every link costs, however small.
            w.update(gates=["identity", "like", "performance"], pairs=20, repeat=20)
        workloads.append(w)
    if rust := rust_workload(directory, studio):
        workloads.append(rust)
    names = {p[0] for p in PROGRAMS} | {"x64-rust"}
    made["workloads"] = workloads + [w for w in made["workloads"] if w["name"] not in names]
    with open(file, "w", encoding="utf-8") as f:
        json.dump(made, f, indent=2)
    print(f"{file}: {len(workloads)} small workloads")


if __name__ == "__main__":
    main()
