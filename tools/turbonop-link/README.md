# turbonop-link's gates and coverage

A change to the linker that restructures it must leave its output the same
and its speed no worse (`docs/turbonop-link-architecture.md`). `gate.py`
decides both, for two linkers: the one before the change and the one after.

```text
python -I gate.py workloads.json identity before.exe after.exe
python -I gate.py workloads.json like link.exe after.exe
python -I gate.py workloads.json performance before.exe after.exe
```

Workload names after the linkers run only those. Windows only; nothing
beyond Python's standard library.

- **`identity`** passes if both linkers write the same bytes and say the
  same on every workload, and the one after does at 1 and 3 threads too.
  (Not the `.ilk`: that format is ours to change.)
- **`like`** passes if each small program's image has the same bytes as the
  one link.exe makes of it (but for the count of its PDB's writings). Give
  link.exe by its path: its own files are beside it.
- **`performance`** links in interleaved pairs. It passes if no measure
  (wall, user, kernel, peak commit) is worse by more than one standard
  error. Measures in doubt are run again with twice the pairs, then four
  times, and judged over all the pairs so far; more than two and a half
  errors worse over all three runs fails. It refuses to run on a machine that is busy.

The workload file names the inputs, by paths on the machine that has them,
so it isn't here. Its form is at the top of `gate.py`.
`small_workloads.py` makes the small programs (x64, x86, ARM64, a DLL, a
driver, LTCG, relinks, and Rust if it is installed) and their entries in it.

## Like link.exe

`like/` holds small programs, each linked many ways by link.exe, whose
outputs are kept in `testdata/turbonop-link/like`: the linker's tests compare
its own with them byte for byte. `like/build.cmd` makes the inputs and runs
the links of `testdata/turbonop-link/like/links.txt` (it needs link.exe
14.52, and compilers for x64, x86, and ARM64). To run both linkers here:

```text
python -I like/links.py check <turbonop-link.exe> [--link <link.exe>] [<image> ...]
```

## Coverage

`coverage.py` says what the linker's tests never run: the lines missed in
each file, and in the files named, where. It needs the LLVM tools of rustc's
own version (the toolchain's `llvm-tools` component, or that component's
archive from static.rust-lang.org, unpacked anywhere):

```text
python -I coverage.py --llvm-tools <dir> --target <dir> [--test it] [patch.rs ...]
```
