# turbonop-link's gates

A change to the linker that restructures it must leave its output the same
and its speed no worse (`docs/turbonop-link-architecture.md`). `gate.py`
decides both, for two linkers: the one before the change and the one after.

```text
python -I gate.py workloads.json identity before.exe after.exe
python -I gate.py workloads.json performance before.exe after.exe
```

Workload names after the linkers run only those. Windows only; nothing
beyond Python's standard library.

- **`identity`** passes if both linkers write the same bytes and say the
  same on every workload, and the one after does at 1 and 3 threads too.
  (Not the `.ilk`: that format is ours to change.)
- **`performance`** links in interleaved pairs. It passes if no measure
  (wall, user, kernel, peak commit) is worse by more than one standard
  error. Measures in doubt are run again with twice the pairs, then four
  times, and judged over all the pairs so far; more than two and a half
  errors worse over all three runs fails. It refuses to run on a machine that is busy.

The workload file names the inputs, by paths on the machine that has them,
so it isn't here. Its form is at the top of `gate.py`.
`small_workloads.py` makes the small programs (x64, x86, ARM64, a DLL,
LTCG) and their entries in it.
