# LLVM bitcode fixtures

`tools/llvm-bitcode/build.cmd` builds these with clang and the LLVM tools (an
LLVM build's, 24), from our sources in `tools/llvm-bitcode` (with the
repository mapped to `R:`, so the paths they record are `R:\...`), and
`tools/llvm-bitcode/oracle.py` writes what the LLVM tools say about them. The
crate's tests (`crates/formats/llvm-bitcode/tests`) compare against those.

| File | What it is |
|---|---|
| `kinds.bc` | `kinds.c` at `-O1 -g` (Linux): every kind of instruction clang makes from C (varargs, vectors, a switch, computed goto, atomics, casts, a struct return, select, intrinsics, inline assembly, fneg), and globals of each kind (an alias, an ifunc, TLS, a section, a weak function, a pointer into an array). Debug information in the functions' own metadata blocks. |
| `shapes-linux.bc` | `shapes.cpp` at `-O0 -g` (Linux): classes with virtual functions, a template, exceptions (`invoke`, `landingpad`, `resume`), a static initializer, calls through pointers. |
| `shapes-windows.bc` | `shapes.cpp` at `-O1 -g` for Windows: the funclets (`catchswitch`, `catchpad`, `catchret`, `cleanuppad`, `cleanupret`), MSVC's mangling and RTTI, unnamed globals (`@0`). |
| `layouts.bc`, `layouts.o` | `layouts.cpp`, `clang -std=c++17 -O1 -g`, and the ELF object `llc` makes of that very module: its DWARF describes the same types. |
| `enums.bc`, `enums.o` | `enums.rs`, `rustc -Cdebuginfo=2 -Copt-level=1` for musl, and the object of it. |
| `kinds-thin.bc` | `kinds.c` at `-O2 -flto=thin`: a ThinLTO summary, a symbol table (`irsymtab`), and the string table. |
| `every.bc` | `every.ll`, assembled by `opt`: every instruction, type, constant, linkage, comdat kind, and global property clang doesn't make, and a symbol table. |
| `rare.bc` | `rare.ll`, assembled by `opt`: allocations in the data layout's address space, scalable vectors of one number, AVR's calling conventions, module-level assembly for several targets, types only debug records name, one source location in two functions, and a number LLVM cuts short. |
| `constructors.bc` | `constructors.ll`, assembled by `opt`: functions that run before `main`, by priority, listed in another order. |
| `linked.bc` | `kinds.bc` and `shapes-linux.bc` linked into one module (`llvm-link`), as a ThinLTO object (`opt --thinlto-bc`): two compile units, and a summary beside debug information. |
| `summary.bc` | `summary.ll` as a ThinLTO object (`opt --thinlto-bc`): what a summary says of calls a profile counted, of variables only read or written, and of each linkage and visibility. |
| `vtables.bc`, `vtables-full.bc` | `vtables.cpp` for ThinLTO (`-flto=thin -fwhole-program-vtables`) and full LTO (`-flto`): the summary has virtual calls by the type of their vtable; full LTO's says nothing can be imported. |
| `embed-darwin.bc` | `embed.c` at `-O1 -flto` for macOS: bitcode in Darwin's wrapper. |
| `embed-elf.o`, `embed-macho.o`, `embed-coff.obj`, `embed-wasm.o` | `embed.c` with `-fembed-bitcode`: bitcode and the command line in each object format's sections. |
| `multi.bc` | `llvm-cat -b kinds-thin.bc every.bc`: two modules, each with its string table. |
| `libbitcode.a` | `llvm-ar`: `kinds-thin.bc`, `every.bc`, and `embed-elf.o`. |
| `warn.dia` | `warn.c`'s warnings, notes, and fix-its as clang's serialized diagnostics (`DIAG`). |
| `fuzz-target-type.bin` | A fuzzer's find (from `kinds.bc`): a type table with an empty `TYPE_CODE_TARGET_TYPE` record, which panicked. |
| `embed.opt.bitstream` | `embed.c`'s optimization remarks at `-O2`, as a remarks bitstream (`RMRK`). |

The oracles' outputs, each beside its file:

- `<file>.dump.txt`: `llvm-bcanalyzer --dump --disable-histogram`.
- `<file>.stats.txt`, `.nonsymbolic.txt`, `.blockinfo.txt`: its other
  options (the summary with record histograms; `--non-symbolic`;
  `--dump-blockinfo --show-binary-blobs`).
- `<file>.ll`: `llvm-dis`.
- `<file>.symtab.txt`: `llvm-lto2 dump-symtab`.
- `<file>.nm.txt`: `llvm-nm`: each symbol's letter and name.

They are compared byte for byte (`.gitattributes` keeps them as they
were written, with `\n` line ends).
