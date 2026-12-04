# turbonop-lib's phase 0 spikes

These are the scripts and sources behind the measurements in
[docs/turbonop-lib.md](../../docs/turbonop-lib.md#phase-0-results). They are
throwaway experiments, not tests. Each one is kept so its result can be
reproduced, or checked again with a new compiler or linker.

All the scripts expect:
- Visual Studio 18 Enterprise. Each script calls its `vcvars64.bat`; edit
  the path for another edition.
- Python 3.
- An LLVM Release build for `lld-link`, `llvm-lib`, and `llvm-pdbutil`.
  `LLVM_BIN` overrides the default, `C:\jm\dev\llvm-project\build-release\bin`.

Every script runs in its own directory, whatever the current directory.
Outputs (objects, programs, PDBs, libraries, logs) land beside the sources,
and `.gitignore` keeps them out of the repository.

## `corpus`: the LLVM libraries measured

`configure-z7.cmd` and `build-z7.cmd` make a Debug `/Z7` build of LLVM,
clang, and lld, with LLVM's precompiled headers. The `-nopch` pair makes the
same build without them. `LLVM_SRC` names the llvm-project checkout (the
default is `C:\jm\dev\llvm-project`). The plan's numbers are at
`c74b358f44c3`.

## `pch`: a synthesized precompiled-types object

`run.cmd` runs every step in order:

1. `build.cmd` compiles `a.cpp`, `b.cpp`, and `main.cpp`, plus a real
   `/Yc`/`/Yu` pair (`pch.cpp`, `user.cpp`) for comparison.
2. `spike.py full a.obj` moves all of a.obj's type records into
   `a.pch.obj`. It writes `a.user.obj`, which names them with `LF_PRECOMP`.
3. `spike.py share a.obj b.obj` moves the records the two objects share
   (their longest common prefix) into `ab.pch.obj`. It writes
   `a.share.obj` and `b.share.obj`.
4. `link.cmd` links the baseline and both results:
   - with link.exe and lld-link;
   - from the command line and through a library;
   - with lld's `/DEBUG:GHASH`, and with link.exe's `/DEBUG:FASTLINK`.

   Then it runs them. Compare the PDBs with
   `llvm-pdbutil pretty -all`.
5. `spike.py prefix a.obj <count> <tag>` puts only the first *count*
   records in the PCH. `link2.cmd` links the `noids` and `ids` splits.
   - `ids` includes `LF_FUNC_ID`. With it, link.exe loses the functions'
     signatures.
   - The counts 16 and 22 are for `a.obj` as MSVC 14.52 built it. Check
     them with `llvm-pdbutil dump -types a.obj`.
6. `chks64.py` makes `a.stale.obj` (code changed, `.chks64` not updated)
   and `a.zeroed.obj` (`.chks64` zeroed). `chk.cmd` links both with both
   linkers.

## `weak`: `NOLIBRARY` weak externals for `--pull=preserve`

`weak.py <name>` makes `shared_f` in `<name>.obj` a weak external
(`NOLIBRARY`), whose alternate `shared_f_tl` is in `x.obj`. `a.obj` has
the static initializer (the side effect), and `b.obj` is the member the
archive index names for `shared_f`.
- `run.cmd` compiles everything and builds `orig.lib`. It then builds
  `weak.lib` with b made weak. This was the first attempt, and the wrong
  member: it changes which member the index names.
- `run2.cmd` builds `weak2.lib` with a made weak. This is the result in
  the plan. It links with link.exe (`/OPT:REF` and `/OPT:NOREF`) and
  lld-link. Run `run.cmd` first.
- `run3.cmd` adds `main5` and `main6`.
- `main1` to `main6` reference different members and symbols. Each
  link's output is in `<main>-<library>[-lld|-noref].link.txt`. Compare
  which members load, and run the programs.
- `idx.cmd` shows which member the archive index names when two define a
  symbol, and that `lib.exe` reverses its command line.

## `big`: the 4 GiB limit

`make.py` writes five objects, each with one 1.1 GiB section. `run.cmd`
archives them with `lib.exe` and `llvm-lib`, over and under 4 GiB.
`link.cmd` links against llvm-lib's 5.5 GiB library with both linkers.
Together the objects and libraries take about 14 GiB of disk.

## `prune`: do linkers drop types no symbol refers to?

`build.cmd` generates 200 structures, each used only by its own `/Gy`
function (`make.py`). It links them with `/OPT:REF` and `/OPT:NOREF`, with
both linkers. It also links a `/Yc` object holding all 200 with a `/Yu`
user that refers to one. `count.sh` (from Git Bash or WSL) counts what
reached each PDB.

Neither linker pruned anything: all 200 structures and all 200 function
ids arrived every time.

## `tables`: side tables through a fold (phase 2.3)

`run.py [config...]` compiles `tools/coff/tables/one.cpp` and `two.cpp`
and `three.cpp` here (which share `shared.h`'s inline functions), for each
configuration: cl for x64 (`/guard:cf /guard:ehcont`, with and without
`/Gy`; `/volatileMetadata`; `/d2guardretpoline`), x86 (`/guard:cf`, with
SafeSEH and FPO), and ARM64, and clang-cl for x64 and x86. It makes
`orig.lib` with lib.exe and `fold.lib` with turbonop-lib
(`TURBOLIB_OPTIONS=--fold=identical`), links `main.cpp` against each with
link.exe and lld-link, under `/OPT:NOREF` and `/OPT:REF`, and compares the
images' tables by name (from the map file): the load config's CFG,
longjmp, EH continuation, and SafeSEH tables, the volatile metadata, the
dynamic relocations (retpoline), and the PDB's FPO data. Then it runs the
x64 and x86 programs, which take an inline function's address and call it
through CFG, longjmp, throw, fault, and call through an import's address.
`TURBONOP_LIB` names turbonop-lib.exe (the default is `target\release`'s). The
outputs land in `out\`.

## `debug`: synthesized members' debug information (phase 2.4)

Not a spike: the sources of turbonop-fold's debug-information fixtures.
`build.cmd` builds them into `testdata\coff\fold` (its comments list each
object). `check.py <turbonop-lib.exe>` links `main.cpp` against libraries of
them, made by lib.exe and folded by turbonop-lib, with link.exe and lld-link,
runs both programs, and compares the PDBs with
`corpus\pdbcompare.py`, which compares procedures (signatures, locals,
inline sites, lines) and other module symbols structurally, from
llvm-pdbutil's dumps. `--options=...` sets turbonop-lib's options (the
default is `--fold=identical`; phase 3's checks used
`--options=--precomp=library` and `--options="--fold=identical
--precomp=library"`).

## `loose`: less conservative folding (phase 4)

Not a spike: the sources of turbonop-fold's phase 4 fixtures. `build.cmd`
builds `a.cpp`, `b.cpp`, and `c.cpp` (which include `shared.h`, each with
its own `VARIANT`) into `testdata\coff\loose` with cl and clang-cl (its
comments list each object). `check.py <turbonop-lib.exe>` links `main.cpp`
against a library of each set, made by lib.exe and folded by turbonop-lib in
each of six combinations of `--fold=select-any`, `--pick`, `--locals`,
`--pull`, and `--precomp`, with link.exe and lld-link, under `/OPT:REF` and
`/OPT:NOREF`, runs both programs and compares what they print, and runs
`turbonop-lib verify` with the mode's options on each folded library.

## `defaults`: with no options, the real tools' archives

Not a spike: the sources of the defaults test (turbonop-lib's promise that,
with no options, it writes byte for byte what `lib.exe`, `llvm-lib`, GNU
`ar` and `ranlib`, `llvm-ar`, `llvm-ranlib`, and `llvm-libtool-darwin`
write). `build.sh` (in Linux, first) compiles `a.cpp`, `b.cpp`, and
`c.cpp` (which share `shared.h`'s COMDATs) with g++ and clang++ for ELF;
`build.cmd` compiles them with cl and clang-cl (`d.cpp`; and `gl.cpp`
with `/GL`) for COFF and with clang++ for Mach-O. Each then runs
`archives.py make`, which makes the archives of
`testdata/turbonop-lib/defaults/archives.txt` with the real tools.
`archives.py check --turbonop-lib <turbonop-lib>` runs every command with
turbonop-lib and compares its archives with the committed ones and, where
the real tool is here (lib.exe by vswhere, GNU `ar` on PATH, LLVM's tools
from `LLVM_BIN`), with the tool's; CI's `turbonop-lib-defaults` job runs it
with the runner's lib.exe and GNU `ar`. `cargo test` compares with the
committed archives alone (`apps/turbonop-lib/src/defaults.rs`).

## `budget`: `--max-members` and merging synthesized members (2.9)

`run.py <turbonop-lib.exe>` folds p1.cpp to p5.cpp (inline functions held by
nested sets of members; their initializers in i1.cpp to i5.cpp) at several
`--max-members` budgets, checks each with `turbonop-lib verify`, and links
seven programs against each with link.exe and lld-link, `/OPT:REF` and
`/OPT:NOREF`: the output, the original members loaded and their order
(`/VERBOSE`), and `compare-images` must match lib.exe's library's. Then
`merge/` shows what a synthesized member holding two giver sets' COMDATs
would do (hand-made, as objects): an unresolved reference, an extra member
loaded with its initializer, the extra code kept under `/OPT:NOREF`, and a
member that no longer loads. The plan's 2.9 has the results.

## `sections`: sections of your own (`--sections`)

Sources of a program whose own initializer vector (`.myinit$a` to `$z`,
run in order) and registry (`.myreg$a` to `$z`, sorted) are filled by
`#pragma init_seg`. `build.cmd` builds `testdata/turbonop-lib/sections` (cl's
and clang-cl's objects, and lib.exe's libraries of them; the `lib`
personality's `declared_sections_on_real_objects` test folds them).
`run.py <turbonop-lib.exe>` folds them declared
`.myinit$*:initializers,.myreg$*:data` under each `pull` and `locals`,
checks each with `turbonop-lib verify --sections=`, and links the program
against each with link.exe and lld-link, `/OPT:REF` and `/OPT:NOREF`:
its output, the members loaded (`loads`), and `compare-images` against
lib.exe's library's. The plan's "Sections of your own" has the results.

## `preserve`: members with initializers reached through folded names

Red-teams `--pull=preserve` (which folds groups whatever their first
definer does when loaded: the index is the original's). A library of six
cl members (rt.h: an inline function's guarded static, a template's
function and static data members, a class's vftable and virtual
functions; two members with initializers, two that refer to the
template's function without a copy, `extern template`), in two orders
and as two libraries in both orders. `run.py <turbonop-lib.exe>` folds each
with `preserve` and `relaxed` and links programs that reach the library
only through a folded name (each such name by `/INCLUDE`, the template's
function by `extern template`, each member's function) with link.exe
(`/OPT:REF`, `/OPT:NOREF`, `/INCREMENTAL`) and lld-link (`/OPT:REF`,
`/OPT:NOREF`), at `/Od` and `/O2`: under `preserve` each must print what
it prints against lib.exe's libraries (the initializers that ran, in
order) and load the same members in the same order (`loads`); `relaxed`
shows the cases tell. `build.cmd` builds `testdata/turbonop-lib/preserve`
(the `lib` personality's
`preserve_folds_a_definer_with_initializers_and_keeps_the_index` test).
The plan's "`--pull=relaxed` on LLVM" has the results.

## `aliases`: the index entry of a name several members alias

`measure.py` makes objects defining one name as an alias (clang-cl's
`??_E` form), a definition, a COMDAT, a common symbol, and other weak
externals, in different orders and machines, archives each case with
lib.exe and llvm-lib, and prints which member each index table names.
The plan's phase 1 notes have lib.exe's rule.

## `loads`: which members a link loads

`loads.py` compares two `/VERBOSE` logs of one link (link.exe's, or
lld-link's `/verbose`), one against lib.exe's libraries and one against
folded ones: the original library members each loaded and their order,
and why a member loads in one and not the other. `link` runs a link
command both ways, `ninja` every link of a CMake Ninja build, and `fold`
makes folded copies of a directory of libraries. The plan's
"`--pull=relaxed` on LLVM" has what it found.

## `unix-size`: what else could make ELF and Mach-O libraries smaller

The measurements in docs/turbonop-lib.md's "What else could make ELF and
Mach-O libraries smaller", run in WSL against the ELF and Mach-O corpora
(`elf-corpus`, `macho-corpus`; `~/tlcorpus`). Python 3.14 (for
`compression.zstd`). Each script's docstring has its usage:

- `elfscan.py` / `summarize.py`: every byte of ELF libraries by kind, the
  debug sections compressed, every RELA section's size as CREL, and the
  strings duplicated across members.
- `machoscan.py`: the same for Mach-O libraries.
- `dwarfscan.py`: duplicate type definitions and type units across
  members (`types`), and folded functions' leftover DWARF in givers
  (`lost`, against turbonop-lib's fold).
- `tailmerge.py`: `.strtab` and `.shstrtab` as one tail-merged table.
- `zcomp.py`: archives with their members' debug sections compressed
  (zstd or zlib).
- `compbench.py`: what compressing them costs.
- `linktime.py`: link times and peak memory with each linker.
- `subbuild.py`: the `llvm-nm`/`llvm-readobj` subset recompiled with other
  flags (type units, CREL).
- `support.sh`: which linkers and tools accept compressed and CREL
  members.

## `winrt`: C++/WinRT, windows-rs's interop fixtures

Not a spike: a regression run for turbonop-lib and turbonop-link on C++/WinRT,
whose template-heavy code duplicates COMDATs and `/Z7` types in every
object. `run.py <turbonop-lib.exe> <turbonop-link.exe> <hexcavator.exe>
--windows-rs <checkout>` (see its docstring) builds windows-rs's
`crates/tests/interop` fixtures (MIT; a clone of its own, cargo builds in
it) with cl 14.52 and `/Z7`, at `/Od` and `/O2`, without and with a PCH
(`pch.h`); archives them per fixture, all together, and the harness, with
lib.exe and turbonop-lib (plain, `compact`, `compact` with `pch=`, and
`compact` folding everything); links each client and composition's DLL
with link.exe and turbonop-link; and checks plain libraries and links against
lib.exe's byte for byte, compact links with `compare-images` and
`hexcavator diff`, turbonop-link's images against link.exe's byte for byte,
and runs every client. `--testdata DIR` writes
`testdata/turbonop-lib/winrt/winrt.lib` (the `lib` personality's `winrt`
tests). `funclets/run.cmd` builds `testdata/turbonop-lib/funclets`, the
smallest fold on which `compare-images` failed though `hexcavator diff`
found it the same (two funclets of one name moved by folding), for
`compare-images`'s funclets test. The plan's
"C++/WinRT" notes have the results.
