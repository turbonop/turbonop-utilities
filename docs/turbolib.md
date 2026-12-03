# turbolib: plan

turbolib (working name) is a static-library archiver that removes the
duplication C++ puts in static libraries. Each object that uses an inline
function, a template instantiation, a string literal, a vftable, or a
`selectany` variable carries its own copy (a COMDAT). Under `/Z7`, each
object also carries its own copy of every type it uses. A library of 1,000
objects can hold 1,000 copies of each. The linker throws all but one away,
but only after every copy has been written, copied around a distributed
build, read, and merged.

turbolib keeps one copy. It is a drop-in replacement for `lib.exe` (and
later `ar`, `llvm-ar`, and `libtool`). Its output links exactly as the
original does, or, in the less conservative modes the user chooses, as the
linker is allowed to link it.

This is a plan, not a specification. Each phase becomes TODO.md items, and
items leave TODO.md as they ship.

## Status (2026-11-26)

| Phase | State |
|---|---|
| 0 Measurements and linker spikes | Mostly done (see [Phase 0 results](#phase-0-results)): `turbolib analyze`, both corpora's numbers, and the PCH, weak-external, size-limit, and `.chks64` spikes. Not yet: incremental linking and `.chks64`, sanitizers. |
| 1 Writers, round trips, and `lib.exe` without folding | In progress (see [Phase 1 results](#phase-1-results)). Done: 1.1, `turbonop-coff-object`, which every corpus object round-trips through byte-identically; 1.2, the archive writer, import objects, and `.def` files, which every library tried writes back through byte for byte; 1.3, CodeView's fields, C13 subsections, and renumbering, clean on both corpora; 1.4, the `lib` and `llvm-lib` personalities, which remake all 245 libraries of each corpus build as the tool did. 1.2's `/DEF` too: import libraries and export files as `lib.exe` and `llvm-lib` write them. Not yet: thin libraries. |
| 2 Identical folding (COFF) | In progress (see [Phase 2 results](#phase-2-results)). Done: 2.1 and 2.2, the engine (`turbonop_fold::coff::rewrite`) in the `lib` personality (`/TURBOLIB:fold=identical`), the side tables (2.3), and `--pull=preserve` and `relaxed` with `--locals=keep` (2.5). 2.4, folded units' debug information (see [2.4](#debug-information-24)). Done too: the link-equivalence checks (2.6: `turbolib verify`, `compare-images`); `--min-saving` (2.7), counting the net saving, and the size guard (2.8): no library larger than the unfolded one unless asked. `--max-members=auto` (2.9, which `compact` implies): partial folds to a budget of the synthesized members that save at least 256 KiB, at most half the library's member count, exact; merging members of different sets shown unsafe. |
| 3 Shared types: a synthesized precompiled-types object | In progress (see [Phase 3 results](#phase-3-results)): 3.1 to 3.4 done, as `--precomp=library` (opt-in, as all compaction is: part of `compact`); 3.5 done, as `--precomp=clustered[=<n>]` (opt-in; see [Phase 3.5 results](#phase-35-results-clustered)); PCH objects outside the library, `pch=<path>` (opt-in; see [3.6](#phase-36-results-pch-objects-outside-the-library-pch)). |
| 4 Less conservative folding | Done (see [Phase 4 results](#phase-4-results)): `--fold=select-any` with `--pick`, `--locals=copy` and `merge`, `--report odr`, and `verify`'s modes for them; opt-in (the defaults are unchanged). On LLVM they save little more than `identical` (0.15% of `build-z7` under `preserve`). |
| 5 Speed | In progress (see [Phase 5](#phase-5-speed)): on the 20 largest libraries, turbolib takes 0.50× `lib.exe`'s time without folding, about 1.0× with it, and 1.06× with folding and shared types (0.92× on `build-z7-nopch`). Memory (2026-11-27): folding clangSema.lib peaks at 1.69 GiB of commit, from 2.39; 8 libraries at once share the cores (slots). Round 2 (2026-11-28): every mode reads its objects one at a time; with shared types clangSema.lib peaks at 1.33 GiB, from 1.97 (836 MiB on one thread, from 1,581). |
| 6 ELF, with split DWARF | **Experimental: a proof of concept, not profitable** (folding saves 1.0% on the gcc build, 2.4% on the clang build; DWARF isn't per function as CodeView is). In progress (see [Phase 6 results](#phase-6-results)). Done: 6.1, the GNU and BSD archive writers (every archive of the gcc corpus written back byte for byte) and the `ar`, `llvm-ar`, and `ranlib` personalities (60 of 60 command lines as GNU `ar` and `llvm-ar` behave; all 265 libraries of the gcc build remade by its own commands, in 0.27× GNU `ar`'s time); 6.2, `turbonop-elf-object`, which every corpus object round-trips through byte-identically; 6.3, `--fold=identical` for ELF (`llvm-nm` and `llvm-readobj` link to the same members, symbols, and outputs with GNU ld, gold, lld, and mold); 6.4, ELF `verify` and `compare-images`; 6.5, folded functions' DWARF in synthesized members (DWARF 4 and 5, split DWARF 5 described unsplit): all 265 libraries of the gcc build folded (1.0% smaller, every folded function with DWARF) and verified; in the relinked programs every function and table equivalent and every subprogram described, 7 to 22 per program by another unit's copy; gdb sessions in folded functions the same; GNU's split DWARF 4 too; initializer entries in groups kept from folding; the original members loaded in the original order by all four linkers; the clang corpus (relib byte for byte, folded 2.4% smaller, verified, relinked; see 6.6); every differing description proven another unit's copy; folding the 20 largest libraries in 0.34× GNU `ar`'s time, 1.88× a Release `llvm-ar`'s (6.8, from 3.46×; noisy measurements); `compare-images` reading the clang corpus's last differences; CREL objects read, written, and folded (6.7). Not yet: `select-any` and `--locals` for ELF. |
| 7 Mach-O | **Experimental: a proof of concept, not profitable** (folding makes the archives 5.0% larger by default, 0.95% smaller with `--debug-types=shared`; DWARF isn't per function as CodeView is). By default Mach-O is archived plainly, as `llvm-ar` and `llvm-libtool-darwin` archive it (7.7). In progress (see [Phase 7 results](#phase-7-results)). Done: 7.1, Darwin archives (all 160 archives of the Mach-O corpus written back byte for byte and remade by their own commands; 41 of 41 command lines as `llvm-ar`, `llvm-ranlib`, and `llvm-libtool-darwin` behave) and the `libtool -static` personality (`llvm-libtool-darwin`'s; 0.70× the real tools' time); 7.2, `turbonop-macho-object` (all 5,732 corpus objects round-trip byte for byte, and laid out afresh reproduce LLVM's bytes); 7.3, a first `--fold=identical` for Mach-O, with `verify`; 7.4, x86-64's FDEs and LSDAs move with their units (x86-64 now folds as arm64 does: 36,348 units, 169,617 copies), givers' DWARF moves with their code, synthesized members carry their units' DWARF (every folded unit's), and `compare-images` for Mach-O (dSYMs' DWARF too); 7.5, givers' DWARF without the moved copies' DIEs (the folded links' dSYMs equivalent to 7.4's). Not yet: Apple's `libtool`/`ranlib`, linkers, and dsymutil (not available here); the size the DWARF costs (the folded archives are 5.9% larger; 7.4: 9.1%); speed (3.55× the real tools' time folding in 7.4, and pruning adds about a quarter more CPU). |

**The defaults are the tool turbolib replaces, permanently.** With no
options, turbolib's output is byte for byte what `lib.exe`, `llvm-lib`,
`ar`, `llvm-ar`, `ranlib`, or `llvm-libtool-darwin` writes (with
`/Brepro`, or in deterministic mode, where those need it), in every
personality and for every format. Compaction is always opt-in; there is
no plan to make folding the default. One option turns it on, in its
complete, recommended mode: `compact` (`/TURBOLIB:compact`, or
`--compact` in `TURBOLIB_OPTIONS` and on the `ar`, `ranlib`, and
`libtool` command lines; see [Settings](#settings-compact-and-the-defaults)).
The defaults test holds this (`apps/turbolib/src/defaults.rs`, against
archives the real tools made of our own objects, for all three formats;
and in CI, `tools/turbolib/defaults/archives.py` against the runner's own
`lib.exe` and GNU `ar`).

**COFF is the supported, recommended format.** ELF and Mach-O support is
kept in full, and takes COFF's options with the same names and meanings
(the gaps are listed in TODO.md), but is experimental: a proof
of concept, not profitable. ELF folding saves 1.0% (gcc build) to 2.4%
(clang build); Mach-O folding makes archives 5.0% larger by default
(0.95% smaller with `--debug-types=shared`); in both, DWARF isn't per
function the way CodeView is, so a moved function's description has to be
built again, with the types it names, in the synthesized member.

### Picking this up elsewhere

Everything needed is in the repository:

- **This plan**, and the `## turbolib` section of [TODO.md](../TODO.md),
  which tracks what's next.
- **The analyzer.** It is `apps/turbolib` (`turbolib analyze`), built on
  `crates/link/fold` (`turbonop-fold`) and
  `turbonop_codeview::type_refs`. It is run like this:

      cargo run --release -p turbonop-turbolib -- analyze --stats --top 20 <dir or .lib>...

  `--json` gives machine-readable results. `--diagnose` lists the members
  it couldn't read, and why. `-j N` sets the number of threads.
- **The corpus.** It is rebuilt with
  [tools/turbolib/corpus](../tools/turbolib/corpus). Set `LLVM_SRC` to an
  llvm-project checkout (the default is `C:\jm\dev\llvm-project`). Check
  out `c74b358f44c3` for the same numbers. Then run `configure-z7.cmd` and
  `build-z7.cmd`, and their `-nopch` versions. On this laptop (Core Ultra 5
  335), the PCH build took about 40 minutes and the other about an hour. The analyzer is then run on `build-z7\lib` and
  `build-z7-nopch\lib`.
- **The spikes.** They are in [tools/turbolib](../tools/turbolib/README.md).
- **The tools measured.** These were Visual Studio 18 Enterprise (MSVC
  14.52.37025; the scripts call its `vcvars64.bat`), and LLD 24.0.0 at
  `c74b358f44c3`, a Release build in `build-release`. `LLVM_BIN` overrides
  the default path to it.

The next step is phase 1, the writers.

## Phase 0 results

### What folding would save

The corpus is `c:\jm\dev\llvm-project\build-z7`: LLVM, clang (with
ClangIR, which brings MLIR), and lld libraries. It is a Debug build
(`/Od /Ob0 /RTC1 /MDd`) with `/Z7`, for the X86 and AArch64 targets, at
LLVM's `c74b358f44c3`.

LLVM's CMake uses precompiled headers by default: 3,604 of the 3,771
objects use one of 121 PCH objects. So types are already partly shared
in this build. A second build without PCH
(`-DCMAKE_DISABLE_PRECOMPILE_HEADERS=ON`, in `build-z7-nopch`) gives the
other case, below.

The corpus is 250 libraries, 13.7 GiB, of which:

| What | Size | Share |
|---|---|---|
| `.debug$T` | 4.9 GiB | 35.6% |
| Symbols and names | 3.8 GiB | 27.6% |
| `.debug$S` | 2.5 GiB | 18.5% |
| Code | 830 MiB | 5.9% |
| Unwind | 619 MiB | 4.4% |
| Data | 322 MiB | 2.3% |

What each mode would save:

| Mode | Saves | Of the libraries |
|---|---|---|
| COMDATs, `identical` | 2.8 GiB | 20.7% |
| COMDATs, `identical, pull=preserve` | 2.7 GiB | 19.8% |
| COMDATs, `identical, locals=copy` | 2.8 GiB | 20.7% |
| COMDATs, `select-any, locals=copy` | 2.9 GiB | 20.9% |
| Types, `precomp=library` | 3.1 GiB | 22.7% |
| **The conservative mode, now `compact` (`identical, pull=preserve` plus types)** | **5.8 GiB** | **42.5%** |

Single libraries save more: clangSema 66%, clangParse 77%,
clangStaticAnalyzerCheckers 70%.

**Without PCH** (`build-z7-nopch`, the same sources and flags), the 250
libraries are 21.8 GiB. `.debug$T` is 12.0 GiB of it (55%): 227 million
records, of which 29 million are distinct.

| Mode | Saves | Of the libraries |
|---|---|---|
| COMDATs, `identical, pull=preserve` | 2.8 GiB | 12.7% |
| Types, `precomp=library` | 10.2 GiB | 47.1% |
| **The conservative default** | **13.0 GiB** | **59.7%** |

The largest libraries save the most:

| Library | Size | Saves |
|---|---|---|
| clangCodeGen | 1.5 GiB | 76% |
| clangSema | 1.5 GiB | 73% |
| clangStaticAnalyzerCheckers | 1.3 GiB | 79% |
| clangCIR | 1.3 GiB | 74% |
| LLVMCodeGen | 1.1 GiB | 67% |

The precompiled-types member would hold 816 MiB. Every link that loads
any member of the library merges all of it into its PDB, which is the
cost `--precomp=clustered` exists to bound. (Neither linker prunes types
that no symbol refers to, as measured under the shared types'
trade-off.) The analyzer read all 21.8 GiB in 22.5 s (989 MiB/s).

Other findings:

- Of 2.49 million COMDAT names, 634,000 are in more than one member.
- Only 3,732 names have copies that differ within one environment.
  Identity is strict, and the conservative mode loses almost nothing to
  `select-any`.
- The types would be shared through precompiled-types members holding
  407 MiB.

**Speed.** The analyzer reads the whole corpus in 14.7 s (955 MiB/s) on 8
threads. On four large libraries (2.1 GiB) it scales from 590 MiB/s on 1
thread to 1.9 GiB/s on 8. That is 3.2× on this Core Ultra 5 335, which
has fewer than 8 full-speed cores. Its grouping passes have each shard
scan every unit, which phase 5 removes.

### Linker spikes

The scripts and sources for every spike are in
[tools/turbolib](../tools/turbolib/README.md), with how to run each.

**A synthesized PCH object works with both linkers, with one rule.** A
COFF object written by our own script, with no compiler behind it, had:

- `.debug$S` holding only `S_OBJNAME`;
- a 4-byte `.bss` defining `__@@_PchSym_<name>`, as `/Yc` objects do;
- a `.debug$P` of shared records followed by `LF_ENDPRECOMP`.

Its users were rewritten to begin their `.debug$T` with `LF_PRECOMP` and
to add `-INCLUDE:` of the PCH symbol. With both `link.exe` and
`lld-link`, linked from the command line or through a library, the
programs ran, and the PDBs held the same types, functions, and
signatures as the baseline. The only difference was one more public, the
PCH symbol. lld's `/DEBUG:GHASH` works too.

The rule: **`LF_FUNC_ID` and `LF_MFUNC_ID` must not be in the shared
records.** With them in the PCH, `link.exe` silently drops the
signatures of the functions they name: the PDB shows `use_a` rather than
`int __cdecl use_a(int v)`. `LF_STRING_ID`, `LF_UDT_SRC_LINE`, and the
types are fine, and real `/Yc` PCHs hold the same kinds. lld takes all
of them. Since no type record refers to an id, the shared set stays
closed without function ids, and each member keeps its own. In LLVM,
that keeps 75 MiB of duplicated function ids.

A real `/Yc` object's `.debug$P` is laid out as: the shared records (as
many as the users' `LF_PRECOMP` count), then `LF_ENDPRECOMP` with the
signature, then the PCH source's own records. Its `S_OBJNAME` has
signature 0. The signature is only in `LF_ENDPRECOMP` and the users'
`LF_PRECOMP`.

**`NOLIBRARY` weak externals make `--pull=preserve` exact on COFF.** The
setup:

- Member A has a static initializer, so loading it has a side effect.
- B is the member the archive index names for the inline function F.
- In A, F became a weak external with
  `IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY`, whose alternate is a copy in a
  new member X.

Across six programs, A was loaded exactly when the original library
loaded it, with `link.exe` (`/OPT:REF` and `/OPT:NOREF`) and `lld-link`.
These included programs that reference only B, only A, or F directly, in
both orders. When A is loaded without B, A's calls go to X's copy.

**The archive index names the first definer in archive order, and
`lib.exe` reverses the command line.** `lib /OUT:x.lib a.obj b.obj` writes
b.obj first, so the index sends a symbol both define to b.obj.
`llvm-lib` does the same. When compacting a library, turbolib keeps the
definer that the original index names. When acting as `lib`, it uses
`lib.exe`'s order. Measured since, in phase 1 (see
`turbonop_archive::coff` and `coff::symbols`):

- `lib.exe` lets a later member supersede a common symbol (undefined,
  with a size) by its definition or common symbol (not by an alias), so
  of commons only the last wins; and an alias (an undefined weak external
  with `IMAGE_WEAK_EXTERN_SEARCH_ALIAS`, as clang-cl writes each `??_E`
  vector deleting destructor, an alias of `??_G`) by anything, so a name
  every member has as an alias goes to the last of them, and a definition
  anywhere after an alias takes it. A weak external with a section or
  absolute counts as a definition, one with a value as a common symbol;
  the linker members and `/<ECSYMBOLS>/` follow the rule each on its own.
  `llvm-lib` keeps the first. (Measured 2026-11-30, MSVC 14.52 and LLVM
  24, x64, x86, ARM64, ARM64X: `tools/turbolib/aliases/measure.py`.
  `lib.exe` refuses two aliases of one name with different defaults,
  LNK1227; `llvm-lib` and turbolib take them.) turbolib's writer
  followed the first-definer rule for aliases until then, so its library
  of clang-cl objects with `??_E` in several members wasn't `lib.exe`'s,
  and `turbolib verify` failed `lib.exe`'s against itself; the defaults
  test has such objects since (`coff/lib-aliases*.lib`). The exception is
  turbolib's own aliases (a giver's moved names, whose default is
  `__ImageBase`): its writer indexes them as definitions, so that a fold
  keeps every name with the member the index named before; no compiler
  writes them, and `lib.exe` combining a folded library with others gives
  the same bytes (a library's members go in last first, so its
  synthesized members' definitions come before the givers' aliases).
- Libraries on `lib.exe`'s command line keep their order, each one's
  members reversed: `lib one.lib two.lib` writes one.lib's members last
  first, then two.lib's.
- `lib /DEF` lists an import library's members in the `.def` file's order
  in both linker members, while the archive holds them sorted by symbol.
- `lib.exe` writes `/<ECSYMBOLS>/` after `//`, and indexes ARM64EC and
  x64 members' symbols there; in a `/DEF` import library, the descriptor
  objects' symbols in both tables.

**Neither linker checks `.chks64` in a full link.** `.chks64` is the
compiler's table of per-section checksums. In the test:

- An object whose code was changed without updating `.chks64` linked
  without complaint, with both linkers, and the changed code ran.
- One whose `.chks64` was zeroed linked, and its program ran correctly.

Incremental linking (`/INCREMENTAL`) may use the table to find changed
sections, and that is still to test. Until then, turbolib drops
`.chks64` from every member it changes, rather than leave it stale.

**The size limit is 4 GiB for anything `link.exe` must read.** For a
library over 4 GiB:

- `lib.exe` stops with `LNK1248: image size (1130003C2) exceeds maximum
  allowable size (FFFFFFFF)`.
- `llvm-lib` writes it anyway, with a GNU `/SYM64/` index in place of
  the Microsoft linker members.
- `link.exe` rejects that library (`LNK4003: invalid library format`).
- `lld-link` links against it correctly, including a member at an
  offset above 4 GiB.

Measured in phase 1: `llvm-lib` writes `/SYM64/` (big-endian 64-bit
count and offsets, then the names, in member order, and no second linker
member) only when a member's offset is past 32 bits. A 4.3 GiB library of
four members whose offsets all fit keeps the Microsoft linker members:
`link.exe` rejects it too (LNK1127, "library is corrupt"), and `lld-link`
links against it. `lib.exe` also refuses more than 65,535 members
(LNK1189), whose numbers are 16-bit in the second linker member; `llvm-lib`
writes 65,536 with only the first linker member.

So turbolib can bring a library back under the limit, but it can't make
one that `link.exe` accepts above it.

## Phase 1 results

### The COFF object model (1.1)

`turbonop-coff-object` reads an object into values (headers, sections with
their data, relocations, and line numbers, and symbols with every
auxiliary record typed) and writes it back. Its `examples/roundtrip`
checks every object and library member under the paths it's given, on
every core:

| Corpus | COFF objects | Identical | Passed through |
|---|---|---|---|
| `build-z7` and `build-z7-nopch`, objects and libraries, with `testdata/coff` | 18,723 (18,565 big-obj) | 18,723 | 3,509 import objects, 3 `/GL` objects |
| Every `.obj` and `.lib` under MSVC 14.44's and 14.52's `VC\Tools\MSVC`, and under the Windows SDK's `Lib` (every architecture) | 142,930 (3,480 big-obj) | 142,930 | 581,441 import objects |

Objects of every tool the corpora hold round-trip, among them `cl` (x64,
x86, ARM64, ARM64EC, ARM32, `/clr`), clang, ml64, armasm, armasm64,
cvtres, and `lib.exe`'s import descriptors. So do the objects
`tools/coff/model.cmd` builds, and 70,000 sections or relocations of our
own writer's.

The tools lay objects out differently, so the reader records the layout,
and the writer follows it while every part keeps its size:

- `cl` and `lib.exe`: the headers, then each section's data and its
  relocations, in number order, packed; then the symbol table and the
  string table. The string table has an entry for each *use* of a long
  name: symbols' names in order, then sections' (MSVC's `.wowthk$aa`
  is there 19 times in one object, and two labels named `$again$10` get
  two entries).
- LLVM: data in the order it made the sections, which isn't their
  number order (it numbers associative sections last), a data pointer
  for every empty section that isn't uninitialized, each section's own
  number in its definition's `Number`, and a string table sorted by
  reversed bytes with names that end others stored inside them.
- The assemblers pad: ml64 starts relocations at even offsets, armasm
  and armasm64 align data. armasm64 shares one string between a section
  and its symbol, leaves bytes in a regular object's `HighNumber`, and
  gives labels function definitions; ARM32 armasm adds a record to a
  `.file` name that fills its records.
- `lib.exe`'s import descriptors give a section without relocations the
  previous section's relocation pointer. cvtres's string table says its
  size is 0.
- MSVC and LLVM both switch to the extended relocation count at 0xFFFF
  relocations, and the count includes its own record.

An object that is edited structurally is laid out afresh, as MSVC or LLVM
would (the style the reader detects). A fresh layout is the file the tool
wrote for 18,686 of the LLVM corpora's 18,723 objects, and for 91,535 of
the libraries' 142,930; every other one pads, shares strings, is an
import descriptor, or is LLVM's, as above (and reads back the same).

COMDAT checksums are JamCRC from 0 of the section's data
(`turbonop_coff::checksum`): all but 697 of the 62.7 million nonzero ones
in the LLVM corpora, and 3,514,639 of the libraries' 3,604,814. The rest
(mostly COMDATs with relocations) are computed some other way.

Not modeled: the CodeView in `.debug$S` and `.debug$T` (1.3), and the
section data that holds symbol indices (`.sxdata`, the `/guard` tables),
whose entries edits don't renumber; `Renumbering::table_index` maps them.

### The archive writer, import objects, and `.def` files (1.2)

`turbonop_archive::coff` (`write` before the formats review's step 7)
writes Microsoft archives as `lib.exe` (with and without `/Brepro`) and
`llvm-lib` write them, with the index computed from the members as each
tool computes it (`turbonop_archive::coff::symbols`). Its layout is planned before any data is written, and members are copied
in even pieces on every thread (4.6 to 5.1 GiB/s for LLVM's four largest
libraries, into memory). Its `roundtrip` example writes each library
again from its members:

| Libraries | Written back byte for byte | Index computed from the members |
|---|---|---|
| The LLVM corpora (`build-z7`, `build-z7-nopch`) | 582 of 582 (35.7 GiB) | 582 |
| Rebuilt from the corpus objects with `lib /Brepro` and `llvm-lib` | 490 of 490 | 490 |
| The Windows SDK 10.0.26100's and MSVC 14.52's | 1,851 of 1,851 | 1,748 |
| `testdata/coff` and `testdata/coff/archives` | 69 of 69 | 69 |

Every import object in them (566,000) is written back too. The 103 SDK
and MSVC libraries whose index isn't the one computed are Microsoft's own
builds: 43 index `__auximpcopy_` symbols that `lib /DEF` 14.52 doesn't
make, 33 merged import libraries keep every `__NULL_IMPORT_DESCRIPTOR`,
22 ARM64 libraries have other EC symbols, and 5 UCRT libraries send a name
to another member (the last two not looked into).

What `lib.exe` indexes (measured):

- External symbols in a section, absolute externals, and commons. Weak
  externals only with a section or a value, or as aliases
  (`SEARCH_ALIAS`); `NOLIBRARY`, `LIBRARY`, and anti-dependency weak
  externals aren't indexed, which is what `--pull=preserve`'s technique
  relies on.
- Each member's symbols sorted by byte value, members in archive order;
  the second linker member sorted by unsigned bytes. A name goes to the
  first member in archive order, except that among commons the last one
  wins. (`llvm-lib` keeps each member's own order and always the first.)
- An import object's code and constants get `__imp_X` and `X`, data only
  `__imp_X`; ARM64EC imports get their mangled and demangled names, and
  `__imp_aux_`, in `/<ECSYMBOLS>/`, after `//`.
- Import objects archived again (rather than made by `lib /DEF`) are
  listed with more names in an ARM64EC or ARM64X archive: an ARM64 one's
  `__imp_aux_X` and `__auximpcopy_X` too, an ARM64EC or x64 one's
  `__auximpcopy_X` and, for code, `__impchk_X`; in any other archive, an
  ARM64EC import gets only `__imp_X` and `X` (demangled), in the linker
  members. An ARM64 import library's descriptor objects' names are in
  both tables. `/<ECSYMBOLS>/` is written only for `/MACHINE:ARM64EC` or
  `ARM64X`, not for an ARM64EC machine inferred from a member.
- Library members of other machines: the machine not given is the first
  member's in the output's order; for ARM64, ARM64EC and x64 members are
  left out without a word (an ARM64X library archived again without
  `/MACHINE` loses its EC half), for an inferred ARM64EC x64 members, and
  for x64 an ARM64 or ARM64EC member is LNK1392. (Measured on import
  libraries from `.def` files: `tools/coff/arm64x.cmd`, whose 12 cases
  turbolib's tests compare byte for byte.)

Header fields: `lib.exe` dates tables and import members with the time of
the run (mode 0), and objects with their file's time (mode `100666`, or
`100444` read-only); under `/Brepro`, every date is `-1`. `llvm-lib`
writes `0 0 0 0` for tables and `0 0 0 644` for members. Above 4 GiB,
`lib.exe` stops (LNK1248), and above 65,535 members (LNK1189).

`turbonop-moduledef` reads `.def` files as `lib.exe` does (measured case
by case on about 200 files: statement keywords only in capitals, quotes
literal in `EXPORTS`, numbers as `strtoul` reads them, among others), and
plans the import objects `lib /DEF` makes, for x64, x86, ARM64, and
ARM64EC.

**Import libraries from `/DEF`** (`turbonop_moduledef`, run by
`apps/turbolib/src/msvc/def.rs`). turbolib now writes what `lib /DEF`
writes, the import library and the export file (`x.exp`, and for ARM64EC
and ARM64X `x.a64n.exp`), from the `.def` file, `/EXPORT`, `/NAME`, and
objects (their definitions, and their `.drectve` `/EXPORT:` directives),
for x64, x86, ARM64, ARM64EC, and ARM64X (`/DEFARM64NATIVE`); and what
`llvm-lib /def:` writes, with LLVM's own `.def` grammar and writer
(`turbonop_moduledef::llvm`: `==` imports and their weak externals). What
was measured on the way:

- **`/Brepro`'s time stamps** are the first four bytes of the SHA-256 of
  the member with its stamp set to `0xFFFFFFFF`, with the top two bits set
  (every member of every fixture). The export file's are `0xFFFFFFFF`.
- **The export file** is `.edata` (the export directory and tables, the
  exports sorted by import symbol for their ordinals), `.debug$S`
  (`S_OBJNAME`, `S_COMPILE3`, `S_ENVBLOCK` with the directory and the
  linker's path, an `S_EXPORT` for each export, and the `.def` file's
  SHA-256 and full path), and a `.drectve` of the `.def` file's
  statements (`/DLL /OUT: /BASE: /HEAP: /STACK: /VERSION: /SECTION:`);
  ARM64EC's adds x64 entry thunks (`.hexpthk`, `.gfids$y`, and their
  `S_THUNK32`s). Its layout is in `turbonop_moduledef::exp`. turbolib
  records its own path where `lib.exe` records `link.exe`'s.
- **Objects**: a `.def` export is found among their definitions as
  `link.exe` finds it (`_f`, `_f@8`, `@f@4`, a unique `?f@...`; LNK2001
  and LNK1120, LNK4022 and LNK4002 if not), and decorated it is imported
  `UNDECORATE`. Directives are taken as symbols. Objects aren't members.
- **What isn't reproduced**: `lib.exe`'s ARM64EC hints of imports by
  name are memory it didn't set (the same file gave 26982 in one run and
  0 in another); turbolib writes 0. `llvm-lib`'s `$$h` place in a C++
  name comes from LLVM's demangler; turbolib puts it after the first `@@`
  that a capital follows (likely the same for every ordinary name,
  untested for templates and special names).

Checked against the tools (each case run by both, everything written and
printed compared):

| | Cases | The same |
|---|---|---|
| `lib /DEF /Brepro` of 88 `.def` files (the fixtures', and measurement files) for each of x64, x86, ARM64, ARM64EC, and 3 ARM64X pairs | 355 | 355 libraries but ARM64EC hints; every export file (the S_ENVBLOCK's linker path aside) |
| `lib /DEF` command lines: names, `/EXPORT` forms, errors and warnings, x64 and x86 objects | 81 | 80 (the banner differs by design) |
| `llvm-lib /def:` of 38 `.def` files for 4 machines, errors, ARM64X | 157 | 157 (but `llvm-lib`'s missing newline after a parse error) |
| `testdata/coff/archives/def-*.lib`, written again by `turbonop_moduledef` | 41 | 41 |
| The corpus's `link.exe` import libraries with a `.def` (`LLVM-C`, `LTO`, `Remarks`: 1,321 imports) | 3 | 3, dates and stamps masked; `lib /DEF` gives the same bytes |

`tools/coff/imports.cmd` builds `testdata/coff/imports` (four `.def`
files of every feature, x86 objects, 16 command lines), which turbolib's
tests run again: 29 files the same.

### CodeView (1.3)

`turbonop-codeview` now knows every field of every type and symbol record
that holds a type index, an id index, a relocated address, a string-table
offset, or a file-checksum offset (`type_refs`, `symbol_refs`), reads and
writes every C13 subsection (`c13`), and renumbers sections in place
(`remap`). Every such field is 4 bytes, so a renumbered record keeps its
length: renumbering copies and patches at the offsets one layout table
gives, with no second encoder to disagree with it. The exception is a
checksum offset in compressed binary annotations, whose new value can
need more bytes; `remap` reports it, and `annotations::rewrite_files`
rebuilds the record.

Its `examples/corpus` checks every object and library member: every
record and subsection read and written back byte-identically, and every
index in range (with `LF_PRECOMP` users checked against their PCH's
records, matched by signature):

| Corpus | COFF objects | Type records | Symbol records | Failures |
|---|---|---|---|---|
| `build-z7` | 9,428 | 177 million | 71 million | 0 |
| `build-z7-nopch` | 9,287 | 460 million | 91 million | 0 |

Renumbering 13.65 GiB of `.debug$T` and `.debug$S` takes 1.12 s on 8
threads, with the files cached. On 600 sampled objects, every symbol's
indices agree with `llvm-pdbutil`'s, where it didn't crash (it did on 56).

Where cvinfo.h and LLVM disagree, or say nothing:

- LLVM's index discovery misses `S_INLINESITE2`, `S_HOTPATCHFUNC` (an
  id), `S_DEFRANGE`, `S_DEFRANGE_SUBFIELD`, and the managed kinds, so
  lld likely leaves their indices as they were.
- The managed records' field is a metadata token, not a type index: their
  relocations are `IMAGE_REL_AMD64_TOKEN` (proven for `S_GMANPROC`,
  `S_GMANDATA`, `S_MANSLOT`).
- `S_CALLEES`, `S_CALLERS`, and `S_INLINEES` hold ids, not types.
- `S_STATICLOCAL` (0x1176, from `cl /O1`) is documented nowhere; its
  layout comes from its relocations, so its fields' meaning is likely,
  not proven.
- Still only likely: `S_DEFRANGE`'s `program` is a string-table offset,
  and `S_LPROC32_DPC` names a type (no object has either).
- Kinds with no documented layout are errors, as are 16-bit kinds. None is
  in the corpora or the fixtures.

### The `lib` command line (1.4)

Run as `lib` or `llvm-lib` (or `turbolib lib ...`), turbolib takes each
tool's options, response files, and environment, orders members, checks
machines, and words its messages and exit codes as each does, all
measured with `lib.exe` 14.52 or read in LLVM's `LibDriver.cpp`
(`apps/turbolib/src/msvc`). The rules worth knowing:

- **Member order.** `lib.exe` writes the input libraries' members first
  (the libraries in command-line order, each one's members reversed),
  then the objects in reverse command-line order. An object replaces
  every library member with its name, and `/REMOVE` removes only library
  members. `llvm-lib` expands every input in order and reverses the
  whole list, replacing nothing.
- **Machines.** `lib.exe` checks only the objects on the command line,
  never library members, and never infers ARM64EC.
- **Options.** `_LIB_` is read after the command line, so it wins; a
  response file can't name another; quotes toggle anywhere in a word.
  The exit code is the number of the error that stopped it, and under
  `/WX`, the warning's.
- **Members and their headers.** A member copied from an input library
  keeps its header's date and mode (under `/Brepro`, its date is `-1`).
  LNK4006 is for a name defined again outside a COMDAT or in a
  `NODUPLICATES` COMDAT, not for other COMDATs or commons, each member's
  names in sorted order.
- **`/GL` members' index entries** come from the IL's global symbols: an
  inline function is listed only if something listed refers to it,
  transitively, with inline virtual members (which vftables refer to)
  and data no inline function refers to as roots. That matches both
  fixtures (x64 and x86, `__fastcall` names included); it is likely
  incomplete for objects of other shapes.

**The phase's check.** `tools/turbolib/corpus/relib.py` reran each corpus
build's archiver commands with turbolib in `lib.exe`'s place, and with it
in `llvm-lib`'s:

| | Libraries | The same as the tool's |
|---|---|---|
| As `lib.exe`, `build-z7` | 245 | 245, apart from header dates (29 s) |
| As `lib.exe`, `build-z7-nopch` | 245 | 245, apart from header dates (45 s) |
| As `llvm-lib`, `build-z7`, against `llvm-lib`'s | 245 | 245, byte for byte (27 s) |

The libraries are the same bytes but for dates, which a linker doesn't
read, so the programs linked against them are those `lib.exe`'s give
(`relink.py` showed two links of the same libraries give identical
images).

### The SDK's and MSVC's libraries folded (2026-11-28)

`tools/turbolib/corpus/everylib.py` over every library of the Windows SDK
10.0.26100.0 and MSVC 14.52 (Visual Studio 2026 Professional, 1,736
libraries; the self-check on, `--strict`, so a fallback shows as a failed
fold), main's turbolib before this round and turbolib-sdk's after:

| | before | after |
|---|---|---|
| folded, and `turbolib verify` against lib.exe's library passes | 1,027 | 322 |
| nothing folded: lib.exe's bytes | 244 | 1,311 |
| fell back (the self-check failed) | 9 | 0 |
| `turbolib verify` fails, only checks the original library fails too | 156 | 103 |
| `turbolib verify` fails otherwise | 300 | 0 |

The 9 fallbacks were `libucrt.lib`'s and `Uuid.lib`'s C and C++ copies of
one COMDAT (verify called them one COMDAT in two synthesized members) and
`BufferOverflow.lib`'s `.retplne` (compared as bytes). The 300 were
ARM64X libraries written again without their `/<ECSYMBOLS>/` (a lone
library is lib.exe's copy now, also when folding changes nothing, falls
back, or folds it). The 103 are Microsoft's indexes that verify doesn't
model (`/<ECSYMBOLS>/` isn't read; UCRT's and the CRT's members that win
a name), the same failures on the original. Before, a library that
folding left unchanged was written again by turbolib's own writer rather
than copied, so it counted in the first row; such libraries are copies
now, in the second.

## Phase 2 results

`turbonop_fold::coff::rewrite` folds a library's members as "Rewriting a
library" describes, and the `lib` personality runs it with
`/TURBOLIB:fold=identical` (or `TURBOLIB_OPTIONS=--fold=identical`).
Every step is parallel and decided in member order, so the output doesn't
depend on the thread count.

What doesn't fold, and why (`--diagnose` will say it per unit;
`crates/link/fold/examples/why.rs` does now):

- **Internal linkage.** A COMDAT whose own symbol is local (anonymous
  namespaces, `static` inline functions) is never shared between objects
  by the linker; folding it is `--locals=copy`. In `LLVMDemangle`, 816 of
  2,649 units.
- **References to locals.** A unit that refers to a local symbol outside
  it (a `$SG` string literal, an anonymous type's member), or whose local
  symbols something outside refers to.
- **Weak externals** fold when their default is an external symbol: each
  vftable refers to `??_E` (the vector deleting destructor), a weak
  external whose default is `??_G`. The synthesized member makes the weak
  external again.
- **Side effects** under `--pull=preserve`: none of the engine's
  concern since 2026-11-30. The weak-external technique failed in
  link.exe (above), so groups whose first definer had side effects
  stayed; with [the alias technique](#the-alias-technique) the index is
  the original's, and they fold (see "`--pull=relaxed` on LLVM").
- **Initializer entries.** A unit holding a `.CRT$X*` section (an inline
  variable's or a template static member's dynamic initializer, which cl
  writes as a COMDAT `.CRT$XCU` associative to the variable; terminators;
  TLS callbacks) doesn't fold: in a synthesized member it would run at
  that member's place in the order, and inline variables' initialization
  is ordered within each translation unit. Measured cost: none on either
  corpus (`build-z7` 12,565,125,290 bytes folded with and without the
  rule, `build-z7-nopch` 21,089,233,154), since LLVM has no such units
  that folded; code with many inline variables would pay more. cl 14.52
  with `/std:c++17`: both kinds are caught (a test library of two objects:
  4 copies held back).

**On the corpus** (`build-z7`, with the build's own archiver commands,
`relib.py` and `TURBOLIB_OPTIONS=--fold=identical`), 188 of the 245
libraries change (the rest have nothing to fold), from 13.21 GiB to 11.38
GiB (13.9%), in 59 s. The analyzer projects 2.7 GiB for
`identical, pull=preserve`; the difference is still to account for.
(Here folded units' `.debug$S` was dropped, which counted as saved; see 2.4 for the sizes with it.)

`llvm-nm` and `llvm-readobj` link against the folded libraries
(`relink.py`), and on 27 inputs (`LLVMDemangle`'s objects and library,
`LLVMBinaryFormat`, `testdata/coff`'s objects and libraries, and
`llvm-nm.exe`) print what the originals print, with `nm` and with
`readobj --all`, in all six configurations (link.exe and lld-link,
`/OPT:REF` and `NOREF`, and lld-link's `/DEBUG:GHASH`): 324 runs, none
different.

**Link equivalence** (2.6's `compare-images`, with [the alias
technique](#the-alias-technique)): in every configuration, both programs'
`.text` and `.pdata` are the originals' to the byte in size, and `.rdata`
within 0.003%; both linkers load the same members in the same order
(with the anchors first: `/VERBOSE` on `llvm-nm`, link.exe's 637 and
lld-link's 631; with the anchors last, link.exe's order differed and two
C++ initializers moved). What still differs:
which copy of identical code a link keeps (so names, line blocks, and
procedures' symbols of a few dozen implicit functions: each translation
unit's copy has its own lines), and in link.exe's PDBs about 0.3% fewer
type and id records (lld-link's keep them all; not explained yet).

### The proof run: LLVM built with turbolib (2026-11-28)

`tools/turbolib/proof` builds LLVM, clang, and lld (Debug, `/Z7`, PCH,
X86 and AArch64, tests on, link.exe `/INCREMENTAL`) with `lib.exe`
(`base`), with turbolib installed as `lib.exe` and
`TURBOLIB_OPTIONS=--fold=identical` (`fold`), and with
`/TURBOLIB:fold=identical /TURBOLIB:precomp=library` in
`CMAKE_STATIC_LINKER_FLAGS` (`fold-types`); the self-check on (the
default) in both. The turbolib builds reuse the baseline's objects
(`proof.py clone`: Ninja's log rewritten so that only compiles whose
commands differ in the build directory's include, PCH, and forced-include
paths count as done): every library was archived by turbolib and every
program linked by the build. turbolib was `0e274149` (main `6554ad8b`
plus the proof scripts) for `fold` and `fe389e93` (main with #88 and #89)
for `fold-types`. The machine was shared with other sessions' builds and
tests throughout, so wall times are noisy.

**Builds.** No turbolib warning and no fallback in either build: all 273
libraries folded or written as they were, with the self-check passing.
Seven programs failed to link in both turbolib builds, all with link.exe's
`LNK1140: limit exceeded for program database`: `clang.exe`,
`libclang.dll`, `clang-repl.exe`, `clang-check.exe`,
`clang-import-test.exe`, `AllClangUnitTests.exe`, and
`ClangReplInterpreterTests.exe` (and `c-index-test.exe`, which needs
`libclang`). The cause: a synthesized member is made for each set of
members that gave up copies (rewrite.rs's `synth_of` key), so the
libraries hold 50,951 of them (`clangAST.lib` 4,574, `clangCodeGen.lib`
3,525), and each one a link loads is a PDB module. `clang.exe` loads
50,119 modules against the baseline's 2,752; its non-incremental link
works (47,571 streams), and the incremental one fails, most likely
because an incremental PDB takes about two streams a module (`lld.exe`'s
incremental PDB: 46,363 streams for 24,640 modules) and MSF stream
numbers are 16 bits. Linked again with `/INCREMENTAL:NO` (`proof.py
link-noinc`), all eight link and their tests run. (#111's
`--min-saving`, default 4096, followed from this: with it, the run on
the 32-thread machine below links every program incrementally. The
guide lists `min-saving=0`'s limitation.)

A clone first ran some links incrementally against `.ilk` files that
`lib.exe`'s libraries had made: 5 of 58 failed with `LNK1236` on
`LLVMSupport.lib(cmake_pch.cxx.obj)`, the `/Yu` limitation the guide
already lists (the measured builds linked from scratch).

| | base | fold | fold-types |
|---|---|---|---|
| libraries' bytes | 15,389,665,694 | 13,727,970,134 (−10.8%) | 12,391,830,214 (−19.5%) |
| archiver steps' total | 348.7 s | 697.3 s | 363.0 s |
| longest archiver step | 27.3 s (`LLVMCodeGen.lib`) | 37.2 s (`clangSema.lib`) | 22.0 s (`clangCodeGen.lib`) |

(The baseline's archiver steps ran amid its compiles; `fold`'s with
another of this session's jobs reading its libraries.)

**Links** (`proof.py relink`, each into a directory of its own; one run
each, so ±30% or more):

| | base | fold | fold-types |
|---|---|---|---|
| `clang.exe`, `/INCREMENTAL` | 155.5 s, 7.44 GiB | LNK1140 after 115.0 s | LNK1140 after 93.3 s |
| `clang.exe`, `/INCREMENTAL:NO` | 184.3 s, 9.87 GiB | 95.8 s, 9.12 GiB | 151.9 s, 8.62 GiB |
| `lld.exe`, `/INCREMENTAL` | 41.1 s, 2.90 GiB | 32.4 s, 2.96 GiB | 29.1 s, 2.59 GiB |
| `lld.exe`, `/INCREMENTAL:NO` | 47.0 s, 4.08 GiB | 36.8 s, 3.95 GiB | 40.6 s, 3.50 GiB |

(Peak commit of link.exe. `clang.exe`'s image is the same size in all
three without `/INCREMENTAL` (357 MiB); its PDB is 1,604 MiB, 1,777 MiB,
1,777 MiB.)

**Debugging.** `clang::SourceLocation::isFileID` comes from
`turbolib42.obj` of `clangBasic.lib` in the folded `clang.exe`
(`hexcavator about`), from `DiagnosticIDs.cpp.obj` in the baseline's. A
cdb session breaking there in `clang -cc1 -fsyntax-only` (`proof/debug.py`:
stack, locals with types and values, source line, the caller's frame and
locals) is the same, addresses masked, in both.

**Tests on this laptop** (`proof.py compare`, test by test against the
baseline's xunit results): `check-llvm` 50,899 passed, 2 failed, 30,568
skipped, and `check-lld` 2,387 passed, 901 skipped, in all three modes,
with the same tests in each outcome (the two failures,
`MC/AsmParser/block-comment.s` and
`tools/llvm-remarkutil/filter/filter.test`, are the baseline's own).
`check-clang` didn't fit on the laptop; the full run of all three
suites, from scratch, is on a 32-thread machine (`proof/run.ps1`; below).

**On the 32-thread machine** (Threadripper 1950X, 128 GB, quiet; MSVC
14.52; the same LLVM commit; every build from scratch, `proof/run.ps1`;
turbolib `8f6cb7fe`, main `3012a65e` with #111's `--min-saving` 4096):
`base` lib.exe; `fold` `TURBOLIB_OPTIONS=--fold=identical`; `fold-types`
`/TURBOLIB:fold=identical /TURBOLIB:precomp=library`. Every program linked
in all three builds (no LNK1140), and neither turbolib build printed a
turbolib warning or fell back.

| | base | fold | fold-types |
|---|---|---|---|
| build (`ninja all`, -j32, 4 links at once) | 2,550 s | 2,382 s | 2,323 s |
| libraries' bytes | 15,389,398,618 | 13,764,210,026 (−10.6%) | 12,433,670,530 (−19.2%) |
| archiver steps' total (in the build) | 177.2 s | 553.6 s (3.1×) | 479.8 s (2.7×) |
| longest archiver step | 14.4 s | 43.4 s (`clangCodeGen.lib`) | 40.7 s (`clangCodeGen.lib`) |
| `clang.exe` link, `/INCREMENTAL` | 85.1 s, 7.52 GiB | 70.8 s, 7.09 GiB | 67.1 s, 6.72 GiB |
| `clang.exe` link, `/INCREMENTAL:NO` | 56.2 s, 9.95 GiB | 61.4 s, 8.91 GiB | 58.1 s, 8.47 GiB |
| `lld.exe` link, `/INCREMENTAL` | 17.5 s, 2.93 GiB | 18.8 s, 2.96 GiB | 18.0 s, 2.60 GiB |
| `lld.exe` link, `/INCREMENTAL:NO` | 15.8 s, 4.11 GiB | 17.2 s, 3.88 GiB | 16.3 s, 3.51 GiB |
| `clang.pdb` (`/INCREMENTAL`; `:NO`) | 2,131; 1,604 MiB | 2,309; 1,689 MiB | 2,203; 1,689 MiB |
| `lld.pdb` (`/INCREMENTAL`; `:NO`) | 962; 764 MiB | 1,043; 802 MiB | 929; 803 MiB |
| `clang.pdb`'s modules (streams), incremental | 2,752 (5,499) | 26,161 (51,755) | 26,215 (51,917) |

(Links: one run each, peak commit of link.exe. The archiver steps ran
inside a 32-job build, so their times are contention as much as work:
`clangParse.lib` took 13.2 s in `fold` and 2.2 s in `fold-types`.
`proof.py archive-times` times each library alone, for the quiet
comparison still to do.) `clang.exe`'s incremental PDB is at 51,755
streams, 79% of the 65,535 that the laptop's `min-saving=0` build
exceeded: a larger program could meet LNK1140 even with the default.

Debugging: `clang::Token::getKind` comes from `turbolib1498-....obj` of
`clangCodeGen.lib` in both turbolib builds' `clang.exe` (from
`CoverageMappingGen.cpp.obj` in the baseline's); the masked cdb sessions
breaking there (`clang -cc1 -fsyntax-only`) differ from the baseline's only
in the build directory's path in the generated `clang-driver.cpp`'s frame.

**The final run** (2026-11-29, the same machine): turbolib `3079a7f6`
(#126, on #125's member budget), `build-fold` and `build-fold-types` built
afresh, `build-base` as above. `fold`: `TURBOLIB_OPTIONS=--fold=identical`
(every other option at its default); `fold-types`:
`CMAKE_STATIC_LINKER_FLAGS=/machine:x64 /TURBOLIB:compact`. Both record
their archiver and options in `proof-mode.json`. No turbolib warning or
fallback, no failed step, every program linked by the build.

| | base | fold | fold-types (compact) |
|---|---|---|---|
| build | 2,550 s | 2,375 s | 2,222 s |
| libraries' bytes | 15,389,398,618 | 13,745,530,856 (−10.7%) | 13,003,519,016 (−15.5%) |
| members (273 libraries) | 3,938 | 33,944 | 4,985 |
| synthesized members | | 30,006 in 174 libraries | 955 in 132, and 92 precompiled-types members |
| `clang.exe` /INCREMENTAL: s, commit, PDB | 85.1 s, 7.52 GiB, 2,131 MiB | 73.4 s, 7.06 GiB, 2,329 MiB | 64.3 s, 6.52 GiB, 2,031 MiB |
| `clang.exe` /INCREMENTAL:NO | 56.2 s, 9.95 GiB, 1,604 MiB | 62.8 s, 9.07 GiB, 1,699 MiB | 51.4 s, 8.71 GiB, 1,605 MiB |
| `lld.exe` /INCREMENTAL | 17.5 s, 2.93 GiB, 962 MiB | 19.4 s, 2.97 GiB, 1,052 MiB | 16.2 s, 2.60 GiB, 850 MiB |
| `lld.exe` /INCREMENTAL:NO | 15.8 s, 4.11 GiB, 764 MiB | 17.5 s, 3.88 GiB, 807 MiB | 14.6 s, 3.63 GiB, 764 MiB |

`compact`'s budget held (`proof.py members`): in every library the
synthesized members are at most `--max-members`' cap, ceil(members × 50%)
(budget.rs), the precompiled-types member apart; 10 small libraries are
over a plain 50% by that rounding (`MLIRMemRefDialect.lib`: 3 of 5).

| suite | base, fold, fold-types (each the same) |
|---|---|
| `check-llvm` | 50,903 passed, 2 failed, 30,564 skipped |
| `check-lld` | 2,387 passed, 901 skipped |
| `check-clang` (full) | 52,285 passed, 95 failed, 4,219 skipped |

`proof.py compare`, test by test: no test's outcome differs from the
baseline's in either turbolib build, in any of the three suites. The
failures are the baseline's own (this machine's environment: `check-llvm`'s
two as on the laptop; `check-clang`'s 95 in `utils/update_cc_test_checks`
(21), `Analysis` (15), `AST` (12), `Index` (11), and 16 other directories).

### Side tables (2.3)

Measured with cl 14.52 and clang-cl 24 (x64, x86, ARM64), and split as
"Side tables" above says ([`rewrite::tables`](../crates/link/fold/src/coff/rewrite/tables.rs)).
Only a table turbolib can't read now keeps a member from folding.

- **`@feat.00`** bits: SafeSEH `0x1` (cl x86 always, clang-cl x86), `/GS`
  `0x100`, `/sdl` `0x200`, `/guard:cf` `0x800`, `/guard:ehcont` `0x4000`,
  `/kernel` `0x40000000`. cl 14.52 also always sets `0x10`, `0x80`,
  `0x10000`, and `0x80000000`; no option tried changed them. The bits are
  in the environment key, so a synthesized member has its givers'.
- **Entries naming undefined externals**: a `.gfids$y` entry naming an
  undefined external puts its definition (in another object) in the
  image's `GuardCFFunctionTable` with both linkers; without the entry, the
  CFG-checked call fails fast (`0xC0000409`). An `.sxdata` index naming an
  undefined external registers its definition with both linkers; without
  it, the handler isn't called and the fault kills the program.
- **With `@feat.00`'s `0x800` and no `.gfids$y`**, both linkers take the
  object to take no addresses (the call above fails).
- **`tools/turbolib/tables/run.py`** links a test program against a
  library of three objects and its folded copy, with link.exe and lld-link,
  `/OPT:NOREF` and `/OPT:REF`, for ten configurations (cl x64 `/Gy` and
  `/Gy-` with `/guard:cf /guard:ehcont /CETCOMPAT`, `/volatileMetadata`,
  `/d2guardretpoline`; cl x86 `/Gy` and `/Gy-` with `/guard:cf /SAFESEH`;
  cl ARM64; clang-cl x64 and x86). Every table compared is the same by
  name (function and offset) with both libraries: CFG functions, IAT
  entries, longjmp targets, EH continuations, SafeSEH handlers, volatile
  accesses, retpoline dynamic relocations, and the PDB's FPO records. The
  x64 and x86 programs (a CFG-checked call through an inline function's
  address, longjmp, throw, SEH, a call through an import's address) run
  and print the same; ARM64's weren't run.
- **link.exe and clang-cl's per-object tables**: under `/OPT:NOREF`,
  link.exe gives the entries naming the labels of COMDAT copies it
  discards addresses before the first section. With the original library
  the x64 program crashes (`0xC0000005`) and the x86 image doesn't load
  (likely because of those entries; not proven). The folded library has
  one copy, so it has no such entries, and its programs run. lld-link's
  programs run with both.
- lld-link 24 wrote no longjmp table for the x64 and ARM64 programs, with
  either library (it did for x86).

### Debug information (2.4)

Synthesized members carry their units' CodeView
(`turbonop_fold::coff::rewrite::debug`). Measured on the corpus (MSVC,
`crates/link/fold/examples/debug_layout.rs`) and the fixtures
(`tools/turbolib/debug`, MSVC and clang-cl): each COMDAT's `.debug$S` is
associative to it, with its symbols (procedures with their locals and
inline sites, `S_GDATA32` of COMDAT data) and lines; the per-object
`.debug$S` has `S_OBJNAME`, `S_COMPILE3`, `S_BUILDINFO`, the global
`S_UDT`s and `S_CONSTANT`s, non-COMDAT functions, the file checksums, the
string table, and, with inlining, the inlinee lines of every function
inlined in the object. No frame data or cross-scope imports and exports
occur on x64. On the corpus, no per-object `.debug$S` relocates to a
COMDAT's external symbol; 27,246 relocations reach COMDATs' local
symbols, and those units already don't fold.

A synthesized member gets its units' `.debug$S`, renumbered in place
into its own `.debug$T`, checksums, and string table (a section whose
inline sites' file changes take more or fewer bytes is rebuilt, its
relocations moved); a `.debug$T` of the records its units reach, merged
by their renumbered bytes, each record after those it names; the inlinee
lines its inline sites need; and `S_OBJNAME` (`turbolib:<member>`) and the
units' `S_COMPILE3`, without `S_BUILDINFO`. Units of `/Yu` objects go to
members that name the same `LF_PRECOMP` and refer to the PCH object's
symbol: LLVM's libraries reuse each other's PCHs, and copying the PCH's
records from the library instead left 1.75 million copies on `build-z7`
unfolded. `/Zi` members keep their indices and name their type server.

**On the corpus**, with debug information kept, `build-z7`'s 184 changed
libraries go from 13.21 to 11.63 GiB (1.58 GiB saved, 11.6% of 13.68), in
35 s, and `build-z7-nopch`'s 163 from 21.13 to 19.29 GiB (1.84 GiB, 8.5% of
21.77). The 45,120 and 53,094 synthesized members hold 152 and 165 MiB of
`.debug$S` and 59 and 124 MiB of `.debug$T`. `llvm-nm` and `llvm-readobj`,
linked with link.exe against each build's folded libraries, print what
the originals print on 25 inputs, and their PDBs
(`tools/turbolib/corpus/pdbcompare.py`) hold the same procedures (144,587
to 152,520; 17,106 to 23,080 of them now in synthesized members), with
the same signatures, locals, inline sites, and lines, except 21 to 50 per
program whose lines name another file and line: the compiler gives an
implicit member function the line where each translation unit needs it,
and turbolib keeps the first member's copy, link.exe the first loaded.
Records outside procedures (`S_UDT`, `S_CONSTANT`) differ in which copies
link.exe keeps, as they do between two links of the same inputs. With
lld-link, the images grow (2.8 MiB for `llvm-nm`); on `build-z7-nopch`
by exactly as much with the phase 2.2 engine, which drops debug
information, so not from 2.4.

### Synthesized members in a PDB (2.7)

A Debug `/Z7 /RTC1` LLVM build with PCHs (the proof run's), relinked with
link.exe `/INCREMENTAL:NO`, had PDBs 10.7% (clang) and 10.8% (lld) larger
against folded libraries, with the images the same size. The cause,
measured with `hexcavator pdb -sizes` (written for this: every stream by
its role, modules of synthesized members apart) on lld.pdb
(`tools/turbolib/proof/pdbsize.py` folds the 79 libraries lld's link
command names from lib.exe's and relinks it; sizes in MB, a stream's blocks
where it has its own):

| | lib.exe's | folded | `--min-saving=4096` |
|---|---|---|---|
| PDB | 800.61 | 887.25 (+10.8%) | 841.22 (+5.1%) |
| Synthesized members' module streams (blocks) | 0 | 100.86 (21,410 streams) | 56.54 (10,589) |
| their contents | 0 | 21.80 | 18.79 |
| of them one block (4 KiB) | | 20,676, holding 356 bytes each | 9,855 |
| The other modules' streams (blocks) | 280.75 | 263.29 | 264.44 |
| DBI (module info, source files) | 34.42 | 37.88 | 36.07 |
| Publics and their records | 259.84 | 261.67 | 260.69 |
| TPI and IPI, with hashes | 217.69 | 215.43 | 215.47 |
| The 79 libraries | 5,539.8 | 5,015.2 | 5,031.8 |

Each synthesized member a link loads is a module, and each module's
symbols and lines are an MSF stream of whole 4 KiB blocks. Most of
LLVM's synthesized members hold one or two small functions (a group's
member set is exact, so there are many), so 79.1 MB of the 100.9 is
blocks' padding, 3.5 MB more is the modules' DBI records (150 bytes
each, mostly the library's path) and source file lists, and 1.8 MB the
anchors' publics. Everything else moved rather than grew. Measured, not
the cause:

- **Moved functions' debug information is not written twice.** The
  other modules lost exactly what the synthesized ones gained: 54,495
  `S_GPROC32` (523,050 against 468,555 + 54,495), 104,581 `S_REGREL32`
  (`/RTC1`'s frame variables among them), and 3.07 MB of lines.
- **Synthesized members' own types** don't add records: link.exe merges
  them with everyone's, and the TPI is 2.0 MB smaller (fewer translation
  units' definitions of a class reach the link) and the IPI 0.2 MB.
  Records that differ only by translation units' tags are among those
  fewer, not more.
- **File checksums and string tables**: 1.76 MB in synthesized modules;
  the givers keep theirs (6.86 MB, unchanged). **`S_OBJNAME` and
  `S_COMPILE3`**: 2.31 MB. Both inside the blocks above.
- No inlinee lines (a Debug build inlines nothing).

`--precomp=library` changes none of it (887.56 MB, and 841.49 with
`--min-saving=4096`): its users' types come from one module, but the
synthesized members are the same.

**What turbolib can do.** A member can't share its stream, and the
member sets can't merge: a synthesized member holding two sets' copies
would bring one set's COMDATs to links that load only the other set's
givers, which keep them under `/OPT:NOREF` (the default with `/DEBUG`), so
the images would differ (2.9 shows it, with every other trap). A group can
fold into the member of a subset of its set, though, the rest keeping
their copies: `--max-members` (2.9) folds to a budget of members that way.
What it can also do is not make a member that saves
too little: `--min-saving=<bytes>` (default 4096, one block; `0` makes
every member) keeps the copies of a member whose groups save less (each
group all copies but one) where they were. Those links are the original
ones for those copies. The trade, folding lld's libraries with each
minimum (before #106, which changed neither size):

| `--min-saving` | Libraries (MB) | Saved | lld.pdb (MB) | Over lib.exe's |
|---|---|---|---|---|
| (lib.exe) | 5,539.8 | | 800.61 | |
| 0 | 5,016.0 | 523.8 | 887.19 | 10.8% |
| 1024 | 5,013.0 | 526.8 | 874.62 | 9.2% |
| 4096 | 5,032.2 | 507.6 | 841.24 | 5.1% |
| 16384 | 5,128.9 | 410.8 | 813.17 | 1.6% |
| 65536 | 5,299.3 | 240.5 | 801.92 | 0.16% |

Members that save under 1 KiB make the libraries larger (a member's own
headers, symbols, and debug information outweigh what it removes), so
1024 is better on both counts; 4096 gives up 16 MB (3%) of the saving and
halves the PDB's growth. No minimum short of not folding makes the PDB as
small as lib.exe's: every member a link loads costs about 4.3 KB however
much it saves, while what it saves is in the library, once. compare-images
of lld linked against lib.exe's libraries and against each folded set
(`--min-saving` 0 and 4096, with and without `--precomp=library`) finds
the same expected categories, and as failures only what it finds between
two links of lib.exe's libraries by `pdbsize.py` and by proof.py (the
linker's command line, and the `.res` module's records, which name a
temporary file); with `--precomp=library` also one `S_UDT` pick, `<lambda_9>`'s
source line, at both minimums.

**lld-link** (24, the same libraries and command line, less the PCH
object it names twice, which lld-link refuses with lib.exe's libraries
too): 830.92 MB against lib.exe's libraries, 918.84 (+10.6%) folded, 873.55
(+5.1%) with `--min-saving=4096`; the same cause (it writes a stream per
module too). compare-images finds the 4096 link equivalent but for the
linker's own records (its command line names the folded libraries'
directory). The link with every member (`--min-saving=0`, main's
behavior) also had 10 failures in lld-link's own import data (`* Linker *`
contributions: two 60-byte pieces only in one program each, and 8-byte
`__imp_` slots whose second byte differs, so likely RVAs into the
hint/name table that compare-images doesn't name): not explained yet, and
not seen at 4096 (see TODO.md).

### What a synthesized member costs, and the size guard (2.8)

At work, libraries near the archive size limit: a fold must never make a
library larger. Two things see to it.

**`--min-saving` counts the net saving.** Before (#111), the saving
`--min-saving` was compared against was gross: for each of the member's
groups, the survivor's `size` (its sections' stored bytes and 10 bytes a
relocation) times its copies less one. It counted nothing folding adds,
and left out the headers and symbols removing a copy saves. Now it is a
lower bound on the member's net saving of the library, as `lib.exe` lays
it out (`turbonop_fold::coff::rewrite::cost`):

- **What removing the copies saves**, at least, in each giver: each
  copy's section headers (40 bytes), stored data, relocations (with an
  overflow record), and line numbers; its internal symbols, with their
  auxiliary records; under MSVC's string table (an entry for each use)
  their long names and the sections' long names; and 8 bytes of a cl-form
  `.chks64` per section. (Measured from each unit when the member is read:
  `units::UnitBytes`.)
- **What it adds to each giver**, at most: for each moved name, its alias's
  auxiliary record (the symbol stays) and the plain undefined record the
  relocations name, with its long name under MSVC's table (LLVM's merges it
  with the alias's); the anchor's record and its 51-byte name; the aliases'
  default (`__ImageBase`); what a fresh layout of the giver adds over the
  file as read (`Object::fresh_len`: nothing for cl's and LLVM's objects);
  4 bytes per `.llvm_addrsig` entry (a ULEB128 index that may grow); and a
  byte of archive padding.
- **The member itself**, once made and measured: its bytes, its 60-byte
  archive header and padding, its name in the long names (and their header,
  if the library had none), and its anchor's index entries in both linker
  members and `/<ECSYMBOLS>/` (charged always), a byte of padding each.
  Under `--pull=relaxed` the index lists the member for every name it
  defines, but each is a moved copy's name, already listed once for its
  giver's alias: the index lists a name once.

Costs shared between members (a giver's default, its layout, its padding)
are charged in full to each member, so summed they are at least what
folding adds. Before a member is made, an upper bound on its net saving
(everything a giver's rewriting could save, less the member's headers and
the sections it copies as they are, not its debug information) rules out
the ones that can't reach the minimum; the rest are made, measured, and
kept if the lower bound reaches it. (Under `--locals=copy` and `merge`
every member is made and measured: absorbed locals save more than the
upper bound counts.) A member kept after one that isn't has its name and
anchor (which count the members before it) changed, and is made again, so
the library is exactly what it would be had the dropped member never been
a candidate; members before the first one dropped keep their bytes.

On the fixtures (`rewrite::tests`: `objects.obj`, `fold/`, `loose/`, both
`--pull` modes), the counted saving is at most the library's real saving,
as `lib.exe /Brepro` lays it out, and within 90 bytes of it a member (the EC index
entry, padding, and the shared costs charged twice). A member saving
exactly the minimum is made, one byte less isn't; the loose fixtures'
members (a few small functions each) save less than nothing, net, and
aren't made at any minimum.

On the 250 libraries of LLVM's `build-z7` (`--fold=identical`, the
defaults, `/Brepro`, against #111's turbolib): 

| | MB |
|---|---|
| `lib.exe`'s libraries (and turbolib's unfolded: the same sizes) | 14,692.6 |
| folded, #111 (gross `--min-saving`) | 13,106.0 |
| folded, net `--min-saving` | 13,087.9 (18.1 MB, 0.14%, smaller) |

116 libraries changed size: 107 came out smaller (members whose net
saving reaches 4096 though their gross one didn't, made now), by up to
2.1 MB (`clangSema.lib`), and 9 larger, by 2.3 to 11.7 KB each (members
whose gross saving reached 4096 and net one doesn't, no longer made, as
asked). The other 134 are byte for byte #111's. 25,128 candidate members
weren't made, 9,572 of them only after being made and measured; 28,089
were made again under new names, in 114 libraries. On every library the
counted saving was at most the real one (summed, 1,591.0 MB counted of
1,604.7 MB saved; the most left uncounted, 2.1 MB of `clangSema.lib`'s
264.6 MB). Every self-check passed. What it costs (medians of 3
interleaved rounds on four of the largest libraries): the fold stage up
to a third longer (`clangCodeGen.lib` 0.42 to 0.56 s, mostly the members
made again), the whole run the same within the noise (`clangSema.lib`
3.04 to 2.79 s, `clangAST.lib` 1.47 to 1.60 s).

**The size guard.** After folding, turbolib lays the unfolded library out
too (cheaply: the members folding passed through keep the symbols already
read for the folded one; nothing is written), and if the folded library
wouldn't be smaller, it writes the unfolded one, `lib.exe`'s bytes,
through the path a failed fold takes. It isn't a failure: nothing is
printed (`lib.exe` prints nothing, and a warning would trip `/WX`), only
`--stats` says why (`turbolib: size guard: ...`; otherwise
`turbolib: size: <folded> bytes folded, <unfolded> bytes unfolded`);
`--strict` doesn't make it an error, and the self-check doesn't run (the
library is `lib.exe`'s). An unfolded library too large to lay out (past
4 GiB) can't be written at all, so the folded one is, whatever the guard.
`size-guard=off` writes the folded library whatever its size. ELF archives
have the same guard (the `ar`, `llvm-ar`, and `ranlib` personalities,
`--size-guard=` on the command line or in `TURBOLIB_OPTIONS`). For Mach-O
the code is the same, but it is off by default
(`settings::MACHO_SIZE_GUARD`; `size-guard=on` turns it on): the default
`--debug-types=complete` makes folded archives about 5% larger on purpose.

The guard reverted none of `build-z7`'s 250 libraries, with the defaults
or with every member made (`--min-saving=0`, whose libraries are byte for
byte #111's): folding LLVM's libraries never makes one larger. It reverts
small libraries: the loose fixtures' (`loose/`, each set's members too
small to pay for themselves) at `--min-saving=0`, and `tools/turbolib/guard`'s
ELF objects (an inline function of a few bytes: 4,178 bytes folded
against 3,288; the large one's archive is still folded, 6,994 against
8,936). And `tools/turbolib/refold/run.py`'s libraries of folded libraries
(every member made, `--min-saving=0`): two folded libraries combined came
out 1.3 to 3.9% larger than `lib.exe`'s combination of them. Now the
guard writes `lib.exe`'s library for every case whose fold wouldn't be
smaller: a folded library folded alone, two combined, and the combination
folded again, in each compiler set and mode (18 libraries); the cases
that fold objects (first, more) are folded, 0.1 to 3.3% smaller. The run's one other failure, a UDT's source line in one link's
PDB, is the one it has on main too (TODO.md).

### Synthesized members to a budget (2.9)

One synthesized member for each set of givers keeps every link exact,
but it makes many members: with `--fold=identical --precomp=library` and
the default `--min-saving=4096`, `build-z7`'s 250 libraries (5,537
members) get 29,854 more (`clangSema.lib`'s 88 members 3,779), and each
one a link loads is a module of its PDB (2.7). `--max-members`
(`compact` implies `auto`; without either, one member for each set) folds
to a budget.

**Partial folds.** A group of copies held by the members S may fold into
the synthesized member of any subset T of S with at least two members:
T's members give up their copies, and those of S \ T keep theirs as they
were. The member for T is loaded only when a member of T is (through the
anchors), and each of its COMDATs was in every one of T's members, so no
link loads, defines, or keeps anything it didn't: a link that loads only
members of S \ T is the original link for that group, and one that loads a
member of T gets the copy from T's member, as without a budget. (A later
reference to a name T's member defines is satisfied as it was: the member
of T that the link loaded defined the name too.) Only the saving is
smaller: |T| - 1 copies instead of |S| - 1.

**The choice** (`turbonop_fold::coff::rewrite::budget`). Per library, at most
the budget's number of sets, chosen greedily: each time, the set whose
groups would gain the most bytes next (each group's per-copy saving from
`cost`'s accounting, times the copies it gains over the largest chosen
subset of its set so far, less an estimate of a member's cost: 1,024
bytes and 128 per giver), among the groups' own sets and the intersections
of the 256 heaviest pairs of them (the inline functions of a header most
of a library includes are held by most of its members, each by a slightly
different set). Gains only fall as sets are chosen, so the choice is lazy.
Each group goes to the largest chosen subset of its set; sets whose groups
then save less than `--min-saving` (by the estimate) are dropped and the
choice made again (up to 4 rounds); `--min-saving`'s exact accounting
still decides which chosen members are made. A group whose copies' code
differs (`select-any`) folds whole or not at all. The groups no chosen set fits, and the copies partial
folds keep, are reported as not folded (`no synthesized member chosen
holds it (--max-members)`), and `--stats` prints a `max-members:` line.

The option is `max-members=auto` (below: members that save at least 256
KiB each, at most half the library's member count), with two knobs,
`min=<bytes>[k|m]` and `cap=<p>%|none`, or `none` (one member for each
set). `compact` implies `auto` for COFF (`settings::COMPACT_MAX_MEMBERS`)
where no `max-members` is named. The budget and shared types
(`--precomp`) are independent: the budget chooses which synthesized
members hold the folded copies; shared types move members' type records
into one precompiled-types member whatever is folded (it is planned
before folding decides anything, so it is the same member with and
without a budget).

The measurements below were made first with fixed budgets (a percentage
of the library's members, with an optional floor, and absolute counts),
which the option had until `auto` replaced them; the engine's
`MaxMembers::Count` remains, for tests and tools.

`verify` checks the rule: each COMDAT of a synthesized member must be one
that every member anchoring it had (by its key; under `select-any`, a copy
of its name). Its tests' hand-made fold had a member holding two sets'
COMDATs (c.obj anchored `twice<int>`, which it never held); it now has
one member for each set, and the merged form is a test that fails
(`synthesized members' COMDATs a member anchoring them didn't have`).

**Merging members of different sets isn't safe** (`tools/turbolib/budget/run.py`,
its merge/ part: a hand-made merged member, an object holding two sets'
COMDATs and an anchor that one set's giver refers to; cl 14.52 `/Od /Gy
/Z7`, link.exe 14.52 and lld-link 24, `/OPT:REF` and `/OPT:NOREF`). A merged
member is loaded whenever a giver of either set is, so it brings the other
set's COMDATs to links that loaded none of their givers. Every trap
reproduces, with both linkers:

- **Unresolved references.** f1 (held by a and b) merged with m (held by g
  and h, and calling `missing_fn`, which nothing defines): a program that
  calls only a's function links against the original library, and fails
  against the merged one, link.exe with LNK2019 and lld-link with
  `undefined symbol`, under `/OPT:REF` too (both resolve a loaded object's
  references before discarding anything).
- **Extra loading.** f1 merged with k (held by c and d, calling `helper`
  in e.obj, which has an initializer): the same program now loads e.obj
  and prints `init e`, under `/OPT:REF` too.
- **What a link keeps.** Under `/OPT:NOREF` (the default with `/DEBUG`, and
  what `/INCREMENTAL` needs: `/OPT:REF` turns incremental linking off) the
  image has k's code, which the original link never had (the map).
- **Resolution order.** A program that calls a's function and then fy (in
  a second library, which calls k without defining it): originally the
  search for k loads d.obj (the index's definer of k), whose initializer
  prints `init d`; with the merged member, a's anchor has already defined
  k, so d.obj is never loaded and `init d` is gone.

So no merge of two sets' COMDATs is invisible to a `/DEBUG` link, whatever
the library's own symbols say: the extra COMDATs are kept under NOREF
however their references resolve. The only members that carry nothing
extra to any link are those whose COMDATs every anchoring member held,
which is exactly the partial fold's rule; no condition decidable from the
library adds members beyond it, so approach B removes none on top of it.
`verify` now fails such a member (above).

**Partial folds in links** (the same script's first part: p1.cpp to
p5.cpp, whose inline functions are held by nested sets, each with an
initializer in a member of its own, i1.cpp to i5.cpp, and y.cpp in a
second library referring to one of the inline functions without defining
it; cl and clang-cl `/Od /Gy /Z7`): folded with no budget, at `auto`, and at
`auto,min=0` capped at 0, 10, 20, and 30% (0 to 3 members) and uncapped,
every library passes `turbolib verify`, and seven
programs (each member's function alone, one member's then the second
library's, all five) linked with link.exe and lld-link under `/OPT:REF`
and `/OPT:NOREF` print the same initializers in the same order and the
same result, load the same original members in the same order
(`/VERBOSE`), and compare equivalent (`compare-images`; link.exe's
changing UDT source lines, which two links of the same inputs differ in,
allowed): 392 link pairs, no failure. At 1 to 3 members, 2 to 4 copies
stay in members whose set wasn't chosen.

**On the corpus** (`build-z7`, Debug `/Z7` with PCHs, on this laptop;
`--fold=identical --precomp=library`, the default `--min-saving=4096`;
every library folded at each setting passed the self-check, `verify=full`,
with no fallback; the size guard reverted the same libraries as without a
budget). "Members added" counts the folded libraries' members over the
originals (the precompiled-types members, about one a library, included);
"kept" is the share of folding's own saving kept (each library's size with
`--precomp=library` alone, less its size folded), so shared types aren't
counted:

| Fixed budget | all 250 (5,537 members; folding saves 1,626.6 MB) | the 20 largest (1,592 members; 1,121.4 MB) | `clangSema.lib` (88 members; 266.7 MB) |
|---|---|---|---|
| none | 29,854 added, 100% | 20,145, 100% | 3,779, 100% |
| `5%` | 366, 41.4% | 101, 40.9% | 5, 62.0% |
| `5%:4` | 671, 47.0% | 116, 42.4% | 5, 62.0% |
| `5%:16` | 1,879, 62.8% | 334, 56.0% | 16, 68.9% |
| `10%` | 529, 49.2% | 179, 48.6% | 9, 65.3% |
| `10%:4` | 769, 52.0% | 187, 49.1% | 9, 65.3% |
| `10%:16` | 1,890, 63.0% | 342, 56.3% | 16, 68.9% |
| `25%` | 1,054, 61.2% | 420, 59.9% | 22, 70.9% |
| `25%:4` | 1,170, 61.8% | 420, 59.9% | 22, 70.9% |
| `25%:16` | 2,067, 66.7% | 474, 61.2% | 22, 70.9% |
| `50%` | 1,932, 70.8% | 817, 68.7% | 44, 75.0% |
| `50%:16` | 2,577, 72.8% | 844, 69.2% | 44, 75.0% |
| `100%` | 3,614, 80.1% | 1,595, 77.7% | 88, 79.9% |
| `100%:16` | 3,879, 80.5% | 1,596, 77.7% | 88, 79.9% |
| `200%` | 6,688, 88.5% | 3,145, 86.1% | 176, 84.7% |

And with absolute caps on the 20 largest (50, 100, 200, 500 a library):
1,010 members added for 71.0%, 1,994 for 79.9%, 3,812 for 87.8%, 7,891 for
96.0%; `clangSema.lib` at 1,000: 96.7%. Several libraries come out *above*
100% at 200 to 500 (`LLVMX86CodeGen.lib` 101.9%): their exact sets' many
small members cost more than the copies they removed.

A floor costs more than it saves: small libraries' members save little
each, so `5%:16` and `10%:16` make about 1,900 members for 63% where `50%`
makes 1,932 for 70.8%, and `25%:16` (2,067, 66.7%) is worse than `50%`
too. A floor of 4 is close to free, and harmless. The choice's estimate
barely matters: doubling the member-cost estimate, or intersecting 1,024
instead of 256 of the heaviest sets, changed `clangSema.lib`'s savings by
under 0.1% at every budget. What the small budgets lose is mostly in
libraries of many 2- and 3-member sets (`clangAST.lib` keeps 56% at 50
members, `MLIRCIR.lib` 92%), which have no subset to fold into.
Every setting writes the same bytes on 1 thread and on 8 (`clangSema.lib`,
`/Brepro`: `5%`, `25%:16`, `100%`, `50%:4:20`, `200`).

**In the relinks** (the programs' own link commands from `build.ninja`,
against each setting's libraries, link.exe 14.52 `/DEBUG /INCREMENTAL:NO`;
the objects and the four lld libraries `build-z7` hadn't built, built
apart with the build's own commands and folded as the rest; the version
resource left out of every link): modules are the PDB's, of them the
synthesized members' (`S_OBJNAME turbolib:`), and streams the MSF's:

| `--max-members` | lld.exe: members + synthesized | modules | streams | PDB (MB) | clang.exe: members + synthesized | modules | streams | PDB (MB) |
|---|---|---|---|---|---|---|---|---|
| (lib.exe) | 1,770 + 0 | 1,774 | 1,789 | 800.6 | 2,744 + 0 | 2,751 | 2,766 | 1,682.1 |
| none | 1,826 + 12,098 | 13,928 | 13,939 | 847.9 | 2,806 + 26,098 | 28,911 | 28,918 | 1,784.0 |
| `5%` | 1,822 + 120 | 1,946 | 1,961 | 800.7 | 2,798 + 196 | 3,001 | 3,016 | 1,681.4 |
| `5%:4` | 1,822 + 217 | 2,043 | 2,058 | 800.9 | 2,798 + 377 | 3,182 | 3,197 | 1,681.9 |
| `10%` | 1,822 + 208 | 2,034 | 2,049 | 800.8 | 2,798 + 324 | 3,129 | 3,144 | 1,681.5 |
| `25%` | 1,822 + 485 | 2,311 | 2,326 | 801.5 | 2,798 + 735 | 3,540 | 3,555 | 1,682.6 |
| `25%:16` | 1,822 + 800 | 2,626 | 2,641 | 802.6 | 2,798 + 1,329 | 4,134 | 4,149 | 1,684.7 |
| `50%` | 1,822 + 943 | 2,769 | 2,784 | 803.0 | 2,798 + 1,415 | 4,220 | 4,235 | 1,684.8 |
| `100%` | 1,822 + 1,837 | 3,663 | 3,678 | 806.2 | 2,798 + 2,734 | 5,539 | 5,554 | 1,689.5 |
| `200%` | 1,822 + 3,407 | 5,233 | 5,248 | 812.1 | 2,798 + 5,219 | 8,024 | 8,039 | 1,698.8 |

(The members beyond lib.exe's are the precompiled-types members.) The
images are the same size to within 3 KB in every setting. At `5%` and
`10%` clang.pdb is *smaller* than lib.exe's (fewer translation units'
definitions of a class reach the link, as in 2.7, and almost no module
padding is added); lld.pdb is within 0.1 MB.

**Equivalence.** `compare-images` of llvm-nm, llvm-objdump, and lld.exe
linked against each fold (none, `5%`, `100%`) and against lib.exe's
libraries, with link.exe (`/INCREMENTAL:NO`, so NOREF) and lld-link: at
`5%` and `100%` every pair finds exactly the failure categories the
unbudgeted fold's pair finds, nothing more: the linker's own records (its
command line names the libraries' directory), and with link.exe, for lld,
the UDTs' source lines it picks differently from link to link, and for
llvm-nm the `.res` module's records (which name a temporary file), as
between two links of lib.exe's libraries (2.7).

**By profitability: `--max-members=auto`.** The greedy choice ranks the
members by what each saves next (its estimate, net of a member's cost),
and that only falls, so the choice is a curve, and a budget is a cut of it
(`Stats::curve`; `crates/link/fold/examples/budget_curve.rs` prints each
library's). The curves fall about as 1/k, with no sharp edge:

| Library | Members (no limit) | 1st | 10th | 100th | 500th | Cumulative at 10, 100, 500 | Knee |
|---|---|---|---|---|---|---|---|
| `clangSema.lib` (88 members, 284 MB estimated) | 2,244 | 135 MB (48.6%) | 1.8 MB | 203 KiB | 41 KiB | 64%, 80%, 91% | 163 |
| `clangAST.lib` (117, 114 MB) | 1,576 | 10 MB (9.0%) | 1.4 MB | 165 KiB | 26 KiB | 33%, 67%, 90% | 227 |
| `LLVMCore.lib` (87, 36 MB) | 705 | 3.5 MB (9.8%) | 462 KiB | 64 KiB | 8.5 KiB | 35%, 72%, 97% | 125 |
| `LLVMInstCombine.lib` (17, 25 MB) | 315 | 6.5 MB (27%) | 335 KiB | 29 KiB | | 57%, 90%, | 44 |
| `LLVMMC.lib` (75, 10 MB) | 213 | 1.3 MB (13%) | 168 KiB | 17 KiB | | 44%, 90%, | 46 |

Over all 250 libraries (20,556 members with no limit, 1,840 MB by the
estimate): the 344 members that save most (1.7%) hold half of it, 2,839
(14%) 80%, 6,204 (30%) 90%; 10,134 save at least 16 KiB (95% of it), 3,709
at least 64 KiB (84%), 1,033 at least 256 KiB (66%), 217 at least 1 MiB
(44%).

The rules measured cut the curve at the first member that would save less
than a minimum (absolute; or relative, a share of the library's whole
curve), at the knee (Kneedle: the point of the cumulative curve farthest
above its chord), or after a cap (a share of the library's members),
whichever comes first, in integer arithmetic (a prefix of one greedy pass:
the same bytes at any thread count). `auto` keeps the absolute minimum
and the cap (`min=`, `cap=`); the relative minimum and the knee were
dropped after these measurements. Folded at each rule (all 250 libraries,
as above; every self-check passed; a rule's other parts off unless given;
the relinks as above, link.exe `/INCREMENTAL:NO`):

| Rule | Members added | Saving kept | lld.exe modules (synthesized) | clang.exe modules (synthesized) |
|---|---|---|---|---|
| (lib.exe) | | | 1,774 (0) | 2,751 (0) |
| none (no budget) | 29,854 | 100% | 13,928 (12,098) | 28,911 (26,098) |
| `25%` (for comparison) | 1,054 | 61.2% | 2,311 (485) | 3,540 (735) |
| `100%` (for comparison) | 3,614 | 80.1% | 3,663 (1,837) | 5,539 (2,734) |
| `min=16k` | 10,073 | 95.9% | 5,900 (4,074) | 11,318 (8,513) |
| `min=64k` | 3,785 | 84.4% | 3,309 (1,484) | 5,888 (3,084) |
| `min=256k` | 1,118 | 66.7% | 2,211 (388) | 3,633 (831) |
| `min=1m` | 297 | 45.4% | 1,888 (68) | 2,978 (179) |
| `rel=0.5%` | 2,876 | 70.8% | 3,039 (1,213) | 4,697 (1,892) |
| knee | 3,251 | 81.4% | 3,325 (1,499) | 5,479 (2,674) |
| `rel=0.5%,min=64k,cap=100%` | 1,846 | 68.7% | 2,648 (823) | 4,095 (1,291) |
| `rel=0.25%,min=64k,cap=100%` | 2,320 | 74.3% | 2,935 (1,110) | 4,521 (1,717) |
| `min=64k,cap=100%` | 2,721 | 78.5% | 3,042 (1,217) | 4,918 (2,114) |
| **`min=256k,cap=50%` (`auto`)** | **1,004** | **64.7%** | **2,179 (356)** | **3,526 (724)** |

The relative cut starves a library whose first member saves half of
everything (`clangSema.lib` keeps 12 members at 0.5%, 67.2%; 79 at 256
KiB, 79.1%), and at any count keeps less than the absolute one. The knee
does about as well as 64 KiB, but it isn't stable: dropping one of a
library's member objects moves it by under 5% (`clangSema.lib` 163 to 163
to 166, `LLVMCore.lib` 125 to 120 to 126, `LLVMInstCombine.lib` 44 to 37 to
38), as it does the absolute and relative cuts, but changing
`--min-saving` moves it a lot (`clangSema.lib` 245 at 1024, 78 at 16384;
`LLVMCore.lib` 169 and 61), since it depends on the tail's length; the
absolute and relative cuts don't move with `--min-saving` at all. The
absolute minimum is also the one that matches the cost: a member a link
loads costs that link's PDB about the same whatever it saves (2.7).

Capping too (from the curves, by the estimate; members added over the
5,537 originals, and in the largest libraries over their own counts):

| Rule | Added | Over originals | Kept (est.) | clangSema (88) | clangAST (117) | clangCodeGen (106) | LLVMScalarOpts (85) | LLVMCore (87) | clangStaticAnalyzerCheckers (140) | LLVMInstCombine (17) |
|---|---|---|---|---|---|---|---|---|---|---|
| `min=64k,cap=25%` | 930 | 17% | 60.1% | 22 | 30 | 27 | 22 | 22 | 35 | 5 |
| `min=64k,cap=50%` | 1,623 | 29% | 69.4% | 44 | 59 | 53 | 43 | 44 | 70 | 9 |
| `min=64k,cap=100%` | 2,643 | 48% | 77.8% | 88 | 117 | 106 | 85 | 87 | 140 | 17 |
| `min=128k,cap=25%` | 830 | 15% | 59.6% | 22 | 30 | 27 | 22 | 22 | 35 | 5 |
| `min=128k,cap=50%` | 1,347 | 24% | 68.0% | 44 | 59 | 53 | 43 | 44 | 70 | 9 |
| `min=128k,cap=100%` | 1,809 | 33% | 73.4% | 88 | 117 | 106 | 85 | 46 | 100 | 17 |
| `min=256k,cap=25%` | 677 | 12% | 58.0% | 22 | 30 | 27 | 22 | 21 | 35 | 5 |
| `min=256k,cap=50%` | 919 | 17% | 63.6% | 44 | 59 | 53 | 43 | 21 | 54 | 9 |
| `min=256k,cap=100%` | 1,033 | 19% | 65.6% | 79 | 68 | 66 | 56 | 21 | 54 | 14 |

**The default `auto` is `min=256k,cap=50%`**: members that save at least
256 KiB each, and at most half as many as the library has members. Folded
for real: 1,004 members added over the 5,537 originals (18%, the
precompiled-types members included; 29,854 without a budget), keeping
1,051.7 MB of folding's 1,626.6 MB (64.7%); the 20 largest libraries 551
(734.4 MB of 1,121.4, 65.5%), `clangSema.lib` 44. What the cap costs the largest
libraries (members, folding's saving kept; all real folds):

| Library | `auto` (256 KiB, cap 50%) | 256 KiB, no cap | Folding's saving without a budget |
|---|---|---|---|
| `clangSema.lib` (88 members) | 44, 200.0 MB (75.0%) | 79, 211.0 MB (79.1%) | 266.7 MB |
| `clangAST.lib` (117) | 59, 59.0 MB (58.9%) | 68, 61.2 MB (61.1%) | 100.2 MB |
| `clangCodeGen.lib` (106) | 53, 88.3 MB (67.0%) | 66, 91.8 MB (69.7%) | 131.7 MB |
| `LLVMScalarOpts.lib` (85) | 43, 40.9 MB (57.0%) | 56, 44.5 MB (62.1%) | 71.7 MB |
| `LLVMCore.lib` (87) | 21, 13.8 MB (45.0%) | 21, 13.8 MB (45.0%) | 30.6 MB |
| `clangStaticAnalyzerCheckers.lib` (140) | 54, 91.6 MB (79.8%) | 54, 91.6 MB (79.8%) | 114.8 MB |
| `LLVMInstCombine.lib` (17) | 9, 12.8 MB (59.1%) | 14, 14.2 MB (65.5%) | 21.7 MB |

The cap costs `clangSema.lib` 11.0 MB (79.1% to 75.0%) for 35 fewer
members; in libraries where fewer than half the members' worth of sets
save 256 KiB (`LLVMCore.lib`, `clangStaticAnalyzerCheckers.lib`) it costs
nothing. `auto,min=64k,cap=100%` (2,721 members, 78.5%) and
`auto,min=64k,cap=none` (3,785, 84.4%) keep more for more members.

**`auto` in the relinks** (link.exe 14.52 and lld-link 24, the programs'
own commands; `/INCREMENTAL` as the build links, `/INCREMENTAL:NO`, and
lld-link; times in seconds on this laptop, one run each, two where given
(a/b), so about +-20%: no budget changes link time beyond that noise):

| Libraries | lld.exe: link.exe `/INCREMENTAL`, `/INCREMENTAL:NO`, lld-link (s) | modules (synthesized), streams, PDB MB (`/INCREMENTAL:NO`) | incremental PDB: streams, MB | clang.exe: the same times (s) | modules (synthesized), streams, PDB MB | incremental PDB: streams, MB |
|---|---|---|---|---|---|---|
| lib.exe's | 25.8/21.0, 24.9/19.4, 18.6/14.5 | 1,774 (0), 1,789, 800.6 | 3,542, 1,008.4 | 62.7/71.1, 45.3/58.7, 46.5/55.3 | 2,751 (0), 2,766, 1,682.1 | 5,498, 2,235.0 |
| no budget | 17.4/19.0, 21.3/17.0, 18.9/14.9 | 13,928 (12,098), 13,939, 847.8 | 27,894, 1,011.3 | 45.1/51.9, 42.0/51.9, 61.8/94.5 | 28,911 (26,098), 28,918, 1,784.0 | 57,856, 2,334.7 |
| `100%` | 20.6/21.1, 17.7/18.3, 20.4/16.4 | 3,663 (1,837), 3,678, 806.2 | 7,372, 927.5 | 42.4/50.5, 48.8/50.7, 46.6/46.4 | 5,539 (2,734), 5,554, 1,689.5 | 11,128, 2,144.9 |
| **`auto`** | 15.3, 16.9, 18.3 | 2,179 (356), 2,194, 800.9 | 4,401, 916.3 | 47.3, 48.7, 48.5 | 3,526 (724), 3,541, 1,682.2 | 7,099, 2,129.3 |

With `auto`, clang.pdb is lib.exe's size (1,682.2 MB against 1,682.1;
without a budget 1,784.0) and lld.pdb within 0.3 MB; the incremental PDBs
are smaller than lib.exe's (fewer translation units' type definitions), and
clang.exe's incremental PDB has 7,099 streams where the unbudgeted fold's
had 57,856 (LNK1140's limit is 65,535). The images are the same size to
within 3 KB. `compare-images` of llvm-nm, llvm-objdump, and lld.exe linked
against `auto`'s libraries and against lib.exe's, with link.exe and
lld-link, finds exactly the categories the unbudgeted fold finds: the
linker's own records, and with link.exe the UDT source-line picks (lld) and
the `.res` module's records (llvm-nm). (llvm-nm loads 752 modules, 77 of
them synthesized, against lib.exe's 651; llvm-objdump 783 and 77, against
681.)

## Phase 3 results

`--precomp=library` (`/TURBOLIB:precomp=library`, or in
`TURBOLIB_OPTIONS`) writes one precompiled-types member for each machine
whose members share records (`turbonop_fold::coff::rewrite::precomp`), with or
without `--fold`. As [Shared types](#shared-types-phase-3) says, with
these choices and findings:

- **The shared set.** A record is shared when at least 2 members hold it
  (`Precomp::Library { min }`; the command line has no option for `min`
  yet). Never shared: `LF_FUNC_ID`, `LF_MFUNC_ID`, `LF_BUILDINFO`, and in
  each member the records only its `LF_BUILDINFO` reaches (its command
  line, directory, and source: that member keeps its own copy, even of a
  record others share). The set is closed under references: a record
  naming one that can't be shared isn't (none is known to; a test makes
  one). Records are hashed structurally with the member's machine, so a
  library of two machines gets two members.
- **Order and names.** The records are ordered by depth (each names only
  earlier ones), then by hash: the same for any thread count. The
  signature is the low 32 bits of a hash of the records (never 0); the
  member is `turbolib-types-<64-bit hash>.obj`, its symbol
  `__@@_PchSym_turbolib_<128-bit hash>`, and its `S_OBJNAME`
  `turbolib:<member name>` with the signature (real `/Yc` objects have 0
  there; lld-link finds a PCH by its `S_OBJNAME` signature or else by the
  file name in `LF_PRECOMP`, which is the member's name, so both lead to
  it). The same records always give the same names, so two libraries that
  share the same records name one PCH, and either copy serves.
- **The symbol is absolute**, not a 4-byte `.bss` as `/Yc` objects and
  phase 0's spike had: both linkers accept it (the fixtures' links, and
  the corpus's below), and the image gets no data from it.
- **A member is rewritten only if that makes it smaller**: one sharing a
  few small records would grow by its `LF_PRECOMP` and the symbol (2 of
  the fixtures' 6 /O2 objects; 86 of 2,536 candidates on `build-z7`, 83
  of 3,632 on `build-z7-nopch`). Members whose `.debug$S` can't be read
  through (a kind with no known layout, an index out of range) keep their
  types, and are reported (none on the corpora).
- **PCH users (3.4).** A user whose PCH object is in the library is
  absorbed, named or not: its indices into the PCH hash as the PCH
  object's records, and the records of the PCH it reaches (from its own
  records and its `.debug$S`, transitively) count as its own, kept or
  shared. **The PCH object itself stays as it is**, a deviation from the
  plan's step 5: LLVM's libraries reuse each other's PCH objects, so a
  user in another library may name it, and it can't name a PCH itself.
  Its users keep their `/INCLUDE` of its symbol, so it is still loaded as
  before. A user whose PCH object isn't in the library keeps its types:
  it can name only one `LF_PRECOMP` (unless `pch=` gives turbolib that
  PCH object: [3.6](#phase-36-results-pch-objects-outside-the-library-pch)). (A PCH that names another PCH
  would let those users share too; lld-link reads a `.debug$P` as plain
  records, judging by its source (`InputFiles.cpp`), so it would likely
  not work there. Not tried.)
- **What else changes in a member**: its `.debug$H` (lld's precomputed
  type hashes, stale now) goes; its `.chks64` keeps the checksums of the
  sections that stay as they were, with 0 (as cl gives `.bss`) for the
  others. (Before, `.chks64` went from every changed member: link.exe
  takes its PDB's contribution CRCs from it, and without it
  `compare-images` labeled every contribution of a changed member
  differently, 28,064 failures for `llvm-nm` under `/OPT:REF`.)
- **Synthesized members (2.4)** name the same PCH, and their records that
  are shared are the PCH's; absorbed users' units go to the same
  synthesized members as everyone's (their key is the library's PCH now).
- **Compacting again** changes nothing: a precompiled-types member of
  turbolib's in the input counts every record for each of its users, so
  the same set is made, the same bytes, and it is kept rather than
  written twice.
- `turbolib verify` takes the PCH symbol as an anchor (defined by an added
  member, referred to by members), and an original member's `/INCLUDE`
  as a name it refers to (a synthesized member holding a PCH user's units
  refers to its PCH object's symbol). `compare-images` expects the PCH
  symbols' publics, and types and ids only in the second PDB when it has
  turbolib's PCH modules.

**On the corpus** (`relib.py`, the build's own archiver commands, all 250
libraries; sizes in GiB):

| | `build-z7` | `build-z7-nopch` |
|---|---|---|
| The build's libraries | 13.68 | 21.77 |
| `--fold=identical` | 12.17 (1.51 saved, 11.0%) | 20.28 (1.49, 6.8%) |
| `--precomp=library` | 12.61 (1.07, 7.8%) | 11.57 (10.20, 46.8%) |
| both | 11.08 (2.61, 19.0%) | 9.98 (11.79, 54.1%) |
| The analyzer's projection, types | 3.1 (22.7%) | 10.2 (47.1%) |
| The analyzer's projection, the conservative default | 5.8 (42.5%) | 13.0 (59.7%) |
| Precompiled-types members | 96, 200 MiB | 169, 815 MiB (projected: 816) |
| Members sharing, of those that could | 2,450 of 2,536 (2,490 absorbed PCH users) | 3,549 of 3,632 |
| Their `.debug$T` | 1,701 MiB to 404 MiB | 12,074 MiB to 814 MiB |

Kept `.chks64` sections take 0.07 to 0.14 GiB of that (without them,
shared types alone saved 1.16 and 10.35 GiB). `build-z7-nopch` saves
about what the analyzer projected. `build-z7` saves 1.07 GiB of the
projected 3.1: the analyzer counts every PCH user's own
records as shareable, but about 1,100 of its 3,604 users name a PCH
object in another library, and keep their types (see above).

**Links** (`relink.py`'s matrix for `llvm-nm` and `llvm-readobj`: link.exe
and lld-link, `/OPT:REF` and `NOREF`, `/DEBUG:FULL` and lld's `GHASH`;
12 links each):

- `--precomp=library` alone: `compare-images` finds all 8 lld-link links
  equivalent on each corpus. lld-link's PDBs hold every record of the
  PCHs it loads, so they have more: on `build-z7-nopch`, for `llvm-nm`,
  14,064 types and 699 ids (`LF_UDT_SRC_LINE`), for `llvm-readobj`, 4,901
  and 263, and none is missing (expected; this is the trade-off the plan
  measured). link.exe's PDBs have no more records (measured; phase 0's
  spike had all of a `/Yc` object's records arrive). The 4 link.exe links
  fail on 4 to 49 records, all picks among same-named records: an `S_UDT`
  or `S_CONSTANT` naming the other of two definitions of one name (each
  translation unit's `std::vector` instantiation, for one; both in both
  PDBs), or another `LF_UDT_SRC_LINE` (`cl::opt<std::string>` at
  `CommandLine.cpp(79)` or at `CommandLine.h(1573)`). Two link.exe links
  of the build's own libraries differ in the same categories (4 to 49
  records: a control run of `relink.py`).
- `pdbcompare.py`: the same procedures (147,113 in `llvm-nm`, 144,608 in
  `llvm-readobj`), with the same signatures, locals, inline sites, and
  lines, in every configuration checked; on `build-z7`, link.exe's records
  outside procedures differ in the same picks (3 and 9, 38 and 21).
- With folding too: `pdbcompare.py` finds exactly the procedure
  differences folding alone has (4,577, 2,092, and 57 on
  `build-z7-nopch`; 3,294, 2,015, and 35 on `build-z7`: which copy's lines
  a link keeps), and `compare-images` the categories folding alone has,
  with slightly fewer failures in each of the 24 links (for `llvm-nm` on
  `build-z7-nopch`: 15,577 against 16,057 with link.exe `/OPT:REF`,
  44,438 against 44,922 with lld-link `/OPT:REF`), and without folding's
  own types only in the second PDB (425 for `llvm-nm`, lld-link).
- Keeping `.chks64` helps folding alone too: link.exe `/OPT:REF` links of
  `llvm-nm` against folded libraries had 40,623 failures (`build-z7-nopch`)
  and 34,477 (`build-z7`) with it dropped, and 16,057 and 9,065 with it
  kept; the rest are folding's known differences (see 2.6).
- The programs print what the originals print: `llvm-nm` and
  `llvm-readobj --all` on 16 inputs (`testdata/coff`'s objects and
  libraries, `LLVMDemangle`'s objects, `LLVMDemangle.lib`,
  `LLVMBinaryFormat.lib`), 192 runs for each of shared types alone and
  with folding, on each corpus: none different.
- `turbolib verify` passes all 169 and 190 libraries folded with shared
  types (`build-z7-nopch`, `build-z7`).
- The fixtures (`tools/turbolib/debug/check.py --options=...`): with
  shared types, and with folding too, both programs print the same and
  their PDBs have the same procedures and other records, with both
  linkers.

**Determinism**: `clangCodeGen.lib` (`build-z7-nopch`, `/Brepro`) is the
same bytes on 8 threads and on 1, and from two builds of the engine.

**Speed** (`timelib.py`, the 20 largest libraries, best of 2, warm cache,
8 threads):

| | `build-z7` (7.26 GiB) | `build-z7-nopch` (13.17 GiB) |
|---|---|---|
| `lib.exe` 14.52 | 11.02 s, 1.00× | 17.59 s, 1.00× |
| `--fold=identical` | 11.03 s, 1.00× | 14.34 s, 0.82× |
| `--fold=identical --precomp=library` | 11.73 s, 1.06× | 16.18 s, 0.92× |
| `--precomp=library` | 10.71 s, 0.97× | 15.61 s, 0.89× |

Finding the shared types (hashing every record, counting, ordering, and
writing the PCH) takes about 0.35 s of `clangCodeGen.lib`'s 1.6 s
(`build-z7-nopch`, 1.5 GiB, 1 GiB of it `.debug$T`), and runs while the
definers are found; writing the output takes less, as it is smaller.

**After merging with phase 2's synthesized-members-last order** (`build-z7`,
`--fold=identical --precomp=library`, 190 libraries changed): in all six
configurations, `llvm-nm`'s and `llvm-readobj`'s `.text` and `.pdata` are
the originals' to the byte in size; the programs print what the originals
print in 324 of 324 runs; link.exe under `/OPT:REF` has 8,950 and 8,315
failures (against 34,490 and 30,484 with folding alone before `.chks64`
was kept), and the C++ initializers' order still differs with link.exe
(the open item in TODO.md).

### Phase 3.5 results: `clustered`

**The cost first** (`tools/turbolib/corpus/linkcost.py`: each program
linked as its build statement links it, `/DEBUG:FULL /OPT:REF`, best of
3, against the build's libraries, `--precomp=library`'s, and
`clustered`'s). The plan's trade-off holds for lld-link only: its PDBs
hold every record of each PCH a link loads. link.exe's PDBs have exactly
the TPI records they have without shared types (in all 20 link.exe links
measured), so it merges only what is used. Shared types make both
linkers faster and smaller even so: for `llvm-nm` on `build-z7-nopch`,
link.exe takes 3.87 s and 2,392 MiB at its peak without them, 3.63 s and
1,812 MiB with `library`; lld-link 3.65 s and 1,497 MiB, then 2.80 s and
1,242 MiB. The unused records lld-link merges (TPI records beyond
`none`'s, `build-z7-nopch` / `build-z7`):

| Program (lld-link) | Members loaded | `library` | `clustered` |
|---|---|---|---|
| `llvm-nm` | 645, of 47 libraries | +14,064 / +14,022 | +7,453 / +3,906 |
| `llvm-readobj` | 496, of 30 | +4,901 / +4,892 | +2,484 / +2,345 |
| `mlir-src-sharder` (58 of `LLVMSupport`'s 184, 1 of `MLIRSupport`'s 8) | 147, of 14 | +11,480 / +8,781 | +3,561 / +1,575 |
| `llvm-min-tblgen` | 162, of 14 | +9,508 / +8,294 | +3,324 / +1,451 |
| `llvm-tblgen` | 168, of 15 | +8,425 / +7,216 | +2,503 / +1,921 |

`library` gives 2 to 17% more TPI records (PDBs 0.4 to 4.7% larger);
`clustered` removes 47 to 83% of them. Link times and peak memory stay
`library`'s within the noise (lld-link's peak 0 to 4% lower, link.exe's
up to 2% higher; a link's time varies by up to 0.3 s between rounds).

**How it works** (`turbonop_fold::coff::rewrite::precomp::cluster`):

- **What links load**, the only signal turbolib has: a member's
  *closure* is the members that define (as the archive index's first
  definer) the names it refers to and doesn't define, transitively.
  Closures vary widely: in `clangSema`, `clangCodeGen`, and
  `LLVMCodeGen` most members reach nearly all (median 85 of 88, 103 of
  105, 209 of 236); in `clangStaticAnalyzerCheckers` almost none (median
  1 of 140); `LLVMSupport` has a core (median 54 of 184; nothing refers
  to 85 of its members). Each sharing member is taken as one link that
  loads its closure (a *seed*).
- **Classes**: records held by the same members behave alike under any
  grouping, so they are counted once per set of holders (4,041 classes
  for `clangSema`'s 292,678 shared records). Under a grouping, a class is
  in a group's PCH when at least `min` (2) of its holders are in the
  group, and otherwise in each of them.
- **The score**: `seeds × S + w × C`. `S` is the library's bytes of those
  records; `C` is what the seeds' links read of them (each group's PCH
  once for each seed whose closure touches the group, each kept copy once
  for each seed whose closure holds its member). So: the library's bytes
  plus `w` times what an average one-member link reads. `w` is 16. On
  the 27 libraries those five programs use (`build-z7-nopch`), `w` = 1
  removed 0 to 4% of lld-link's extra records, 4 removed 21 to 40%, 16
  removed 64 to 79%, 64 removed 65 to 85%, and 256 removed 76 to 92%.
  The libraries grow with `w`: 0.2%, 0.9%, 2.3%, 3.1%, and 3.8% over
  `library`'s.
- **The search**, per machine: it tries each number of groups
  (`clustered`: 1, 2, 4, 8, 16; `clustered=n`: the powers of two below
  *n*, and *n*). Heads are chosen by their loaders (first the most loaded
  member, then each time the member least like any head), and each
  member joins the head most like it. Then each member in turn moves to
  the group, or out of all of them, that lowers the score most (the change
  computed exactly and incrementally; a test checks it against
  recomputing), until no move does; then whole groups merge while that
  lowers the score. The lowest score wins. A member out of every group
  keeps its types (as a group of one would). Everything is integers in
  member order: the same bytes on 1 and 8 threads and from two builds
  (`LLVMSupport` and `clangCodeGen` of `build-z7`, `LLVMObject` and
  `clangBasic` of `build-z7-nopch`, with `--fold=identical`).
- **The members**: one PCH member for each group with shared records,
  named by its records' hash, so each has its own signature, name,
  `S_OBJNAME`, and symbol (two groups with the same records share one
  member). Each member names its group's. A synthesized member names the
  PCH that most of its units' members name (the first such group), and
  holds its other records itself. `library`'s output is unchanged, byte
  for byte.

**On the corpus** (all 250 libraries, the build's own commands):

| | `build-z7` | `build-z7-nopch` |
|---|---|---|
| `--precomp=library` | 12.61 GiB, 96 PCH members | 11.57 GiB, 169 |
| `--precomp=clustered` | 12.70 GiB (+0.7%), 271 PCH members in 96 libraries, 53 with more than one | 11.88 GiB (+2.6%), 331 in 169, 75 with more than one |
| `--fold=identical --precomp=clustered` | 11.17 GiB | 10.29 GiB |

The libraries whose members reach nearly all the others keep one group
(`clangSema`, `LLVMCodeGen`), as does `clangStaticAnalyzerCheckers`,
whose checkers share mostly the same headers. `LLVMSupport` gets 5 groups
on `build-z7`.

**Verification:**

- `turbolib verify`, with the PCH pairing check (each PCH member's
  `S_OBJNAME` is the name its users give), passes all 96 and 169
  clustered libraries, and all 190 and 169 with `--fold=identical` too.
- `relink.py`'s matrix for `llvm-nm` and `llvm-readobj`: all 16 lld-link
  links are equivalent (`compare-images`) on both corpora. The 8 link.exe
  links fail on picks among same-named `S_UDT` and `S_CONSTANT` records
  and on modules' own records, phase 3's categories and those of two
  links of the same inputs: 150, 66, 9, and 1 failures on
  `build-z7-nopch`, and 46, 20, 21, and 28 on `build-z7` (with `library`,
  measured the same day: 4, 4, 11, 9 and 75, 17, 40, 45).
  `pdbcompare.py` finds the same procedures in every link checked
  (147,113 for `llvm-nm`); the records outside procedures differ for
  link.exe by 1 to 66 (the picks), and are the same for lld-link.
- With `--fold=identical` too, on `build-z7-nopch`: lld-link's failures
  are exactly those of `--fold=identical --precomp=library` in all 8
  links (folding's own, 35,601 to 141,713), and link.exe's are within 14
  of them (4,004 against 4,018 for `llvm-nm` under `/OPT:REF`).
- The programs print what the originals print: `llvm-nm` and
  `llvm-readobj --all` on 27 inputs (`testdata/coff`'s objects,
  libraries, and `model` objects; `LLVMDemangle`'s objects and library;
  `LLVMBinaryFormat.lib`; `llvm-nm.exe`), 324 runs for each of `clustered`
  and `--fold=identical --precomp=clustered` on each corpus: none
  different.
- Unit tests: the incremental score against recomputing (200 random
  cases); the model's figures for one group and for none; separate parts
  split and parts loaded together kept; and the fixtures with clustered
  types (every member reads the same through its group's PCH, the
  signatures are distinct, and a heavy weight splits them).

**Speed** (`timelib.py`, the 20 largest libraries, best of 2):
`clustered` takes 0.99× `lib.exe`'s time on both corpora, against
`library`'s 0.89×. The grouping costs about 0.1 to 0.25 s a library, most
of it finding the first definers and closures again, beside the
definers the engine already finds. With folding, the same day:
`--fold=identical` 2.47× (`build-z7`) and 1.69× (`build-z7-nopch`),
`--fold=identical --precomp=library` 2.60× and 1.95×, and
`--fold=identical --precomp=clustered` 2.77× and 2.10×. Folding alone is
slower than phase 5 measured, mostly in `clangSema` (10.0 s against
`lib.exe`'s 2.1 s); that isn't from shared types.

**Not done:** compacting a clustered library again keeps its PCH
members' records as each user's (as for `library`), but may group them
differently, so getting the same bytes again isn't promised. The weight
and the numbers tried have no option. The seeds are single members, not
real links: a link that loads many members of a library touches more
groups than the model's average.

### Phase 3.6 results: PCH objects outside the library (`pch=`)

A build that precompiles headers may archive its PCH objects (the `/Yc`
objects) apart from the libraries whose `/Yu` objects use them: one large
project archives all ten of its PCH objects into one library. Then, under
`--precomp=library`, no user is absorbed (3.4 absorbs a user only when its
PCH object is in the library); and a user built with `/Yl-` (which doesn't
name its PCH's symbol) can't fold its units with debug information at all
(`Unfoldable::PrecompMissing`). `pch=<path>` (repeatable; an object, or an
archive whose members are searched) names those PCH objects
(`turbonop_fold::coff::rewrite::external`):

- **Matching.** A user takes a PCH object outside the library as 3.4
  takes one in it (`debug::find_pchs`): its `LF_PRECOMP`'s signature is
  the object's `LF_ENDPRECOMP`'s, its count ends where the object's
  records do, and (outside the library) its machine is the object's. A
  signature that two different PCH objects have, among the files or one
  of them and one in the library, is no one's. A PCH object the library
  holds (the same records) is used from the library.
- **Reading only what is needed.** The signatures the library's users
  name are gathered first. The files are mapped; each object (each
  archive member) is looked at only as far as its section headers and its
  `.debug$P`'s record lengths up to `LF_ENDPRECOMP`, on every core; only
  an object whose signature a user names is read whole, and only one a
  user takes stays (as a member after the library's, whose types alone
  count: no units, no definitions, never written).
- **Order and repeats.** The objects kept are ordered by signature (then
  records, then path and member name), so the files' order, a file given
  twice, or an object in two files changes nothing; an object no user
  takes changes no byte (the tests: every order and repeat of the
  fixtures' files gives the same members, and files no user's PCH is in
  give the library without `pch=`).
- **Weighing.** Before anything is written, each PCH object a user takes
  is weighed (`external::choose`), and used only if it saves at least
  `--min-saving` bytes of the library, net, and at least 1 (`--min-saving`
  is the one threshold the user already sets for what folding is worth;
  4096, a PDB block, by default). Under `--precomp`, the shared types are
  planned without any outside PCH object, and with each alone; each
  plan's types are what it leaves the library before anything is written
  (`precomp::Plan::types_size`: the precompiled-types members' bytes,
  archive headers, names, and index entries, and every member's
  `.debug$T` as `Plan::edit` would leave it, with the symbol it would
  refer to). The *cost* is what the precompiled-types members grow by
  (the PCH's records that become shared); the *saving* is the rest of the
  difference (the users' and the other members' records shared), plus
  folding's gain from the PCH's `/Yl-` users. Without `--precomp`, only
  `/Yl-` users change: their units fold, their synthesized members holding
  copies of the PCH records they reach (2.4's in-library path); the cost
  is the bytes of the PCH records their `.debug$S` reach, with what those
  name (what one synthesized member holding all their units would copy).
  Folding's gain is an estimate and an upper bound: for each group of
  identical units, the copies the PCH's users add to those that could
  fold without it, times the unit's size (synthesized members are then
  still made only if each saves `--min-saving`, and `--max-members`
  chooses among them). A PCH object that doesn't pay leaves its users as
  they are without `pch=`; the library-wide size guard applies on top.
  Each PCH object is weighed alone against none, so what users of two
  PCHs would share with each other isn't counted for either (the
  estimate errs low there).
- **Using one.** As one in the library (3.4, 2.4): under `--precomp` its
  users are absorbed (their indices into it hash as its records, which
  count as theirs, kept or shared); without, its `/Yl-` users resolve to
  it and their units' types are copied from it. A user that names the
  PCH's symbol keeps its `/INCLUDE`, so its links still load the PCH
  object, as before.
- **The report** (`stats`), a line for each PCH object a user names: its
  signature, file and member, users (naming it, and `/Yl-`), its records'
  bytes, cost, saving (and folding's part), net, and whether it was used
  and why not (`external::Decision`: absorbed, copied, unprofitable, not
  needed, in the library, ambiguous, no user's count matching).
- **The self-check** (`verify=full`) now reads each member whose type
  records changed through them (`turbonop_verify::coff::library::types`):
  every `.debug$S` the rewritten member keeps must be one the original
  had, in a canonical form (its bytes with every index blanked, and each
  index's record as a structural hash through whatever PCH object it
  names). The original's PCH object is found among the library's members
  and the `pch=` files (`verify_with`; `turbolib verify --pch=`); one not
  found is reported unchecked. This covers every sharing member, not only
  absorbed users. `verify=links` reads no debug information, and sharing
  changes no reference (a named user keeps its PCH's `/INCLUDE`), so it
  needs nothing more.
- **Syntax.** The path is the rest of the option as given (its case,
  colons, commas, `=`), in every spelling: `/TURBOLIB:pch=C:\...`,
  `--pch=` in the `ar`, `llvm-ar`, `ranlib`, and `libtool` personalities
  (taken and ignored: CodeView's, as `precomp` is) and in
  `TURBOLIB_OPTIONS` (whose words may now be double-quoted, for spaces),
  and in response files with their own quoting. Relative paths are from
  the current directory. A file that can't be read is a warning (an
  error under `strict`). For Buck2, the PCH library has to be an artifact
  in the archive action's arguments (Buck2 tracks those, not the
  environment): the guide says so.

**Tests.** `external_tests.rs` (cl-built fixtures, `tools/turbolib/debug/
external-pch.cmd`: PCH A with three named users that share `heavy.h`'s
records, PCH B with two `/Yl-` users, PCH C, a large type graph whose two
users share nothing, and `xpch.lib` of the three and 2.4's `msvc-pch.obj`):
an outside object absorbed, every member reading the same through the
shared types, and never written; an archive searched (4 objects looked
at, 2 read); `/Yl-` users folding with copies; named users without
`--precomp` unchanged; PCH C unprofitable and PCH A once `--min-saving`
exceeds its net; a signature no user names; a count that doesn't match;
two PCHs with one signature (outside, and outside and in); the output
the same in every order and repeat of the files, and files of no use
changing nothing. `verify`'s `types_tests.rs`: users of outside and
in-library PCH objects read the same; without the files, unchecked; a
changed shared record fails. The app's tests: the option's spellings
(`/TURBOLIB:`, a response file, `TURBOLIB_OPTIONS`, a relative path, a
path with a colon, a comma, and spaces, `llvm-lib`), a file that can't be
read, and every `ar` and `ranlib` personality and `libtool` taking it.

**Links of the fixtures** (`xmain.obj` and the seven users, lib.exe's
library against `compact pch=xpch.lib`'s and against it with every set
folded, `max-members=none min-saving=0`; link.exe 14.52 and lld-link,
`/DEBUG:FULL`, each in one directory with one command line): `compare-images`
finds all six equivalent (and the control, lib.exe's library linked
twice), with the same 10,704 TPI and 4,460 IPI records (link.exe) and
12,964 and 5,727 (lld-link), the same 3,445 and 3,464 procedures, and
publics, globals, and lines. hexcavator's view of the PDBs is the same:
`types -n 0` (every structure's layout and padding), `about use_xb1` (an
absorbed `/Yl-` user's function), and `pdb -find` of `heavy::Layer<24>`
and `ConfigB` (members, offsets, and methods) are the same text but the
type indices.

**On LLVM** (the Threadripper's Debug `/Z7` PCH build, `tlproof2\build-base`,
whose 8 PCH objects, `cmake_pch.cxx.obj` but the NATIVE subbuild's, were
archived into one library, `pchs.lib`, 142 MB, as a build that keeps them
apart has them; each of its 273 libraries archived again by its own
archiver command, `tools/turbolib/corpus/pchlib.py`, 8 at a time with 2
threads each; 2026-11-30):

| Libraries | Bytes | Against `lib.exe` |
|---|---|---|
| The build's (`lib.exe`) | 14.332 GiB | |
| `compact` | 12.110 GiB | 15.5% smaller |
| `compact pch=pchs.lib` | 10.211 GiB | 28.8% smaller (15.7% smaller than `compact`) |

Each archived in under a minute for all 273 (57 s and 63 s wall); every
library passed the self-check (no warning, no fallback). The largest:
`clangSema.lib` 1,058 MB, 858 MB with `compact`, 544 MB with `pch=` too
(its 88 members all users of `clangAST`'s PCH: 347 MiB of `.debug$T` to
35 MiB); `clangStaticAnalyzerCheckers.lib` 680, 588, 291 MB;
`MLIRCIRTransforms.lib` 294, 288, 99 MB. Its time grows with the
weighing and the larger shared set: `clangSema.lib`, 2 threads, 25.8 s to
28.3 s, of which the self-check 7.1 s to 8.0 s (the types check reading
its 88 members, about 1.9 s).

Per PCH object (`pchlib.py report`, summed over the libraries whose users
name it): of 265 libraries naming one, 132 hold it themselves (in-library,
3.4); 67 used an outside one and 66 found one unprofitable.

| PCH (its target) | Libraries naming it | Used in | Users | Its records | Cost | Saving | Net, where used |
|---|---|---|---|---|---|---|---|
| `clangAST` | 34 | 28 | 577 | 16.6 MB | 117.5 MB | 1,222.7 MB | 1,105.3 MB |
| `LLVMSupport` | 85 | 15 | 336 | 1.8 MB | 39.7 MB | 496.2 MB | 456.6 MB |
| `MLIRIR` | 60 | 17 | 169 | 4.3 MB | 62.2 MB | 380.0 MB | 318.1 MB |
| `MLIRLLVMDialect` | 14 | 4 | 48 | 21.5 MB | 25.5 MB | 130.2 MB | 105.1 MB |
| `LLVMCodeGen` | 23 | 1 | 13 | 12.4 MB | 5.2 MB | 37.9 MB | 32.7 MB |
| `LLVMCore` | 47 | 2 | 5 | 6.8 MB | 11.9 MB | 24.1 MB | 12.3 MB |

(Cost and saving are summed over every library whose users name it, used
or not; the unprofitable ones together would have lost 0.9 MB. LLVM's
users all name their PCH: none is `/Yl-`, so folding's estimate is 0
throughout. `clangCIR`'s and `clangCodeGen`'s PCH objects have no users
outside their own libraries.)

**Determinism on LLVM**: `clangSema`, `clangFrontend`, `MLIRAnalysis`,
and `LLVMTableGenBasic` (each using an outside PCH object) archived again
with the 8 PCH objects given one by one in reverse order and `pchs.lib`
twice, on 8 threads, and with `pchs.lib` once on 1 thread: the same bytes
as the run above in all 8 (but the members' dates: LLVM's archiver
command has no `/Brepro`).

**Links** (`pchlib.py link`: `clang.exe` and `lld.exe` linked as the build
links them, link.exe 14.52 `/DEBUG:FULL /INCREMENTAL:NO`, in one
directory with one command line, `lib` a junction to each set of
libraries): `compare-images` against the build's libraries finds, for
both programs, the same 5,163,188 TPI and 1,796,923 IPI records (2,640,229
and 820,887 for `lld.exe`), the same 1,452,523 procedures and 1,148,803
publics, and two failures: one module's own records (the `.res`
module's, whose `S_COMPILE3` or temporary `S_OBJNAME` differs in every
link: the control, the build's libraries linked twice, fails the same
way) and one `S_UDT` source line (`<lambda_9>`, a pick among same-named
records), which `compact` without `pch=` has too. The expected
categories are folding's (records of discarded copies, another
translation unit's copy kept) and the same counts as `compact`'s. With
`pch=`, `clang.exe`'s link took 87 s and peaked at 7.6 GiB of commit, against
98 s and 10.0 GiB with the build's libraries and 103 s and 8.7 GiB with
`compact` (one run each, beside other work).

## Phase 4 results

`--fold=select-any` with `--pick`, `--locals=copy` and `merge`, and
`--report odr` (`/TURBOLIB:fold=select-any`, `pick=largest`,
`locals=copy`, `report=odr`, or in `TURBOLIB_OPTIONS`), in
`turbonop_fold::coff::rewrite` and `rewrite::locals`; what each folds, refuses,
and gives up is in [Conservativeness](#conservativeness). The defaults
are unchanged (`identical`, `locals=keep`; and the `lib` personality's
default is `--fold=none`, permanently: see [Settings](#settings-compact-and-the-defaults)). Choices and deviations from the plan:

- **Copies of one name** under select-any are units with the same
  external names, selection, and environment key. Copies with internal
  linkage are never select-any's (their names mean nothing across
  objects); they fold only when identical.
- **`SAME_SIZE` and `EXACT_MATCH`** compare the COMDAT section's size (and
  checksum); when copies disagree, the identical ones among them still fold
  (rather than "both copies stay"), and the name and its copies are listed
  by `--stats`. Neither MSVC nor clang-cl was seen writing these
  selections (nor `LARGEST`); they are tested on objects made in the
  tests.
- **Under `--pull=preserve`**, select-any's extra conditions (every
  definition of the names a copy of the same kind; all copies referring to
  the same names) keep which members a link loads the same, as shown
  statically by `verify`, and in the links below (no module of an
  original member only in one of the two PDBs, in any of the 84 links):
  what changes is which copy's code a link gets.
- **`--locals=copy` copies, never shares.** A local COMDAT that code which
  stays reaches stays, and the synthesized member gets its own copy; one
  that only moved units reach leaves its member ("absorbed"). The plan's
  "folding a COMDAT whose own symbol is local is `--locals=copy`" is only
  this: such a COMDAT never folds by itself (giving it an external name
  would let members share it: TODO.md).
- **The ODR report** compares code as `--locals=copy` does (locals by
  content), so the `$SG` string each translation unit names doesn't make a
  finding; and it says when a finding's definitions only come from members
  of different environments.
- `turbolib verify` takes `--fold=select-any` and `--locals=copy|merge`,
  and, under `preserve` in every mode, checks what a synthesized member
  refers to (see [the tools](#the-tools-verify-and-compare-images-26)).
  That check found a gap older than phase 4: a synthesized member holding a
  PCH user's copy of a unit that non-users gave up too names the PCH
  object's symbol, so a link loading such a member alone now loads the PCH
  object (2 libraries of `build-z7`: LLVMAnalysis and clangCIR; none of
  `build-z7-nopch`). Reported as expected, and in TODO.md.

**The fixtures** (`tools/turbolib/loose`, built by its `build.cmd` into
`testdata/coff/loose`: cl `/Od /Gy`, `/Od`, `/O2 /Gy`, clang-cl `/Od /Gy`;
three objects whose inline functions reach `static inline` and
anonymous-namespace functions, a constant table, a writable counter, and
differ between objects in `variant()`, `selected`, and `refers()`):
`check.py` links `main.cpp` against lib.exe's library and the folded one
in six combinations of the modes, with link.exe and lld-link under
`/OPT:REF` and `NOREF`: 96 pairs of programs, all printing the same (with
select-any, each copy-choice value one some choice of copies gives), and
`verify` passes all 24 libraries in their modes. Without `/Gy`, and with
clang-cl, `static` functions are code outside COMDATs, so what calls them
stays (as measured: only `lookup()`, which reaches the table, moves).

**On the corpus** (`relib.py`, the build's own archiver commands; saved,
of all 250 libraries):

| Mode | `build-z7` (13.68 GiB) | `build-z7-nopch` (21.77 GiB) |
|---|---|---|
| `--fold=identical` | 1.511 GiB (11.0%) | 1.487 GiB (6.8%) |
| `--fold=select-any` | 1.527 GiB (11.2%) | 1.505 GiB (6.9%) |
| `--fold=identical --locals=copy` | 1.516 GiB (11.1%) | 1.491 GiB (6.8%) |
| `--fold=select-any --locals=merge` | 1.532 GiB (11.2%) | |
| the same, `--pull=relaxed` | 1.838 GiB (13.4%) | |
| the same, `--precomp=library` (preserve) | | 11.813 GiB (54.3%; phase 3's `identical` with types: 11.79) |

So phase 4's modes save little more on LLVM: 21 MiB of `build-z7` (0.15%)
under `preserve`, about what the analyzer projected (Phase 0: 20.7% for
`identical`, 20.9% for `select-any, locals=copy`, 0.2 points apart), and
0.33 GiB with `--pull=relaxed` as well (`relaxed` alone wasn't measured
here). Why so little: copies with other code are rare (on `build-z7`,
with `--locals=copy` too, 2,334 groups
folded whose copies differ, summed over libraries; 65 copies left for
referring to other names; no `SAME_SIZE` or `EXACT_MATCH`), and LLVM's
Debug build has no `/Gy`, so its `static` functions are code outside
COMDATs, which isn't copied: `--locals=copy` copied 3,252 pieces (string
literals, constant tables) and no local unit. `--report odr` lists 2,786
names over `build-z7`'s libraries (summed; 2,758 with two definitions in
one environment). Every folded library passes `turbolib verify` in its
mode: 1,605 libraries over the nine runs.

**Links** (`relink.py`'s matrix for `llvm-nm` and `llvm-readobj`: link.exe
and lld-link, `/OPT:REF` and `NOREF`, `/DEBUG:FULL` and lld's `GHASH`, 12
links each): the programs print what the originals print, with `nm` and
`readobj --all`, on 27 inputs (`LLVMDemangle`'s objects and library,
`LLVMBinaryFormat.lib`, `testdata/coff`'s objects and libraries, and
`llvm-nm.exe`): 324 runs for each of the seven libraries sets relinked
(the four modes on `build-z7`, three on `build-z7-nopch`), none
different. `compare-images` failures, with `identical` as the baseline
(the same binary; the categories are folding's known ones, see 2.6 and
phase 3):

| | link REF | link NOREF | lld REF | lld NOREF |
|---|---|---|---|---|
| `build-z7`, `llvm-nm`: `identical` | 9,155 | 10,886 | 44,150 | 140,853 |
| `select-any` | 9,522 | 11,235 | 44,437 | 141,392 |
| `identical, locals=copy` | 9,526 | 11,306 | 44,593 | 141,379 |
| `select-any, locals=merge` | 9,679 | 11,475 | 44,678 | 141,682 |
| `build-z7`, `llvm-readobj`: `identical` | 8,426 | 8,542 | 35,962 | 105,282 |
| `select-any, locals=merge` | 8,941 | 9,029 | 36,409 | 105,982 |
| `build-z7-nopch`, `llvm-nm`: `identical` | 16,057 | 29,374 | 44,922 | 141,964 |
| `select-any` | 16,506 | 29,927 | 45,292 | 142,552 |
| `select-any, locals=merge, precomp=library` | 16,249 | 29,710 | 45,008 | 142,393 |

(GHASH gives lld's FULL numbers in every run.) The extra failures are
what the modes change: functions whose bytes differ (another copy kept),
operands naming another copy, the copied locals as contributions of
synthesized members. `.text` and `.pdata` keep `identical`'s sizes but in
`llvm-nm` under `/OPT:REF` with `select-any, locals=merge`: 4,320 bytes
and two unwind entries less, the two `getSectionContentsAsArray<Elf_Sym>`
instantiations, which the folded program doesn't have and the original
does; likely ICF folding them now that they name one merged string copy
(not shown).

**Determinism**: `clangCodeGen.lib` (`build-z7-nopch`, `/Brepro`) is the
same bytes on 1 thread and on 8, and from two processes, with
`select-any, locals=merge, precomp=library`, `identical, locals=copy`, and
`select-any, pick=largest, pull=relaxed`.

**Speed** (`timelib.py`, the 20 largest libraries, best of 2, warm cache,
8 threads):

| | `build-z7` (7.26 GiB) | `build-z7-nopch` (13.17 GiB) |
|---|---|---|
| `lib.exe` 14.52 | 11.00 s, 1.00× | 17.57 s, 1.00× |
| `--fold=identical` | 11.37 s, 1.03× | 14.92 s, 0.85× |
| `--fold=select-any` | 11.60 s, 1.05× | 15.19 s, 0.86× |
| `--fold=identical --locals=copy` | 11.76 s, 1.07× | 15.37 s, 0.87× |
| `--fold=select-any --locals=merge` | 11.90 s, 1.08× | 15.50 s, 0.88× |
| `--fold=identical --report=odr` | 12.10 s, 1.10× | 15.78 s, 0.90× |

Finding what units reach costs about 15% of reading (`clangSema.lib` of
`build-z7-nopch`: 0.39 s against 0.34 s); a first version that read every
relocation again and searched every symbol for each piece took 1.34 s.

## Phase 6 results

### The ELF corpus

`tools/turbolib/elf-corpus` builds it in WSL (Ubuntu 26.04: gcc 15.2,
clang 21.1, GNU binutils 2.46, mold, lld 21): `setup.sh` fetches cmake,
ninja, and llvm-project at `c74b358f44c3` without root; `configure.sh
gcc|clang|gcc-split|clang-split` configures a Debug (`-g`,
`-ffunction-sections -fdata-sections`) build of LLVM, clang, and lld
(X86 and AArch64) as static libraries; `build.sh` builds it at low
priority. The gcc build archives with GNU `ar qc` and `ranlib` (CMake's
rules); the clang build with the gcc build's `llvm-ar` and `llvm-ranlib`.
Its libraries hold DWARF 5 (7.5 GiB of `.debug_*` and 3.4 GiB of their
relocations in 13.5 GiB, measured on 170 of the libraries); the COMDAT
groups' code is 215 MiB, with 161 MiB of relocations.

### Archives and the `ar` personality (6.1)

turbolib stands in for GNU `ar` and `ranlib` 2.46 and for `llvm-ar` and
`llvm-ranlib` 24: run under one of their names (a link named `ar`, or
`x86_64-linux-gnu-ranlib`, ...), as `turbolib ar ...`, or as a copy or
hard link of the binary named for the tool. Such a copy named `ar` or
`ranlib` is GNU's tool whatever its `argv[0]` (GNU's are separate
programs); one named `llvm-ar` is LLVM's program, which picks `ar`,
`ranlib`, or `lib` by `argv[0]` as `llvm-ar` does. Without turbolib's own
options, every run writes, prints, and returns what the tool it stands in
for does: the archive byte for byte, standard output and standard error,
and the exit status.

**How it was made.** The earlier code for these was removed (its comments
said GPL sources had been read) and written again in a clean room, from
two specifications in `docs/clean-room/`: `ar-format.md` (the bytes, claims
F1 to F65) and `ar-commands.md` (the command lines, C1 to C109). Each claim
cites an experiment of `tools/clean-room/ar/format_experiments.py` or
`command_experiments.py`, which build their own inputs, run the real tools,
and check what they wrote and printed; or the binutils manual; or, for
`llvm-ar`, LLVM 24's sources (`ArchiveWriter.cpp`, `Archive.cpp`,
`llvm-ar.cpp`, `CommandLine.cpp`, at `c74b358f44c3`), which the code that
follows them names in its Provenance sections. No GPL or LGPL source was
read, by the specifications' writers or by the implementation's. What the
specifications left open was measured the same way and added to them
(E28, E29, E-KEY, E-REPLACE-ONCE, E-LIBDEP-PLACE).

**The archives** (`turbonop_archive::unix`). A layout is worked out from
the members' names, header fields, and sizes and the index's symbols,
without their data, so the archive is written straight from the members'
own bytes (mapped inputs, folded members' pieces), as the COFF writer
does. The dialects are peers:

- `gnu`: `name/`, `//` long names, the big-endian `/` index (`/SYM64/`
  past 4 GiB), and thin archives (`!<thin>\n`, every name in `//`, no
  data). Both tools write it; it is also what `ar` and `llvm-ar` write for
  ELF members.
- `bsd` and `darwin` (`llvm-ar` only): `#1/<length>` names padded so the
  data is 8-aligned, the little-endian `__.SYMDEF` (`__.SYMDEF_64`);
  Darwin also pads each member's data to 8 bytes, always writes the index,
  and in deterministic mode dates a name's copies 1, 2, ... (see 7.1).
- `coff`: `llvm-ar`'s dialect for COFF members (and Windows-triple
  bitcode): Microsoft's two linker members, from the COFF writer of 1.2.

`unix::symbols` gives what each tool's index lists for a member, and
whether it is an object to it (an archive of one has an index, empty if
need be): ELF `.symtab` entries by each tool's rule, GCC LTO objects (GNU:
the definitions of their `.gnu.lto_.symtab`, F36a), LLVM bitcode (its
`irsymtab`'s global definitions; GNU's plugin lists none for a Windows
triple), Mach-O nlists (`llvm-ar` only: GNU's build has no Mach-O target),
COFF objects. Since the formats review's step 7 the rules are written over
the object view (`turbonop_object::ObjectView`: `lists` for one symbol,
`object_symbols` for any object, a model being edited too), and a member is
read through `turbonop-object-any` (`AnyObject::parse_any`: any ELF or
Mach-O file, bitcode's symbol table); the archive crate reads no format
itself. `Contents::read` takes an archive apart into what the writer
takes, so `examples/roundtrip_unix.rs` can write it again.

**Where the two tools differ** (each a claim of the specifications), the
ones a build sees most:

| | GNU `ar` 2.46 | `llvm-ar` 24 |
|---|---|---|
| ELF symbols indexed | commons whatever their binding (local ones too), and defined global, weak, and unique symbols of any type | non-local, defined, not section or file symbols, not the machine's mapping symbols |
| an index of objects without symbols | count 0 (4 bytes) | count 0 and three NULs (8 bytes) |
| a long name used twice | in `//` each time (in a thin archive, once for consecutive copies) | once (a thin archive: each time) |
| `/SYM64/` | when an indexed member's header is past 4 GiB; padded to 8 | when the last member's is (or `SYM64_THRESHOLD`); padded to 2 |
| `U` mode's mode field | `st_mode` whole (`100644`) | permission bits (`644`) |
| members carried over, deterministic mode | keep their fields | reset to 0, 0, 0, 644 |
| `s` and `ranlib` on an indexed archive | rewrite the index | leave the file alone |
| the dialect without `--format` | GNU | by the first member: Darwin for Mach-O, COFF for COFF, else GNU |
| reading damage | the whole list first: an error lists nothing, a cut-off header ends it | member by member: an error after those before it |

**The command lines** (`apps/turbolib/src/unix`): each tool's parsing
(GNU's getopt with its permutation and `POSIXLY_CORRECT`, and its keys
read from later arguments until one gives an operation; `llvm-ar`'s
letters and its usage errors with the help on standard output),
response files with each tool's tokenizer and limits (GNU's 1999 files,
LLVM's recursion check and `--rsp-quoting`), every operation and
modifier (`r q d m t p x s`; `a b i N P f o O u c v l L T S D U`, and how
each tool places, matches, and dates members), thin archives (paths from
the archive's directory; a regular archive given to GNU's flattened into
`/<offset>:<header>` members), `__.LIBDEP`, MRI scripts (GNU's: comments,
continuations, list syntax, its syntax errors, the `stXXXXXX` working file,
the `AR >` prompt at a terminal; LLVM's), every message, and the exit
statuses (GNU's 9 for a missing archive and MRI errors). `tv` prints dates
in local time as each tool's C library call does: `TZ` strings and zone
files, and a rule-less string like `EST5EDT` taking `posixrules`'
transitions, its end differing between `localtime` (GNU) and
`localtime_r` without `tzset` (`llvm-ar`, C75).

The texts differ by design. The help (which usage errors print too, where
the tool prints it) is turbolib's own: it names turbolib, describes the
options turbolib takes, and sends bug reports to turbolib's issues. The
version (`--version`, `V`, ranlib's `-v`) is turbolib's banner, such as
`turbolib 0.0.1 (TurboNOP), an archiver compatible with GNU ar`. The GNU
personalities' messages (errors, warnings, MRI scripts') are worded as
`llvm-ar` words them, in its format (`ar: error: ...`, `ar: warning: ...`,
`ar: error: script line N: ...`), or else in turbolib's own words; when and
where they're printed, and the exit statuses, are still GNU's
(docs/clean-room/ar-commands.md, 3.1). None of these reproduces the real
GNU tools' texts: turbolib behaves like these tools but doesn't claim to be
them.

**turbolib's options** in these personalities are words before `--`:
`--<name>[=<value>]` for `compact`, `fold`, `pick`, `pull`, `locals`,
`precomp`, `debug-types`, `report`, `threads`, `diagnose`, `stats`, and
`size-guard`, and `-j N` or `-jN`, taken out before the tool's own
parsing; `TURBOLIB_OPTIONS` adds more. With folding asked for, the
archive's members go to `turbonop_fold::elf` (or `::macho`, for Mach-O
members, as in 7.3), the folded members are written in their places and
the synthesized ones after them, and as for COFF (2.8, and Verification)
the size guard and the self-check (`turbonop_verify`'s ELF and Mach-O
library checks) can send the unfolded archive instead, which a failed or
panicking fold does too, with one warning line. Thin archives aren't
folded.

**Tested** by:

| Check | Result |
|---|---|
| `crates/formats/archive/tests/unix.rs`: the format specification's claims, with its stated bytes (headers, every dialect's tables and padding, the 1,344 ELF symbol cases, Mach-O's, GCC LTO's, COFF's, thin archives, `Contents::read` written back, damage) | 19 tests |
| the personalities' own tests (`unix::tests` and each module's): parsing, response files, readers, listings, member order, MRI, thin archives | 22 tests |
| `tools/clean-room/ar/compare.py` (WSL): both evidence scripts run against the real tools and against turbolib (copies named `ar`, `ranlib`, `llvm-ar`), every observed value compared; then command lines run by GNU `ar` and turbolib in two copies of a directory of gcc-built objects, every file compared | 29 of 29 format experiments the same (E19, archives past 4 GiB, run apart with `--large`: the same), 89 of 89 command experiments passed by both, 5 of 5 scenarios the same |
| the `defaults` tests (`src/defaults.rs`): the real tools' archives of `testdata/turbolib/defaults` remade without options | byte for byte |

### The ELF object model (6.2)

`turbonop-elf-object` reads an ELF relocatable object (either class and
byte order) into sections with typed contents where folding edits them
(symbols, `REL`/`RELA` relocations with MIPS64's `r_info`, groups,
`SHT_SYMTAB_SHNDX` kept in step) and writes it back: into the layout read
while every part keeps its size, else afresh; string tables are kept
while every name is at its offset (so GNU `as`'s suffix-shared tables
survive; LLVM's `.strtab` shared by section and symbol names is rebuilt
as one, tested on synthesized objects only), else rebuilt. All 5,885
objects of the
gcc build's `lib` directory (the 265 libraries' members and the `.o`
files, 29.43 GiB, some with extended numbering) write back byte for byte,
and laid out afresh read back to the same model, in 11.7 s.

### Folding (6.3, first version)

`turbonop_fold::elf` (run by the `ar` personality with `--fold=identical`,
`--pull=preserve|relaxed`; `--locals=keep` only) folds identical COMDAT
groups. See the module's documentation for the units, their identity,
the environment key, what stops a unit folding, and the rewriting. In
short: the first copy survives into a synthesized member per set of
givers and environment, which keeps its group, FDEs and CIEs, and notes;
givers lose the sections and FDEs, their definitions become weak
undefined references, and they refer (strongly) to the synthesized
member's anchor (a hidden weak absolute symbol named for its contents),
placed first among their globals.

**Debug information**: a giver's `.debug_*` relocations to the copy's
local symbols are removed and their places tombstoned (lld's values), as
a link of the original would treat every copy but the one it kept. In
this first version a folded function had no DWARF in the folded
library's links; it moves now (see [Debug information
(6.5)](#debug-information-65)). The measurements below are this first
version's.

**Measured** on the gcc build's first 170 libraries (13.96 GiB, 2,640
members; `foldall.sh` runs `ar s --fold=identical --stats` on a copy of
each, 210 s for all, one after another):

| | |
|---|---|
| COMDAT units | 3,251,711; 372,295 distinct ones with copies in two or more members |
| folded | 203,824 distinct units, 1,048,040 copies, into 29,069 synthesized members |
| stayed (copies) | 466,557 calling a name of their member that stays; 344,949 whose first definer has side effects (`--pull=preserve`: LLVM's `cl::opt` initializers); 20,797 whose names have other definitions; 8,630 reaching a local symbol outside them |
| debug | 4,361,268 relocations tombstoned; 1,042,476 folded copies' debug information dropped |
| size | 14.99 GB to 14.64 GB (2.4% smaller; the `.debug_*` sections, 7.5 GiB, stay) |

**Link equivalence** (`relink.py`): `llvm-nm` and `llvm-readobj` linked
against the build's libraries and against the folded ones (all of them),
each with GNU ld 2.46, gold, lld 21, and mold:

| | GNU ld | gold | lld | mold |
|---|---|---|---|---|
| members loaded (original ones) | the same 530 and 409 | the same | the same | the same (as `--trace` lists them) |
| synthesized members loaded | 3,863 and 3,464 | the same | the same | 4,947 and 4,243 |
| images' symbols (names, types, sizes; `nm -S`) | the same, 195,367 and 180,651 | the same | the same | the same |
| output of `llvm-nm -C`, `--size-sort -S`, `llvm-readobj --sections --symbols` on the build's libraries | the same | the same | the same | the same |
| image size | +0.09%, +0.10% | +0.09%, +0.10% | +0.09%, +0.10% | -0.5% |

What the images hold is compared by `compare-images` (see 6.4): the same
but for the folded functions' DWARF.

**Determinism**: `libLLVMSupport.a` and `libLLVMCore.a`, folded with
`-j 1`, `-j 3`, and `-j 8` in separate processes, are the same bytes
each time (and `ar s` without folding gives back the build's archive).

**Speed** (`relib.py --time --options=--fold=identical`, the same 20
libraries, 13.79 GiB): GNU `ar` 37.98 s, turbolib folding 101.08 s,
2.66× (CMake's `ar qc` and `ranlib` each fold: the second finds nothing
new, but reads everything again). A first version took 305 s: its
`.eh_frame` splitting scanned every relocation for each record. What is
left is mostly decoding and re-encoding every relocation of every member
(the debug sections' 3.4 GiB of them among them) and copying each
rewritten member twice; see TODO.md.

What was found on the way:

- **The OS ABI** isn't part of the environment: GNU `as` marks objects
  with `STB_GNU_UNIQUE` or `STT_GNU_IFUNC` symbols `ELFOSABI_GNU`, which
  split identical copies (on `libLLVMSupport.a`, 845 groups folded with
  it, 3,483 without). A synthesized member is `ELFOSABI_GNU` when its own
  symbols need it.
- **TLS references** must stay `STT_TLS` when a definition becomes a
  reference (GNU ld and gold refuse a TLS definition for a non-TLS
  reference).
- **Without COFF's alias technique, a strong reference to a moved name
  lets lld and mold take it from the first library on the command line
  that has any copy of it**: a giver's definition, become a strong
  undefined reference, made lld load 41 other members of earlier
  libraries (`libLLVMBinaryFormat.a`'s, holding their own copies) for
  `llvm-nm`, with their static initializers; mold, as many. mold ranks a
  lazy definition by its file's place on the command line; lld extracts a
  lazy member the moment a loaded object's undefined symbol meets it, and
  a member extracted while its own archive is being read meets the
  reference before the synthesized members (at the archive's end) are
  known (`--trace-symbol` shows the anchor's reference with no lazy
  definition yet). So a giver's moved names are **weak** references, which
  no linker loads anything for, and its strong reference to the anchor is
  what loads the synthesized member that defines them (the anchors first
  among its globals); a synthesized member refers to names moved into
  another the same way, with that one's anchor.
- **A unit naming what stays in its member must stay too.** A
  synthesized member's reference to a name each giver defined itself (an
  inline function whose own copies stay) is resolved by the linker, and
  mold took it from another member (`libLLVMCore.a`'s `Core.cpp.o`, for
  `llvm-readobj`: 7,996 symbols more in the image). So a unit folds only
  if every name its relocations give that another unit of its member
  defines folds too, to a fixpoint: the largest reason copies stay
  (466,557), as the units with side-effect definers keep their callees.

**Initializer entries in groups** (ELF's counterpart of COFF's
`.CRT$X*` rule). How the compilers write C++17 inline variables' and
templates' static data members' dynamic initialization (gcc 15.2, clang
21.1, `-ffunction-sections -fdata-sections`):

- **clang** puts each variable's in the variable's COMDAT group: the
  variable, its guard (`_ZGV...`), its `__cxx_global_var_init` in
  `.text.startup`, that function's `.gcc_except_table`, and its
  `.init_array` entry (`.init_array.NNNNN` with `init_priority`; `.ctors`
  with `-fno-use-init-array`). Moved into a synthesized member, the entry
  would run at that member's place in the order, not among its object's
  initializers.
- **GCC** puts the variable and its guard in groups of their own (data
  only) and the guarded initialization in the object's own
  `_GLOBAL__sub_I_` function, registered by an `.init_array` outside any
  group. Those units fold safely; the member has side effects.

So a unit holding an `.init_array`, `.fini_array`, `.preinit_array`,
`.ctors`, or `.dtors` section (by type or by name, with a priority or
not), or a `.gnu.warning` section, stays, and such an entry gives its
member side effects (`--pull=preserve`: loading it runs the
initializer). Before this rule the engine folded them (they were only
looked for outside groups). Checks:

| Check | Result |
|---|---|
| `tools/turbolib/elf-init/run.sh` (inline variables, a variable template, a template's static member, `init_priority`, a destructor, `thread_local`; gcc and clang at `-O0` and `-O2`, clang also with `-fno-use-init-array`; both `--pull` modes; GNU ld, gold, lld, mold) | all pass: no synthesized member holds an entry, the programs print the same initialization order, `verify` and `compare-images` pass. Without the rule, clang under `--pull=relaxed` moved 4 grouped entries: the printed order changed with every linker (with `.ctors`, every one but lld), and `compare-images` failed every link |
| size cost on the gcc corpus (all 265 libraries, `foldall.sh`) | none: 23,508,957,816 bytes with and without the rule, every archive the same bytes (GCC writes no grouped entries) |

The clang corpus's cost is in its results below.

### Verification (6.4): `verify` and `compare-images` for ELF

Both are in `turbonop_verify::elf`; `turbolib verify` takes GNU and BSD
archives of ELF objects, and `turbolib compare-images a b` two ELF
programs (no PDBs: they carry their symbols and DWARF). Both run on every
core and report by category as for COFF.

**`turbolib verify`** (`elf::library`) hashes each COMDAT group as a unit
by a canonical form written apart from the engine (sections by name,
type, flags, alignment, entry size, and bytes; relocations with targets
by name outside the unit and by place inside it; the symbols it defines;
its FDEs and their CIEs), and a member's environment apart. It checks
every original member present in order and every added one synthesized
(it defines a hidden weak absolute `__turbolib.anchor.` name); in each
rewritten member, the environment, the sections outside units with their
bytes and relocations unchanged, `.eh_frame`'s records the original's but
the lost units' FDEs, `.debug_*` unchanged but at the relocations to lost
units, which are gone and whose places hold the tombstone, the kept units
the original's, every lost unit held identically (hash and environment)
by a synthesized member the member anchors, every definition kept or (in
a lost unit) a weak undefined reference of its type, and no new
undefined names but moved ones and anchors; in synthesized members, units
that givers lost, none in two members, no sections but units',
environments', `.eh_frame`, tables, and DWARF (reported as left to
`compare-images`), and only names the original library knows; each
archive's index against its members (`unix::symbols`, GNU `ar`'s rules);
and, under `--pull=preserve`, each name of the original's index sent to
the same member or, from a definer without side effects, to a
synthesized member.

**`turbolib compare-images`** (`elf`, `elf::program`, `elf::tables`,
`elf::dwarf`) names every address by a label: `.symtab`'s sized globals,
then sized locals (by name where no other symbol has it or it has a
visibility, else `name@file` and an ordinal), other symbols, PLT entries
and GOT slots by what their dynamic relocations name, sections' starts;
an address outside every symbol in a non-code section is named by its
contents (up to 32 bytes or a NUL), since merged strings and constants
move with the link. Then:

- **functions and data**: each sized symbol (one per extent) paired by
  its key, its dynamic relocations compared by what they name (and
  masked), and its bytes compared as every format's are (verify's `bytes`:
  x86-64 PC-relative operands by their targets' names, other differing 4-byte
  words as addresses naming the same thing), plus thread-pointer offsets
  (local-exec TLS displacements and immediates) naming the same TLS
  variable: the TLS block's layout follows the link. The linker's tables
  (`.dynamic`, GOT, PLT, relocations, hash tables, versions,
  `.eh_frame*`) are compared as tables, not bytes.
- **tables**: header fields and the entry point, program headers and
  sections (type and flags in order), `.symtab` as a set (anchors only in
  the second, expected; mold's absolute group-signature locals as a set
  of names), the dynamic section (`DT_NEEDED` and other strings, flags,
  `DT_INIT`/`DT_FINI` by name, the tags), dynamic symbols with versions,
  dynamic relocations as a multiset, the initializer arrays in order,
  notes (build IDs expected to differ), FDEs by function (instructions
  without trailing `DW_CFA_nop` padding, CIE, personality and LSDA by
  name), `.eh_frame_hdr` as a set.
- **DWARF**: every live subprogram (its entry address in an executable
  section: lld and mold tombstone discarded copies) keyed by its entry's
  label, its subtree DIE by DIE (attributes sorted, forms ignored,
  addresses and range and location lists by names, expressions with
  addresses as names and references as identities, `DW_AT_GNU_locviews`
  as view pairs, files as paths; a nested subprogram with code of its own
  compared apart, and by identity inside its parent), its unit's
  producer, name, directory, language, and version, and the unit's line
  rows over its ranges (by offset from each range's start; an end of
  sequence only if one of its sequence's rows is in the range);
  variables at fixed addresses by label; named type definitions as
  (qualified name, contents). A reference compares as the identity of its
  target (tag, qualified name, name, linkage name, and what a
  specification or abstract origin names; anonymous DIEs structurally),
  so a type's declaration and its definition compare equal. Descriptions
  are compared as sets: GNU ld and gold give a discarded copy's DWARF the
  kept copy's addresses, so the original may describe a subprogram once
  per unit that had a copy (expected when the second's descriptions are
  among them), and a description with the same DIEs and rows from
  another unit is expected (the link keeps the first loaded copy's,
  turbolib the first member's).

What they can't prove: `verify` doesn't follow references (a definer
without side effects may load members that have some), relies on 128-bit
hashes, and doesn't read synthesized members' DWARF; `compare-images`
infers differing words as addresses or TLS offsets (and equal bytes
outside a function's code that decode as PC-relative operands are
accepted), doesn't compare bytes outside every sized symbol (counted:
11.3 MB in `llvm-nm`, mostly string and constant pools, jump tables,
`.gcc_except_table`, and the linker's own tables), decodes only x86-64
code (ARM64's decoding is COFF's, untested on ELF), takes trailing zeros
of an FDE's instructions as padding, compares DWARF references by
identity rather than following them (type definitions are compared
apart), and runs nothing.

**Results** (gcc corpus, WSL, 8 threads, at low priority beside a build):

| Check | Result |
|---|---|
| `verify` of the gcc build's 170 folded libraries (`folded-gcc`, 13.96 GiB) against the build's | 166 pass; 4 fail (`libLLVMVectorize.a`, `libMLIROpenACCDialect.a`, `libMLIROpenMPDialect.a`, `libclangCIR.a`): the folded archive's index lists 1 or 2 empty names for a rewritten member (`SLPVectorizer.cpp.o`, with 99,156 sections) whose symbols give none; 62.6 s for all |
| ... what it checked | 2,640 original members, 2,488 rewritten, 29,069 synthesized; 1,048,040 moved units, each held by a synthesized member its giver anchors (the engine's count of folded copies); 4,361,268 debug places tombstoned (the engine's count); 3,867,349 definitions; 2,033,763 names of the indexes sent where `--pull=preserve` allows |
| `compare-images` of a second link of the original against the first (`relink.py --compare-images`), `llvm-nm` and `llvm-readobj` with GNU ld, gold, lld, and mold | 8 of 8 equivalent, 3.2 to 4.3 s each (about 1.8 GB of memory) |
| the same, original against folded | all 8 equivalent in every category but DWARF: the folded functions' subprograms are only in the original (`llvm-nm`: 11,197 with GNU ld, 13,586 gold, 14,691 lld, 14,666 mold; `llvm-readobj`: 9,801, 10,648, 11,022, 11,031; fewer with GNU ld and gold, which give other libraries' discarded copies' DWARF the kept copy's addresses). Expected: the anchors (3,863 and 3,464), up to 30 subprograms described by another unit's copy, sections' and segments' sizes |
| ... checked in `llvm-nm` with lld | 171,103 functions and data (31.1 MB), 1,012,838 PC-relative operands, 36,787 dynamic relocations in them, 148,947 FDEs, 147,181 live subprograms, 140,549 distinct type definitions |
| `breaklib.py`: one byte of `raw_ostream::write` changed in the folded `libLLVMSupport.a`, `llvm-nm` relinked with lld | caught by both: `compare-images` (that function's bytes differ: 1 failure) and `verify` (that member's section changed) |

What was found on the way: linkers make hidden globals locals after
another object's `STT_FILE` (a synthesized member has none), so locals
are keyed by name where they can be; TLS variables in COMDAT groups move
into synthesized members, which changes TLS offsets (`.tbss` 0x30 to 0x29
bytes in `llvm-nm` with lld, mold uses imm32 and disp8 forms); a lambda's
DWARF is nested in its enclosing function's, whose kept copy may come
from a unit where the lambda's code was discarded; `turbonop-elf-object`'s
`symbols()` searches the sections each call (a first `verify` took 164 s
on `libLLVMVectorize.a`, 3.5 s once the table was looked up once).

### Debug information (6.5)

A synthesized member describes its units with a compile unit of its own
(`turbonop_fold::elf`'s `dwarf` module, which documents it in full).
Every unit of a synthesized member comes from one member, the first that
held a copy, and the new unit is built from that member's:

- **DIEs**: the roots are the DIEs with addresses in the moved sections
  (`DW_AT_low_pc`, a range list, `DW_OP_addr`, directly or through
  `.debug_addr`), each taken up to its subprogram. Each root's subtree is
  kept, then what kept DIEs refer to (specifications, abstract origins,
  types, the DIEs location expressions name), to a fixpoint. Ancestors
  are kept as skeletons (a namespace with only its kept children).
- **Types**: a named class, structure, or union in named scopes is kept
  as a *declaration* (its name, `DW_AT_declaration`, and only its kept
  members, such as the declaration a moved member function's
  `DW_AT_specification` names), as clang's `-fno-standalone-debug`
  writes them. The rest is kept whole: base and derived types,
  enumerations, anonymous and local classes, abstract instances. **A
  deviation from the plan**, which said "the types they use": kept whole,
  LLVM's classes' members pull in most of a unit's types, 3.35 GB of DWARF
  for `libLLVMCodeGen.a`'s 1,343 synthesized members (4.9 GB of synthesized
  members for a 1.34 GB library). As declarations it is 4.1 MB. The definitions are
  still in the givers' units (which keep their DIEs, tombstoned), and
  every link that loads a synthesized member loads one of its givers.
  Debuggers resolve a declaration by name (gdb's `ptype this` and
  `print *this` in a folded member function print the same as the
  original's).
- **The unit's DIE** is the original's attributes. Its addresses, bases,
  and macros are left out. `DW_AT_low_pc` is 0, `DW_AT_ranges` lists the
  moved code sections, and `DW_AT_stmt_list` names the new line table.
  There is a `.debug_aranges` set if the original had one.
- **The line table** is the original's header. It keeps only the files
  the kept DIEs (`DW_AT_decl_file`, `DW_AT_call_file`) and the moved
  sequences name, plus the unit's primary file, and their directories,
  renumbered. Then come the sequences whose `DW_LNE_set_address` names a
  moved section (assemblers write one per section), with their
  `DW_LNS_set_file`s renumbered. With every file kept, the header was most
  of a synthesized member's DWARF: 13 KB each in `libLLVMCodeGen.a`, most
  of it the files' `.debug_line_str` relocations.
- **Lists and forms**: range and location lists are rewritten as
  start-and-length entries, with GCC's location views
  (`DW_AT_GNU_locviews`). Addresses are written `DW_FORM_addr`, so no
  `.debug_addr` is written: an index is resolved, `DW_OP_addrx` becomes
  `DW_OP_addr`, and `DW_OP_constx` becomes `DW_OP_const8u` with the
  entry's relocation (TLS offsets). Strings go to the member's own
  `.debug_str` and `.debug_line_str`, references are `DW_FORM_ref4`, and
  expressions' unit-relative references are padded ULEB128 (their
  branches are re-aimed). `DW_AT_sibling` is left out.
- **Relocations** go to the copied sections' symbols, to the new debug
  sections, or to a global name by name, weak where the member doesn't
  define it (so that it loads nothing). An address of something not
  moved (a `static` variable a skeleton names) is written 0 and counted.
- **Split DWARF** (DWARF 5, `-gsplit-dwarf`): the member's skeleton names
  its `.dwo`, which the `ar` personality reads from `DW_AT_comp_dir`
  (`turbonop_fold::elf::fold_with` takes the reader). The synthesized
  member's unit is unsplit, built from the `.dwo`'s DIEs, strings, and
  lists and the member's `.debug_addr` and line table. This is the
  plan's first choice: no new outputs for the build rule to declare, and
  a link may mix split and unsplit units. The givers' `.dwo` files aren't
  touched: their addresses go through `.debug_addr`, which is
  tombstoned. GNU's split DWARF 4 (`-gsplit-dwarf -gdwarf-4`, gcc's and
  clang's) is read too: a DWARF 4 skeleton with `DW_AT_GNU_dwo_id` names
  its `.dwo` by `DW_AT_GNU_dwo_name`; the split unit's strings are
  `DW_FORM_GNU_str_index` into `.debug_str_offsets.dwo` (no header), its
  location lists `.debug_loc.dwo`'s GNU entry kinds (DWARF 5's first
  four, with a 4-byte length and 2-byte expression lengths, view pairs
  apart), its range lists the member's `.debug_ranges` from
  `DW_AT_GNU_ranges_base`. `compare-images` reads them the same way. In
  `elf-debug`'s fixture (gcc and clang, `-O0` and `-O2`), all 68 checks
  pass, gdb sessions included; with the other 12 configurations, 272 of
  272.
- **Not handled** (the synthesized member gets no DWARF, and `--stats`
  says why): 64-bit DWARF, REL machines (only x86-64 and AArch64 are
  rewritten), compressed debug sections, units that refer outside
  themselves (`DW_FORM_ref_addr` to another unit), and expression or form
  kinds not known.

Two kinds of differences from the original are expected:

- A folded function is described by the first member's copy. A link of
  the original keeps the first loaded member's copy, and GCC can describe
  one inline function differently in different units. For example,
  `RTTIExtends<FileSystem, RTTIRoot>::classID()` has a `DW_AT_type` in
  `FileCollector.cpp.o` and none in `VirtualFileSystem.cpp.o`. COFF has
  the same difference (2.4).
- The images' DWARF grows (`llvm-nm` with GNU ld: 317.9 to 325.5 MB, of
  which about 0.3 MB is from the first version): the givers' DIEs stay
  (tombstoned), and each synthesized member adds declarations and line
  headers of its own.

**Results**:

| Check | Result |
|---|---|
| fixture (`tools/turbolib/elf-debug/run.sh`: three members sharing inline functions, templates, a lambda, a static local, a TLS variable, virtual functions, exceptions; gcc 15.2 and clang 21.1, DWARF 4 and 5, `-O0` and `-O2`, and DWARF 5 split at both; 12 configurations), each linked with GNU ld, gold, lld, and mold | 204 of 204 checks pass: `verify`, programs' output, `compare-images` (DWARF included), and a gdb session stopped in folded functions (breakpoints by name and by line, `bt`, `info args` and `locals`, `list`, `next`, `step`, `finish`, `ptype this`, `print *this`, `info functions`, `types`, `scope`, `line`, `source`). The sessions are identical, addresses left out, except where the original describes a discarded copy too (GNU ld, and split units' `.dwo`): `info functions` lists it once per unit there, and once in the folded program |
| `ar s --fold=identical` of all 265 libraries of the gcc build (23.74 GB), one after another | 262.7 s. 310,708 distinct units folded (1,597,064 copies) into 40,402 synthesized members; DWARF moved for all 309,058 that had some (310,028 root DIEs, 178.6 MB), none dropped; 1,453 addresses tombstoned in the copies; 23.74 GB to 23.51 GB (1.0% smaller) |
| `verify` of those 265 against the build's | 265 pass. The 4 failures of 6.4 (on the older `folded-gcc`) don't occur with this build's output; why they did wasn't investigated |
| `compare-images` of `llvm-nm` and `llvm-readobj` linked against them (GNU ld, gold, lld, mold), against the build's | "subprograms only in the first program" went from 9,801 to 14,691 per program to 0. 7 to 22 per program are "subprograms whose DIEs differ": the first member's copy against the first loaded one's (above; spot-checked on `classID()` with `llvm-dwarfdump` of both members). 1,227 in `llvm-readobj` with mold are expected (the same DIEs and rows from another unit). Every other category is equivalent |
| gdb on `llvm-nm` (lld) against folded and original libraries, stepping into the folded `StringRef::size` (defined only in `__turbolib.11.o` of the folded `libLLVMSupport.a`) | the same session: frames, arguments, locals, source lines |
| determinism: `libLLVMSupport.a` folded with `-j 1`, `-j 3`, and `-j 8` | the same bytes |
| speed (`relib.py --time --options=--fold=identical`, the same 20 libraries as 6.3, 13.79 GiB, best of 2) | GNU `ar` 58.75 s, turbolib 249.28 s: 4.24× (6.3 measured 2.66×, but GNU `ar` itself took 37.98 s then: this run shared the machine with a gdb check at its start, so the ratios aren't comparable; reading each survivor member's DWARF whole adds work, not measured apart) |

The spot checks of `classID()` show how the differing descriptions arise,
not that all 7 to 22 per program arise that way. `compare-images` could
prove it by matching each one against the original's discarded copies
(their DIEs are in the original image, tombstoned): a TODO.

What `compare-images` needed for this (6.4's tool, extended): LSDAs
compared by content (call sites relative to their function, action
chains, and the types they catch by what they name; they were named by
their place in `.gcc_except_table`, which folding changes); an address
below which there's only a section's start named by its contents, to a
string's NUL (`__PRETTY_FUNCTION__`s share long prefixes); an empty
list entry not placed (it may be at a section's end); `DW_OP_addrx` and
`DW_OP_constx` compared as the plain operations; split units read from
their `.dwo` files; and which debug sections each program has compared
apart from the rest (a folded split program has unsplit ones too).

### Load order, the clang corpus, and the differing descriptions (6.6)

**Load order.** `relink.py` now compares the order in which each link
loads the original members (as `--trace` lists them: the load order for
GNU ld, gold, and lld; mold's file order, by command-line place and
member index), not only the set. Against the folded libraries of both
corpora, `llvm-nm` and `llvm-readobj` load the same original members in
the same order with all four linkers (16 of 16 links; 409 to 1,019
members each), and `compare-images` finds the initializer arrays
(`.init_array`, `.fini_array`, `.preinit_array`, `.ctors`, `.dtors`) the
same, entry by entry, in order. Nothing needed fixing: unlike link.exe,
these linkers don't end a sweep early, and a giver keeps every
undefined name its moved units used (so it pulls in the same members
when it loads); its strong reference to the anchor brings the
synthesized member, whose only new references are other synthesized
members' anchors. A five-member fixture (an inline function in two
members calling a third, the giver calling a fourth first) loads the
same order with each linker too.

**The clang corpus** (`build-clang`: clang 21.1, archived by the gcc
build's `llvm-ar`, 265 libraries, 7.44 GiB):

| Check | Result |
|---|---|
| `relib.py`: every library remade by its own commands (`llvm-ar Dqc`, `llvm-ranlib -D`) with turbolib as `llvm-ar` and `llvm-ranlib` | 265 of 265 byte for byte |
| `roundtrip_unix -llvm` | 265 of 265 written back (264 by either writer, 1 by `llvm-ar`'s only), 265 indexes computed from the members, 8.1 s |
| object round trip (`turbonop-elf-object`'s `roundtrip -relayout`): 5,885 objects in 2,373 files, 9.73 GiB, LLVM's shared `.strtab`, `.llvm_addrsig` in 180 of 184 of `libLLVMSupport.a`'s members; no CREL | all byte-identical, and laid out afresh read back the same, 17.6 s |
| `foldall.sh` (all 265) | 7,984,391,814 to 7,790,815,022 bytes (2.4% smaller); 289,024 distinct units folded (1,480,953 copies) into 36,978 synthesized members; DWARF moved for all 287,076 that had some |
| ... why copies stayed | 688,277 first definer with side effects; 582,766 calling a name of their member that stays; 16,981 names with other definitions; 13,101 reaching a local outside them |
| the initializer rule's cost | 2 grouped `.init_array` sections in the whole corpus (a template's static member, in `MachineUniformityAnalysis.cpp.o` and `UniformityAnalysis.cpp.o`, one copy each), whose members had no other initializer: with the rule they have side effects, and `libLLVMAnalysis.a` folds 4 units (8 copies) fewer and comes out 4,360 bytes *smaller* (a synthesized member costs more than the copies saved); `libLLVMCodeGen.a` the same size |
| `verify` of the 265 | 265 pass (586 s, one after another, beside other work) |
| `relink.py` (`llvm-nm`, `llvm-readobj`; GNU ld, gold, lld, mold) | the same members in the same order, the same symbols (`nm -S`), the same program outputs in all 8 |
| `compare-images`, original against folded | `llvm-readobj` with GNU ld, gold, lld: equivalent. 2 descriptions by another unit's copy, both proven (below). Left: 1 or 2 `llvm-nm` functions whose operand names a constant by contents that run past it (16 bytes of `identify_magic`'s, 8 of `expf`'s, then what follows them, which the layout moves), and one jump table not recognized (`VPIntrinsic::getVectorLengthParamPos`); and with mold, 21 functions of `llvm-readobj` whose `lea off(%reg)` after mold's `sub $tls_size` relaxation names a TLS variable by its offset in the TLS block (`PrettyStackTraceHead`; folding moves TLS variables, so the offsets change): not yet read as TLS offsets |

What the clang corpus found:

- **Rebuilt string tables lost LLVM's tail sharing.** LLVM's `.strtab`
  holds the section names and symbol names, and `.rela.text.f`,
  `.text.f`, and `f` share one string. Rebuilt name by name, a rewritten
  member's `.strtab` tripled (`CIRGenStmtOpenMP.cpp.o`: 85 MB to 255 MB),
  and the first fold of the clang corpus came out 9.1% *larger*
  (8,708,710,254 bytes). `turbonop-elf-object` now builds tables
  tail-merged (each name sharing the end of a longer one), in an order
  that depends only on the set of names. On the gcc corpus it saves
  another 21 MB (23,508,957,816 to 23,488,090,872 bytes, 1.05% smaller
  than the build's).
- **Jump tables** (clang puts x86-64 jump tables in `.rodata`, unlabeled,
  with entries relative to the table) were named by their bytes, which
  follow the layout: 23 to 148 functions per program failed.
  `compare-images` now compares an unlabeled table of 32-bit
  table-relative entries landing in one function by its targets.
- **An address one past a section's end** (a tail call's
  `DW_AT_call_return_pc` in the last function of `.text`) was "dead" in
  one program and named in the other; it is named from the byte before
  it.
- **`compare-images`' DWARF verdicts varied from run to run**: a
  subprogram's descriptions were sorted by their hashes, which are keyed
  per process, and classified against the first. Now each description
  of the second program that the first lacks is classified against the
  first's closest one (the same DIEs and rows from another unit: expected;
  rows differ; DIEs differ), the worst deciding, and examples are chosen
  by place.

**The differing descriptions** (the plan's 7 to 22 per program). A
folded function is described by the first member's copy; the link of the
original keeps the first loaded one's, and the first member may not even
be loaded. `witness.py` proves each one: for the unit `compare-images`
names as the folded program's, it links the original program again with
that unit's object first on the command line (every linker then keeps
its copies, and GNU ld and gold describe the others' too) and compares
that witness with the folded program; a subprogram is proven when the
witness describes it as the folded program does.

| Corpus | Differing descriptions (`llvm-nm`, `llvm-readobj`; GNU ld, gold, lld, mold) | Proven another unit's copy |
|---|---|---|
| gcc (`fold-gcc`, this build's output) | 5, 12, 20, 9; 5, 6, 15, 7 (79) | 79 of 79 |
| clang | 0, 1, 1, 0; 0, 0, 0, 0 (2) | 2 of 2 |

(The counts differ from 6.5's 7 to 22 for the classification fix above:
each run had reported its own mix of "DIEs differ" and "another unit's
copy".) For example, `SmallString<0>::~SmallString` has
`DW_AT_decl_file` `MD5.h` in `ELFObjectFile.cpp`'s copy and `XCOFF.h`
in `ArchiveWriter.cpp`'s; `RTTIExtends<FileSystem, RTTIRoot>::classID()`
has a `DW_AT_type` in one unit and not the other. A witness links more
than the original (that unit's object and what it pulls in) and keeps
that unit's copies of other functions too; only the subprograms it was
made for are looked at.

**Folding's speed.** `--stats` now gives each phase's time (reading,
choosing, rewriting, reading DWARF, synthesizing). On the gcc build's
libraries they showed two places where the work grew with the square of
a member's size, both in huge members (`libclangSema.a`'s): each unit's
symbols were found by scanning every symbol of its member, once while
hashing and again in each synthesized member it went to; and each
synthesized member's compile unit walked every DIE of its source unit
(marks, files, children, offsets, which classes are declarable), where a
large member gives DIEs to many synthesized members. Each unit's symbols
are now listed once, and a unit's DIEs are walked once; a synthesized
member's work follows the DIEs it keeps. Smaller changes: hash maps for
choosing's lookups, names borrowed rather than copied, and debug
relocations tombstoned in place (and copied only where one names a
moved unit). The output is the same bytes (`libclangSema.a`,
`libLLVMCodeGen.a`, `libLLVMSupport.a` against the corpus fold before
the changes; `-j 1`, `3`, and `8` the same).

| `ar s --fold=identical` (8 threads, beside another session's builds) | before | after |
|---|---|---|
| `libclangSema.a` | 89.2 s (reading 47.1, choosing 3.5, rewriting 2.8, DWARF 3.7, synthesizing 28.7) | 15.5 s (1.1, 2.8, 2.0, 2.6, 4.6) |
| `libLLVMCodeGen.a` | 11.6 s | 4.4 s |
| `libLLVMSupport.a` | 0.78 s | 0.41 s |

`relib.py --time --options=--fold=identical` (the 20 largest libraries,
13.79 GiB, each library's CMake commands, best of 2): GNU `ar` 95.70 s,
turbolib 76.70 s, **0.80×** (it was 2.66× before 6.5 and 4.24× after).
Not a quiet measurement: another session's builds ran throughout (load
average 4 to 7), and GNU `ar`'s own time ranged from 38 s to 163 s
across this phase's runs, so the ratio is the run's, not a constant.
What is left, by phase: choosing runs on one thread (2.8 s of
`libclangSema.a`'s); a huge member is rewritten and its DWARF read on
one thread each; and system time is about two fifths of the total (21 s of
`libclangSema.a`'s 51 s of CPU), most of it mimalloc returning and
refaulting memory: with `MIMALLOC_PURGE_DELAY=-1`, 68 s of system time
became 16 s before the changes above. Setting the option takes an
unsafe call into mimalloc, so it isn't done. `ranlib` after `ar qc`
still folds again (finding nothing new).

### Speed, the clang corpus's last differences, and CREL (6.7)

**Folding's speed.** What 6.6 left, measured on the gcc build's
libraries (8 threads; `--stats`' phases):

- **Choosing**: the closure "a unit naming what stays in its member stays
  too" rebuilt the set of every folded name and rescanned every unit
  until nothing changed. It is now a worklist: each name of a folding
  unit belongs to that unit alone (every definition of it is a copy), so
  a unit whose needed name belongs to none stays, and so does each unit
  needing one of its names. The needs are found on every core.
  `libclangSema.a`: 0.81 s to 0.02 s.
- **Scheduling**: members were split into equal chunks per thread, while
  their sizes differ a thousandfold (`libclangCIR.a`'s largest member is
  588 MB of its 1.63 GB). `turbonop_par::map_costed` takes the dearest
  item first, one at a time; reading, rewriting, reading DWARF, and
  synthesizing use it.
- **Huge members**: a member of many units hashes them on every core; a
  unit's DIEs are searched for roots (DIEs with addresses in units'
  sections) in chunks on every core; string tables are sorted comparing
  names backwards eight bytes at a time, and on every core
  (`turbonop-elf-object`'s `parallel` feature, which the fold engine turns
  on). Writing `CIRGenStmtOpenMP.cpp.o` (its 266 MB string table, 228,727
  names, rebuilt) took 1.33 s; about 0.4 s now.
- **Relocations as bytes**: `turbonop-elf-object` keeps a relocation
  section as the file's bytes (`Relocations`), reads entries from them on
  demand, renumbers symbols in a copy of the bytes, and writes unchanged
  ones back as they are; only an edit as values decodes them. Sections'
  bytes are no longer copied before being placed in the written member,
  and in the layout read, bytes already in place aren't copied again.
- **Writing**: on Unix the archive is written straight from the members'
  bytes (small pieces gathered); Windows keeps its parallel chunk copies
  (NTFS, see `output.rs`). Writing folded `libclangSema.a`: 0.38 to 0.63 s
  before, 0.32 to 0.35 s.
- **`ranlib` after `ar qc`**: an archive that would be written as the
  bytes it already holds (every member the archive's own bytes at its
  place; the index, long names, headers, and padding the same) isn't
  written again; only its date is set. Refolding a folded archive finds
  nothing new (the units that folded are single copies now), so CMake's
  `ranlib` costs reading and choosing: on folded `libclangSema.a`, 0.88 s
  became 0.35 s; `ar s` of the build's (already indexed) `libclangSema.a`,
  1.21 s became 0.18 s (GNU `ranlib`: 3.49 s).
- **mimalloc**: turbolib now calls `turbonop_global_alloc::for_batch_work`
  first (purge delay -1). Best of 3, before and after: system time 3.03 to
  1.95 s (`libclangSema.a`), 2.28 to 1.13 s (`libclangCIR.a`), 1.96 to
  1.55 s (`libLLVMCodeGen.a`). Three more options were tried on top
  (`arena_eager_commit`, `eager_commit_delay` 0, `purge_decommits` 0;
  each, and all together; seven interleaved rounds of four libraries):
  medians 7.41 to 7.69 s against 7.96 s, within the rounds' spread (6.5 to
  10.7 s; another session's builds ran at times), so none is set.

| `relib.py --time --options=--fold=identical` (the 20 largest libraries, each library's CMake commands, best of 2) | archiver | turbolib | ratio |
|---|---|---|---|
| gcc build (13.79 GiB), against GNU `ar` and `ranlib` 2.46, this session's first build | 44.97 s | 39.58 s | 0.88× |
| the same, after the speed changes (three occasions: a build before the parallel hashing and DWARF roots, then the last build twice) | 36.84 s, 40.20 s, 40.24 s | 17.89 s, 20.94 s, 24.22 s | 0.49×, 0.52×, 0.60× |
| gcc build, against a Release `llvm-ar` and `llvm-ranlib` (`release-tools.sh`, the corpus's LLVM) | 5.94 s | 23.26 s | 3.92× |
| clang build (4.29 GiB), against the same | 1.91 s | 8.28 s | 4.32× |
| gcc build without folding, against the Release `llvm-ar` | 6.57 s | 7.03 s | 1.07× |

None of these is a quiet measurement: another session's Mach-O runs came
and went throughout (load averages 0.4 to 4.6 around them; the scripts
waited for a minute below 0.8 or 1.5 before each). The corpus builds' own
`llvm-ar` is a Debug build, far slower than a user's, hence the Release
one. Against it, folding costs about 4× an archiver that only indexes:
GNU `ar` reads each member through BFD, `llvm-ar` barely reads them.

| `ar s --fold=identical`, one library (`--stats` phases) | first build | last build |
|---|---|---|
| `libclangSema.a` (1.45 GB) | 4.25 s (reading 0.33, choosing 0.84, rewriting 0.65, DWARF 0.58, synthesizing 1.16; 5.1 s of system time) | 3.62 s (0.17, 0.10, 0.45, 0.81, 1.15; 4.8 s) |
| `libclangCIR.a` (1.77 GB) | 2.97 s (0.30, 0.19, 0.81, 0.57, 0.28) | 2.14 s (0.23, 0.06, 0.32, 0.40, 0.21) |

(The per-library runs vary by a third from run to run on this shared
machine; the first build's `libclangSema.a` was measured on a quiet one.)

The output is the same bytes as before these changes: all 265 libraries
of each corpus, folded by this session's first and last builds, compare
equal; `-j 1`, `3`, and `8` give the same bytes (`libclangSema.a`,
`libclangCIR.a`, `libLLVMSupport.a`); `relib.py` remakes all 265 of each
corpus byte for byte; `arcompare.py`'s 60 scenarios behave as GNU `ar` and
`llvm-ar`; every object of both corpora round-trips byte for byte, and
decoded to values and encoded again too (`roundtrip -relayout` now checks
that, for REL, RELA, and CREL).

What is left: a huge member's string table is assembled, and its sections
copied into the member, on one thread; a rewritten member is built whole
in memory before the archive writer copies it (borrowing the input's
pieces would save that copy, but the index is computed from the member's
bytes); `Source::new` copies each debug section to apply its relocations.

**`compare-images` on the clang corpus.** The three kinds of difference
6.6 left are read now:

- **A constant named by its contents** ran on past its end into what the
  layout put after it (16 bytes of `identify_magic`'s, 8 of `expf`'s). A
  RIP-relative load of a known size (`movdqa`, `movsd`) reads that many
  bytes, so those are compared; an address taken (`lea`) still names the
  contents to a NUL or 4096 bytes.
- **The jump table** of `VPIntrinsic::getVectorLengthParamPos` (298
  entries) was read on into the next function's table, whose entries,
  read relative to this table's start, landed in this function too, at
  places the layout set. A table now ends at the next address outside
  code that code names (every function's RIP-relative operands, decoded
  once per program, on every core).
- **mold's relaxed TLS**: mold rewrites a dynamic TLS access as
  `mov %fs:0,R; sub $S,R` (S the TLS block's aligned size, so R is the
  block's start), and the compiler's `d(R)` follows (`lea 0x20(%rax)`),
  possibly after copies (`mov %rax,%rcx`). S and d are named in each
  program's TLS layout; R is followed through register copies and
  forgotten when written (every register, at an instruction that might
  write one otherwise). The same bytes naming other variables fail (`code
  whose TLS offsets name other variables`). Unit tests cover the copy, a
  write in between, another variable, and another block size.

| `compare-images` of the relinks (`llvm-nm`, `llvm-readobj`; GNU ld, gold, lld, mold), original against folded | failures |
|---|---|
| clang corpus | 0, 1, 1, 0; 0, 0, 0, 0: the 2 descriptions `witness.py` proved another unit's copy (6.6). Before: also 1 or 2 per `llvm-nm` link (operands) and 21 for `llvm-readobj` with mold (bytes) |
| gcc corpus | 5, 12, 20, 9; 5, 6, 15, 7: the 79 descriptions proven another unit's copy (6.6), nothing else |
| each original against a second link of itself (16) | equivalent |

**CREL** (LLVM's compact relocations, `SHT_CREL`; clang's
`-Wa,--crel,--allow-experimental-crel`). `turbonop-elf-object` decodes a
CREL section as LLVM's `decodeCrel` does into relocations (their `r_info`
packed as the class's REL entries pack it), keeps the bytes read to write
back while nothing changes the entries, and otherwise encodes them as
LLVM's `encodeCrel` does. The fold engine folds members whose CREL
sections have addends (LLVM's assembler always writes them; without, or
on MIPS64, the member passes through); a synthesized member's copied
sections stay CREL, its DWARF's relocations are RELA. GNU ld refuses CREL
objects, and gold accepts them and applies none of their relocations, so
only lld and mold are checked.

| Check | Result |
|---|---|
| unit test: LLVM's encoding of a hand-checked pair; 2,000 entries in each class, with and without addends, offsets falling back and jumping | encoding and decoding are inverse; trailing or missing bytes are refused |
| `elf-debug`'s `clang-{4,5}-{O0,O2}-crel` (lld, mold) | 36 of 36 checks pass (`verify`, output, `compare-images`, gdb); the same folds as without CREL (63 units, 189 copies at `-O0`) |
| clang's 16 CREL objects and the folded archives' members (`roundtrip -relayout`) | 67 of 67 written back byte for byte, laid out afresh the same, and every relocation section encoded again from values byte for byte (LLVM's encoder reproduced) |

### Folding's speed, profiled (6.8)

Profiled with `perf` in WSL (user-space samples, `cpu-clock:u`; a
frame-pointer build for callers) folding the gcc build's
`libclangSema.a` and `libclangCIR.a`, with a timeline of samples per
50 ms for the cores left idle. What the profile showed, and what changed:

- **Synthesizing** was 28% of the samples in `Object::symbols`: each
  relocation a synthesized member copied looked the symbol table up by
  scanning every section, and each synthesized member found its first
  member's environment sections, `.eh_frame`, and its relocation section
  by name (17% more). `parse` finds them once. `libclangSema.a`:
  synthesizing 1.2 s to 0.13 s.
- **Reading DWARF.** A debug section no relocation to a debug section
  patches (`.debug_str`, `.debug_abbrev`, often the lists) is read in
  place, not copied (`libclangSema.a` still copies 190 MB of
  `.debug_info`, 20 MB of `.debug_line`, 6 MB of `.debug_str_offsets`).
  Walking a unit's DIEs takes each abbreviation's shape: all forms of
  fixed size are passed over at once, the others by a list of skips that
  read what `Unit::read_value` reads (so a DIE fails to read as before);
  the search for roots reads only DIEs whose abbreviations have
  address-bearing attributes and no `DW_AT_declaration`; attributes are
  read into one buffer per loop; the DIE and relocation vectors are sized
  up front (their growth was a quarter of the copying); `turbonop-dwarf`'s
  `Abbrevs::get` finds code n at place n − 1 first. A synthesized member's
  line-table sequences are found by section, not by reading the unit's
  every sequence once per synthesized member; the DWARF builder's hash
  maps use the engine's hasher (SipHash's was 1.4%).
- **A rewritten member is written as parts.** It was built whole in
  memory (its sections copied from the input; a debug section copied
  first to write its tombstones), copied again into the archive, and its
  index read back from those bytes. `turbonop-elf-object`'s
  `Object::write_parts` gives `write`'s bytes as parts, the sections'
  contents borrowed (a rebuilt string table moved in); `fold_parts` gives
  each rewritten member as parts of its input and bytes made for it, the
  tombstones written over the parts where they fall (overlapping ones in
  order), and the symbols its index takes (the model's object view,
  which `turbonop-archive`'s `unix::symbols::lists`, the rule
  `member_symbols` applies, reads as it reads a file's); `ar` writes the
  parts. The fold tests check each rewritten
  member gathered is `fold`'s bytes and that its index from values is
  what reading those bytes gives (GNU `ar` and `llvm-ar`); `roundtrip
  -relayout` checks the parts of every object gathered are `write`'s.
  `libclangSema.a`: 4.1 GB at most in memory, from 5.2 GB.
- **Hashing only what can have copies.** Reading hashed every unit's
  contents. A unit now has a key of what its hash covers that is read
  without its contents (the environment, its group's flags, its sections'
  names, types, flags, and sizes, its symbol and FDE counts); units of
  different keys have different hashes (barring a collision of the 128-bit
  hash, which folding already relies on), so only units whose key is in
  two members or more are hashed; the others get hashes of their own.
- **On every core:** the index's symbols (members were read in chunks of
  eight in order, leaving one thread with the rewritten ones); choosing
  (the maps of names and of units built in 64 shards, a name's
  definitions summed up as its first member and the unit all are copies
  of; each unit decided in parallel and counted in order); a large
  string table's assembly (each name placed by the one before it in order
  alone, which is the same as by the last one written whole; a test
  checks 60,000 names against the old builder); rewriting and reading
  DWARF as one pool of work, the dearest first, so neither waits on the
  other's largest member; freeing what was read. A small library's maps
  are built on one thread.
- Smaller: the redundant pass over debug relocations before dropping the
  tombstoned ones; the member's symbols not copied to rewrite it.
- **Tried and taken back:** reading a debug section's relocations from
  its relocation section where they are in order, instead of decoding
  them into a vector. Each lookup of an offset decoded twenty-odd entries:
  relocation decoding went from 3.5% of the samples to 8.1%, the search
  4% more.

What the profile shows now (`libclangSema.a`, the share of samples):
copying 8% (most of it renumbered relocations and the `.debug_info`
copies), walking DIEs 8%, reading members (`turbonop-elf-object`'s parse
and the engine's) 11%, decoding relocations 3.5%, the DWARF builder 7%,
renumbering relocations 2.7%; the rest under 2.5% each.

| `relib.py --time --options=--fold=identical` (the 20 largest libraries, each library's CMake commands, best of 2; the load average at the start of each run, rising to 2 to 4 during it as another session's runs came and went) | archiver | turbolib | ratio |
|---|---|---|---|
| gcc build, against a Release `llvm-ar` and `llvm-ranlib`: 6.7's build, then this one (load 0.61, 0.64) | 11.48 s, 8.30 s | 39.74 s, 15.59 s | 3.46×, 1.88× |
| clang build, the same (load 0.63, 0.55) | 2.12 s, 2.39 s | 10.05 s, 6.48 s | 4.73×, 2.72× |
| gcc build, against GNU `ar` and `ranlib` 2.46, this build (load 0.77) | 39.68 s | 13.50 s | 0.34× |

| `ar s --fold=identical`, one library (`--stats` phases; best of 3 interleaved rounds) | 6.7's build | this build |
|---|---|---|
| `libclangSema.a`, load 0.62 | 3.78 s (reading 0.19, choosing 0.10, rewriting 0.22, DWARF 0.64, synthesizing 1.57) | 1.74 s (reading 0.25, choosing 0.07, rewriting and DWARF 0.38, synthesizing 0.08) |
| `libclangCIR.a`, load 0.62 | 6.61 s | 4.69 s |
| `libclangSema.a` on a quiet machine (load 0.04; two rounds): wall, user and system time, peak memory | 2.94 to 3.22 s; 10.5 to 11.2 s and 2.3 to 3.2 s; 5.1 GB | 1.40 to 1.59 s; 3.6 s and 1.8 to 2.0 s; 4.0 GB |

None of these is a quiet measurement either: the `llvm-ar` times alone
differ by 40% between runs, and the per-library rounds' load rose to 3
(the later rounds of `libclangSema.a` took 9 to 13 s for 6.7's build). The
ratios compare runs made one after the other. The timeline of a fold of
`libclangSema.a` shows every core busy but for its last 0.7 s, which is
writing the archive (the kernel's copy, which more threads don't speed
up: 1 to 8 threads writing 1.4 GB with `pwrite` took the same 0.24 to
0.37 s) and freeing memory.

The output is the same bytes as before these changes: all 265 libraries
of each corpus folded compare equal with the first build's (three times:
after the parts, after the walk and choosing changes, and after hashing
only what can have copies); `-j 1`, `3`, and `8` give the same bytes
(`libclangSema.a`, `libclangCIR.a`, `libLLVMSupport.a`); ten Mach-O
archives of the Mach-O corpus (`libtool -static`, arm64, x86-64, and
universal) fold to the same bytes as before (the DWARF reader and
`Abbrevs` are shared).

What is left: reading members is now the largest phase (parsing every
symbol and relocation of every member); `.debug_info` is still copied to
apply its relocations to debug sections (reading through them needs the
shared DWARF reader to read through relocations); a unit's DIEs are walked
on one thread (the walk is sequential; units of a member run in
parallel); renumbering a rewritten member's relocations copies each of
its relocation sections.

## Phase 7 results

### The Mach-O corpus

There is no Mac here, and no macOS SDK. `tools/turbolib/macho-corpus/build.py`
(in WSL) compiles each object of the libraries `llvm-nm` and `llvm-readobj`
link, and those tools' own objects, again from the ELF corpus's clang build
(its `compile_commands.json`, generated headers, and `build.ninja`) for
`arm64-apple-macos13` and `x86_64-apple-macos13` with `-g` (clang 21.1).
The C and C++ headers are Linux's: glibc and libstdc++ (x86-64's
installed; arm64's from Ubuntu's `*-arm64-cross` packages, unpacked
without root). `__APPLE__`, `__MACH__`, and the nullability keywords are
undefined so that those headers and LLVM take their Linux paths, and
x86-64 glibc's `bits/floatn.h` is overlaid (Darwin's clang has no
`_Float128`). The code is not a Mac build's, but the objects are what
clang writes for those targets: `MH_SUBSECTIONS_VIA_SYMBOLS`, weak private
externs (under `-fvisibility-inlines-hidden`), `__compact_unwind`, DWARF 4
in `__DWARF` with Apple's accelerator tables. 1,462 compiles, 8 left out
of the archives: 4 x86-64 BLAKE3 `.S` files written for ELF; `Path.cpp`
for both (`Unix/Path.inc` takes a Darwin path on `statvfs`); arm64's
`APFloat.cpp` (glibc's `uint64_t` is `unsigned long`, Darwin's
`arm_acle.h` wants `unsigned long long`) and `xxhash.cpp` (clang 21
crashes on it for this target). 32 libraries, each archived three ways: `llvm-ar qc` then
`llvm-ranlib` (CMake's rules), `llvm-libtool-darwin -static`, and
`llvm-libtool-darwin` of both architectures' objects (a universal file
of two archives). 160 archives, 4.29 GiB.

### Darwin archives and the `libtool` personality (7.1)

The BSD and Darwin writers of 6.1 (`turbonop_archive::unix`) already wrote
`llvm-ar`'s Darwin dialect: `#1/` names, `__.SYMDEF` (`__.SYMDEF_64` past
32 bits), each member's data padded to 8 bytes with `\n`, and in
deterministic mode each name's copies dated 1, 2, ... (`llvm-ar`'s unique
timestamps, for the debug map). What was added:

- **Mach-O members' index** (`unix::symbols`, `llvm-ar`'s rules: external,
  not stabs, not undefined; private externs and commons listed; a
  universal file is not an object).
- **A Darwin table without symbols**: `llvm-ar` writes `__.SYMDEF` even
  when no member is an object, and then without the three NULs it puts in
  an empty table of an archive with objects (the writer's index given as
  `None`, no member an object, rather than an empty list).
- **The `libtool -static` personality** (`turbolib` run as
  `llvm-libtool-darwin` or `libtool`, or `turbolib libtool`):
  `llvm-libtool-darwin`'s command line (`-static`, `-o`, `-D`/`-U`,
  `-filelist file[,dir]`, `-arch_only`, `-l`/`-L` with its search
  directories, `-dependency_info`, `-no_warning_for_no_symbols`,
  `-warnings_as_errors`, `-syslibroot`), its messages, archives and
  universal files flattened, members grouped by architecture as it groups
  them, the duplicate-name and no-symbols warnings, and several
  architectures written as a universal file (`turbonop_macho::fat_layout`:
  `FAT_MAGIC`, each archive slice aligned to 8 bytes for 64-bit members,
  arm64 last, as `MachOUniversalWriter.cpp` sorts them).
- **Apple's own `libtool` and `ranlib`** (cctools: `__.SYMDEF SORTED`,
  their own padding) aren't emulated: they can't be run here to measure
  (building cctools-port wasn't permitted in this session). The reader
  takes their tables; the personality writes as `llvm-libtool-darwin`
  does, under either name.

| Check | Result |
|---|---|
| `roundtrip_unix -llvm` on the corpus's 160 archives (4.29 GiB, 4,278 members; universal files slice by slice, and their headers rebuilt) | 160 of 160 written back byte for byte, every index computed from the members as `llvm-ar` computes it, 10.4 s |
| `darcompare.py`: 41 command lines (11 of `llvm-ar`/`llvm-ranlib` on Mach-O members, 30 of `llvm-libtool-darwin`: options, errors, warnings, `-l`, `-filelist`, `-arch_only`, `-dependency_info`, universal inputs and outputs, `-U`) with the real tools and with turbolib | 41 of 41 the same: every file left, standard output, standard error, exit status |
| `relib.py`: every archive of the corpus remade by its own commands with turbolib in place of the three tools | 160 of 160 byte for byte |
| speed (`relib.py --time`: all 160 archives' commands, one after another, best of 2) | the real tools 20.16 s, turbolib 14.20 s: 0.70× |

### The Mach-O object model (7.2)

`turbonop-macho-object` reads an `MH_OBJECT` (32- and 64-bit, either byte
order) into load commands, segments and sections (bytes or zero-fill,
relocations decoded, scattered ones kept exactly), symbols, the string
table, the indirect symbol table, and link-edit data (data in code,
optimization hints), and writes it back: into the layout read while every
part keeps its size, else afresh as LLVM's `MachObjectWriter` lays an
object out (sections in order at their alignment, zero-fill last; each
section's relocations; link-edit data; the indirect symbols; the nlists in
LLVM's order, locals then external definitions then undefined names, each
sorted by name; the string table as `StringTableBuilder` builds it,
reversed-name order with shared suffixes). Edits: `retain_symbols`,
`sort_symbols`, `retain_sections`, `assign_addresses` and `move_sections`
(moving what the model holds with each section: symbols, scattered values,
the addresses x86-64, arm64, arm64_32, and i386 local relocations encode
in the bytes, `__eh_frame`'s PC-relative pointers that no relocation
covers, data in code, hints), and `cut` (ranges taken out of sections,
everything after them moved back: what folding uses).

| Check | Result |
|---|---|
| the corpus's objects, loose and in its archives (5,732 objects, 5.5 GiB, 13.3 s on 8 threads) | 5,732 written back byte for byte; 5,732 laid out afresh byte for byte (the writer reproduces LLVM's layout exactly); 5,732 moved and moved back to the same bytes; 8,925,796 local relocations' addresses decoded, all inside their target sections |
| 23 crafted objects (`crates/formats/macho-object/corpus/build.sh`: exceptions, TLS, `__mod_init_func`, weak definitions and imports, commons, i386 scattered relocations, armv7, arm64_32, assembly with `SIGNED_1/2/4`, local `SUBTRACTOR` pairs, `ADDEND`, `POINTER_TO_GOT`, hints, data in code, stubs, `N_INDR`, `.alt_entry`, another segment's zero-fill, `LC_LINKER_OPTION`, a universal file) | all round-trip and lay out afresh byte for byte |
| a section removed (`remove_section`: built with and without a 100-byte `__TEXT,__pad`), against LLVM's object built without it | 6 of 7 byte for byte (x86-64, arm64, i386, arm64_32, C and C++ with exceptions, TLS, and DWARF); armv7's instruction encodings aren't moved (reported) |

What the model can't see: arm32 and PowerPC instruction fields; references
inside a section the assembler resolved without a relocation (inside one
atom, which `cut` never splits).

### Folding (7.3, first version)

`turbonop_fold::macho` (run by the `ar` and `libtool` personalities with
`--fold=identical`, `--pull=preserve|relaxed`) folds identical weak
definitions. The module's documentation has the details; in short:

- **Units.** Mach-O has no COMDATs. A unit is an atom (a section of an
  object marked `MH_SUBSECTIONS_VIA_SYMBOLS`, split at its symbols that
  aren't `N_ALT_ENTRY`, as ld64 and ld64.lld split it) whose external
  symbols are all weak definitions (`N_WEAK_DEF`; inline functions,
  template instantiations, vtables, typeinfo, inline variables), with its
  relocations, its symbols, and its `__compact_unwind` entries. LLVM's
  arm64 section-start labels (`ltmp0` and on) belong to no atom: they stay
  at their section's start.
- **What folds** is ELF's rule: every definition of the names is a copy,
  and under `--pull=preserve` the first definer has no side effects
  (initializer or terminator sections, Objective-C lists,
  `LC_LINKER_OPTION`, sections of names the linkers give no meaning); a
  unit naming what stays in its member stays. **Initializer order**:
  initializers are `__mod_init_func` entries, atoms without symbols, which
  never move, so each member keeps its initializers in their order (and
  the members load in their order: below).
- **Rewriting.** The first copy goes to a synthesized member (one per set
  of givers and environment: CPU type and subtype, header flags,
  `LC_BUILD_VERSION`), with its unwind entries; alignment gaps between
  its units are atoms of their own (`l_turbolib.pad`), so every unit
  keeps its size. Givers lose the atoms (`Object::cut`: everything after
  them moves back, local relocations and `__eh_frame` pointers with it),
  their definitions become weak undefined references, and they gain a
  strong undefined reference to the synthesized member's anchor.
- **The alias technique's Mach-O counterpart, and a deviation from ELF's.**
  ld64.lld resolves an object's undefined names in symbol-table order as
  it loads the object, loading an archive member the moment a name meets
  a lazy archive symbol (recursively), and a weak reference loads one as a
  strong one does (`SymbolTable::addUndefined`). So, unlike ELF, a giver's
  weak references alone don't keep another library's copy out, and when a
  synthesized member loads decides the order in which other members do.
  What keeps both:
  - **the giver's undefined names in three runs**: its original ones, in
    LLVM's order (sorted), which load what they loaded, in the order they
    did; then its anchors (`~turbolib.anchor.`: `~` sorts after the names
    compilers make), which load the synthesized members, whose own
    undefined names were all the givers' too and are resolved by then;
    last the moved names, out of LLVM's order, defined by then. (A first
    version put the anchors first, as for ELF: the synthesized members'
    references then loaded members early, and four of `llvm-nm`'s 20
    initializers ran in another order on arm64.)
  - **synthesized members first** in the archive (ELF puts them last), so
    their index entries are the linker's before a member loaded while the
    archive's index is being read looks for its anchor.

  The anchor is a private external absolute (as ELF's is a hidden
  absolute), but ld64.lld makes no absolute symbol weak, so two libraries'
  anchors must never share a name: the name hashes the synthesized
  member's contents and the library's file name (`Options::salt`).
- **Debug information**: a giver's DWARF relocations into what it lost are
  removed and their places zeroed, so `dsymutil` (which reads the DWARF
  from the archive member through the program's debug map) finds no
  address for those DIEs and drops them, as it drops every copy but the
  linked one. (Since 7.4 the places are all ones, and synthesized members
  carry the DWARF: see below.) The members' dates: in deterministic mode a synthesized
  member is dated 0 with a unique name (`__turbolib.N.o`), which the debug
  map can name.
- **What stays**: units reaching a local symbol outside them (string
  literals' `l_.str`, `static` functions), units with an LSDA, an FDE, a
  local (section-relative) relocation, data in code, or hints, as `--stats`
  lists.

`turbonop_verify::macho` (`turbolib verify` on Darwin and BSD archives of
Mach-O objects) checks a folded library against the original, written
apart from the engine (its module documentation lists what it checks).

**Results** (the Mach-O corpus, WSL, 8 threads, at low priority):

| Check | Result |
|---|---|
| `--fold=identical --stats` of every library's objects, as `libtool -static` (32 libraries per architecture) | arm64: 387,904 units; 49,479 distinct ones with copies in two or more members; 36,371 folded (169,650 copies) into 5,183 synthesized members; 9.2 MB of units removed, 10.6 MB of synthesized members written. x86-64: 40 folded (345 copies) into 32 |
| ... what stayed (copies), arm64 | 173,616 with no copy in another member; 28,916 calling a name of their member that stays; 13,439 whose first definer has side effects (`--pull=preserve`: LLVM's `cl::opt` initializers); 1,759 whose names have other definitions; 522 whose other copies stayed; 2 reaching a local symbol outside them |
| ... x86-64 | 212,881 with an FDE: clang writes `__eh_frame` FDEs for every x86-64 function besides its compact unwind entries, and units with FDEs don't fold yet (the main thing left for x86-64) |
| size (`relib.py --options=--fold=identical`: every archive remade by its own commands) | the `llvm-ar` archives 1,536,552,752 bytes to 1,521,016,080 (1.0% smaller); the `libtool` ones (with the universal files) 3,073,107,040 to 3,042,033,696. The DWARF stays in the givers, and synthesized members carry symbol tables of their own |
| `turbolib verify` of the 128 single-architecture archives against the originals | 128 pass (the universal files aren't read by `verify`) |
| `relink.py`: `llvm-nm` and `llvm-readobj` for arm64 and x86-64 linked by ld64.lld against the original and the folded `llvm-ar` archives | 4 of 4 equivalent: the same original members loaded in the same order (527, 529, 403, 404; plus 5,066, 31, 4,409, 24 synthesized ones), the same symbols but the anchors, every function's code the same (170,231, 171,038, 162,460, 163,266, branch targets by name), the same initializers in the same order (20, 20, 24, 24), the same section sizes but arm64 `llvm-readobj`'s `__unwind_info` (0x322d8 to 0x312cc bytes) |
| `fixture.py`: two libraries sharing inline functions, templates, vtables, a static local, TLS, exceptions, and initializers, arm64 and x86-64, `-O0` and `-O2`, both library orders | 16 of 16 checks pass (`verify` of each folded library, and each link equivalent as above, initializers in order) |
| determinism: `libLLVMSupport.a` and `libLLVMCore.a` folded with `-j 1`, `-j 3`, `-j 8` | the same bytes |
| speed (`relib.py --time --options=--fold=identical`: all 160 archives' commands, best of 2) | the real tools 22.41 s, turbolib 101.94 s: 4.55× (0.70× without folding); not profiled |

What `relink.py` can't prove: nothing was run; `adrp`/`add` pairs aren't
followed to what they address (their shapes are compared), nor data's
bytes, nor DWARF (none is moved); and the links are ld64.lld's alone.

What was found on the way:

- **The order of a member's undefined names** decides the order members
  load in with ld64.lld. The first version put the anchors first (as
  for ELF): every original member still loaded, but four of `llvm-nm`'s
  20 initializers (`libLLVMCore.a`'s) ran in another order on arm64.
  Anchors after the original names, but before the moved ones, fixed the
  order; four extra members (`DwarfTransformer.cpp.o` and three it
  pulled) then loaded, because a synthesized member's own reference to a
  name moved into another synthesized member was looked up before the
  anchor that loads that one. Synthesized members now order their names
  the same way.
- **Weak references stay weak**: a synthesized member's reference to a
  name every copy referred to weakly (`__gthread`'s `pthread_*`) is weak
  too, or the program's import isn't.
- **Alignment gaps**: data units of mixed alignment left gaps in a
  synthesized member that the unit before took into its atom; gaps are
  atoms of their own now.
- **A range list's end at a section's end** (`__debug_ranges`) was taken
  for the next section's first atom, and its relocation removed when that
  atom moved: an address is now looked for in the section its relocation
  names.

### FDEs, LSDAs, DWARF, and `compare-images` (7.4)

- **x86-64's FDEs and LSDAs move with their units.** A unit's `__eh_frame`
  FDEs (clang writes one for every x86-64 function; LLVM writes their
  pointers PC-relative with no relocation) go into the synthesized member
  after copies of their CIEs (personalities by name, deduplicated), their
  pointers set to where the atoms are; its LSDAs (the atoms of
  `__gcc_except_tab` only its unwind entries and FDEs name) move as atoms
  of the unit, the unwind entries' LSDA fields local relocations to them.
  Givers lose the records and the atoms. A unit's identity covers its
  FDEs (pointers by atom and offset) and LSDAs (their `GCC_except_tableN`
  labels, numbered per object, left out). **A function's alignment
  padding** (the bytes after its end by its one unwind entry, up to the
  next atom, with no relocation or symbol in them) isn't part of its
  identity either: x86-64's code is aligned to 16 bytes, so a copy that
  ends its section and one that doesn't differ only there; synthesized
  members pad code with NOPs. `verify` hashes FDEs and LSDAs with the
  functions they are for, and leaves padding out the same way.
- **Givers' DWARF moves with their code.** What the cut can't move (what
  no relocation holds) is adjusted (`turbonop_fold::macho::adjust`): the
  line program is decoded into rows, the rows of code cut out dropped, the
  rest moved, and encoded again as LLVM's `MCDwarfLineAddr` encodes it
  (`turbonop_fold::dwarf::line`: the corpus's 1,393 line programs decode
  and encode back to the same bytes); DWARF 4's range and location list
  entries move to where their addresses went (a range of lost code
  becomes empty), relocated ones keeping their relocations (the cut would
  have taken a range's end at the start of what it cut for the start of
  what was cut); the unit's `DW_AT_low_pc` stays its section's start (it
  was tombstoned with the atom there before), its `DW_AT_high_pc` shrinks.
  A removed debug relocation's place is all ones (0 is an address of the
  object: `llvm-dwarfdump --verify` reported overlapping ranges). One unit
  of DWARF 2 to 4 per object is handled; anything else (DWARF 5's lists,
  `__debug_aranges`, several units) keeps the giver whole. **This fixed a
  7.3 bug**: givers' line rows, list entries, and unit lengths after a cut
  named the old addresses.
- **Synthesized members carry their units' DWARF**, built by the module
  that builds ELF's (`turbonop_fold::dwarf`, now the crate's), which sees a
  Mach-O member's code as its atoms: an address is its section and offset,
  located in an atom; the moved functions' DIEs, their lists, and each
  moved atom's rows as a sequence of their own (clang writes one sequence
  per section). As LLVM writes Mach-O DWARF: addresses of moved code are
  local `UNSIGNED` relocations, offsets into other debug sections plain
  values, anything else the tombstone. **Deviation from ELF**: dsymutil
  keeps only what the linked code's DIEs reach, so with classes as
  declarations a class only folded functions named had no definition in
  the dSYM (1,391 of 122,114 in `llvm-nm`'s); a Mach-O synthesized unit
  keeps whole the classes its code names (through pointers, references,
  qualifiers, typedefs, arrays) and those its functions are members of,
  what those name declarations again. Apple's accelerator tables aren't
  written (dsymutil makes its own; an lldb reading the objects without a
  dSYM indexes them itself).
- **`turbolib compare-images` for Mach-O** (`turbonop_verify::macho::image`):
  functions and data by content (fixups by what they name, padding left
  out, arm64's `adrp` completing every later load and store of its page,
  data's PC-relative words such as an LSDA's type table), symbols,
  initializers in order, unwind information per function (compact
  encodings, personalities, LSDAs, DWARF-mode FDEs), imports, and the DWARF
  of each image's dSYM by the ELF comparison's rules, now generic, with
  cross-unit references (dsymutil's type uniquing) resolved by identity
  and a type's members compared as a set. Mach-O symbols have no sizes: a
  datum's extent runs to the next symbol, so data are compared over the
  shorter of the two extents, and an address past a datum's bound (that
  shorter extent) is named by its contents. `relink.py` and `fixture.py`
  use it (with `dsymutil --linker=classic --verify-dwarf=none`: Apple's
  dsymutil uses the classic linker; this LLVM's defaults to the parallel
  one, and clang 21's `-O2` objects fail its input verification, after
  which it writes nothing).

| Check | Result |
|---|---|
| `--fold=identical --stats` (as `libtool -static`, 32 libraries per architecture) | x86-64: 36,348 folded (169,617 copies) into 5,199 synthesized members (7.3: 40, 345 copies); arm64 as in 7.3, 36,371 (169,650) into 5,183 |
| ... DWARF | every folded unit's moved (36,348 and 36,371; 0 dropped), 36,345 and 36,369 root DIEs; 88.0 and 88.7 MB of synthesized members' DWARF (14.9 MB with classes as declarations, 6.07 GB with every class whole) |
| size (`relib.py --options=--fold=identical`) | the `llvm-ar` archives 1,536,552,752 bytes to 1,676,251,064 (9.1% larger); the `libtool` ones 3,073,107,040 to 3,352,503,664. The givers keep their DWARF (the copies' DIEs, tombstoned), and synthesized members now carry DWARF of their own |
| line programs decoded and encoded again (`macho_lines` example, 1,402 objects) | 1,393 of 1,393 with a line table the same bytes |
| `turbolib verify` of the 128 single-architecture archives | 128 pass (FDEs and LSDAs with their functions; givers' line rows, list entries, and unit lengths by what they name) |
| `fixture.py` (now with exceptions folding on x86-64, and `compare-images` with dSYMs) | 16 of 16 |
| `relink.py`: `llvm-nm` and `llvm-readobj`, arm64 and x86-64, ld64.lld, `compare-images` with dSYMs | the original members loaded in the original order in all 4 (527, 529, 403, 404; plus 5,066, 5,088, 4,409, 4,430 synthesized). Not equivalent in every category; what's left, per program (`llvm-nm` arm64, x86-64; `llvm-readobj` arm64, x86-64), of 177,298 / 178,153 / 164,322 / 165,175 functions and data and 170,421 / 171,228 / 162,561 / 163,368 live subprograms: **code** whose operand names other data 2, 3, 24, 13, and data whose bytes differ 2, 1 (size), 1, 0: references past a local constant to the data that follows it, which a symbol with no size can't bound (`DefaultFloatSpecs`, `PoisonMaskElem`, `CastResults`; the bytes are the same, the bound comparison cuts them at another place); **unwind information** 1, 0, 2, 0 (`RTTIRoot::anchor` has encoding 0 in the original's `__unwind_info` and a frameless one in the folded; not yet explained); **subprograms whose DIEs differ** 9, 9, 1, 1, spot-checked as another unit's copy (`SmallString<0>::~SmallString`'s `DW_AT_decl_file` is `XCOFF.h` in `ArchiveWriter.cpp`'s copy, `SmallString.h` in the linked one's, as for ELF in 6.6; not all proven: there is no `witness.py` for Mach-O yet); **type definitions** only in the original 9, 9, 11, 11 (of 127,734 / 127,967 / 121,355 / 121,578 distinct), and 38 / 114, 38 / 115, 21 / 64, 21 / 66 with contents only in one (which units' versions of a class template dsymutil keeps follows which units' DWARF is in the link). Expected: 8,162 / 8,143 / 3,617 / 3,608 subprograms described by another unit's copy (the same DIEs and rows), 58 type definitions only in the folded (a synthesized unit built from another member's defines what the linked copy's declared), 57 / 57 / 25 / 26 with more members, the discarded copies' LSDAs the linker keeps (only in the original), `__eh_frame` larger by a CIE per synthesized member (ld64.lld keeps each object's CIEs, 0x20d90 for 0x3198 bytes in `llvm-nm` x86-64; the FDEs themselves are dropped for functions with compact unwind) |
| speed | `relib.py --time --options=--fold=identical` (all 160 archives' commands, best of 2, the machine otherwise idle): the real tools 4.96 s, turbolib 17.63 s, 3.55× (3.93× before this section's last changes: definitions and users found once, by hash; a worklist for what stays; no cloning while sorting synthesized members); without folding 0.82×. 7.3's 22.41 s for the real tools was measured on a busy machine. `libLLVMCore.a` (arm64, 86 members, 104,470 units): reading 0.03 s, choosing 0.10 s, rewriting givers and reading DWARF 0.33 s (2.7 s on 8 threads), synthesizing 0.15 s, against 0.10 s for `llvm-libtool-darwin`. The same bytes with `-j 1`, `-j 3`, `-j 8` (`libLLVMCore.a` arm64, `libLLVMSupport.a` x86-64) and from run to run |

What it can't prove: nothing was run (lldb isn't in this LLVM build:
no debugger sessions were compared); the links are ld64.lld's alone; the
dSYMs are this LLVM's dsymutil's.

### Givers' DWARF pruned (7.5)

- **Givers lose the moved copies' DIEs** (`turbonop_fold::macho::prune`,
  after the cut and `adjust`), instead of keeping them tombstoned. A DIE
  below the unit or a namespace is an entity, kept or removed whole.
  Dead: a subprogram or variable entity some of whose debug relocations
  named lost code (tombstoned, or naming a moved name: x86-64's are
  external) and none anything kept, without `DW_AT_const_value`, whose
  lists are all empty after `adjust`. Also removed: what only the dead
  reach (references and location expressions, transitively) when it is an
  unnamed type (pointers, qualifiers, arrays, subroutine types) or a
  subprogram without an address (declarations, abstract instances), and
  namespaces left empty. Everything else stays, and everything a kept
  entity refers to (a dead subprogram a kept call site names stays,
  tombstoned). `__debug_info` loses the subtrees (`Object::cut`), every
  kept reference, string offset, and list offset is set again,
  `__debug_str` loses the strings nothing kept names,
  `__debug_ranges`/`__debug_loc` the lists nothing kept names and the
  entries the cut emptied, and Apple's four accelerator tables the entries
  of removed DIEs (written again as LLVM's `AppleAccelTableWriter` does:
  the corpus's 5,800 tables read and written back byte for byte by the
  `macho_apple` example; with its bucket count, unless that would grow
  the table: then the original's). Anything not handled (DWARF 5, several
  units, references in expressions, `DW_FORM_ref_udata`, sections not
  known) keeps the giver's DWARF as 7.4 left it, counted (none in the
  corpus).
- **Named types stay.** The first version also removed named types only
  the dead reached; compared with 7.4's folded links, the dSYMs then
  lacked 2 type definitions per link (`std::ratio<1000000000, 1>` and
  `std::ratio<1000000, 1>`; and on x86-64 `llvm-readobj` one class with
  other contents): a moved `std::chrono` function's class names them as
  template arguments, its synthesized member holds them as declarations,
  and dsymutil (classic, ODR uniquing) had kept a giver's definition that
  nothing in the dSYM referred to. Why it keeps it wasn't established
  then (7.6 found it: an earlier `using namespace std::chrono` keeps the
  namespace whole); named types were kept since.
- **`verify`** checks pruned DWARF apart from the engine
  (`turbonop_verify::macho::pruned`): the two DIE trees aligned, only
  whole subtrees missing below the unit and namespaces; every kept DIE the
  original's (abbreviation, bytes, relocations, strings by content, lists
  by what they name, references to the matches of the original's
  targets, `DW_AT_sibling` to its subtree's end); every removed one dead
  code's, an unnamed type or address-less subprogram without
  relocations, or a namespace of such; the accelerator tables the
  original's entries of kept DIEs, each hash its name's, each findable
  through its bucket.
- **Sharing class definitions between synthesized members** (a class
  whole in one, a declaration in the others) wasn't done: it isn't correct
  for dsymutil's pruning. dsymutil keeps a definition only through the
  live DIEs of its own object (as far as seen here: see the previous
  point), and a synthesized member is loaded (by a name of the index, not
  only through givers' anchors) and dead-stripped independently of the
  others: the one holding the definition may be absent, or have no live
  code, while another's code that names the class is live. Even "the
  member holding the definition has a function this one's code calls"
  fails when that function's copy is coalesced with another library's.
  Each synthesized member stays self-sufficient.

| Check | Result |
|---|---|
| `--fold=identical --stats` (as `libtool -static`, 32 libraries per architecture) | every giver's DWARF pruned (675 arm64, 667 x86-64; none kept as they were): 169,502 / 169,450 dead DIEs removed (134 / 134 kept, named by kept DIEs), 43,579 / 43,337 others only they reached; 24.8 MB of debug sections per architecture (28.2 MB when named types went too) |
| size (`relib.py --options=--fold=identical`) | the `llvm-ar` archives 1,536,552,752 bytes to 1,626,635,896 (5.9% larger; 7.4: 1,676,251,064, 9.1%; 7.3, without DWARF in synthesized members: 1,521,016,080, 1.0% smaller); the `libtool` ones 3,073,107,040 to 3,253,273,328 (7.4: 3,352,503,664). With named types removed too: 1,619,914,792 |
| what synthesized members' DWARF is (`libLLVMSupport.a` arm64: 706 members, 6.37 MB) | `__debug_str` 3.65 MB, `__debug_info` 1.92 MB (of it whole class definitions 1.48 MB: 2,325 of 1,115 distinct classes, 0.37 MB once each), `__debug_line` 0.41 MB, `__debug_abbrev` 0.32 MB; per architecture 88.7 / 88.0 MB, as in 7.4 |
| accelerator tables (`macho_apple` example, the corpus's objects) | 5,800 of 5,800 read and written again byte for byte |
| `turbolib verify` of the 128 single-architecture archives | 128 pass (pruned DWARF checked as above) |
| `fixture.py` | 16 of 16 |
| `relink.py` (4 links, ld64.lld, dSYMs by `dsymutil --linker=classic`) | against 7.4's folded links (`compare-images` of each folded image with its dSYM): 4 of 4 equivalent, no failures (the same functions, data, symbols, initializers, unwind information, imports, live subprograms, variables, and 127,832 / 128,067 / 121,429 / 121,654 type definitions). Against the originals: the original members loaded in order, and the same categories and counts as 7.4 (type definitions only in the original 9, 9, 11, 11) |
| determinism | `libLLVMCore.a` arm64, `libLLVMSupport.a` both, `libLLVMObject.a` arm64 with `-j 1`, `-j 3`, `-j 8`: the same bytes |
| ELF | `libLLVMSupport.a`, `libLLVMCore.a`, `libLLVMObject.a` (the clang corpus) folded by 7.4's and this build: the same bytes (no shared code changed) |
| prune's tests | a unit emitted whole and without what goes, compared byte for byte (`__debug_info`, `__debug_str`, relocations, the accelerator table); twins, offsets, bucket counts, NUL search |
| speed (CPU, `-j 1`, 7.4's build and this one alternating, 3 runs each; the machine shared with another agent's ELF runs, so only the ratio is meaningful) | `libLLVMCore.a` arm64 +23%, `libLLVMSupport.a` x86-64 +26%: slower. Pruning reads every giver's DWARF (7.4 read only survivors'); single-threaded on `libLLVMCore.a` it is 0.69 s of 1.56 s of giver rewriting (walking the DIEs 0.18 s; the rest lookups, strings, lists, accelerator tables, a second cut). Not yet won back |

### What dsymutil keeps, and synthesized members' classes from their givers (7.6)

**dsymutil's rules** (the classic linker, Apple's; read in LLVM's
`llvm/lib/DWARFLinker/Classic/DWARFLinker.cpp` and
`DWARFLinkerDeclContext.cpp` at the corpus's LLVM, and checked with this
LLVM's `dsymutil --linker=classic` on small programs):

- **Per object, from its own roots.** `lookForDIEsToKeep` walks every DIE
  of each unit in file order from the unit's DIE. Roots (`shouldKeepDIE`):
  subprograms and labels whose `DW_AT_low_pc` relocation is in the debug
  map (`shouldKeepSubprogramDIE`); variables and constants outside
  functions with `DW_AT_const_value`, or with a location relocated into
  the debug map (`shouldKeepVariableDIE`); base types,
  `DW_TAG_imported_module`, `DW_TAG_imported_declaration`, and
  `DW_TAG_imported_unit`, always. A kept DIE keeps its children (the keep
  flag passes down), its ancestors (`lookForParentDIEsToKeep`), all the
  children of an ancestor that is a class, structure, union, enumeration,
  subprogram, lexical block, subroutine type, or common block
  (`dieNeedsChildrenToBeMeaningful`), and what every reference attribute
  but `DW_AT_sibling` names, with its children (`lookForRefDIEsToKeep`). A
  DIE already kept isn't walked again. References are followed only
  within the object (its units): an object's definition is in the dSYM
  only if that object's own roots reach it. A definition is not kept
  because it is "found in a live object".
- **ODR uniquing, per link.** Each named type, namespace, member, and
  external subprogram in named scopes has a declaration context
  (`getChildDeclContext`: the parent's, the tag, the linkage name or name,
  and but for namespaces the byte size, the resolved `DW_AT_decl_file`,
  and `DW_AT_decl_line`; a declaration has no size or file, so its
  context isn't its definition's). The first complete DIE of a context
  kept, in debug-map order, becomes its canonical one
  (`markODRCanonicalDie`; complete: not a declaration, and no member
  reaching, through members, pointers, references, and typedefs, an
  incomplete DIE: `updateChildIncompleteness`,
  `updateRefIncompleteness`). An ODR reference (`DW_AT_type`,
  `DW_AT_containing_type`, `DW_AT_specification`, `DW_AT_abstract_origin`,
  `DW_AT_import`, `DW_AT_LLVM_alloc_type`; `isODRAttribute`) to a context
  that has one isn't followed, and is pointed at it when cloned
  (`cloneDieReferenceAttribute`). An incomplete definition is never
  canonical, so it is kept from every object that reaches it (the
  original `llvm-nm` arm64 dSYM has 18 definitions of `llvm::StringRef`).
- **Why a giver's class definition nothing referred to was in a dSYM
  (7.5).** An always-kept `DW_TAG_imported_module` keeps the namespace it
  names through a dependency walk, with every child, unless something
  had kept the namespace before it in file order. In
  `ArchiveWriter.cpp.o`, `llvm/Support/Chrono.h`'s two `using namespace
  std::chrono` (at 0xeb81 and 0xec2e, inside namespace `llvm`) come before
  the `std::chrono` namespace DIE (0x3786e): in a link where nothing of
  the object reaches into `std::chrono` first, every duration of it is in
  the dSYM, with the `std::ratio` definitions they name. A small program
  (`namespace ns` with classes only dead code names, and `using namespace
  ns`) shows dsymutil keeping all of them; with the namespace's DIE kept
  before the import (a child of it an always-kept import), none.

**What follows for folding:**

- **Givers may lose named types no DIE dsymutil can keep reaches.** A
  giver's named type only dead code reaches (after 7.5's pruning) can be
  kept by dsymutil only as a child of a namespace an import names (or a
  descendant of one). `prune` now removes named types too, but those
  inside a namespace something refers to; `verify` checks the same rule.
  That is no change to any dSYM: a removed type was one no kept DIE
  reached. (The dead entities inside an imported namespace went in 7.5
  already: in a link that keeps such a namespace whole, the original's
  dSYM had their DIEs, without addresses, and what only they named.)
- **With `--debug-types=shared`, a synthesized member holds as
  declarations the classes its givers define** (the default,
  `--debug-types=complete`, keeps 7.5's whole classes: see the next
  point). A synthesized member is loaded whenever one of its givers is
  (by the giver's anchor). `turbonop_fold::macho::reach` works out, for
  each giver after its cut, the class definitions it puts in the dSYM of
  every link that loads it with all its code (no `-dead_strip`): its
  roots (DIEs whose relocations still name what it holds), what dsymutil
  keeps from them by the rules above, and the target of each ODR
  reference to a DIE that may have a declaration context (dsymutil keeps
  that from this object, or an earlier object's definition is the
  canonical one), but nothing beyond such a target (another object's
  version may be the dSYM's, and what that version names may differ),
  nor a namespace's other children. Keys are dsymutil's context keys
  (`turbonop_fold::dwarf::key`: tag, name, byte size, file by directory
  and name, line, and the parent's key). A class the moved code names,
  which 7.4 kept whole, is a declaration when every giver of the
  synthesized member defines it so.
- **What isn't kept: the versions.** dsymutil keeps one version of a
  class template specialization per object that reaches it while it is
  incomplete, and the first complete one, and which ones are complete
  depends on what earlier objects made canonical (a member reaching a
  type whose context is already canonical isn't followed, so doesn't
  make it incomplete). Any change to what a synthesized member holds
  changes that cascade. In the corpus, `llvm::gsym::SourceLocation` had
  `FunctionInfo.cpp.o`'s definition in the original's dSYM and
  `Symbolize.cpp.o`'s (an earlier object's) in the folded one's, though
  both links load the objects in the same order and the giver's
  surviving `FunctionInfo::lookup` still names it: `Symbolize.cpp.o`'s
  version was incomplete in the original link and complete in the folded
  one. 7.4's whole classes changed versions this way too (the classes
  "with contents only in" one image of 7.4's table).
- **Strings named once are inline** (`DW_FORM_string`) in a synthesized
  member: 4 bytes smaller each, and no change to the dSYM (dsymutil
  writes every string into its own table).

Tried and not kept:

| Variant | `llvm-ar` archives | `llvm-nm` arm64: types only in the original / with contents only in the original / only in the folded |
|---|---|---|
| 7.5 (classes the code names whole) | 1,626,635,896 | 9 / 38 / 114 |
| reach followed to the end (through the classes ODR references name) | 1,476,852,664 | 21 / 516 / 4 |
| reach to ODR targets and their ancestors | 1,522,627,136 | 4 / 134 / 52 |
| reach to ODR targets (kept) | 1,525,594,296 | 4 / 133 / 54 |
| ... and a class declared only if every giver's has its members | 1,597,908,384 | 9 / 112 / 112 |
| ... and roots only strong definitions (a weak one's copy may be another object's) | 1,573,510,800 | 9 / 69 / 92 |
| ... both | 1,610,137,096 | 9 / 58 / 114 |

None of these reproduces the original's versions: the variants trade
categories, and the ones that keep more classes whole (larger) do no
better than 7.5 overall. The variant kept, as `--debug-types=shared`,
loses the fewest definitions. The default stays 7.5's classes
(`--debug-types=complete`), with the two changes that leave every dSYM as
it was: givers' named types pruned and strings inline. The relinks show
it: with the default, `compare-images` reports exactly 7.5's categories
and counts in all 4 links (expected ones too).

| Check | Result |
|---|---|
| size (`relib.py --options=--fold=identical`, and with `--debug-types=shared`) | the `llvm-ar` archives 1,536,552,752 bytes to 1,613,682,840 by default (5.0% larger; 7.5: 1,626,635,896, 5.9%) and 1,521,951,128 with `shared` (0.95% smaller; 1,525,594,296 before strings went inline); the `libtool` ones (with the universal files) 3,073,107,040 to 3,227,367,216 and 3,043,903,792 (7.5: 3,253,273,328). Synthesized members' DWARF, arm64: 84.1 MB by default (`__debug_info` 74.6, `__debug_line` 3.9, `__debug_abbrev` 3.3, `__debug_str` 1.7, `__debug_ranges` 0.7), 40.0 MB with `shared` (`__debug_str` 23.8, `__debug_info` 10.4, `__debug_line` 3.2, `__debug_abbrev` 1.9, `__debug_ranges` 0.7) before strings went inline; 7.5: 88.7 |
| `relink.py` (4 links, against the originals) | by default: exactly 7.5's categories and counts, expected ones too, in all 4 links. With `shared`: the original members loaded in order; code, data, unwind information, imports, and subprograms as 7.5 (the same categories and counts); type definitions only in the original 4, 4, 6, 6 (7.5: 9, 9, 11, 11); with contents only in the original 133, 132, 71, 70 (7.5: 38, 38, 21, 21), only in the folded 54, 54, 30, 31 (7.5: 114, 115, 64, 66) |
| `relink.py --dead-strip` (new: `-dead_strip`, as a Mac release build links) | against the originals linked the same way, by default: exactly 7.5's categories and counts in all 4 links. With `shared` (the build before strings went inline): the original members loaded in order; type definitions only in the original 95, 86, 94, 85 (7.5: 150, 141, 98, 89), with contents only in the original 125, 124, 100, 100 (7.5: 49, 49, 37, 38), only in the folded 57, 57, 41, 42 (7.5: 92, 93, 59, 61); code and subprograms as 7.5. Both settings lose definitions under `-dead_strip`: a giver's code that names a class may be stripped while the moved code stays |
| `turbolib verify` of the 128 single-architecture archives | 128 pass |
| `fixture.py` | 16 of 16 |
| determinism | `libLLVMCore.a` arm64, `libLLVMSupport.a` x86-64, `libLLVMObject.a` arm64 (as `libtool -static`) with `-j 1`, `-j 3`, `-j 8`: the same bytes |
| ELF | `libLLVMSupport.a`, `libLLVMCore.a`, `libLLVMObject.a` of the clang and gcc corpora folded by 7.5's build and this one: the same bytes |
| speed (by default; CPU, user + system, `-j 1`, as `libtool -static`, 7.5's build and this one alternating, 3 runs each, the first left out) | `libLLVMCore.a` arm64 10.90 and 11.00 s against 10.73 and 10.44 s (3% more); `libLLVMSupport.a` x86-64 2.74 and 2.60 s against 2.75 and 2.48 s (2% more, within the runs' spread). The named types prune removes, and counting a synthesized member's strings, cost a little; not profiled |
| speed (with `shared`; CPU, user + system, `-j 1`, as `libtool -static`, 7.5's build and this one alternating, 3 runs each, the first of each cold and left out; the machine's load about 4 from other work, so only the ratio is meaningful) | `libLLVMCore.a` arm64 9.30 and 9.20 s against 10.79 and 9.95 s (7% less: synthesized members' DWARF is smaller to build, which pays for walking every giver's DWARF once more in `reach`); `libLLVMSupport.a` x86-64 2.54 and 2.50 s against 2.43 and 2.41 s (4% more) |

What it can't prove: with `shared`, the giver-supplied classes hold only for links
without `-dead_strip` that load the synthesized member through a giver
(a giver's code that names a class may be stripped while the moved code
stays; a synthesized member loaded by its own name, with no giver, has
only declarations); the versions of classes in a dSYM aren't preserved;
the dSYMs are this LLVM's dsymutil's, and Apple's wasn't run.


### Plain archiving by default, and its speed (7.7)

**The default.** Folding Mach-O doesn't make archives smaller (5.0% larger
with `--debug-types=complete`, 0.95% smaller with `shared`: each
synthesized member carries its own DWARF, whole class definitions
included, while the givers keep theirs), and the goal is library size. So
Mach-O is archived plainly: as `llvm-ar`, `llvm-ranlib`, and
`llvm-libtool-darwin` archive it, byte for byte. How it is chosen: by
neither the personality nor the members' format. `fold` is `none` unless
an option (`--fold=identical` on the command line, or in
`TURBOLIB_OPTIONS`) asks for folding, in every personality (`lib`,
`llvm-lib`, `ar`, `llvm-ar`, `ranlib`, `llvm-ranlib`, `libtool`) and for
every member format, as for COFF and ELF: the defaults are the tools
turbolib replaces, permanently. An explicit `--fold=identical` (or
`--compact`, which for Mach-O also turns the size guard on, off by
default here) still folds a library
with Mach-O members (any member Mach-O: the Mach-O engine), experimental
and tested as before (7.3 to 7.6). Universal inputs to `libtool` are
flattened into their architectures' members and written as a universal
file of plain archives; a library mixing ELF and Mach-O members is
archived plainly too. The unit test
`unix::run::tests::macho` pins this: two Mach-O objects with an
identical weak definition, archived by `llvm-ar qc`, `llvm-ranlib`,
`llvm-ar rcs`, and `llvm-libtool-darwin -static` without options, give
the inputs as members byte for byte; `--fold=identical` gives a third,
synthesized member. (GNU `ar`'s personality refuses Mach-O members, as
before: its index of them isn't modeled.)

**What changed for speed** (all three personalities, ELF too):

- Member bytes are copied file to file by the kernel (`std::io::copy`
  between files, `copy_file_range` on Linux) from the mapped inputs,
  rather than written from the mappings: the inputs' pages are never
  faulted into the process (`turbonop_mmap::Mmap::file`,
  `output::Sources`). Windows keeps its chunked writer.
- A universal file's slices are written from the members (each slice's
  layout and the members' bytes as pieces), no longer built in memory
  first (each slice was a `Vec` the size of the archive, and its first
  member was copied to read its header).
- `libtool` maps each input once (it opened and mapped every object
  twice), and the index borrows its names from the mapped members (each
  name was its own allocation).
- `--stats` prints each stage's time in these personalities.

**Byte identity.** `relib.py` (every command of the corpus with turbolib
in the tools' place, deterministic mode, as the corpus was built): all
160 archives (both architectures as `llvm-ar qc` + `llvm-ranlib` and as
`llvm-libtool-darwin -static`, and the 32 universal files) byte for byte.
`perfar.py` compares every timed output with the Release tool's: none
differ.

**Speed** (`tools/turbolib/perfar.py`, WSL on this laptop: each archive's
corpus commands with the Release `llvm-ar`, `llvm-ranlib`, and
`llvm-libtool-darwin` of the corpus's LLVM and with turbolib, 3 rounds,
the order rotated from archive to archive, median per archive and the
medians summed; outputs written to ext4 with the inputs in the page
cache. Load average 1.2 to 1.4 from other work. Peak memory sampled every
millisecond: resident set (mapped input pages count) and private
(`RssAnon`)):

| | wall | CPU | peak RSS | peak private |
|---|---|---|---|---|
| 6 largest (1.40 GiB), `llvm` tools | 3.08 s | 3.06 s | 865 MiB | 454 MiB |
| turbolib, default threads | 1.82 s (0.59×) | 2.01 s (0.66×) | 122 MiB | 76 MiB |
| 6 largest, `llvm` tools (again) | 2.28 s | 2.25 s | 865 MiB | 454 MiB |
| turbolib, `-j 1` | 1.40 s (0.62×) | 1.39 s (0.62×) | 88 MiB | 42 MiB |
| all 160, `llvm` tools | 5.37 s | 5.29 s | 865 MiB | 454 MiB |
| turbolib, default threads | 4.05 s (0.75×) | 4.24 s (0.80×) | 126 MiB | 80 MiB |
| all 160, `llvm` tools (again) | 4.51 s | 4.41 s | 865 MiB | 454 MiB |
| turbolib, `-j 1` | 2.91 s (0.64×) | 2.81 s (0.64×) | 88 MiB | 42 MiB |

Per archive (the `-j 1` round): the universal `libLLVMCore.a` (425 MiB)
0.39 s against 0.99 s (`llvm-libtool-darwin` builds both slices in memory:
454 MiB private), `libLLVMMC.a`'s 0.085 s against 0.29 s; single
architectures are close, either way: `libtool` arm64 `libLLVMCore.a`
0.130 against 0.137 s, x86-64 0.25 against 0.38 s, and `llvm-ar qc` +
`llvm-ranlib` arm64 0.27 against 0.15 s (slower: writing varies by 2×
from run to run on this VHD; turbolib's `ranlib` only re-dates an archive
that is already what it would write, where `llvm-ranlib` writes it
again).
What can't be won: almost all the time is the kernel's copy of the
members into the page cache (system time), the same for both tools;
turbolib's index of `libLLVMCore.a`'s 86 members takes about 40 ms.
Threads don't help plain archiving here (the index is the only parallel
part, and the default rounds were the noisier ones), and cost 30 to 40
MiB more private memory (mimalloc's per-thread segments); a single-
architecture `llvm-ar` peaks at 10 MiB private against turbolib's 26 MiB
(`-j 1`; mimalloc's 32 MiB at start, see Phase 5). Not done (the scope is
a proof of concept): profiling the index stage, and a smaller start.

**ELF** (the same writer; checked, not worked on: the 5 largest
libraries of each build, `perfar.py --corpus elf`, 3 rounds, default
threads, every output byte for byte the real tool's):

| | wall | CPU | peak RSS | peak private |
|---|---|---|---|---|
| gcc build (7.41 GiB), GNU `ar qc` + `ranlib` 2.46 | 42.4 s | 36.8 s | 790 MiB | 612 MiB |
| turbolib | 8.5 s (0.20×) | 12.0 s (0.33×) | 674 MiB | 206 MiB |
| clang build (2.07 GiB), Release `llvm-ar qc` + `llvm-ranlib` | 2.01 s | 1.99 s | 569 MiB | 91 MiB |
| turbolib | 1.92 s (0.96×) | 3.47 s (1.74×) | 308 MiB | 156 MiB |

Against `llvm-ar` on ELF turbolib is level in wall time but takes more
CPU and private memory (the index reads every ELF symbol table on every
core); not profiled.

## What else could make ELF and Mach-O libraries smaller (2026-12-01)

Folding saves 1.0 to 2.4% on ELF and nothing on Mach-O, because DWARF
isn't per function. This study measured where the bytes of the ELF and
Mach-O corpora are, and what could remove them. It implemented nothing in
turbolib. The tools are in `tools/turbolib/unix-size` (WSL, this laptop).
**Measured** means the bytes were counted, or the transformation was
done and its output measured. **Estimated** means computed from measured
parts, with the assumption stated.

### Where the bytes are

`elfscan.py` and `machoscan.py` count every byte of every member: each
section, the ELF headers and section header tables, padding, and the
archive's index and headers. For ELF the corpora are all 265 libraries
of each build (6.1, 6.6). For Mach-O it is the 32 `llvm-ar` arm64
archives (7.1). x86-64 is within a point of arm64 everywhere.

| Share of library bytes | gcc (23.74 GB) | clang (7.98 GB) | Mach-O arm64 (764 MB) |
|---|---|---|---|
| `.debug_*` / `__DWARF` (with Apple's tables) | 54.4% (`.debug_str` 35.9, `.debug_info` 16.5, `.debug_line` 1.2) | 39.7% (`.debug_str` 24.1, `.debug_info` 9.4, `.debug_line` 3.4, `.debug_str_offsets` 1.5) | 77.0% (`__debug_str` 45.8, `__debug_info` 22.9, `__apple_*` 5.2, `__debug_line` 2.8) |
| debug relocations | 24.8% (`.rela.debug_info` 23.1; 92% of them name `.debug_str`) | 12.6% (`.rela.debug_str_offsets` and `.rela.debug_addr`) | 0.6% |
| code, and its relocations | 2.0%, 1.6% | 5.3%, 4.4% | 5.1%, 1.3% |
| data, and its relocations | 0.5%, 0.0% | 1.4%, 0.3% | 2.1%, 0.0% |
| `.eh_frame` / `__compact_unwind`, with relocations | 1.3% | 3.7% | 2.2% |
| symbol table | 1.4% | 3.6% | 1.2% |
| string tables (`.strtab`, `.shstrtab`) | 6.8% (3.9 and 2.9) | 9.1% (one shared table) | 5.4% |
| section headers | 4.1% (15.2 million sections) | 11.6% | 0.1% (load commands) |
| `.group` sections | 0.2% | 0.7% | none |
| `.comment`, `.note.*`, `.llvm_addrsig` | 0.0% | 0.1% | none |
| padding | 0.0% | 0.5% | 0.0% |
| archive index | 2.9% | 6.9% | 4.9% |

Most of the bytes are debug information and its relocations: 79% (gcc),
52% (clang), 78% (Mach-O). Code and data are under 11% everywhere. Under
`-ffunction-sections`, each function costs 2 to 3 section headers and a
group.

### The candidates

A ranking by what each would save, as a share of library bytes. "Saving"
is against the plain library. The rows aren't additive except where the
text says so.

| Candidate | gcc | clang | Mach-O | Kind | Who accepts the result |
|---|---|---|---|---|---|
| 1. Compress `.debug_*` in the members (`SHF_COMPRESSED`, zstd level 3) | **42.4%** (zlib 6: 41.2%) | **31.9%** (zlib 6: 31.8%) | 58.5% if it were readable: it isn't | measured | ELF: GNU ld 2.46, gold 2.46, lld 21.1, mold 2.40.4, gdb 17.1, binutils' readelf, objdump, addr2line, nm -l 2.46, hexcavator. Mach-O: nothing (below) |
| 2. CREL for every relocation section | **21.6%** (debug's 19.8%) | **16.6%** (debug's 11.3%) | no counterpart | measured (encoded size), checked on clang's own CREL output | lld 21.1, mold 2.40.4, LLVM's tools only. GNU ld refuses it, and **gold links a program that crashes**. Binutils' readelf, objdump, and addr2line, gdb on the object, and hexcavator's DWARF view don't apply CREL relocations |
| 1 and 2 together (disjoint sections) | **64.0%** | **48.5%** | | measured, added | lld and mold only |
| 3. Type units (`-fdebug-types-section`) folded | worse: the build grows 44.7%, and folding every duplicate leaves it about 1.7% *larger* than without type units | worse: +12.7%, and about +3.6% | not available for Darwin | measured; the fold's result estimated | a compiler flag; turbolib folds none of them today |
| 4. Duplicate type definitions removed across members (a DWARF rewriter) | ceiling 31.8% (DIEs 6.9, their relocations 10.2, strings only they name 14.6) | ceiling 5.5% (DIEs 1.7, strings 3.8) | ceiling 39.4% (DIEs 12.1, strings 27.3) | estimated (subset) | a declaration's definition must reach the image. For Mach-O, dsymutil keeps only what the object's own live DIEs reach (7.6) |
| ... after 1 and 2 | about 6.8% more | about 1% more | | estimated | |
| 5. Folded functions' leftover DWARF pruned from givers (ELF's counterpart of 7.5) | about 1.6% more than folding's 1.2% | about 1.5% more than folding's 1.6% | done (7.5) | estimated (subset) | as folding |
| 6a. One tail-merged string table for GNU `as` objects (`.shstrtab` names inside `.strtab`, as LLVM writes it) | 2.6% | 0 (already) | none | measured (subset) | every linker and tool (it is LLVM's own layout) |
| 6b. `.debug_str` shared across members | 28.7% duplicated (11.1% clang) | | 34.6% duplicated | measured duplication | no format lets a member's string offsets name another member's strings. Only a relocation to a symbol in a shared string member could, which no compiler writes. After 1, only about a sixth of it is left (`.debug_str` compresses to 0.17) |
| 6c. Symbol names duplicated across members (`.strtab`) | 2.3% | 3.2% | 2.0% | measured duplication | the same: no cross-member string table |
| 6d. `.eh_frame` CIEs, `.comment`, `.note.GNU-stack`, `.note.gnu.property`, padding | under 0.01% (one CIE per object: 3,755 CIEs, 90 KB) | 0.1% | | measured | nothing worth doing |
| 6e. Section headers, `.group`s, the archive index | 4.1%, 0.2%, 2.9% | 11.6%, 0.7%, 6.9% | 0.1%, none, 4.9% | measured | inherent to `-ffunction-sections` and COMDATs. A smaller index changes which members load |
| 7. Mach-O synthesized members' DWARF cut to the minimum | | | ceiling about 2.3%; about 1% while staying correct for dsymutil | estimated from 7.3 to 7.6 | ld64.lld, dsymutil |
| 9. Mach-O `__compact_unwind` | | | 2.2% with relocations: 32 bytes per function, per object; only folding removes any | measured | |

The subset estimates come from the 32 libraries that `llvm-nm` and
`llvm-readobj` link (717 objects; the Mach-O corpus's libraries), taken
from each ELF build or recompiled from its `compile_commands.json`
(`subbuild.py`): gcc 1.21 GB, clang 0.55 GB.

#### 1. Compressed debug sections (measured)

`elfscan.py` compresses each `.debug_*` section of every member alone,
as `SHF_COMPRESSED` does, with the 24-byte `Elf64_Chdr`. A section is
compressed only when that makes it smaller.

| Codec | gcc: debug bytes after | saving | clang: after | saving |
|---|---|---|---|---|
| zstd 1 | 25.1% | 40.8% | 21.0% | 31.3% |
| zstd 3 | 22.2% | 42.4% | 19.7% | 31.9% |
| zstd 9 | 19.2% | 44.0% | 18.2% | 32.5% |
| zlib 1 | 30.4% | 37.9% | 22.4% | 30.8% |
| zlib 6 | 24.3% | 41.2% | 19.7% | 31.8% |

`.debug_str` compresses to 0.11 to 0.17 and `.debug_info` to 0.34 to 0.44.
Under RELA, clang's `.debug_str_offsets` and `.debug_addr` are all zeros,
because the addends are in the relocations. **The relocation sections
can't be compressed**: no linker decompresses `SHT_RELA`.

`zcomp.py` writes such archives: each member is laid out afresh, then
archived by `llvm-ar`. On the gcc subset its archives are 36.9% smaller
(zstd 3), and `elfscan.py` predicted 37.0%. Every linker loads them.
**`llvm-nm` and `llvm-readobj` linked against them (gcc build) are byte
for byte the programs linked against the plain libraries, with all four
linkers.**

| Link (`linktime.py`: median of 3, variants interleaved, inputs in the page cache, machine idle) | plain | zstd 3 | zlib 6 |
|---|---|---|---|
| `llvm-nm`, GNU ld 2.46 | 5.39 s, 1,185 MiB | 4.94 s, 1,185 MiB | 5.95 s, 1,185 MiB |
| gold 2.46 | 5.07 s, 2,248 MiB | 6.10 s, 1,918 MiB | 6.55 s, 1,917 MiB |
| lld 21.1 | 0.70 s, 1,894 MiB | 0.96 s, 1,686 MiB | 0.87 s, 1,679 MiB |
| mold 2.40.4 (`--no-fork`) | 0.69 s, 1,970 MiB | 0.88 s, 1,849 MiB | 0.82 s, 1,793 MiB |
| `llvm-readobj`, GNU ld | 4.20 s, 1,036 MiB | 4.28 s | 4.98 s |
| gold | 4.08 s, 1,869 MiB | 4.39 s, 1,615 MiB | 5.08 s, 1,615 MiB |
| lld | 0.55 s, 1,491 MiB | 0.61 s, 1,368 MiB | 0.69 s, 1,363 MiB |
| mold | 0.53 s, 1,506 MiB | 0.65 s, 1,414 MiB | 0.67 s, 1,406 MiB |

zstd costs GNU ld nothing measurable. It costs gold 8 to 20%, and lld and
mold 0.1 to 0.3 s (11 to 37%). Peak memory falls by 5 to 15%, because
less input is mapped. zlib is slower than zstd everywhere but lld's
`llvm-nm`. CPU time grows more than wall time, because lld and mold
decompress on every core: lld's user time on `llvm-nm` went from 2.09 s
to 2.95 s.

**The cost of archiving** (`compbench.py`, one core, `libLLVMCore.a`'s
debug sections, measured on a loaded machine). zstd 3 compresses 315 to
406 MB/s and decompresses at 1.0 to 1.2 GB/s. zlib 6 compresses at 39 to
58 MB/s. zstd 1 is about as fast as zstd 3 and 1 to 2 points bigger.
Estimated for turbolib: the gcc corpus's 12.9 GB of debug sections cost
32 to 41 core-seconds at zstd 3, or 4 to 5 s on this laptop's 8 cores,
next to 7.7's plain archiving (8.5 s for 7.41 GiB). The output is 42%
smaller, which is less to write, but each member must be rewritten
rather than copied by the kernel. Existing tools: GNU `objcopy
--compress-debug-sections` took 51 CPU-seconds for the gcc subset
(1.21 GB) and 15 for the clang subset. **GNU objcopy 2.46 writes zlib
when asked for `zstd`**: its output's `ch_type` is 1. This corpus's
`llvm-objcopy` was built without zlib and zstd, so `zcomp.py` writes
zstd itself.

**Who reads compressed members** (`support.sh`: small C++ objects from gcc
and clang, compressed, archived, and linked):

- **The four linkers** accept zstd and zlib. Each program is byte for byte
  the plain link's, and gdb 17.1 debugs it the same.
- **Tools on the members themselves**:
  - binutils 2.46's `readelf --debug-dump`, `objdump --dwarf` and `-dl`,
    `addr2line -j`, and `nm -l`, and gdb 17.1 on the object, give the
    plain object's output;
  - hexcavator reads them;
  - LLVM's tools read them only if built with zlib and zstd, which this
    corpus's LLVM build wasn't. Its `llvm-dwarfdump` and
    `llvm-symbolizer` fail with "LLVM was not built with
    LLVM_ENABLE_ZSTD".

  Debuggers and profilers read linked images, which the linker writes
  uncompressed (unless asked to compress). perf and lldb aren't
  installed here.

#### 2. CREL (measured)

`elfscan.py` encodes every `SHT_RELA` section as LLVM's `encodeCrel` does
(`MCELFExtras.h`; with addends) and counts the bytes. The estimate
matches: the clang subset recompiled with `-Wa,--crel` (`subbuild.py
clang crel`) has CREL sections of 13,083,386 bytes, exactly what
`elfscan.py` computed from the RELA build. That library is 18.3%
smaller, as predicted.

| | RELA | as CREL |
|---|---|---|
| gcc: `.rela.debug_info` (strings' 216 million relocations) | 5.47 GB | 1.13 GB (0.21) |
| gcc: all | 6.39 GB | 1.25 GB: 21.6% of the libraries |
| clang: `.rela.debug_str_offsets`, `.rela.debug_addr`, and others | 1.00 GB | 0.10 GB |
| clang: all | 1.50 GB | 0.18 GB: 16.6% |

Support, from the same small programs: lld 21.1 and mold 2.40.4 link CREL
members to the same image. GNU ld 2.46 refuses them ("unknown
architecture of input file"). **gold 2.46 links them without a word, and
the program crashes (SIGSEGV)**: gold applies none of the relocations.
binutils 2.46's `readelf -r` and `objdump -dr` show no relocations. Its
DWARF dumps read the debug sections without them, which leaves wrong
strings, and `objdump --dwarf=decodedline` gives 0 rows where the plain
object has 16. gdb on the object fails ("DW_AT_rnglists_base is smaller
than header size"). hexcavator's `dump -relocations` lists none of them,
and its DWARF view shows wrong strings. LLVM's tools read them. So
turbolib could write CREL only on request, for lld and mold users, and
never by default.

#### 3. Type units (measured, with an estimated fold)

The subset was recompiled with `-fdebug-types-section` (gcc 15.2 and
clang 21.1, DWARF 5: type units in `.debug_info` sections in COMDAT
groups), and `dwarfscan.py types` measured the result.

| | gcc | clang |
|---|---|---|
| libraries, without and with type units | 1,206 MB, 1,745 MB (+44.7%) | 550 MB, 620 MB (+12.7%) |
| type units | 509,938: 260 MB, and 15.4 million relocations (370 MB as RELA) | 158,118: 41 MB, and 0.47 million relocations |
| duplicates within a library | 345,232: 177 MB, and 10.6 million relocations (255 MB) | 90,679: 24 MB, and 0.27 million relocations (6.5 MB) |
| turbolib `--fold=identical` today | folds none of them (−0.8%: other units) | none (−0.3%) |

Folding every duplicate type unit would remove the duplicates' bytes and
relocations, plus about 250 bytes each of section headers, group, and
names (estimated). That leaves gcc's libraries about 1.7% larger than
without type units, and clang's about 3.6% larger. A type unit pays for
its signature, unit header, group, and per-section overhead in every
object that has a copy, and gcc's relocations are 24 bytes each. **Type
units don't pay in archives, even with a perfect fold.** They also need a
compile flag that users must add.

#### 4. Duplicate type definitions, without type units (estimated ceiling)

`dwarfscan.py types` takes every named class, structure, union, or
enumeration definition at namespace scope (anonymous namespaces left
out). Two definitions are the same when they have the same tag and
qualified name and the same subtree. A subtree is compared by its tags
and attributes, with strings resolved and references inside it by
offset. A reference outside it compares by the target's tag and name,
and `DW_AT_decl_file` is left out. All but the first such definition in
a library count as duplicates, with:

- the relocations inside them;
- the strings only they name in their member.

| Subset | definitions (bytes) | duplicate definitions: DIEs | their relocations | strings only they name | ceiling |
|---|---|---|---|---|---|
| gcc (1,206 MB) | 143 MB | 83.2 MB (by name only: 114 MB) | 5.15 million (123.5 MB as RELA) | 176.4 MB | 31.8% |
| clang (550 MB) | 29 MB | 9.2 MB (16.4) | none: clang uses `DW_FORM_strx` | 20.8 MB | 5.5% (plus their `.debug_str_offsets` entries and relocations, not counted) |
| Mach-O arm64 (764 MB) | 125 MB | 92.4 MB (101.9) | none | 208.8 MB | 39.4% |

This is a ceiling. A definition removed from a member must become a
declaration, as `-fno-standalone-debug` writes it: a name, a flag, and
the member declarations its own DIEs name. And another member's
definition must reach every image that links the member:

- **gcc**: removing duplicates moves gcc's DWARF toward clang's default.
  After compression and CREL, what's left of the gcc ceiling is about 82
  MB of the 1,206 (6.8%, estimated with the measured ratios: DIEs 0.34,
  strings 0.17, relocations 0.19).
- **Mach-O**: Darwin's clang defaults to `-fstandalone-debug`, so each
  object carries every type it uses. The duplicate definitions and the
  strings only they name are 39% of the library. But dsymutil keeps an
  object's definition only through that object's own live DIEs (7.6). A
  definition left in one member reaches the dSYM only when that member
  is linked and its code reaching the type is live.
  - Possible: a synthesized "types" member that keeps every definition.
    dsymutil always keeps `DW_TAG_imported_declaration` and the
    namespaces `DW_TAG_imported_module` names, which could force that.
    It would have to be in the debug map, and it would be loaded by
    anchors as 3.3's precompiled types are.
  - Not tried. It is an invention with dsymutil, lldb, and `-dead_strip`
    risks.
  - The simple alternative is a compiler flag Mac users can already set
    (`-fno-standalone-debug`).

#### 5. Folded functions' leftover DWARF (estimated)

`dwarfscan.py lost` compares each subset library with its fold by
today's turbolib, by member. In each giver, it counts what still
describes the code it gave up:

- the subprogram DIE subtrees whose `DW_AT_low_pc` is in a lost section,
  and the relocations inside them;
- the line-table sequences that start at a lost section;
- the other debug relocations that name lost sections.

| Subset | folded today | subprograms left | their relocations (less the `low_pc` one, which folding removes) | line sequences | `.debug_aranges`, `.debug_rnglists`, `.debug_addr` entries | estimated total |
|---|---|---|---|---|---|---|
| gcc | 1,206 to 1,191 MB (1.2%) | 116k, 7.3 MB | 161k, 3.9 MB | 116k, 5.1 MB | 116k + 116k: about 3.1 MB | about 19 MB: 1.6% |
| clang | 550 to 542 MB (1.6%) | 81k, 3.5 MB | none | 81k, 3.5 MB | 90k `.debug_addr`: about 1 MB | about 8 MB: 1.5% |

Pruning them as 7.5 prunes Mach-O givers would roughly double what
folding saves on ELF: about 3% instead of 1.0 to 2.4%. It is small next
to 1 and 2.

#### 6. Other redundancy across members (measured)

- **`.debug_str` duplicates** (all but the first copy of each string
  across a library's members):
  - 28.7% of the gcc libraries, 11.1% of clang's, 34.6% of Mach-O's.
  - No format lets one member's strings serve another's offsets. On ELF,
    a relocation to a global symbol in a shared string member's
    mergeable section might; no compiler writes that, and the shared
    member would have to be loaded as 3.3's precompiled types are.
  - On Mach-O, string offsets aren't relocated, so there is no way at
    all.
  - Compression (1) already takes about five sixths of these bytes.
- **String tables**:
  - Symbol names are duplicated across members: 2.3%, 3.2%, and 2.0%.
  - Within a member, GNU `as` writes section names (`.text.<symbol>`,
    `.rela.text.<symbol>`) in a `.shstrtab` of their own. One table
    shared and tail-merged, as LLVM writes it, makes the gcc subset 2.6%
    smaller (`tailmerge.py`, measured), and every linker and tool reads
    that layout. Cheap, safe, and gcc-only.
- **Per-object boilerplate**:
  - `.eh_frame` CIEs: one per object (90 KB in all).
  - `.comment`, `.note.GNU-stack`, `.note.gnu.property`: 0.7 MB of
    section headers.
  - Padding: 0.0 to 0.5%.
  - Nothing to win.
- **Section headers and groups**: 4.1% plus 1.5% (gcc), and 11.6% plus
  4.5% (clang). This is the price of `-ffunction-sections` and COMDATs,
  and it can't be removed without merging sections, which changes what a
  linker can discard.
- **The archive index**: 2.9%, 6.9%, and 4.9%. It is mostly COMDAT and
  weak definitions' names. Leaving them out would change which members a
  link loads.

#### Mach-O

- **Compression: not possible.** ld64 and ld64.lld don't copy DWARF:
  dsymutil (and lldb without a dSYM) reads it from each object through
  the debug map. LLVM's Mach-O reader says no section is compressed
  (`MachOObjectFile::isSectionCompressed` returns false), and
  `DWARFContext` decompresses only sections that say they are, so
  dsymutil would read compressed bytes as DWARF. LLVM's `llvm-objcopy
  --compress-debug-sections` is ELF-only. Apple's dsymutil and ld64
  weren't available to try.
- **Synthesized members' DWARF (7)**, estimated from 7.3 to 7.6:
  - 7.3's fold without DWARF in synthesized members made the `llvm-ar`
    archives 1.0% smaller.
  - Givers' pruning removes 24.8 MB per architecture (7.5).
  - The smallest correct synthesized DWARF is about 14.9 MB per
    architecture: declarations only (7.4). But that loses class
    definitions dsymutil needs, and `shared` (40 MB) is correct only
    without `-dead_strip`.
  - Best case: about 2.3% smaller. Realistic while correct: about 1%
    (`shared` gives 0.95%).
- **Duplicate types (8)**: above, 4. The ceiling is 39%, but making it
  safe for dsymutil is unsolved.
- **Tables (9)**:
  - `__compact_unwind` and its relocations: 2.2%.
  - Symbol and string tables: 6.6%.
  - The index: 4.9%.
  - None is shared across members. Only folding removes any of them.

### Recommendation

**Build compressed debug sections first** (`--compress-debug=zstd`, or
part of `compact` for ELF). It is the only candidate that is:

- large: 42% (gcc) and 32% (clang) of library bytes, measured;
- accepted by every ELF linker and debugger here;
- cheap to write, about 1 agent-day:
  - members rewritten as parts, their debug sections compressed in
    parallel;
  - the writer and the ELF object model exist;
  - the tests: the four linkers, byte-identical images, gdb.

The costs: at most 0.3 s more per link with lld and mold, up to 20% more
with gold, and about 4 to 5 s of CPU per 13 GB of debug sections when
archiving (estimated). zstd should be the default codec and zlib an
option.

**Then**:

- **Opt-in CREL** for lld and mold users (about half a day: the encoder
  exists). It adds 17 to 22%. It must never be the default (GNU ld
  refuses it, and gold miscompiles silently), and it needs a loud
  warning.
- **The shared, tail-merged string table** for GNU `as` objects (about
  half a day, 2.6% for gcc).
- **ELF givers' DWARF pruning** (about 2 days, about 1.5% more on top of
  folding).

**Don't build**:

- type units (a net loss);
- a cross-member `.debug_str`;
- Mach-O compression (unsupported).

A DWARF type deduplicator (several agent-days, high risk) is worth it
only for Mach-O, if a dsymutil-safe design is found. Its 39% ceiling is
the one large Mach-O number. On ELF, what's left after compression and
CREL is about 7% for gcc and about 1% for clang.

What wasn't measured:

- archiving time with compression inside turbolib (estimated from
  `compbench.py` only);
- the links of the clang build against compressed libraries (only the
  small programs);
- perf and lldb;
- Apple's ld64 and dsymutil;
- the type-deduplication ceiling on the whole corpora (subsets only);
- the strings and accelerator-table entries a Mach-O type deduplication
  frees beyond `__debug_str`;
- earlier versions of the linkers and tools.

## C++/WinRT: windows-rs's interop fixtures (2026-12-01)

C++/WinRT's projections are header-only templates: every object holds
its own copies of the same inline functions, vftables, and `/Z7` types.
`tools/turbolib/winrt/run.py` builds windows-rs's interop fixtures
(`crates/tests/interop`, MIT: 32 fixtures' `client.cpp`, composition's
C++ `component.cpp`, the harness's `main.cpp` and `activation.cpp`) with
cl 14.52 (the tests' `/std:c++20 /EHsc /permissive- /W4 /WX`, and `/Z7
/Brepro`) at `/Od` and `/O2`, each without and with a PCH (`pch.h`: base,
Windows.Foundation, and its collections), and archives them per fixture
(`f_<fixture>`: the client and main), all together (`all`: every client
and the component, and `pch.obj` in PCH builds), and the harness
(`harness`: main, activation, `pch.obj`). Per mode: 34 libraries, each
made by lib.exe (`/Brepro`), turbolib without options (`plain`), with
`compact` (`strict`, so a failed self-check is an error), `compact` with
`pch=<lib.exe's harness.lib>` (PCH builds), and `compact` folding
everything (`min-saving=0 size-guard=off max-members=none`). Each client
and composition's DLL is linked against each kind by link.exe and
turbolink (`/DEBUG /Brepro /INCREMENTAL:NO`, `windowsapp.lib`), from the
per-fixture libraries and from `all` (66 links per kind and linker), all
links of a fixture in one directory so that only the libraries' contents
differ; and each client is run against its component (windows-rs's Rust
component, or composition's DLL linked the same way).

**Results** (4 modes × 66 links; "proved" for what the tools checked):

| Mode | Libraries plain = lib.exe | Plain links = lib.exe's | Compact libraries (`strict`) | Clients run (every kind, both linkers) | compare-images proves compact links: link.exe / turbolink (`compact`, `compact-all`) | turbolink's images = link.exe's (every kind) |
|---|---|---|---|---|---|---|
| `/Od` | 34/34 | 132/132 | 68/68 | 512/512 | 14, 37 / 32, 32 of 66 | 264/264 |
| `/O2` | 34/34 | 132/132 | 68/68 | 512/512 | 3, 2 / 31, 5 of 66 | 264/264 |
| `/Od` PCH | 34/34 | 132/132 | 102/102 | 640/640 | 39, 30 / 53, 52 of 66 (`compact-pch` 39 / 53) | 330/330 |
| `/O2` PCH | 34/34 | 132/132 | 102/102 | 640/640 | 25, 1 / 31, 5 of 66 (`compact-pch` 22 / 31) | 330/330 |

The link.exe column moves from run to run (the same programs linked again
gave `/O2` `compact` 20 of 66 in the run before): link.exe writes other
PDBs for the same inputs (which module's `LF_UDT_MOD_SRC_LINE`, inlinees'
lines), and some of those differences fail compare-images. turbolink's
PDBs don't vary.

- **Plain is lib.exe, proved**: all 136 libraries byte for byte; all 528
  links against them byte for byte the links against lib.exe's (images;
  turbolink's PDBs too; link.exe's PDBs differ from one link of the same
  inputs to the next, which `LF_UDT_MOD_SRC_LINE` and `S_CONSTANT`'s type
  it keeps).
- **Compact**: every library made under `strict` (the self-check passed);
  every client runs and passes its tests (2,304 runs). `compare-images`
  proves some of the compact links equivalent (the table); the rest fail on
  the classes in TODO.md ("compare-images on C++/WinRT"), each a false
  positive where examined (the RTTI of every vftable walked by hand in
  `threading`: the same; CRT types' source lines picked from another
  unchanged module).
- **turbolink**: its images are link.exe's byte for byte for every link
  against lib.exe's and plain libraries (528 of 528) and all 660 links
  against compact ones (after fix 4); its PDBs are not yet logically
  link.exe's (TODO.md's turbolink "Agreement").

**Bugs found** (each fixed, with a test):

1. turbolink: a library's PCH symbol (an external absolute symbol) left
   undefined: every link of a compact library failed (#151, fixed by
   #152, before this run; the `lib` personality's `winrt` test fails
   without it).
2. turbolink: `/ALTERNATENAME` targets were searched for in the
   directives' order; link.exe searches in the order of the names they
   stand for. C++/WinRT names its imports `WINRT_IMPL_X=X` in every
   object, so any program of two objects imported in another order than
   link.exe's (0 of 66 images identical, then 66 of 66).
3. turbolink: a `/Zi` library member's type server wasn't looked for
   beside its library, where link.exe finds the Visual C++ libraries'
   (`libcmt.amd64.pdb` beside `LIBCMT.lib`): every `/MT` program's PDB
   lacked the CRT's types (LNK4099 for each member); and a module's
   library was named as given (`libs/x.lib`, LIB's doubled backslashes),
   not by its full path.
4. turbolink: the VC_FEATURE debug entry didn't count turbolib's
   precompiled-types member (`@feat.00` 0x80010190, no `@comp.id`), which
   link.exe counts as C/C++: every link of a compact library differed
   (and so its `/Brepro` GUID). The rule without `@comp.id`, measured with
   18 values, is in `write::vc_feature_counts`.
5. compare-images: two overloads' exception funclets share a name in the
   PDB (`` `Box::Box'::`1'::dtor$0 ``), so their labels carry their
   module; folding moves them, and they matched nothing (fixture:
   `tools/turbolib/winrt/funclets`, 19 failures, now none). And
   contributions told apart by ordinals within a module, which folding
   shifts (`__CxxFrameHandler4`'s tables, the same bytes in the object
   for many functions), now named by content. Together: /Od compact links
   proved 22 → 30 of 66 (`compact`) and 22 → 33 (`compact-all`) with
   link.exe, rechecking the same programs (no change at `/O2`).

**The permanent test**: `testdata/turbolib/winrt/winrt.lib` (3.0 MB:
`strings`' and `class`'s clients and main, /Od, no PCH) and the `lib`
personality's `winrt` tests: the members archived again are lib.exe's
bytes; compacted (37.5% smaller), the library passes `strict`'s
self-check and `verify`, and resolves with turbolink's resolver as
lib.exe's does: the same original members in the same order, the same
names left to the default libraries, turbolib's PCH symbol and anchors
defined.

## Incremental linking (2026-12-01)

A Debug build relinks its programs incrementally (`/INCREMENTAL`, with
`/DEBUG` link.exe's default): link.exe reads again only the modules that
changed and patches the image and PDB in place. Against compact
libraries it didn't: at work, the main program's incremental link went
from 9 s to 56 s, because link.exe fell back to a full link
(`multiple definitions found for "public: static class std::locale::id
std::num_put<char,...>::id"`), and in this campaign's first test an
edit of one member made the next relink fail outright:

    compact1.lib(turbolib-types-4f90d1f4c4a9189b.obj) : fatal error LNK1236: corrupt or invalid COFF sections

### How link.exe tells that a library member changed (measured)

link.exe 14.52, a library's member patched in place and the program
relinked with `/INCREMENTAL /VERBOSE:INCR` (`tools/turbolib/incremental`;
lib.exe's library, `/MD /O2 /Z7`):

| Changed in the member, nothing else | The relink |
|---|---|
| the archive member header's date | 0 modules changed |
| a byte of code (`.text$mn`) | 0 modules changed: the program keeps the old code |
| a byte of `.debug$S`, of `.debug$T` | 0 modules changed |
| one `.chks64` entry, or all of them zeroed | 0 modules changed |
| its size (bytes added at the end), and so every later member's place | 0 modules changed |
| **the COFF header's time stamp** | **1 module changed** |
| a `/Yu` member's stamp (a compact library's) | 2: it and the precompiled-types member, as a `/Yu` object brings its PCH object |
| the precompiled-types member's stamp alone | 1 |

So a member is read again **when, and only when, its COFF header's stamp
changed** (a stamp of 0 is no different), and a member is found again
**by its name**: one that was renamed (a new member at the old one's
place) fails the link with LNK1236, and link.exe then deletes the
`.ilk` (the next link is a full one). `.chks64` plays no part in it.

And a race in link.exe, seen once: a relink against lib.exe's library,
rewritten about a second after the link before it with one member
edited (a new stamp), read no module again (`0 modules changed`), and
the program kept the old code. Most likely link.exe compares the
library's time with the last link's at one-second resolution (not
proven). A real build is slower than that; the tests wait 1.5 s before
each relink.

### What compact libraries did wrong

- **Names from contents.** The precompiled-types member was
  `turbolib-types-<the records' hash>.obj`, its PCH symbol
  `__@@_PchSym_turbolib_<the same hash>`, a synthesized member
  `turbolib<n>-<its anchor's hash>.obj` and its anchor a hash of its
  units (and `n` its place among those made). An edit of any member that
  changes the shared types, or what a synthesized member holds, renamed
  them: LNK1236.
- **Stamps kept.** A member that gave up copies kept its input's stamp
  (and synthesized members had 0, the types member 0). When an edit
  elsewhere changed which copies fold (a copy a member held alone is now
  also in another, and moves to a synthesized member), the member that
  gave it up kept its stamp: link.exe kept its old contribution, copy
  and all, beside the synthesized member's, and fell back to a full link
  (`multiple definitions found`). Most likely work's case.
- And the other way, every member whose types were only renumbered
  (all of them, when the shared set changes) has new bytes: had their
  stamps changed with their bytes, every edit would have made link.exe
  read the whole library again.

### The design

- **Names** come from what an edit leaves as it was: the library's file
  name (`/OUT`'s, lower case; `turbonop_fold::Options::salt`), and for
  a synthesized member and its anchor, the names of the members it is
  for (its environment and debug key too). Not its contents, and not
  its place among the others. The precompiled-types member and its PCH
  symbol: the library's name, the machine, and the group. So a member
  edited, added, or removed renames nothing. (Without a file name, as
  `turbolib analyze` folds, the members' names stand in.) Two libraries
  linked together get other names unless they have the same file name
  and their members the same names: CMake's and Buck2's member names are
  paths.
- **Stamps** change when what a member holds changes, and only then:
  - a member that gives up copies: a hash of its input (its bytes, so its
    own stamp too), the units it gives up, and the anchors it refers to;
  - a member that only shares types keeps its input's stamp: its types
    are renumbered into the precompiled-types member's, but they are the
    same types, and the PDB link.exe keeps has them;
  - a synthesized member: a hash of its bytes as written without the
    shared types (its own records, numbered by what its units reach), so
    neither the shared set nor its numbering changes it, while its
    units, their debug information (lines, symbols), and the records
    they reach do;
  - the precompiled-types member: from its records;
  - never 0 for any of these.
- The LF_PRECOMP signature stays a hash of the records: a member whose
  types are renumbered has the new signature, and link.exe doesn't read
  it again.

### Results

`tools/turbolib/incremental/relinks.py` (in CI): run.py's fixture (a
library of a PCH object and its `/Yu` users, another object, a `/Zi`
one, and an import library, folding everything), x64, `/Od` and `/O2`,
relinked after one edit at a time:

| Edit | lib.exe's library | compact (fixed) | compact (before) |
|---|---|---|---|
| main.cpp | incremental, 1 module (`/O2`: full, a `__xmm` constant moved, both) | the same | 4 modules |
| c.cpp's body | incremental, 1 | incremental, 1 | 4 |
| b.cpp's body (`/Yu`; its PCH object in the library) | **full**: `precompiled types found` | **incremental, 1** | 4 |
| nothing (archived again) | 0 | 0 | 3 |
| a.cpp: an instantiation c.cpp also has | **fails, LNK1235** | full (below) | **fails, LNK1236** |

Every program prints what a full link against lib.exe's library prints,
and its PDB reads the same through DIA. Without the fix the test fails
(the modules read again, and LNK1236).

**`precompiled types found`**: link.exe can't relink a `/Yu` member
incrementally when its PCH object is a member of a library (lib.exe's
library, the edit of b.cpp). A compact library's `/Yu` members name the
precompiled-types member instead (their PCH's records absorbed into it),
which link.exe relinks: there, compact links incrementally where lib.exe's
library doesn't.

**A copy folded into a new synthesized member**: an edit that changes
which copies fold changes members whose sources didn't change. In the
last row `twice<__int64>` was c.obj's alone; with a.obj holding it too,
it folds into a synthesized member made for the two, and c.obj gives up
its copy, keeping the name as an alias (a weak external). link.exe links
in full:

    symbol '"__int64 __cdecl twice<__int64>(__int64)"' not defined by modified objects but referenced by non-modified objects; performing full link
    symbol '"__int64 __cdecl twice<__int64>(__int64)"' was previously strong but is now weak; performing full link

The probes below show which part it refuses: not the change from strong to
weak, but the new member taking the name over (C2).

### link.exe's rules, transition by transition (measured)

`tools/turbolib/incremental/probes.py` writes x64 objects itself
(sections, COMDATs, strong, weak-alias, and absolute symbols, stamps),
archives them with lib.exe, links them with a `main.obj` (no CRT, 60
unchanging filler members so that few modules change), changes one thing,
archives again, and relinks with `/INCREMENTAL /VERBOSE:INCR`. A name is a
COMDAT of one of five kinds: code, a string literal's `.rdata`, data, bss,
and data with a dynamic initializer (the data, and associative to it its
initializer and a `.CRT$XCU` entry, as `std::num_put<...>::id`). "Alias" is
turbolib's giver: a weak external (search kind 3, default `__ImageBase`)
and a plain undefined record of the name; a "synthesized member" defines
the copy and an absolute anchor its givers refer to. Every kind gave the
same answers (bss also ran out of the tiny probes' padding where a section
moved, an artifact of their size).

| Between two links | link.exe 14.52 |
|---|---|
| a COMDAT moves from one changed member to another | incremental |
| a changed member drops its copy, an unchanged member holds one too | **full**: `symbol not defined by modified objects but referenced by non-modified objects` (lib.exe's libraries too) |
| a changed member gains a copy another holds | incremental |
| copies folded into a **new** synthesized member (strong to weak) | **full**: `not defined by modified objects ...` and `was previously strong but is now weak` |
| copies folded into a synthesized member the last link **loaded** (and that changed) | incremental |
| copies folded into a synthesized member the library held but the last link **didn't load** | **full**: as into a new one |
| folded copies unfolded (weak to strong) | incremental |
| one member folds its copy, another member of the library keeps one | **full** |
| an alias read again; another member, or a second synthesized member, **of its library** defines the name | **full**: `multiple definitions found for X` |
| an alias read again; another **library**'s member or synthesized member defines it | incremental |
| an alias read again, its synthesized member the only definition in the library | incremental |
| a synthesized member read again | incremental |
| a copy moves to another synthesized member the last link loaded (givers anchored again, still aliases) | incremental |
| a changed member gains an alias, or loses one | incremental |
| a synthesized member no longer loaded (no giver refers to it) | incremental |
| an anchor's (absolute symbol's) value changes | **full**: `found multiply defined symbol` |
| a member added and loaded; a member no longer loaded and removed | incremental |
| a loaded member renamed | **full**: `unexpected condition encountered` |
| a COMDAT's selection changes | **full**: `attributes for COMDAT changed across links` |
| a COMDAT's size changes | incremental |

So beyond stable names and stamps (and anchors and selections that don't
change, which turbolib's never do), a compact library relinks
incrementally only if:

- **C1: one definition per library for every name a member gave up.**
  Within a library, a name some member keeps as an alias may be defined
  by its one synthesized member and by nothing else: no other member may
  keep a copy, and no second synthesized member may hold one. Other
  libraries don't matter. Otherwise every relink that reads such a member
  again (an edit of it, or of anything that changes its stamp) is a full
  link (`multiple definitions found`). The member budget's partial folds
  break it: a group folds for the members of a chosen set, and the
  group's other holders keep their copies.
- **C2: names move only into synthesized members the last link loaded.**
  A copy may move into a synthesized member that the previous link
  loaded, and members may stop being loaded, but a synthesized member that
  is new to the link (new to the library, or there but not loaded) can't
  take a name over. Under the budget, a set of members chosen anew after
  an edit is such a member.

Strong to weak and weak to strong, which link.exe names in its messages,
are accepted whenever C1 and C2 hold: the refusals came with a new
synthesized member's.

A fixed set of synthesized members ("buckets", a group's by a hash of its
name) wouldn't meet C2 (a bucket the last link didn't load is new to it),
and under `--pull=preserve` it can't be: a synthesized member's units must
be held by every member that refers to its anchor, or a link that loads one
of them gets copies (and their references, and so maybe more members and
their initializers) it never had; groups held by different sets of members
can't share one.

### The LLVM replay, before C1 and C2 (the stamps and names fixed)

`tools/turbolib/incremental/campaign.py` (LLVM at c74b358f44c3, Debug,
`/Z7`, LLVM's precompiled headers; build A archives with lib.exe, build B
with `/TURBOLIB:compact` and `pch=` naming Support's, IR's, and
CodeGen's PCH objects; each step a consecutive `llvm/lib` or
`llvm/include` commit, both builds compiled at once, then archived and
linked one at a time on an idle machine, alternately; the ThreadRipper):

| Step (commit) | A: opt | B (compact): opt | B's reason |
|---|---|---|---|
| 7 (b0d8cf41) | incremental, 18 modules, 5.1 s | full, 17.9 s | four sets chosen anew (C2), and a member's copy now an alias |
| 8 (933717ef) | incremental, 66, 13.9 s | full, 22.9 s | C1 (`std::_Find_arg_cast<unsigned char,char>`) |
| 9 (66cb135f) | incremental, 3, 10.0 s | full, 26.7 s | C1 (a string literal) |
| 11 (2ae5a023) | incremental, 15, 8.5 s | full, 19.9 s | C1 |
| 12 (f5257414) | incremental, 3, 9.8 s | full, 27.5 s | C1 |
| 13 (d5c981bc) | full, 28.6 s: too many modules changed | full, 21.2 s | the same |
| 14 (038bad33) | full, 36.6 s: `not defined by modified objects` | full, 28.1 s | the same |
| 15 (76ccb80c) | incremental, 3, 5.1 s | full, 18.4 s | C1 |

(llvm-readobj relinked incrementally in both, but for one C1 in step
13.) Every one of B's own fallbacks is C1 or C2, not a stamp: on a copy
of step 13's build, raising only `AsmPrinter.cpp.obj`'s stamp (its bytes
as they were) gives `multiple definitions found`, while raising a member
whose aliases' names no other member of its library defines relinks
incrementally.

### C1 kept: `partial-folds=off`, part of `compact`

`compact` now folds no group partially (`partial-folds=off`): a group
folds for every member holding it, into the synthesized member of exactly
that set of members, or not at all; and a name folds only if every
definition of it in the library (every group of that name: the same code
in another environment, a `/FAILIFMISMATCH` directive more, is another
group) moves into one synthesized member (`one_definition_per_name`). The
budget is the same (`max-members=auto`): with no partial folds a set's
gain doesn't depend on the others', so its ranking matters only through
the cap, which LLVM's libraries don't reach.

`decisions.py` (each step's two versions of each library compacted again
and compared without links; steps 12 to 16, 54 libraries):

| | lib.exe's libraries | members breaking C1 | steps with C2 | strength changes | size |
|---|---|---|---|---|---|
| `compact` with partial folds | 6.35 GB | 1,512, in every step | 0 | 2 | 4.93 GB, **22.4%** smaller |
| `compact` (`partial-folds=off`) | 6.35 GB | 0 | 0 | 0 | 5.21 GB, **18.0%** smaller |
| the same, `max-members=auto,cap=none` | 6.35 GB | 0 | 0 | 0 | 5.20 GB, 18.1% smaller |

(An earlier version of this section gave 18.8% and 1,025 for `compact`
with partial folds: that run was `partial-folds=off` without the one
definition per name.)

### The replay with C1 kept: still `multiple definitions found`

The same replay from step 6's commit, the new design archived (every
program linked in full first), opt.exe (llvm-readobj relinked
incrementally in both at every step):

| Step | A: opt | B (compact, C1 kept): opt |
|---|---|---|
| b0d8cf41 | incremental, 18 modules, 4.5 s | full, 13.8 s: `multiple definitions found` (a string literal) |
| 933717ef | incremental, 66, 10.3 s | full, 13.8 s: the same |
| 66cb135f | incremental, 3, 3.4 s | full, 12.9 s: the same (`_Allocate_at_least_helper`) |
| abcbd442 | incremental, 14, 3.9 s | full, 13.6 s: the same |
| 2ae5a023 | incremental, 4, 4.4 s | full, 29.1 s: the same |
| f5257414 | incremental, 3, 3.4 s | full, 14.0 s: the same |
| d5c981bc | full, 20.8 s: too many modules changed | full, 14.9 s: the same |

So C1 isn't the whole rule. What is known (open; see TODO.md):

- It is folding's: LLVMCore compacted (every other library lib.exe's),
  raising `Metadata.cpp.obj`'s stamp alone gives it, with or without
  shared types, the budget, or `--pull=preserve`; lib.exe's LLVMCore
  doesn't.
- Not the aliases: with the moved names left as plain undefined externals
  (no weak external at all), or with weak externals of search kind 1 or
  2, it is the same. Not big objects (the probes pass as big objects
  too).
- Reduced (delta debugging over what folds, `TURBOLIB_FOLD_ONLY`) to
  four functions `Metadata.cpp.obj` and `DebugInfoMetadata.cpp.obj` hold
  (two `DenseMapStorage<...>::getNumBuckets`, `GenericDINode::getRawHeader`,
  `DILocation::getRawScope`): folding the four, the giver's relink is
  full; folding any three, incremental. Their COMDATs' sizes, checksums,
  and selections are the originals'.
- Not reproduced by the probes: many givers, copies in up to 40 other
  libraries, thousands of aliases, a giver whose code calls the folded
  names, folded copies that call COMDATs the giver keeps.

### link.exe crashes switching an `.ilk`'s libraries to another design

Build B's `llvm-tblgen.exe`, linked incrementally against libraries of
the design before C1, relinked against the same libraries made with
`partial-folds=off` (every member's contents different, names the same):

    LINK : fatal error LNK1000: Internal error during IncrBuildImage.Pass1 (access violation)

and a library changed to `fold=none` under an `.ilk` of its compact form
gave `LNK1235: corrupt or invalid COFF symbol table`. link.exe deletes
the `.ilk`; the next link is a full one. The guide says to delete the
programs' `.ilk` files when switching to turbolib, to another version of
it, or between options.

### The cause: a member read again that refers to a name it doesn't define (2026-12-02)

Reduced further (`tools/turbolib/incremental/probes.py`, probes 25 to
39, and issue #156's repro, `relinks.py --issue-156`), the rule is:

**When link.exe reads again a module that refers to a name X without
defining it, the relink is full (`multiple definitions found for X`)
unless the index of the first library listing X names the member whose
copy of X the image uses.** A module that defines X itself (a COMDAT
copy, a common) is spared. lib.exe's libraries meet it by construction:
the index names the first definer in archive order, and the image keeps
the first copy loaded. A compact library's giver (aliases: a weak
external and an undefined record) refers to X without defining it, and
the index names a member that no longer holds the copy the image uses:
the synthesized member's. The four functions of the reduction were the
four of `Metadata.cpp.obj`'s names whose first definer (in archive order)
was a giver; any three left one whose index entry the first definer kept.

So the names a member gives up must stay *defined* in it, in a form that
never wins over the synthesized member's copy. Three forms
(`moved-names`), measured:

| | `aliases` (before) | `copies` | `commons` (the default) |
|---|---|---|---|
| a giver keeps X as | a weak external (search kind 3, default `__ImageBase`) and an undefined record | its own COMDAT, one byte, selection `LARGEST`; the synthesized member's copy `LARGEST` too | a common symbol (undefined, value 1) |
| rule H | met only if the first definer keeps its copy (`IndexedHere`: 18.97% smaller than lib.exe's, LLVM's 63 libraries) | met | met |
| saving (the 63 libraries, against lib.exe's) | 18.97% | 21.61% | 23.02% |
| X's bytes in the image, identical copies | lib.exe's | lib.exe's (360 of 360 links) | lib.exe's (360 of 360) |
| ODR-differing copies in other libraries, link.exe | lib.exe's | **differ** in 108 of 216 links (a `LARGEST` copy beats `ANY` copies) | lib.exe's (216 of 216: a common never wins over a definition) |
| the same, lld-link | lib.exe's | differ | differ in 48 of 144 |
| `main.obj` holds an `ANY` copy, a giver read again | | **full**: `attributes for COMDAT changed across links` | incremental |
| warnings under `/WX`, associative sections, PDB publics | none; the winner's; identical | | none; the winner's; identical |
| left in the image | nothing | a dead one-byte contribution per giver loaded | nothing |

`largest.py` and `commons.py` have the proofs (synthetic objects: link.exe
incremental and full, lld-link, map files, PDBs, associative sections).
Two facts about commons matter:

- **A common with no definition anywhere becomes zeroed storage**,
  silently (link exit 0, no warning: `commons.py`'s control). turbolib
  never writes one without the definition: the self-check requires each
  moved name's common to be defined by a synthesized member its member
  anchors, and each common of a synthesized member's own (a name its
  body refers to that every giver of the member also gave up) to be
  defined by each member anchoring it.
- **link.exe refuses a member read again whose copy became a common**:
  `symbol X was previously initialized and is now common; performing
  full link`. That is a change of fold decision under an unchanged
  source, which incremental archiving (below) avoids. The other way,
  a common becoming the member's own copy again, is accepted (below).

Commons are the default (`moved-names=commons`); `aliases` opts out, and
`copies` stays for measurement. The ODR trade-off: for names whose
copies differ (an ODR violation), link.exe keeps lib.exe's copy under
commons, and lld-link may keep the synthesized member's (it differed in
48 of 144 synthetic links), as it does under aliases.

**LNK1235 (`corrupt or invalid COFF symbol table`) on relinks of a library
that grew.** Found with cdb and public symbols: an incremental relink
reads a changed member's PCH (the precompiled-types member) again
(`CObjFileT<IMAGE_FILE>::ReadSymbolTable`, from `MOD::Pass2` in
`IncrBuildImage`) at its offset in the new library but bounded by the
old library's size: a types member at the end of a library that grew is
read past that bound. The precompiled-types members are now first in the
library (`pull=preserve`), where their offset doesn't move.

### Initialization order: unchanged (measured)

The order of the C runtime's initializer tables is the order in which
link.exe loads the members, so a fold that changed which members load, or
when, would reorder global constructors. It must never change.

- No synthesized member holds an initializer: a unit with a `.CRT$XC`,
  `XI`, `XL`, `XP` or `XT` section (its leader's or an associative one)
  never moves (`Unfoldable::Initializer`).
- opt and llvm-readobj (`initorder.py`): every entry of `.CRT$XC*` (934
  and 62), `XI*`, `XP*`, `XT*`, `XL*` names the same function in the same
  order as with lib.exe's libraries, with link.exe and lld-link,
  `/OPT:REF` and `/OPT:NOREF`; the members link.exe loads (`/VERBOSE`):
  1,813 and 838, the same list in the same order.
- `initfixture.py`: an inline variable and a template's static data
  member with dynamic initializers, held by three units that share an
  inline function that folds (127 groups), and issue #156's repro (587
  groups): the same tables and output as lib.exe's, both linkers.

### What a relink costs with commons (measured)

With commons, opt's relinks after the three members of step 132 change
(`AsmPrinter.cpp.obj`, `DXContainerInfo.cpp.obj`, `IRSymtab.cpp.obj`)
took 5.7 to 6.1 s against lib.exe's libraries' 3.2 to 3.4 s
(`opt_timing.py`). Not the PDB, not the shared types: xperf shows
`link.exe!DelExtFromList` taking the difference. Reading a member again
removes each of its externals from a list of the members holding the
name, and a common's list holds every member of the link holding that
common: the cost is the sum, over the member's commons, of the members
holding each (AsmPrinter's 961 commons: 158,787 holders), about 10 to
17 µs a pair. The names worth folding (the STL's, LLVM's own inline
utilities) are held by hundreds of members across a program's libraries.

Limiting the copies that move, per library (`max-commons=<n>`: the first
n copies move; the skip rule, whole groups over n stay, measured with a
debugging switch), against the saving:

| Rule, per library | Saving (the 63 libraries) | B relink | over A's |
|---|---|---|---|
| no limit | 23.02% | 5.65 to 6.06 s | +2.7 s |
| at most 50 copies | 22.10% | 5.83 to 5.95 s | +2.6 s |
| at most 10 copies | 18.49% | 4.50 to 4.66 s | +1.4 s |
| groups over 50 stay | 21.33% | 5.56 to 6.09 s | +2.6 s |
| groups over 10 stay | 16.70% | 4.21 to 4.43 s | +1.1 s |
| groups over 3 stay | 13.93% | 3.46 to 3.65 s | +0.3 s |

Each library sees only its own holders, so a per-library limit buys the
time back only by giving up most of the folding. What does: a member read
again that holds no commons. That is what incremental archiving gives
the members a developer edits.

### Incremental archiving: `previous` (2026-12-02)

`/TURBOLIB:previous` (the output's own path) or `previous=<path>` folds
from the library folded before (`turbonop_fold::coff::rewrite::previous`):

- a member whose input is unchanged (name, size, and a hash of its bytes,
  as the state recorded) is the previous library's member, byte for
  byte, with its index entries: nothing is parsed, nothing renumbered;
- a member recompiled, or new, is written **unfolded** (*hot*): its own
  copies, as compiled. It stays hot until the library is folded afresh;
- the synthesized and precompiled-types members stay as they were, in
  place; one that no kept member refers to (all its givers changed or
  went) is left out;
- a member removed is left out.

It folds afresh (the plain fold, with a new state) when the previous
library is missing, unreadable, made without `previous` or by the size
guard's unfolded path (no state), or with another fingerprint (turbolib's
build, the settings that shape the output, the PCH files' paths); when two
inputs share a name; when asked (`refold`); when more than
`previous-changes` of its members changed since the previous library (by
default never: link.exe gives up on an incremental relink past 30.5% of a
program's modules changed, 7 of 20 to 244 of 800, `toomany.py`, but a
library sees only its own share, and on the LLVM replay at 30%
LLVMVectorize, 15 of 47 members changed, and LLVMX86CodeGen, 63 of 73,
were folded afresh where opt relinked incrementally against lib.exe's
libraries, and B's relink was a full one); when the hot members have given back more than
`previous-waste` of the library's saving (what each saved when the
library was last folded afresh, against what every member did; by
default never: a fresh fold changes fold decisions, which costs every
program a full link, and on the LLVM replay at 50% `LLVMVectorize`, whose
saving is in a few members edited often, folded afresh at an edit of
them); and when a synthesized member that
kept members still load holds a copy no kept member gave up (all its
givers changed: the copy may be stale). The state is a member of its
own, `turbolib-state-<hash of the library's name>.obj`: an object with
one `LNK_INFO | LNK_REMOVE` section and no symbols, which no index lists
and no link loads, and which the self-check accepts.

What it rests on (`commons.py`, the "hot" transitions; link.exe,
incremental and full, code and data, every load order, with and without
a copy in `main.obj`):

| Between two links | link.exe |
|---|---|
| a giver read again holds its own copy where it held a common; the other givers keep theirs, the synthesized member its body | incremental, 32 of 32; X lib.exe's copy in 96 of 96 |
| the same member edited again | incremental |
| two givers, then every giver, back to their own copies | incremental |
| the synthesized member no longer loaded (every giver its own copy) | incremental |

One difference from lib.exe's library, for an ODR violation confined to
the edited file (its copy of X differs from the others'): with
lib.exe's library a relink keeps the first loaded copy, incremental or
full alike; here an incremental relink keeps the synthesized member's
copy and a full link the edited member's (4 of 8 load orders differ from
lib.exe's). A header edit recompiles every member that includes it, so
every copy changes together and this doesn't arise.

On opt (`opt_hot.py`, the three members of step 132 unfolded; A
lib.exe's libraries):

| | A | B, the member written by turbolib (types shared) | B, its original object |
|---|---|---|---|
| first edit (commons to its own copies) | 3.30 s | 3.72 s, incremental (3 modules) | 3.97 s, incremental |
| the same member edited again | 3.18 to 3.19 s | 3.49 s | 3.40 to 3.44 s |
| initializer tables, members loaded (link.exe, lld-link, REF and NOREF; and the incremental image) | | lib.exe's | lib.exe's |
| the three libraries' size | | +0.9 MB of 213 MB | +3.4 MB |

(The time left over A's, 0.2 to 0.3 s, was put down to the commons the
other, unedited members hold; it is the precompiled-types members, below:
"What a relink costs with shared types".) A hot member is written as its
input, with its own types. Writing it against the existing
precompiled-types member instead (its records that the member holds
become indices into it) was built and measured: the relinks took no less
time, and the incremental image's initializer table ordered some entries
otherwise than lib.exe's library's (link.exe kept another copy of a
COMDAT with an initializer, in its own slot), so it was removed.

`previous.py`: a program relinked incrementally after each of a series of
edits (one member twice, two, a header edit, a member added, one
removed): every relink incremental, the program printing what lib.exe's
library's prints, its initializer tables lib.exe's.

### Initialization order in incremental images: link.exe's own (measured)

The bar is lib.exe's library's image, incremental against incremental and
full against full, never an incremental image against a full one, since
link.exe's own incremental images differ from its full ones
(`previous.py`, link.exe 14.52; `PREVIOUS_ORDER=1` prints each step's
`.CRT$XC*` order, `PREVIOUS_DUMP` keeps each link's output and map):

- **A member removed stays in the image.** After `c removed`, the
  incremental relink against lib.exe's library (which no longer holds
  `c.obj`) keeps `c.obj`'s initializers, and moves `d.obj`'s first: the
  program prints `init d`, `init a`, `init b`, `init c`, from 8 entries;
  a full link of the same library prints `init a`, `init b`, `init d`, from
  7. turbolib's library gives the same 8 entries and the same output, and
  must: a library that made link.exe drop the removed member would differ
  from lib.exe's.
- **Which copy of a COMDAT with an initializer the relink keeps depends on
  more than the inputs.** After the header edit (every unit recompiled,
  each with a copy of `Holder<char>::value`), lib.exe's library's relink
  keeps `a.obj`'s copy, in its slot, and the order is the full link's
  (`int`, …, `char`); the same relink with `/VERBOSE` keeps `b.obj`'s, and
  the order becomes `char`, `int`, …. Deterministic: the same in repeated
  runs, and on one or two CPUs (`PREVIOUS_AFFINITY`), so not a race
  between link.exe's threads. turbolib's library with no section checksums
  in its own members gives lib.exe's order without `/VERBOSE` and the full
  link's with it; with checksums in the types member or the synthesized
  member (below) the reverse. What link.exe's choice rests on isn't known;
  `/VERBOSE:INCR` says only that 5 of 235 modules changed, in both.
- **A member removed whose copy the image kept costs a full link.** When
  two members started holding a COMDAT together (an inline type's
  constructor and its `__real@` constant) and one is then removed,
  link.exe links in full ("symbol ... not defined by modified objects but
  referenced by non-modified objects") if the image kept the removed
  member's copy, with either library: `newtype.py` gives lib.exe's
  library the full link and turbolib's an incremental relink; the LLVM
  replay's step 223 (`remove-member-b`) gave turbolib's the full link and
  lib.exe's an incremental one. Which copy the image kept is link.exe's
  choice above.

### A member gone from a library fails the relink (measured)

link.exe's incremental relink reads a module that went away from a
library at its old offset in the new library. The LLVM replay's run 3,
step 229: `previous` left 12 of LLVMVectorize's synthesized members out
(every member that gave them copies had changed); `turbolib0-4546208466f0.obj`
had been at 0x11c7da3e, which in the new library is 89,708 bytes into
`SandboxVectorizer.cpp.obj` (written unfolded, larger), and opt's relink
failed: `LLVMVectorize.lib(turbolib0-4546208466f0.obj) : fatal error
LNK1236: corrupt or invalid COFF sections`, every time (`lab229`: step
228's state kept, step 229 archived and opt linked again, three times).
Where the old offset is past the new library's end, `LNK1107: invalid or
corrupt file: cannot read at ...` (step 230, LLVMX86CodeGen; step 235,
LLVMCore under llvm-readobj; and a types member gone, `transition.py`).
On small libraries the old offset happened to read otherwise
(`synthdrop.py`: incremental, or a full link).

So nothing turbolib made leaves a library an image may have loaded:

- a synthesized member no kept member refers to any more (`previous`):
  the library is folded afresh (`Fresh::Unreferenced`), which link.exe
  relinks in full ("was previously initialized and is now common"; the
  same step 229 with a fresh fold: a full link, no failure). Left as it
  was, its copies, stale, stayed in the image over the edited members'
  own (`previous.py`'s header edit printed the old values); emptied in
  place, link.exe either linked in full ("multiple definitions found" for
  its anchor) or failed (LNK1106) or wrote an image that printed nothing;
- a precompiled-types member under `precomp-min-size`: kept, empty
  (above);
- a library folded from the previous one isn't replaced by lib.exe's
  under the size guard (which took every member turbolib made out at
  once: step 230, its unfolded members having given back 95% of the
  saving).

A member removed from the build is gone from lib.exe's library too; on the
replays link.exe relinked those (step 223) without failing.

**Folding afresh costs full links: what was tried instead (2026-12-03).**
On the LLVM replay (run 3) the fresh fold of a library whose synthesized
member lost all its givers gave opt a full link where lib.exe's libraries
relink incrementally at 5 of the first 15 commits (and none failed). Each
way of keeping the member instead, tried in a lab (step 268's state kept,
the step's libraries archived again and opt relinked as the replay links
it, with a fixed fingerprint so that each build of turbolib folds from the
same state), ran into one of four rules of link.exe's incremental relink,
each measured:

1. a module read again that refers to a folded name without defining it
   links in full ("multiple definitions found") unless the index's first
   member listing the name is the one whose copy the image uses (rule H);
2. a module read again that holds a common of a name whose copy in the
   image is another module read again in the same relink links in full
   ("previously initialized and is now common"): which module that is
   (the synthesized member, a member written unfolded, another library's
   member) the archiver can't know;
3. a member gone, or much smaller, at its place fails the relink
   (LNK1236, LNK1107, LNK1106, LNK1235);
4. a copy left stale where every member's changed runs old code (the
   image keeps a module's copy that isn't read again).

| Kept how | At step 268 |
|---|---|
| its givers giving again (commons), it made again from their copies | full: rule 2 (previous.py's header edit too) |
| its givers written unfolded; it as it was, or made again of its units still the same | full, rule 1: made again, it refers to a unit it left out (`densemap::detail::mix`) |
| that, with its commons as they were | full, rule 2 |
| that, without commons, leaving out every unit that refers to one | LNK1235: rule 3 |
| it defining every folded name it refers to (copies of its own), padded to its old size | the self-check refuses it (a COMDAT in two synthesized members), and the unfolded library fails the relink: rule 3 |

So `previous` folds afresh (`Fresh::Unreferenced`): never a failure, a full
link where that member's givers all change at once. lib.exe's libraries
have no commons and no shared members, and none of the four applies to
them.

### Section checksums (`.chks64`) in turbolib's members (measured)

cl writes a `.chks64` section: per section, the first 8 bytes of its
SHA-256 (0 for uninitialized data and for `.chks64` itself). A section
without one, link.exe hashes (`SymCryptSha256`) at each link that reads
it, which is a third of the extra time of a relink with shared types
against one without (the rest is the PDB's `DBI1::invalidateSCforMod`).
turbolib writes none for the sections it makes or rewrites. Writing them
(a debugging switch, measured and removed):

| Checksums in | opt edit loop, mean (first edit) | Initializer order (`previous.py`) |
|---|---|---|
| none (turbolib's own sections) | 3.45 s (3.64 s) | lib.exe's |
| the givers' rewritten debug sections | 3.42 s (3.56 s) | lib.exe's |
| the synthesized members | 3.42 s (3.59 s) | differs at the header edit |
| the types member | 3.37 s (3.46 s) | differs at the header edit |
| all three | 3.34 s (3.55 s) | differs at the header edit |
| A, lib.exe's libraries (an earlier run, same tree) | 3.23 s (3.43 s) | |

Every checksum together gives back a third of the gap to lib.exe's
libraries, and changes the initialization order; the part that keeps it,
nothing measurable. So turbolib's members carry no checksums.

### What a relink costs with shared types (measured)

Where the time over lib.exe's libraries goes, on opt's edit loop
(`edit_loop.py`, the Threadripper; A and B in the same session):

- **Not the edited library's.** One member edited, in a library with no
  types member (`CFGuard.cpp.obj`, `IRPrintingPasses.cpp.obj`) or in
  LLVMCodeGen, the largest (`TailDuplication.cpp.obj`,
  `MachineFunction.cpp.obj`): B over A by 0.16 to 0.34 s each time
  (`--members`). The cost is the link's, whatever is edited.
- **Not more section contributions.** opt.pdb holds 1,014,954 with
  either library set (B's are spread differently: 61,074 in synthesized
  members), and a relink changes none of either's (`--snapshot`, hexcavator
  `pdb -contribs`).
- **Every precompiled-types module, at every relink.** Under cdb, one
  relink (one member changed) calls `mspdbcore!DBI1::invalidateSCforMod`
  5 times with lib.exe's libraries (the changed module, link.exe's own,
  and the program's 3 PCH objects, LLVMSupport's, LLVMCore's and
  LLVMCodeGen's, whichever the changed module uses) and 47 times with
  turbolib's (the same, and each of the 43 types members the program
  loads). Each call walks the contributions; each types member is read
  again, its records hashed (no checksums, above).

So the cost grows with the number of types members a program loads, and
with their bytes. Fewer of them (`precomp-min-size`: no types member in a
library that would share fewer bytes), and only small records shared (at
most 64 bytes each, a debugging switch, measured and removed), against
folding alone:

| B (A: 3.20 s; folding alone's session 3.21 s) | Types members | Their bytes | Saving | Edit loop, mean | Over A |
|---|---|---|---|---|---|
| shared types, every library (`compact`) | 48 | 104 MB | 23.01% | 3.47 s | +0.27 s |
| only of at least 1 MB | about 25 | | 22.61% | 3.42 s | +0.22 s |
| only of at least 2 MB | 18 | 84 MB | 21.26% | 3.33 s | +0.13 s |
| only of at least 5 MB | 8 | 53 MB | 17.61% | 3.27 s | +0.07 s |
| records of at most 64 bytes | 41 | 2.2 MB | 10.30% | 3.28 s | +0.08 s |
| folding alone (`precomp=none`) | 0 | | 10.49% | 3.17 s | -0.04 s |

About 2 ms a types member and 1 ms a megabyte of them, at each relink
(single runs of 5 relinks: ±0.05 s). A types member can't be the library's
PCH object instead (one module fewer): LLVM's 61 libraries hold copies of
the same 3 PCH objects, each the one definition of its PCH symbol for the
whole program, where each library's shared types are its own.

**A types member that went away fails the relink.** Because link.exe
reads every precompiled-types module again at each relink from where the
.ilk says it was, a library that held one and is folded afresh without it
(its shared types now under `precomp-min-size`, or the threshold met in
one fold and not the next) fails the next incremental link: `LNK1107:
invalid or corrupt file: cannot read at ...` (the library shrank) or
`LNK1236: corrupt or invalid COFF sections` (another member there now):
the LLVM replay's run 3, its libraries folded afresh with the new
default, failed so (`LLVMSupport.lib`, `LLVMCodeGenTypes.lib`), and
`transition.py` reproduces it. A types member that comes is read as new,
incrementally. So a library whose shared types are too few keeps its
precompiled-types member anyway, empty (`precomp::stub`: its name and PCH
symbol, which come from the library's name and not its records, and no
records); no member names it, so no link loads it, and an image an earlier
one went into reads it again and relinks incrementally (`transition.py`,
every transition; under `previous` the types member is never left out).

Decided (2026-12-02): `precomp-min-size=2000000` by default, a setting
(`turbonop_fold::Options::precomp_min_size`). On opt it keeps 21.3% of the
23.0% saving with 18 types members of 48, for a relink 0.13 s over lib.exe's
libraries' rather than 0.27 s. A type server (the shared types in a PDB
beside the library, `LF_TYPESERVER2`) might avoid the module altogether:
TODO.md.

## Rust's `.rlib` archives (2026-12-01)

Issue #151 (turbolink not resolving a `compact` library's
`__@@_PchSym_turbolib_<hash>`, fixed by #152) was found "testing
windows-rs", which cargo builds without `lib.exe`; one likely path was
`.rlib`s archived again with `compact` and linked with turbolink (and
another, its C++ interop fixtures, is the section above). So:
microsoft/windows-rs (`dba7bd6d`) built for `x86_64-pc-windows-msvc`
with rustc 1.100.0 (8 samples, 8 test packages: 136 test programs, 385
tests), its `.rlib`s archived again with turbolib, and the programs
linked with them.

**What rustc writes.** An `.rlib` is an archive in LLVM's COFF dialect
(the target's `archive_format: "coff"`), written by the
`ar_archive_writer` crate (a port of LLVM's `ArchiveWriter`),
deterministically: the two linker members and `//`, then `lib.rmeta` (a
COFF object of one `.rmeta` section, which rustc reads by name),
`lib.rmeta-link`, the codegen units' objects (`*.rcgu.o`), and for
`raw-dylib` imports, short import objects named after their DLL
(`kernel32.dll`, several members of one name). Release rlibs built for
LTO hold LLVM bitcode instead of objects.

**Archived again plainly: byte for byte, as `lib.exe` and `llvm-ar`
do.** Of 171 rlibs (67 Debug, 67 Debug built with another linker, 16
Release with thin LTO, and the toolchain's 21 `std` rlibs), the `lib`
personality (`turbolib lib /Brepro /OUT:x.rlib x.rlib`) and the
`llvm-ar` personality (`llvm-ar --format=coff qcsDL`) wrote every one
back byte for byte, and so did the real `lib.exe` 14.52 (`/Brepro`) and
`llvm-ar` (LLVM 24): rustc's archives are those tools' archives. The
`llvm-lib` personality writes what the real `llvm-lib` writes (134 of
134 Debug rlibs compared), which is another archive: the members of an
archive it is given, in reverse order (`lib.rmeta` last).

**rustc and both linkers take turbolib's rlibs.** With the rlibs in
cargo's target directory replaced (dates kept, so cargo rebuilt none of
them) and the top packages rebuilt, rustc read their `lib.rmeta`, and
every program built, linked, and passed its tests, `compact` and the
`llvm-lib` order alike: with link.exe, with turbolink, and (the Release
build, thin LTO) with rustc's LTO reading the reordered bitcode rlibs.
Relinking 20 of the programs (rustc's own link lines, `-C save-temps`,
every variant's rlibs at one path) with link.exe and turbolink:
`compare-images` finds each program linked from `compact` or `llvm-lib`
rlibs equivalent to the one from rustc's (one sample's link.exe
difference is the temporary file name of its manifest, the same between
two links of rustc's own rlibs). Member order, alignment, the index, and
`lib.rmeta`: nothing broke.

**#151 reproduces this way.** turbolink before #152 (`6692e666^`) fails
programs linked with `compact` rlibs: 20 of 20 relinks, and the cargo
build stops at its first links, `LNK2001` for the libraries'
`__@@_PchSym_turbolib_<hash>`; with rustc's or `llvm-lib`'s rlibs it
links them all. turbolink with #152 links them all and the tests pass.
That this was the reporter's path is likely, not proved: the issue's repro is
C++.

**What `compact` saves on rlibs: shared types only.** The 67 Debug
rlibs, 497.6 MB, are 468.5 MB compacted (5.8%; `windows` 272.8 to 257.8
MB, 5.5%; `toml` 19.7%, `regex-automata` 15.8%). It is all `precomp`:
Rust's objects hold almost no COMDATs (198 units of folding in 67
rlibs, none folded), and 56 rlibs got a precompiled-types member (their
sharing members' `.debug$T` 54.3 MiB to 16.2 MiB); the size guard kept
two as they were. Proc-macro dependencies (no debug information), the
`std` rlibs (0.05%), and LTO's bitcode rlibs (nothing readable) save
nothing. `turbolib verify` passes all 67. (Measured before
`precomp-min-size`: with its default, 2,000,000 bytes, only an rlib whose
shared records come to that much gets a precompiled-types member.) With `/Brepro`, a synthesized
member's date is `-1`, as `lib.exe /Brepro` writes, which `llvm-ar tv`
can't print (it lists the names).

**Fixed: `--compact` in the `ar` personalities was silent on COFF.**
`turbolib llvm-ar --compact --format=coff` (the natural way to archive an
rlib again) folds ELF and Mach-O only, and wrote COFF archives unfolded
without a word. It now says so in one line (the archive is written
unfolded, as when folding fails; `strict` makes it an error), naming the
`lib` personality, which folds them (`unix::tests::compact_coff_objects_are_said_unfolded`).

## Decisions

| | Decision |
|---|---|
| Order | Visual C++ COFF first (x64, then ARM64 and x86; ARM64EC later). ELF next, Mach-O last. |
| Form | One binary for every object and archive format. It is a drop-in replacement for `lib.exe` and `llvm-lib`, for `ar` and `llvm-ar`, and later for `libtool -static` (see [Commands](#commands)). There is also a `compact` command that rewrites an existing library. |
| Defaults | Permanently the tool turbolib replaces: with no options, the output is byte for byte `lib.exe`'s, `llvm-lib`'s, `ar`'s, `llvm-ar`'s, or `llvm-libtool-darwin`'s (with `/Brepro` or deterministic mode where those need it). Compaction is always opt-in, with one option, `compact`, for its complete, recommended mode (see [Settings](#settings-compact-and-the-defaults)). |
| Correctness | Compacted output links identically (see [Conservativeness](#conservativeness)). Every less conservative mode is opt-in and named for what it gives up. |
| LTO | Out of scope for now. `/GL` objects, LLVM bitcode, and GCC LTO objects pass through untouched. The builds this is for are not LTO builds. |
| Unrecognized input | A member with anything turbolib doesn't recognize passes through untouched. `--diagnose` (`/TURBOLIB:DIAGNOSE`) says, for each such member, what it didn't recognize. |
| Statistics | `--stats` (`/TURBOLIB:STATS`) prints, when the library is written, what was folded and shared, the bytes saved by category, what was passed through and why, and the time each stage took. |
| Threads | `-j N` (`/TURBOLIB:THREADS=N`). `-j 1` is strictly single-threaded, like `lib.exe` and `ar`: no thread pool is created, and nothing is spawned. The default is one thread per logical core. The output is byte-identical for every `N`. |
| Language | Safe Rust. No `unsafe` outside what `turbonop-mmap` already has. mimalloc, as everywhere. |
| Speed | Every stage saturates the cores or the disk (see [Pipeline](#pipeline)). |
| Determinism | The same inputs and options give byte-identical output on any machine and with any number of threads. Buck2's remote cache depends on this. |
| Reporting | Counts and sizes by default. ODR findings are available (`--report odr`) but are never warnings by default: in real code they are everywhere, and noise teaches people to ignore the tool. |
| Name | `turbolib` (app and command), part of the turbonop-utilities suite. On crates.io, `turbolib` is taken (an S3 library, last updated 2022), so the crate is `turbonop-turbolib`, which is free. |
| Crates | Writers go into the format crates that already read these formats (`turbonop-archive`, `turbonop-pe` or a new `turbonop-coff`, and `turbonop-codeview`). The folding engine is a new layer, `crates/link` (`turbonop-fold`, `turbonop-precomp`), at rank 3, which `layers.rs` learns about. The app is `apps/turbolib`. |
| Test data | Small fixtures are synthesized by our own writer or built by a script from sources we write. They are committed. The large corpus is built by a script from open-source C++ (LLVM, abseil, Boost, fmt) and is not committed. Libraries from work are measured at work, and their numbers stay there. |

**Determinism, measured (0.0.1, `/TURBOLIB:compact /Brepro`).** Eleven
libraries of LLVM's Debug `/Z7` build (`clangSema`, 858 MB compacted;
`clangStaticAnalyzerCheckers`, `LLVMCodeGen`, `clangAST`, `clangCodeGen`,
`LLVMAnalysis`, `LLVMCore`, `LLVMRemarks`, `LLVMBinaryFormat`,
`LLVMDemangle`, `LLVMBitstreamReader`, 1.4 MB) gave the same SHA-256 in
three runs; with `threads=1`, `j=4`, `threads=16`, and `threads=64`; with
the inputs copied to another absolute path (the same relative command
line); and, given by absolute paths, from another working directory.
Compact's output depends only on the input bytes, the member names the
command line gives, and the options. (Without `/Brepro` the members are
dated, as `lib.exe`'s are, so builds that cache archives pass it.) The
plain path, checked the same way on `LLVMCore`, is `lib.exe /Brepro`'s
byte for byte from either place.

## What exists, and what's missing

**Existing pieces (readers):**

- `turbonop-archive` reads all three archive dialects, thin archives, and
  import members. It writes the Microsoft dialect as `lib.exe` (with and
  without `/Brepro`) and `llvm-lib` do (`write`), and computes the symbols
  each indexes (`symbols`) (phase 1.2), from the members' object views
  (`turbonop-object`, since the formats review's step 7).
- `turbonop-moduledef` reads `.def` files as `lib.exe` does, and plans
  the import library `lib /DEF` makes of one (phase 1.2).
- `turbonop-pe` read COFF objects and import objects (today
  `turbonop-coff-object` does). Its `ltcg.rs` could recognize `/GL`
  objects, which are passed through untouched.
- `turbonop-codeview` reads type and symbol records, line tables, and
  inlinee annotations.
- `turbonop-debuginfo`'s `coff_object.rs` already turns an object's
  CodeView into a PDB view: relocations applied, `S_GPROC32_ID` resolved,
  checksums and the string table read. That is most of what remapping
  needs to understand.
- `turbonop-elf` (and `turbonop-elf-image`, `turbonop-elf-object`),
  `turbonop-macho` (and `turbonop-macho-image`, `turbonop-macho-object`),
  and `turbonop-dwarf` read the other formats, including split DWARF
  (`program/tests/it/split_dwarf.rs`) and Darwin debug maps
  (`macho-image/src/debugmap.rs`).

**Missing pieces (writers, and everything that decides what to write):**

- **A COFF object model that round-trips.** Read an object into an editable
  form and write it back. Sections, symbols with every auxiliary record
  kind, relocations, string table, and big-obj headers in both directions.
- (Written since: the import descriptor objects of `/DEF` import
  libraries, phase 1.2; the GNU and BSD archive writers and an ELF object
  model, phase 6: `turbonop_archive::unix`, `turbonop-elf-object`.)
- **A complete CodeView writer and type-index visitor.** For every type
  record, symbol record, and C13 subsection, this means knowing every field
  that holds a type index or an id index, and every field that holds a
  checksum offset or a string-table offset. LLVM's `TypeIndexDiscovery` is
  the model. It must be exhaustive, because a missed field quietly corrupts
  the debug information.
- **CodeView type hashing and merging.** Structural (Merkle) hashes of
  records: a record's own bytes, with each index replaced by the hash of
  the record it names. Then a merge that assigns new indices.
- **The folding engine**, the precompiled-types synthesizer, the policy
  layer, and the reports.

## How it works (COFF)

### Units of folding

`NODUPLICATES` COMDATs are never fold units, in any mode. With `/Gy`,
every function is a COMDAT, and ordinary functions with external linkage
are `NODUPLICATES`: they are strong definitions, and two copies of one
are a duplicate-symbol error that the linker must still report.

A **fold unit** is a COMDAT leader plus everything that must move with it:

- the leader's section;
- its associative sections (`.pdata`, `.xdata`, `.debug$S`, `.CRT$XCU`,
  sanitizer metadata), transitively;
- the static (local) symbols defined in those sections: `$LN` labels, jump
  tables, `$ip2state$`, `$cppxdata$`, `$stateUnwindMap$`;
- its **outside references**: every relocation target that is not inside
  the unit. These are external symbols, other COMDATs, and local symbols
  defined in non-COMDAT sections of the member (see
  [internal linkage](#internal-linkage-references)).

The unit's **identity hash** covers:

- the bytes of every non-debug section in the unit;
- the characteristics and names of those sections (`.text$mn` and
  `.rdata$r` order the image);
- each relocation as (section, offset, type, target), where a target
  outside the unit is named by its symbol name and a target inside it by
  its position;
- the selection type and the COMDAT checksum;
- the member's **environment key** (below).

Debug sections are not in the identity. They come along with whichever
copy survives, which is exactly what the linker does with the copies it
discards.

### The environment key

The environment key covers the facts about a member that a folded unit
must not lose. Synthesized members are grouped by this key, and in
select-any mode it bounds which copies may stand in for each other:

- the machine type;
- the `@feat.00` bits (SafeSEH, `/guard:cf`, `/guard:ehcont`, `/kernel`, and
  any others found in phase 0);
- `/FAILIFMISMATCH` values in `.drectve`, such as `_ITERATOR_DEBUG_LEVEL`
  and `RuntimeLibrary`;
- the compiler identity from `S_COMPILE3` (front end and back end
  versions, language, flags);
- for `/Zi` objects, the type server's signature;
- the instrumentation in use: ASan, SanCov, `/JMC`, `/hotpatch`.

### Rewriting a library

1. **Read** every input in parallel. Inputs are objects and libraries, and
   input libraries are taken apart into their members. Pass through
   untouched: `/GL` objects, import members, objects of another machine,
   and anything turbolib doesn't understand. (A member turbolib produced
   is understood, so compacting a compacted library is idempotent.)
2. **Find and hash** every member's fold units.
3. **Group** units by identity hash. For each group, decide by policy
   whether it folds, and choose its survivor deterministically: the first
   copy in member order, regardless of thread timing.
4. **Lay out the synthesized members.** Folded units are grouped by the
   *set of members that held a copy* and by environment key. Each group
   becomes one synthesized member. Groups are split when needed to stay
   within section limits (big-obj above 65,279 sections) and a size cap.
   Because a group is defined by its member set, a synthesized member is
   wanted exactly when one of those members is.
   Under `--max-members` ([2.9](#synthesized-members-to-a-budget-29)),
   at most so many members are made, each for a chosen set, and a group
   goes to the largest chosen subset of its own set (its other members
   keep their copies) or doesn't fold.
   A synthesized member that would save less than `--min-saving` bytes
   of the library, net (default 4096), isn't made, and its groups' copies
   stay: each member a link loads costs the PDB a module stream of at
   least one 4 KiB block (see [2.7](#synthesized-members-in-a-pdb-27)),
   and what it adds can outweigh what it removes ([what a member
   costs](#what-a-synthesized-member-costs-and-the-size-guard-28)).
5. **Rewrite each original member**:
   - Remove the folded units' sections.
   - Make each removed leader (and each other external defined in the
     unit) an undefined external, and give the name a second symbol
     record, an alias weak external whose default is `__ImageBase`
     ([the alias technique](#the-alias-technique)).
   - Add an undefined reference to the **anchor** symbol of each
     synthesized member it gave units to. This keeps unreferenced COMDATs
     alive under `/OPT:NOREF` (the default with `/DEBUG`) exactly when they
     were alive before.
   - Renumber sections and symbols, and rebuild the symbol table.
   - Split the per-object side tables ([below](#side-tables)).
   - Rewrite `.debug$S` and `.debug$T` (phase 3).
6. **Write each synthesized member**:
   - the units;
   - a defined anchor symbol;
   - a `.drectve` holding the environment's `/FAILIFMISMATCH` directives;
   - `@feat.00`;
   - its side-table entries;
   - CodeView: `S_OBJNAME` naming it (`turbolib:<library>:<n>.obj`),
     `S_COMPILE3` and `S_ENVBLOCK` copied from the environment, file
     checksums and a string table built from what its units' lines use,
     and the units' `.debug$S` with indices remapped into its own types
     (or into the shared precompiled types, phase 3).
7. **Write the archive**: members in a deterministic order (original
   members in input order, then synthesized members, then the
   precompiled-types member), both linker members, `/<ECSYMBOLS>/` when
   needed, and the long names.

### Folding a folded library

A build that makes libraries of libraries (Buck2's) gives turbolib its own
output as input: synthesized members (`turbolib<n>.obj`), a
precompiled-types member (`turbolib-types-<hash>.obj`), and members whose
moved names are alias weak externals. The engine reads them as it reads
any object, so:

- **Folded members fold again.** An input's synthesized member is an
  object like another: its units fold with other members' copies of them,
  and it gives them up as an original member does (its names become
  aliases, and it refers to the new synthesized member's anchor). A link
  that loads a member of the input still loads, through that member's
  anchor, the input's synthesized member, and through its anchor the new
  one: the chain keeps the alias technique's guarantees (each loaded
  member's moved names are defined by an alias until the anchors bring
  their strong definitions; the index names the original definers).
- **Synthesized members of several inputs merge** the same way: two
  folded libraries' synthesized members holding copies of one inline
  function are two members holding identical units, and the copy moves to
  one new synthesized member that both anchor.
- **Precompiled types.** Where the library holds a precompiled-types
  member turbolib made, the members of its machine keep their types as
  they are, and no other such member is made for that machine: its users'
  records are shared already. (Absorbed and shared again, as a compiler
  PCH's users are, their records went into a new precompiled-types member
  beside the inputs', which their other users keep: `LLVMSupport.lib` and
  `LLVMCore.lib`, each folded, folded together came out 1.0% larger than
  `lib.exe`'s combination of them, and 2.5% larger again folded alone.
  And what the other members shared among themselves made yet another
  member at each fold.) So objects added to a folded library don't share
  types; their COMDATs fold as any others. Should a member become a user
  of an input's types member, `verify` accepts its new reference to that
  member's PCH symbol when the member's `LF_PRECOMP` names it and it
  defines its PCH symbol alone and has no side effects (so that loading
  it resolves no other name).
- **Names.** New synthesized members skip the names input members have
  (`turbolib0.obj` is taken by the input's): two members of one name would
  be one too many, since `lib.exe` replaces one with the other when it
  archives the library again. A first fold's names are as before.
- **The old alias default.** Libraries folded before 2026-11-28 have
  `__turbolib$alias` as their aliases' default, and every synthesized
  member defines it, as the same absolute 0 ([the alias
  technique](#the-alias-technique) has why it's gone). Folded again, each
  member's records of it (a default, a definition) become undefined
  references to `__ImageBase`, in place (no symbol moves), so the result is
  in the new form throughout, and has no name aliased with both defaults
  (link.exe's LNK1227 for two weak externals of one name with different
  defaults). A link of an old-form library with a new-form one of the
  same code fails with lld-link (duplicate symbols, measured on
  `tools/turbolib/refold`'s objects; link.exe linked it): fold the old one
  again first. A member the fold doesn't otherwise change is
  rewritten for it alone: a quick look for the name's bytes finds them.
  Archived again unfolded, the old form stays: turbolib's `lib` personality
  doesn't warn LNK4006 for it, nor index it (`lib.exe` does both); `verify`
  accepts a library in either form, not both, and doesn't count `lib.exe`'s
  index entry for it.

`tools/turbolib/refold/run.py` folds once, then folds again alone, with
more objects, two folded libraries together, and a third time, with
`--strict`; checks each with `verify` against `lib.exe`'s library of the
same inputs, for members of one name; and links a program against each and
against `lib.exe`'s library with both linkers, under `/OPT:REF` and
`/OPT:NOREF`, for `compare-images` and the programs' output.

### Side tables

Some sections are per-object tables that are not associative to any one
COMDAT. Each entry names its target through a relocation (or, for
`.sxdata` and the `/guard` tables, a symbol index), so each can be split:
an entry stays with the member whose code needs it, and is copied to the
synthesized member that receives that code.

| Section | Entry | Rule |
|---|---|---|
| `.gfids$y`, `.giats$y`, `.gljmp$y`, `.gehcont$y` | symbol index | The functions whose address is taken (and a vftable's functions), the `__imp_` symbols whose IAT entry's address is taken, the labels after `setjmp` calls, and the labels a catch continues at. cl `/Gy` writes each function's in a COMDAT associated with it; `/Gy-` code and clang-cl, one table per object. Entries naming an external stay (now undefined, which both linkers resolve: measured) and are copied to the synthesized member for the code that refers to them; entries naming a moved unit's labels go with it. A superset is harmless. A missing entry is a CFG failure at run time, so err toward more entries. |
| `.sxdata` (x86) | symbol index | The handlers the member's functions register (`__ehhandler$...` in the function's `.text$x`, `__except_handler4`); one table per object. Split as the `/guard` tables are; an index naming an undefined external resolves (measured, both linkers). |
| `.debug$F` (x86 FPO) | relocation | 16-byte `FPO_DATA`, a `DIR32NB` relocation at each record's start naming the function: in a COMDAT associated with it (`/Gy`), or one table (`/Gy-`). Each record moves with its function. Without `/Z7` cl writes one for every function; with it, only for SEH functions. |
| `.voltbl` | bytes, or symbol index | x64 `/volatileMetadata` (off by default in 14.52; ARM64 and ARM64EC write none): in a COMDAT associated with a function, its volatile accesses' offsets as bytes; outside COMDATs (`/Gy-`), records of `0xFFFFFFFF`, a symbol index, and offsets. Records move with their function. link.exe reads them only from objects with `@vol.md`, which synthesized members copy. lld-link writes no volatile metadata. |
| `.retplne` | section number | cl `/d2guardretpoline` (`/guard:retpoline` includes the WDK's `guardcfw.h`, and with an empty one cl 14.52 rejects it, C1049; the `/Qspectre` options make none): `RetpolineV1\0`, then records of a size, a section number, and (kind, offset) pairs for the section's indirect calls, import jumps, and switch jumps. One table per object. Records move with their section. `link /guard:retpoline` makes dynamic relocations of them; lld-link has no `/guard:retpoline`. |
| `.llvm_addrsig` (clang-cl) | ULEB128 symbol index | The address-significant symbols, for lld-link's ICF. Split as the `/guard` tables are. |
| `.chks64` | per section | Dropped from every member turbolib changes. Neither linker checks it in a full link (phase 0). Incremental linking is still to test. |
| `.msvcjmc` | COMDAT already | Nothing to do. |
| `.drectve` | directive | Stays in the original member. `/FAILIFMISMATCH` is also copied into synthesized members. `/EXPORT` of a folded symbol still resolves, through the synthesized member. |

Any section turbolib doesn't recognize in a member makes that member pass
through unfolded, with a report. turbolib never guesses about these: the
user says what they are ([below](#sections-of-your-own---sections)).

### Sections of your own (`--sections`)

Programs put tables in sections of their own: `#pragma section` and
`__declspec(allocate)`, `#pragma init_seg(".mine$m")` (a translation
unit's dynamic initializers in `.mine$m`, which the program brackets with
`.mine$a` and `.mine$z` and runs, as the C runtime runs `.CRT$XC*`),
`__declspec(code_seg)`. One such section keeps its member from folding
(`Unfoldable::UnknownSection`), and in a large program that has them in
most objects, almost nothing folds. `--sections=<pattern>:<kind>[,...]`
(`/TURBOLIB:sections=`; `turbonop_fold::sections`) declares them:

- **Patterns**: an exact name, or the start of names and `*`
  (`.myinit$*` is `.myinit$a`, `.myinit$m`, `.myinit$z`). Byte for byte,
  case and all, as the linkers compare names; a long name (`/123`) by the
  name it stands for. Only names turbolib has no rule for (its rules win:
  `units::known`), and of several declarations that match, the last.
  Every declaration adds to the list (from `TURBOLIB_OPTIONS` and the
  command line alike); `sections=none` empties it. The default is none,
  and `compact` declares none: without options the output is `lib.exe`'s.
- **`data`**: contents the linker only concatenates. Outside a COMDAT, it
  stays in its member, as all non-COMDAT data does, and isn't a side
  effect. In a COMDAT, it is an ordinary unit's section, or (associative)
  part of its leader's unit, and moves with it, as `.pdata` does; its
  bytes and relocations are part of the unit's identity. Every check of
  a unit still applies (references to locals outside it, references to
  its locals from outside, relocations naming no symbol, ...).
- **`initializers`**: entries of a table that runs, as `.CRT$X*`'s are
  treated. Outside a COMDAT and not empty, it gives its member side
  effects (`units::Facts::side_effects` and the analyzer's
  `member::Member::side_effects`); a unit holding one is
  `Unfoldable::Initializer` (moved, its entry would take the synthesized
  member's place in the table's order); `--locals=copy` never copies from
  it (`units::registration`).
- **The self-check** (`turbonop_verify::Options::sections`, and `turbolib
  verify --sections=`) takes the same declarations: declared initializers
  are side effects there too; a moved COMDAT holding an initializer entry
  (`.CRT$X*` or declared) fails ("COMDATs holding initializers moved"), as
  does a COMDAT moved out of a member with a section neither known nor
  declared ("COMDATs moved from members with sections of unknown kinds").
  It now reads clang-cl's `.llvm_addrsig` as the side table it is (ULEB128
  symbol indices, split as the `/guard` tables are), which before made
  every fold of clang-cl objects with address-significance tables fail it.
- **ELF and Mach-O.** ELF has no "unknown" sections (an unrecognized
  section is plain data already); a section outside groups whose name is
  a C identifier is a table a program finds by `__start_` and `__stop_`,
  and gives its member side effects: declared `data`, it doesn't; declared
  `initializers`, any section does, and one in a group keeps the group
  from moving, as `.init_array` does. Mach-O: a section the linkers give
  no meaning gives its member side effects ("a section of its own"):
  declared `data` (by its section name, without the segment), it doesn't;
  declared `initializers`, it does, and its atoms stay. The linkers' own
  sections keep their rules. `turbolib verify` reads them the same way.
  (Not tried on real ELF or Mach-O objects with such sections.)
- **Finding what to declare.** Under `stats` (and `diagnose`), each name
  that kept members from folding: how many members, how many with no
  other such name, and the bytes of their COMDAT copies that have a
  foldable copy elsewhere in the library (counted by finding the members'
  units again with the names declared `data`; not a group's first copy
  when every copy is in such members): at most what declaring it saves,
  before `--pull=preserve`, `--min-saving`, and `--max-members`
  (`rewrite::Report::unknown_sections`). The guide has the steps.

**Proved with real links** (`tools/turbolib/sections/run.py`, objects
from `tools/turbolib/sections`: an initializer vector `.myinit$a..z` that
main runs in order and a registry `.myreg$a..z` whose entries main runs
and sorts; each translation unit's dynamic initializers put there by
`#pragma init_seg`, a global's outside COMDATs, an inline variable's in a
COMDAT associative to the variable; cl 14.52 and clang-cl, `/O1 /Gy /Z7
/MT`). Declared `.myinit$*:initializers,.myreg$*:data` and folded under
each of `pull=preserve|relaxed` and `locals=keep|copy` (`--strict`: the
self-check passes), the registry's COMDAT entry moves into a synthesized
member (clang-cl's under every mode; cl's under `locals=copy` alone:
cl's inline variables' initializers are `static` functions in COMDATs of
their own, which the entries name; until 2026-11-30 only under
`relaxed`, since cl writes an `/INCLUDE` of each such variable, a side
effect), and the initializers'
entries never move. Linked with link.exe and lld-link, `/OPT:REF` and
`/OPT:NOREF`, every program prints what the same program linked against
`lib.exe`'s library prints (the initializers in the same order, the same
registry), `tools/turbolib/loads` finds the same members loaded in the
same order, and `compare-images` finds the images equivalent for every
cl fold under `locals=keep`, and every clang-cl fold but with lld-link
`/OPT:NOREF`, where it finds the line blocks of clang-cl's `static`s'
dynamic initializers (`dynamic initializer for 'mine'`: one per object,
of one name and the same code) attributed to the other object
(`reg_a.cpp:0` against `reg_b.cpp:0`): likely compare-images pairing the
two the other way round once their addresses moved (not shown). Under `locals=copy` the copied `static` initializer is one
more function, as `--locals` says. `turbolib verify --sections=` passes
every cl fold against `lib.exe`'s library; clang-cl's fail it, for a
reason that isn't the sections' and is open (TODO.md): `lib.exe` indexes
clang-cl's `??_E` (weak alias) definitions otherwise than turbolib's
writer does (`??_EShape@@UEAAPEAXI@Z` to the last member that has it,
turbolib to the first), so `turbolib verify` of `lib.exe`'s library
against itself fails too, and turbolib's unfolded library of these
objects isn't `lib.exe`'s byte for byte.

### Internal-linkage references

A unit whose relocations reach a local symbol defined outside it is
handled according to `--locals`:

- a header's `const int k = 10;` has internal linkage, so each TU has its
  own `k`;
- `static` helpers;
- anonymous namespaces.

| Mode | Behavior |
|---|---|
| `keep` (default) | Such a unit doesn't fold. |
| `copy` | The unit folds, and the locals it reaches are copied into the synthesized member as locals. Only the address identity of those locals is observable, and comparing it across TUs is already an ODR violation. |
| `merge` | As `copy`, and identical copied locals within a synthesized member are merged. |

As written in phase 4 (`turbonop_fold::coff::rewrite::locals`), what `copy`
copies, and what it refuses:

- **Local units**: a COMDAT whose symbols are all local (`static inline`
  functions, anonymous namespaces' inline functions, and their
  `.pdata`, `.xdata`, and `.debug$S`), copied whole. Its original goes
  from its member too when only units that move refer to it ("absorbed");
  when anything that stays refers to it (code outside COMDATs, a unit that
  stays, an auxiliary record, the table of code that stays) it stays, and
  the synthesized member has its own copy. A local unit nothing refers
  to never moves: in a registration section (`.rtc$IMZ`'s
  `_RTC_InitBase`, one per object under `/RTC1`), the number of copies is
  the number of calls.
- **Pieces**: the bytes of a read-only data section outside COMDATs
  (`.rdata`) from the local symbol to the next symbol of the section (or
  its end), with their relocations: `$SG` string literals, internal
  constant tables. The original always stays.
- **Never**: writable data (`.data`, `.bss`: a copy would be another
  variable, which is more than address identity); registration sections
  (`.CRT$*`, `.rtc$*`, `.tls*`, `.00cfg`); code outside COMDATs (without
  `/Gy`, and clang-cl's `static` functions, each in a section of its own
  that isn't a COMDAT), whose symbols don't bound functions; a place named
  by a section symbol; anything a side table names; a local symbol of a
  unit that has external symbols too; a reference whose in-place addend
  points outside the piece (read for x64 and x86 relocations; other
  machines' relocations to pieces aren't read, so their units stay); and
  a unit whose debug information refers to a local outside it.
- **Identity** is structural: each local reached is named by its place
  in the order the unit's code names them, followed by the contents of
  everything reached, numbered breadth first. A piece's contents leave
  out the zeros at its end (alignment padding before the next symbol,
  which depends on where the compiler put it): `{1, 2, 0}` and `{1, 2}`
  are the same, as two definitions of an inline function that name them
  can be the same function only if they are, by the ODR.
- **What a program can tell**: the addresses of the copied locals (two
  functions that return `&k` from one translation unit can return two
  addresses, when one of them moved and `k` stayed too). C++ leaves which
  copy of an inline function a link keeps to the linker, and an inline
  function that names an internal-linkage entity in several translation
  units is an ODR violation unless only the entity's value is used, so
  only a program already depending on that choice can tell.
- **`merge`** makes one copy of each local of given contents (its
  structural hash, as the identity) in a synthesized member: copies from
  different members whose bytes are the same, as string pooling (`/GF`)
  and ICF do. Locals in different synthesized members are never merged.
- Copied local units keep their debug information (their `.debug$S`,
  renumbered as a folded unit's); a copied piece has none (a constant
  table's `S_LDATA32` stays in its member's module). Per-object side-table
  entries naming a local unit (clang-cl's and `/Gy-`'s `.gfids$y`) are
  copied with it. Duplicate local COMDAT names in one synthesized member
  (two members' copies of one `static` function) get a `$turbolib<n>`
  suffix: one object can't hold two COMDATs of one name.
- Not written: giving a local unit that stays an external name in the
  synthesized member, so that the members that keep referring to it could
  share one copy (it would also fold the local units only code that stays
  reaches). Copying alone needs no names no compiler made.

## Settings: `compact` and the defaults

With no options nothing is compacted, in every personality and for every
format: the output is the replaced tool's, byte for byte (see
[Decisions](#decisions)). That is permanent.

`compact` turns compaction on in its complete, recommended mode for the
library's format, with the safe defaults of everything else
(`pull=preserve`, `locals=keep`, `min-saving=4096`, `size-guard=on`,
`verify=full`):

| Format | `compact` means |
|---|---|
| COFF (`lib`, `llvm-lib`) | `fold=identical precomp=library max-members=auto` (the members that save at least 256 KiB each, at most half the library's member count: [2.9](#synthesized-members-to-a-budget-29)) |
| ELF (`ar`, `llvm-ar`, `ranlib`, `llvm-ranlib`) | `fold=identical` (`precomp` is CodeView's) |
| Mach-O (the same, and `libtool`) | `fold=identical`, with `size-guard=on` (off by default for Mach-O). Experimental, and not profitable (the Mach-O corpus's archives folded are 5.0% larger: [7.7](#plain-archiving-by-default-and-its-speed-77)); the size guard writes the plain archive whenever the folded one wouldn't be smaller |

The other options tune it. **An option that is named wins over what
`compact` implies**, whatever their order, and whether each is on the
command line or in `TURBOLIB_OPTIONS`: `compact` fills in only what no
option names. So `compact precomp=none` folds without shared types,
`compact max-members=none` makes one synthesized member for each set of
members (as before the budget), and
`compact fold=none` turns compaction off (nothing folds, and `compact`
implies no `precomp` or `size-guard` either; a named `precomp` still
applies). Between named options the settings precedence is as before:
`TURBOLIB_OPTIONS` is read first and the command line after it, the last
one given winning, so the command line wins. A build can set
`TURBOLIB_OPTIONS=--compact` and turn one library off with
`/TURBOLIB:fold=none`, or set `--fold=none` in the environment to keep a
command line's `compact` from folding anything.

(`apps/turbolib/src/settings.rs`: `Settings::finish` applies `compact`
once every option is read; its tests and `defaults.rs` pin all of this.)

## Conservativeness

Each axis is its own option, so a team can say exactly what it gives up.
`compact` is the conservative choice on every axis.

### `--fold`: which copies count as the same

| Mode | Folds |
|---|---|
| `none` (the default) | Nothing. turbolib is just `lib.exe` (phase 1). |
| `identical` (`compact`'s) | Units whose identity hashes are equal. |
| `select-any` | Units that the linker could legally substitute for each other, by selection type. See the table below. |

How `select-any` treats each selection type (as written in phase 4: the
copies of one name are those with the same external names, selection, and
environment key):

| Selection | In `select-any` |
|---|---|
| `NODUPLICATES` | Never folded (not a fold unit in any mode). |
| `ANY` | Folded. The survivor is chosen by `--pick`: `first` in member order (the default, the copy the archive index names), or `largest` (the largest COMDAT section, the first of those). |
| `SAME_SIZE` | Folded when the COMDAT sections' sizes agree. When they don't, the copies stay (identical ones still fold as `identical` folds them), and `--stats` lists the name and its copies, because the linker would fail only if two disagreeing copies reached one link. |
| `EXACT_MATCH` | Folded when the checksums and sizes agree. Otherwise, as for `SAME_SIZE`. |
| `LARGEST` | Folded, keeping the largest, whatever `--pick` says. The linker keeps the largest among the copies in a given link, so this can choose a copy from a member that link never loads. That is allowed by the semantics, but it is a different choice. |
| `ASSOCIATIVE` | Always follows its leader. |
| Mixed | Copies of one name with different selections never fold together. |

In both `identical` and `select-any`, only units with the same
environment key fold together.

**What `select-any` gives up, exactly.** A link that loads members A and B
both holding `ANY` copies of F keeps one of them, the first it reads;
turbolib keeps one for every link, the survivor. When the copies' code
differs, a link that loads only B now gets A's copy (through the
synthesized member B anchors), which no link of the original library
could have given it: `ANY` says the copies may stand for each other, not
that the linker would have chosen that one. Copies whose code differs are
an ODR violation in C++ (unless they differ only by compiler options in
other environments, which `select-any` never mixes), so a program that
can tell is already one whose behavior depends on link order;
`--report odr` lists them. Under `--pull=preserve`, `select-any` folds a
name's differing copies only if every definition of the name in the
library is such a copy (no other selection, no definition outside a
COMDAT unit, no member passed through), and all of them refer to the same
external names (by relocations and side-table entries, through the locals
they reach too). Each member that gives up a copy keeps that copy's
references, so a synthesized member then needs nothing its members didn't,
and the same members load as before (`turbolib verify` checks this
statically for every synthesized member under `preserve`: the names it
refers to are names each member anchoring it referred to or defined).
Copies that refer to other names (an inline function whose
`#if` calls another function in each translation unit) stay, reported as
"copies with other code refer to other names".

### `--pull`: which members a link loads

A linker loads a member when it defines a symbol the link still needs.
The archive index sends each symbol to the first member defining it. If a
folded symbol F was the only reason some link loaded member A, that link
no longer loads A, because the synthesized member defines F now. When A
has side effects, they leave that link:

- dynamic initializers;
- self-registering factories;
- TLS callbacks;
- `.drectve` contents (`/DEFAULTLIB`, `/INCLUDE`, `/alternatename`).

| Mode | Behavior |
|---|---|
| `preserve` (default) | Nothing about which members load changes ([the alias technique](#the-alias-technique)): the index sends every name to the member it sent it to. A group is folded only if every definition of its names in the library is a copy with the same code (so whichever copy a link keeps is the same; under `select-any`, a copy of the same kind that refers to the same names: see "What `select-any` gives up"), whatever the member the index names for them does when loaded (on COFF; ELF and Mach-O, which have no aliases, hold back groups whose first definer has side effects). |
| `relaxed` | Fold regardless, and report the members whose loading may change. |

**The weak-external technique** (history: it was meant for groups whose
first definer has side effects, failed in link.exe, and is gone from the
engine; the alias technique below covers those groups). This is for COFF.
Phase 0 proved it in both `link.exe` and `lld-link` (see [Phase 0
results](#phase-0-results)):

- F stays defined in A, the member the archive index names for it.
- In every other member, F becomes a weak external with
  `IMAGE_WEAK_EXTERN_SEARCH_NOLIBRARY`, whose alternate is a renamed copy
  in the synthesized member (`__turbolib$` and F's name, which can't
  collide with a name a compiler makes).
- The renamed copy shows up in the PDB's publics under its new name. The
  debugger names the function from its `LF_FUNC_ID`, so this matters
  only to tools that fall back to publics.

Expected result: a reference to F still loads A. A link that loads B
without A gets the copy. A link that has both uses A's F. Under
`/OPT:REF`, the copy is discarded when it is unused. ELF has nothing
equivalent, so in phase 6 `preserve` means skipping these units.

**It fails in `link.exe` 14.52** when a strong reference to F reaches the
link from a library member after the weak externals: from a synthesized
member whose code calls F, or from any member that refers to F without
defining it. Then F is reported unresolved (LNK2001), the weak externals
included, though the renamed copy is in the library. Phase 0's spike
passed because its strong reference came from an object on the command
line, which the linker reads before searching libraries. Reproduced with
three objects (an inline `F`, an inline `G` calling it, and a member with
a dynamic initializer first). So the engine never used it, and until
2026-11-30 such groups weren't folded under `preserve`: the first
version of the alias technique below left a moved name undefined in its
member, so the index sent it to the synthesized member, and a member with
side effects that a link loaded only for that name wouldn't load. With
the name kept defined in its member as an alias, the index is the
original's, and the rule had nothing left to protect; it is gone (see
"`--pull=relaxed` on LLVM" for the evidence, and `tools/turbolib/preserve`
for the adversarial links).

What counts as a side effect (what `--pull=relaxed` reports, and what
holds a group back under ELF's and Mach-O's `preserve`): non-COMDAT dynamic initializers,
terminators, and TLS callbacks (`.CRT$XC*`, `.CRT$XI*`, `.CRT$XL*`,
`.CRT$XP*`, `.CRT$XT*`, and sections declared `initializers`:
[`--sections`](#sections-of-your-own---sections)), and `/INCLUDE`
directives, except a PCH user's `/INCLUDE` of its PCH symbol. Under
`relaxed`, `/DEFAULTLIB` directives that differ from the rest of the
library's would count too: a member loaded only for F could be the only
one that adds some library to the link (undecided; `preserve` loads the
same members, so it doesn't matter there).

The anchor references from step 5 are always added. They make the keep
and discard behavior under `/OPT:NOREF` exact in every mode.

#### The alias technique

What `preserve` does for the units it folds. Each member that gave up a
copy keeps each of the copy's names defined, as an alias weak external
(`IMAGE_WEAK_EXTERN_SEARCH_ALIAS`) whose default is `__ImageBase`,
and refers to the anchor of the synthesized member holding the copy.
Synthesized members are indexed for their anchors alone (under
`preserve`). So:

- **The index is the original's.** `lib.exe` indexes aliases, so each
  name still sends a link to the member it sent it to.
- **A loaded member never sends the linker to the library for a name it
  gave up.** An alias counts as defined, and the anchor brings the
  synthesized member, whose strong definition overrides the alias. With
  the name merely undefined, link.exe sometimes reached it before the
  anchor and loaded the first definer through the index: members the
  original link never loaded (on `llvm-nm`, 652 original members against
  637, not all the same), and with them references no library could
  resolve.
- **One default everywhere, defined by the linkers.** link.exe refuses
  two weak externals for one name with different defaults (LNK1227), which
  two libraries that fold the same inline function would otherwise give it
  (each its own anchor, as a first version did). Both linkers require the
  default resolved, even when a strong definition wins. The default is
  `__ImageBase` (`___ImageBase` for x86), which link.exe and lld-link
  define in every image, so no member defines it, and the index doesn't
  list it. The default is never used: a strong definition always comes
  with the alias, and no relocation names the default.

  Until 2026-11-28 the default was `__turbolib$alias`, which every
  synthesized member defined as the absolute 0. Both linkers accept equal
  absolutes, but `lib.exe` (14.52) warns LNK4006 for each definition after
  the first whenever it combines a folded library with anything else,
  even another folded library (3,088 warnings for `LLVMSupport.lib` with
  `LLVMCore.lib`), which `/WX` makes an error. Measured on
  `tools/turbolib/refold`'s objects (cl `/Od`, cl `/O2`, clang-cl `/Od`),
  linked against two folded libraries, against `lib.exe`'s and
  `llvm-lib`'s combination of them, and against turbolib's fold of them,
  with link.exe (`/OPT:REF`, `/OPT:NOREF`, `/INCREMENTAL`; all `/WX`) and
  lld-link (`/OPT:REF`, `/OPT:NOREF`), each compared with the absolute's
  links:

  | The default | `lib.exe /WX` | The links |
  |---|---|---|
  | the absolute 0 in every synthesized member | LNK4006, fails | the baseline |
  | the absolute 0 in one member per library | (not measured: two libraries still define it twice) | |
  | a static (`IMAGE_SYM_CLASS_STATIC`) absolute in each member with aliases | no warning | link.exe: LNK1235 (corrupt symbol table); lld-link: duplicate symbols |
  | a pick-any COMDAT (`.rdata$turbolib`, 0 or 1 byte) in every synthesized member | no warning | the image changes under `/OPT:NOREF` (the section is kept; link.exe's own records differ); lld-link loads an extra member of turbolib's fold of the two; link.exe refuses that fold (LNK1179, duplicate COMDAT); turbolib's self-check needed changes |
  | `__ImageBase`, defined by the linkers | no warning (`llvm-lib` neither) | the same members, in the same order (`/VERBOSE`), the same output; compare-images finds lld-link's equivalent, and link.exe's differ only in what two links of the absolute's libraries differ in (UDTs' source lines in the PDB) |

  And on `llvm-nm` (Debug `/Z7`, its 32 LLVM libraries folded with
  `--precomp=library`): with both linkers, under `/OPT:REF` and
  `/OPT:NOREF`, the same 7,527 (link.exe) and 7,159 (lld-link) members
  load in the same order as with the absolute's libraries, compare-images
  finds the programs equivalent (no failures), and neither linker warns.
- **Two records of the name, the alias first.** The alias takes the
  name's original record; a plain undefined external of the name comes
  after it, and the member's relocations name that one. link.exe's ICF
  takes a reference through a weak external for another target than a
  reference to the name, so with the alias as the only record, code calling
  a moved function stopped folding with identical code elsewhere (4,870
  more functions, 408 KB more code, in `llvm-nm` under `/OPT:REF`; none
  under `/OPT:REF,NOICF`). With two records, it folds as before. The order
  is lld-link's: it reads the records in order, and a plain undefined name
  first loads the member the index names for it (95 more members in
  `llvm-nm`, the plain record first), while after the alias it loads
  nothing.
- **Archived again by `lib.exe`, the index changes.** `lib.exe` lets a
  later member's definition take an alias's index entry (measured: an
  alias then a definition, COMDAT or not, sends the name to the
  definition; see `tools/turbolib/aliases`). So
  `lib.exe` combining a folded library with anything else sends each
  moved name to the synthesized member that defines it (on
  `testdata/turbolib/preserve` folded, then archived with one more
  object: 20 of its 29 names), and a link that loaded a giver only for
  such a name no longer does; archiving the folded library alone copies
  it, index and all. turbolib's own `lib` personality archiving it again
  with other inputs without folding does the same as `lib.exe` (a
  library's members go in last first, so the synthesized members come
  before the givers); folding again, `preserve` keeps the entries by
  construction. Measured on 2026-11-30; open (TODO.md).
- **A direct index entry for the synthesized member** isn't an option:
  link.exe refuses an entry for a member that doesn't define the name
  (LNK1377, "symbol not found in object; the containing library is
  corrupt"), and an entry naming the synthesized member would change which
  members load.

- **The anchors first.** A member's references to its anchors come
  before its first external or weak external record. link.exe searches a
  library for the undefined names in the order they became undefined (a
  loaded member's in its records' order), and with the anchors last, some
  sweeps ended early once an anchored synthesized member loaded: the
  members they would have loaded came in a later pass, and the order of
  C++ initializers across members follows the load order (two of
  `llvm-nm`'s 55 moved; C++ leaves it unspecified, but programs can depend
  on it). With the anchors first, the synthesized members load before a
  sweep reaches the moved names, and `llvm-nm` and `llvm-readobj` load
  their members in the original order (`/VERBOSE`; compare-images finds the
  initializers in order). Which records end a sweep early isn't known: it
  reproduces with five of `LLVMObject.lib`'s members and one synthesized
  member, not with hand-made objects of the same shape. It isn't the
  members' order (synthesized members first or last changed nothing).

#### `--pull=relaxed` on LLVM

`relaxed` folds groups whatever their first definer, and puts the
synthesized members first in the archive, indexed for every name they
define: the index then names a synthesized member, not the member it named
before, for each folded name. A link that loaded that member only for such
a name no longer loads it, nor runs its initializers. Inline functions,
templates, and the rest are COMDATs in every object that uses them, so
a reference is most often resolved in the object that makes it; the
exceptions (`extern template`, guard variables, templates' static data
members, vftables, ...) are what this measures.

- **What turbolib says.** Under `relaxed`, `stats` lists each member with
  side effects of its own (or passed through, its side effects unread)
  that synthesized members took index entries from, with the names
  (`diagnose`: every name): `rewrite::Report::index_changes`. That is
  every member whose loading can change by itself; a member without side
  effects that isn't loaded any more can still keep others with them from
  loading, through what it refers to, which only a link shows.
- **What a link does.** `tools/turbolib/loads/loads.py` compares two
  `/VERBOSE` logs of one link (link.exe's, or lld-link's `/verbose`) by
  the original members each loaded (`turbolib<n>-*.obj` and
  `turbolib-types-*.obj` left out) and their order (which orders C++
  initializers across members), with why a member loads in one and not
  the other (the symbol found, the inputs that referred to it); `ninja`
  runs a CMake Ninja build's links both ways, `--fast` with `/DEBUG:NONE
  /INCREMENTAL:NO /OPT:NOREF,NOICF` (loading comes first, and without
  `/OPT:REF`'s discards the logs are small: `clang.exe`'s, 4.6 MB).

**Measured (2026-11-30)** on the proof run's LLVM Debug `/Z7` PCH build
(`build-base`: 289 libraries `lib.exe` made, 15,389,896,528 bytes;
MSVC 14.52), each library folded again by itself with `compact` (and
`stats diagnose`) and with `compact pull=relaxed`, then every link of the
build (229 executables and DLLs: 127 in `bin`, 76 unit tests, 10 more)
run against `lib.exe`'s libraries and against each fold, `loads.py ninja
--fast`. `preserve` before is with its side-effects rule (gone since; see
below), `preserve` now without it (`tools/turbolib/loads` folds, then
`turbolib verify` of each library against `lib.exe`'s):

| | `compact` (`preserve`), before | `compact` (`preserve`), now | `compact pull=relaxed` |
|---|---|---|---|
| libraries' bytes | 13,003,422,696 (15.5% saved) | 12,827,400,230 (16.7% saved) | 12,821,788,120 (16.7% saved) |
| groups folded, copies removed | 344,739, 1,650,482 | 408,327, 1,940,727 | 408,598, 1,947,571 |
| copies kept for their first definer's side effects | 577,207 | 0 | 0 |
| copies kept because their names have other definitions (`preserve`'s other rule) | 10,321 | 10,321 | 0 |
| index entries taken by synthesized members | 0 | 0 | 408,598 names, from 1,328 members in 138 libraries |
| ... from members with side effects | | | 201 members, in 45 libraries (`LLVMCodeGen` 48, `LLVMTransformUtils` 18, `LLVMAnalysis` 10, `LLVMipo` 10, ...) |
| `turbolib verify` against `lib.exe`'s library (every index entry where it was) | | 289 of 289 pass | |
| link.exe: programs loading the same original members in the same order | 213 of 213 | 213 of 213 | 213 of 213 |
| lld-link (the build's own, a Debug build): the same | | 213 of 213 (`clang.exe` 2,711 members, `lld.exe` 1,753) | 213 of 213 (`clang.exe` 2,711 members, `lld.exe` 1,753) |

So `relaxed` saved 181,634,576 bytes (173 MiB) more than `preserve` with
its side-effects rule, 7.6% more saving (1.2% of the libraries); without
the rule, `preserve` saves 2,562,496,298 bytes, 99.8% of `relaxed`'s
saving (5,612,110 bytes less: what `preserve`'s other rule holds back,
names with other definitions in the library, and the budget's choices
that follow), and 176,022,466 bytes more than before. Every program links and loads the
same original members, in the same order, against both: `clang.exe`
(2,721 members), `lld.exe` (1,762), `opt.exe` (1,522), `llc.exe` (1,521),
`llvm-objdump.exe` (658), `llvm-nm.exe` (637), and all the others. None of
the 201 members whose index entries moved was loaded only for those names
in any of LLVM's links. The 16 links that don't run in either form
(`LNK1181`: an input this build tree doesn't have) are the fuzzers
(`clang-fuzzer`, `clang-objc-fuzzer`, `mlir-*-fuzzer`), `tblgen-lsp-server`,
`tblgen-to-irdl`, and the MLIR tools (`mlir-opt`, `mlir-translate`, ...).
That proves it for these programs and this build, not for other code: a
program whose only reference to a name with side-effect definers comes
from a library (an `extern template` instantiation, a template's static
data member defined in one object) would lose that member; `stats` under
`relaxed` lists exactly the members for which that can happen, and
`loads.py` shows whether it does.

**`preserve`'s side-effects rule is gone (2026-11-30).** It dated from
the weak-external technique (above), and then from the first alias
technique's undefined names, which moved index entries. With the alias
technique the index is the original's: every name the index sent to a
member it still sends there (the self-check, and `turbolib verify`, now
require exactly that under `preserve`), so a link that loaded a definer
with side effects for one of its names loads it as before, whatever
folded. What showed it, besides LLVM's links above:

- **Adversarial links** (`tools/turbolib/preserve/run.py`): a library of
  cl objects (an inline function's guarded static and guard variable, a
  template's function and static data members, a class's vftable and
  virtual functions, in every member that uses them; two members with
  initializers; two members referring to the template's function without
  a copy, `extern template`, one with an initializer), in two orders and
  as two libraries both defining the shared names in both orders, at
  `/Od` and `/O2`, folded with `preserve` and with `relaxed`. Programs
  reaching the library only through a folded name: each of the 20 (21 at
  `/O2`) names two or more members define, by `/INCLUDE`; the template's
  function by `extern template`; each member's function (b_plain's calls
  d_ref's, whose strong reference to the folded function comes after the
  giver's alias: the link.exe 14.52 failure of the weak-external
  technique). Linked with link.exe (`/OPT:REF`, `/OPT:NOREF`,
  `/INCREMENTAL`) and lld-link (`/OPT:REF`, `/OPT:NOREF`): 1,140 links
  against `lib.exe`'s libraries, 935 of which run a member's initializer.
  Against `preserve`'s folds, every one links, prints the same
  initializers in the same order, and loads the same original members in
  the same order (`loads`); against `relaxed`'s, 668 differ (a program
  calling d_ref's function no longer loads a_init, the member the index
  named for the function, and its initializer doesn't run), so the cases
  tell.
- **The self-check and `verify`** passed every fold (`--strict`).

### `--precomp`: shared types (phase 3)

| Mode | Behavior |
|---|---|
| `none` (the default) | Each member keeps its own `.debug$T`. Synthesized members get merged types of their own. |
| `library` (written; `compact`'s, for COFF) | One precompiled-types member for the whole library (see [Phase 3 results](#phase-3-results)). |
| `clustered`, `clustered=<n>` (written) | Up to *n* precompiled-types members (16 without *n*), each for a group of members, the groups chosen by a cost model of what links load (see [Phase 3.5 results](#phase-35-results-clustered)). |

With `pch=<path>`, users of PCH objects outside the library share too, for
each PCH object that pays ([3.6](#phase-36-results-pch-objects-outside-the-library-pch)).

### `--debug-types`: a Mach-O synthesized member's classes (7.6)

| Mode | Behavior |
|---|---|
| `complete` (default) | The classes the moved code names, and those its functions are members of, are whole in the synthesized member (dsymutil keeps only what the linked code's DIEs reach): the corpus links' dSYMs compare with the originals' as 7.5's did. |
| `shared` | Such a class is a declaration when every giver of the synthesized member defines it in every link that loads the giver (`turbonop_fold::macho::reach`): the synthesized members' DWARF less than half. But which unit's version of a class template specialization dsymutil keeps then changes (70 to 133 classes per corpus link), and under `-dead_strip` a giver's code that defines a class may be stripped while the moved code that names it stays. See [7.6](#what-dsymutil-keeps-and-synthesized-members-classes-from-their-givers-76). |

ELF and COFF ignore it.

### `--report odr`: names whose definitions differ

`--report odr` (`/TURBOLIB:report=odr`) lists, after the library is
written, each set of external names that COMDAT units in more than one
member define with different code, with each definition's size,
selection, and members. Code is compared as `--locals=copy` compares it
(the locals a unit reaches by content), so a unit naming its own
translation unit's `$SG` string literal isn't a finding. A finding whose
definitions all come from members of different environments (other
compiler options, `/FAILIFMISMATCH` values) says so: it is likely options,
not source, that differ. It is information, printed as `turbolib: odr:`
lines, never a warning, and changes nothing in the library (with
`--fold=none` it folds nothing and writes the members as they are). Not
listed: `NODUPLICATES` COMDATs and definitions outside COMDATs (two of
those are the linker's duplicate-symbol error, and `lib.exe` already
warns, LNK4006).

## Shared types (phase 3)

Under `/Z7`, the duplicated `.debug$T` is likely the largest single part
of a large C++ library. The phase 0 analyzer measures this. CodeView
already has a way to share types between objects: precompiled headers.
An object built with `/Yu` begins its `.debug$T` with `LF_PRECOMP` (start
index, count, signature, PCH object name). Its type indices from `0x1000`
for `count` records then refer to the PCH object's `.debug$P`. That
section ends in `LF_ENDPRECOMP` with the same signature, which the PCH
object's `S_OBJNAME` also carries. The PCH object defines a
`__@@_PchSym_` symbol, and each user references it, so linking a user
brings in the PCH object.

turbolib makes a PCH object that no compiler ever made:

1. **Hash** every type and id record of every member structurally. Records
   in an object's stream refer only to earlier records, so one pass in
   stream order suffices. Phase 0 checks that this holds for every
   compiler in the corpus. MASM is known to violate it, so a member that
   breaks the rule doesn't share its types.
2. **Choose the shared set**: the records used by at least `k` members
   (default 2), closed under references. Some records stay in each
   member:
   - `LF_FUNC_ID` and `LF_MFUNC_ID`, which `link.exe` won't take from a PCH
     (it drops the functions' signatures). No type refers to an id, so the
     set stays closed without them.
   - Records that are inherently local, such as `LF_BUILDINFO` and the
     strings only it uses.
3. **Write the precompiled-types member**: the shared set in topological
   order as `.debug$P`, `LF_ENDPRECOMP`, `S_OBJNAME` with the signature, and
   a defined `__@@_PchSym_turbolib_<hash>` symbol.
4. **Rewrite each member's `.debug$T`** as `LF_PRECOMP(0x1000, |shared|,
   signature)` followed by its local records, renumbered from `0x1000 +
   |shared|`. Then remap every type and id index in its `.debug$S`
   (symbols, inlinee lines, `S_BUILDINFO`) and add the undefined reference
   to the PCH symbol.
5. **Members already built with `/Yu`.** (As built, the PCH object stays
   as it was, since users in other libraries may name it: see
   [Phase 3 results](#phase-3-results).) If their PCH object is in the
   library, its types join the shared set and the old PCH object becomes
   an ordinary member. If it isn't, those members keep their
   `LF_PRECOMP`, because an object can name only one, unless `pch=`
   names the PCH object ([3.6](#phase-36-results-pch-objects-outside-the-library-pch)).

**The trade-off.** A linker merges all of a precompiled-types object's
records into the PDB, used or not. Neither linker prunes the types that no
kept symbol refers to, measured with `/DEBUG:FULL`. With 200 structures,
each used only by its own `/Gy` function:
- An object whose 200 functions `/OPT:REF` discards still brings all 200
  structures, and all 200 functions' `LF_FUNC_ID` records, into the PDB.
  Its symbols for those functions are gone.
- A `/Yc` object holding the 200 structures brings all 200, although its
  one `/Yu` user refers to one.

The same is true of link.exe and lld-link, with `/OPT:REF` and
`/OPT:NOREF`. A link that loads three members of a
library of 1,000 merges types for all 1,000. `clustered` bounds this by
partitioning, and `--stats` reports the cost model's figures for each
choice. (In the corpus's links, measured in
[3.5](#phase-35-results-clustered), only lld-link's PDBs gain the unused
records; link.exe's have the same records as without shared types.) Shared
records are merged once per link instead of once per member, so for
links that use much of the library we expect faster links and smaller
peak memory. Phase 0 measures both.

**Possibly later:** global `S_UDT` and `S_CONSTANT` records. They are
duplicated in every module's `.debug$S`, and the linker deduplicates them
into the globals stream anyway. Moving them into the precompiled-types
member changes which module's stream holds them, so it is an opt-in mode,
if measurements say it pays.

## Pipeline

- **Read:** files memory-mapped, and members parsed in parallel, one task
  per member. Fold units are found and hashed in the same pass. Type
  hashing is parallel per member, since each member's records refer only
  to its own earlier records.
- **Reduce:** a sharded concurrent hash table from identity hash to the
  survivor, and from type hash to the shared index. Results are resolved
  deterministically by member order after the parallel insert, so the
  thread count cannot change the output.
- **Plan:** the sizes of every output member are computed first, then the
  archive's index and member offsets, all before any data is written.
- **Make:** in every mode, a member's object isn't kept once its facts
  (and what shared types, select-any, and `--report odr` need of it) are
  read: each member's object is read again for the synthesized members
  whose units are its own and then its rewriting, which edits it in place
  when nothing else holds it, and let go once they are made. A
  synthesized member whose units are several members' (select-any's
  largest pick, copied locals) reads them on its own.
  A rewritten or synthesized member is held as its bytes but its section
  data (holes, which are the inputs' bytes).
- **Write:** on Windows, through writable 8 MiB views of the new file
  (its length set first), which up to 8 threads fill at once: a member
  from a mapped input is read from its file into the view (`ReadFile`, the
  kernel's copy from the file cache: the input's mapping is never faulted
  in), the rest copied. (Written with `WriteFile` at offsets from many
  threads, NTFS zero-fills ahead of each write; through a mapping it
  doesn't.) Under 4 MiB, or where the file can't be mapped (a compressed
  directory), in order from one thread while others copy 4 MiB chunks
  ahead. On Linux, in order, large pieces copied file to file
  (`copy_file_range`).
- **End:** in a process that ends with the run, the output takes its
  place first and the inputs' mappings and folding's results go with the
  process, unless the output is one of the inputs.
- **Many processes:** each `lib` run takes free slots (lock files, one per
  core), at most 16, and runs that many threads, so that a build running
  many archivers at once doesn't run cores × cores threads; a library under
  4 MiB runs on one thread. (Past 16 threads, on a 32-thread machine, a
  library was made no faster: the threads' page faults wait on the
  kernel's locks.)
- **Measured** with Stackrabbit (ETW): the goal is no idle core outside
  I/O waits, and the disk at its bandwidth during reads and writes.

## Commands

One binary serves every format. It chooses its personality by the name it
is run as:

- `lib`, `llvm-lib`;
- `ar`, `llvm-ar`, `*-ar` (for example `x86_64-linux-gnu-ar`);
- `ranlib`, `llvm-ranlib`;
- later, `libtool`;
- under any other name, `turbolib <personality> ...` selects one
  explicitly.

Within a personality, the format of the output follows the inputs (or
`--format`, as `llvm-ar` spells it).

- **The `lib` personality.** `turbolib /OUT:x.lib a.obj b.lib ...` takes
  `lib.exe`'s command line, including `@response` files and `/NOLOGO`,
  `/MACHINE`, `/WX`, `/IGNORE`, `/LIST`, `/EXTRACT`, `/REMOVE`, `/NAME`,
  `/DEF`, `/EXPORT`, `/LTCG`, and `/Brepro`. It also takes `llvm-lib`'s
  additions (`/llvmlibthin`). Import libraries from `/DEF` are written
  too, in full.
- **The `ar` personality.** It takes `ar`'s and `llvm-ar`'s operations and
  modifiers:
  - `r`, `q`, `d`, `m`, `t`, `x`, `p`, and `s`;
  - `c`, `u`, `D`, `U`, `T`, `S`, `a`, `b`, `i`, and `N`;
  - `--thin`, `--format`, and `--rsp-quoting`;
  - MRI scripts (`-M`);
  - `@response` files.

  `--plugin` is accepted and ignored, as LTO is out of scope. Written in
  phase 6 (`apps/turbolib/src/unix`), with `--output`, `--target`,
  `--record-libdeps`, `L`, `O`, `P`, `o`, `v`, `f`, and the `ranlib`s'
  `-D`, `-U`, and `-t`; turbolib's own options are `--<option>` words and
  `-j N` there.
- **turbolib's own options.** These are `--compact` (see
  [Settings](#settings-compact-and-the-defaults)), `--fold`, `--pick`, `--pull`,
  `--locals`, `--precomp`, `--debug-types`, `--report odr`, `--diagnose`, `--stats`,
  `--sections` ([sections of your own](#sections-of-your-own---sections)), and
  `-j`. A personality accepts
  them in its own spelling (`/TURBOLIB:<option>` for `lib`) or from the
  `TURBOLIB_OPTIONS` environment variable, so a build system that can't
  add arguments can still set them.
- `turbolib compact in.lib -o out.lib [options]`: rewrites an existing
  library.
- `turbolib analyze x.lib [--json] [--sections=...]`: what each mode would save, by
  category (code, unwind, `.debug$S`, `.debug$T`, other), the hazards each
  mode would accept, and the projected PDB cost of each `--precomp`
  choice. It writes nothing.
- `turbolib verify [--pull=preserve|relaxed] [--fold=identical|select-any]
  [--locals=keep|copy|merge] [--check=full|links] [--sections=...]
  original.lib compacted.lib`:
  static equivalence. Every symbol the original defines is still defined,
  and each member's undefined symbols are the original's plus the folded
  ones. Every folded unit is present in exactly one synthesized member, and
  every side-table entry is accounted for. See
  [the tools](#the-tools-verify-and-compare-images-26).
- `turbolib compare-images a.exe a.pdb b.exe b.pdb`: link equivalence of
  two programs, by content (see the same section).
- Later, `turbolib ar ...` and `turbolib libtool ...`.

`/EXTRACT` on a compacted library gives an object without its folded
units. This is documented, and `/EXTRACT` can also re-inline them
(`/TURBOLIB:extract-whole`).

## Verification

- **Round trips (phase 1):** every object and library in the corpus is
  read and written back byte-identically. With `--fold=none`, turbolib
  must make each of the build's libraries byte for byte as `lib.exe` made
  it, apart from header dates (`tools/turbolib/corpus/relib.py`, which
  reruns the build's own archiver commands). Programs linked against those
  libraries must be byte-identical images
  (`tools/turbolib/corpus/relink.py`, with `/Brepro`).

  PDBs can't be compared byte for byte: `link.exe` 14.52's PDBs differ
  between two links of the same inputs, even with `/Brepro` and
  `/THREADS:1`. Their module streams come in another order, the IPI
  stream has another size, and among same-named records it picks
  differently. So PDBs are compared as in phases 2 to 4, structurally.
- **Link equivalence (phases 2 to 4):** a set of test programs is linked
  against each library before and after compaction, with `link.exe` and
  with `lld-link`, under `/OPT:REF` and `/OPT:NOREF`, with `/DEBUG:FULL`
  and `/DEBUG:GHASH`. COMDAT order changes addresses, so images are
  compared by:
  - the set of functions and data, with their bytes compared modulo
    relocations;
  - imports, exports, and initializer order;
  - the load config and the CFG tables;
  - the unwind data.

  PDBs are compared through `turbonop-pdb`: every public, procedure, line,
  inlinee, local, and type, compared structurally by name. Under
  `--pull=preserve`, the set of members each link loads must be identical
  (read from `/VERBOSE` and the map file; hexcavator's linker-log reader
  already parses those). Then the test programs run their own test
  suites.
- **Debuggers:** spot checks with the VS debugger and WinDbg on the
  corpus. Our own PDB reader does the systematic checking.

### The self-check (`verify=full`, `verify=links`)

After folding, turbolib checks the library it wrote against the one it
would have written unfolded, with `turbolib verify`'s checks
(`turbonop_verify::coff::library`), in the same process; if the check fails, the
unfolded library is written instead. What it proves is `verify`'s (see
below); what it costs:

- **Reading.** Each member of both libraries is read once into a model
  that borrows its names from the member's bytes (no copy of the millions
  of names a large library has), with the relocations of `.debug$`
  sections left unread (most of a `/Z7` object's; nothing checked looks
  at them: debug information is `compare-images`'s). Each unit's
  fingerprint is one pass of a two-lane 128-bit hash, keyed per process
  with keys that aren't the folding engine's, over a canonical form whose
  fixed-width fields are packed into words; associative sections are
  ordered by name, characteristics, and size, and hashed for ordering only
  when those tie. The facts the PCH checks need are read in the same pass
  (they read every member again before). Members are read on every core,
  the largest first.
- **When.** The original library is laid out and read on the other cores
  while the folded library is written (the write is I/O); then the written
  file is mapped and read, and the two compared.
- **Comparing.** Each original member is checked against its counterpart
  through one table of the names either defines or refers to (each name
  hashed once, then every check a walk of the table), with each unit's key
  and identity computed once when it is read; the archive indexes'
  names are gathered without copying each member's list; members are
  checked the largest first.
- `--stats` prints the time of each stage (`self-check ... original laid
  out and read ..., written library read ..., compared ...`).
- **An original past 4 GiB.** A library too large for the format
  unfolded (past 4 GiB) can't be laid out as one archive, nor written; its
  members are read one by one instead, with its index as names and member
  positions (`turbonop_verify::coff::library::read_unlaid`, which checks as the
  laid-out archive does). If the folded library passes, it is written:
  folding rescues a library `lib.exe` can't write (LNK1248). If it
  doesn't, or folding fails otherwise, no fallback can be written, and
  turbolib fails with LNK1248 after a line saying why the folded library
  wasn't used. `tools/turbolib/big4g/run.py` checks all of it on a
  generated library of 4.25 GiB (68 hard links to one object with a
  64 MiB COMDAT), folded to 64 MiB; nothing it makes is kept.
- **Not when the size guard reverts.** The unfolded library's layout is
  made before the folded library is written (the guard needs its size,
  and the check reads it); when the folded library wouldn't be smaller,
  nothing is written or checked, and the unfolded library is `lib.exe`'s
  ([2.8](#what-a-synthesized-member-costs-and-the-size-guard-28)).

Measured with `tools/turbolib/corpus/perflib.py single` (median of 3
interleaved rounds, `--fold=identical --precomp=library`, check on minus
off, user and kernel CPU), against `origin/main` before the change, on a
machine other sessions kept at 100% load (so the numbers are high, and
noisy; old and new ran interleaved):

| | `clangSema.lib` | `LLVMCore.lib` |
|---|---|---|
| CPU, 8 threads | 4.95 s to 3.70 s | 1.31 s to 1.14 s |
| CPU, 1 thread | 4.55 s to 3.74 s | 1.44 s to 0.96 s |
| peak commit added, 1 thread | 346 MB to 45 MB | 103 MB to 33 MB |
| peak working set added, 8 threads | 554 MB to 517 MB | 236 MB to 182 MB |

That leaves the check at about 0.65x folding's CPU (8 threads; folding
itself 5.7 s and 1.6 s). A third of it is kernel time, most of it the
faults of mapping the library just written to read it back (its pages are
the file cache's: they count in the working set, not in the commit).

**`verify=links`, the lighter check.** `verify=full` (the default, also
spelled `verify=on` and `verify`) is the check above. `verify=links`
(`turbolib verify --check=links`; `turbonop_verify::Depth::Links`)
runs every check of the next section, but compares units and sections by
their *shape* instead of their fingerprints: a unit's selection and, for
each of its non-debug sections (in any order), the name, characteristics,
size, and the COMDAT checksum its section definition records; a section
outside units, the same. It reads no relocations (but `.voltbl`'s, whose
entries are relocations), hashes no bytes, and doesn't order associative
sections. Precisely:

- **It proves, as `full` does:** the members (every original one there,
  in order; every added one synthesized; passed-through members byte for
  byte); every original definition still defined with its kind, and no
  new names but anchors; each member's directives,
  environment, undefined references, weak externals, and side-table
  entries changed only as folding changes them; each moved COMDAT
  foldable and held by a synthesized member that the member anchors, in
  the member's environment (and no copy, by name and shape, in two
  synthesized members), its symbols left as aliases of
  `__ImageBase` (or, in a library folded before, the old
  `__turbolib$alias`, but never both in one library), references, or
  `NOLIBRARY` weak externals of their
  renamed copies, each defined by an anchored synthesized member; what
  synthesized members refer to (and, under `preserve`, nothing a member
  anchoring them didn't); both indexes; `--pull=preserve`'s loading; and
  the precompiled-types pairing (paths, signatures, type counts).
- **It doesn't prove:** that a moved COMDAT is identical to the copy that
  stands for it (only that it has the same shape: two copies with other
  bytes or relocations, of the same sizes, with the same recorded
  checksums, pass), nor that what each member keeps (its COMDATs, its
  sections outside them) is unchanged byte for byte (the same: a change
  that keeps sizes and the recorded checksums passes). The recorded
  checksum is the object's own field, not computed: it says the compiler
  saw the same bytes only if nothing rewrote them since.
- Under `--locals=copy` or `merge`, whose units are keyed by content,
  `links` is `full`. ELF and Mach-O archives have no `links` check
  (`turbolib verify --check=links` refuses them); their personalities
  have no self-check.

`full` stays the default: `links` is an opt-in for builds that trust the
engine's copies and want the check's names-and-loading half for less.
Tests: `turbonop_verify::coff::library::tests::links` (each of the parent
module's breaks of names, kinds, index, and loading fails `links` in the
same categories as `full`; a moved COMDAT and a kept section with other
bytes fail `full` alone) and `turbolib`'s `msvc::run::tests::links` (every
spelling writes the same library; a failed `links` check falls back; a
broken precompiled-types reference fails both).

Measured as above (`perflib.py single`, median of 3 interleaved rounds of
`origin/main` at f63024a8 and this change, `--fold=identical
--precomp=library`, check minus `verify=off`, user and kernel CPU; the
machine at 100% load from other sessions throughout, so noisy):

| | `clangSema.lib` | `LLVMCore.lib` |
|---|---|---|
| CPU, 8 threads: `full` before, `full`, `links` | 3.96 s, 3.57 s, 2.64 s | 1.01 s, 0.94 s, 0.74 s |
| CPU, 1 thread: `full` before, `full`, `links` | 2.31 s, 2.38 s, 2.10 s | 0.56 s, 0.62 s, 0.44 s |
| peak commit added, 8 threads: `full`, `links` | 46 MB, 47 MB | 96 MB, 89 MB |
| peak commit added, 1 thread: `full`, `links` | 45 MB, 45 MB | 33 MB, 33 MB |
| peak working set added, 8 threads: `full`, `links` | 446 MB, 368 MB | 235 MB, 190 MB |

So `links` saves about a quarter of the check with 8 threads (26% and
21%), less with one (12% and 29%, noisier), and no commit. What remains
is likely (not profiled) mostly reading the members (parsing symbols and
sections) and the kernel time of faulting in the written library, which
both modes do.
`full` itself is unchanged by this (its numbers before and after are
within the noise). With `/Brepro`, all 245 libraries of `build-z7` were
written byte for byte the same by `origin/main` and by this change with
`verify=full`, `links`, and `off` (`perflib.py identical`, with `--fold=identical --precomp=library`; 245 of 245 identical, run at idle priority): so `links` rejected nothing `full` passed there.

### The tools: `verify` and `compare-images` (2.6)

Both are in `turbonop-verify` (`crates/link/verify`), run on every core,
and print what fails by category, with counts and examples; they exit 1
on any failure. "Expected" differences (a folded function's module, a
PDB's GUID) and what wasn't checked are listed too, apart.

**`turbolib verify`** reads the two libraries alone. Each COMDAT unit (a
leader with its associative sections) is reduced to a 128-bit hash of a
canonical form: selection, each non-debug section's name, characteristics,
and bytes (`/guard` tables' symbol indices as the symbols they name), each
relocation with its target by name outside the unit or by position inside
it, and the symbols it defines; sections in an order of their contents,
names without turbolib's `__turbolib$` prefix. It checks:

- members: every original one present, by name, in order; every added one
  synthesized (it defines an anchor: a `__turbolib$` name that is no
  original symbol), wherever it is placed; import objects, `/GL` objects,
  and anything unreadable byte-identical;
- definitions: every name the original defines still defined, with each of
  its kinds (code, data, uninitialized, absolute, common; COMDAT
  selection); no new names but anchors;
- each original member against itself: its directives, environment, and
  sections outside COMDATs unchanged (but debug sections, side tables, and
  `.chks64`); every unit it keeps unchanged; every unit it lost foldable
  (not `NODUPLICATES`) and held, in the member's environment, by a
  synthesized member it anchors; each lost definition now an alias of
  `__ImageBase` that an anchored synthesized member defines, or undefined
  (and defined elsewhere); its undefined symbols the original's plus the
  moved ones and anchors; its side-table entries (`/guard`
  tables, `.sxdata`, `.voltbl`) still its own or those of a synthesized
  member it anchors;
- synthesized members: each unit matches a copy some original member held
  in the same environment; no unit is in two synthesized members; every
  name they refer to is one the original defines or refers to;
- both archive indexes: every definition indexed, each name sent to its
  first definer in archive order, the two linker members the same set.
  This model of `lib.exe`'s index matched every one of the LLVM corpus's
  250 libraries (each verified against itself: 37.8 s for 13.7 GiB, read
  twice).
- `--pull=preserve` (the default): every symbol of the original's index
  still sends to the same member, whatever that member does when loaded
  (until 2026-11-30, one from a definer without side effects could go to a
  synthesized member). `--pull=relaxed` lists the symbols sent elsewhere,
  as expected. Under
  `preserve` too (phase 4): each synthesized member a member anchors
  refers to no name that member didn't refer to or define, so loading it
  loads nothing new; a compiler PCH object's symbol is the known exception,
  reported apart (see Phase 4 results).
- `--fold=select-any` (phase 4): a moved COMDAT may instead be held, by a
  synthesized member its member anchors, as another copy of its name in
  its environment with the same selection, as that selection allows
  (`SAME_SIZE`: the same size; `EXACT_MATCH`: the same size and checksum;
  `LARGEST`: one no smaller); reported as expected.
- `--locals=copy` or `merge` (phase 4): units are fingerprinted with the
  static symbols they reach outside them by content (the unit or the piece
  of a section that holds each, transitively, as the engine copies them,
  computed independently of it), a local unit's key leaves its name out,
  local units may be held by any number of synthesized members, and static
  side-table entries are compared without their names.

What `verify` can't prove: anything about debug information (that is
`compare-images`'s); that a link loads the same members in the same order
(it doesn't follow references: `tools/turbolib/loads` measures that); that hashes equal
mean bytes equal (a collision of two 128-bit keyed hashes, about 2^-128 a
pair, would pass); and anything a linker does other than load members by
the index and choose among COMDAT copies, which the phase 0 spikes
measured. ARM64EC's `/<ECSYMBOLS>/` is not checked (reported).

**`turbolib compare-images`** compares two programs through their PDBs.
Every address in either image is named by the nearest label at or below
it, and the distance from it: publics, then procedures and data of the
modules (a name used at two addresses qualified by its module), then
section contributions (each named by its module, characteristics, size,
CRCs, and an ordinal), then sections. Then:

- **functions and data:** every section contribution (a COFF section of
  one object) is paired with its counterpart by the label at its start
  (or its own label; those left over, by their content with addresses as
  names, reported as expected), and their bytes compared: base-relocated
  addresses (`HIGHLOW`, `DIR64`) by what they name; in code, PC-relative
  operands found by decoding (x86-64: relative branches and calls,
  RIP-relative operands; ARM64: `B`, `BL`, `B.cond`, `CBZ`, `TBZ`, `ADR`,
  literal loads, `ADRP` with the `ADD` or load or store that completes it)
  by what their targets name; any other differing 4-byte word read as an
  RVA in both, and accepted if both name the same thing. Contributions
  holding the linker's tables (export and debug directories, debug data,
  delay-import descriptors, `/guard` tables) are compared as tables.
- **tables:** imports and delay imports, by DLL and name (in order;
  another order is expected); exports (ordinal, name, what it names); the
  C runtime's `__xc_a`..`__xc_z`, `__xi_*`, `__xp_*`, `__xt_*` tables and
  the TLS callbacks, in order; the load configuration, field by field
  (pointers by what they name); the CFG, IAT, long-jump, EH-continuation,
  and SafeSEH tables as sets; and the unwind data function by function
  (`.pdata` matched by what its function's start names, with its extent
  and its `UNWIND_INFO` or `.xdata`).
- **headers:** machine, characteristics, subsystem, DLL characteristics,
  image base, entry point, and the sections' names and characteristics in
  order; other sizes are expected.
- **PDBs, by content:** every type and id by structural hash (each index
  replaced by the hash of what it names); every symbol record with its
  indices as those hashes, its addresses as names, its string and file
  offsets as strings, and scope links left out; then publics, globals,
  procedures by name (each its records from `S_*PROC32` to its end, in
  order; another module is expected), modules by name (a synthesized one,
  `S_OBJNAME` `turbolib:...`, only in the second, expected), line blocks
  by what their start names, inlinees' lines, and contributions. The
  linker's sections and COFF groups are compared by name (their sizes
  follow the layout).

What `link.exe` changes between two links of the same inputs, and so what
isn't compared as it is: S_UDT and S_CONSTANT are compared as one set over
the globals and every module (it keeps one of each name in the globals,
which one following the order it reads modules in);
`LF_UDT_MOD_SRC_LINE` is compared by the UDT's name, file, and line, only
for the UDTs both PDBs have one for (it writes them for some UDTs in some
links, gives them to one of the same-named type records, and numbers
their modules in its own order).

What MSVC's code and data hold, and how it's read (from the Debug `/Z7`
`/RTC1` proof run, 2026-11-28):

- **Switch tables in a procedure.** MSVC puts a switch's jump table (RVAs
  of the cases) and its byte index table in the procedure's code, after
  its last instruction, and the PDB's procedure length covers them. A
  dispatch `mov ecx, [rdx + rax*4 + T]` (or `movzx` with scale 1) whose
  `T` is an RVA the same distance into the procedure in both images marks
  `T` to the procedure's end as data: not decoded, its words compared as
  RVAs. A jump table's entries (from a scale-4 dispatch's `T`, while
  they are RVAs in the procedure, in both) must name the same cases even
  where their bytes are equal: the same RVA in two layouts is another
  place. Elsewhere, an operand in code that names other things is a
  difference unless words read as RVAs explain all its differing bytes;
  outside a procedure, decoded operands explain only what words don't,
  and decoding restarts at each procedure's start.
- **Windows TLS.** A thread-local is named by its offset in the TLS
  template (`SECREL`, from the TLS directory's start of raw data), and
  `S_GTHREAD32`/`S_LTHREAD32` by their place in it. An immediate or
  displacement is read as a `SECREL` only within 48 bytes of a read of the
  TLS array (`gs:[58h]`, in both), and only if it is 32 bits (a
  displacement, or a `mov`'s immediate): a `SECREL` is, and a smaller or
  other number there (`[rsp+8]`, `add eax, 4`) that another template
  would name the same is still a difference; an equal `mov r32, imm32` there that
  indexes the block in one of the next six instructions must name the
  same variable. Folding moves `inline thread_local` variables (COMDATs)
  in the template.
- **Unaligned RVAs in data.** `__CxxFrameHandler4`'s compressed tables
  hold RVAs at any byte: in data, a difference no aligned word explains
  may be explained by an unaligned one naming the same thing in both.
  Naming data by content reads them too, in data aligned to a byte (as
  `.xdata`'s FH4 tables are; elsewhere an unaligned window names some
  label's start by chance).
- **Text isn't an RVA.** Naming data by content reads aligned words as
  the RVAs of what starts there, but not words that read as text (`Pos\0`,
  a `/RTC1` variable's name): those named whatever the layout put at that
  address. (So a real RVA below 0x7F7F in data, two printable bytes and
  two NULs, isn't read either: in a small image, data naming it pairs
  with nothing, a false failure; the equivalence fixture pads `.text` to
  avoid it.)

What the debug information of another translation unit's copy changes.
A duplicate COMDAT's copies are the same code but not the same debug
information, and a folded library changes which copy a link keeps: the
original link keeps the first loaded member's, the folded one the copy
the synthesized member holds. Expected (each its own category):

- procedures, types, and a module's own records the same but for
  translation units' tags in unique names (lambdas' classes) and the
  function attribute 0x08 (a bit `cvinfo.h` leaves unused; MSVC 14.52
  sets it in some translation units' types of a constructor and not in
  others', seen on the implicit constructors of the same classes);
- procedures the same but for which definition of a class of a name they
  name (MSVC lists in a class's fields the special members a translation
  unit declares implicitly, so two translation units' definitions of one
  class can differ), and for local typedefs one copy lists (`_Mypair` in
  `std::make_pair`);
- the names `/RTC1` gives compiler temporaries in a frame's variable
  descriptions (`$S25`, numbered in each translation unit), in the
  images' bytes and the contributions' CRCs;
- a UDT's source lines, each a line that names the type or a class
  template it is in, or a line of a translation unit's own source (an
  explicit instantiation's `template class RegionBase<...>;`, a macro's
  `REGISTER_SET_FACTORY_WITH_PROGRAMSTATE`): each unit gives the class
  its own line, and the linker keeps the first it reads;
- line blocks of one line for a whole function, at a translation unit's
  end (the line after its file's last, read from this machine's sources)
  in one PDB at least: MSVC gives a function the compiler generates that
  line. Paired by what their start names and their code size, then (the
  same functions folded by link.exe's identical code folding into groups
  labeled otherwise) by code size alone;
- section contributions whose CRCs link.exe left 0 in one PDB (it leaves
  them 0 for most of the data of turbolib's synthesized members, and for
  some of the original objects'), paired by section, characteristics, and
  size; their bytes are compared in the images.

Thunks (`S_THUNK32`, an adjustor's COMDAT) are compared as procedures, by
name: they move with folding. A module's own records are compared as a
multiset.

Compared as tables, not as contributions: `.pdata` (function by function,
with each one's unwind information) and the contributions wholly made of
the unwind information it names (lld-link lists one per object), and
`.reloc` (by what each address relocates). lld-link's empty contributions
are skipped.

What `compare-images` can prove: that the two images hold the same
contributions, each with the same bytes once every address field it
found is replaced by what it names, and the same tables; and that the PDBs
hold the same records under the same reductions. What it can't:

- A data word holding an RVA that nothing relocates, if equal in both
  images, isn't checked (it can't be told from an integer); a differing
  word accepted as two RVAs naming the same thing is so by inference.
- Outside a procedure's code (as the PDB gives it), equal bytes that
  decode as PC-relative instructions are accepted (they may be data); and
  so are, in a procedure, those from a switch table's start to its end
  (likely all data: MSVC was seen putting its tables last, never code
  after them).
- One-line blocks at a translation unit's end are paired by code size
  when what their start names differs, not by address.
- An operand in code whose differing bytes words explain (as RVAs naming
  the same thing in both) is accepted: an inference, as for data.
- Bytes outside every contribution (headers, most of the linker's own
  tables) aren't compared; their count is reported.
- x86 (32-bit) code isn't decoded, so x86 images are compared by base
  relocations and inference only; a relative call between functions that
  moved would show as a difference. ARM64 decoding is tested on
  synthesized instructions only: no ARM64 image has been compared.
- Symbol records whose kinds' fields aren't known are compared as bytes,
  and C13 subsections other than lines, inlinees' lines, and file
  checksums aren't compared; both are counted.
- Nothing is run. Equivalence of the bytes and tables is not a proof that
  the programs behave alike under anything that reads addresses as
  numbers (hashing pointers, say).

**Results** (on this laptop, the LLVM corpus `build-z7`):

| Check | Result |
|---|---|
| `verify` of each of the 250 libraries against itself | all pass, 37.8 s |
| `compare-images` of two `link.exe` links of llvm-nm from the same libraries, before handling link.exe's differences | 44,239 differences: `LF_UDT_MOD_SRC_LINE` (22,103 and 22,114), S_UDT and S_CONSTANT picks (8), modules' S_UDTs (14) |
| the same, after | equivalent; 77,798 contributions (33.6 MB), 850,894 PC-relative operands and 64,107 base relocations matched, 666,550 types, 196,328 ids, 147,113 procedures, 139,515 line blocks; 2.5 to 13 s |
| relink.py's matrix with the same libraries: link.exe and lld-link, `/OPT:REF` and `NOREF`, `/DEBUG:FULL` and (lld) `GHASH` | all 6 equivalent |
| llvm-nm against an LLVMSupport.lib with one byte of one function changed (breaklib.py), link.exe and lld-link | caught: that function's bytes differ (1 failure; lld's contribution CRCs too) |
| the fixtures (`testdata/turbolib`): two link.exe links; `/ORDER` (other addresses) with each linker; lld's GHASH | equivalent, but for the linker's command line |
| `verify` of the engine's folds (`/TURBOLIB:fold=identical`, at e8121b2) of llvm-nm's 32 libraries, against the build's | all pass (`--pull=preserve`): LLVMSupport, for one, 912 synthesized members, 31,273 COMDATs moved, 4,177 held |
| `compare-images` of llvm-nm linked against those folded libraries | not equivalent, in every configuration: see below |

What compare-images reports for the folded libraries (link.exe,
`/OPT:REF`; NOREF has fewer of the second kind), as of e8121b2:

- Folded functions have no debug information yet (2.4): about 19,000
  procedures, 20,000 line blocks, 18,000 ids, and 12,000 types are only in
  the original's PDB, with the publics and globals that go with them.
- Under `/OPT:REF`, the folded link keeps about 15,000 functions the
  original's discards (with their unwind entries), and code refers to
  them; under NOREF these differences mostly go. With lld-link the folded
  link also loads 43 more original members (more initializers and
  imports). Both look like real changes in what a link keeps and loads;
  not yet explained.
- Some of the rest are likely compare-images's own: contributions whose
  CRC link.exe wrote in one link and not the other get other labels
  (labels name unlabeled contributions by their CRCs; without them,
  contributions alike in size pair wrongly), and show as functions and
  operands that name other things.
- **Fuzzing:** a turbolib target in `apps/fuzz`. A hostile library must
  yield an error, never a panic and never an output that `verify` rejects.
- **Known differences to document:** a folded function's PDB module is
  the synthesized member rather than the original compiland. Tools that
  map functions back to compilands may care: Live++, Edit and Continue,
  per-module coverage. `analyze` reports how many functions move.

## Phases

### Phase 0: measurements and linker spikes

- **0.1 `turbolib analyze`**, first version: it reads libraries and
  reports duplicated bytes by category, with no writing at all. Run it on
  the corpus here and, by the user, on libraries at work. This is the
  go/no-go, and it orders the later phases.
- **0.2 Spikes**, each a small library produced by a throwaway writer and
  linked with both `link.exe` and `lld-link`:
  - A synthesized precompiled-types object (`.debug$P`) with no compiler
    behind it. Does each linker accept it? Is the PDB equivalent? Does
    either linker require the PCH object to be linked before its users?
    What does `/DEBUG:GHASH` do with it?
  - The weak-external `NOLIBRARY` technique for `--pull=preserve`.
  - A COMDAT moved to another member, with its `.pdata`, `.xdata`, and
    `.debug$S`.
  - The archive size limit. Members are addressed by 32-bit offsets in
    both linker members, so we believe a COFF library can't exceed 4 GiB.
    Confirm it, along with what `lib.exe` and the linkers do near it.
  - `.chks64` and `.retplne`: who reads them. (`.retplne`: link.exe's
    `/guard:retpoline`; see 2.3.)
  - ASan and SanCov objects: which of their sections are per object.
- **Done when:** the analyzer's numbers are in, and each spike has a
  yes or no answer. Done except incremental linking's use of
  `.chks64`, and sanitizer objects.

### Phase 1: writers, round trips, and `lib.exe` without folding

- **1.1** The COFF object model and writer, including big-obj. Done:
  `turbonop-coff-object` (`crates/formats/coff-object`).
- **1.2** The Microsoft archive writer, and import-library writing from
  `/DEF`. Done: the writer, short import objects, the `.def` readers
  (`lib.exe`'s and LLVM's), the descriptor objects, whole import
  libraries and export files from `/DEF` (see 1.2's results). Every
  library tried writes back byte for byte: all 582 of the corpus (570 by
  `lib.exe`, 12 import libraries by `link.exe /Brepro`), 490 rebuilt from
  its objects by `lib /Brepro` and `llvm-lib`, and 1,851 of the Windows
  SDK's and MSVC's (with their own conventions: NUL padding, dates
  `4294967295`, holes in the member list). The index computed from the
  members is the library's for all 1,072 of the corpus and its rebuilds,
  and for 1,748 of the SDK's and MSVC's. Of the other 103, made by
  Microsoft's own tools: 43 index `__auximpcopy_` symbols, 33 are merged
  import libraries that keep every `__NULL_IMPORT_DESCRIPTOR`, and in 22
  (ARM64 CRT and SDK libraries) the EC symbols differ and in 5 (UCRT) the
  member a name goes to, not investigated.
- **1.3** CodeView: every record kind written, the exhaustive index-field
  visitor, and the C13 subsections (symbols, lines, inlinee lines, file
  checksums, string table, frame data, cross-scope imports and exports).
- **1.4** `turbolib` with `--fold=none`: the full `lib.exe` command line.
- **Done when:** every corpus object round-trips byte-identically, and
  with `--fold=none`, builds of the corpus link identically.

### Phase 2: identical folding (COFF)

- **2.1** Fold units, identity hashes, and environment keys.
- **2.2** Synthesized members: member-set grouping, anchors, splitting.
- **2.3** Side tables.
- **2.4** Debug information for synthesized members: types merged per
  member (no precompiled types yet), checksums, the string table, and
  compiland records.
- **2.5** `--pull=preserve` and `relaxed`, and `--locals=keep`.
- **2.6** `turbolib verify`, and the link-equivalence harness.
- **Done when:** the corpus links equivalently with both linkers in every
  configuration above, and the test programs' suites pass.

### Phase 3: shared types

- **3.1** to **3.4**: done (see [Phase 3 results](#phase-3-results)).
  **3.5**: done (see [Phase 3.5 results](#phase-35-results-clustered)),
  with the open questions below answered there: groups by what links
  load (the library's own references), *n* fixed or chosen, a score of
  the library's bytes plus 16 times what an average link reads, and
  members out of every group when that scores lower.
- **3.1** Structural type hashing.
- **3.2** The shared set and the precompiled-types member.
- **3.3** Rewriting `.debug$T` and remapping `.debug$S`.
- **3.4** Absorbing `/Yu` members.
- **3.5** `--precomp=clustered`. Each member names one `LF_PRECOMP`, so
  each is in exactly one group. A record shared across groups is copied
  into each group's precompiled-types member, and a record only one
  member uses stays in that member. More groups mean more copies in the
  library, but fewer unused types merged by each link. Still to decide:
  - How to form the groups: by the types members share, by directory, or
    by which members links load together.
  - How to choose *n*.
  - How to score a split. The library's size is easy to compute. The cost
    to a typical link depends on which members links load, which turbolib
    can't see. The analyzer can measure the size side on the corpus
    before any writer exists.
  - Whether a member that shares few types should stay out of every group
    and keep its own `.debug$T`.
- **Done when:** PDBs are equivalent, and the analyzer's projected sizes
  match what links actually produce.

### Phase 4: less conservative folding

Done: see [Phase 4 results](#phase-4-results); what is left is in TODO.md.

- **4.1** `--fold=select-any` and `--pick`.
- **4.2** `--locals=copy` and `merge`.
- **4.3** `--report odr`.

### Phase 5: speed

- Profile on the largest libraries in the corpus with Stackrabbit, and
  remove every idle core outside I/O waits. Also compare link times
  before and after compaction, which is the second benefit to prove.

**Measured** (`tools/turbolib/corpus/timelib.py`, `build-z7`'s 20 largest
libraries, 7.26 GiB, each archiver on the build's own command, best of 2,
warm cache, 8 threads, 2026-11-25):

| | Total | Against `lib.exe` |
|---|---|---|
| `lib.exe` 14.52 | 11.76 s | 1.00× |
| turbolib, `--fold=none` | 5.84 s | 0.50× |
| turbolib, `--fold=identical` (with 2.4's debug information) | 11.37 s | 0.97× |
| Again, 2026-11-26 (after phases 3, 4, 6, 7, the load-order and initializer fixes, and the anchor-insert fix 863ae3d6): `lib.exe` | 10.94 s | 1.00× |
| `--fold=none` | 5.49 s | 0.50× |
| `--fold=identical` | 11.21 s | 1.03× |
| Again, with phase 3 (same day): `lib.exe` | 11.02 s | 1.00× |
| `--fold=identical` | 11.03 s | 1.00× |
| `--fold=identical --precomp=library` | 11.73 s | 1.06× |

What made the difference: writing the library in order. Setting the
file's length first and writing at offsets on every thread made NTFS
zero-fill ahead of each write (1 GiB in 1.2 to 1.4 s, against 0.3 s in
order); now every thread copies 4 MiB chunks into buffers while one writes
the batch before. On `clangSema.lib` (984 MiB), with folding: reading and
finding units 0.31 s, the rest of folding 0.5 s, the index 0.25 s,
writing 0.35 s, and freeing the inputs' mappings and renaming 0.13 to
0.2 s. Tried and dropped: a buffered streaming hash with four chains
(faster on large inputs, but the many small values units hash made
finding units 25% slower); reading members largest first (no change: reading is 4.3× faster on 8 threads than on 1, which this PC's cores bound). The fold engine's maps use turbonop-hash rather than SipHash (definers and grouping 35% faster). On one thread, `clangSema.lib`'s reading is 1.19 s: parsing 0.30, finding units 0.42, and checking debug information 0.47.

**Memory and many processes (2026-11-27).** Measured with
`tools/turbolib/corpus/perflib.py` (each run in a job object, so
`lib.exe`'s `link.exe` counts; peak commit is private memory, the working
set includes the mapped inputs). The machine was shared with another
session building LLVM (CPU at 50 to 100% throughout), so wall times are
not comparable between runs; CPU time and memory are. `build-z7`'s 20
largest libraries, median of 2 interleaved rounds, the largest peak of
any library (clangSema.lib) and the summed CPU time:

| | CPU before | CPU after | peak commit before | after | peak working set before | after |
|---|---|---|---|---|---|---|
| `lib.exe` 14.52 | 17.9 s | | 237 MiB | | 1,700 MiB | |
| `--fold=none` | 14.6 s | 13.3 s | 485 MiB | 231 MiB | 1,308 MiB | 1,111 MiB |
| `--fold=identical` | 38.0 s | 39.4 s | 2,392 MiB | 1,694 MiB | 2,882 MiB | 2,398 MiB |
| `--precomp=library` | 45.9 s | 47.0 s | 2,408 MiB | 2,078 MiB | 2,893 MiB | 2,727 MiB |
| `--precomp=clustered` | 48.2 s | 50.0 s | 2,440 MiB | 2,093 MiB | 2,902 MiB | 2,723 MiB |

`clangSema.lib` folded on 1, 2, 4, and 8 threads: peak commit 836, 919,
1,216, and 1,457 MiB (CPU 5.2 to 5.7 s); each thread holds about one
member's objects and buffers at a time, and mimalloc keeps what each
thread freed (its purge delay is off: with it at 0, 300 MiB less but 30%
more CPU).

All 245 libraries of `build-z7`, folded 8 at a time (as a build with
`-j8` runs them) on this 8-core laptop, the job's peak commit and the
largest sum of working sets:

| | wall | CPU (kernel) | peak commit | peak working sets |
|---|---|---|---|---|
| `lib.exe` | 28.6 s | 46.2 s (31.7) | 1.14 GiB | 4.35 GiB |
| before | 28.6 s | 91.5 s (44.7) | 11.51 GiB | 12.39 GiB |
| one at a time, compact members, bounded writer | 29.0 s | 91.4 s (41.6) | 7.20 GiB | 9.99 GiB |
| the same, `-j1` in every process | 29.7 s | 80.4 s (27.5) | 3.29 GiB | 6.49 GiB |
| slots (as shipped) | 27.8 s | 80.9 s (28.5) | 4.50 GiB | 7.53 GiB |

What the memory was, and what changed:

- **Members held whole.** A rewritten or synthesized member was held as
  the whole file with zeros in its holes, which Windows commits (the size
  of the output, 726 MiB for clangSema.lib's 984): a `Skeleton` is now the
  bytes but the holes', the index's symbols read from it where it has its
  symbol table (`ObjectFile::parse_at`), and data of 32 bytes or more
  is a hole (4,096 before). Held now: 222 MiB for clangSema.lib's
  rewritten members, 58 MiB for its synthesized ones.
- **Every object at once.** The object model is about 5× the file's
  symbol and section tables (96 bytes a symbol, 128 a section;
  clangSema.lib's 88 objects: 606 MiB, and their units' facts 270 MiB; the
  `modelsize` example measures it). Folding identical copies now keeps
  only the facts, and reads each member's object again for its rewriting
  and the synthesized members whose units are its own (a synthesized
  member's survivors are all its first giver's), its work scheduled
  together and the object let go when it is done. Reading twice costs
  about 4% more CPU.
- **The writer's buffers** were 2 × threads 4 MiB chunks, up to three
  batches (192 MiB on 8 threads, 1.5 GiB on 64): now 12 chunks at most.
- **mimalloc** committed each thread's segments whole (32 MiB); its eager
  commit is off for batch work. (It still commits 32 MiB at start, before
  `main` can say otherwise: every turbolib run, even of a tiny library,
  has 32 MiB of commit, 6 MiB of it used.)
- **Many processes**: each `lib` run takes slots (one lock file per core
  in the temporary directory, never waited for) and runs that many
  threads; under 4 MiB of input, one thread and no slot. Alone it gets
  every core; 8 at once on 8 cores, 12% less CPU and 37% less commit than
  8 threads each, and close to `-j1` everywhere.

**Memory, round 2 (2026-11-28).** The same tools and the same caveat:
another session's builds held the CPU at 100% throughout, so only CPU
time and memory compare. `clangSema.lib`, median of 2 interleaved rounds:

| | peak commit before | after | peak working set before | after |
|---|---|---|---|---|
| `--fold=identical`, 8 threads | 1,486 MiB | 1,296 MiB | 2,249 MiB | 2,135 MiB |
| `--fold=identical`, 1 thread | 847 MiB | 820 MiB | 1,749 MiB | 1,718 MiB |
| `--precomp=library`, 8 threads | 1,966 MiB | 1,333 MiB | 2,616 MiB | 2,138 MiB |
| `--precomp=library`, 1 thread | 1,581 MiB | 836 MiB | 2,312 MiB | 1,720 MiB |
| `--precomp=clustered`, 8 threads | 1,977 MiB | 1,330 MiB | 2,658 MiB | 2,134 MiB |

CPU time was the same within the noise (4.9 to 5.5 s in every run).
`build-z7`'s 20 largest libraries, 8 threads, the summed CPU time and
the largest peak of any library (clangSema.lib), median of 2 rounds:

| | CPU before | after | peak commit before | after | peak working set before | after |
|---|---|---|---|---|---|---|
| `--fold=none` | 15.0 s | 13.2 s | 227 MiB | 230 MiB | 1,112 MiB | 1,115 MiB |
| `--fold=identical` | 38.9 s | 38.7 s | 1,536 MiB | 1,399 MiB | 2,316 MiB | 2,188 MiB |
| `--precomp=library` | 46.0 s | 46.0 s | 2,136 MiB | 1,364 MiB | 2,753 MiB | 2,174 MiB |
| `--precomp=clustered` | 48.6 s | 48.6 s | 1,978 MiB | 1,426 MiB | 2,625 MiB | 2,201 MiB |
| `--fold=select-any` | 39.3 s | 40.1 s | 2,012 MiB | 1,399 MiB | 2,665 MiB | 2,199 MiB |
| `--locals=copy` | 40.5 s | 40.2 s | 2,156 MiB | 1,451 MiB | 2,799 MiB | 2,229 MiB |
| `--report odr` | 40.7 s | 41.0 s | 2,180 MiB | 1,337 MiB | 2,798 MiB | 2,169 MiB |

(The modes after `--fold=none` fold identical copies, but for
`select-any`.)

- **Every mode one object at a time.** Shared types, select-any,
  `--locals`, and `--report odr` kept every object. Now what they need of
  an object beyond its facts is read with it: shared types' scan of its
  `.debug$S` (whether it can be renumbered, and which of its PCH's
  records it names), whether it defines one of turbolib's PCH symbols,
  and under `clustered` its undefined names; select-any's references of
  each unit. The types themselves were already borrowed from the inputs.
  A member that may share types is rewritten from its object read again,
  as one that gives up copies is. Shared types now cost what folding
  alone does (1 thread: 836 MiB against 820).
- **`strip` edits the object in place.** It cloned the object it
  rewrote. A member's synthesized members are made first, and its
  rewriting last takes the object (it copies it only if another thread is
  still making one of them). The side tables are split from the symbols
  as read, before the symbols change, and `.chks64` compares each
  section's bytes with where they were when read. About 91 MiB a thread
  became about 68 (the rewriting step: the 8 largest members' objects at
  once, and what is made of them).
- **Freed memory and new threads.** Not the cause it was thought to be:
  mimalloc reclaims the segments that exited threads leave (with
  `MIMALLOC_MAX_SEGMENT_RECLAIM=0`, 240 MiB more commit; raising it
  changed nothing). The rest of the gap to what is live is pages left
  part-used: purging at once (`MIMALLOC_PURGE_DELAY=0`) peaks at 1,036 MiB
  against 1,368 MiB, but takes 23% more CPU.
- **Slimmer unit facts.** A unit was 288 bytes and copied its external
  names: now 176 bytes, the names borrowed from the members, and what
  only `--locals` and `--report odr` use (structural code, edges,
  closure, referrers, and so on) in a box of its own, there only in those
  modes. clangSema.lib's 437,527 units: 73 MiB (with the vector trimmed
  to size), from at least 120 MiB and 46 MiB of copied names, each its
  own allocation (the `modelsize` example).
- **mimalloc's 32 MiB at start**: accepted, since a run that does real
  work uses it.

Output is the same, byte for byte with `/Brepro`, on all 245 libraries
of `build-z7`, at 1, 3, and the default number of threads, against the
build before, in eight modes: `--fold=none`, `identical`,
`identical --precomp=library`, `identical --precomp=clustered`,
`select-any`, `select-any --pick=largest --precomp=library`,
`identical --locals=copy`, and `identical --locals=merge --report=odr`
(`perflib.py identical`).

Profiling: without administrator rights, `tools/turbolib/sample.py`
(suspends each thread, walks its stack with dbghelp, names frames from
the PDB) worked, but on a machine at 100% CPU it got too few samples to
rank functions (a few hundred per run); its leaf samples showed parsing
(`Object::parse`), copying, and `NtWriteFile` on top. The profile on a
quiet machine follows.

**Speed on a 16-core Threadripper (2026-11-28).** A quiet machine at
last: a Threadripper 1950X (16 cores, 32 threads, 2017), 128 GB, NVMe,
Windows with Defender's real-time scanning on (as for every tool), and
nothing else running. Two Debug `/Z7` builds of LLVM, clang, and lld with
`lib.exe`: `build-base`, with precompiled headers, and the same without
them (`CMAKE_DISABLE_PRECOMPILE_HEADERS=ON`), each with 273 libraries. Each
archiver ran on the build's own command lines (`perflib.py`, in job objects,
so `lib.exe`'s `link.exe` counts), with the inputs in the file cache (read
once first; a cold cache wasn't measured: on 128 GB nothing makes it cold
reliably but a reboot). Medians of 3 interleaved rounds. "-j1" is a build
running one archiver at a time; "32 at a time" is a build's `-j32`, largest
first. "×" is `lib.exe`'s (or llvm-lib's) wall time over the row's.
`compact` is `/TURBOLIB:compact` (`fold=identical precomp=library`, the
self-check on); `verify=links` and `verify=off` were measured on the 10
largest. The tools: `lib.exe` 14.52, llvm-lib (Release, LLVM 24), turbolib
before (main at d2106dc) and after (this round's branch).

`lib.exe` and llvm-lib, measured with the after rows (peak commit: the largest process's, or the job's for 32 at a time):

| build | workload | tool | wall | CPU | peak commit |
|---|---|---|---|---|---|
| pch | one after another | lib.exe | 48.04 s | 38.4 s | 237 MiB |
| pch | one after another | llvm-lib | 34.27 s | 29.2 s | 79 MiB |
| pch | 32 at a time | lib.exe | 8.79 s | 126.2 s | 2,511 MiB |
| pch | 32 at a time | llvm-lib | 8.91 s | 92.8 s | 846 MiB |
| pch | 10 largest, summed | lib.exe | 12.66 s | 11.2 s | 237 MiB |
| pch | 10 largest, summed | llvm-lib | 9.88 s | 9.2 s | 79 MiB |
| nopch | one after another | lib.exe | 64.06 s | 51.4 s | 240 MiB |
| nopch | one after another | llvm-lib | 45.45 s | 38.3 s | 67 MiB |
| nopch | 32 at a time | lib.exe | 12.37 s | 190.5 s | 2,519 MiB |
| nopch | 32 at a time | llvm-lib | 14.44 s | 145.2 s | 864 MiB |
| nopch | 10 largest, summed | lib.exe | 20.91 s | 19.4 s | 240 MiB |
| nopch | 10 largest, summed | llvm-lib | 15.86 s | 14.8 s | 67 MiB |

The PCH build (14.33 GiB of libraries), before and after:

*One after another*: `lib.exe` 47.91 s and llvm-lib 34.18 s with the before rows, 48.04 s and 34.27 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 27.79 s | 17.88 s | 1.55x | 2.69x | 1.92x | 42.7 s | 56.0 s | 221 MiB | 189 MiB |
| turbolib-j1 | 32.17 s | 27.94 s | 1.15x | 1.72x | 1.23x | 27.6 s | 24.2 s | 171 MiB | 110 MiB |
| compact | 83.35 s | 64.00 s | 1.30x | 0.75x | 0.54x | 366.7 s | 314.0 s | 2,404 MiB | 1,779 MiB |
| compact-j1 | 135.16 s | 134.49 s | 1.00x | 0.36x | 0.25x | 129.7 s | 130.1 s | 911 MiB | 879 MiB |

*32 at a time*: `lib.exe` 9.85 s and llvm-lib 9.23 s with the before rows, 8.79 s and 8.91 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 9.00 s | 7.45 s | 1.21x | 1.18x | 1.20x | 100.2 s | 101.0 s | 1,952 MiB | 1,838 MiB |
| turbolib-j1 | 8.78 s | 7.15 s | 1.23x | 1.23x | 1.25x | 91.2 s | 81.3 s | 1,900 MiB | 1,674 MiB |
| compact | 23.04 s | 24.04 s | 0.96x | 0.37x | 0.37x | 553.5 s | 578.7 s | 9,903 MiB | 9,347 MiB |
| compact-j1 | 25.05 s | 25.90 s | 0.97x | 0.34x | 0.34x | 521.4 s | 528.6 s | 7,792 MiB | 7,962 MiB |

*The 10 largest, summed*: `lib.exe` 12.78 s and llvm-lib 9.89 s with the before rows, 12.66 s and 9.88 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 6.49 s | 3.38 s | 1.92x | 3.74x | 2.92x | 11.1 s | 18.4 s | 221 MiB | 190 MiB |
| turbolib-j1 | 9.26 s | 8.23 s | 1.12x | 1.54x | 1.20x | 9.1 s | 8.1 s | 171 MiB | 110 MiB |
| compact | 20.68 s | 15.77 s | 1.31x | 0.80x | 0.63x | 162.6 s | 124.4 s | 2,354 MiB | 1,774 MiB |
| compact-j1 | 50.74 s | 51.28 s | 0.99x | 0.25x | 0.19x | 50.3 s | 51.0 s | 911 MiB | 879 MiB |
| compact-links | 20.18 s | 15.36 s | 1.31x | 0.82x | 0.64x | 148.2 s | 116.9 s | 2,318 MiB | 1,796 MiB |
| compact-off | 16.13 s | 11.73 s | 1.38x | 1.08x | 0.84x | 105.9 s | 85.7 s | 2,198 MiB | 1,749 MiB |

The build without PCH (22.51 GiB), before and after:

*One after another*: `lib.exe` 64.52 s and llvm-lib 45.49 s with the before rows, 64.06 s and 45.45 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 36.35 s | 21.10 s | 1.72x | 3.04x | 2.15x | 58.1 s | 77.3 s | 223 MiB | 192 MiB |
| turbolib-j1 | 44.65 s | 36.35 s | 1.23x | 1.76x | 1.25x | 38.4 s | 32.5 s | 172 MiB | 115 MiB |
| compact | 95.86 s | 76.05 s | 1.26x | 0.84x | 0.60x | 491.0 s | 408.8 s | 3,003 MiB | 2,346 MiB |
| compact-j1 | 198.21 s | 197.39 s | 1.00x | 0.32x | 0.23x | 192.4 s | 192.3 s | 1,443 MiB | 1,443 MiB |

*32 at a time*: `lib.exe` 15.51 s and llvm-lib 14.25 s with the before rows, 12.37 s and 14.44 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 15.52 s | 10.49 s | 1.48x | 1.18x | 1.38x | 151.9 s | 149.0 s | 1,961 MiB | 1,975 MiB |
| turbolib-j1 | 14.96 s | 10.10 s | 1.48x | 1.22x | 1.43x | 138.5 s | 121.5 s | 1,913 MiB | 1,709 MiB |
| compact | 29.67 s | 31.23 s | 0.95x | 0.40x | 0.46x | 695.0 s | 716.1 s | 14,523 MiB | 13,993 MiB |
| compact-j1 | 32.36 s | 33.54 s | 0.96x | 0.37x | 0.43x | 654.9 s | 657.0 s | 12,220 MiB | 11,968 MiB |

*The 10 largest, summed*: `lib.exe` 20.97 s and llvm-lib 15.74 s with the before rows, 20.91 s and 15.86 s with the after rows (the after ratios are against these):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| turbolib | 10.55 s | 5.00 s | 2.11x | 4.18x | 3.17x | 18.5 s | 30.3 s | 223 MiB | 194 MiB |
| turbolib-j1 | 15.77 s | 13.51 s | 1.17x | 1.55x | 1.17x | 15.7 s | 13.5 s | 172 MiB | 115 MiB |
| compact | 23.55 s | 19.14 s | 1.23x | 1.09x | 0.83x | 227.3 s | 169.0 s | 3,009 MiB | 2,379 MiB |
| compact-j1 | 80.17 s | 80.34 s | 1.00x | 0.26x | 0.20x | 79.6 s | 79.9 s | 1,441 MiB | 1,443 MiB |
| compact-links | 23.00 s | 18.49 s | 1.24x | 1.13x | 0.86x | 215.6 s | 159.6 s | 3,025 MiB | 2,337 MiB |
| compact-off | 19.10 s | 15.46 s | 1.24x | 1.35x | 1.03x | 173.5 s | 129.8 s | 2,974 MiB | 2,320 MiB |

**Compaction with the member budget** (main's `compact` since #125:
`--max-members=auto`, at least 256 KiB a synthesized member, at most half
as many as the library's members), this branch rebased on it. Its
libraries: 12.11 GiB for the PCH build (15.5% smaller than `lib.exe`'s
14.33, against 19.3% without the budget) and 11.01 GiB without PCH (51.1%
smaller than 22.51, against 53.7%). Its archiving rows, against main
before the budget and before this branch ("before"):

*PCH build:*

One after another (`lib.exe` 48.10 s and llvm-lib 34.34 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 83.35 s | 63.00 s | 1.32x | 0.76x | 0.55x | 366.7 s | 308.1 s | 2,404 MiB | 1,678 MiB |
| compact-j1 | 135.16 s | 131.43 s | 1.03x | 0.37x | 0.26x | 129.7 s | 126.8 s | 911 MiB | 901 MiB |

32 at a time (`lib.exe` 9.06 s and llvm-lib 9.90 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 23.04 s | 23.89 s | 0.96x | 0.38x | 0.41x | 553.5 s | 566.9 s | 9,903 MiB | 9,711 MiB |
| compact-j1 | 25.05 s | 25.76 s | 0.97x | 0.35x | 0.38x | 521.4 s | 520.5 s | 7,792 MiB | 8,207 MiB |

The 10 largest, summed (`lib.exe` 12.54 s and llvm-lib 9.79 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 20.68 s | 15.67 s | 1.32x | 0.80x | 0.62x | 162.6 s | 127.5 s | 2,354 MiB | 1,678 MiB |
| compact-j1 | 50.74 s | 51.29 s | 0.99x | 0.24x | 0.19x | 50.3 s | 51.1 s | 911 MiB | 901 MiB |
| compact-links | 20.18 s | 15.08 s | 1.34x | 0.83x | 0.65x | 148.2 s | 117.8 s | 2,318 MiB | 1,662 MiB |
| compact-off | 16.13 s | 11.85 s | 1.36x | 1.06x | 0.83x | 105.9 s | 82.2 s | 2,198 MiB | 1,588 MiB |

*Without PCH:*

One after another (`lib.exe` 64.09 s and llvm-lib 45.83 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 95.86 s | 75.79 s | 1.26x | 0.85x | 0.60x | 491.0 s | 404.4 s | 3,003 MiB | 2,382 MiB |
| compact-j1 | 198.21 s | 196.24 s | 1.01x | 0.33x | 0.23x | 192.4 s | 191.2 s | 1,443 MiB | 1,489 MiB |

32 at a time (`lib.exe` 15.87 s and llvm-lib 15.05 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 29.67 s | 31.13 s | 0.95x | 0.51x | 0.48x | 695.0 s | 715.1 s | 14,523 MiB | 14,264 MiB |
| compact-j1 | 32.36 s | 34.00 s | 0.95x | 0.47x | 0.44x | 654.9 s | 651.8 s | 12,220 MiB | 12,374 MiB |

The 10 largest, summed (`lib.exe` 20.84 s and llvm-lib 15.92 s, measured with these rows):

| turbolib | wall before | after | faster by | after vs lib.exe | after vs llvm-lib | CPU before | after | peak commit before | after |
|---|---|---|---|---|---|---|---|---|---|
| compact | 23.55 s | 19.20 s | 1.23x | 1.09x | 0.83x | 227.3 s | 169.4 s | 3,009 MiB | 2,340 MiB |
| compact-j1 | 80.17 s | 80.98 s | 0.99x | 0.26x | 0.20x | 79.6 s | 80.5 s | 1,441 MiB | 1,490 MiB |
| compact-links | 23.00 s | 18.64 s | 1.23x | 1.12x | 0.85x | 215.6 s | 159.1 s | 3,025 MiB | 2,350 MiB |
| compact-off | 19.10 s | 15.44 s | 1.24x | 1.35x | 1.03x | 173.5 s | 127.4 s | 2,974 MiB | 2,294 MiB |

**Linking against compact libraries** (link.exe 14.52 with the build's
options, `/DEBUG /INCREMENTAL`, and with `/INCREMENTAL:NO`; Release
lld-link with the same arguments, less the PCH object the command line
names (`cmake_pch.cxx.obj`, which lld-link refuses on the command line
and in a library at once); full links, the outputs deleted first, the
inputs read first; medians of 3 interleaved rounds; peak commit of the
linker's job). `opt.exe` wasn't linked in the build without PCH (stopped
once its libraries were made), so `llc.exe` stands in. "No budget" is
main's libraries before #125 (measured with the other `lib.exe` row, in
the earlier run); "budget" and `lib.exe`'s were measured together, and
"×" is `lib.exe`'s libraries' time over the budget's:

*PCH build:*

| program | linker | lib.exe's libraries: wall, commit, PDB | compact, no budget | compact, budget | budget's x |
|---|---|---|---|---|---|
| clang.exe | link.exe /INCREMENTAL | 50.8 s, 7.5 GiB, 2,131 MiB | 49.4 s, 6.7 GiB, 2,227 MiB | 37.8 s, 6.6 GiB, 2,031 MiB | 1.34x |
| clang.exe | link.exe /INCREMENTAL:NO | 42.0 s, 10.0 GiB, 1,604 MiB | 44.7 s, 8.5 GiB, 1,701 MiB | 35.1 s, 8.8 GiB, 1,605 MiB | 1.20x |
| clang.exe | lld-link | 28.0 s, 5.3 GiB, 1,663 MiB | 43.9 s, 20.0 GiB, 1,763 MiB | 26.4 s, 5.0 GiB, 1,666 MiB | 1.06x |
| lld.exe | link.exe /INCREMENTAL | 16.4 s, 2.9 GiB, 962 MiB | 17.6 s, 2.6 GiB, 941 MiB | 15.8 s, 2.6 GiB, 850 MiB | 1.04x |
| lld.exe | link.exe /INCREMENTAL:NO | 14.9 s, 4.1 GiB, 764 MiB | 16.2 s, 3.5 GiB, 809 MiB | 13.6 s, 3.6 GiB, 764 MiB | 1.10x |
| lld.exe | lld-link | 12.0 s, 2.4 GiB, 792 MiB | 13.0 s, 5.6 GiB, 840 MiB | 10.8 s, 2.1 GiB, 794 MiB | 1.12x |
| llc.exe | link.exe /INCREMENTAL | 15.0 s, 2.7 GiB, 844 MiB | 15.8 s, 2.4 GiB, 846 MiB | 13.9 s, 2.4 GiB, 763 MiB | 1.08x |
| llc.exe | link.exe /INCREMENTAL:NO | 13.7 s, 3.8 GiB, 687 MiB | 14.7 s, 3.2 GiB, 728 MiB | 12.3 s, 3.3 GiB, 687 MiB | 1.12x |
| llc.exe | lld-link | 10.5 s, 2.1 GiB, 713 MiB | 12.2 s, 5.1 GiB, 756 MiB | 9.6 s, 1.9 GiB, 715 MiB | 1.10x |
| llvm-objdump.exe | link.exe /INCREMENTAL | 3.0 s, 0.8 GiB, 212 MiB | 3.4 s, 0.8 GiB, 216 MiB | 2.8 s, 0.8 GiB, 193 MiB | 1.09x |
| llvm-objdump.exe | link.exe /INCREMENTAL:NO | 2.8 s, 1.1 GiB, 171 MiB | 3.0 s, 1.0 GiB, 183 MiB | 2.5 s, 1.0 GiB, 171 MiB | 1.10x |
| llvm-objdump.exe | lld-link | 2.6 s, 0.5 GiB, 179 MiB | 3.0 s, 1.0 GiB, 191 MiB | 2.5 s, 0.5 GiB, 180 MiB | 1.04x |

*Without PCH:*

| program | linker | lib.exe's libraries: wall, commit, PDB | compact, no budget | compact, budget | budget's x |
|---|---|---|---|---|---|
| clang.exe | link.exe /INCREMENTAL | 80.9 s, 15.0 GiB, 3,143 MiB | 46.9 s, 6.2 GiB, 2,100 MiB | 37.0 s, 6.2 GiB, 1,897 MiB | 2.19x |
| clang.exe | link.exe /INCREMENTAL:NO | 57.0 s, 17.4 GiB, 1,651 MiB | 43.5 s, 8.0 GiB, 1,751 MiB | 32.7 s, 8.2 GiB, 1,651 MiB | 1.74x |
| clang.exe | lld-link | 41.4 s, 5.6 GiB, 1,697 MiB | 52.6 s, 26.1 GiB, 1,803 MiB | 28.3 s, 6.2 GiB, 1,701 MiB | 1.46x |
| lld.exe | link.exe /INCREMENTAL | 22.8 s, 5.5 GiB, 1,365 MiB | 18.4 s, 2.9 GiB, 982 MiB | 16.5 s, 2.8 GiB, 891 MiB | 1.38x |
| lld.exe | link.exe /INCREMENTAL:NO | 19.9 s, 6.7 GiB, 792 MiB | 17.2 s, 3.8 GiB, 837 MiB | 14.8 s, 3.8 GiB, 792 MiB | 1.34x |
| lld.exe | lld-link | 16.8 s, 2.4 GiB, 818 MiB | 15.7 s, 8.0 GiB, 866 MiB | 12.6 s, 2.7 GiB, 820 MiB | 1.33x |
| llc.exe | link.exe /INCREMENTAL | 19.6 s, 4.9 GiB, 1,226 MiB | 17.1 s, 2.6 GiB, 883 MiB | 14.7 s, 2.6 GiB, 800 MiB | 1.33x |
| llc.exe | link.exe /INCREMENTAL:NO | 18.0 s, 6.0 GiB, 713 MiB | 15.8 s, 3.4 GiB, 754 MiB | 13.2 s, 3.5 GiB, 712 MiB | 1.37x |
| llc.exe | lld-link | 15.1 s, 2.1 GiB, 736 MiB | 13.9 s, 7.3 GiB, 780 MiB | 11.4 s, 2.4 GiB, 738 MiB | 1.32x |
| llvm-objdump.exe | link.exe /INCREMENTAL | 3.2 s, 0.9 GiB, 253 MiB | 3.5 s, 0.9 GiB, 223 MiB | 2.9 s, 0.8 GiB, 200 MiB | 1.11x |
| llvm-objdump.exe | link.exe /INCREMENTAL:NO | 2.9 s, 1.1 GiB, 176 MiB | 3.2 s, 1.0 GiB, 187 MiB | 2.7 s, 1.0 GiB, 176 MiB | 1.10x |
| llvm-objdump.exe | lld-link | 3.1 s, 0.5 GiB, 181 MiB | 3.3 s, 1.3 GiB, 194 MiB | 2.8 s, 0.5 GiB, 183 MiB | 1.12x |

Without the budget, compact libraries linked slower on the PCH build
(link.exe up to 9%, lld-link 0.64x on clang.exe with 4 times the commit:
5.3 to 20.0 GiB, and 5.6 to 26.1 GiB without PCH). With it, every link
of both builds is faster than against `lib.exe`'s libraries, and
lld-link's commit is `lib.exe`'s libraries' again (clang.exe: 5.0 GiB
against 5.3 with PCH, 6.2 against 5.6 without): the many small
synthesized members were the cost.

What the profile showed (ETW, Stackrabbit, `clangSema.lib`): on 32 threads
the kernel's locks, not turbolib's code. Writing the plain library, 36% of
the process's samples were `ExpWaitForSpinLockExclusiveAndAcquire`, from
unmapping views and page faults on many threads at once; folding, 7% were
there, and its user time on 32 threads was 2.7 times its user time on one
for the same work (`compact` took 28 s of CPU on 32 threads against 9.3 s
on one). Folding `clangSema.lib` on 32, 24, 16, 12, and 8 threads took
3.07, 3.04, 2.82, 2.78, and 2.97 s, with 39, 34, 27, 22, and 17 s of CPU.

What changed:

- **The writer.** On Windows, a library of 4 MiB or more is written
  through 8 MiB writable views of the new file (turbonop-mmap's `Output`:
  created by turbolib and held without sharing, its one new `unsafe`), up to
  8 threads filling them; a member from a mapped input is read from its
  file into the view (`ReadFile`: the input's mapping is never faulted in,
  so the peak working set falls by the inputs' size). Writing
  `clangSema.lib`'s 984 MiB, 32 threads: 0.44 s and 4.9 s of CPU, 8
  threads: 0.49 s and 2.5 s, the chunked writer before: 0.96 s and 2.1 s.
- **The index.** Each member's symbols sorted, and each name kept once, on
  every thread (by shards of its hash): `clangSema.lib`'s members list 2.6
  million names for an index of 92,000, which one thread took 0.13 s to
  sort out. The second linker member's sort on every thread
  (`Layout::new_sorting`); the folded and unfolded layouts made at once.
  A plain library's members' lists are made a window of members at a time,
  so that they aren't all held (`clangSema.lib` on one thread: 113 MiB of
  peak commit to 82), and the linker members are written into the head
  without a second copy.
- **Parallel steps.** Inputs opened on every thread; members' symbols read
  largest first, one a thread (split 16 a thread, 88 members used 6
  threads); folding parses members largest first; each name's first
  definer and one code (fold's `definers`, 0.15 s on one thread) found by
  shards.
- **Slots.** A process takes at most 16 (threads past that only waited on
  the kernel), which leaves the rest to the other archivers of a build.
- **The end.** A run that ends the process puts the output in place first
  and leaves the inputs' mappings and folding's results to the process's
  end, rather than freeing them one by one (0.2 to 0.9 s before, for
  `clangSema.lib`); an output that is one of the inputs (`lib x.lib c.obj`)
  can't be replaced while it is mapped, and is then replaced after.

Every library of both builds is the same, byte for byte, as before: with
no options, as `lib.exe /Brepro` writes it, and compacted, as main's
turbolib writes it (`perflib.py identical`, 273 + 273 libraries each).

Rebased on the member budget, the branch's libraries without options are
again `lib.exe /Brepro`'s on all 273 libraries of both builds.

Left: see TODO.md (fewer fresh pages on many threads, a thread pool that
keeps its heaps, the 32 MiB mimalloc commits before `main`).

### Phase 6: ELF, with split DWARF

- **COMDAT groups**, in place of COFF's COMDAT sections. Inline functions
  have `STB_WEAK` binding, and the archive index still lists them (GNU ld,
  gold, lld, and mold load members for them).
- **Debug information is per CU, not per function.** Moving a function
  means building a CU in the synthesized member. That means copying:
  - the subprogram's DIE subtree and the types it uses;
  - a line-table sequence;
  - range lists and location lists;
  - `.debug_addr` entries.

  In the original member, the orphaned DIE's addresses are tombstoned, as
  lld does for discarded sections. (Done: see [6.5](#debug-information-65).
  Types reached by reference are declarations where a debugger finds
  their definitions by name, and addresses are written without
  `.debug_addr`.)
- **Split DWARF.** The compiler writes the `.dwo` beside the `.o`; the
  archiver and the linker never touch it, and `dwp` packs the `.dwo` files
  later. turbolib's archive step therefore takes the `.dwo` files as inputs
  too, paired with their objects by `dwo_id`.
  - The original objects' `.dwo` files need no rewriting: a function's
    addresses go through `.debug_addr` in the `.o`, so tombstoning there
    is enough.
  - Synthesized members either get `.dwo` files of their own (the build
    rule must declare them as outputs) or carry their DWARF unsplit in the
    `.o`, which a link may mix freely.
  - Unsplit is simpler for Buck2 integration, so it is the first choice.
    (Done for DWARF 5, unsplit, the `.dwo` found from the skeleton's
    `DW_AT_comp_dir` and `DW_AT_dwo_name` rather than given as an input.)
- **Per-object properties:**
  - `.note.GNU-stack`: a synthesized member without it makes the stack
    executable;
  - `.note.gnu.property`: CET is the AND of all inputs, so missing it
    turns IBT and shadow stacks off for the whole program;
  - `.ARM.attributes`, RISC-V attributes, and MIPS ABI flags;
  - `.init_array` entries inside COMDAT groups.
- **`--pull=preserve`** skips the units that are at risk, since ELF has
  nothing like `NOLIBRARY`.
- **GNU and BSD archive writers**, `/SYM64/`, thin archives, and `ar`'s
  command line (done: see [Phase 6 results](#phase-6-results)).

### Phase 7: Mach-O

- **No COMDATs.** There are weak definitions within sections that
  `.subsections_via_symbols` divides into atoms. Folding cuts atoms out of
  `__text` and rewrites relocations, including paired
  `SUBTRACTOR`/`UNSIGNED` relocations, plus `__compact_unwind` and the
  `__eh_frame` FDEs.
- **DWARF is never linked.** The executable's debug map (N_OSO) names
  `library.a(member.o)`, and dsymutil reads the DWARF from there later.
  A moved function's DWARF must be in the synthesized member, and the
  member's modification time must be what the debug map records. (Done:
  see 7.4.)
- **Per-object load commands:** `LC_BUILD_VERSION` and `LC_LINKER_OPTION`.
  (Done: `LC_BUILD_VERSION` is part of the environment and copied into
  synthesized members; `LC_LINKER_OPTION` stays with its member and counts
  as a side effect under `--pull=preserve`.)
- **The tool:** `libtool -static`'s command line, and the BSD archive
  writer. (Done as `llvm-libtool-darwin` behaves: see [7.1](#darwin-archives-and-the-libtool-personality-71).)
- **Status** (see [Phase 7 results](#phase-7-results)): archives (7.1), the
  object model (7.2), folding with `verify` (7.3), and FDEs, LSDAs, DWARF,
  and `compare-images` (7.4), and givers' DWARF pruned (7.5) are done. There is no
  Mac here: ld64 and ld-prime, Apple's `libtool`, and running the programs
  are untested; links are ld64.lld's, compared structurally.

## Build systems

- **Buck2.** Its prelude's C++ rules build a static archive for a
  `cxx_library` by default, with the toolchain's archiver (`lib.exe` or
  `llvm-lib` on Windows). We believe a toolchain can instead link
  libraries as lists of objects (a `supports_archives`-style setting in
  the prelude's linker info) and can choose thin archives. Check this in
  the toolchain at work: look for the archiver and these settings in the
  `cxx_toolchain` definition. Libraries big enough to near the format's
  size limit mean archives are in use somewhere.
- **Integration.** Point the toolchain's archiver at `turbolib`. Its output
  is deterministic and its outputs are the same files `lib.exe`'s are,
  unless synthesized `.dwo` files are chosen (phase 6). Smaller libraries
  also mean less traffic to and from the remote cache.
- **CMake, MSBuild:** set `CMAKE_AR`, or `LibToolExe` and `LibToolPath`.
- **Turning compaction on** is one flag in every build system:
  `/TURBOLIB:compact` in the archiver's flags (Buck2's `archiver_flags`,
  CMake's `CMAKE_STATIC_LINKER_FLAGS`, MSBuild's `<Lib><AdditionalOptions>`),
  or `TURBOLIB_OPTIONS=--compact` (see the guide).

## Risks

- **The linkers' unwritten rules.** Everything here relies on behavior
  that `link.exe` documents incompletely: synthesized PCH objects,
  `NOLIBRARY` weak externals, big-obj synthesized members, and unknown
  per-object sections. Phase 0 proves each one before anything relies on
  it, and both linkers are checked at every phase.
- **Exhaustive CodeView remapping.** A missed index field corrupts debug
  information silently. Mitigations: a visitor generated from one table of
  record layouts, PDB comparisons on a large corpus, and fuzzing.
- **The cost of precompiled types in small links.** It is measured and
  reported, and `clustered` bounds it. If it can't be bounded well enough,
  `compact` leaves `precomp` out (it is opt-in either way).
- **Unrecognized inputs.** Anything turbolib doesn't recognize passes
  through unfolded, with a report. The cost is a smaller saving, never a
  wrong link.
- **The size limit is the format's.** turbolib can bring libraries back
  under the 4 GiB limit, but it can't write a library above it that
  `link.exe` accepts (phase 0 confirmed this). It could write a `/SYM64/`
  archive past 4 GiB for lld-link alone, as `llvm-lib` does, as an
  option.
