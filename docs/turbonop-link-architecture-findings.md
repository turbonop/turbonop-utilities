# turbonop-link: the audit's findings

What phase 1 of [the architecture plan](turbonop-link-architecture.md) found,
and what I propose to do about it. Every module of the linker and of
`pdb-write` was read in full twice, by two readers who hadn't seen each
other's notes. Figures are of 2026-12-13.

**Status:** approved 2026-12-14, with the answers below. The bugs were fixed
as they were found.

## In short

- **The design is sound; the packaging isn't.** The algorithms, the data
  layouts, and the order of the work need no change. What hurts is size
  (one function of 2,491 lines), a knot of modules, and numbers without
  types or names.
- **Most of the bugs came from two causes:** one rule written in two
  places that drifted apart (A4 lists 17 such rules), and state changed
  after it should have been settled. These deserve the effort first.
- **Most of the work is in cold code,** where clarity costs nothing. The hot
  part is small and known: the symbol search, marking, ICF, writing
  sections, and the PDB's modules and types.
- **The tests were weaker than they looked.** The gate compared the linker
  only with itself. Comparing its small programs with link.exe's results,
  by hand, found differences in all three machines' images or PDBs.

## The decisions

| | Question | Decided |
|---|---|---|
| Q1 | What to do, and in what order? | All of A and B, in whatever order is best. C where linking chrome.dll gains, or where some other link plausibly would |
| Q2 | Split off crates? | Where the architecture gains from it. Planned: the compiler back end's interface (`c2`), and the relink engine once its cycles are gone |
| Q3 | `/TURBONOP:check-patch`? | Out of the linker, **done**. `turbonop-equivalence`'s fuzzer compares each patch with a full link; the linker's own tests (`tests/it/relinked_programs.rs`) do each relink both ways, as a patch and pinned, and compare the files |
| Q4 | Options that `/GL` objects' code doesn't honour yet? | A warning for each, and a list in TODO.md; the easy ones done. (This register was wrong about `/GUARD:CF`, `/CETCOMPAT` and `/CGTHREADS`: they work, and give link.exe's images) |
| Q5 | x86 and ARM64 `/GL` objects? | Refused clearly; supported later if wanted |
| Q6 | Damaged or enormous input? | Never a panic, on any input. An error ends cleanly, **and leaves no output files** |
| Q7 | Documents by reader? | Yes: see B6 |

## A. Structure

Ranked by value against risk. "Heat" is how much a full link runs the code:
**hot** means every step is measured, **cold** means only the identity gate
applies. Sizes: S is one small pull request, M a few, L a series.

| | Proposal | Heat | Risk | Size | Needs |
|---|---|---|---|---|---|
| A1 | One diagnostic type, at the bottom (**done 2026-12-14** but for the audit of panics) | cold | low | M | |
| A2 | Untie the modules (**done 2026-12-14**) | cold | low | M | A1 |
| A3 | Make modules private, remove what is then dead (**done 2026-12-14**) | none | low | S | A2 |
| A4 | State each rule once (**done 2026-12-14**) | mixed | medium | L | A2 |
| A5 | Typed indices | hot | medium | L | A2 |
| A6 | Platform constants and structures | mostly cold | low | M | |
| A7 | One option table | cold | low | M | A1 |
| A8 | Options as given, apart from settings in force | cold | medium | M | A1, A7 |
| A9 | Take `relink` apart (**done 2026-12-14**) | warm | medium | L | A4, A5 |
| A10 | Take the driver apart | mixed | medium | M | A1, A2, A8 |
| A11 | Take the other long functions apart | mixed | medium | L | A5 |
| A12 | Split the large files | mixed | low | M | A9 to A11 |
| A13 | One table of facts for each machine | warm | low | M | A6 |
| A14 | The back end's interface, checked by the compiler | cold | low | M | |

### A1. One diagnostic type

**Done (2026-12-14):** `diagnostic.rs` has the one type, its severities, and a
name for each number; `command.rs` has the command line from its words to the
exit code, with tests of `/WX`, `/IGNORE`, and the exit codes. An image past 2 GB
or 65,534 sections is refused, where its addresses or numbers wrapped. A panic,
if there is one after all, ends the link as LNK1000 and leaves no files. Left:
the `Result<_, String>` of the back end (A14). As it was:

There were three models: `config::Diagnostic` (seven variants, turned
into text by hand in two places), `resolve::LinkError`, and
`Result<_, String>` (63 places). A string can't say whether a patch was
declined, a PDB is damaged, or a disk is full, and callers have to guess.

- A `diagnostic` module with nothing below it: the code, the severity, the
  text, and what it is about.
- Message codes get names. The text stays at the place that says it.
- `/WX` (stated three times), "is it fatal?" (five times), and the exit code
  (in the application) each once.
- The application's `run` moves into the linker, so that tests can reach the
  rules in it: exit codes, `/WX`, `/HELP`.

### A2. Untie the modules

**Done (2026-12-14):** new small modules at the bottom (`checksum`, `identity`,
`paths`, `output_paths`, `reads`, `subsections`, `type_records`, `dos_stub`,
`export_files`). One cycle is left: `layout` and `write`, as the layout asks
the writer where branches go (ARM64's islands). As it was:

25 of the 35 modules depend on each other in a cycle. Almost every edge is
one small item in the wrong place. Moving these leaves two small cycles:

| Item | From | To |
|---|---|---|
| `LinkError`, the shown names | `resolve` | `diagnostic` |
| `output_path`, export and import-library writing | `link` | `exports`, or a new `outputs` |
| the image checksum | `write` | a module of its own |
| `stable_id` and the other hashes | `incremental`, `merge`, `warm` | one hash module that says what each must be |
| `member_ordinals` | `incremental` | beside the archive reader |
| `type_records`, `header_signature` | `pdb` | codeview |
| `ServerLookup` (`/PDBMAP`) | `repro` | the type servers' module |
| symbol to address, branch enumeration | `write` | below `layout` and `write` |

Resolution also writes files today (an empty image, the import library of a
link that fails). It should return what is to be done, and the driver do it.

### A3. Make modules private

**Done (2026-12-14):** 12 modules are public, what the programs, the fuzzer and
the tests use. The compiler found 19 unused functions, types, and fields. As it
was:

31 of 33 modules are `pub`, and outside users need about 15 items. With
`pub(crate)` the compiler finds the dead code. Found by hand already: two
unused functions in `layout` and `write`, two in `pdb-write`, and five
leftover `let _ =`.

### A4. State each rule once

**Done (2026-12-14):** following an alias
(`Resolved::definition`; each loop took a chain of more than 64 for an undefined
symbol), what may fold (`icf::may_fold`), the order of modules
(`Resolved::walk`), the branches out of a section, a COFF group's start
(`Layout::group_start`), the COFF objects the linker writes (`coff_records`), and
with A6 and A7 the machine's CodeView number, function symbols, and the PE
header. Left apart on purpose: relocating a section whole and as patches (hot, and
different in kind; the second falls back on the first), and the map's empty
groups, which link.exe places otherwise than its PDB does. With A9, a patch's
alignment is the layout's (`Section::alignment`), its three searches for room one
(`room_for`), and an address's section and place in the file one each
(`section_at`, `bytes_in_file`). The pinned relink keeps its own test of whether a
contribution stays, as it has the new layout's chunks to go by and a patch has
none. Left for A11: the section contributions of the full PDB and of a patch's.

The largest gain in correctness. Marked * are those that had drifted apart
and caused a bug. The bug is fixed, but the repetition remains. Marked † are
those that disagree today, where I haven't shown that it matters.

| Rule | Stated in |
|---|---|
| the COFF groups' extent * | `layout`, `write::coff_groups`, `map_body` |
| section contributions * | `pdb::build`, `pdb::build_patch` |
| a patch's room, alignment, and library stamps * | `patch`, the pinned relink |
| which sections may fold † | `icf`, twice |
| following an alias (16 loops that stop after 64) * | nine modules |
| whether a symbol is a function (two different tests) † | 11 places |
| an export's target * | `exports`, `guard` |
| the order of modules † | `rich`, `write::fixup_file_order` |
| CodeView's CPU number † | `implib`, `exp`, `pdb` |
| default section merges | `layout`, `merge` |
| relocating a section | `write::relocated`, `relocation_patches_into` |
| the walk over branches | `write`, twice |
| the walk over base relocations | `patch`, three times |
| the section holding an address | 10 places in `patch` |
| reading the PE header by hand | 7 places in `patch`, 3 elsewhere |
| writing a COFF object by hand | `implib`, `exp`, `c2`, `ltcg` |
| a temporary file renamed into place | `output`, five times |

The first to do are `Resolved::definition(global)` and
`Resolved::place_of(file, symbol)`: they replace most of the alias loops and
ten copies of "where is this symbol". They are hot, so they are measured.

### A5. Typed indices

Decided already; the audit says where they matter. `(u32, u32)` appears 94
times with at least eight meanings. In this order, each its own pull
request, each measured:

1. file, section, global, and symbol (**done 2026-12-14**: `index.rs`, with
   the PDB's units, which were numbered as files are);
2. chunk, output section, DLL (**done 2026-12-14**: chunks, DLLs, and
   delay-loaded DLLs; an output section's number is nowhere but in a loop over
   them, or a PE file's own, from 1, in 16 bits);
3. address (RVA) and file offset (**done 2026-12-14**: `Rva`, in
   `address.rs`. An address less another is a size, and two can't be added. A
   file offset stays a number: with addresses a type of their own, nothing
   mistakes one for the other);
4. the type merge's: an object's own index, the merged index, and the
   winner's number (**done 2026-12-14**: `SourceIndex`, `MergedIndex`, and
   `WinnerId`, in the PDB writer's `merge/index.rs`). This was the easiest
   place to mix two up;
5. PDB streams, modules, and blocks (**done 2026-12-14**: modules only, as
   `ModuleId`, in the PDB writer's `dbi.rs`. Streams and blocks stay numbers:
   only the container's four files in `msf/` have them, each of whose
   functions takes one or the other);
6. the relink's `Id`, one `u128` with six meanings (**done 2026-12-14**:
   `ContributionId`, `ObjectKey`, `MemberId`, `LinkId`, `NameHash`, and
   `ContentHash`, in `identity.rs`).

"None" (`u32::MAX`, sometimes 0, once `u32::MAX - 1`) becomes part of the
type, still in four bytes. The sizes of `Global`, `Symbol`, and `Chunk` are
asserted.

### A6. Platform constants and structures

**Done (2026-12-14):** the headers, the import and
delay-load descriptors and the debug directory are written from the format
crates' structures (`write/headers.rs`), and what reads or patches a finished
image's headers finds every field through `image_headers.rs`. `link_exe.rs` has
link.exe's version, its tools' `@comp.id`s, and the CPU a compiler record names.
Symbol and leaf kinds, section and file characteristics, directory numbers,
debug entry types, guard flags, the load configuration's fields, `@feat.00`'s
bits, and the first type index are the format crates' constants. `pdb-write`
writes the PDB's headers from the structures `turbonop-pdb` reads them with. The
linker's own code (A13) has each instruction beside its bytes, and a test that
our disassembler reads them so.

As the plan says, one home for each family. What the audit adds:

- The PE headers are written by position in `write::headers` although
  `turbonop-pe-image` has the structures. The PDB's headers, likewise, in
  `pdb-write` and `turbonop-pdb`.
- Most frequent: the first type index (0x1000, about 40 times in the merge),
  symbol and leaf kinds, 0x3C (18 times), section characteristics, data
  directory numbers, debug directory types.
- link.exe's version and product numbers are in four files: one place.

Machine code written as raw words (the delay-load thunks) is platform code,
not a constant: each word gets its instruction beside it, checked against
our own assembler in a test.

### A7. One option table

**Done (2026-12-14):** `options.rs` has the table: each option's name, which
values it takes, and where it may be given. A parsed word holds the option, not
its name, so every use is checked by the compiler, and what each option does is
one exhaustive match in `config`. `/EXPORTARM64NATIVE` does both need and refuse
a value, in link.exe too. Directives not followed yet are now warned of, where
they were dropped in silence.

Nine lists and a match of 790 lines describe the same options, and they
disagree in places (`/EXPORTARM64NATIVE` both needs and refuses a value).
Proposed: one table from an option's name to an enum, its value rule, and
where it is allowed, then one exhaustive match. The speed doesn't matter
here: directives cost 0.1 s of CPU in all of chrome.dll's link.

### A8. Options as given, apart from settings in force

**Done (2026-12-14):** `Resolved` has the configuration as `Settled`, which
can be read but not changed, so that the compiler refuses what led to those
two bugs. Nothing changes it after resolution: a directive's base file is read
as resolution ends, and an option another leaves without effect is
answered for by the functions for the settings in force
(`Config::ts_aware`, `large_addresses`, `incremental_layout`), not taken back.
What the `.def` file says, what the link finds out, and messages kept for later
are structures of their own (`DefFile`, `Found`, `Unsaid`). Options aren't a
type apart from settings: link.exe's directives change them while the
inputs are read, and each rule about which counts needs both.

`Config` is four things: what was asked for, what applies after defaults and
directives, what `.def` files and directives added, and some of the link's
own state. It is changed in nine places, two of them after resolution has
started, and two of the bugs fixed came from that. Proposed: `Options`
(never changed), `Settings` (made once, then fixed), and the rest moved to
the stage that owns it.

### A9. Take `relink` apart

**Done (2026-12-14):** `patch::relink` is a page, and `patch/` has a module for
each step: what the last link left (`last_link`), what changed (`changes`,
`objects`, `reshaped`, `walk`, `removal`), where it goes (`place`), every byte to
write (`plan`, with `base_relocations`, `counts`, and `function_table`), and the
state after (`save`). Only `ImageWriter` writes, and only `LastImage::begin`, which
the plan's end comes before, makes one. `Declined` and `Failed` are types.
Compared with the linker before it over 216 relinks of 18 kinds of edit: the same
images, messages, and exit codes. Doing it found three faults, all fixed:
removing uninitialized data could write zeros over the next sections, or declined
for nothing, and a patch's PDB had its publics in a random order.

As it was:

2,491 lines in one function, with a closure of 370 lines that changes three
of its variables. It already has the right phases, marked by timing calls:

1. read what the last link left;
2. see what changed;
3. decide whether it can be patched, with a typed reason if not;
4. plan every byte to write;
5. write;
6. save the state.

Each becomes a function over a struct. Steps 1 to 4 write nothing, and the
types enforce it, so a declined patch can't leave a half-written image.
"Declined" and "failed" become different types. The placement rules are
shared with the pinned relink (A4).

### A10. Take the driver apart

**Done (2026-12-14):** `link::link_reporting_all` is a page: the stages in
order, each ending the link with `?`. `link/start.rs`, `checks.rs`,
`layout_inputs.rs`, `make.rs` (the schedule, `Making::all`, with the same overlap
as before), `pdb_file.rs`, and `finish.rs` have them. What is said of the
layout is said as soon as there is one, so that a link it ends doesn't make
the image and the PDB first.

`link_reporting_all` (1,477 lines) becomes a list of stages. Its middle, the
schedule that makes the image, the PDB, the map, and the state at once, is
on the critical path: it keeps exactly today's overlap, written as named
tasks. The patch checker is out already. Checks whose answer is known after
layout are made then, not after the image is written; the order of messages
stays link.exe's.

### A11. The other long functions

Coldest first. 32 functions are over 200 lines, 12 over 500.

| Function | Lines | Heat | Its parts |
|---|---|---|---|
| `map::map_body` (**done 2026-12-14**: `write/map/`) | 795 | warm | groups, publics, statics, exports |
| `ltcg::lists` (**done 2026-12-14**: `ltcg/lists.rs`) | 428 | cold | roots, marking, imports, dead |
| `resolve::resolve_with` (**done 2026-12-14**, all 987 lines: `Linker::run` is a page of its steps) | 987 | cold | entry, exports, local imports, unresolved, summaries |
| `pdb::build_patch` (**done 2026-12-14**: `patch/pdb/`) | 820 | warm | with A4's contributions |
| `pdb::types_of` (**done 2026-12-14**: `pdb/types/`) | 604 | warm | headers, servers, sources |
| `layout::layout` (**done 2026-12-14**: a page of its steps, each in its module) | 1,888 | hot only in its first third | marking, chunks, import tables, delay loading, sections, addresses |
| `Image::chunk` (**done 2026-12-14**: `write/{input,thunks,import_tables,linker_data}.rs`) | 569 | hot | relocations, code, tables |
| `config::apply` (**done 2026-12-14**: `config/apply/`, `config/conflicts.rs`) | 990 | cold | an arm an option, values, conflicts |
| `icf::fold` (**done 2026-12-14**: `icf/`) | 646 | hot | scan, hash, sort, refine, leaders |
| `pdb::build` (**done 2026-12-14**: its steps, 450 lines, the rest in `pdb/`) | 1,383 | hot | its numbered steps |
| `merge::finish_with`, `number` (**done 2026-12-14**: each a page of its steps, the rest in `merge/`) | 522, 460 | hot | reach, renumber, emit |
| `merge::plan`, `Object::parse`, `Image::fixups` (**done 2026-12-14**: `merge/plan.rs`, `object/parse.rs`, `write/fixups.rs`) | 260, 277, 254 | cold, hot, cold | rules; sections and symbols; each kind of thing |

**Done (2026-12-14).** Thirteen functions are still over 200 lines. Each has
one subject, read from top to bottom: the options' (a line an option),
`pdb::build`'s steps, the search, the marking, a module's stream.

### A12. Split the large files

**Done (2026-12-14):** no file of the linker or the PDB writer is over 1,600
lines. Split: `patch`, `link`, `incremental`, `config`, `resolve`,
`write`, `layout`, `pdb`, `pdb-write/merge`, and `pdb-write/msf` (one superblock,
directory and free block map for its three writers).

Nine files are over 2,000 lines. Each does hold several subjects, so each is
worth splitting; none is split only for its length.

| File | Lines | Parts |
|---|---|---|
| `incremental` | 5,620 | identities, state, plan, known hashes, globals, symbols, references, type servers, GSI |
| `pdb` | 5,422 | type sources, module streams, the linker's own modules, publics, contributions, GSI, full build, patch |
| `patch` | 4,316 | headers, imports, relocations, removal, placing, the stages of A9 |
| `resolve` | 4,174 | symbols, libraries, the search, entry point, unresolved symbols |
| `layout` | 3,941 | live, chunks, import tables, delay loading, sections, addresses, ARM64 thunks, incremental room |
| `write` | 3,743 | relocating, where things are, chunks, headers, fixups, debug patches |
| `pdb-write/merge` | 2,964 | records, hashing, numbering, reach, emit, definitions |
| `config` | 2,877 | options (A7), settings (A8) |
| `link` | 2,029 | falls below by A10 |

`msf` (1,623 lines) also deserves it: it has three writers with three copies
of the superblock, free-block map, and directory code. `moved` isn't the
linker's. `object`, `inputs`, `merge`, `global_names`, `ilk`, `repro`,
`args`, and `fixed_tie_sort` are good as they are.

### A13. One table of facts for each machine

**Done (2026-12-14).** `own_code.rs` has each machine's own code (an import's
thunk, a delay-loaded import's, and the tail merge) as bytes and references,
with how it unwinds. The layout takes its sizes and alignment from there, the
writer its bytes, `/DEBUGTYPE:FIXUP` its references, and the base relocations
and page crossers its addresses, where each had its own numbers. The
relocation types of addresses are methods of `turbonop_coff`'s `Types`, and
the other facts methods of `Machine`. The tests of a machine that are left are
rules of link.exe's for that machine, each in one place.

Tests for x64, x86, and ARM64 run all through `layout`, `write`, and `pdb`.
A constant table for each machine would hold the pointer's size, the thunk
and its size, relocation kinds, branch reach, and the CodeView CPU. New
machines then have one place to fill in.

### A14. The back end's interface

**Done (2026-12-14).** `turbonop-c2` has the interfaces as tables, a line a method; the
generated object is plain data, written as COFF by code that needs no back
end; errors are a type of their own; and the linker forbids `unsafe` code.

`c2` calls about 60 methods by bare slot number, each with its own function
type and `unsafe` block. A wrong number is undefined behaviour, and nothing
would say so. Each interface becomes a structure of function pointers with
one safe wrapper per method, used by the linker and by `ltcg-probe`, in a
crate of its own. Then the rest of the linker can forbid `unsafe` code.
Nothing of the back end is ever released. Measured, with one run each: giving
back the generated code's objects once they are read makes llvm-min-tblgen's
peak commit 815 MiB, not 841, and llvm-nm's 2,001, not 2,121, with about 2%
more CPU time and the same images. So they stay as they are: 3 to 6% of the
commit isn't worth more calls into code that isn't ours.

## B. Tests, tools, and documents

In this order, before the structure moves:

| | What | Why |
|---|---|---|
| B1 | **Done (2026-12-14).** **Compare with link.exe, automatically.** Small committed inputs through both linkers, in CI on Windows; `turbonop-lib` already does this with `lib.exe` | The largest gap. It would have caught most of what was found by hand |
| B2 | **Fuzz targets:** an object into a link, a library, directives, `.def`, `.res`, and `.ilk` | Every panic on damaged input found this week would have been found by one. `.ilk` matters most: it is trusted to patch an image |
| B3 | **Done (2026-12-14).** **Split `rules.rs`** (13,077 lines, 174 tests) by subject, with one shared module of object, library, PE, and PDB helpers | Three sets of builders today. Two helpers are started by exact test name, and must be renamed with care: a wrong name runs 0 tests and passes |
| B4 | **Done (2026-12-14).** **Test runners fail on any message the test didn't name** | They drop what the command line's parser says. A misspelt option passes, and the test checks the default |
| B5 | **Done (2026-12-14).** **The gates cover more:** a `/GL` DLL with exports and `/DEBUG`, a driver's `PAGE` sections, a Rust program, a relink that can't patch; outputs that must exist are named | None of these is covered, and bugs were found in the first two |
| B6 | **Done but for the design and history apart in `incremental.md` and `speed.md` (2026-12-14).** **Documents by reader:** what it is and how to use it; link.exe's rules by subject, each naming its test; the relink design; the back end; speed; and plans apart | `turbonop-link.md` is 1,538 lines and contradicts itself. `incremental.md` and `speed.md` are half logbook |
| B7 | **Done (2026-12-14).** **CI:** superseded runs cancelled; the Rust version pinned; a release workflow for the linker | A new compiler release can turn main red by itself |
| B8 | **Comments moved (2026-12-14); history still to move.** **Comments:** about 25 documentation comments sit on the wrong item; measurements and history move to the documents | Cheap, and they mislead |

Also: each message code keeps a test that names it. Eight of 99 had none;
they have one now.

## C. Speed

Possible gains seen on the way. Each is tried alone, measured, and dropped
if it doesn't show.

| | What | Where |
|---|---|---|
| C1 | **Done: once, then `.reloc`'s section alone; the PDB's name is known when the image is laid out.** The addresses are assigned three to five times in a link, each time for the whole image | `layout` |
| C2 | **Done: hashed once, kept for the state.** A pinned relink hashes every object's types twice, and the second is used only for a message | `incremental` |
| C3 | **Done: hashed in place.** `/Brepro` copies the whole image (473 MB for chrome.dll) to blank a few fields before hashing | `write` |
| C4 | **Done: the linker's own chunks looked for on every core.** The index of where things are is built three times, on one thread | `write` |
| C5 | **Done: the directory and the data each written alone.** Resources are built twice, and once more for each piece written | `write` |
| C6 | **Done: beside the map and the image, on every core.** One search runs alone after the PDB is done (the unordered function table) | `write` |
| C7 | **Done: the searches are lookups. (The image was mapped already, and only the import tables' pages read).** Reading the whole image to find its imports in a relink; several searches that grow with the square of the objects | `patch` |
| C8 | **Done: each chunk's key found once.** `/ORDER`'s sort repeats a lookup for every comparison | `layout` |
| C9 | **Done.** `/TURBONOP:threads` doesn't limit the output's writers | `output` |

**Open:** the bug fixes since #366 made the symbol stage slower on
chrome.dll, by about 0.1 s of 13.8 s. Later work won that back in total, but
the cause isn't found. It will be before restructuring starts.

## Bugs

Over a hundred suspected bugs were examined. Those confirmed were fixed in
#366, #368 to #375, #378, and the pull request after it, each with a test, and compared with link.exe
wherever it could settle the matter. The worst were wrong images with no
message: overflowing 32-bit addresses, the wrong one of two COMDATs, and
relinks that kept old code or lost types.

### Known and not fixed

Differences from link.exe, all rare:

| | What |
|---|---|
| B32 | A 32-bit address in an x64 object's debug information isn't refused |
| B33 | A whole import library with no import used: link.exe sometimes keeps its empty directory |
| B37 | Unsupported machines get a message without a number |
| B40, B41 | Messages of a link that fails on exports come in another order |
| B57 | A weak external that says "don't search libraries" is more lenient here |
| B68 | A symbol naming a type its object doesn't have is fatal in link.exe, "no type" here |

Robustness, to be done with A1 (Q6):

- A PDB stream (the types', say) over 4 GB is LNK1000, a panic caught, where it
  should be an error of its own.
- An output under 8 MB is written over the old file, its first page last. A
  link killed at that moment leaves a file that is plainly no image or
  library, not the old one. Keeping the old one was tried: the rename costs
  0.4 ms, 1% of a small program's link.
- The relink state has no checksum over its regions. The cost must be
  measured first.
- ARM64 branch islands give up after eight rounds. The branch still out of
  reach is then refused, but the message doesn't say why.

## Not worth doing

So that nobody tries them again:

- **More crates** for resolve, layout, writing, and the PDB. They share
  tables in hot loops, and a crate boundary costs inlining.
- **Checked arithmetic everywhere.** Overflow is checked at the few places
  where input sizes enter.
- **Merging the full link and the patch into one path.** Only their rules
  should be shared: the patch is fast because it doesn't do the rest.
- **A faster option parser.** See A7.

## The proposed order

1. The open slowdown found, then B1 to B5: the net under everything else.
2. A1 to A3, then A6 and A7: cold, and everything later is easier for it.
3. A4's hot helpers and A5: each step measured.
4. A8 to A10, then A11 from the coldest down, each file split (A12) as its
   functions come apart.
5. A13, A14, C, and B6 to B8 between the others, whenever the ThreadRipper
   is measuring something else.

After each group, the linker is measured against the pinned baseline, as the
plan says.
