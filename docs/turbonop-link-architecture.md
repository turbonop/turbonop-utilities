# turbonop-link: architecture plan

How we audit the linker, improve its structure, and fill the gaps in its
tests, without making it slower. This is a plan for finding the work and
doing it safely. The work itself is listed by the audit (phase 1), and
nothing below "First impressions" is a finding yet.

**Status:** approved 2026-12-13. The audit is done, and its findings
([turbonop-link-architecture-findings.md](turbonop-link-architecture-findings.md))
await review; see "Progress".

## The rules

1. **No measurable performance regression**, in any one step or in the
   whole series. Wall time, CPU time, and peak commit, on full links and
   on relinks. Twenty steps can each be too small to measure and still add
   up, so the series is measured too. "The performance gate" says how.
2. **No change in output from a restructuring.** The linker before and
   after writes the same bytes: image, PDB, map, import library, and
   messages.
3. **One kind of change per pull request.** It moves code, or it changes
   structure, or it changes behaviour. A bug found on the way gets its own
   pull request with its own test.
4. **The safety net comes first.** No restructuring starts before the
   gates of phase 0 run with one command.
5. **A cleanup that costs speed isn't merged.** It is reworked or dropped,
   and the audit's register says why, so that nobody tries it again.

## Scope

| | Code | Lines (tests included) |
|---|---|---|
| In | `crates/link/linker` | 52,800 |
| In | `crates/symbols/pdb-write` | 12,900 |
| In | `apps/turbonop-link` | 400 |
| Only as the linker uses them | `turbonop-par`, `-hash`, `-mmap`, `-archive`, `-coff-object`, `-codeview` | |
| Out | `fold`, `verify`, and `ltcg-probe`, except where they repeat the linker's code | |

`crates/analysis/raise` also uses `pdb-write`, and is being worked on. A
change to `pdb-write`'s interface updates it in the same pull request.

## First impressions

Measured on main at 34f59230. They show where the audit should look
hardest, not what it will conclude.

- **The modules are one knot.** 20 of the linker's 28 modules depend on
  each other in a cycle. Some of the knots are only an item in the wrong
  place: `config` needs `resolve` for `LinkError`, `resolve` needs `link`
  for `output_path`, `config` needs `incremental` for `stable_id`.
- **A few functions are very large.** 12 are over 500 lines, of 1,189 in
  the linker and `pdb-write`. The largest:

  | Function | Lines |
  |---|---|
  | `patch::relink` | 2,410 |
  | `layout::layout` | 1,889 |
  | `link::link_reporting_all` | 1,444 |
  | `pdb::build` | 1,281 |
  | `resolve::resolve_with` | 956 |
  | `pdb::build_patch` | 881 |

- **So are several files.** Eight are over 2,000 lines, even without their
  tests:

  | File | Lines | Of which tests |
  |---|---|---|
  | `incremental.rs` | 5,475 | 900 |
  | `pdb.rs` | 4,811 | 30 |
  | `patch.rs` | 4,153 | |
  | `layout.rs` | 3,934 | |
  | `resolve.rs` | 3,796 | |
  | `write.rs` | 3,421 | 200 |
  | `pdb-write/merge.rs` | 2,952 | |
  | `config.rs` | 2,789 | |

- **The big types are open.** `Config` has 124 fields, all but one public,
  and some passes change it as they go. `Layout` has 45, all public.
  `Linker` has 42.
- **Indices are bare numbers.** Files, sections, chunks, globals, and DLLs
  are all `u32`. `(u32, u32)` appears 89 times, meaning different things.
- **Two error models.** Full links report a `LinkError` with a code. Much
  of the rest returns `Result<_, String>` (73 places, 22 of them in
  `patch`).
- **Full links and patches overlap.** `pdb::build` and `pdb::build_patch`,
  and `layout` and `patch`, may each state the same link.exe rule twice.
- **The strongest tests aren't automated.** CI runs the unit tests and the
  98 tests of `rules.rs` (one file of 8,960 lines; split by subject since). lld's tests, the
  equivalence fuzzer, the comparison with link.exe, and every performance
  measurement are run by hand, some from scripts that exist only on the
  ThreadRipper.
- **The linker has no fuzz target.** The fuzzer covers the readers, but
  nothing feeds damaged objects, libraries, or `.ilk` files to the linker.
- **Some diagnostics look untested.** Of 72 message codes found by a text
  search, 16 appear in no test.
- **The documents are behind.** `turbonop-link.md`'s status is from
  2026-11-27, and it still calls itself a plan.

## Phase 0: the safety net

Delivers two gates, `identity` and `performance`
(`tools/turbonop-link/gate.py`), that take two linkers and say pass or
fail. Machine paths are in a workload file that stays on its machine, as do
the inputs, outputs, and traces.

### The workloads

| Workload | What it guards |
|---|---|
| chrome.dll, `/DEBUG` | the largest link: memory, page faults, type merging |
| clang, `/Z7`, `/DEBUG` | full link with types in the objects |
| clang, `/Zi`, `/DEBUG` | compile PDBs (type servers) |
| clang, no `/DEBUG`, `/OPT:REF,ICF` | resolve, layout, and writing alone |
| clang, one object changed | the patch relink |
| clang, incremental relink that can't patch | the state-based path |
| this repository's own programs | Rust's inputs |
| a C program of one object | start-up cost |
| small ARM64, x86, `/GL`, and DLL links | identity only |

### The identity gate

Both linkers link every workload to the same output path, with the same
`/Brepro` inputs. The outputs must be the same bytes, and what they say the
same text. The chrome.dll comparison until now left two module symbols and
one image byte to explain away, because the linker's own path and the PDB's
age differed. The gate runs each linker from the same path, into an empty
directory, so that the expected difference is nothing.

Relinks are compared as sequences: the same edits, from the same first
link. The linker after the change also runs at 1 and 3 threads, since
output mustn't depend on the thread count.

### The performance gate

Paired, interleaved runs of the two linkers, as in the Chromium work. On
chrome.dll, 12 pairs gave standard errors of about:

| | Mean | Standard error | Smallest change we can see (2 errors) |
|---|---|---|---|
| Wall | 13.7 s | 0.09 s | 1.3% |
| User CPU | 126 s | 0.45 s | 0.7% |
| Kernel CPU | 40 s | 1.5 s | 7.5% |
| Peak commit | 8,440 MiB | 25 MiB | 0.6% |

- **Pass:** none of these worse by more than one standard error.
- **Otherwise** the measures in doubt are run again, with twice as many
  pairs, and those still in doubt once more, with four times as many. Both
  times the pairs of all runs so far are judged together, with a limit of
  two and a half standard errors.
  (With seven workloads of four measures, one or two runs fail too many
  harmless changes: the linker against itself failed once that way. With
  three, chance fails one measure in about 800. A regression of three
  errors in the first run is caught 97% of the time, one of two errors
  75%, one of one error 17%; smaller ones are for the pinned baseline,
  below. Judging each run on its own let a steady 0.6% of wall time pass:
  2.1, 2.0 and 1.2 errors, which are 2.8 together.)
- The two linkers change directories halfway through each run, so that
  neither keeps the better place on the disk.
- **The slow leak:** thirty pull requests that each cost 0.3% all pass, and
  add up to 9%. So main is also measured against one **pinned baseline**,
  the linker as it is when this work starts, after every few merges and at
  the end of each phase. If that comparison fails, restructuring stops
  until the loss is found.
- **Which changes are measured:** all that touch code a full link or a
  relink runs. That includes pure moves. Release builds have no
  link-time optimization, so moving a function to another module or crate
  can change what is inlined. Changes to tests, documents, and messages
  aren't measured.

### The coverage report

A coverage run over the unit tests, the integration tests, lld's tests, and the
equivalence fuzzer, each separately and together
(`tools/turbonop-link/coverage.py`, which runs `cargo test`'s). Coverage
says what is never run. It isn't a target to reach.

On 2026-12-14 the tests ran 81% of the linker's lines, and with the tests
the report led to, 86% (`relinked_programs.rs`, programs edited and relinked, and the
map's). What's left is mostly `/GL`'s (`c2.rs`, `ltcg.rs`: 1,246 of 4,712
lines missed), which needs Microsoft's back end and which the gates run,
then `patch.rs` (74% run). lld's tests and the fuzzer aren't counted yet.

### A map of the hot code

From fresh profiles of the workloads: each function's share of the time.
Every finding of the audit is marked hot, warm, or cold from it. Cold code
can be shaped for clarity alone. Hot code is changed only with a
measurement.

## Phase 1: the audit

Reading only; no code changes. Every module is read in full, against
`docs/architecture-review.md`'s checklist and the questions below.

### The order

Grouped so that code which shares rules is read together:

1. The command line and the driver: `args`, `config`, `link`, `repro`, the app.
2. Inputs and symbols: `object`, `inputs`, `resolve`, `global_names`, `warm`.
3. What stays and where: `layout`, `icf`, `merge`, `guard`, `exports`, `fixed_tie_sort`.
4. What is written: `write`, `output`, `implib`, `exp`, `map`, `rich`,
   `resources`, `manifest`.
5. The PDB: `pdb` and all of `pdb-write`.
6. Relinks: `incremental`, `ilk`, `patch`, read beside groups 3 to 5.
7. Link-time code generation: `ltcg`, `c2`.
8. Across all of it: dependencies, tests, documents, continuous integration.

### The questions

| Lens | What we look for |
|---|---|
| Structure | Cycles between modules; items in the wrong module; what each stage needs and makes; which modules should be crates |
| Files | Those that hold several subjects, above all past about 2,000 lines (see "Large files") |
| Functions | Those too long to hold in mind; the stages hidden inside them |
| State | What is changed after it should be settled; global state; which fields each stage really reads |
| Magic numbers | Platform values written as literals, or defined again where they're used (see "Platform definitions") |
| Types | Bare numbers and tuples that should be named types; states that can't happen but can be written |
| Repetition | One link.exe rule stated in two places, above all in full links and relinks; code `fold`, `verify`, or the format crates already have |
| Cruft | Unused code, options, and public items; abandoned experiments; workarounds whose reason is gone |
| Names | The naming principles: full words, few terms, one meaning each |
| Comments | Those that tell history, not what the code does; measurements that belong in the speed document; rules of link.exe with no test named |
| Errors | One model; every message's code, text, and order as link.exe's; a reason a relink was declined as a type, not text |
| Robustness | Panics, overflows, and huge allocations on damaged input; what a killed link leaves behind; `unsafe` in `c2` |
| Parallelism | Order that depends on threads; phases that leave cores idle; pools and limits set for the whole process |
| Tests | Rules with no test; tests that can't fail; what only a manual run would catch |

### What it delivers

A **register** of findings beside this document. Each has:

- where it is, and the evidence;
- what should change, and what that makes better;
- hot, warm, or cold; its risk; its size;
- what it depends on;
- how it will be checked.

Findings are ranked by value against risk. Where there is a real design
choice, the register gives the options and recommends one. Suspected bugs
are listed apart. After each group, a second reader who hasn't seen the
findings reads the same code, and the two lists are compared.

**Then we stop, and you review the register.** It decides what phases 2
to 4 contain, and what we leave alone.

## Phase 2: tests and easy cleanup

Before the structure moves, because the new tests guard the moves.

- **`rules.rs` split** by subject into the crate's one test binary, with
  its object builder a shared module.
- **Gaps filled** from the coverage report and the register: each link.exe
  rule with a test named for it, each message code at least once.
- **A differential test against link.exe**: the same small inputs through
  both linkers, images compared byte for byte, wherever link.exe is
  installed. A toolset version other than 14.52 is reported, not failed.
- **Fuzz targets** for the linker: damaged objects, libraries, and `.ilk`
  files. Any of them may give an error, never a panic or a hang. The
  fuzzing runs on the ThreadRipper at idle priority.
- **Failure tests**: a full disk, a locked output, a link killed part way.
  The next link must be right.
- **The manual suites scheduled**: lld's tests, the equivalence fuzzer, and
  the performance gate, with their results in one place.
- **Dead code removed**, and files split by moving code alone.

## Phase 3: the architecture

The register decides this. The direction I expect it to confirm:

- **Stages with typed results.** The driver becomes a short list: options,
  inputs, resolved symbols, what is live, layout, image, PDB. Each stage
  takes the results before it, and nobody changes them afterwards.
- **Dependencies one way.** Errors, identities, and shared types at the
  bottom; stages in order above them; the driver on top. The cycle of 20
  modules goes first, since every later step is easier without it.
- **What was asked for, apart from what applies.** The command line as
  given is one type. The settings in force, after defaults, `.def` files,
  and directives, are another that doesn't change.
- **Strongly typed indices**, everywhere an index is a bare number today:
  files, sections, chunks, globals, DLLs, and the PDB's. See "Typed
  indices".
- **One statement of each rule**, used by full links and relinks alike.
  This is the largest correctness gain: today, a rule fixed in one could be
  missed in the other.
- **`relink` taken apart**: decide what changed, decide whether it can be
  patched (with a typed reason if not), plan the patch, then write. It
  keeps today's promise that a declined patch has written nothing, and the
  types enforce it.
- **Crates split only where it pays**, in build time or in a boundary worth
  enforcing. The relink engine and the c2 interface are the candidates.

Order: untangle the modules, then types, then take the large functions
apart one at a time, coldest first. The hot ones (`pdb::build`, type
merging, `resolve_with`) come last, when the gates have been proven on
easier changes.

### Large files

Past about 2,000 lines a file is hard to work on. That is a reason to look
for a split, not a limit to meet: a file is split only into parts that
each have a subject of their own and a small interface to the rest. One
that is long because its subject is stays whole, and the register says so.

- The audit proposes the parts of each large file. `incremental.rs` looks
  like the clearest: what identifies a section or an object, the link's
  saved state, and then one saved table after another (symbols,
  references, hashes, the PDB's globals).
- A file whose size is mostly one function (`layout`, `patch`) is split
  after the function is taken apart, not before.
- Long tests move to a sibling file, as the checklist says.
- A split moves code and changes nothing else. It is still measured,
  because the compiler divides a crate's code for optimization by module.

### Typed indices

Decided: every kind of index gets its own type, so that a chunk's number
can't be used as a file's. The condition is no cost at run time.

- Each is a `#[repr(transparent)]` struct around the integer it replaces.
  A compile-time assertion checks its size, and the size of the structs
  that hold many of them.
- The "none" values written as `u32::MAX` today become part of the type,
  still in 4 bytes. (A plain `Option<u32>` would take 8.)
- Tables are indexed by the type that belongs to them, not by `usize`
  casts at each use.
- Pairs such as (file, section) and (chunk, offset) become structs with
  named fields.
- Each is brought in by its own pull request, and measured.

### Platform definitions

Today values from the platform's headers are often literals with their
names in a comment (`v.push(2); // IMAGE_DEBUG_TYPE_CODEVIEW`), or are
defined again in the crate that uses them (`IMAGE_SCN_LNK_COMDAT` five
times, `LF_PROCEDURE` four). The right homes mostly exist, and the linker
doesn't use them.

Each family has one crate, with its constants in one file
(`definitions.rs`) and its on-disk structures in another (`raw.rs`):

| Family | Crate | Today |
|---|---|---|
| COFF, shared by objects and images: machines, characteristics, relocations, symbols | `turbonop-coff` | both files exist |
| PE images: directories, debug types, DLL characteristics, guard flags, load configuration | `turbonop-pe-image` | both files exist |
| CodeView: symbol, type, and subsection kinds | `turbonop-codeview` | spread over five files, some twice |
| The PDB's own streams and headers | `turbonop-pdb` | to be found in the audit |
| The c2 interface | `linker::c2` | its only user |

- A literal becomes a constant wherever the platform names the value.
  Where it doesn't (a measured rule of link.exe's, say), a local constant
  says what it is.
- Offsets into structures (`at + 20`) become fields of the structure.
- A constant defined twice is kept once, in its family's crate, and the
  other users (`fold`, `verify`, `size`, `binary-diff`) are moved to it.
- Where the values are a closed set, a type (`DebugType`) is better than an
  integer constant.
- These changes mustn't change the output or the speed, so the gates apply.

## Phase 4: closing

- A last audit against the same checklist, of what changed.
- The full performance gate against the pinned baseline, on every workload.
- A long equivalence fuzz and lld's tests, compared with phase 0's results.
- Documents: one description of the linker as it is, with the plans and
  history apart from it. The register closed, each finding done or
  declined with its reason.
- The checklist improved by what we learned.

## How the work runs

- One worktree, small pull requests, merged on green CI and both gates.
- At most two agents at once. Only one change at a time is measured: a
  second job on the ThreadRipper would spoil the numbers.
- The progress table at the end of this document is kept current.
- Other sessions' work on `pdb-write` and `raise` is checked for before an
  interface changes.

The slow part is measuring, not writing. The numbers below are guesses
until phase 0 has run once:

| Phase | Agent time | Waits on |
|---|---|---|
| 0. Safety net | about a day | the ThreadRipper |
| 1. Audit | one to two days | your review at the end |
| 2. Tests and cleanup | two to three days | fuzzing, CI |
| 3. Architecture | set by the register | the performance gate, on most changes |
| 4. Closing | about a day | the long fuzz |

## Decisions

Made by the user on 2026-12-13:

1. **The gate:** no measurable regression, for each step and for the whole
   series against the pinned baseline. No allowance.
2. **Formats:** our own (`.ilk` among them) may change freely. COFF, PE,
   PDB, and the platform's others are fixed.
3. **Interfaces:** every crate's is private for now, and may break.
4. **The ThreadRipper** is for this work alone.
5. **The dependency cycle** is to be fixed.
6. **Platform constants and structures** go in one place for each family.
7. **Typed indices** are wanted, at no run-time cost.
8. **Large files** are split into logical units where there are some, with
   about 2,000 lines as a guide and no hard limit.

## Progress

| Phase | State |
|---|---|
| 0. Safety net | both gates run. Left: the `/Zi`, Rust, and unpatchable-relink workloads; lld's tests and the fuzzer in the coverage report; the map of the hot code |
| 1. Audit | done 2026-12-13; its findings await review |
| 2. Tests and cleanup | |
| 3. Architecture | |
| 4. Closing | |
