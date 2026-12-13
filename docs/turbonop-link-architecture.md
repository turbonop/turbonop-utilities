# turbonop-link: architecture plan

How we audit the linker, improve its structure, and fill the gaps in its
tests, without making it slower. This is a plan for finding the work and
doing it safely. The work itself is listed by the audit (phase 1), and
nothing below "First impressions" is a finding yet.

## The rules

1. **No performance regression.** Wall time, CPU time, and peak commit,
   on full links and on relinks. "The performance gate" says how that is
   decided.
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
  98 tests of `rules.rs` (one file of 8,960 lines). lld's tests, the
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

Delivers two commands, `identity` and `performance`, that take two linkers
and say pass or fail. The scripts come into the repository
(`tools/turbonop-link/`), with machine paths taken out and put in a local
file. Inputs, outputs, and traces stay on our machines.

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
`/Brepro` inputs. The outputs must be the same bytes. Today's chrome.dll
comparison leaves two module symbols and one image byte to explain away,
because the linker's own path and the PDB's age differ. The gate fixes
both, so that the expected difference is nothing.

Relinks are compared as sequences: the same edits, from the same first
link. Each linker also runs at 1, 3, and all threads, since output mustn't
depend on the thread count.

### The performance gate

Paired, interleaved runs of the two linkers, as in the Chromium work. On
chrome.dll, 12 pairs gave standard errors of about:

| | Mean | Standard error | Smallest change we can see (2 errors) |
|---|---|---|---|
| Wall | 13.7 s | 0.09 s | 1.3% |
| User CPU | 126 s | 0.45 s | 0.7% |
| Kernel CPU | 40 s | 1.5 s | 7.5% |
| Peak commit | 8,440 MiB | 25 MiB | 0.6% |

- **Fail:** any of these worse by more than two standard errors, in two
  separate runs. (One run isn't enough: with four measures, chance alone
  fails about one harmless change in eleven.)
- **Unclear:** worse by one to two. Run twice as many pairs, then decide.
- **Pass:** otherwise.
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

A coverage run over the unit tests, `rules.rs`, lld's tests, and the
equivalence fuzzer, each separately and together. It needs
`cargo-llvm-cov`, which isn't installed here. Coverage says what is never
run. It isn't a target to reach.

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
3. What stays and where: `layout`, `icf`, `merge`, `guard`, `exports`, `msqsort`.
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
| Functions | Those too long to hold in mind; the stages hidden inside them |
| State | What is changed after it should be settled; global state; which fields each stage really reads |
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
- **Named indices** for files, sections, chunks, and globals. They are the
  same size as the numbers they replace, so they should cost nothing. That
  is measured, not assumed.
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
- A progress table in this document, kept current.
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

## Decisions for you

1. **How strict is the gate?** I recommend the two-error rule above with
   the pinned baseline. The alternative is a small allowance, such as 1%
   in all, for changes that make the code much clearer.
2. **May the `.ilk` format change freely?** I recommend yes: an old file
   causes one full link, and there are no users yet.
3. **Is the linker crate's interface ours alone?** I recommend yes, with
   only the command line and the output files promised. That lets us
   rename and hide things freely.
4. **May the gates have the ThreadRipper to themselves** while they run?
   Other work on it would make the measurements useless.
