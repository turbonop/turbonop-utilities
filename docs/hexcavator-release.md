# Hexcavator's first release: the plan

Agreed on 2026-12-22, after a review of Hexcavator and everything it
depends on. What each step leaves goes to [TODO.md](../TODO.md); an item
leaves this list when it ships.

What the release is for: the features of Google's Bloaty and Microsoft's
SizeBench, on the command line and in the UI, equally good on PE, ELF,
Mach-O, and WebAssembly; Rust programs as well served as C++ ones (both
tools predate Rust); and one coherent program. Nobody depends on
Hexcavator's command line, JSON, or crates yet: they may change until the
release, and nothing is published to crates.io until we decide to.

## Order

1. Correctness: the blockers below, fuzzing with overflow checks, and the
   test of one program in every format.
2. Foundation: the session, the command table, and `turbonop-explore`,
   which bring the new command line, stable JSON, and a fast `serve`.
3. Parity: SizeBench's gaps, Rust, stripped images, DWARF on every core.
4. UI: links, diffs, search, accessibility, the Marketplace's material.
5. The remaining crate splits, each when its commands are touched.
6. After all of that: .NET, Java, DEX, and bitcode in every command and
   page (their readers are done: TODO.md, *Managed and other non-native
   binaries*).

## 1. Blockers

- [x] ELF size attribution: unwind entries and relocations charged to one
  function (2.08 MiB to one of 6.5 KB).
- [x] Rust enums' layouts from DWARF (variant parts): `Option<String>`
  "24 wasted".
- [x] `recommend` at scale: over 40 s on clang.exe.
- [x] The MCP server notices a rebuilt binary, and never blocks a linker.
- [x] Help: `<command> --help`, `help <command>`, a suggestion for a
  mistyped command.
- [x] The extension: Query Symbols reachable, dead settings removed, a
  missing program reported, styles the page's CSP allows, a
  machine-scoped `hexcavator.path`, copied command lines safe to paste.
- [x] A findings diff's totals follow `-com`, as its items do.
- [x] Fuzzing with overflow checks (release builds have none), and targets
  for the ten commands without one and `serve`'s and `mcp`'s requests.
- [x] One program built in all four formats, every command on each,
  compared; and symbols' sizes against Bloaty's on real programs, not
  only small fixtures.

## 2. Foundation

### Crates

The app was 28,800 lines. It keeps the command table, the parsing of
arguments, the rendering of text, and the two servers. The rest moves by
subject, not into one large core crate, which would only move the lump.

| Crate | Where | What |
| --- | --- | --- |
| `turbonop-hardening` | `crates/analysis` | `security`, and the audit of compilers' options (done) |
| `turbonop-metadata` | `crates/analysis` | what `info` says of a file, and `resources` (done) |
| `turbonop-advice` | `crates/analysis` | findings, recommendations, budgets, inlining's cost (done) |
| `turbonop-program-model` | `crates/analysis` | sections, groups, compilands, symbols (from `turbonop-size`) (done) |
| `turbonop-listing` | `crates/analysis` | disassembly listings and their comparison (from `turbonop-size`) (done) |
| `turbonop-references` | `crates/analysis` | the cross-reference graph of a program, its fingerprints, exceptions, startup (done) |
| `turbonop-program` | `crates/analysis` (there already) | files opened with their debug information, the session, its caches |
| `turbonop-dump` | `crates/explore` (done) | `dump`, `dwarf`, `pdb`, `ltcg`: 11,300 lines, 39% of the app |
| `turbonop-explore` | `crates/explore` | a typed request and response for each command (so far `about`, `annotations`, `at`, `batch`, `budget`, `data`, `deps`, `disasm`, `export`, `findings`, `futures`, `generics`, `init`, `inlines`, `linkerlog`, `panics`, `part`, `recommend`, `references` (`refs`, `why`, and `diff --functions`), `relocations`, `resources`, `security`, `signature`, `size`, `sourcefiles`, `symbols`, `types`, `vtables`, and `symbol_diff` (`about` with a base)) |

`crates/explore` is a new layer, above the analyses and below the apps, a
peer of `crates/debugger` (`apps/hexcavator/tests/it/layers.rs` enforces
the layers). An analysis answers one question and knows nothing of
commands; what is made of all of them, for a person or a program to ask,
is above them.

### The session, and one answer for each command

`compute(&Session, Request) -> Result<Response, Error>`, once for each
command. The command line, `serve`, and `mcp` call it and render the
response. The session holds what process-wide state does now (symbol
servers, the cache, the universal file's slice), and keeps what is costly
to build: the model, symbols, the reference graph, fingerprints, layouts,
bounded by bytes. A file that changed is read again; none is held open
between requests.

Responses are typed (`Serialize`), with one style of names and a
`schemaVersion`. A request can be cancelled. (`turbonop-explore` has the
session, which is what a question is asked in, and `serve` cancels by it;
the caches are the process's still.)

### The command line

One table of commands makes the parser, the help, shell completions, the
MCP server's schemas, and the editor's list of tools.

| Group | Commands |
| --- | --- |
| Look | `info`, `dump` (with `dwarf`, `pdb`, `ltcg`), `resources`, `signature` |
| Size | `size` (with `inlines`, `sourcefiles`), `findings` (with `recommend`), `budget` |
| Code and data | `symbols` (was `query`), `about`, `disasm`, `data`, `types`, `vtables`, `why`, `refs`, `part`, `export` |
| Compare | `diff`: sizes, symbols, functions, types, findings, bytes |
| Load | `deps`, `init`, `relocations`, `symbolize` |
| Build | `security` (was `checksec`), `linkerlog`, `batch` |
| Serve | `serve`, `mcp` |

The same options everywhere (`--json`, `--csv`, `--limit`, `--sort`,
`--filter`, `--debug`, `--base`); Bloaty's spellings accepted by `size`,
dumpbin's by `dump`. Exit codes: 0, done; 1, the answer is no (a budget
exceeded, two files that differ); 2, a usage error; 3, a failure.

Done, but for the editor's list. The MCP server's tools are the commands,
their schemas from the table; its responses are typed when the session's
are.

## 3. Parity

- **SizeBench**: done are "why can't I find this symbol?" by a typed name
  (`about`), one inlinee's call sites (`inlines --of`), findings that link to
  what they name, a library's and an object's own pages (`part`), Excel
  (`--xlsx`, `export`), SQLite (`export`: SQL text, which needs no writer of
  its file format), and links to a page. Left: symbols' addresses as a column
  of the Symbols page; `part` of two builds compared; a page for one
  object's share of one section; links to the pages of tools that ask nothing
  by name.
- **Bloaty**: custom data sources, source filters, and hierarchical
  profiles in the UI; every remaining difference shown to be the more
  accurate number, or removed (the rule below); WebAssembly at least as
  fast.
- **Four formats**: stripped images analyzed by their unwind data, exports,
  and function tables, an ELF image without section headers too, each answer
  saying what isn't known (done); findings' goldens from DWARF, worked out
  from their source (done: `tools/four-formats/waste.h`); libraries named on
  ELF, Mach-O, and WebAssembly; sources described in every format's terms.
  Left of stripped images: `recommend` without debug information folds and
  collects nothing, though the reference graph is there to ask; `data` takes
  no address.
- **Rust**: one spelling of a type and of a symbol in every format (Rust's),
  and either accepted for a name; enums by variant, tag, and niche; trait
  objects' vtables; `cargo hexcavator` (all done; the last to be part of
  the release workflow).

### One analysis for every format

The images (`ImageView`), the debug information (`DebugInfo`), and the
instruction sets are each read through one interface, and most analyses are
written once over them. What still goes by the format, in the order to do
it:

1. **No answer isn't "none"** (done). `DebugInfo` answers `None` where a
   kind of debug information doesn't record what is asked (`groups`,
   `annotations`, `linker_info`, `discarded_functions`, `data_symbols`), and
   `recorded` says what a file's holds at all (a stripped PDB, or DWARF of
   line tables alone, has no types); the commands and pages say which it is.
2. **One comparison engine.** Done: `turbonop-binary-diff` compares what
   every format has once, as closely as it did PE's, and a format adds only
   its own tables; DWARF is compared by what it says, as PDBs are.
3. **`size`'s sources, once.** ELF's, Mach-O's, and WebAssembly's are three
   files (2,850 lines) that each follow bloaty's own reader, and PE's a
   fourth. One set of sources over the common views, each format giving only
   what it alone has. Bloaty's features are the goal, not its readers, nor
   its output byte for byte; but see the rule below.
4. **Fewer questions of format** (done). Facts are asked of the common views
   (`AnyImage::is_constant`, `is_thumb`; `Recorded::overriding`,
   `DebugInfo::program_classes`, `layouts_name_types`); the places outside
   the dumps that still ask which format it is concern a table only that
   format has, or say something of its tools. Left of them: exports nothing
   uses, and exception handling's cost, in WebAssembly.
5. **One program model.** PE with a PDB has a builder of its own
   (`program-model`'s `pe.rs`), as SizeBench has it, and the rest another.
   Last: SizeBench's numbers must stay as they are.

`turbonop-raise` is not part of this: Hexcavator doesn't use it.

**A number that differs from Bloaty's or SizeBench's must be the more
accurate one, and shown to be.** For each kind of difference, old ones
included:

- the bytes in question are looked at, and what they are is settled by
  something other than either tool: the linker's map, the file's own
  tables, or a program built so that the answer is known;
- a test holds the case, and a note says what differs and why ours is
  right;
- every byte of the file is still charged once, and the totals are the
  file's size;
- if ours can't be shown to be better, we give the number they do.

### Dependencies, as Dependency Walker shows them

What [Dependency Walker](https://www.dependencywalker.com/) does, done
thoroughly, for PE, ELF, and Mach-O, and for WebAssembly where it applies.
Its website and documentation may be read; it may not be downloaded, run,
or reverse engineered. After parity with Bloaty and SizeBench.

`deps` (`turbonop-deps`, and the extension's Dependencies page) has the
core: implicit, delay-loaded, and forwarded dependencies, found as each
platform's loader finds them, and imports checked against exports. What's
left:

1. **The search, shown to be the loader's.** Each platform's rules checked
   against its documentation and against what the real loader does with
   programs of our own, one for each rule. To look at first in PE's:
   - a manifest beside the program, `.local` redirection, and publisher
     policy aren't read (the highest version is taken for the policy's),
     and an assembly's directory is matched by part of its name;
   - a DLL opened by itself takes its own directory for the application's:
     the program that loads it should be sayable;
   - a file for another architecture is passed over and the search goes on:
     whether the loader does so;
   - an API set the schema lacks and one without a host are told apart.
   (The known DLLs stay a list in our source for now.)
2. **What a loader puts between a name and a file**, on every platform, read
   from the system the program is for (this one, or `--sysroot`'s), never
   from a table of ours:
   - Windows: API sets, by the system's own schema (done, from its
     `apisetschema.dll`: to test on several versions of Windows, with hosts
     that depend on the importer); side-by-side assemblies; the system
     directory for each architecture, ARM64EC's and ARM64X's among them.
   - Linux: `ld.so.cache` and `ld.so.conf`; hardware-specific directories;
     preloaded and audit libraries; filters (`DT_FILTER`, `DT_AUXILIARY`);
     symbol versions; musl's rules beside glibc's.
   - macOS: the dyld shared cache, its libraries' names and exports;
     re-exported and upward libraries; frameworks' versions; Mac Catalyst's
     own copies of the system's; dyld's environment.
3. **What every module must have for the process to have it.** Some
   protections, and some reasons not to load at all, depend on every library
   loaded at startup, so one can turn them off for all. For each: whether the
   process gets it, which modules prevent it, what loads them, and what
   happens when a library without it is loaded later. Research first, for
   each platform; known so far, each to be confirmed:
   - Linux, x86-64: shadow stacks (`SHSTK`) need every library marked in its
     GNU property note; one loaded later without the mark fails to load, or
     turns them off, as glibc's tunable says. Branch tracking (`IBT`); the
     instruction set level a library needs (`x86-64-v3`).
   - Linux, ARM64: guarded control stacks (`GCS`) by every library's mark,
     as glibc's tunable says; branch targets (`BTI`), perhaps module by
     module. RISC-V's shadow stacks and landing pads.
   - Linux, any: one library that wants an executable stack
     (`PT_GNU_STACK`) gives it to the process, or, loaded later, fails to
     load (glibc 2.41 on); static thread-local storage; the C library's
     version and the kernel's; the floating-point ABI, where there are
     several (MIPS, ARM).
   - Windows: the program's `CETCOMPAT` turns shadow stacks on, but the
     libraries' marks count too: by default a violation is fatal only in a
     module that has the mark, and a process may refuse libraries without
     it. Control Flow Guard and address randomization, likewise: what the
     program decides, and what each library does.
   - macOS: library validation, the hardened runtime, pointer
     authentication (arm64e), and the oldest system each library runs on.

   What a loader does is learned from its documentation, the ABIs'
   specifications, and programs of our own run under it; never from glibc's
   source, which is LGPL.
4. **What it says of each module**: version, link time, checksum recorded
   and real, subsystem, preferred base, size, symbols; and circular
   forwarding, which is an error, apart from circular dependencies, which
   aren't.
5. **Its views**: the tree with each repeated module leading to where it is
   expanded; every module once, by its strongest kind of dependency; the
   parent's imports beside the module's exports, unused ones told apart; the
   log of what's wrong. No list cut short.
6. **The search order given by the user**, saved and loaded; the graph saved
   and opened on another machine, compared with another's, and as text and
   CSV.
7. **Dynamic dependencies.** From the file alone, names that code gives
   `LoadLibrary`, `GetProcAddress`, `dlopen`, and `dlsym`, said to be
   possible, not certain. Then by running the program, only when asked to:
   what it loads, who asked, failed loads and lookups, and initializers that
   fail, with the crates Procupine, the debugger, and Stackrabbit have.

A system's libraries can be followed only where they are: on that system,
or in a copy of its files (`--sysroot`). Elsewhere `deps` says what it
couldn't look at, and doesn't call it missing.

## 4. The extension and the web version

- **No list is ever truncated**, however large. Lists are virtualized, and
  a search looks at every row, not only those drawn.
- [x] Go to an address, search every symbol, back and forward.
- [x] A link on every symbol's name; every diff the command line makes.
- [x] Pages read again after a rebuild, and restored after a reload
  (`pages.js`: what every page does, once).
- [x] The keyboard, screen readers, light and high-contrast themes.
- [x] A walkthrough, screenshots, a changelog.
- [x] JavaScript type-checked.
- [x] What only the command line did: a type's layout and a symbol before
  and after, templates by what folding would save, and a Rust program's
  generic functions, panics, and futures.
- [x] Shared helpers and one client of `serve`: `lib/line-server.js`, the same
  file in the Dump Analyzer and Procupine extensions; what the pages draw
  and format with, in `media/page.js` and `media/format.js`.

## Performance

Measured on 2026-12-23 on clang.exe (175 MB, a 1.1 GB PDB), `serve` asked
each question three times: most answers after the first take 0.1 to 0.3 s,
from what is kept of the program. What doesn't: `about` (3 s: most likely
every class, read to find one), `inlines` (4 s: every site's own bytes worked out again),
`recommend` (7 s), `disasm` (1 to 1.5 s: its variables' types, most
likely the PDB's type stream read again, as no file is held open between
questions), and all the
symbols as JSON (6 s, 447 MB).

- What those work out, kept (`findings`, source lines, and inline sites are);
  the index on disk, by default.
- [x] DWARF's units read on every core; only the sections asked for inflated.
- The UI sent the rows it draws, and searched by the server.
- A nightly benchmark on a fixed PDB, ELF, Mach-O, and WebAssembly image.

## Code and tests

- `Result<_, String>` replaced by typed errors.
- One symbol-server client (one CRC-32, one parser of addresses: done).
- One crate for the plumbing of `serve` and `mcp` (requests read, matched to
  their answers, run at once, and cancelled; MCP's messages), which
  Hexcavator, Procupine, Dump Analyzer, and Stackrabbit each have their own
  of. Each stays an executable of its own, with its own commands;
  Stackrabbit's `serve` stays binary, and shares only MCP's part. After
  the parity work.
- Files over 1,000 lines and functions over 150 split as they are touched.
- Negative tests for signatures (done); the extension tested in VS Code
  itself.
- CI: `cargo-deny`, Miri, rustdoc, and the oldest Rust we say we support
  (done).
