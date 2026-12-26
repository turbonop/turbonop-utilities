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
6. After all of that: every command and page answers of LLVM bitcode files
   (done); of .NET assemblies (done), with the
   native code of those compiled ahead of time; and of Java class files, JARs,
   DEX files, and packages (APKs, app bundles, AARs, WARs, EARs, JMODs, the
   Java runtime's image; done). And of objects and static libraries, before
   they are linked: what their relocations refer to as an image's code does
   (done).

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
| `turbonop-hardening` | `crates/analysis` | `security` (each mitigation on, off, or not known, by what the image shows), and the audit of compilers' options (done) |
| `turbonop-metadata` | `crates/analysis` | what `info` says of a file, and `resources` (done) |
| `turbonop-advice` | `crates/analysis` | findings, recommendations, budgets, inlining's cost (done) |
| `turbonop-program-model` | `crates/analysis` | sections, groups, compilands, symbols (from `turbonop-size`) (done) |
| `turbonop-listing` | `crates/analysis` | disassembly listings and their comparison (from `turbonop-size`) (done) |
| `turbonop-references` | `crates/analysis` | the cross-reference graph of a program, its fingerprints, exceptions, startup (done) |
| `turbonop-program` | `crates/analysis` (there already) | files opened with their debug information, the session, its caches |
| `turbonop-dump` | `crates/explore` (done) | `dump`, `dwarf`, `pdb`, `ltcg`, `dotnet`: 11,300 lines, 39% of the app |
| `turbonop-explore` | `crates/explore` | a typed request and response for each command (`about`, `annotations`, `at`, `batch`, `budget`, `contents` (`dump --json`), `data`, `deps`, `diff`, `disasm`, `export`, `findings`, `futures`, `generics`, `info`, `init`, `inlines`, `linkerlog`, `panics`, `part`, `recommend`, `references` (`refs`, `why`, and `diff --functions`), `relocations`, `resources`, `security`, `signature`, `size`, `sourcefiles`, `symbols`, `types`, `vtables`, and `symbol_diff` (`about` with a base)) |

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
`schemaVersion`: [the convention](hexcavator-json.md), which a test holds
every command to. A request can be cancelled. (`turbonop-explore` has the
session, which is what a question is asked in, and `serve` cancels by it;
the caches are the process's still.)

### The command line

One table of commands makes the parser, the help, shell completions, the
MCP server's schemas, and the editor's list of tools.

| Group | Commands |
| --- | --- |
| Look | `info`, `dump` (with `dwarf`, `pdb`, `ltcg`, `dotnet`), `resources`, `signature` |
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

Done, and tested to mean the same in each, but for the editor's list (which
commands read a file it asks of `info`; their names and icons are its own). The MCP server's tools are the commands,
their schemas from the table; its responses are typed when the session's
are.

## 3. Parity

- **SizeBench**: done are "why can't I find this symbol?" by a typed name
  (`about`), one inlinee's call sites (`inlines --of`), findings that link to
  what they name, a library's and an object's own pages (`part`), Excel
  (`--xlsx`, `export`), SQLite (`export`: SQL text, which needs no writer of
  its file format), links to every page, symbols' addresses in the Symbols
  page, a part before and after, and an object's share of one section
  (`part ... --in`).
- **Bloaty**: done are custom data sources (a configuration file's, or defined
  in the page), source filters, several files, and any data sources nested to
  any depth, in the Symbols page. Left: WebAssembly at least as fast. (Every
  difference on the fixtures is shown to be the more accurate number, or
  removed: tools/bloaty/README.md; `bytes.py` there fails on a new kind.)
- **Four formats**: stripped images analyzed by their unwind data, exports,
  and function tables, an ELF image without section headers too, each answer
  saying what isn't known (done); findings' goldens from DWARF, worked out
  from their source (done: `tools/four-formats/waste.h`); libraries named on
  ELF, Mach-O, and WebAssembly where the file itself says (done: a debug map's
  archives, a Rust unit's crate; else said not to be known, and what would
  say); sources described in every format's terms (done: `--list-sources`);
  `data` and `disasm` by address (done); libraries told from archives given
  beside an image (`--archive`), by their members' names and symbols (done).
- **Rust**: one spelling of a type and of a symbol in every format (Rust's),
  and either accepted for a name; enums by variant, tag, and niche; trait
  objects' vtables; `cargo hexcavator` (all done; it is in the release
  workflow, which hasn't run with it yet).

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
3. **`size`'s sources, once** (done). One builder (`turbonop-size`'s
   `builder.rs`) writes every source for ELF, Mach-O, WebAssembly, COFF, and
   PE, over a list of inputs (a file, a library's members, a universal
   file's images); a format gives its layout, its symbols, and what it alone
   has. PE's symbols are the program model's, which gives SizeBench's
   numbers. Bloaty's features are the goal, not its readers, nor its output
   byte for byte; but see the rule below.
4. **Fewer questions of format** (done). Facts are asked of the common views
   (`AnyImage::is_constant`, `is_thumb`; `Recorded::overriding`,
   `DebugInfo::program_classes`, `layouts_name_types`); the places outside
   the dumps that still ask which format it is concern a table only that
   format has, or say something of its tools. Exports that no importer given
   imports, and exception handling's cost, are said of WebAssembly too.
5. **One program model** (done). One builder (`program-model`'s
   `builder.rs`) makes it from a file's layout and what says where its bytes
   are from: a PDB, DWARF, a linker's map, or .NET metadata. What a PE image
   itself describes is named whichever it is, and SizeBench's numbers are as
   they were. The model, symbols, and size sources of every fixture are
   recorded (`testdata/golden/models.txt`). An ELF or Mach-O function's
   unwind entries and exception table are its compiland's, as a PE image's
   are; `__unwind_info` and `.ARM.exidx`, whose entries functions share, are
   their sections'. Left: data that only a PE image's source lines refer to,
   as other formats' lines have it.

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

`deps` (`turbonop-deps`, and the extension's Dependencies page) does what
follows; each rule has a test. What's left is under each:

1. [x] **The search, shown to be the loader's.** glibc's (2.43), musl's
   (1.2.5), and Windows 11's rules were each seen with programs of our own,
   and `deps` compared with the loader over the programs of a Linux and a
   Windows system. .NET 8's and .NET Framework 4.8's rules
   for assemblies and P/Invokes likewise (programs of our own that print where
   each came from, 238 answers compared). Manifests (embedded, beside the
   file, a DLL's own),
   publisher policy, `.local`, `/DEPENDENTLOADFLAG`, and the program that
   loads a library (`--program`) count. Left:
   - dyld's, answered by a clean-room researcher (docs/loader-questions.md)
     and never seen running: to run on macOS;
   - Android's linker, answered likewise: which names a device's modules
     share where its configuration isn't given (all, here), and an
     application's own namespace (its package's libraries, and Android's own
     by the NDK's list);
   - the known DLLs, a list in our source (Windows 11's);
   - compatibility shims (`AcGenral.dll`, `AcLayers.dll`), which Windows
     loads into some programs, and `deps` doesn't know of.
2. **What a loader puts between a name and a file.** Read from the system
   the program is for:
   - [x] Windows: API sets, with hosts that depend on the importer, and the
     extensions of the schema that optional parts of Windows bring;
     side-by-side assemblies, with `WinSxS`'s compressed manifests; ARM64EC's and ARM64X's libraries, which
     Microsoft's documentation has in `System32` with ARM64's own. Left:
     the API set schemas of other versions of Windows; which extensions of
     the schema count in a copy of a system's files (those registered do; a
     copy's registry, its `SYSTEM` hive, isn't read, and all are taken to);
     what an ARM64X library shows an x64 process (its other exports).
   - [x] Linux: `ld.so.cache` and `ld.so.conf`; glibc-hwcaps;
     `ld.so.preload`; audit libraries; filters; symbol versions; musl's
     rules; Android's namespaces, by a device's configuration.
   - macOS: [x] re-exported and upward libraries, a universal file's own
     image, the fallback directories by the SDK, the platform, dyld's
     variables (`--environment`, and those a program carries itself),
     `/System/iOSSupport`. Left: the dyld shared cache, its libraries' names
     and exports.
3. [x] **What every module must have for the process to have it**
   (`deps --protections`): whether the process gets it, which modules
   prevent it, what loads them, and what happens when a library without it
   is loaded later. Linux: shadow stacks, branch tracking, guarded control
   stacks, branch targets, the executable stack, the processor's level,
   static thread-local storage, the C library's and the kernel's versions.
   Windows: shadow stacks, Control Flow Guard, address randomization, data
   execution, integrity checks, the system's version. macOS: library
   validation, pointer authentication, the oldest system.
4. [x] **What it says of each module** (`deps --modules`): version, link
   time, checksum recorded and real, subsystem, preferred base, size,
   symbols; and circular forwarding, which is an error, apart from circular
   dependencies, which aren't.
5. [x] **Its views**: the tree with each repeated module leading to where it
   is expanded; every module once, by its strongest kind of dependency; the
   parent's imports beside the module's exports (`deps --exports`), unused
   ones told apart; the log of what's wrong. No list cut short.
6. [x] **The search order given by the user** (`deps --search`, `--order`,
   `--save-order`), a small text file; the graph saved (`--save`) and opened
   on another machine without the files, compared with another's
   (`deps <after> -- <before>`), and as text and CSV. All on the page too.
7. **Dynamic dependencies.**
   - [x] From the file alone (`deps --dynamic`, and the page): what code
     gives `LoadLibrary`, `GetModuleHandle`, `GetProcAddress`, `dlopen`,
     `dlsym`, and their like, by the constants its calls pass, through
     functions of its own too (`turbonop-references`' `loads`). Each says how
     it is known: certain, likely, possible (a library's name near a call
     whose own isn't known), or not known. Found by the same rules, apart
     from the dependencies: never a problem of the program's; what they load
     in turn only with `--follow-dynamic`. On every native
     instruction set, and WebAssembly. Left: classes by `CoCreateInstance`;
     directories that `AddDllDirectory` and `SetDllDirectory` add; a handle kept in
     memory between its load and its lookups (said not to be known).
   - [x] By running the program, only when asked to on the command line
     (`deps --run`, `turbonop-watch`; no server runs one): what it loads, who
     asked, failed loads and lookups, and initializers that fail, matched with
     the graph (found only by running, predicted and not seen, from another
     place). Windows by debug events and the loader's messages, asked for in
     the process's own memory; Linux by glibc's `LD_DEBUG`. The page shows a
     saved graph's run. Left: macOS's (`DYLD_PRINT_LIBRARIES`), written from
     its documentation and not run; who asked and what failed there; musl,
     whose loader keeps no log; symbols looked up and found (not listed);
     libraries unloaded and loaded again (listed once); a button on the page
     to run the program, which would have to ask first.

What `deps` had to know of the loaders beyond their documentation, and how each
answer was found, is in [loader-questions.md](loader-questions.md).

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

Measured on 2026-12-23 on clang.exe (175 MB, a 1.1 GB PDB): `serve` asked a
question again answers in 0.02 to 0.3 s from what is kept of the program
(`inlines` 0.02 s, `about` 0.04 s, `recommend` 0.2 s, `disasm` 0.3 s; the
last three took 3, 8, and 1 s). What doesn't: all the symbols as JSON (6 s,
447 MB).

- [x] What analyses work out, kept between questions.
- [x] The index of symbols on disk (`--cache`) stays something asked for:
  measured, it saves `symbols` 1.4 s of 2.3 on clang.exe and the other
  commands nothing, for 14 MB written for each program.
- [x] DWARF's units read on every core; only the sections asked for inflated.
- [x] The pages of symbols and of types are sent the rows they draw, sorted
  and searched by the server: on clang.exe, 0.2 MB and 25 ms a screenful,
  where all of the symbols are 199 MB of JSON. Other tables are sent whole.
- [x] A nightly benchmark (tools/benchmark): against the build of a week
  before, in turn, on Hexcavator's own PE, ELF, and WebAssembly builds. Left:
  a large Mach-O image.

## Noticed, not done

- `dump dwarf`, `pdb`, `ltcg`, and `dotnet` have no JSON.
- What archives given beside an image (`--archive`) don't show: which of them
  its weak functions and COMDATs are from (any object may define them alike),
  a WebAssembly module's data (it has no names), code the linker shortened
  (RISC-V's, by its global names only), and constants with no names in an image
  whose sections were taken apart.
- ELF: a `pub static` table of a Rust crate built with line tables only isn't
  charged to its unit where the crate has several units: nothing in the file
  says which of them it is of (one of statics alone has no debug information).
  Nor is one in an `impl`, whose mangled name isn't read for its crate.
- With line tables only (`debug = "line-tables-only"`, or Clang's
  `-gline-tables-only`), DWARF names a function
  inlined into others by the last part of its name (`push`, `new`), and it has
  no symbol to say the rest: `inlines`, and advice about inlining, show that
  and its file (`new (alloc/src/vec/mod.rs)`), where two of one name in a file
  are one.
- Functions that one symbol has several names for, of one last part (two lambdas
  of a function that GCC found alike), have no scope: which it is isn't known.
- `cargo hexcavator`'s release has no symbols apart, as `hexcavator`'s does.

## Code and tests

- [x] `Result<_, String>` replaced by typed errors, each with the file or the
  thing it is about, in what `turbonop-explore` and the application call.
  Left: `turbonop-size`'s own (`wasm::function`, the Unix disassembly's),
  and the parsing of the command line, whose errors are only shown.
- [x] One symbol-server client (`turbonop-symbol-server`; one CRC-32, one
  parser of addresses).
- [x] One crate for the plumbing of `serve` and `mcp` (`turbonop-serve`),
  which Hexcavator, Procupine, Dump Analyzer, and Stackrabbit share. Each
  stays an executable of its own, with its own commands; Stackrabbit's
  `serve` stays binary, and shares only MCP's part.
- Files over 1,000 lines and functions over 150 split as they are touched:
  done for the demanglers, the hardening checks, the dumps, CodeView, DWARF,
  the PDB's types, the symbol list, and the readers of Java, objects, Apple
  signatures, and .NET metadata. (What is one flat match or table stays
  whole.) Next, the largest left: `turbonop-llvm-module`, `turbonop-archive`,
  `turbonop-zip`, `turbonop-debuginfo`.
- Negative tests for signatures (done); the extension tested in VS Code
  itself (done: `test/integration`, every page of a program in each format).
- CI: `cargo-deny`, Miri, rustdoc, and the oldest Rust we say we support
  (done).
