# Hexcavator

*Dig into your binaries.*

A fast, free toolkit for exploring executables and their debug information:
what a binary holds, how it was built, what its code refers to and why,
and where its bytes go.

- **Formats:** PE images, COFF objects, and libraries; ELF and Mach-O
  (thin and universal) files and archives; WebAssembly modules; .NET
  assemblies; Java class files, JARs, WARs, EARs, JMODs, and
  the Java runtime's image (`lib/modules`); Android DEX
  files, APKs, app bundles, and AARs; LLVM bitcode, and static libraries of
  it; and MS-DOS, NE, LE, and LX executables. A static library is read whole, as the program its objects
  would make laid out one after another. A file in an archive opens as
  `app.apk!/lib/arm64-v8a/liba.so`, an object in a static library as
  `core.lib!/parser.obj`; so do what a universal file has for one
  architecture, `libcore.a!/arm64`, and the LLVM bitcode in an object's
  section, `parser.o!/.llvmbc` or `parser.o!/__LLVM,__bitcode`.
- **Debug information:** PDBs (CodeView symbols, types, and lines) and
  DWARF (in the file, beside it, in a dSYM, or from a symbol server or
  debuginfod), for any format: a MinGW-built PE image's DWARF too, and a
  relocatable object's (ELF, COFF, WebAssembly), relocated; and a COFF
  object's own CodeView, read as the PDB a linker would write of it.
- **Every format alike:** each command and analysis reads PE, ELF,
  Mach-O, and WebAssembly images the same way, with whatever debug
  information they have (`--debug <path>` gives it; `--pdb` is another name
  for it).
- **Exploring:** headers and file-format dumps (as `dumpbin`,
  `llvm-readobj`, and `llvm-dwarfdump` show them), symbols, type layouts,
  source files and line tables, inlined functions, data values,
  disassembly (x86/x64, ARM64, ARM32, RISC-V, LoongArch, PowerPC, MIPS, WebAssembly), demangled names
  (Microsoft C++, Itanium C++, Rust, Swift), code signatures checked on
  any platform, and exploit mitigations and the compiler options behind
  them.
- **Analysis:** cross-references (why each function and datum is in the
  image), function fingerprints that survive rebuilds, build-to-build
  diffs, queries over an image's symbols, and size reports with measured
  recommendations.

`hexcavator` does all of it on the command line, with JSON for scripts and CI,
and as an MCP server for AI agents. The VS Code extension
(`editors/vscode/hexcavator`) puts it in a sidebar of binaries and builds
compared.

## Getting it

Each release (tagged `hexcavator-v<version>`: see
[the releases](https://github.com/turbonop/turbonop-utilities/releases?q=hexcavator-v&expanded=true))
has `hexcavator` for each platform as a single program, named by its
target triple, at
`https://github.com/turbonop/turbonop-utilities/releases/download/hexcavator-v<version>/<name>`:

| Platform | Program |
| --- | --- |
| Windows x64 | `hexcavator-x86_64-pc-windows-msvc.exe` |
| Windows ARM64 | `hexcavator-aarch64-pc-windows-msvc.exe` |
| macOS (Apple silicon) | `hexcavator-aarch64-apple-darwin` |
| macOS (Intel) | `hexcavator-x86_64-apple-darwin` |
| Linux x64 (static: any distribution) | `hexcavator-x86_64-unknown-linux-musl` |
| Linux ARM64 (static: any distribution) | `hexcavator-aarch64-unknown-linux-musl` |
| WASI (wasmtime and the like) | `hexcavator-wasm32-wasip1.wasm` |

The Windows programs are signed; the macOS ones are signed and
notarized. Each program's symbols are beside it
(`<name>-symbols.zip` or `.tar.gz`), and `SHA256SUMS` has every file's
hash. On Windows, winget installs it too: `winget install
TurboNOP.Hexcavator`. With Rust, cargo-binstall installs the release's
program for your platform (Linux's static one for any Linux):

```
cargo binstall --git https://github.com/turbonop/turbonop-utilities hexcavator
```

On macOS and Linux, a program downloaded by hand needs `chmod +x`.

Or use it in a browser, nothing to install: the web version
(https://turbonop.com/turbonop-utilities/hexcavator/) is the VS Code extension's
sidebar and views with hexcavator compiled to WebAssembly. Drop a binary
and its debug information on the page; nothing leaves your computer (see
`editors/web`).

## Using it

`hexcavator help` lists the commands. `hexcavator info` identifies files, `hexcavator dump`,
`hexcavator dump pdb`, `hexcavator dump dwarf`, and `hexcavator dump dotnet` (a .NET
assembly's metadata, IL, resources, and precompiled native code, a portable PDB,
or what a Native AOT program keeps for its runtime) show their contents, and the commands below
analyze them. An option means the same in every command that has it: a base to
compare with follows `--` (or is `--base`'s), `--limit` is how many of a list
to give (0: all), `--filter` keeps the names it finds, and `--debug` is the
debug information to use. An answer is on standard output, and notes on it on
standard error; the exit status is 0 (done), 1 (the answer is no: they differ,
it exceeds its budget), 2 (a mistake in the command line), or 3 (it couldn't be
done). Every analysis, and `dump` of files, takes `--json` for scripts and CI, in
[one convention](../../docs/hexcavator-json.md), and the tabular ones `--csv`
or `--tsv` too. `hexcavator dump ltcg` dumps Visual C++ LTCG
objects (`/GL`), and libraries of them: the compiler's intermediate
language, undocumented, read as far as it is known (the back end and its
command line, the source files and their checksums, the linker
directives, the functions and variables, and the CodeView types).

`hexcavator completions` prints a script that has bash, zsh, fish, or
PowerShell complete the commands and their options
(`hexcavator help completions` says where each goes).

In a cargo project, `cargo hexcavator` builds the program and asks
hexcavator about it, with nothing to find or name: `cargo hexcavator size
-d crates --release`, `cargo hexcavator symbols --bin server`. The options
that say what to build (`--release`, `--bin`, `--features`, `--target`, and
the like) are `cargo build`'s; the rest are hexcavator's. It is a program of
its own:

```
cargo install --git https://github.com/turbonop/turbonop-utilities cargo-hexcavator
```

(Or, from a release, `cargo-hexcavator-<target>`, put on the PATH as
`cargo-hexcavator`; `cargo binstall --git` with the same address finds it.)

### Size analysis

```
hexcavator size app.exe                                         # sections (and COFF groups), libraries, compilands, by its debug information
hexcavator size -d sections,symbols app.exe                     # bloaty-style: every byte, by data sources, a level each
hexcavator size -d compileunits -n 10 app.exe -- old\app.exe    # a diff against another build
hexcavator size -d armembers,symbols foo.lib                    # objects, import objects, and libraries need no PDB
hexcavator size -d segments,symbols app.elf                     # ELF executables, shared objects, objects, and .a archives too
hexcavator size -d archs,segments App.app/App                   # Mach-O and universal files too
hexcavator size -d symbols app.wasm                             # and WebAssembly modules
hexcavator disasm app.wasm main                                 # one function's code (PE, ELF, Mach-O, WebAssembly), calls named
hexcavator data app.elf 0x3100                                  # what is at an address, named or not: bytes, text, pointers, and what refers to it
hexcavator disasm app.exe "v<int>::push" --compare "v<char>::push" # two functions' code, line by line: what tells them apart
hexcavator size -d compileunits --debug-file app.debug app      # DWARF in a separate file (a dSYM next to a Mach-O image is found)
hexcavator size -d compileunits,symbols app.elf                 # ELF compile units from DWARF; symbols demangled (fullsymbols, rawsymbols)
hexcavator size -d symbols --source-filter '^std::' app         # only labels a regular expression matches
hexcavator size --stripped -d symbols app.elf                   # as if stripped: DWARF and .symtab name things but aren't counted
hexcavator size --constants-by-use app.apk                      # Java and Android: constants, strings, and ids charged to the class or method that alone uses each
hexcavator size -c project.bloaty app                           # bloaty config files: custom sources rewriting labels
hexcavator size --list-sources                                  # sections, segments, groups, symbols, compileunits, ... and what each is in each format (after a file: in its; --json; with --config, its own too)
hexcavator size --addresses app.exe                             # as JSON, where each symbol a report names is
hexcavator findings app.exe                                     # what wastes space (duplicate data, template bloat, wasteful virtuals), with advice
hexcavator about app.exe "Widget::paint"                        # everything about one function or datum, or why it isn't there
hexcavator part app.exe widget.obj                              # one object, library, section, or COFF group: what it holds, its symbols, and what it was built with
hexcavator part app.exe widget.obj --in .text                   # its share of one section or COFF group, and its symbols there
hexcavator part new.exe widget.obj -- old.exe                   # it before and after: which of its symbols, objects, and sections differ
hexcavator about new.exe "Widget::paint" -- old.exe             # it before and after: size, place, source, and its code's or bytes' differences
hexcavator size --map app.map app.exe                           # no PDB? the linker's map attributes symbols to objects and libraries
hexcavator size --archive libfoo.a --archive libbar.a app         # no map either? the archives it was linked with, compared with it, name its libraries (likely, or possible)
hexcavator linkerlog link.log --image app.exe                   # the largest library members, and why each was linked
hexcavator linkerlog link.log --why gshandler.obj               # why one was (from `link ... /VERBOSE > link.log`, or lld's --why-extract)
hexcavator linkerlog new.log -- old.log                         # members linked now and not before, and why
```

`--config-text` takes what a config file would say (after `--config`, added
to it). `--table` is for programs that group a report themselves (the VS Code
extension): each set of labels once, of the same sources, filter, and files.

Reports print as bloaty prints them, or with `--csv`, `--tsv`, or `--json`.
The default report says what each section and COFF group holds
(`.text$mn` is ordinary code; `.CRT$XCU` the C++ dynamic initializers'
pointers; `.text$zz` whole functions PGO's training never ran), as the
JSON's rows do. A diff pairs objects and libraries a build has under
another directory (another checkout or build machine) by file name.
`hexcavator findings` leaves out COM classes' wasteful virtuals (interfaces other
code calls through), unless `--com`.
Of a JAR, an APK, or another archive of bytecode (or a class or DEX file by
itself), it says instead which files in it are the same, byte for byte; which
classes are defined more than once; what debug information takes, and constants nothing in
their class refers to; which files
are stored uncompressed and would compress; and which native libraries are for
other processors, aren't stripped, or aren't aligned for 16 KB pages. `recommend`
has the same as changes to make. A size with `~` is a share of a compressed
file's: an estimate.

`hexcavator about` tells everything known about one function or datum:
its section, COFF group, compiland, library, and source line; the names
identical code folding merged with it; the functions inlined into it;
what its class says of it (virtual, pure, static); and what PGO's training
counted of it (whether PGO optimized it, for speed or size, how often it
ran). A name the image doesn't have is explained: inlined wherever it is
called (its copies, and where), or declared but never kept. With a base
image after `--`, it is compared: what of its size, place, and source
changed, and its code line by line with addresses left out (code that only
moved, or that refers to what did, is the same), or a datum's bytes and
pointers.

#### Where `size -d` differs from bloaty

Segments, sections, and archive members have bloaty's sizes (a PE file's
headers apart), and symbols nearly all of them. These differ on purpose:

- **Without `-d`**, the report is Hexcavator's own (bloaty's is
  `-d sections`).
- **PE files** have every source, from their PDB, where bloaty has only
  sections and segments. `[PE Headers]` are the headers whole, with their
  padding; the certificate and COFF symbol tables are named, not
  `[Unmapped]`.
- **Symbols**: `vtable for X` and `typeinfo for X` stay apart from `X`; Rust
  names keep their generic arguments, and are demangled in Mach-O files too;
  a C name that happens to read as a mangled type (`VK4Bits`) stays as it is.
- **Data code refers to** goes to the function, unit, or line that does on
  ARM64 and in Mach-O files too, and stops where the next symbol, reference,
  or section does.
- **Exception data**: a function has its exception table (its LSDA) as well as
  its unwind entries, and in Mach-O files too. What functions share (CIEs,
  `__unwind_info`, an exception table of functions folded together) is its
  section's.
- **ELF relocations**: each goes to the symbol it is for, the tables' first
  entries and `SHT_REL` tables' included; `.rela.plt` stays its section's.
- **`compileunits`** has DWARF 5's tables of addresses, string offsets, and
  lists, and the strings of declarations, by unit. A unit of split DWARF goes
  by its `.dwo` file's name (that file isn't read).
- **`inlines`** gives lines their symbols' table entries, relocations, unwind
  entries, and literals. Data with a name of its own, such as a table, is no
  line's, whichever refers to it. (A PE image's lines have only their code.)
- **`rawsymbols`** of a PE image are the linker's names (`?add@@YAHHH@Z`), from
  the PDB's public symbols, the linker's map, or the image's own symbols; what
  has none there (a `static` function) is named as in `symbols`.
- **Mach-O**: static libraries are read; an object's sections have their
  segments' names; the assembler's `ltmp` labels aren't symbols.
- **WebAssembly**: `symbols` has variables by name, if the module has DWARF or
  is an object (without either, data is by segment, as in bloaty);
  `compileunits` and `inlines` read its DWARF, or its source map.
- **Java's and Android's**: every byte is charged once. `compileunits` are
  classes and other files, `libraries` their packages; `archs` has an
  archive's native libraries by what they are for. What is in something
  compressed whole (a method in a JAR's class, a class in an APK's DEX file)
  has a share of its compressed size, by its size uncompressed: that is said,
  since it isn't measured. What an archive spends on each file (headers,
  names, the padding that aligns it) is `[ZIP]`'s.
- **Diffs**: `[N Others]` is a percentage of what those rows were, and
  `--source-filter` says how much it left out.

### Queries

```
hexcavator symbols app.exe "kind=function file>4k sort by file desc limit 20"
hexcavator symbols app.exe "group by library"                   # count, file and memory bytes per library
hexcavator symbols app.exe "name~'^std::' group by compiland limit 10"
hexcavator symbols app.exe "static group by name sort by count desc" # file-scope variables copied into many objects
hexcavator symbols --columns                                    # name, kind, file, vm, rva, section, group, compiland, library, folded, static, source, line
```

A query is a filter (`column op value`, joined by `and` or a space, `or`,
`not`, and parentheses; `~` is a regular expression; numbers take `k`, `M`,
`G`), then any of `group by`, `sort by ... [desc]`, `select`, and `limit`.
Output is a table, `--csv`, or `--json`; the MCP server's `query` tool takes
the same language.

### Tables for a database, or a spreadsheet

```
hexcavator export app.exe -o app.sql     # its sections, libraries, objects, symbols, and inlined copies, for SQLite
sqlite3 app.db ".read app.sql"
sqlite3 app.db "select library, count(*), sum(file) from symbols group by 1 order by 3 desc limit 20"
hexcavator export app.exe -o app.xlsx    # the same as an Excel workbook, a sheet for each table
hexcavator findings --xlsx f.xlsx app.exe # any command that has --json: its whole answer as a workbook
```

The SQL is text that `sqlite3` (or any program with SQLite in it) reads: one
transaction, which replaces the tables of those names in the database. The
tables are `image`, `sections`, `coff_groups` (a PE image's), `libraries`,
`objects` (with their compilers and languages), `symbols`, and
`inline_sites` (with debug information). Every row is written; a workbook's
table longer than a sheet (1,048,576 rows) goes on in another.

### Dependencies

```
hexcavator deps app.exe                         # what it loads, as a tree, and what's missing
hexcavator deps --imports app.exe               # each library's imported symbols, the missing marked
hexcavator deps --problems app.exe              # only what's missing (exit 1 if it won't load)
hexcavator deps --protections app.exe           # what its process gets and needs, and which modules prevent it
hexcavator deps --modules app.exe               # each module once, with its version, link time, checksum, sizes...
hexcavator deps --exports helper.dll app.exe    # what a library exports, and which modules use each
hexcavator deps --dynamic app.exe               # what its code loads by name as it runs (LoadLibrary, dlopen), too
hexcavator deps --run app.exe -- --its-args     # runs it, and says what it really loaded, who asked, and what failed
hexcavator deps --program app.exe plugin.dll    # a library, as that program loads it
hexcavator deps --sysroot /mnt/linux-root prog  # another system's libraries (an ELF or Mach-O image on Windows)
```

Like Dependency Walker, for PE, ELF, Mach-O, and .NET, from the files alone
(but for `--run`).
First, whether it loads; then what its process gets by the marks of every
module it starts with: one library can turn shadow stacks off for all of
them, or make their stack executable, or need a newer processor or system.
What can't be told from the files is said not to be known.

The tree is by each platform's loader's search (known DLLs, the
application's directory, `System32` or `SysWOW64`, API sets by the system's
API set schema, side-by-side assemblies by the manifests that name them,
`.local`, `/DEPENDENTLOADFLAG`; rpath, runpath, `ld.so.cache`, `ld.so.conf`,
glibc-hwcaps, preloaded libraries and filters, the default directories,
glibc's and musl's; Android's namespaces; `@rpath`, `@loader_path`, `@executable_path`, dyld's
variables and fallback directories, the dyld shared cache), each library's architecture checked, and imports
against exports (PE functions by name and ordinal, forwarders followed; ELF
symbols with their versions; Mach-O binds, re-exports followed). System
libraries are leaves unless `--system`. What the code loads by name as it
runs, and the symbols it looks up (`--dynamic`), are shown as far as its
calls' arguments can be followed, each with how it is known, and are never
counted as missing. Of a .NET program: the shared frameworks it gets and the
runtime's own files, the assemblies it refers to (by its `.runtimeconfig.json`
and `.deps.json`, or .NET Framework's configuration files, global assembly
cache, and probing) with their versions and types checked, and the native
libraries its P/Invokes name. Of a class file, a JAR, a DEX file, or an
Android package: the native libraries its code loads by name
(`System.loadLibrary` and the like), where a constant or a string says which;
those the package itself holds, for each processor, with what they load in
turn. `tools/deps` builds the test's
images, each platform's with a system of stand-ins.

`--run` is the one option of Hexcavator's that runs what it is given, with your
rights: use it for programs you trust. It is for the command line alone:
`serve` refuses it, and `mcp` doesn't offer it. The program has no standard
input, its output goes to standard error, and it and all it started are ended
after `--time-limit` seconds (30). Beside what the files say: which libraries
only running it finds, which it never loaded, and which came from another place;
who asked for each, by the caller's stack; and the loads, lookups, and
initializers that failed. Nothing on the machine is changed. On Windows it is
debugged, with the loader's messages turned on in its own memory (a program that
looks for a debugger finds one); on Linux, glibc's `LD_DEBUG` tells, and nothing
is known of a program with another C library; on macOS, `DYLD_PRINT_LIBRARIES`,
which says only what was loaded, and nothing of a protected program.

### Two images, or two PDBs, compared

```
hexcavator diff a.exe b.exe                               # every byte that differs and what holds it, then why: each structure, each function
hexcavator diff --base-map a.map --map b.map a.exe b.exe  # names from the linkers' maps, when there are no PDBs
hexcavator diff --only imports,functions a.dll b.dll      # only some parts
hexcavator diff old\foo.lib new\foo.lib                    # objects and static libraries: what each function refers to compared too, by its relocations
hexcavator diff a.pdb b.pdb                               # whether they say the same (types compared as graphs, not by index)
```

For a build against the one before it, or one linker's output against
another's. Images, of any format: each range of differing bytes attributed
to what holds it (a header's field, a section header's, a data directory, a
function), then the headers, sections, segments, libraries, imports,
exports, relocations, unwind data, initializers, and TLS, and what only one
format has: a PE image's data directories, load configuration and its guard
tables, resources, debug directory, COFF groups (the POGO debug entry: how
link.exe laid the image out, group by group; `hexcavator dump -coffgroups`
lists them), and Rich header; ELF's dynamic table, symbol versions, and
notes; Mach-O's load commands and code signature; WebAssembly's memories,
tables, globals, and custom sections. The functions and data are matched by
name:
identical, different only where they refer to what moved, only in their
padding, folded differently, or different (from where). PDBs: what they
say, not their bytes: types and ids equal if their records are equal with
each index replaced by what it names, modules, section contributions, the
section map, each module's symbols (their offsets aside), lines,
checksums, and inlinee lines, the globals, the publics, the string table.
DWARF is compared so too, from ELF, Mach-O, WebAssembly, and MinGW's PE
images, whether it is in the image, a file apart from it, `.dwo`s or a
`.dwp`, or a debug map's objects: units, types by what they are made of,
functions and variables with what is in them and where each is, lines,
macros, source files by their MD5 sums, and the indexes (`.debug_names`,
`.debug_aranges`, `.debug_pubnames`, Apple's tables) by what they lead to.
DWARF 4 and 5, compressed or not, with units in any order, are the same if
they say the same.
Exits 0 if they are the same, 1 if not; `--json` for scripts.

### Signatures

```
hexcavator signature app.exe                            # its company, product, and versions; Authenticode: signer, timestamp, chain, and whether it's unchanged and trusted
hexcavator signature --json App.app/Contents/MacOS/App  # Apple code signing: each architecture's pages, cdhashes, requirements, Developer ID
hexcavator signature app.apk                            # a JAR's signatures, or an Android package's (schemes v1 to v3.1): each signer, and the files changed, missing, or not signed
hexcavator signature --root my-ca.cer app.exe           # trust another root too (DER or PEM)
```

A Windows binary verifies on macOS or Linux, and a Mac binary on Windows:
the file's hash, the signer's signature, each certificate of the chain,
the timestamps, and what each certificate may be used for are checked here,
with RustCrypto's hashes, RSA, ECDSA, and DSA. Trust is a bundled list of roots
(Microsoft's, Apple's, and the public code-signing and timestamping
authorities; `tools/signature/roots.py` fetches and checks them), not the
machine's, so the answer is the same everywhere. Revocation isn't checked
(it needs the network), nor are signatures outside the file (a Windows
catalog's, a notarization ticket, an APK's `.idsig`). Android asks for no
authority's word, so an Android package's certificate isn't held against the
roots; a JAR's is. `tools/signature/oracle.ps1` compares the
verdicts with Windows' own (`Get-AuthenticodeSignature`): 3,000 of 3,000
signed files agree. Before the signatures, it shows what the file says it
is, as `sigcheck` does: a PE image's version resource (company, description,
product, versions, copyright; U.S. English where there are several
languages), or a Mach-O image's versions and Info.plist.
`tools/signature/version-oracle.ps1` compares those with Windows'
`FileVersionInfo`: 1,984 of 1,985 agree (Windows takes a localized file's
strings from its `.mui` satellite, which has its own versions; hexcavator reads
the file's own, so those are skipped).

### Resources and metadata

```
hexcavator resources app.exe                                    # each resource (by type, name, language) and what it says, in a line
hexcavator resources --show VERSION/#1/1033 app.exe             # one decoded: version information, a dialog's controls, a menu, strings, ...
hexcavator resources --show GROUP_ICON/#1/1033 --save app.ico app.exe # an icon group as an .ico file (a cursor's as .cur, a bitmap as .bmp)
hexcavator resources --show Entitlements App.app/Contents/MacOS/App # a Mach-O image's entitlements (or Info.plist, Versions)
hexcavator resources --all --json libfoo.so                     # everything, decoded, as JSON: an ELF image's notes and .comment
hexcavator resources --show AndroidManifest.xml app.apk          # an APK's manifest, or a layout, as XML
hexcavator resources --show resources.arsc/string app.apk        # its strings, in each language
```

What a binary holds besides its code, and what it says of itself. A PE
image's resources, decoded: version information, manifests (in a line: the
assemblies it needs, the privileges it asks for), string tables, message
tables, dialogs (`DIALOG` and `DIALOGEX`), menus (`MENU` and `MENUEX`),
accelerators, icon and cursor groups and their images (PNG or bitmap),
bitmaps, HTML, and the rest as text or bytes. A Mach-O image's Info.plist
(`__TEXT,__info_plist`), its code signature's entitlements, and its
versions (platform, minimum OS, SDK, UUID, the bundle's). An ELF image's
notes (build ID, ABI tag, package metadata, GNU properties: IBT, SHSTK, BTI,
PAC, ...), `.comment`, and `.gnu_debuglink`. A WebAssembly module's
`producers`, `target_features`, and other custom sections. A 16-bit
image's resources. A package's (a JAR's, a WAR's, a JMOD's, an APK's, an app
bundle's, an AAR's) manifest; an APK's resource table, each type's values
(strings, colors, styles, ...) by configuration; and each of its files that
isn't code or a package of its own: compiled XML as XML, with the names of the
resources it refers to where the table has them (the names of flags and
enumerations are not kept in it: their numbers are shown), text, pictures, and
the rest as bytes. An app bundle's resource table, a protocol buffer, is
read as an APK's is. `tools/resources` builds the test's images, and `tools/android` its
packages.

### Type layouts

```
hexcavator types app.exe                         # classes, structures, and unions by the bytes their padding wastes
hexcavator types --layout Widget app.exe         # one type: bases, vfptr, vbptr, members (bitfields by bit), holes
hexcavator types new.exe -- old.exe              # the types whose layout changed between builds
hexcavator types --layout Widget new.exe -- old.exe  # one type's parts: added, removed, moved, resized, of another type
hexcavator types --code app.exe                  # types by the code and data they own: member functions, statics, vtables, RTTI
hexcavator types --code --templates app.exe      # a template's instantiations together
hexcavator types --templates app.exe             # function templates: size, instances, distinct ones, and what folding the identical would save
hexcavator types --code --layout Widget app.exe  # one type's functions and data, and what it declares that has no code here
```

Layouts come from the PDB's type records (an image's, or a PDB given
directly). An empty base takes no space; virtual bases, whose offsets the
records don't give, are placed after the rest of the object, aligned, as
MSVC places them. A type with a member of a type that has no definition in
the PDB is marked incomplete rather than counted as padding. A Rust enum
has its variants (from a PDB too, where rustc describes it as a union): each
with its members and the discriminants it is live for (`otherwise`, in
DWARF: a niche's variant with data), and where the discriminant lies; only
bytes that no variant uses are padding.

Rust's types are named as Rust names them, from a PDB too, where rustc
spells them for a C++ debugger: `core::option::Option<&str>`, not
`enum2$<core::option::Option<ref$<str$> > >`. `--layout`, `--refs`,
`--definition`, and `--filter` take either spelling, for any format. A PDB
doesn't say all that DWARF does: a `usize` is a `u64` there, a thin pointer
(`&T`, `&mut T`, `*const T`, `*mut T`, or `Box<T>`) is `*T`, and a function
pointer doesn't say that it is `unsafe` or `extern "C"`. Functions and
variables are named so, too (`shop::find<&str>(&str, u32)`), in every command;
where one is asked for by name, either spelling does.

`vtables` lists the tables of Rust's trait objects beside C++ classes': each
one's type and trait, the size and alignment of its objects, what drops one,
and the methods in order. Full debug information (`debuginfo = 2`) names them;
without it, or in a stripped program that kept its symbols, they are found by
what is in them, which doesn't say the trait.

On clang's 1.45 GB PDB, 292,170 types are laid out in about 2.5 seconds.

### Inlining and source files

```
hexcavator inlines app.exe                            # functions inlined into the code, by their copies' bytes
hexcavator inlines --of "Twine::Twine" app.exe        # one function's copies, by the function each is in
hexcavator inlines --of "Twine::Twine" --limit 0 app.exe  # every copy of it: where it is, through what, and its bytes
hexcavator sourcefiles app.exe                        # the code by source file (headers too)
hexcavator sourcefiles --of "DenseMap\.h$" app.exe  # one file's code, by line
```

Inline sites come from the PDB's `S_INLINESITE` records and their binary
annotations (`turbonop-pdb`'s `annotations`), which give each inlined
copy's code ranges. A copy's bytes are its own: a site nested in another
claims its bytes first, and the copies of one function that identical code
folding merged count once. Source files come from the line tables; inlined
code counts where it was inlined. On clang: 4.3 million inline sites of
361,000 functions, 40.0 MB of its 82 MB of code, in about 5 seconds.

### What runs before main

```
hexcavator init app.exe              # what runs when it loads, before main, in order, with what each calls
hexcavator init --depth 4 libfoo.so  # a library: what runs when it's loaded, callees four levels down
hexcavator init --json app.exe       # as JSON (hexcavator init --json --callees <node>: what a function calls)
```

The phases in the order they run, from the image and its debug
information: a PE image's TLS callbacks, its entry point, and the CRT's
lists (`.rtc$I*`, `.CRT$XI*`, `.CRT$XC*`: global objects' constructors),
each group's entries in order, then `main` (or `DllMain`); an ELF image's
`.preinit_array`, `DT_INIT`, `.ctors`, `.init_array` (through the loader's
relocations, in a position-independent image), and entry point; a Mach-O
image's `__mod_init_func` (or `__init_offsets`) and entry point. What each
function calls comes from the cross-reference graph, in the order its code
calls them (a tail call marked). `tools/init` builds the test's images.

### Symbolizing addresses and crash logs

```
hexcavator at app.exe 0x140001043                               # its section, symbol, object, and library, and where each begins and ends
hexcavator symbolize app.exe 0x140001043                        # function, file:line, and inlined functions, innermost first
hexcavator symbolize app.exe@0x7ff6a1b20000 0x7ff6a1b21043      # an address as loaded at a base
hexcavator symbolize libfoo.so libfoo.so+0x1a2b                 # an offset from the image's start
hexcavator symbolize app.exe@0x7ff6a1b20000 helper.dll@0x7ffb10c40000 < crash.txt # a log, each address annotated
```

A lookup reads only what holds the address: a PDB's module (by the section
contributions; type and id records a few KB at a time, not a 350 MB type
stream), or a DWARF compile unit (by its ranges; then only the function's
DIEs). Inline frames come from `S_INLINESITE` annotations or
`DW_TAG_inlined_subroutine`s, each frame's line where the call inlined into
it is. Without debug information, the image's own symbols name addresses
(exports, ELF and Mach-O symbol tables). On every byte of the source lines
test program's code, hexcavator answers as DIA does (the PE image) and as
llvm-symbolizer does (ELF, plain and split DWARF); see
`tools/lines/symbolize-oracle.py`. On clang's 1.4 GB PDB, three addresses
take about 90 ms; 1,000 random addresses in .NET's `libcoreclr.so` about
0.3 s.

### Annotations, batches, and findings compared

```
hexcavator annotations app.exe                             # strings code attached to addresses (__annotation), with file:line
hexcavator batch -r --findings C:\build\bin > sizes.jsonl  # one JSON line per image: sections, libraries, compilands, findings
hexcavator findings new.exe -- old.exe                     # each finding's change from a base build, item by item
```

### Budgets

```
hexcavator budget budget.json app.exe             # exit 1, and what exceeds it, if anything does
hexcavator budget budget.json new.exe -- old.exe  # limits on growth, too
```

A budget is a JSON file of rules, each a limit on the whole image or on names
of any of `hexcavator size`'s data sources:

```json
{ "rules": [
  { "name": "image", "maxFile": "120 MiB" },
  { "source": "sections", "match": "^\\.text$", "maxVm": "90 MiB" },
  { "source": "symbols", "maxFileGrowth": "4 KiB" }
] }
```

`hexcavator help budget` has the rest.

### Recommendations

```
hexcavator recommend app.exe  # build changes that would make the image smaller, each with its saving
```

Each recommendation is measured from the image and its debug information,
and what can't be measured isn't made, in the terms of the toolchain that
built it (MSVC's; GCC's and Clang's with GNU ld or lld; Apple's; wasm-ld's):
compile an object so the linker can drop what nothing reaches (`/Gy`,
`/Gw`; `-ffunction-sections`, `-fdata-sections`: what nothing reaches that
the linker kept with the sections it shares, from the cross-reference graph
and the debug information's contributions); link so it does (`/OPT:REF`,
`--gc-sections`, `-dead_strip`), or folds identical functions (`/OPT:ICF`,
`--icf`), when the link didn't (from the linker's command line in a PDB, or
by what the link left); define a duplicated variable once; link without
the libraries nothing of the image uses (`--as-needed`,
`-dead_strip_dylibs`, as its loader finds them); pack relative relocations
(RELR); and more of strings, exports, exception handling, and inlining.
Objects of the toolset's and the system's own libraries are left out: they
can't be rebuilt. Of a .NET assembly: the methods, types, and field data that
nothing is seen to use, which trimming (`PublishTrimmed`) would take away; of a
library, given the assemblies that use it (`--importers`), by what those name.

### Cross-references

```
hexcavator refs app.exe                          # references, roots, and what no root reaches
hexcavator why app.exe "Square::area"            # the chain from a root: why a function or datum is in the image
hexcavator refs app.exe "Square::\`vftable'"     # what refers to it, and what it refers to
hexcavator refs --unreachable -n 0 app.exe       # everything no root reaches, largest first
hexcavator refs --vtables app.exe                # vtables no constructor or destructor stores, and what refers to them
hexcavator refs --identical app.exe              # functions /OPT:ICF could have folded but didn't
hexcavator diff --functions old\app.exe app.exe  # functions unchanged, changed, renamed (by fingerprint), added, removed
```

Fingerprints (`turbonop-fingerprint`) hash each function's instructions
with every address masked (a branch inside it counts by offset; anything
else it refers to is a reference, in order), then rehash each with its
references' hashes until the classes stop splitting, so two functions
alike but for their callees differ unless the callees are alike, and
recursion needs nothing special. Read-only data counts by its bytes,
variables by name, and imports by the import table's `dll!function`.
`--identical` counts only what the linker could fold (COMDAT code and
read-only COMDAT data by contents; anything else is only itself): none in
the test program, which is linked with `/OPT:ICF`. Comparing builds pairs
functions by name, then the rest by fingerprint (renamed); a function is
unchanged if its code is and it refers to the same things, or their
renamed pairs.

`hexcavator refs` builds a graph of a PE image (x64, x86, ARM64) from its PDB's
symbols, its code (direct calls and branches, RIP-relative and
image-relative operands, ARM64 `ADRP` pairs), its base relocations
(pointers in data, such as vtable slots), and its exception data (a
function owns its `.pdata`, unwind data, and EH tables, which name its
funclets). The roots are the entry point, the exports, what the loader
reads, and the CRT's initializer tables. A virtual function needs no
special case: its vtable points to it, and the constructors and
destructors that store the vtable refer to it, so the chain runs through
whoever constructs the object (or through the object itself, for one
initialized at compile time; on clang, all 278 vtables no code stores are
such objects'). Data holding pointers that has no symbol (a Rust trait
object's vtable) is split where code takes its address, so each such
object keeps only what it points to.

What no root reaches is code and data the linker kept anyway, and the PDB's
section contributions say why: its section was not a COMDAT (code compiled
without `/Gy`, data without `/Gw`), which the linker keeps whole when
anything in it is used; or it is a COMDAT that such a section refers to; or
it is a COMDAT kept for a reason the graph doesn't see (`/OPT:NOREF`,
`/INCLUDE`, a reference it misses). `testdata/xref` holds the test program
(`tools/xref`), built for x64 and ARM64, where every unreachable item is of
the first two kinds. On clang's 108 MB image (in about 2 seconds, with its
symbols indexed), 16 data items (562 bytes) and no code are unreached; the
reference patterns found by checking the rest against clang's object files'
relocations (MSVC's tables by image offset, scaled and with the base added
after, and across forward jumps) are in `crates/analysis/xref/src/scan.rs`.

What is unreachable can't be known of an object, a file of debug
information, or an image with no entry point or exports: that is said, and
nothing is claimed.

`hexcavator mcp` serves the same analysis to LLM agents over the Model Context
Protocol (stdio). Each command that reads a file is a tool of the same name
(`size`, `symbols`, `about`, `dump_pdb`, ...), and takes the command's
arguments and options by theirs; `json` asks for structured answers. The
first question about an image reads its PDB, and later ones reuse it. For
example, for Claude Code:

```
claude mcp add hexcavator -- C:\path\to\hexcavator.exe mcp
```

### Stripped images

Without debug information or symbols, an image's functions are found from
its unwind data, exports, pointers, and calls (a WebAssembly module's, from
its function section), in every format. `symbols`, `about`, `disasm`,
`refs`, `why`, `init`, `vtables`, and `size -d symbols` work on them, and say once
that there was no debug information. A function no export names is called
by where it is (`sub_1400012a0`, `func[3]`), its kind `inferred`.
`vtables` finds and names tables by their classes' type information; and,
where there is none (`/GR-`, `-fno-rtti`), finds those whose address code
stores, as a constructor does, or data holds, as an object initialized in the
image does: likely tables, called by where they are.

## License

Apache-2.0: see the repository's [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).
