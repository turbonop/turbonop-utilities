# Changelog

Hexcavator's extension, and the `hexcavator` it runs.

## Unreleased

### The command line, regrouped

This release changes `hexcavator`'s command line. Scripts written for 0.0.11 need
a look at `hexcavator help`: the commands are fewer and grouped by what they are
about, options have one spelling (`--long`, some with a short form), and an exit
status means the same everywhere (0, done; 1, the answer is no; 2, a mistake in
the command line; 3, it couldn't be done).

- An option means the same wherever it is: a base follows `--` (or is `--base`'s)
  in every comparison (`diff` takes the old one and the new one, too);
  `--limit` cuts any list (20 by default, `0` for all) and says how many more
  there are; `--filter` keeps the names it finds, in place of a bare argument.
  Others have new names: `at --file-offset`, `sourcefiles --of`,
  `resources --max`, `types --expand`, `--reverse`, and `--owned`,
  `deps --apiset-schema`.
- The JSON of every command keeps one convention, which won't change under a
  script without its `schemaVersion` changing: `docs/hexcavator-json.md` in the
  repository. Nearly every answer has a member renamed; `info`, `security`,
  and `signature` answer with `files`, of one file too. A budget's rules are
  `maxFile`, `maxVm`, `maxFileGrowth`, and `maxVmGrowth`.
- Notes on an answer (that no debug information was found, say) are on standard
  error.
- A static library, a PDB, or a file of no format known is said to be that, in
  place of "bad magic".
- `cargo hexcavator`, a program for each platform beside `hexcavator`'s on the
  releases page: builds a cargo project's program and asks hexcavator about it.
- Every command's options in `hexcavator help <command>`, a suggestion for one
  mistyped, and completions for bash, zsh, fish, and PowerShell.
- `hexcavator at <image> <address>`: what is there.
- `hexcavator about`, of a name that isn't there, says why: folded, inlined
  everywhere (and where), discarded, only declared, or not known of; and what
  the file doesn't record.
- `size` by object, of an ELF or Mach-O file: data that only other data points
  to (a table's strings), what the linker's discarded functions left behind
  (their lists in the debug information), and data ThinLTO moved between objects
  are the object's they came from, not unattributed.
- `generics` and `recommend` name the crates that matter most, with how many
  more there are.
- Two builds of a Rust program compared by object: a crate's objects are
  compared together (`shop-*.rcgu.o`), as their names, with a build's hashes in
  them, aren't the same in both; each was removed and added.
- `generics` and `recommend` name the crates that matter most in their text
  (`--limit 0` and the JSON have all), and `recommend` says which functions of
  one name share their code.
- A link copied from a Symbols page has its grouping, its filter, and whether
  it is as if stripped.
- Sizes and counts as text have thousands separators, in every command. (JSON
  and CSV have the digits alone.) What there is none of is said to be none.
- `hexcavator info`, of a PE image: what it is and runs under, what linked it
  and when, the libraries it needs, how much it imports and exports, and the PDB
  it names.
- `hexcavator part`: one library, object, section, or COFF group, its symbols,
  and what it was built with.
- `hexcavator part <image> <name> --in <section>`: an object's or library's
  share of one section or COFF group; and `-- <base>`: a part before and after.
- `hexcavator size`: `--config-text` (a configuration without a file),
  `--list-sources --json` (with a configuration's own), `--addresses`, and
  `--source-filter` and several files with `--table`. A mistake in a
  configuration file is exit status 2.
- The LLVM bitcode in an object's section opens by its path, `a.o!/.llvmbc` or
  `a.o!/__LLVM,__bitcode`, and what a universal file has for one architecture
  as `lib.a!/arm64`, in every command.
- Static libraries (`.lib`, `.a`, `.rlib`) in every command and page, but
  cross-references: their objects laid out one after another, with each one's own
  debug information; one object of one as `core.lib!/parser.obj`. `hexcavator
  dump` shows each object, and an import library's imports. Objects have the
  tools that images have: Disassemble, Query Symbols, and Findings, say.
- `refs`, `why`, and `about` take an address, as `disasm` and `data` do. A name
  that several functions have (`static`, of several files) is no longer the first
  of them: their addresses are listed.
- .NET assemblies (and netmodules) in every command and page:
  methods, types, and fields' data by their metadata; source lines and locals'
  names from their PDBs, portable or Windows; IL by block, by
  source line, and as a graph; references as IL's tokens name them. What an
  assembly can't have, or its runtime decides (a layout, virtual function
  tables, inlining), is said, not shown as none. `hexcavator diff` compares
  methods by what their tokens name, not by the rows a build gave them.
- `hexcavator resources`, and the Resources page, of JARs, APKs, app bundles,
  AARs, and other packages: the manifest; an APK's or app bundle's resource
  table, each type's values by configuration; compiled XML as XML; pictures, text, and the other
  files that aren't code.
- `hexcavator deps`, of a .NET program: the shared frameworks it gets and the
  runtime's own files, the assemblies it and its libraries refer to, found as
  .NET (or .NET Framework) finds them, and the native libraries its P/Invokes
  name; a version that won't do, and types and functions that aren't there.
  `--dotnet-root` says where .NET is installed.
- .NET images compiled ahead of time (ReadyToRun): each method's native code
  has its own size, apart from its IL's, and so has each instantiation of a
  generic method. The disassembly shows a method's native code beside its IL,
  each piece under the IL it is of, with what the runtime must resolve before
  it first runs; `refs` and `at` know both, and `findings` has the generic
  methods with several instantiations.
- C++/CLI images: their native code and their IL together. Their PDB names the
  native code, and says which object each method's IL and each function is of;
  the methods and the metadata are named beside them (kind `il-code`). `disasm`
  lists each as what it is, and `why` and `refs` follow a call from managed code
  to native code and back.
- `hexcavator recommend` of a .NET assembly: the methods, types, and field data
  that nothing is seen to use, and what they take: what trimming
  (`PublishTrimmed`) would take away. Of a library, `--importers` gives the
  assemblies that use it.
- Programs that .NET compiled ahead of time without their IL (Native AOT):
  `info` says so, with the runtime's version and the assemblies they are made
  of, and `hexcavator dump dotnet` shows the types, members, strings,
  functions, and method tables they keep, stripped or not.
- .NET applications in one file (`PublishSingleFile`): `info` lists the files in
  the program, `size` charges each its bytes, as stored, and `deps` follows the
  assemblies among them as .NET's host does. Each opens in every command by the
  program's path, `!/`, and its own: `hexcavator size app.exe!/app.dll`.
- `hexcavator dump dotnet` (.NET Metadata, in the sidebar): a .NET assembly's
  metadata, each row of its tables with what it names; methods' IL; resources,
  with the values in `.resources` files; the native code of one compiled ahead
  of time, method by method, with its exception handlers; and a portable PDB. `hexcavator info --json` has
  what an assembly says of itself as fields, not only as text, and says what a
  portable PDB is.
- What a portable PDB has besides lines: `hexcavator sourcefiles --text` writes
  a source file's text if the PDB has it (and the pages show it, where the file
  isn't on this machine), or says where source link has it on the Web, as a
  Windows PDB's can too. The disassembly says which async method or iterator a
  `MoveNext` is the code of, and a method's constants; `dump dotnet --pdb`
  writes everything in the PDB.
- Java class files, JARs, and Android DEX files in every command and page:
  methods, fields, and the metadata of each, by class and package, with
  every byte of the file charged once; bytecode by block, with its handlers,
  source lines, and locals' names; references as instructions name them; and
  comparison by what methods do, not by their numbers. `hexcavator dump` writes
  them as `javap` and `dexdump` do, and lists an archive's entries. In a JAR, what
  the archive spends on each entry is apart, and the sizes of a compressed class's
  methods are said to be shares of its size, not measurements.
- LLVM bitcode (`.bc`: clang's `-emit-llvm` and `-flto` objects, wrapped or of
  several modules, and static libraries of those) in every command and page: functions, variables,
  and aliases, with every byte of the file charged once (the size of the IR,
  which is not that of the machine code it becomes); source lines, inlined
  functions, and types with their layouts from `-g`'s metadata; references,
  those to functions only declared included; IR as `llvm-dis` writes it, by block, by source line, and as a
  graph, with the parameters and locals its values are; and comparison by what instructions name, not by their numbers.
  `hexcavator dump` writes them as `llvm-bcanalyzer` and `llvm-dis` do. In a
  static library, bitcode counts by function, as native objects do. `init`
  lists the functions of `@llvm.global_ctors`, by priority.
- Android packages (APKs, app bundles, sets of APKs), AARs, WARs, EARs, and
  JMODs likewise: every byte of the archive charged once, to a class or method of
  its DEX files and of the archives in it, a native library, a resource, the
  signing block, or the padding that aligns them; `-d archs` has native libraries
  by what they are for. `hexcavator info` has a package's name, version, API
  levels, permissions, and signatures, its size as a file, and the least that it
  takes installed. `hexcavator findings` and `recommend`, and the page of them, say
  what wastes space in one: identical files, classes defined more than once, debug
  information, files that would compress, native libraries for other processors or
  not stripped; and which aren't aligned for 16 KB pages.
- `hexcavator size --constants-by-use` (**Constants by Use**, on the page):
  each entry of a class file's constant pool, and each string and id of a DEX
  file, as the class's, method's, or field's that alone uses it. `findings` has
  the constants nothing in a class file refers to.
- `refs` and `at` of a method of a Java class or a DEX file say which methods of the
  file override it, and which it overrides; in the listing, a call of a method of
  the file is a link to its listing.
- The image of a Java runtime (`lib/modules`, as `jlink` writes it) in every
  command and page: its classes and files by module, unpacked where they are
  compressed. A file in it opens by its path:
  `hexcavator dump lib/modules!/java.base/java/lang/Object.class`.
- `hexcavator signature` of a JAR or an Android package (and **Signature**, in the
  sidebar): each signer, its certificate, and whether the package is unchanged:
  each file's digest, and the files changed, missing, or not signed; an Android
  package's by the APK Signature Schemes v1, v2, v3, and v3.1, with the earlier
  keys that agreed to a new one.
- `hexcavator about` and `disasm` of a `native` method say which of the package's
  native libraries define it, for each processor, and by what name; `about` of a
  method with no bytecode no longer says that nothing has its name.
- `hexcavator deps` of a class file, a JAR, a DEX file, or an Android package: the
  native libraries its code loads by name (`System.loadLibrary`), which of them the
  package holds and for which processors, and what those load in turn.
- A file in a ZIP archive opens by the archive's path, `!/`, and its own, in every
  command: `hexcavator size app.apk!/lib/arm64-v8a/liba.so`.
- `hexcavator size --list-sources` says what each data source is in each format,
  and which have it; after a file, in its own. `-d inlines` reads a PE image's
  source lines from its PDB.
- `hexcavator data` and `disasm` take an address as well as a name: of a stripped
  image, the bytes there, the text and pointers recognized in them, and what
  refers to them.
- Libraries are named where the file itself says: a Mach-O image's debug map, and
  a Rust program's crates. Where nothing does, that is said, with what would.
- `--archive <lib.a>` (`size`, `part`, `about`, `at`, `symbols`, `budget`,
  `findings`, `export`): static libraries an image may have been linked with.
  Where nothing else says which library an object came from, its code and data
  are compared with theirs, a stripped image's too. What is found so is said to
  be likely (the same bytes) or possible (the same names alone, or the same in
  several). In the editor, `hexcavator.archives` has them for each binary.
- `hexcavator dump --json`: what a file holds (sections, symbols, relocations,
  imports, exports), the same for every format; of a static library, what every
  member does.
- `hexcavator vtables` finds virtual function tables in a stripped image built
  without type information (`/GR-`, `-fno-rtti`), by the code and data that
  hold their address. They are said to be likely tables, and have no class's name.
  With a stripped PDB, a lambda's table names its own functions among the
  identical ones folded with them.
- `hexcavator vtables` lists the destructors that GCC leaves null in an abstract
  class's table, which starts at the first of them; and, in a stripped image, a
  table no longer runs on into an array of functions after it.
- The functions found in a stripped x86 or x64 image are nearer the ones there
  are: import thunks and those of delay-loaded functions each, and neither
  jump tables, padding, nor parts of functions. In an ARM64 Windows image, a
  function whose frame is made after a test is one, not three.
- The thread-local variables an ELF or COFF object defines are among its
  symbols, with what refers to them.
- `hexcavator recommend --importers`, of a WebAssembly module: the exports the
  modules given don't import, and the functions kept for those exports alone;
  and what exception handling costs each function (in JSON, and on the Findings
  page), in both of WebAssembly's encodings of it.
- `hexcavator security` says a mitigation is not known where the binary doesn't
  show it (a stripped static program's stack canaries, say), and why, in place
  of "no". It checks more: Rust's overflow checks, in every format; code apart
  from data, the C++ library's checks, and Clang's CFI, in ELF; dependent load
  flags, shared sections, and /GS as the linker counted it, in PE; read-only
  pointers, relative RPATHs, and `FORTIFY_SOURCE`, in Mach-O; and whether a stack
  overflow runs into data, in WebAssembly.
- `hexcavator inlines --of <function>` lists each copy: where, and its bytes.
- `hexcavator export`: all of a binary's tables as SQL for SQLite, or as an
  Excel workbook; and `--xlsx` for every command that has `--json`.
- `hexcavator serve` writes a file only for a request with `"writes": true`.
- `hexcavator mcp` offers every command that answers a question to AI agents.

### In the editor

- A WebAssembly function's code by block, by source line, and as a graph, its
  locals named after the variables in them. Its addresses are offsets into the
  code section, as every other page and command has them.
- **Go to Symbol or Address…** (Ctrl+G in a page): any symbol, by part of its
  name, or the one at an address.
- Links are followed in the same tab, with **Back** and **Forward**; Ctrl+click
  opens another.
- Pages read a rebuilt binary again, and come back after VS Code reloads.
- No list is cut short: any length scrolls, sorts, filters, and is searched
  whole (Ctrl+F).
- **Everything Compared** for two builds, beside the size, function, finding,
  and type comparisons there were.
- **Layout Before and After**: select a type of two builds' types compared, and
  see what became of each of its members and holes.
- **Before and After**: what differs of a symbol between two builds: its size
  and place, its code by line, a datum's bytes; from a diff's symbols (⇄), its
  tables, and the pages of the symbols opened from them.
- The Symbols page by any of Bloaty's data sources, in any order and as deep as
  you like, in the tree and the map; its text filter by any level.
- **More…** on the Symbols page: custom data sources, from a Bloaty
  configuration file or defined there with their effect shown as you type; a
  source filter; more files, summed; and the debug information or map to use.
- Symbols' **Addresses** on the Symbols page, and shares by the **Larger** of
  the two sizes.
- A page for each section, COFF group, library, and object (▤); for an object's
  or library's share of one section; and for each before and after, in a diff.
- Findings and recommendations link to the symbols, classes, and files they
  name.
- **Save as Excel…** on every table, and **Copy Link to This Page**, for
  every page.
- **Function Templates**: what folding each one's identical instances would
  save, and which they are.
- For a Rust program: **Generic Functions**, **Panics**, and **Futures**, by what
  each costs.
- **Dependencies**: whether the binary loads, first; every library once, with
  its version, link time, checksum, and sizes; what a library exports beside
  what is imported from it; and what the process gets by all its modules'
  marks (shadow stacks, and the rest), with the ones that prevent it. The
  search order can be changed, to see what would load; the graph saved, and
  opened on another machine without the libraries; and compared with another
  build's or another machine's; and what the code loads by name as it runs
  (`LoadLibrary`, `dlopen`), as far as it shows. (`hexcavator deps`:
  `--search`, `--order`, `--save`, `--csv`, `--dynamic`, and `-- <base>`.) The
  page runs nothing; `hexcavator deps --run app.exe`, in a terminal, runs the
  program to see what it really loads, and a graph saved so opens here with
  what it did.
- Light and high-contrast themes: code and values legible in each.

### What it reads

- Everything on PE, ELF, Mach-O, and WebAssembly alike: virtual function
  tables, pointers, string literals, comparisons.
- Rust: enums with their variants, from DWARF and PDBs; types, functions, and
  variables spelled as Rust spells them; and the vtables of trait objects.
- .NET images by type, namespace, and member.

### Fixed

- The first page opened could stay at "Running hexcavator…" for good. A page
  whose tab moves to another window is drawn again there.
- The page of a function's code calls it what the other pages do (`run(int)`,
  not `_run`), in ELF, Mach-O, and WebAssembly files.
- Zero-filled data (`.bss`) takes no bytes in the file, in ELF, Mach-O, and
  WebAssembly as in PE.
- Sizes agree with Bloaty's on the real programs compared, but where the
  README says why not.
- C++ types are spelled as C++ spells them (`void (*)(int)`, `T&&`,
  `char* const`, `wchar_t`), in functions' names, layouts, and data.
- `hexcavator sourcefiles`, and sizes by source file and line: a PDB's inlined
  code is the file's it was written in, as DWARF's is, not its caller's.
- A PDB's global variables have their object and library, on the Symbols page.
- `hexcavator info`, of a Mach-O file: its kind, what it needs, and the system it
  is for.
- **Dependencies** names every symbol a library lacks, not the first eight.
- `hexcavator diff` says which parts it couldn't compare, in place of calling
  them the same.
- A Rust program for Linux, macOS, or WebAssembly built with
  `debug = "line-tables-only"`: its functions have their whole names
  (`core::ptr::drop_glue<shop::Order>`, not `drop_glue<shop::Order>`), an
  incremental build's code is its crates', and its trait objects' vtables are
  found. What is inlined, which has no symbol, is told apart by its file. So are
  C++'s functions, built with Clang's `-gline-tables-only`.
- C++ programs built with GCC: a function whose seldom run part is apart has its
  own name (only that part is a `Block of code in` it), a lambda is named by the
  function it is in, and a variadic function's `...` is that. Code by namespace
  no longer counts templates, vtables, and those parts as `[global]`.
- `hexcavator recommend` no longer takes a program that GNU ld linked to have had
  its identical functions folded, for a function of the same name being called;
  and a function inlined in many units is one, with the saving that makes.
- What only the loader or the unwinder uses (`_DYNAMIC`, the global offset table,
  what `catch` names, code reached by exceptions alone) isn't unreachable.
- Code of a program built with Clang's `-gline-tables-only` has its source lines
  in `hexcavator symbolize` and the debugger's stacks also where nothing is
  inlined into its function, which such line tables don't describe.
- What makes a C++ header's variable (`__cxx_global_var_init`) is of the compile
  unit whose copy the linker kept, and starts at the variable's line, not at
  line 0 of any unit that has a copy; `hexcavator init` says where each is.
- Visual C++ programs: a member function of a class in an unnamed namespace, or
  of a lambda or a class local to a function, is named once, as the linker names
  it (`` `anonymous namespace'::C::f ``, `` `f'::`2'::<lambda_1>::operator() ``),
  not after its class spelled in another way; its class goes by that name in
  `hexcavator types` too. Code by namespace counts these under their namespaces.
- The source of a function that identical code folding merged with others is its
  own, not that of whichever was linked last; where a compile unit has several of
  them, nothing says which lines are whose, and none is given.
- A function of an x64 or ARM64 PE image is found by its short name, or part of
  it: its unwind data, listed under the same name, no longer makes the name
  ambiguous.
- A function's static variable is found by its own name (`table`, for
  `table (in int f(int))`); where several functions have one, they are listed.
- A function that only calls another, or starts by it, is said to be where it
  opens, not at its first line with code.
- x64 programs: a table that code indexes from 1, by its offset from the image's
  address, is no longer called unreachable.
- `init` is several times faster on a program with many initializers.
- `about` a function that shares its name with others (`static` ones of several
  files) gives its own bytes, not all of theirs together, and lists the others,
  each to be asked for by its address.
- A function described by DWARF that starts with code inlined into it is said to
  be defined where it is, not where that code is.
- `relocations` names what no symbol does by its object: `[.rdata of shop.obj]`.
- A unit's language is C++17, C++20, or C17 where its compiler says so: DWARF 5
  has nothing past C++14 and C11, and `hexcavator` says "or later" of those.
- A Rust `static` of a Linux program built with line tables only
  (`debug = "line-tables-only"`, the standard library's too) is its compile
  unit's, where the symbol table proves it: its crate has only one unit, or
  its symbol is among the unit's own.
- `hexcavator diff` compares more of two images' DWARF: macros, source files'
  MD5 sums, and the indexes (`.debug_names`, `.debug_aranges`,
  `.debug_pubnames`, Apple's), each by what it says, wherever it is.
- `hexcavator security`: ARC is what an image's Objective-C classes say, not
  what it calls; an entitlement that is `false` isn't one it has; MinGW's stack
  canaries, and those of a static ELF program's code, are found; and an object
  isn't said to lack what its link decides.
- Many crashes on damaged files, found by fuzzing.

## 0.0.11

The releases up to this one are described at
https://github.com/turbonop/turbonop-utilities/releases.
