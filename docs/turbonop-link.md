# turbonop-link: plan

turbonop-link is a PE/COFF linker that takes `link.exe`'s command line and
does what `link.exe` does, as fast as the machine allows: every core busy,
no pass that could overlap another waiting for it. It is written in Rust,
as the rest of this repository is.

## Status (2026-11-27)

- Started. The command line is read as `link.exe` reads it
  (`crates/link/linker/src/args.rs`, `config.rs`): words, response files,
  `LINK` and `_LINK_`, `.drectve` directives, and every option in
  `link.exe` 14.52's own option table (known, ignored, or "not yet").
- Two prongs run in parallel:
  1. **The linker** (this document): native COFF objects and libraries to
     an x64 image, then its PDB.
  2. **LTCG** (`docs/turbonop-link-c2.md`): the interface between
     `link.exe` and `c2.dll`, learned from Microsoft's public symbols
     and a logging stand-in for `c2.dll`. turbonop-link now drives `c2.dll`
     itself: `/GL` objects linked with `/LTCG`, on the command line or in
     libraries, run as `link.exe`'s LTCG builds do (C, C++ with
     exceptions and virtual calls, `/GL` with native objects, a `/GL`
     DLL).

## Scope

- **Everything `link.exe` does for native user-mode images.** Not kernel
  mode, not `/CLR`, not WinMD.
- **x64 first, then ARM64 and x86** (see "ARM64" and "x86"). The design
  keeps ARM64EC and ARM64X in mind (machine-specific code is relocations, thunks, and
  unwind data).
- **No LTCG in the first version, but designed for it.** `c2.dll` takes
  the `/GL` objects and gives back COFF; the link waits on it only for
  what needs its output, and everything else (native objects, libraries,
  the PDB's types from native objects) goes on meanwhile.
- **No PGO in the first version.**
- **Thin libraries** (`!<thin>`, as `llvm-lib /llvmlibthin` writes them,
  and Chromium builds every library) are read as lld-link reads them:
  each member from its file, named against the library's directory, and
  the link is the one the regular library of those members gives. (link.exe
  can't read them: LNK1107.) A member's file missing is LNK1181, and stops
  the link. Incremental relinks never trust a thin library's time stamp:
  its members change without it, so they are hashed each time.
- **Incremental linking:** `/INCREMENTAL` is accepted and ignored, as
  lld-link does, for now. The plan is a real incremental link for debug
  builds, proven equivalent to a full link by a tester and a fuzzer
  ([turbonop-link-incremental.md](turbonop-link-incremental.md)).
- **Faster than lld-link by a wide margin.** mold is several times faster
  than lld on ELF; the same is the aim on PE, with the PDB (where
  `link.exe` spends most of a large link's time) the largest part.

## Messages

A diagnostic has link.exe's number (`LNK2019`), is said when link.exe says it,
and names what it is about in the same form (`a.obj : error LNK2019: ...`), so
that build tools and `/IGNORE` work as they do with link.exe. **Its text is
our own.** Microsoft's wording isn't ours to copy: not into the code, the
tests, the documents, or recorded test data. Only what nobody could word
otherwise (a syntax error in an option, a file that can't be opened) may read
alike. turbonop-lib follows the same rule.

## Its own options

turbonop-link takes link.exe's command line, and reads the environment
variables link.exe reads (`LINK`, `_LINK_`, `LIB`, `PATH`, `LINK_REPRO`), and
no others.
Its own options are `/TURBONOP:<setting>` (in any case):

| Setting | Means |
|---|---|
| `c2=<path>` | the LTCG back end (`c2.dll`), in place of the one beside the `link.exe` or `cl.exe` found on `PATH` |
| `threads=<n>` | how many threads (default: every processor; 1 links on one) |
| `in-process` | link in this process, with no worker process (for debugging; on the command line, or in `LINK` or `_LINK_`) |
| `ltcg-keep=<path>` | write the LTCG back end's object there, as linked (for study) |
| `ltcg-keep-raw=<path>` | the same, as the back end gave it, before its sections are put in link.exe's order |

`/TIME+` prints the phases in more detail, the PDB's too.

## Repro cases (`/LINKREPRO`)

`crates/link/linker/src/repro.rs`. What link.exe 14.52 does, measured, and
what turbonop-link does:

- **`/LINKREPRO:dir`** (or the `LINK_REPRO` variable; the option wins,
  `/NOLINKREPRO` turns either off). `dir` must exist: else LNK1144 (`LINK_REPRO
  names what can't be opened: '<dir's full path>\link.rsp'`) and no
  link. It is not emptied first. The case is made whatever the link's
  outcome (an unresolved symbol too): the link notes each file it reads
  (`repro::Reads`), and the case is made after it, the copies on every
  core (`std::fs::copy`: a hard link would change when the build rewrites
  an input in place).
- **Lines:** `LINK : writing a LINK_REPRO case to '<dir as given>'`,
  then `Copying: <file>` for each copy: as the link opened it (as given,
  or a library's path where it was found, `LIB`'s `...\10\lib\...` as
  is), a type server's full path in lower case. link.exe copies as it
  reads: the options' files, the inputs, then default libraries and type
  servers as found. Its type servers come wherever its threads open them
  (they move from run to run); turbonop-link copies them last, in the
  order of the objects that name them.
- **Copies:** every file read: objects, libraries (the command line's, and
  the default libraries found by search), `.res` files, `/DEF`,
  `/NATVIS`, `/ORDER:@file`, `/SOURCELINK`, `/BASE:@file`,
  `/MANIFESTINPUT`, `/WHOLEARCHIVE:lib`, `/DEFAULTLIB:lib`, and each type
  server an object's debug information names (`vc140.pdb`,
  `libcmt.amd64.pdb`; read only with `/DEBUG`). A file is copied once; a
  second file of a name already taken is `b.2.obj`, a third `b.3.obj`.
- **`link.rsp`:** UTF-16LE with a byte-order mark, each argument in double
  quotes on a line ending CR LF. First the options, in order (`LINK`'s,
  the command line's with response files expanded, `_LINK_`'s):
  `/LINKREPRO`, `/LINKREPROTARGET`, `/LINKREPROFULLPATHRSP`,
  `/NOLINKREPRO` and `/LIBPATH` dropped; those naming a file read
  rewritten to its copy, the option's name in lower case (`/def:.\x.def`,
  `/order:@.\order.txt`, `/base:@.\bases.txt,b`,
  `/wholearchive:.\user32.lib`, `/defaultlib:.\gdi32.lib`); those naming a
  file written rewritten to its file name (`/out:.\x.exe`, `/pdb:`,
  `/map:`, `/implib:`, `/ilk:`, `/manifestfile:`, `/pdbstripped:`); the
  rest as written. Then the inputs, in the command line's order (objects
  and libraries mixed as given), as `.\name`, then the `/WHOLEARCHIVE`
  libraries no input is. Default libraries are copied but not named: the
  case's directory is searched first. Last, for each type server,
  `/pdbmap:<where it was found: full path, lower case>=.\<its copy>`.
  (link.exe's `/pdbmap` lines come wherever its threads happen to be;
  turbonop-link's after the inputs.)
- **`env.setting`:** the environment block, `NAME=value` lines ending CR
  LF, in its order, the hidden `=C:=C:\...` variables too. link.exe's is
  ANSI; turbonop-link's is UTF-8 (the same for ASCII). It holds whatever
  the environment holds, secrets included.
- **`/LINKREPROTARGET:name`:** the case is made only if the output's full
  path is `name` or ends with `\name` (case aside): `x.exe`, `out\x.exe`,
  the full path; not `7.exe`, `zzz\x.exe`, `out\..\out\x.exe`.
- **`/LINKREPROFULLPATHRSP:file`:** `file` (written as `link.rsp` is)
  lists the options naming a file read, each with its full path
  (`/BASE:@file,key` without its key: link.exe's), then the inputs' full
  paths (not the default libraries). With a repro case made as well, also
  `/pdbmap:<server>=<server>` for each type server.
- **`/ONFAILREPRO:dir`:** a failed link's case, in
  `dir\<output's stem>\{GUID}` (made if need be). link.exe links again
  for it, with `/noonfailrepro /nologo` after its words (which its
  `link.rsp` holds, `/ONFAILREPRO` kept), saying so and printing the errors again;
  turbonop-link makes the same case from the failed link, without linking
  again. `/ONFAILREPRO` alone: LNK1146.
- **`/pdbmap:from=to`** (undocumented): a type server that would be read
  from `from` (as an object names it, or where it is looked for beside its
  object or library; a full path, case aside) is read from `to`. It makes
  a case link again where the original type servers aren't.
- `LINK_REPRO_NOCLEAN` changes nothing measured; it isn't read.
- Not done: link.exe's `/PDBSTRIPPED` in `link.rsp` is named by a new GUID
  (`/pdbstripped:.\{GUID}.pdb`), turbonop-link's by the file's name; a
  command line turbonop-link rejects before linking (an option it doesn't
  support yet: `/BASE:@file`) makes no case, where link.exe's has the
  options read up to its error. link.exe's incremental relink copies only
  the PDB; turbonop-link makes a whole case (and links fully, not by a
  patch).

A case links again from inside its directory, `turbonop-link @link.rsp` (or
`link.exe @link.rsp`): turbonop-link's and link.exe's cases of the same
link give turbonop-link the same image, byte for byte, as the original
link (with `/Brepro` and `/PDBALTPATH:%_PDB%`, which keep the case's
directory out of the image).

## Design

The ideas come from mold (MIT, Rui Ueyama) and wild (MIT or Apache-2.0,
the Wild Linker contributors), both linkers in Rust for ELF; credit is
given where an idea is taken, and any ported code keeps its notice. wild
has an early COFF back end (x64, no imports, base relocations, `.pdata`,
exports, or PDB yet); turbonop-link is its own, on this repository's crates
(PE, COFF, archives, CodeView, PDB, `/GL` objects).

- **Inputs are mapped, never copied** (`turbonop_mmap`); small files may be
  read instead, if mapping them costs more (to measure).
- **Libraries are read by their index.** A Microsoft library's second
  linker member indexes every symbol by member; turbonop-link parses a member
  only when the link needs one of its symbols. (Neither mold nor wild uses
  the index: they parse every member. Import libraries such as
  `kernel32.lib` hold thousands of members, of which a program uses few.)
- **Determinism from order, not from scheduling.** Each loaded file gets
  its place in command-line order (mold's priorities, wild's contiguous
  ID ranges); every choice (which definition, which COMDAT copy, the order
  of sections) is the lowest place among the candidates, which is the same
  whatever the threads did. Output never depends on a hash's seed or a
  map's order.
- **Symbols are interned in two phases** (mold's `SymbolTable::gather`,
  wild's buckets): each thread hashes its files' names once and bins them
  by shard; then each shard is filled by one thread, with no locks.
- **Resolution by rank:** a definition's rank (strong, weak external,
  common, lazy in a library) and its file's place, compared as one number;
  the least wins (mold's `rank << 32 | priority`). COMDAT selection
  (`IMAGE_COMDAT_SELECT_*`) is done the same way, per COMDAT.
- **The output is sized first, then written by every core at once into
  disjoint parts of one buffer** (mold's `split_ranges`, wild's
  `split_output_by_group`): `split_at_mut` gives each input section its
  own `&mut [u8]`; relocations are applied in place. No `unsafe`.
  Whether the buffer is a mapped file or memory written with positioned
  writes is measured per volume (NTFS, ReFS, Dev Drive).
- **The PDB is written alongside the image** (mold's `Background`), its
  types merged in parallel (hashes in parallel, then one deterministic
  pass that assigns type indices: lld's GHASH).
- **No time spent tearing down:** inputs and tables are dropped by the
  process's exit, not freed one by one.
- **mimalloc**, as every program here.

### Pipeline (x64, no LTCG)

1. Read the command line; read `.def`, `/ORDER`, `/NATVIS` files.
2. Map the inputs (in parallel); identify each (object, `/bigobj`, `/GL`
   object, import object, library, `.res`).
3. Parse the objects (in parallel): sections, symbols, directives.
   Directives add libraries, exports, alternate names, and more, in
   object order.
4. Resolve symbols: intern, then rank. Undefined symbols that a library's
   index defines load that member (in parallel, a wave at a time, until
   nothing new is needed), in `link.exe`'s order: the libraries searched
   in command-line order, then default libraries; a symbol from the first
   library (in that order) that defines it.
5. COMDAT selection; `/ALTERNATENAME` and weak externals; commons.
6. `/OPT:REF` (a parallel mark from the entry point, exports,
   `/INCLUDE`s, and what's always kept); `/OPT:ICF` (iterated hashes of
   COMDAT functions and their references, as mold's ICF).
7. Synthesized sections: imports (`.idata`: directories, lookup tables,
   names, the IAT; thunks for functions), delay-load imports, exports
   (`.edata`), base relocations (`.reloc`), resources (`.rsrc`), the load
   configuration's tables (`/GUARD:CF`'s, `/GUARD:EHCONT`'s), the debug
   directory, `.pdata` sorted.
8. Layout: sections by name, `$` suffixes sorted (`.CRT$XCA` before
   `.CRT$XCU`), `/MERGE`s, `/SECTION` attributes, `/ORDER`; addresses.
9. Write: headers, then every input section copied and relocated, every
   synthesized one built, in parallel; the PDB in parallel with all of it.

## Identical output

The goal: the image turbonop-link writes is byte for byte the image
`link.exe` writes from the same inputs and options (with `/Brepro`, or
with time stamps and GUIDs set aside); the PDB is logically the same
(the same types, symbols, lines, and so on), not necessarily the same
bytes. Every deliberate difference is listed here. The oracle is a
logical diff of images and PDBs (`hexcavator`, in progress).

What `link.exe` does, learned from its images (its `coffgrp` debug entry
lists every COFF group with its address and size) and by experiment:

- **`/FIXED`, `/DYNAMICBASE`, `/HIGHENTROPYVA`:** an x64 image's
  `HIGH_ENTROPY_VA` is on unless `/HIGHENTROPYVA:NO`, even with
  `/DYNAMICBASE:NO` or `/FIXED`. An EXE's `/DYNAMICBASE:NO` is `/FIXED`
  (no relocations) unless `/FIXED:NO`; a DLL's isn't. `/FIXED` and
  `/DYNAMICBASE` both given, as they last are, is LNK1295, even with
  `/PROFILE`. Otherwise `/PROFILE` keeps the relocations, with LNK4075
  if `/FIXED` was given. An image whose only addresses are absolute
  symbols' has a `.reloc` of one block without entries, at page 0.
- **What can't be the image** (`base_address`):
  - LNK1246 as soon as the first object gives the machine, before an input
    after it that can't be opened: `/SAFESEH` but on x86; `/FIXED` or
    `/DYNAMICBASE:NO` on ARM64. x86's `/HIGHENTROPYVA` is LNK1246 too, once
    the symbols are resolved. ARM64's `/LARGEADDRESSAWARE:NO` is LNK4075
    and not taken.
  - The base: LNK1224 if it isn't on 64 KB, is 2 GB or more with x64's
    `/LARGEADDRESSAWARE:NO`, or 4 GB or more on x86; LNK1355 below 4 GB on
    ARM64, where x64 is only warned (LNK4281).
  - LNK1249 if the image, laid out, ends past 2 GB when it isn't large
    address aware, 3 GB on x86 when it is, or 64 bits.
  - LNK1201 if the PDB can't be written or the file there isn't a PDB: after
    the unresolved symbols, before anything is written.
- **Associative COMDATs** name an earlier section: LNK1243 for the section
  itself, a later one or none, and for selection 8 (a symbol's; LNK1235 in
  link.exe when the symbol exists).
- **Libraries:** the command line's first, in order, then the default
  libraries in the order objects name them; each searched for what is
  undefined, passes repeated. A library's members load in the order
  the symbols that need them were first seen (not by offset).
- **Groups in a section:** sorted by full name (`.CRT$XCA` before
  `.CRT$XCU`), sections merged in sorting among the section's own
  (`.00cfg` before `.CRT` before `.rdata` before `.xdata` in `.rdata`);
  except `.idata$5` (the IAT) first and the rest of `.idata$` last. The
  export directory (`.edata`, an empty group without exports) follows
  the inputs' groups, among the last ones by name (after `.didat$`,
  before `.idata$` but `$5`, before uninitialized data); its directory
  entry's size is rounded to 4 bytes unless it is last in its section; then
  link.exe's `.rdata$voltmd` and `.rdata$zzzdbg` each go before the
  first group whose name sorts after theirs (a DLL without imports or
  unwind data: `.rdata`, `.edata`, `.rdata$voltmd`, `.rdata$zzzdbg`;
  with unwind data: `.rdata`, `.rdata$voltmd`, `.rdata$zzzdbg`, `.xdata`,
  `.edata`).
- **`/ORDER:@file`:** each line a decorated name (x86's C names without
  their underscore), `;` starting a comment; the functions named go
  first in their group (each group apart: a `.text$mn` function stays in
  `.text$mn`), in the file's order, the rest after them as they were;
  each function's associative sections (its unwind data) move with it.
  A name no external symbol defines (a static function's too) is
  LNK4037, `file : warning LNK4037: 'name' is listed in the order file, but isn't in the link`.
- **`/FUNCTIONPADMIN[:n]`:** `n` bytes of `int3` (6 on x64, 5 on x86
  without a number) before each section that starts with a function (a
  symbol at offset 0 whose type is a function's: a COMDAT or not, an
  external or a static), then the section's alignment; and before
  import thunks, delay-load thunks, and tail merges. None before an
  assembler's code (its symbols have no type), nor before a section
  whose function isn't at its start. A group starts as aligned as its
  sections; the padding before its first counts from the end of what is
  before it, so that section is at the group's start or past the padding,
  aligned only as it asks.
- **Imports:** built from the import libraries' own pieces (each short
  import's slots, the import descriptors, the null thunks), which sort
  by member name (the DLL's: byte order, upper case first): the IAT, the
  lookup tables, and the names (each DLL's hint/names, then its name)
  are in that order. The import directory is in the order each DLL's
  first import was loaded.
- **The library walk:** for each library, the undefined symbols in
  order; a member is loaded as soon as one is found (what it leaves
  undefined joins the end of the list and is reached in the same walk).
  `_load_config_used` is asked for only once the rest is resolved, in a
  last round. A member's directive `/INCLUDE`s join the list after its
  own symbols (libucrt's `_file.obj`'s `__acrt_stdio_initializer` is
  searched for after its `__pioinfo`). The command line's `/INCLUDE`s,
  then its `/ENTRY`, are before every object's names; an inferred entry
  point, or a directive's, after them. The exports join the list, by the
  names they are exported by, only when the walks find nothing more (those
  a member's directive gives too), and then the weak externals' defaults
  and the alternate names.
- **Function overrides:** a name ending in `_$fo$` (`memcpy_$fo$`,
  `_guard_check_icall_$fo$`) is never searched for; if nothing defines
  it, it is the image base (RVA 0: a `REL32` to it reaches the image's
  start, an `ADDR64` is the base with a base relocation), even with an
  `/ALTERNATENAME` for it, and it is no error. Only that suffix:
  `f$fo$` and `f_$fo_bdd$` are ordinary names.
- **Alternate names and weak externals** (found with lld's COFF tests,
  [docs/turbonop-link-lldtests.md](turbonop-link-lldtests.md)): a library's
  definition still replaces an `/ALTERNATENAME`'s alias (its target is
  then not needed); a regular weak external of a name wins over an
  anti-dependency of it, whatever their order; neither a weak external's
  default nor an `/ALTERNATENAME` target may be an anti-dependency's
  alias (the name stays undefined). A weak `main` or `WinMain` counts for
  the subsystem and the entry point.
- **Locally imported symbols:** `__imp_x` that nothing defines while `x`
  is defined is a pointer to `x` the linker adds after the debug directory
  in the `.rdata` group (8 bytes, a base relocation), listed as
  `<linker-defined>`; LNK4217 when a function refers to it, LNK4286
  otherwise.
- **Sections of one name, other attributes** stay apart (LNK4078: a
  read-only `.CRT` and a writable one are two sections). `/MERGE` moves
  only the first section of its name; `/SECTION` sets every one.
- **The sections' order** is link.exe's: code first, then uninitialized
  data, then initialized data (then `.rsrc`, then what is discardable).
  Within each, link.exe's own sections first (`.bss`; `.rdata`, `.data`,
  `.pdata`, `.tls`), then the rest as the link meets them (in input
  order, a discarded section's name too, the linker's own where it makes
  them), then those a `/MERGE` made. So an object's code section of its
  own (a driver's `PAGE`) follows `.text`, and a `#pragma bss_seg`
  section comes before `.rdata`. A section `/SECTION:x,!P` pins comes
  first of all, `/DRIVER` or not. BaseOfCode is the first section's
  address, whatever it holds.
- **What isn't in the image:** `.debug`, `.debug$...`, `.chks64` and the
  `/GUARD` tables' sections. DWARF's (`.debug_info`...) are, as any.
- **`/MERGE`** is carried out as link.exe does it (`merge.rs`): in the
  order given, over the sections that exist (the inputs', and those
  link.exe always has: `.rdata`, `.data`, `.bss`, `.pdata`, `.edata`,
  `.xdata`, the `/GUARD` tables', `.debug`). A merge into a section no
  input has makes it, with the source's attributes; the destination
  keeps its memory attributes and takes the stronger contents (code over
  initialized data over uninitialized), and with them its place in the
  order. Diagnostics, as link.exe's: LNK4254 (attributes that differ; not
  for read-only data into code), LNK4253 (merged already; link.exe's own
  `.xdata` merge, after the command line's, says it too), LNK1145 (a
  cycle, about the merge that closes it), LNK1272 (`.idata`, `.didat`,
  `.rsrc`, `.reloc`), LNK1184 (a `$` in a name). Uninitialized data
  (`.bss`) goes where `.data` goes, after the inputs' groups, unless
  either has become code or `.data` went into `.bss`; merged by name, it
  is a group as any, its zeros in the file. The function table goes
  wherever `.pdata` went (the exception directory follows it). LNK4210
  warns of a `.CRT` section in the image, about each object with a `.CRT`
  contribution (a library member as `lib(member)`), in the contributions'
  order. LNK4078 ("another section '.foo', with attributes of
  its own (C0300040)") is said as each object loads, after its
  directives' messages and before its symbols' (LNK2005, LNK4006): for
  each set of attributes a section name (before any `$`) hasn't had yet,
  after its first, about that object, with that section's raw
  characteristics. Alignment and the COMDAT, info and remove flags don't
  count; a library member's come after the command line's objects. The
  image is the same with or without it.
  link.exe's own placings in `.rdata` (`.edata`, `.00cfg`, the `/GUARD`
  tables', the TLS template's) come after the command line's merges, each
  silent; one that closes a cycle is LNK1145 for its source
  (`/MERGE:.rdata=.00cfg`: `.00cfg`). The TLS template's is of wherever
  `.tls` went, and changes no attributes: `/MERGE:.tls=.x` takes `.x`
  into `.rdata` (`.tls=.text` takes the code there, `.rdata` staying
  read-only data), and `.tls=.rdata` is LNK1145 for `.rdata`.
- **Where link.exe's own contents go** follows the attributes that
  `/MERGE` and `/SECTION` leave:
  - `.xdata` and `.edata` go to `.rdata` only if it has their attributes;
    else they are sections of their own (`/SECTION:.rdata,RW`).
  - `.idata` (with `.00cfg`) is a section of its own when `.rdata` was
    merged into a writable or executable one: that one alone counts, not
    where a later `/MERGE` took it.
  - `.00cfg`, with `/GUARD`'s tables and no import loaded (in the image or
    not; delay-loaded ones don't count), is a section of its own.
  - Imports loaded, none of which is in the image, leave their `.idata`
    groups, empty.
  - The delay-load address tables (`.didat$5`) go where `.data` goes, or
    with `/GUARD:CF` to a `.didat` of their own, after `.pdata`.
  - `.bss` follows `.data` only if both have the same access.
  - An `.edata` the command line merged is a group as any, by its name.
    The export directory's size reaches to what follows it.
- **Inputs:** an object named twice is taken once (LNK4042); NULs
  separate directives as spaces do; an external absolute symbol defines
  its name; `/WHOLEARCHIVE[:lib]` loads every member (a `/WHOLEARCHIVE:lib`
  not among the inputs is one); an input that can't be read stops the link
  (LNK1xxx); a long section name with no string table is LNK1328.
- **Damaged objects** (`object::damage`), each kind with its error:
  - LNK1107 "cannot read at 0xN" for headers past the file's end (N the
    file's size), or a section's contents or relocations (N where they
    end; not the relocations of what isn't in the image).
  - LNK1235 for a symbol table past the end, a symbol in a section past the
    last, a name whose offset isn't in the string table, and a relocation
    to a symbol past the last. LNK1106 for a string table past the end, or
    none after a symbol table.
  - An empty file is LNK1136.
- **Relocations that can't be applied** (`bad_fixup`): LNK1430 past the
  section's end and LNK1190 for a type that isn't one are fatal, the first
  said alone. LNK2013 (out of reach), LNK2014, LNK2040 (not the
  instruction it is for) and LNK2048 are errors, then LNK1165.
- **`/FORCE`:** unresolved symbols are reported and linked to the image
  base (LNK4088); a discardable section's reference to a discarded symbol
  (DWARF's) is left as it is. An import library past 65,535 objects (three
  and one per export) is LNK1189, even with `/NOIMPLIB`.
- **`/LIB`** first on the command line runs turbonop-lib (beside turbonop-link);
  `/HELP`, `/?` or no arguments print the usage.
- **Groups' alignment:** a group starts at the largest alignment of its
  contributions (an 8-byte `.bss` starts on 16 when another `.bss` of the
  group wants 16). Uninitialized groups (`.bss`) come after the rest.
  Padding after code in a code section is `int3` (0xCC), after data merged
  there zeros. A group
  whose every section `/OPT:REF` discarded is kept, empty, and still
  starts at their alignment: guard_support.obj's 128-byte-aligned
  `.rdata$CastGuardVftablesA` and `C` put the next group (`.rdata$r`,
  `.rdata$T`, `.rdata$voltmd`) on 128 bytes. A discarded section counts
  in a group that keeps others too: LIBCMTD's `.rdata` starts on 32
  bytes though nothing kept in it wants more than 16.
- **Commons** go at the end of `.bss`, module by module: the command
  line's objects, then each library's, the last loaded first in each, and
  last those of the code generated for `/GL` objects. Each
  is the first object's that declares it, though a later one's is larger,
  and an object's go from its last symbol to its first.
- **What link.exe adds to `.rdata`:** the volatile metadata
  (`.rdata$voltmd`, 24 bytes, `__volatile_metadata`, for x64's load
  configuration but in every x64 image, with no load configuration
  too); the debug directory, at the end of the
  `.rdata` group; its data in `.rdata$zzzdbg`: the `coffgrp` list (each
  non-empty group's address, size, and name, after a zero signature),
  in room for every group something is in, empty ones too (an
  assembler's empty `.gssep$x` and `.gsspr$y`: the debug entry's size is
  the list's, the rest zeros), and, with
  `/Brepro`, the `repro` entry (32, then a 32-byte hash whose last 4
  bytes are the time stamp); with the CET options, last, an
  `EX_DLLCHARACTERISTICS` entry (type 20) of 4 bytes: `/CETCOMPAT` 1,
  `/CETCOMPATSTRICT` 2, `/CETIPVALIDATIONRELAXED` 4,
  `/CETDYNAMICAPISINPROC` 8 (each `:NO` clears its bit; no entry if none
  is set). The hash, as link.exe's `IMAGE::Normalize`
  computes it: SHA-256 of the whole image with every time stamp (the file
  header's, each debug directory entry's, the export directory's) and,
  with a PDB, the CodeView record's GUID and age set to all ones, and the
  repro entry's length and hash to zeros; then its last 4 bytes are every
  time stamp and its first 16 the PDB's GUID (the age as it was).
  `/GUARD`'s tables (`.gfids$y` and the rest)
  are empty groups of `.rdata`.
- **ICF:** folds code (only the C/C++ compiler's: an assembler's
  identical functions stay apart), unwind data (`.xdata`), a function's
  C++ EH `FuncInfo` (associative read-only data that defines a
  `$cppxdata$` symbol, in `.rdata`), and vtables (a
  COMDAT named `??_7`: LLVM's `CheckAllNode` and `CheckAnyNode`'s, once
  their destructors fold), not other read-only data however identical
  (`??_8` vbtables, `??_R` RTTI, string literals, constants). The copy
  kept is the first, at the largest alignment of its class (main's
  unwind data on 8 when handlers.obj's, on 8, folds into it). A folded
  function's `.pdata` goes, even when it hangs off an unfolded parent (a
  C++ funclet's). Copies are the same only if their unwind data names
  the function the same way: by a label in it (`$LN4`, as cl writes it
  for an external function), by its own static symbol (a static
  function), or by its own external symbol; LIBCMTD's static
  `ReadNoFence64` doesn't fold into cpp.obj's identical `_Bit_cast`.
  Likewise a reference to another function counts by the kind of symbol
  that names it as well as by what that function folds to: a jump
  through an external symbol and one through a static symbol stay apart
  even when their targets fold (LLVM's static `get_deleter`s). And by the
  type the referring object gives that symbol: a call through a function
  symbol (type 0x20) and one through a symbol of no type stay apart, the
  same function as they name (std's drop glue for `ThreadInit` calls
  its own `Arc<Inner>::drop_slow`, a function; procupine's copy calls it
  as rustc writes undefined symbols, of no type). A function with an
  associative section other than code, unwind data (`.xdata`, `.pdata`),
  debug information and a `FuncInfo` never folds, however identical, nor
  does that section: link.exe tells associative data by the names of the
  symbols defined in it, and of read-only data folds only a section that
  defines a `$cppxdata$` (or `??_7`) symbol, at any offset, of any type
  (not `$ip2state$`, `$stateUnwindMap$`, `$tryMap$`, `$handlerMap$` or
  any other name). LLVM's jump tables, an associative `.rdata` with no
  symbol but its section's, keep std's `decode_error_kind` apart from
  its copy in another crate; so does any writable associative data.
  Under `/DEBUG` only, functions fold only with as many associative debug
  sections (`.debug$S`, `.debug$T`, `.debug$F`; neither their contents
  nor their places among the other associative sections count): std's
  `Error::provide`, a `ret` with a `.debug$S`, stays apart from the
  allocator shim's `ret`, which has none, though without `/DEBUG` they
  fold. (Found on rustc's links: with these three rules, and #295 for
  rustc's raw-dylib import descriptors, every optimized Rust link of this
  repository's crates is byte-identical to link.exe's.) Dynamic
  initializers and atexit destructors (`??__E`, `??__F`) never fold,
  whatever their group; other functions fold across groups (a `.text$di`
  copy with a `.text$mn` one), the copy kept the one first in the image
  (its group by name, then the link's order), and a group whose every
  section folded away stays, empty and aligned (its padding before it, at
  the end of the section, zeros rather than `int3`). Import thunks are in the `.text$mn` group.
- **The imports within one DLL** are in `qsort`'s order: link.exe's
  `SortPGRPByPMOD` sorts each `.idata` group's contributions with the
  C runtime's `qsort` and `CompareIdataPCON`, which compares the DLLs'
  file names (case-sensitive), then section and module flags, and
  otherwise returns 0 (so `qsort`, not stable, decides). turbonop-link sorts
  the same array with a port of the UCRT's `qsort`. The array holds every
  import that loaded and every null thunk, of every DLL, in load order.
  That includes a DLL none of whose imports `/OPT:REF` keeps (llvm-nm's
  USER32, OLEAUT32 and api-ms-win-crt-time): its pieces are sorted and
  then dropped with it, and their places change where the other DLLs'
  imports land. (Seen under cdb: link.exe's llvm-nm sort has 318 pieces;
  leaving out those 13 changed MSVCP140's, VCRUNTIME140's and seven
  api-ms-win-crt DLLs' orders.)
- **The Rich header** (link.exe's `CbBuildProdidBlock`): link.exe's own
  entry (0x102, build 37029) first in a list to whose front each new
  `@comp.id` goes, walking the command line's objects from the last to
  the first, then each library's members from the last in the archive to
  the first (link.exe makes the command line's modules in order and a
  library's in the order of their offsets, each put at the front of its
  list: its `/VERBOSE` pass 2 lists them so). An import
  object is 0x00010000, an object without a `@comp.id` 0. The checksum is the stub's length, its bytes
  rotated left by their offsets (`e_lfanew` zero), and each entry's ID
  rotated left by its count; then `(checksum >> 5) % 3 + 1` empty
  entries, as many as fit in the headers without enlarging them.
  `/EMITTOOLVERSIONINFO:NO` leaves the header out: the PE header is right
  after the stub.
- **The debug directory's entries**, in order: CodeView and VC feature with
  `/DEBUG` (the second not with `/NOVCFEATURE` or `/PROFILE`), the COFF
  groups (POGO; not with `/NOCOFFGRPINFO` or `/EMITPOGOPHASEINFO`),
  `/Brepro`'s, the extended DLL characteristics. With none, there is no
  directory.
- **Delay loading** (`/DELAYLOAD`, x64), as link.exe lays it out (but the DLLs
  a program is always loaded with, `kernel32.dll` and 16 others, which it
  refuses: LNK4194): a
  delay-loaded DLL's import wants no import descriptor but
  `__delayLoadHelper2` (asked for as the first one loads). Where the DLL's
  first import loads: its `__tailMerge_dll` (0x79 bytes of code: the
  argument registers saved, the helper called with the DLL's descriptor,
  `jmp rax`; its `.pdata` entry covers all but the `jmp rax`, its unwind
  data is a 0x18-byte prologue allocating 0x68), the DLL's name (in
  `.rdata`, on 16 bytes), its module handle (`__hmod__`, 8 bytes of
  `.bss`); where each import loads, its `__imp_load_x` (`lea rax,
  [slot]; jmp tail merge`, 12 bytes). The tables are groups that sort
  with `.idata`'s: `.didat$2` (32-byte descriptors: attributes 1, the
  name, handle, address table, name table, bound table and unload table
  RVAs), `$3` (the null descriptor), `$4` (each DLL's name table), `$6`
  (hint/names, in load order), `$7` (each DLL's bound table, zeros, then
  room: 0x100 bytes and a tenth of the bound tables' size as it was
  before `/OPT:REF`, 8 bytes for each delay-loaded import that loaded
  and each DLL's end; the room goes with the last delay-loaded import to
  load, so there is none if `/OPT:REF` drops that import; no `$7` with
  `/DELAY:NOBIND`), `$8` (each DLL's unload table with `/DELAY:UNLOAD`: a
  copy of the address table), and `$5` (each DLL's address table, in
  `.data`: each slot its thunk's address, with a base relocation). The
  descriptors, bound tables and hint/names are in the order the DLLs'
  first imports (and the imports) loaded. The name, address and unload
  tables are in link.exe's sort of them. link.exe sorts each of those
  sections' pieces with the CRT's `qsort`. The pieces are every
  delay-loaded import that loaded (dead ones too, dropped after the
  sort) in load order, plus each DLL's table end, made right after the
  DLL's first import. The key is the file name, without directory or
  extension (`_wsplitpath`'s), of the archive member each piece came
  from (an import library's members are named for their DLL: `KERNEL32`),
  compared case-sensitively (`wcscmp`: `SHELL32` before `ole32`), and a
  DLL's end sorts after its imports. So the DLLs' tables are in their
  names' order, and since `qsort` isn't stable, equal names stay where
  it leaves them. At 8 pieces or fewer it selection-sorts, so one DLL's
  loads A,B,C give C,B,A and A..G give G,B,C,D,E,F,A. Above 8 it
  partitions, so A..H give A,G,B,C,D,E,F,H, and C,Q,F,A,X,E,B,I,M,G give
  C,M,Q,F,A,X,E,B,I,G. Each DLL's order also depends on the other DLLs'
  pieces: x's 9 imports alone give A,H,B..G,I, but followed by y's 3 they
  give A,I,B..H. (Found with link.exe under a debugger: its comparison
  function, at link+0xf1304 in 14.52.37029, compares the modules' file
  names, then piece flags that set the table end apart. Checked against
  link.exe on about 150 links of 1 to 7 DLLs, 0 to 20 imports each, dead
  imports, `/OPT:ICF`, `/DELAY:UNLOAD`, `/DELAY:NOBIND`.) `/DELAYLOAD`
  names an import's archive member (case aside), not the DLL in the
  import object: with x.dll's imports in members named `z.dll`,
  `/DELAYLOAD:z.dll` delay-loads them (the descriptor still names x.dll)
  and `/DELAYLOAD:x.dll` leaves them ordinary imports. The two names are
  the same in every import library lib.exe or link.exe makes; an import
  object given on the command line goes by its DLL. A `/DELAYLOAD` name
  no import goes by is LNK4199.
- **`/GUARD`'s tables**, groups of `.rdata` after `.CRT`'s: `.gfids`
  (the function table: what the kept `.gfids$y` sections name, the entry
  point, `__delayLoadHelper2` with delay loading, and each exported
  function not otherwise there with metadata flag 2, export suppressed),
  `.giats` (address-taken imports' slots, from `.giats$y`), `.gljmp`
  (long-jump targets, from `.gljmp$y`), and with `/GUARD:EHCONT`
  `.gehcont`. An object not compiled with `/guard:cf` (`@feat.00`
  without 0x800) lists nothing, so every function one of its `REL32` or
  `ADDR64` relocations refers to is in the function table, calls
  included, an import's thunk too; the function as its definition is
  typed (0x20, in a code section: a reference's type doesn't count), and
  not for `ADDR32NB` (unwind data's), `REL32_1` to `_5`, `SECREL`,
  `SECTION` or `SREL32` (link.exe rejects `ADDR32` with `/GUARD`, and
  crashes on `TOKEN`); of one in a COMDAT, the COMDAT's start, wherever the
  function is in it. Each is its targets' RVAs, ascending, each once; the
  function table's entries take a metadata byte (5 bytes, stride 1 in
  `__guard_flags`' top nibble) once any function has metadata, in the
  table or not. The CRT's riscchandler.obj, which every CRT link pulls in,
  has the directive `/GUARDSYM:__C_specific_handler,S`. It marks that
  function "suppressed" (flag 1), and that marking alone gives the table
  its metadata byte, though no table lists `__C_specific_handler`.
  `/GUARDSYM` takes only the letter `S` (link.exe: LNK1117), and a name
  nothing defines does nothing. A section with functions in the
  table is put where they all start on 16 bytes, if one place does that and
  its own alignment allows it (an import thunk, packed otherwise, too); if
  not, where its alignment has it.
  - The kinds are each their own, alone or together: `CF`, `EHCONT` and
    `LONGJMP` each give the function table, put the delay-load address
    tables in a `.didat` section of their own (read-write), and mark the
    image `GUARD_CF`. With `LONGJMP` alone only what the objects list (and
    the entry point) is in the function table; exported functions are only
    with `CF`. `CF` gives `LONGJMP` too, until `NOLONGJMP`; `NO` takes back
    them all.
  - `__guard_flags`: 0x100 instrumented; 0x3400 for the function table and
    the delay-load IAT, protected and in its own section; 0x4000 export
    suppression information (`CF`); 0x10000 the long-jump table; 0x400000
    the EH continuation table; 0x02000000 guarded memcpy.
  - `MEMCPY` alone gives no tables: the flag and the mark only, and the
    objects' `.gfids$y` and the like stay in `.rdata`, unread (even those
    of functions nothing refers to). On x86 it is LNK1246, as `EHCONT` is.
    `DELAYLOADSIGNRET` changes nothing link.exe 14.52 writes.
  - `EHCONT` and an object not compiled for it (`@feat.00` without
    0x4000), by its unwind information in the image: a function's of its own
    section (`/Gy`) with `__except` blocks has every address its scope table
    gives in the object's code listed (LNK4291, once for the object), with
    `__finally` alone none; so are the bounds of a function's chained
    parts (shrink-wrapped code: no exception continues there); C++ tables
    that give such addresses, and several functions' unwind information in
    one section (unless their handlers are only `__C_specific_handler` and
    `__GSHandlerCheck`, without tables), are LNK2047, and there is no
    image (LNK1386). `/FORCE:GUARDEHCONT` (not
    `/FORCE`) makes one without those (LNK4088).
- **x64's rarer relocations.** `SECREL7`: the byte, signed, plus the
  target's offset in its section, which must come to 0..127 (otherwise
  LNK2014, and the link fails, LNK1165).
  `SREL32` (span-dependent): link.exe leaves the field as it is.
- **Which options an object's directives may give, and what counts**
  (`directives.rs`; every option tried as one with link.exe 14.52; the
  others are LNK4229, `/RELEASE`, `/DEPENDENTLOADFLAG`, `/LTCGOUT` and
  `/NOENTRY` among them):
  - `/BASE`, `/HEAP`, `/STACK`: the command line's, then the first
    directive's. `/ALIGN`, `/SUBSYSTEM`, `/VERSION`: the last one's, over
    the command line's.
  - `/ENTRY`: the command line's `/ENTRY` or `/NOENTRY`, then the first
    directive's; another name is LNK4258.
  - `/OUT`: the image's name if the command line gives none (the import
    library's, the map's and the manifest's too; the PDB is named for the
    first object), LNK4070 if another was given.
  - `/DLL` makes a DLL (named `.exe` without `/OUT`). `/WHOLEARCHIVE`
    takes libraries read before the object too.
  - `/EDITANDCONTINUE` (an object of `/ZI`) is LNK4075, said once, if
    `/OPT:ICF`, `/OPT:REF`, `/DRIVER` or `/INCREMENTAL:NO` (the first that
    does) rules it out.
  - An `/INCLUDE`'s unresolved symbol (LNK2001) and a `/MERGE`'s warnings
    are about the object.
  - Not yet: `/HOTPATCHCOMPATIBLE` without `/FUNCTIONPADMIN:6` (LNK1367),
    and `/CLRNETCORE`'s change to the image.
- **`/ORDER`** orders COMDATs alone: a function whose section isn't one is
  LNK4065, ignored.
- **`/FAILIFMISMATCH` and `/DISALLOWLIB`** (objects' directives). The
  first value a `/FAILIFMISMATCH` key is given, in the order the files
  load, is what the rest must match: each file whose value differs is
  LNK2038 (`b.obj: 'K' is 'Two' here, but
  'One' in a.obj`, a library member as `lib(member)`), and the link
  ends with LNK1319 (`n disagreements between objects (/FAILIFMISMATCH)`, `/FORCE` or not) unless
  unresolved symbols end it first (LNK1120; with `/FORCE:UNRESOLVED`, the
  LNK1319). On the command line the option is unknown (LNK4044). A
  default library a `/DISALLOWLIB` names (as written, either case, `.lib`
  or not) is still used, but is LNK4098 once, searched or loaded: named
  for the disallowing file if the library came after it, the link's if
  before; a command-line library isn't checked.
- **Options' values** (each of link.exe's 220 options probed with no
  value, an empty one, words, numbers, and a comma list). An option that
  needs a value given none, or any but `/LINKREPRO`, `/LINKREPROTARGET`
  and `/LINKREPROFULLPATHRSP` given `/X:`, is LNK1146. A value to one of
  the 51 options that take none is LNK4056,
  the option taken; a `:NO`-only option given another word, LNK1117.
  `/ALTERNATESOURCEFILES`, `/ARM64XSAMEADDRESS`, `/CLRHEADER`,
  `/FAILIFMISMATCH` and `/THROWINGNEW` are directives only (LNK4044 on
  the command line).
  - Numbers are C's `strtoul`: blanks, a sign, `0x` hexadecimal, a
    leading `0` octal (`08` is LNK1147), the whole value read, wrapping
    to 64 bits (`/ALIGN`, `/FILEALIGN`, `/VERSION`'s parts and
    `/EXPORTPADMIN` to 32). After a `,` where none is taken, LNK4056.
  - `/STACK` and `/HEAP`: `[reserve][,commit]`, each rounded up to 4; an
    empty commit is LNK1147. `/VERSION` and `/OSVERSION`: decimal parts,
    at most 65535 (LNK1147), two at most (LNK1117). `/BASE`: a third
    part is LNK1111.
  - `/IGNORE` and `/WX`: each number from 4000 to 4999 (LNK1147), the
    first not empty (LNK1146). `/TLBID` outside 1–65535 is LNK4220,
    `/CGTHREADS` outside 1–64 LNK4271, `/PDBPAGESIZE` not a power of 2
    from 4096 to 32768 LNK1399; one that is, the PDB's block size (an
    incremental link's last PDB of another written anew).
  - `/ALIGN` not a power of 2: LNK4043, the default; one that is,
    LNK4108 (without `/DRIVER`; with it, LNK4226 for one above a page), and
    LNK1164 for the first input section aligned more. Below a page, the file
    is laid out as memory is: the file alignment is the section alignment,
    and a section's uninitialized data is in the file, if anything else is in
    the section.
  - `/SECTION`'s letters are `DEKNPRSW` and `!`, either case; another is
    LNK1137 if the image has the section (LNK4039 if not). `S` with no `W`
    in the result is LNK4223. `ALIGN=` after them takes a power of 2 from
    4096 to 65536 (LNK4226 above a page); another is LNK1137.
  - `/VERBOSE` takes `CLR`, `ICF`, `INCR`, `LIB`, `REF`, `SAFESEH`,
    `TELEMETRY`, `UNUSEDDELAYLOAD` and `UNUSEDLIBS` (a list); `/TIME`
    only `:NO`. A `/WHOLEARCHIVE` library not found is LNK1356.
  - `/DEPENDENTLOADFLAG`: written to the load configuration's
    DependentLoadFlags, whatever its `Size`; with none, LNK4266.
  - Checked against each other, after the options are read: a DLL
    ignores `/TSAWARE` and `/LARGEADDRESSAWARE:NO` (LNK4075 each, after
    `/ALIGN`'s LNK4108; an x64 DLL stays large-address aware), and
    `/ALLOWISOLATION` in any form ends the link (LNK1295); `/DELAYSIGN`
    without `/KEYFILE` or `/KEYCONTAINER` is LNK1220; `/SAFESEH` on x64,
    LNK1246. Of `/ENTRY` and `/NOENTRY` the last given counts.
    `/DEBUG:FASTLINK` is `/DEBUG:FULL`, with LNK4315. Messages show an
    option's name as it was written, after a `/`.
  - `/LINKREPRO`, `/LINKREPROTARGET` and `/LINKREPROFULLPATHRSP` without a
    value are unknown (LNK4044); empty, `/LINKREPRO` is LNK4046 and
    ignored, `/LINKREPROFULLPATHRSP` LNK1104 (the current directory).
- **`/DRIVER[:WDM][,UPONLY]`** (values in any case; others LNK1117),
  as link.exe 14.52 makes an x64 driver:
  - Every section is `NOT_PAGED` but those whose names start `PAGE` (in
    capitals), discardable ones and `.reloc`; `INIT` is discardable, even
    with `/SECTION:INIT,!D`. Its exports are always in an `.edata` of
    their own; its import directory, lookup tables and names in `INIT`
    (made if no input has it), the address tables in `.rdata`.
    `/DELAYLOAD` is ignored (LNK4075; a native image's too).
    `/SECTION:x,!P` pins a section (even a
    discardable one); `P` changes nothing. The sections go non-paged,
    then paged, then `.rsrc`, then discardable ones, then `.reloc`, each
    class in input order (code, data, `.bss` within it).
  - No `TSAWARE` (nor for a native image). `UPONLY` sets
    `UP_SYSTEM_ONLY`; `WDM` sets `WDM_DRIVER` and makes the OS and
    subsystem versions 1.10 unless given (the OS version then the
    subsystem's).
  - The default output is `.sys`; with no `/SUBSYSTEM`, LNK1221.
    `/DYNAMICBASE:NO` and `/MANIFEST` are LNK1295 (about the image);
    `/ALIGN` gives no LNK4108. A driver isn't
    linked incrementally (LNK4075, as `/RELEASE`).
  - `/NOENTRY` without `/DLL` is LNK1325, driver or not.
- **`/KERNEL`** (a value is LNK4056): LNK4257 for each object, as it
  loads, whose `@feat.00` has 0x80000000 without 0x40000000 (a compiler
  that knows `/kernel`, not given it; a `/GL` object's too); no volatile
  metadata in an x64 image unless `/EMITVOLATILEMETADATA` is given; never
  linked incrementally (`/INCREMENTAL` is LNK1295, before any other
  option's conflict with it but `/FIXED`'s).
- **The checksum** (CheckSumMappedFile's: 16-bit words summed with their
  carries, then the file's length) is written for `/RELEASE` and for a
  native, EFI or boot application's image, not otherwise (`/DRIVER /SUBSYSTEM:CONSOLE`:
  0). A native image's `.rsrc` is discardable.
- **A native image without `/DRIVER`** that imports from a DLL of the
  Windows subsystems (KERNEL32, USER32, MSVCRT...) is LNK4237, once for
  each, by name, about the first library member of it.
- **Base relocations** cover every section, discardable ones too (a
  driver's initialization data). A shared, writable section with some is
  LNK4092; a shared, writable `.idata` LNK4238.
- **`/SUBSYSTEM`'s version** (x64): a console, GUI or native image's at
  least 5.02, the others' a major version of at least 1; one below is
  LNK4010 "X isn't a possible subsystem version, so the default one
  is used" (X as given, but a native image's of major 1 or more, and any
  5.x, as `%d.%02d`), the default used. A console, GUI or native image's
  OS version is the subsystem's unless `/OSVERSION` (default 6.0); EFI's,
  a boot application's and POSIX's 0.0, their subsystem's default 1.0
  (POSIX's 19.90).
- **`/STUB:file`:** the file (at least 64 bytes, "MZ" first, else
  LNK1132; LNK1104 if it can't be read) is the image's DOS header and
  stub, padded to 8 bytes, its `e_lfanew` set; the Rich header follows it,
  its checksum starting from the padded length and taking the stub's
  bytes as given (its own `e_lfanew` too). Relocations starting before
  0x40 are LNK4060 (the header is cut short). Each message is about
  the file as given. An incremental relink of an image with another stub
  is a full one.
- **The manifest.** None by default (an EXE's or a DLL's, `/DEBUG` or
  not); but a `/MANIFESTDEPENDENCY` (an object's directive too) without
  `/MANIFEST` writes one beside the image, unless `/MANIFEST:NO`.
  `/MANIFEST` writes `out.exe.manifest` (or `/MANIFESTFILE`'s path),
  `/MANIFEST:EMBED[,ID=n]` makes it RT_MANIFEST (24), ID 1 for an EXE, 2
  for a DLL, or `n`, language 1033, among the `.res` files' resources (a
  `.res` with an RT_MANIFEST of that ID is CVT1100 then LNK1123). The XML:
  `<?xml version='1.0' encoding='UTF-8' standalone='yes'?>`, the
  `assembly` element, the UAC section (`requestedExecutionLevel
  level='asInvoker' uiAccess='false'`, `/MANIFESTUAC`'s fragment in its
  place, none with `/MANIFESTUAC:NO`), then a `dependency` per
  `/MANIFESTDEPENDENCY` (each text once, the command line's first), two
  spaces of indent, CRLF. `/MANIFESTINPUT` needs `/MANIFEST:EMBED`
  (LNK1220); link.exe then runs `mt.exe /out:merged /manifest inputs...
  its own` and embeds what mt.exe writes (its own serialization: a BOM,
  no whitespace), as turbonop-link does (LNK1327 if mt.exe fails).
  `/ALLOWISOLATION:NO` changes only the DLL characteristics (0x200). In
  the Rich header an embedded manifest counts as resources (cvtres's
  entry, before the export object's); of several `.res` files, an
  embedded manifest one of them, each but one counts as 0x00970000 first.
- **The map** (`/MAP`, `crates/link/linker/src/map.rs`) is link.exe's,
  line for line, but the time stamp's (link.exe prints its date in local
  time; turbonop-link in UTC). CRLF lines: the output's stem, `Timestamp is`,
  `Preferred load address is`, then every section's groups but `.reloc`'s
  (`SSSS:OOOOOOOO LLLLLLLLH name CODE|DATA`), empty ones too: a group
  with contents runs to the next group with any, an empty one starts
  where what's before it ends and has no length (link.exe's room after
  the delay bound tables is 0x103 bytes, so an empty group after it
  starts a byte before turbonop-link's room ends). Then the publics by VA,
  then name: 29 x64 absolutes link.exe always defines (`<absolute>`, a
  `/GUARD` table that's in the image `<linker-defined>` where it is
  instead), each object's externals with `f` for a function (type 0x20)
  and `i` for one in an "any" COMDAT with an external leader, from
  `lib:member` (the library as the link named it, without extension; the
  member without directories) or the object's file name; commons
  `<common>`; `__ImageBase` (if referenced) and `__volatile_metadata`
  `<linker-defined>`; aliases at what they name (an import's thunk too);
  import slots and thunks, and the import libraries' descriptors, null
  descriptor, and null thunks where turbonop-link's tables put them; the
  delay-load tables' names link.exe makes (`__tailMerge_dll` lower case,
  `__imp_load_x` `f`, `__sz_DLL_dll`, `__hmod__DLL_dll`,
  `__DELAY_IMPORT_DESCRIPTOR_dll`, `__NULL_DELAY_IMPORT_DESCRIPTOR`,
  `\177DLL_NULL_THUNK_DATA_DLN`/`DLB`/`DLA`/`DLU`, from the DLL's first
  import's library). Control bytes print as `\ooo`. Then `entry point
  at`, and the statics: class 3 symbols without aux records, not in
  `.pdata` or an empty section (MASM's `$xdatasym`); at one address by
  the command line's objects first, then libraries' members, each by its
  whole name as the link has it (a library's path and the member's, byte
  order: libucrt's `internal\...` before `misc\...` before
  `startup\...`), then by name. With `/GUARD:CF` the `.gfids$y`,
  `.giats$y`, `.gljmp$y`, `.gehcont$y` statics are listed at their
  values as RVAs, against the section their group is in (offsets wrap:
  `0002:ffffe000`). The export object's statics (`.edata`, `rgpv`,
  `rgszName`, `rgwOrd`, `szName`, `$N` and the ordinal) come from
  `<out>.exp`; resources' `$R` and where cvtres put the data (six hex
  digits) from their `.res`; each tail merge's unwind data `xdata`. With
  `/MAPINFO:EXPORTS`, the exports by ordinal, each its symbol (x86's with
  its underscore) or `Forwarded to x.f`, and `exported name:` when it has
  one and it is another. With `/MAPINFO:PDATA`, the function
  table's statics too (`$pdata$...`), those whose function was dropped at
  the image's base, against `.pdata`'s section; each where the sorted
  table has its entry. Under `/OPT:NOREF` (`/DEBUG`'s default), every
  static whose section was left out (a COMDAT dropped as a copy, `.volmd`'s
  `_volmd`) is listed at its value as an RVA, against the section its group
  is in (or section 0); and each import member loaded, kept or not, has a
  `.debug$S` static in section 0 at minus the image's size, as link.exe
  lists them. Formatted on every core.
  hexcavator reads it (`turbonop-linkmap`).
- **`/DEBUGTYPE`** takes `CV`, `PDATA` and `FIXUP`, as link.exe 14.52 does
  (it rejects every other value with LNK1117). `PDATA` and `FIXUP` add
  streams to the PDB (the DBI's optional debug streams), not entries to
  the image's debug directory:
  - `PDATA`: a copy of the function table (slot 8: `.pdata`, sorted) and
    of the unwind data (slot 7: the `.xdata` group), each after a 32-byte
    header: version 1, the header's size, the bytes' size and RVA, the
    image base (u64), and 0 (u64). Both are byte-identical to link.exe's.
  - `FIXUP` (slot 2): each relocation the image applied, 12 bytes:
    - its type (u16);
    - flags (u16): 0x8000 if the symbol is a function (its definition's
      type, or an import's thunk), 0x4000 if a label, else 0;
    - the site's RVA (in `.pdata`, the sorted entry's) and the symbol's
      RVA (u32 each, without the addend).

    The list covers the objects' sections in the image, and
    the tables turbonop-link builds where link.exe relocates import
    library pieces: the import and delay-load tables, thunks, tail merges
    and descriptors. It also holds the debug directory's CodeView entry.
    The function table's entries come last, by address. The files come
    in link.exe's module order: the command line's objects from the last
    to the first, then each library's members from the last in the
    archive to the first. The records for what the linker makes have the
    machine's relocation types (x64's, ARM64's, x86's), as link.exe's.
  - `FIXUP` makes the image non-incremental, as link.exe's (no
    `/TURBONOP:incremental`). A patch relink doesn't make `PDATA`'s
    copies yet, so with `PDATA` a relink links in full.
- **The export object's module:** an image with exports has its `.exp` as
  a module of the PDB, as link.exe 14.52 links it as an object:
  - It comes after the files loaded before the exports were looked up, so
    before a library member loaded for an export, and before the `Import:`
    modules. Its names are the `.exp`'s full path.
  - It has what the `.exp`'s `.debug$S` has: `S_OBJNAME`, `S_COMPILE3`,
    `S_ENVBLOCK`, an `S_EXPORT` for each export, and the `.def` file as its
    source. The export directory is its contribution.
  - It is there with `/NOEXP` and `/NOIMPLIB` too. With `/NOEXP` link.exe
    names it for a temporary file (`lnk{GUID}.tmp`), turbonop-link for the
    `.exp` there would be.
- **`* Linker *`'s symbols**, as link.exe 14.52's:
  - An `S_COFFGROUP` for each COFF group: the image's own list, and the
    groups whose sections are all empty (`.gfids$y`), of size 0.
  - `S_ENVBLOCK`'s `cmd`: the options given (`LINK`'s, response files' and
    `_LINK_`'s too), each after a space and in quotes if it has a space,
    without the inputs; left out where the record would be over 64 KB.
    `/TURBONOP:` options aren't listed.
- **The PDB's section contributions** are those link.exe 14.52 lists: each
  input section's, the linker's own pieces' and the import tables' (an
  entry 8 bytes, x86's 4), but none of the function table (`.pdata`, which
  the linker sorts) nor of the base relocations. A piece's characteristics
  have the alignment it was placed at (a function `/GUARD:CF` raises to 16
  bytes says so), the export directory's none; a common's are a COMDAT's of
  uninitialized data. (The incremental layout keeps the function table's.)
- **Their data CRCs** (`pdb::data_crcs`), found by matching link.exe's
  values against the inputs, then by objects with made-up checksums. The
  relocations' CRC is always 0, and so is the data CRC of what the linker
  makes (import tables, thunks, `* Linker *`'s pieces).
  - Without `/OPT:ICF`: the checksum in the section's definition (its
    symbol's auxiliary record), whatever the section's bytes are;
    uninitialized data's is 0. Compilers write the PDB's CRC-32 of the
    bytes there (`SigForPbCb`: the reflected IEEE polynomial from 0, no
    inversion), MSVC's RTTI without the padding after each structure; MASM
    writes 0.
  - With `/OPT:ICF` (which `/OPT:REF` implies), what ICF hashed: the low
    half of the section's `.chks64` entry, if its object has one (MSVC
    writes the first 8 bytes of each section's SHA-256 there), for every
    section; else, for a section ICF may fold (`icf::is_candidate`) that is
    code or unwind data, the first 4 bytes of its bytes' SHA-256; else 0
    (LLVM's constants and a function's exception table in `.rdata` among
    them).
- **The PDB's publics**: each external definition in the image, an alias at
  its target, and what the linker defines that something refers to (the
  `/GUARD` tables' addresses and counts, `__guard_flags`,
  `__volatile_metadata`; absolute ones in the section after the last). Not
  a function override's name (`f_$fo$`) nor its default's
  (`f_$fo_default$`). The flags say only whether the symbol's type is a
  function's (2): a label in an assembler's code has none, nor an alias of
  one. An image with exports is "instrumented" (`__guard_flags` has 0x100)
  though none of its objects is: link.exe counts its own `.exp`.
- **The PDB's types** are those the objects' symbols and inlinee lines
  name, and what those name (the merge's walk from them), as link.exe's.
  `/OPT:REF` and `/OPT:ICF` don't change them: link.exe 14.52 keeps the
  types of a COMDAT that won its selection but isn't in the image (an
  unreferenced function, a folded one), though its symbols aren't in its
  module, so a Rust program (rustc passes `/OPT:REF,ICF` with `/DEBUG`)
  has the 19,202 types it has with `/OPT:NOREF`. Such a COMDAT's
  `.debug$S` is read for its index fields alone, unrelocated. (An
  incremental link keeps every type, pruning none.)
- **Exports** (`crates/link/linker/src/exports.rs`), as link.exe 14.52
  takes them:
  - One per name, the first given: the `.def` file's, then the command
    line's, then the objects' directives' (by its name, not what
    `EXPORTAS` exports it as). A repeat that says otherwise is LNK4197:
    a `.def`'s (about it) or the command line's (about the link) if it
    differs at all; a directive's (about its object, in order among its
    other messages) if it gives another ordinal, adds `NONAME` or
    `PRIVATE`, differs in `DATA` or in the symbol as written (`f` and
    `f=f` differ), or, against a `.def`'s or the command line's, in
    `EXPORTAS`.
  - The unnumbered ones, in the order of their names, take the free
    ordinals from the smallest given (1 if none) up, filling the gaps
    between given ones (4 and 7 given: 5, 6, 8, ...); with too few free up
    to 65535, from as far below as makes enough. The `.def`'s dropped
    repeats' ordinals count in the range (the directory's base and size,
    where numbering starts: empty slots) but are free.
  - `/EXPORT:name[=internal][,@n[,NONAME]][,DATA][,PRIVATE | ,EXPORTAS,x]`:
    the words in that order, any case, each once, empty fields skipped;
    otherwise LNK1161, and LNK1119 for an ordinal outside 1..=65535
    (decimal digits, as many as there are, in 32 bits that wrap: `@3x`
    is 3); LNK4051 for one or two trailing empty fields
    with none before them, or a trailing `=` (inferred from probes). An
    object's first bad export ends the link.
  - The `.def` file's exports and the command line's are looked up once,
    when the libraries have nothing more of what the objects want (the
    `.exp` is made then, and what it refers to is searched for next):
    among the objects' definitions, then the opened libraries' names, as
    given (x86's `f` as `_f`); then as the undecorated name of one symbol
    there (`f` takes `_f@4`, `@f@8`, `f@@4`, `?f@@YAHXZ`). Two are LNK4022
    and an LNK4002 for each (the objects' by name, then each library's),
    and the export is unresolved. Alternate names, weak externals'
    defaults and what the linker defines aren't definitions here. A
    directive's exports are only looked for as they are. What a member
    loaded later exports by a directive is not exported.
  - A forwarder loads nothing: its function is only looked up so. Its
    own name takes the decoration its function was found with
    (`z=other.f`, `_f@8`: `_z@8`), as any export's does.
  - LNK4102 for an export whose exported name is a deleting destructor's
    (`??_G`, `??_E`).
  - A forwarder `x=dll.g` needs `g` defined (by ordinal, `dll.#5`, the
    export's own name), as any export needs its symbol: LNK2001 for each
    `.def` or command-line export whose symbol nothing defines, by export
    name, about the `.def` (its file name) or the link, even with
    `/FORCE:UNRESOLVED`; then LNK1120 about the import library. But a
    symbol with an `@` in it (decorated, as link.exe takes it: `g@8`,
    `?f@@YAHXZ`, `@3`) is the export object's reference instead: said
    with the objects' unresolved symbols, after theirs, by name, about the
    `.exp` by its file name, each with its hint (below); then LNK1120 about
    the image. Those `/FORCE:UNRESOLVED` lets through, exported with address
    0.
  - link.exe's exports pass, after every input is loaded (and so after
    the objects' own messages): the `.def` file's messages (LNK1104 if it
    can't be read, LNK1118, its repeats' LNK4197), the command line's
    `/EXPORT`s', each object's directives', each fatal one ending the
    link; the exports' unresolved symbols (above); LNK4216 for an export
    named for the entry point; then the import library and export object
    are written, and said ("   Creating library x.lib and object x.exp",
    or of the one with `/NOIMPLIB` or `/NOEXP`), then LNK4070 if the
    `.def`'s `LIBRARY` or `NAME` (its extension added) isn't the image's
    file name in any case (`x.exp : warning LNK4070: the export
    file was made for other.exe, but the output is 'x.dll'; its /OUT is
    not followed`, the `.exp` by its file name, the image as given), before
    the unresolved symbols' lines and the layout's warnings (LNK4039). An
    ordinal given twice ends the link: LNK1121 "two exports have ordinal
    3", about the `.def` if the repeat is its, else the link.
    **On purpose, not link.exe's:** a link that fails leaves no file it
    wrote. link.exe leaves the import library and export object when the
    unresolved symbols (LNK1120) or those defined twice (LNK1169) end the
    link, an empty image when this pass does, and with `/DEBUG` or `/MAP`
    an unfinished PDB or map. The last link's image, if any, stays, but
    for a warning `/WX` makes an error: then it's deleted, as link.exe's.
    turbonop-link reads the `.def` file before the link (it sets options)
    but says what it found there in that pass.
  - The `.def` file, read line by line: `;` starts a comment (in quotes
    too); words are split by spaces and tabs. A line's first word starts
    a statement if it is `NAME`, `LIBRARY`, `EXPORTS`, `SECTIONS`,
    `STACKSIZE`, `HEAPSIZE` or `VERSION`, in upper case only. Inside
    `EXPORTS` or `SECTIONS` any other is an export's or a section's
    name; elsewhere LNK4017 "<word> means nothing for
    this machine; skipped" (`DESCRIPTION`, `exports`). Its messages
    name it as given, with its line (`sub\x.def(4)`), or without one
    for its LNK4197s and LNK1121, in line order; the first fatal one ends
    the link.
    - `LIBRARY` or `NAME`: the first word is the name, whatever it is
      (`LIBRARY BASE=0x2` names it `BASE=0x2`); only double quotes group
      (an unclosed one runs to the end). Then `BASE=n`: anything else is
      LNK1118 "syntax error in '<keyword>' statement", a bad or spaced
      base "syntax error in 'NAME' statement" even for `LIBRARY`. A
      directory is dropped (LNK4093); a second such statement is LNK4275.
      `.exe` or `.dll` is added; that is the export directory's name.
    - `STACKSIZE` and `HEAPSIZE`: one word, `[reserve][,commit]`: the
      reserve a whole number, the commit what a number starts the rest
      (`1,2,3` commits 2); `x,` is a syntax error; a commit above the
      reserve LNK1229. The first statement counts. `VERSION
      major[.minor]`, decimal, each at most 65535; the last counts.
    - `SECTIONS`: `name attributes`, each of `READ`, `WRITE`, `EXECUTE`,
      `SHARED`, `DISCARDABLE` in any case, as `/SECTION`'s letters.
    - `EXPORTS`: `name[=internal]` (spaces around `=` allowed; `a=` no
      internal; `a==f` the internal `=f`; quotes are the name's own),
      then in order `@n` (or `@ n`: sign and decimal digits, wrapping in
      32 bits; LNK1119 outside 1..=65535) and `NONAME`; `DATA` or
      `CONSTANT` (LNK4087, imported as a constant: `IMPORT_OBJECT_CONST`,
      with both its names); `PRIVATE` or `EXPORTAS x`. Keywords in any
      case; anything else LNK1118 "syntax error in '<word>' statement".
    - Any `.def`, even empty, makes an export table (with no exports, no
      address table: `AddressOfFunctions` 0), import library and export
      object, and the Rich header counts the export object.
    - The export object's `.drectve` (after a UTF-8 byte order mark, its
      data to an even length) has the statements but `EXPORTS` as options,
      in their order: ` /DLL /OUT:x.dll /BASE:0x10000000`, ` /STACK:9,2`,
      ` /HEAP:4096`, ` /VERSION:3.7`, ` /SECTION:.data,RW` (letters in the
      alphabet's order); without any, none.
  - The directory's strings, after the DLL's name, go by export in the
    order of their names (`EXPORTAS` aside), each's exported name then
    its forwarder's string; the name pointers are sorted by exported
    name. With no export by name, no name pointers or ordinals and both
    addresses 0.
- **Hints.** After the last line about an unresolved symbol (with `/FORCE`
  too), "  Defined symbols with similar names:"
  and a line for each external symbol the loaded files' objects define with
  the same undecorated name (`f`, `f@4`, `?f@@YAHH@Z`, `?f@N@@YAHXZ`), by
  decorated name. None for a constructor, operator or template (`??`), for
  `__imp_` names, or for a name that doesn't start as the machine's do
  (x64's `@f@4`, x86's `f@@4`); nor for an option's or a `.def`'s export
  said early.
- **`/NATVIS` files** go in the PDB as link.exe 14.52 puts them
  (`pdb_sources`; rustc passes four):
  - Each is an injected source. `/src/headerblock` is a `SrcHeaderBlock`
    (version 19980827, its size, a FILETIME (ours the image's time
    stamp's), the PDB's age, 44 zero bytes), then the reference
    implementation's `Map<NI, SrcHeaderOut>`. The map is keyed by
    virtual name, starts with one bucket, and grows to `2(n·2/3+1)`
    when its count reaches `n·2/3+1`. A key's bucket is its low 16 bits
    modulo the capacity, probing on. Each 40-byte entry holds the
    file's name as given, an empty object name, its virtual name (the
    name in lower case), the PDB's CRC-32 of its bytes (`SigForPbCb`
    from 0), and its size. The bytes are in `/src/files/<virtual name>`.
    A later file of the same virtual name replaces the earlier
    (`ONE.natvis` after `one.natvis`). `.\one.natvis` is another file.
  - `* Linker *` lists each one as a source file by its full path (one
    given twice, twice), with its SHA-256 among its file checksums (kind
    3).
  - A file that can't be read is LNK1104 (`cannot open file 'x.natvis'`),
    an empty one LNK1136. Without `/DEBUG` the files aren't read.
  - A patch relink keeps the last PDB's `/src/` streams if every file's
    bytes are as they were. Otherwise it links in full; a changed list
    is a changed command line.
- **`/SOURCELINK` files** (the option may be given several times) go in
  the PDB as link.exe 14.52 puts them (`pdb_sources`):
  - Each is a named stream of its bytes (whatever they are: JSON isn't
    checked), `sourcelink$1`, `sourcelink$2` and so on, and one more
    stream after the last, empty.
  - `* Linker *` lists each as it does a `/NATVIS` file, the two options'
    files in the command line's order.
  - The errors are `/NATVIS`'s: LNK1104, then LNK1136, of each the
    `/NATVIS` files' first. A patch relink keeps or refuses them as it
    does those.
- **`/PDBSTRIPPED[:file]`** writes a second PDB without private symbols,
  made from the first once that is written (`pdb_write::strip`), after a
  patch relink too. Without a name it is `x.stripped.pdb` beside `x.pdb`.
  As link.exe 14.52's:
  - The GUID, signature and age are the PDB's. The DBI's flags say
    stripped (2).
  - It has the publics, the modules' names, the section contributions
    (CRCs 0), the section headers, and what unwinding needs: `FPO`,
    `FRAMEDATA` (with the programs it names in `/names`), and the copies
    of the function table and unwind data. Not the fixups.
  - A module's symbols are its `S_LPROC32`s, type 0, each with an `S_END`,
    and their references among the globals. No types, lines, source files
    or named streams of files.
  - LNK1201 if it can't be written or the file there isn't a PDB, LNK1212
    if it is the PDB itself.
  - Differing: the modules' lists of the globals they refer to, which
    turbonop-link leaves empty in both PDBs.
- **x86's frames** (`FRAMEDATA`) are in the PDB by address, each naming its
  program in `/names`. (Those of functions folded to one address are the
  same as link.exe's in another order.) A patch relink can't make them
  again, so a PDB with frames is linked in full; so is one with
  `/PDBINJECT:MAPFILE`'s map.
- **A module's first contribution** is its first code's; without code it
  is none (section 0xFFFF, size -1). An `Import:` module's is its first
  thunk's: its thunks are by decorated name, the last first, each named as
  undecorated (`N::f`; x86's `_Sleep@4` is `Sleep`).
- **The PDB's modules** are as link.exe 14.52 makes them: one per
  module name and object name.
  - Objects of one name in one library are one module, where the first
    was loaded. Its records are theirs one after another. This covers an
    import library's descriptor, null descriptor and null thunk objects,
    each named for the DLL.
  - Those objects' `.debug$S` are C11 (signature 2: records with no
    subsections) with `S_OBJNAME_ST` and `S_COMPILE2_ST`. They are
    written as `S_OBJNAME` and `S_COMPILE2`, their names NUL-terminated.
  - Objects whose later members bring more than symbols (lines, file
    checksums) or other types each keep a module of their own. Such an
    object is never copied from the last PDB, and a patch relink that
    changes one links in full.
  - The import tables' contributions are their pieces, as link.exe
    lists them:
    - `Import:<dll>` has each import's lookup and address entries
      (`0xC0401040`), its hint/name (`0xC0201040`) and its thunk
      (`0x60101020`).
    - The DLL's module (its descriptor objects') has its directory
      entry, its name, and its tables' terminators, with those objects'
      sections' characteristics.
    - The null directory entry belongs to the null import descriptor's
      module.
  - A DLL with no descriptor object loaded gets a module made for it,
    after the objects'. The DLL modules made this way and the `Import:`
    modules follow the import directory's order. A Rust program's
    `Import:` modules still differ; see TODO.md.
- **The export object** (`.exp`, `crates/link/linker/src/exp.rs`) is
  link.exe's byte for byte but the linker's own path in `S_ENVBLOCK`
  (and the lengths and offsets it moves): an x64 object stamped
  0xFFFFFFFF; `.edata` (the directory with its addresses zero, a
  forwarder's string in it, ADDR32NB relocations to `szName`, `rgpv`,
  `rgszName`, `rgwOrd` (those two, and their symbols, only with an export
  by name; `rgpv` only with an export), then per export, by the exports' names, its slot
  to its symbol and, if it has a name, the next name pointer to its
  string's `$N`); `.debug$S` (S_OBJNAME the `.exp`'s path as formed,
  S_COMPILE3 for LINK 14.52.37029, S_ENVBLOCK cwd and exe, an S_EXPORT per
  export by name with its flags (a forwarder 0x20, its own symbol);
  with a `.def` file its SHA-256 (0xF4) and absolute path (0xF3));
  `.drectve` only when a `.def` file names the image (` /DLL /OUT:x.dll`
  for `LIBRARY x`, ` /OUT:x.exe` for `NAME`), with a NUL after it; the
  symbols `@comp.id`, `@feat.00` 0x810, the sections', the directory's
  parts, `$N`s, then one per export by name: what it exports, undefined
  (twice if two exports export it), or for a forwarder a static named
  for the export at its string. It's written beside the import library
  (`/IMPLIB`'s name with `.exp`), with `/NOIMPLIB` too, not with
  `/NOEXP`.
- **The import library** (`.lib`, `crates/link/linker/src/implib.rs`) is
  link.exe's byte for byte, with and without `/Brepro` (it doesn't
  change it), for x64:
  - Members: the import descriptor, the null import descriptor, the null
    thunk, then a short import object per export not `PRIVATE`, in the
    order of their names (bytes: `B` < `_` < `a`). Each header's date is
    -1, uid and gid blank, mode 0; a name of more than 15 bytes in `//`
    (once, NUL-terminated, the member's `/0`).
  - The first linker member's symbols are in the order the exports were
    given (the exports' order above), each member's sorted (`Beta` before
    `__imp_Beta`, `__imp_alpha` before `alpha`), at the members' offsets;
    the second linker member's member table is in that order too (not the
    file's), its symbols sorted with indices into it.
  - Each member's time stamp is the first 4 bytes of the SHA-256 of the
    member with its stamp 0xFFFFFFFF, little-endian, with the top two bits
    set (proven on 84 members of 7 libraries).
  - The descriptor objects: `.debug$S` first (on 1, discardable,
    read-only: signature 2, `S_OBJNAME_ST` with signature 0 and the DLL's
    name as a length-prefixed string, `S_COMPILE2_ST` for LINK, AMD64,
    front end 0.0.0, back end 14.52.37029, "Microsoft (R) LINK"; not
    padded), and `@comp.id` 0x010190A5 (product 0x101) the first symbol.
    A section without relocations points at the last relocations before
    it (the descriptor's `.idata$6` at `.idata$2`'s), 0 if none.
  - An export given an ordinal (`@n`, on the command line or in the
    `.def` file) is imported by its ordinal, as a `NONAME` one is; the
    others by name with their hint (`EXPORTAS`: name type 4, the name
    after the DLL's).
- **Resources** (`.res` files, cvtres's work): the directory (with its
  strings) is the `.rsrc$01` group, the data `.rsrc$02` from the next 16
  bytes, in the order of the `.res` files (not the directory's), each
  resource's on 8 and the whole to 8, and the strings in theirs too (type
  before name, each once). A resource without data is left out; with no
  other, the section is an empty directory. The Rich header has
  cvtres's entry (0xFF, build 37029, once) before the inputs'.
- **The headers** have room for exactly the section headers written: no
  `.reloc`'s when there are no base relocations (a minimal image's
  headers are 0x200 bytes, the Rich header unpadded).
- **The subsystem** without `/SUBSYSTEM`: the console's if the objects
  name `main` or `wmain` (defined or not), Windows' if they name `WinMain`
  or `wWinMain`, else a DLL's is Windows' (entry point or not). An EXE's is
  then told by the same names once the libraries were searched (their
  members'), or is LNK1221 (LNK1561 without `/ENTRY`). The entry point is
  chosen when the subsystem is.
- **Status:** link.exe's images byte for byte, time stamps aside, for C
  and C++ (exceptions, TLS, iostreams) with the dynamic and the static
  CRT, C with the debug CRT, a DLL with exports (its import library byte
  for byte too, and its export object), delay loading,
  resources, and `/GUARD:CF` (with indirect calls, long jumps,
  address-taken imports, delay loading, and `/GUARD:EHCONT`; tests check
  each); and LLVM's `llvm-tblgen` (4.8 MB) and `llc` (73 MB, every
  target). With `/DEBUG` (and `/INCREMENTAL:NO`: turbonop-link always links
  fully), the image is link.exe's but for the PDB's GUID, age, and name
  (the debug directory: CodeView, VC_FEATURE, then the coffgrp entry); the
  PDB is logically link.exe's (DIA reads it; `hexcavator diff` compares
  them), not byte for byte.
- **Messages and exit codes** as link.exe's: on the output (stdout),
  each line ending with CR LF, as `source : kind LNKnnnn: message`. The
  source is the file it is about by its file name (`a.obj`, a library's
  member as `x.lib(member.obj)`, directories dropped from both), the
  output for the link's summaries (`a.exe : fatal error LNK1120: 2
  undefined symbols`, LNK1169 after LNK2005, LNK1319, LNK4088), else
  `LINK`. The kind goes by the number: 1xxx a fatal error, 4xxx a
  warning, the others errors (`/FORCE`'s unresolved symbols are still
  errors, though the image is written). An unresolved symbol a function
  refers to is LNK2019 (`... referenced in function f`), else LNK2001,
  about the object that first refers to it, then LNK2001 about each other
  object that refers to it, in the objects' order; what the command line
  wants comes first (the `/INCLUDE`s in order, then the entry point), a
  line for each object that refers to it, or about the link if none
  does; LNK1120 counts symbols, not lines. A
  missing input is LNK1181 (`cannot open input file 'x.obj'`). A failed
  link's exit code is its fatal error's number (1120, 1169, 1181).

## Verification

- **Compared with link.exe:** small programs of our own for x64, x86, and
  ARM64, each linked some 45 ways (`testdata/turbonop-link/like`:
  `links.txt` and what link.exe 14.52 made of each; its sources are
  `tools/turbonop-link/like`). Tests compare turbonop-link's images, import
  libraries, and maps with those byte for byte on every platform
  (`apps/turbonop-link/tests/like_link_exe.rs`). CI on Windows also runs the
  runner's own link.exe beside turbonop-link (`links.py check`), comparing the
  exit codes, the messages' codes, and the export objects too. An option that
  changes an image belongs in the list.
- **Extended tests** (they need Visual Studio, so they live in the private
  repository, `hexcavator-private`'s `turbonop-link/`: this repository's tests
  read nothing outside it): programs compiled with the installed Visual C++
  tools, linked by turbonop-link, run, and compared with link.exe's images byte
  for byte (time stamps aside): a `/MD` C hello world and a DLL so far.

- **lld's COFF tests** (`llvm-project/lld/test/COFF`, Apache-2.0 with LLVM
  exception): run with lld-link replaced by turbonop-link. They need LLVM's
  tools (`llvm-mc`, `yaml2obj`, `llvm-readobj`, `FileCheck`, `lit`, ...),
  built from the LLVM checkout outside the worktrees. A list of what
  passes and what is expected to fail is kept; where lld and `link.exe`
  disagree, `link.exe` is right.
- **Against `link.exe`:** programs compiled here, linked by both, compared
  by what they mean (sections, imports, exports, relocations, unwind data,
  the load configuration, the PDB's contents), not byte for byte; and run.
  What is collected from this machine (programs' objects, timings of
  private builds) stays out of the repository.
- **Speed:** each phase timed (`/TIME`); compared with `link.exe` and
  lld-link on the same links.

## Rust programs

rustc's `x86_64-pc-windows-msvc` target links with link.exe, so
`-C linker=<turbonop-link.exe>` links Rust programs with turbonop-link. Measured
2026-12-09 on this repository's own crates: rustc 1.100.1, link.exe
14.52.37025; each link line recorded by a stand-in linker (which kept its
response file and environment) during `cargo build` and `cargo test --no-run`
with `-C save-temps`, then replayed with `/Brepro` into separate directories,
one link at a time, on the ThreadRipper (32 threads, the filler paused),
best of three wall times, without `/MAP`.

What rustc passes: its objects and rlibs (archives of objects, `lib.rmeta`,
and the import members rustc makes for raw-dylib, with a null import
descriptor per DLL, `__NULL_IMPORT_DESCRIPTOR_<dll>`), the SDK's import
libraries (kernel32.lib twice), `/defaultlib:msvcrt`, `/NXCOMPAT`,
`/OPT:REF,NOICF` at opt-level 0 and `/OPT:REF,ICF` otherwise, `/DEBUG`,
`/PDBALTPATH:%_PDB%`, four `/NATVIS` files; a DLL (proc-macro, cdylib) adds
`/DLL`, `/DEF` and `/IMPLIB`, and a cdylib using raw-dylib itself a
`<dll>_imports.lib` rustc writes.

| Image (profile) | link.exe bytes | turbonop-link bytes | Identical | link.exe | turbonop-link |
|---|---:|---:|---|---:|---:|
| hexcavator.exe (opt-level 0, full debug info) | 37,173,248 | 37,173,248 | yes | 4.58 s | 1.82 s |
| turbonop_link.exe (opt-level 0) | 11,747,328 | 11,747,328 | yes | 2.07 s | 0.88 s |
| rules test (opt-level 0) | 12,837,888 | 12,837,888 | yes | 2.13 s | 0.90 s |
| it test (opt-level 0) | 2,593,280 | 2,593,280 | yes | 1.83 s | 0.74 s |
| turbonop_linker unit tests (opt-level 0) | 3,849,728 | 3,849,728 | yes | 1.39 s | 0.61 s |
| procupine.exe (opt-level 0) | 1,346,560 | 1,346,560 | yes | 0.37 s | 0.25 s |
| c2.dll, a cdylib (opt-level 0) | 884,736 | 884,736 | yes | 0.30 s | 0.22 s |
| serde_derive, a proc-macro DLL | 2,202,112 | 2,202,112 | yes | 0.28 s | 0.18 s |
| hexcavator.exe (release: opt-level 3, debug info) | 18,560,512 | 18,560,512 | yes | 2.39 s | 1.00 s |
| turbonop_link.exe (release) | 5,505,536 | 5,505,536 | yes | 1.06 s | 0.51 s |
| rules test (release) | 6,255,616 | 6,255,616 | yes | 1.10 s | 0.52 s |
| procupine.exe (release) | 674,304 | 674,304 | yes | 0.28 s | 0.22 s |
| c2.dll (release) | 445,952 | 445,952 | yes | 0.24 s | 0.20 s |
| hexcavator.exe (dev: opt-level 3, line tables) | 21,356,544 | 21,356,544 | yes | 2.03 s | 0.75 s |

- **Every link at opt-level 0** (programs, tests, the cdylib, the
  proc-macro, their import libraries) is byte-identical to link.exe's, with
  #295 (rustc's raw-dylib null descriptors in link.exe's `.idata$3` order)
  and, for links over an earlier PDB, #296 (its age continued).
- **Every optimized link** (dev and release, `/OPT:ICF` included) is
  byte-identical to link.exe's since #300 (link.exe's ICF rules for
  symbol types, associative data and debug sections; replayed
  2026-12-09).
- **The PDBs are not yet logically link.exe's** (images identical): see
  TODO.md (natvis files, import libraries' modules, types under
  `/OPT:REF`).
- **Speed**: about 2.5 times link.exe's on the large links; the small ones
  (0.2 s) are mostly fixed cost. In hexcavator's opt-level 0 link (1.8 s),
  the PDB takes 0.95 s (type numbering 0.39 s, merge 0.18 s, GSI 0.13 s),
  the library search 0.25 s (5,367 rlib members parsed), layout 0.16 s.
  `/MAP`, which rustc doesn't pass, costs turbonop-link 0.94 s in
  hexcavator's release link.

## ARM64

Plain ARM64 (`/MACHINE:ARM64`, `aarch64-pc-windows-msvc`), not ARM64EC
or ARM64X; measured against link.exe 14.52's cross linker
(`vcvarsamd64_arm64.bat`) by linking objects of cl's and objects made
to measure one rule at a time, then comparing bytes (nothing ARM64 runs
on these machines). What differs from x64, and how turbonop-link does it:

- **The machine** is `/MACHINE`'s, else the first file's (x64 stays the
  default). The image's operating system and subsystem versions default
  to 6.2 (Windows 8's, ARM64's first), not 6.0.
- **Hybrid libraries**: the toolset's ARM64 libraries are ARM64X ones,
  their first members ARM64EC's. An ARM64 image searches a library led
  by ARM64EC members (or of them only) without LNK4272, as link.exe does.
- **No volatile metadata** (`.rdata$voltmd` is x64's): the load
  configuration's pointer to it is 0 with no base relocation, and the map
  lists `__volatile_metadata` as an absolute 0 (whether anything refers
  to it or not), the PDB as a public in the absolute section (when the
  load configuration refers to it).
- **Relocations** (`IMAGE_REL_ARM64_*`). A branch's displacement is
  ORed into the instruction, whatever its field held (a field's bits are
  never an addend: `bl` holding 1 with a target 0x17 words on gives
  0x17, holding 2 gives 0x82 for 0x80); everything else adds:

  | Type | Field | Value |
  |---|---|---|
  | `ADDR64`, `ADDR32`, `ADDR32NB` | 8, 4, 4 bytes | + the address (`ADDR32` its low 32 bits, no error), the RVA |
  | `REL32` | 4 bytes | + S - (P + 4) |
  | `SECREL`, `SECTION` | 4, 2 bytes | + the offset in its section; the section's number |
  | `BRANCH26`, `BRANCH19`, `BRANCH14` | `b`/`bl`; `b.cond`/`cbz`; `tbz` | ORs (S - P) / 4 |
  | `PAGEBASE_REL21` | `adrp`'s 21 bits | page(S + A) - page(P), A the field signed, in bytes |
  | `REL21` | `adr`'s 21 bits | S + A - P |
  | `PAGEOFFSET_12A`, `SECREL_LOW12A` | `add`'s 12 bits (its shift 0, else LNK2040) | (S + A) & 0xFFF, A the field |
  | `SECREL_HIGH12A` | `add`'s 12 bits (its shift 12, else LNK2040) | ((S + A) >> 12) & 0xFFF, A the field signed |
  | `PAGEOFFSET_12L`, `SECREL_LOW12L` | a load's or store's 12 bits | ((S + A) & 0xFFF) / size, A the field times the access's size (16 for `q` registers); not a multiple of the size is LNK2048 |

  `ADDR64` is a `DIR64` base relocation, `ADDR32` a `HIGHLOW` one.
  `TOKEN` (CLR's) isn't supported. A branch past its reach goes through a
  range-extension thunk (below).
- **An import's thunk** is `adrp x16, slot; ldr x16, [x16, slot]; br
  x16` (12 bytes, on 4 bytes, packed among the code as x64's).
- **Code's padding** is zeros, not `int3`.
- **The function table** (`.pdata`) has 8-byte entries (the function's
  RVA, then its unwind data's RVA or the packed form), sorted by function
  as x64's. An object whose `.pdata` section's entries aren't in strictly
  increasing order of function (one given twice too) is LNK1223, `the
  object's function table (.pdata) is damaged or out of order`, on x64 as
  on ARM64; each `.pdata` section is checked alone. The error is fatal
  once the map is written, as link.exe's: no image, and under `/Brepro`
  the map's time stamp is `ffffffff`.
- **Room for thunks under `/OPT:NOLBR`** (the default with `/OPT:NOREF`,
  so with `/DEBUG`; an `/OPT:LBR` or `/OPT:NOLBR` given wins whatever
  the order): once the image's code (laid out as usual) is 0x8000 bytes
  or more (0x7FF0 isn't), link.exe leaves, after each section of code,
  12 bytes of zeros (on 4 bytes) for each symbol outside the section that
  its branches (`BRANCH26`, `BRANCH19`, `BRANCH14`) name (`memcpy` and
  `memmove` are two, though at one address, and so are two functions ICF
  folded), and lays the image out again; with `/OPT:LBR`, none. `/INCREMENTAL`
  with `/OPT:LBR` is LNK1295, on every machine, but where `/LTCG`,
  `/PROFILE`, `/FORCE` or `/OPT:ICF` rules it out first. The PDB lists
  the room as `* Linker *`'s contributions (turbonop-link's doesn't
  yet).
- **Delay loading:** the DLL's `__tailMerge_` is 0x6C bytes of code on
  4 bytes (`stp fp, lr, [sp, #-0xE0]!`, x0-x8 and q0-q7 saved, `mov x1,
  x17`, `adrp x0; add x0` to the DLL's descriptor, `bl
  __delayLoadHelper2`, `mov x16, x0`, the registers restored, `br x16`);
  its `.pdata` entry's unwind data is packed (0x0760006D) and it has none
  in `.xdata`, though link.exe still makes the (empty) `.xdata` group
  there, which moves `.rdata$zzzdbg` before it (and the map has no
  `xdata` static). Each import's `__imp_load_` is `adrp x17; add x17` to
  its slot, then `b` to the tail merge (12 bytes, on 4). The bound
  table's room is x64's rounded up to 4 bytes (0x104 where x64's is 0x101
  or 0x102).
- **Range-extension thunks:** a branch (`BRANCH26`, 128 MB; `BRANCH19`,
  1 MB; `BRANCH14`, 32 KB) that can't reach its target goes to a thunk,
  `adrp x16; add x16, x16, #lo12; br x16` (12 bytes). Without `/OPT:NOLBR`'s
  room, link.exe walks each code section's pieces in order; the branches
  out of reach wait for an island, which goes after the last piece it can
  follow with its end still in reach of the earliest-waiting branch
  (islands are only ever forward of their branches, and only between
  pieces); it has a thunk for each waiting target once, the latest piece's
  targets first, each piece's in its relocations' order. A later piece
  never uses an earlier island's thunk. As an island moves what follows,
  a branch in reach before may not be after: link.exe takes it into the
  same island (turbonop-link lays the image out again until the islands
  stay the same). With `/OPT:NOLBR`'s room (above) each piece's thunks go in
  its own room, packed first, the rest zeros. A piece of code too large
  for any island to be in reach crashes link.exe (LNK1000);
  turbonop-link says the relocation is out of range.
- **`/GUARD:CF`:** an object not compiled with `/guard:cf` makes a
  function a target when it makes its address (`PAGEBASE_REL21`, `REL21`,
  `PAGEOFFSET_12A`) or stores it (`ADDR64`), not when it branches to it
  (so calls make none, unlike x64's `REL32`), loads from it
  (`PAGEOFFSET_12L`) or takes `ADDR32` of it. The delay-load helper is no
  target (ARM64's tail merge reaches it with `bl`). The rest is x64's,
  with three rules that turbonop-link now follows on both (the first two
  measured on both machines, the metadata bytes and the other tables'
  counts on x64):
  `__guard_flags` is "instrumented" (0x100) only if an object was compiled
  with `/guard:cf`; the long-jump table counts its targets as often as the
  objects list them and has room for that many, the targets in it once
  each and zeros after them (the EH continuation and address-taken import
  tables count each once); and when a function has metadata
  (`/GUARDSYM`, which the static CRT's riscchandler.obj gives), every
  table's entries have a byte of it (0 but the functions'), 5 bytes each.
  Without a load configuration (LNK4266) the map lists
  `_load_config_used` at the image's base.
- **The PDB:** CodeView's machine is 0xF6. (The section map's absolute
  entry has frame 0, as every machine's.)
- **Byte for byte link.exe's** (`/Brepro`, `/INCREMENTAL:NO`; the
  images, and their maps where compared): C with the dynamic CRT (10,752
  bytes), C++ with exceptions, thread-locals and virtual calls with the
  dynamic CRT (17,920) and the static one (150,528; the same with
  `/OPT:REF,ICF`), a DLL with exports (10,240) and its import library,
  `/DEBUG` with the debug CRT (27,648), the dynamic CRT (40,448) and the
  static one (612,864, with the room for thunks), delay loading (13,824;
  direct calls and `/DELAY:UNLOAD`, 14,336), `/GUARD:CF` (C++ with the
  static CRT, compiled with `/guard:cf` and without, 150,528; with
  `/DEBUG` and the static debug CRT; `/GUARD:EHCONT`; long jumps, with
  and without `/GUARD:NOLONGJMP`; delay loading; a DLL), and every object
  made to measure a rule here.
- **The PDB** is as logically link.exe's as x64's is (the same known
  differences: import libraries' modules, IPI's source lines), but for
  `* Linker *`'s contributions for the room for thunks.
- **Not yet:** the `.exp`'s ARM64 specifics, `/TURBONOP:incremental`
  (x64's only), Rust's `aarch64-pc-windows-msvc` links, ARM64EC and ARM64X.

## x86

32-bit x86 (`/MACHINE:X86`, `i686-pc-windows-msvc`): PE32 images,
measured against link.exe 14.52's x86 linker (`Hostx64\x86`) by linking
cl's objects with every CRT and objects made to measure one rule at a
time, then comparing bytes. What differs from x64, and how turbonop-link
does it:

- **The image** is PE32: magic 0x10B, a 0xE0-byte optional header with
  `BaseOfData` (the RVA of the first section after the code), 4-byte
  image base and sizes; the file header's `32BIT_MACHINE` (0x100),
  `LARGE_ADDRESS_AWARE` only with `/LARGEADDRESSAWARE`. The image base is
  0x400000 (a DLL's 0x10000000). No high entropy addresses:
  `/HIGHENTROPYVA`, even `:NO`, is LNK1246.
- **Decorated names.** A C name is `_name` (`__stdcall`'s `_name@n`,
  `__fastcall`'s `@name@n`): `/ENTRY:main` is `_main`, the linker's own
  symbols are `___ImageBase`, `___safe_se_handler_table`,
  `___guard_fids_table`... and an import's are `__imp__f@8` and
  `_f@8`. The load configuration is `__load_config_used`. A DLL's entry
  point that isn't `__stdcall` with 12 bytes of arguments is LNK4086.
- **Exports** (all machines, but x86 is where it matters). A name with an
  `@` is looked up as given. One without is looked up as a C name (`_f`
  on x86, `f` elsewhere); if that isn't defined, as any symbol whose name
  undecorated is the name (one leading `_` off on x86, or a leading `@`
  or `?`, then cut at the next `@`): `/EXPORT:f` takes `_f@8`, `@f@4` or
  `?f@@YAXXZ`. More than one is LNK4022 with an LNK4002 for each (sorted),
  then LNK2001 and LNK1120 about the import library; none is LNK2001 for
  the name as given. The import library's symbol is the definition's
  prefix, the export's name and the definition's suffix; its name type
  `UNDECORATE` (3) with a suffix or a prefix `@` or `?`, `NO_PREFIX` (2)
  for a `_` alone, else `NAME`; the exported name is the name cut at its
  first `@` for `UNDECORATE`. Ordinals, the export directory's strings,
  the export object's externals and the import library's members are in
  the order of the import symbols. An export a directive gives
  (`/EXPORT:_f` in `.drectve`, as cl writes `__declspec(dllexport)`) names
  a symbol: looked up as given, imported by it (`NO_PREFIX` for a `_` and
  no `@`, exported as the name without it; else `NAME`). The import
  library's and export object's objects are `32BIT_MACHINE` too.
- **Relocations** (`IMAGE_REL_I386_*`) add to what the field holds:
  `DIR32` the address (a `HIGHLOW` base relocation), `DIR32NB` the RVA,
  `REL32` from the field's end, `SECTION` the section's number, `SECREL`
  the offset in it, `SECREL7` its low 7 bits. `TOKEN` (CLR's) isn't
  supported.
- **Thunks.** An import's is `jmp [slot]` (6 bytes, packed, a `DIR32`
  base relocation); the import tables' entries are 4 bytes (an ordinal's
  flag bit 31). Delay loading: each import's `__imp_load_` is `mov eax,
  slot; jmp __tailMerge_<dll>` (10 bytes), the tail merge `push ecx;
  push edx; push eax; push descriptor; call ___delayLoadHelper2@8; pop
  edx; pop ecx; jmp eax` (0x11 bytes), the first `__imp_load_` before its
  tail merge, the rest after. No unwind data. These hold addresses, so
  each moves on as an object's piece does rather than let its address
  cross a page (below): a thunk that would end a page with its address's
  first bytes starts after `int3`s instead.
- **SafeSEH.** An image is SafeSEH unless `/SAFESEH:NO` when every
  object is compatible (its `@feat.00` has bit 0, or it has no code; an
  import library's pieces aside): its handlers (what the `.sxdata`
  sections name, each once, those in the image) go in `.rdata$sxdata`,
  sorted, and the load configuration's `SEHandlerTable` and `Count` point
  to them; with none, the image is `NO_SEH` (0x400). `/SAFESEH` with an
  incompatible object is LNK2026 for each (by its file's name), then
  LNK1281. If there are handlers and the load configuration's two fields
  don't have the addresses of `___safe_se_handler_table` and
  `___safe_se_handler_count` (whatever its `Size`), the image isn't
  SafeSEH (LNK4239 about its object), or with `/SAFESEH` isn't made
  (LNK1280).
- **No function table** (`.pdata`), no unwind data.
- **`.CRT`** is read-only on x86 whatever its sections say: a writable
  and a read-only `.CRT$X*` merge into one section without LNK4078 (x64
  keeps them apart and warns).
- **`/GUARD:CF`:** an object not compiled with `/guard:cf` makes a
  function a target only by a `DIR32` to it (not a `REL32`: calls make
  none). The rest is x64's.
- **The map's** addresses are 8 digits.
- **The PDB:** each module's `FRAMEDATA` subsections (each a relocated
  base, then 32-byte records relative to it) go to the DBI's new FPO
  stream, and the objects' `.debug$F` (16-byte `FPO_DATA`, its start a
  `DIR32NB`) to its FPO stream, each sorted by address; a COMDAT's only
  if it is kept. Modules are never copied from the last PDB (their frame
  data is in the DBI). CodeView's machine is 0x03 (80386).

Rules that hold on every machine, found while measuring x86 (each now
turbonop-link's on x64 and ARM64 too):

- **An address never crosses a page.** In an image that moves
  (`/DYNAMICBASE`, not `/FIXED`), link.exe places each piece of a section
  so that no place a base relocation patches (x86's `DIR32`, x64's and
  ARM64's `ADDR64` and `ADDR32`) crosses a 4 KB page, moving the piece on
  by its alignment until none does (data too; not for a `REL32` or an
  `ADDR32NB`; and not without `/DYNAMICBASE`, though a DLL's base
  relocations then cross).
- **An executable without `/DYNAMICBASE` is `/FIXED`** (no base
  relocations, `RELOCS_STRIPPED`) unless `/FIXED:NO`; a DLL keeps its
  relocations. x64's `HIGH_ENTROPY_VA` doesn't depend on `/DYNAMICBASE`
  or `/FIXED`, only on `/HIGHENTROPYVA` and large addresses; an x64 EXE
  with `/LARGEADDRESSAWARE:NO` is based at 0x400000.
- **A COMDAT's discarded copies** count toward its group's alignment as
  any discarded section does (a group starts on 64 bytes when a discarded
  copy wants 64 and the kept one 1).
- **Code's `int3` padding** goes up to an empty piece of an object's
  section as to any other (not zeros).
- **The load configuration** (`_load_config_used`) is looked for only if
  `__security_cookie` is defined or with `/GUARD:CF`; `/GUARD:CF` without
  one is LNK4266. One whose `Size` is below 4 or past its data's end (the
  section's) is LNK1329, as is one whose data ends before a field an
  option is about: `DependentLoadFlags`, `GuardFlags`, and the counts of
  the address-taken imports (`CF`), `longjmp` targets and continuations.
  On x86 the `Size` doesn't matter before Windows 8.
- **A `/DEF` makes the exports** (the directory, the import library and
  the export object) though it exports nothing: the directory's tables'
  addresses are then 0, and the export object has no `rgpv`, `rgszName`
  or `rgwOrd`. In a `.def`'s `EXPORTS`, only `LIBRARY`, `NAME`,
  `EXPORTS`, `SECTIONS`, `SEGMENTS`, `HEAPSIZE`, `STACKSIZE` and
  `VERSION`, in capitals, end the list; `Data DATA` or a line of `CODE`
  is an export.
- **The map** lists section 0's entries by value, the linker's own
  image-base entries after the absolutes.

- **Byte for byte link.exe's** (`/Brepro`, `/INCREMENTAL:NO`; the
  images and their maps): C with the dynamic and static CRTs, C with SEH
  (`__try`, both CRTs), C++ with exceptions (both), `/DEBUG` with the
  debug CRT, delay loading (one DLL and two), a DLL from a `.def` (its
  import library too; its export object but for the linker's path),
  thread-locals with TLS callbacks (both CRTs), `/GUARD:CF` (both CRTs,
  and with `/DEBUG`), 28 `/EXPORT` cases (decorated, undecorated,
  fuzzy, ambiguous, data, private, ordinals, `EXPORTAS`, directives,
  `.def` files), and every object made to measure a rule here.
- **Rust's `i686-pc-windows-msvc`:** this repository's hexcavator (18 MB
  in the development profile, 15 MB released), turbonop-link, the
  ltcg-probe's `ltcg-drive.exe` and its `c2.dll` (a `cdylib` of no
  exports, with its import library; its export object but for the
  linker's path), each link replayed through both linkers as rustc gave
  it (`/DEBUG`, `/SAFESEH`, `/LARGEADDRESSAWARE`, `/OPT:REF,ICF`, natvis
  files): byte for byte, in both profiles (the release links' ICF too,
  as x64's).
- **The PDB** is as logically link.exe's as x64's is: the same known
  differences (import libraries' modules, contributions' CRCs, IPI's
  source lines, named streams); its FPO and new FPO streams are
  link.exe's (but for the new FPO's string offsets, `/names` being in
  another order).
- **Not yet:** LNK4210 for each object of a `.CRT` section of
  its own (turbonop-link names the first); `TOKEN`; an export DLL with
  only `NONAME` exports (x64 too); `/TURBONOP:incremental` (x64's only).

## Phases

1. **A program links**: a C program with the dynamic CRT (`/MD`), then
   the static one (`/MT`), C++ with exceptions; x64. Runs, and agrees with
   `link.exe`'s image.
2. **lld's tests and the rest of the image**: DLLs and exports, `.def`
   files, delay loading, resources and manifests, `/GUARD:CF`, TLS,
   `/OPT:REF` and `/OPT:ICF`, `/MERGE`, `/SECTION`, `/ORDER`, `/MAP`.
3. **The PDB**: written by turbonop-link, in parallel; checked with DIA,
   WinDbg, and this repository's PDB reader.
4. **Speed**: large links measured and made faster
   ([turbonop-link-speed.md](turbonop-link-speed.md): clang's full `/DEBUG` link
   in 9.05 s, against link.exe's 20.0 s and lld-link's 30.0 s).
5. **LTCG**, from what prong 2 learns. Started: `/GL` objects and
   libraries of them link and run, with `CodeGen6`'s three lists as
   link.exe makes them (`docs/turbonop-link-c2.md`, "turbonop-link's LTCG"); the
   code-generation switches and byte identity remain.
6. **Other machines**: ARM64 (started: see "ARM64"), x86, ARM64EC,
   ARM64X.
