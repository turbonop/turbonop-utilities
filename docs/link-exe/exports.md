# link.exe: exports

The export directory, the export object, and the import library.

Tests: `exports.rs` (in `crates/link/linker/tests/it` unless said otherwise).

## Exports

Exports (`crates/link/linker/src/exports.rs`), as link.exe 14.52 takes them:
- One per name, the first given: the `.def` file's, then the command line's,
  then the objects' directives' (by its name, not what `EXPORTAS` exports it
  as). A repeat that says otherwise is LNK4197: a `.def`'s (about it) or the
  command line's (about the link) if it differs at all; a directive's (about
  its object, in order among its other messages) if it gives another ordinal,
  adds `NONAME` or `PRIVATE`, differs in `DATA` or in the symbol as written
  (`f` and `f=f` differ), or, against a `.def`'s or the command line's, in
  `EXPORTAS`.
- A directive's export that no export has the name of, but a `.def`'s or the
  command line's has its undecorated name (x86's `/EXPORT:_f` and `.def`'s
  `f`; `_g@4` and `@g@4` are `g`, and on every machine `?h@@YAHH@Z` is `h`),
  is that one, kept as given, whatever the directive says, and nothing is
  said. Its ordinal counts in the range as a `.def`'s repeat's does (`f` and
  `/EXPORT:_f,@5` export `f` at 5), and the import library's index keeps an
  empty place (offset 0) for it, but a `PRIVATE` one, after the exports before
  it. A later directive of its name is a repeat of it, as above (LNK4197 if it
  says otherwise, its ordinal not counted). Directives' exports aren't matched
  so with each other (`/EXPORT:_f` and `/EXPORT:f` are two exports).
- The unnumbered ones, in the order of their names, take the free ordinals from
  the smallest given (1 if none) up, filling the gaps between given ones (4 and
  7 given: 5, 6, 8, ...); with too few free up to 65535, from as far below as
  makes enough. The `.def`'s dropped repeats' ordinals count in the range (the
  directory's base and size, where numbering starts: empty slots) but are free.
- `/EXPORT:name[=internal][,@n[,NONAME]][,DATA][,PRIVATE | ,EXPORTAS,x]`: the
  words in that order, any case, each once, empty fields skipped; otherwise
  LNK1161, and LNK1119 for an ordinal outside 1..=65535 (decimal digits, as
  many as there are, in 32 bits that wrap: `@3x` is 3); LNK4051 for one or two
  trailing empty fields with none before them, or a trailing `=` (inferred from
  probes). An object's first bad export ends the link.
- The `.def` file's exports and the command line's are looked up once, when the
  libraries have nothing more of what the objects want (the `.exp` is made
  then, and what it refers to is searched for next): among the objects'
  definitions, then the opened libraries' names, as given (x86's `f` as `_f`);
  then as the undecorated name of one symbol there (`f` takes `_f@4`, `@f@8`,
  `f@@4`, `?f@@YAHXZ`): of those not C++ names, the one; with none, the one
  C++ name (`@f@4` beside `?f@@YAHH@Z` is `@f@4`). On x64 the name as given
  comes first; on x86 its `_f` is only one of them (`_f` and `@f@4`, or `_f`
  and `_f@4`, are two; `_f` and `?f@@YAHH@Z`, `_f`). Two are LNK4022 and an
  LNK4002 for each, C++ names too (the objects' by name, then each
  library's), about the `.def` file for its exports, and the export is
  unresolved (LNK2001 by its name, LNK1120; no files).
- On x86, a `.def` or command-line export named `_f` that is found as nothing
  (no `__f`, nor anything else, whatever it exports: `_f=nothere` too) is the
  export named `f`, if that one was found as given (as `_f`, or `f=g` as
  `_g`; not `f` found as `_f@4`): dropped without a word, whichever comes
  first, its ordinal counted in the range, and an empty place in the import
  library's index where it was (but a `PRIVATE` one's). Alone, or beside an
  `f` not found so, it is undefined; `__f` beside a dropped `_f` is too. Alternate names,
  weak externals' defaults and what the linker defines aren't definitions here.
  A directive's exports are only looked for as they are. What a member loaded
  later exports by a directive is not exported.
- A forwarder loads nothing: its function is only looked up so. Its own name
  takes the decoration its function was found with (`z=other.f`, `_f@8`:
  `_z@8`), as any export's does.
- LNK4102 for an export whose exported name is a deleting destructor's (`??_G`,
  `??_E`).
- A forwarder `x=dll.g` needs `g` defined (by ordinal, `dll.#5`, the export's
  own name), as any export needs its symbol: LNK2001 for each `.def` or
  command-line export whose symbol nothing defines, by export name, about the
  `.def` (its file name) or the link, even with `/FORCE:UNRESOLVED`; then
  LNK1120 about the import library. But a symbol with an `@` in it (decorated,
  as link.exe takes it: `g@8`, `?f@@YAHXZ`, `@3`) is the export object's
  reference instead: said with the objects' unresolved symbols, after theirs,
  by name, about the `.exp` by its file name, each with its hint (below); then
  LNK1120 about the image. Those `/FORCE:UNRESOLVED` lets through, exported
  with address 0.
- link.exe's exports pass, after every input is loaded (and so after the
  objects' own messages): the `.def` file's messages (LNK1104 if it can't be
  read, LNK1118, its repeats' LNK4197), the command line's `/EXPORT`s', each
  object's directives', each fatal one ending the link; the exports' unresolved
  symbols (above); LNK4216 for an export named for the entry point; then the
  import library and export object are written, and said ("   Creating library
  x.lib and object x.exp", or of the one with `/NOIMPLIB` or `/NOEXP`), then
  LNK4070 if the `.def`'s `LIBRARY` or `NAME` (its extension added) isn't the
  image's file name in any case (`x.exp : warning LNK4070: the export file was
  made for other.exe, but the output is 'x.dll'; its /OUT is not followed`, the
  `.exp` by its file name, the image as given), before the unresolved symbols'
  lines and the layout's warnings (LNK4039). An ordinal given twice ends the
  link: LNK1121 "two exports have ordinal 3", about the `.def` if the repeat is
  its, else the link. **On purpose, not link.exe's:** a link that fails leaves
  no file it wrote. link.exe leaves the import library and export object when
  the unresolved symbols (LNK1120) or those defined twice (LNK1169) end the
  link, an empty image when this pass does, and with `/DEBUG` or `/MAP` an
  unfinished PDB or map. The last link's image, if any, stays, but for a
  warning `/WX` makes an error: then it's deleted, as link.exe's. turbonop-link
  reads the `.def` file before the link (it sets options) but says what it
  found there in that pass.
- The `.def` file, read line by line: `;` starts a comment (in quotes too);
  words are split by spaces and tabs. A line's first word starts a statement if
  it is `NAME`, `LIBRARY`, `EXPORTS`, `SECTIONS`, `STACKSIZE`, `HEAPSIZE` or
  `VERSION`, in upper case only. Inside `EXPORTS` or `SECTIONS` any other is an
  export's or a section's name; elsewhere LNK4017 "<word> means nothing for
  this machine; skipped" (`DESCRIPTION`, `exports`). Its messages name it as
  given, with its line (`sub\x.def(4)`), or without one for its LNK4197s and
  LNK1121, in line order; the first fatal one ends the link.
  - `LIBRARY` or `NAME`: the first word is the name, whatever it is (`LIBRARY
    BASE=0x2` names it `BASE=0x2`); only double quotes group (an unclosed one
    runs to the end). Then `BASE=n`: anything else is LNK1118 "syntax error in
    '<keyword>' statement", a bad or spaced base "syntax error in 'NAME'
    statement" even for `LIBRARY`. A directory is dropped (LNK4093); a second
    such statement is LNK4275. `.exe` or `.dll` is added; that is the export
    directory's name.
  - `STACKSIZE` and `HEAPSIZE`: one word, `[reserve][,commit]`: the reserve a
    whole number, the commit what a number starts the rest (`1,2,3` commits 2);
    `x,` is a syntax error; a commit above the reserve LNK1229. The first
    statement counts. `VERSION major[.minor]`, decimal, each at most 65535; the
    last counts.
  - `SECTIONS`: `name attributes`, each of `READ`, `WRITE`, `EXECUTE`,
    `SHARED`, `DISCARDABLE` in any case, as `/SECTION`'s letters.
  - `EXPORTS`: `name[=internal]` (spaces around `=` allowed; `a=` no internal;
    `a==f` the internal `=f`; quotes are the name's own), then in order `@n`
    (or `@ n`: sign and decimal digits, wrapping in 32 bits; LNK1119 outside
    1..=65535) and `NONAME`; `DATA` or `CONSTANT` (LNK4087, imported as a
    constant: `IMPORT_OBJECT_CONST`, with both its names); `PRIVATE` or
    `EXPORTAS x`. Keywords in any case; anything else LNK1118 "syntax error in
    '<word>' statement".
  - Any `.def`, even empty, makes an export table (with no exports, no address
    table: `AddressOfFunctions` 0), import library and export object, and the
    Rich header counts the export object.
  - The export object's `.drectve` (after a UTF-8 byte order mark, its data to
    an even length) has the statements but `EXPORTS` as options, in their
    order: ` /DLL /OUT:x.dll /BASE:0x10000000`, ` /STACK:9,2`, ` /HEAP:4096`, `
    /VERSION:3.7`, ` /SECTION:.data,RW` (letters in the alphabet's order);
    without any, none.
- The directory's strings, after the DLL's name, go by export in the order of
  their names (`EXPORTAS` aside), each's exported name then its forwarder's
  string; the name pointers are sorted by exported name. With no export by
  name, no name pointers or ordinals and both addresses 0.

## A `/DEF` makes the exports

A `/DEF` makes the exports (the directory, the import library and the export
object) though it exports nothing: the directory's tables' addresses are then
0, and the export object has no `rgpv`, `rgszName` or `rgwOrd`. In a `.def`'s
`EXPORTS`, only `LIBRARY`, `NAME`, `EXPORTS`, `SECTIONS`, `SEGMENTS`,
`HEAPSIZE`, `STACKSIZE` and `VERSION`, in capitals, end the list; `Data DATA`
or a line of `CODE` is an export.

## The export object

The export object (`.exp`, `crates/link/linker/src/exp.rs`) is link.exe's byte
for byte but the linker's own path in `S_ENVBLOCK` (and the lengths and offsets
it moves): an x64 object stamped 0xFFFFFFFF; `.edata` (the directory with its
addresses zero, a forwarder's string in it, ADDR32NB relocations to `szName`,
`rgpv`, `rgszName`, `rgwOrd` (those two, and their symbols, only with an export
by name; `rgpv` only with an export), then per export, by the exports' names,
its slot to its symbol and, if it has a name, the next name pointer to its
string's `$N`); `.debug$S` (S_OBJNAME the `.exp`'s path as formed, S_COMPILE3
for LINK 14.52.37029, S_ENVBLOCK cwd and exe, an S_EXPORT per export by name
with its flags (a forwarder 0x20, its own symbol); with a `.def` file its
SHA-256 (0xF4) and absolute path (0xF3)); `.drectve` only when a `.def` file
names the image (` /DLL /OUT:x.dll` for `LIBRARY x`, ` /OUT:x.exe` for `NAME`),
with a NUL after it; the symbols `@comp.id`, `@feat.00` 0x810, the sections',
the directory's parts, `$N`s, then one per export by name: what it exports,
undefined (twice if two exports export it), or for a forwarder a static named
for the export at its string. It's written beside the import library
(`/IMPLIB`'s name with `.exp`), with `/NOIMPLIB` too, not with `/NOEXP`.

## The import library

The import library (`.lib`, `crates/link/linker/src/implib.rs`) is link.exe's
byte for byte, with and without `/Brepro` (it doesn't change it), for x64:
- Members: the import descriptor, the null import descriptor, the null thunk,
  then a short import object per export not `PRIVATE`, in the order of their
  names (bytes: `B` < `_` < `a`). Each header's date is -1, uid and gid blank,
  mode 0; a name of more than 15 bytes in `//` (once, NUL-terminated, the
  member's `/0`).
- The first linker member's symbols are in the order the exports were given
  (the exports' order above), each member's sorted (`Beta` before `__imp_Beta`,
  `__imp_alpha` before `alpha`), at the members' offsets; the second linker
  member's member table is in that order too (not the file's), its symbols
  sorted with indices into it.
- Each member's time stamp is the first 4 bytes of the SHA-256 of the member
  with its stamp 0xFFFFFFFF, little-endian, with the top two bits set (proven
  on 84 members of 7 libraries).
- The descriptor objects: `.debug$S` first (on 1, discardable, read-only:
  signature 2, `S_OBJNAME_ST` with signature 0 and the DLL's name as a
  length-prefixed string, `S_COMPILE2_ST` for LINK, AMD64, front end 0.0.0,
  back end 14.52.37029, "Microsoft (R) LINK"; not padded), and `@comp.id`
  0x010190A5 (product 0x101) the first symbol. A section without relocations
  points at the last relocations before it (the descriptor's `.idata$6` at
  `.idata$2`'s), 0 if none.
- An export given an ordinal (`@n`, on the command line or in the `.def` file)
  is imported by its ordinal, as a `NONAME` one is; the others by name with
  their hint (`EXPORTAS`: name type 4, the name after the DLL's).
