# link.exe: the PDB

What link.exe 14.52 puts in a PDB. turbonop-link's is to be logically the same,
not byte for byte.

Tests: `pdb.rs`, `fixups.rs`, `types.rs` (in `crates/link/linker/tests/it`
unless said otherwise).

## The PDB's modules

The PDB's modules are as link.exe 14.52 makes them: one per module name and
object name.
- Objects of one name in one library are one module, where the first was
  loaded. Its records are theirs one after another. This covers an import
  library's descriptor, null descriptor and null thunk objects, each named for
  the DLL.
- Those objects' `.debug$S` are C11 (signature 2: records with no subsections)
  with `S_OBJNAME_ST` and `S_COMPILE2_ST`. They are written as `S_OBJNAME` and
  `S_COMPILE2`, their names NUL-terminated.
- Objects whose later members bring more than symbols (lines, file checksums)
  or other types each keep a module of their own. Such an object is never
  copied from the last PDB, and a patch relink that changes one links in full.
- The import tables' contributions are their pieces, as link.exe lists them:
  - `Import:<dll>` has each import's lookup and address entries (`0xC0401040`),
    its hint/name (`0xC0201040`) and its thunk (`0x60101020`).
  - The DLL's module (its descriptor objects') has its directory entry, its
    name, and its tables' terminators, with those objects' sections'
    characteristics.
  - The null directory entry belongs to the null import descriptor's module.
- A DLL with no descriptor object loaded gets a module made for it, after the
  objects'. The DLL modules made this way and the `Import:` modules follow the
  import directory's order. A Rust program's `Import:` modules still differ;
  see TODO.md.

## A module's first contribution

A module's first contribution is its first code's; without code it is none
(section 0xFFFF, size -1). An `Import:` module's is its first thunk's: its
thunks are by decorated name, the last first, each named as undecorated
(`N::f`; x86's `_Sleep@4` is `Sleep`).

## The PDB's section contributions

The PDB's section contributions are those link.exe 14.52 lists: each input
section's, the linker's own pieces' and the import tables' (an entry 8 bytes,
x86's 4), but none of the function table (`.pdata`, which the linker sorts) nor
of the base relocations. A piece's characteristics have the alignment it was
placed at (a function `/GUARD:CF` raises to 16 bytes says so), the export
directory's none; a common's are a COMDAT's of uninitialized data. (The
incremental layout keeps the function table's.)

## Their data CRCs

Their data CRCs (`pdb::data_crcs`), found by matching link.exe's values against
the inputs, then by objects with made-up checksums. The relocations' CRC is
always 0, and so is the data CRC of what the linker makes (import tables,
thunks, `* Linker *`'s pieces).
- Without `/OPT:ICF`: the checksum in the section's definition (its symbol's
  auxiliary record), whatever the section's bytes are; uninitialized data's is
  0. Compilers write the PDB's CRC-32 of the bytes there (`SigForPbCb`: the
  reflected IEEE polynomial from 0, no inversion), MSVC's RTTI without the
  padding after each structure; MASM writes 0.
- With `/OPT:ICF` (which `/OPT:REF` implies), what ICF hashed: the low half of
  the section's `.chks64` entry, if its object has one (MSVC writes the first 8
  bytes of each section's SHA-256 there), for every section; else, for a
  section ICF may fold (`icf::is_candidate`) that is code or unwind data, the
  first 4 bytes of its bytes' SHA-256; else 0 (LLVM's constants and a
  function's exception table in `.rdata` among them).

## The PDB's publics

Each external definition in the image, an alias at its target, and what the
linker defines that something refers to (the `/GUARD` tables' addresses and
counts, `__guard_flags`, `__volatile_metadata`; absolute ones in the section
after the last). Not a function override's name (`f_$fo$`) nor its default's
(`f_$fo_default$`). The flags say only whether the symbol's type is a
function's (2): a label in an assembler's code has none, nor an alias of one.
An image with exports is "instrumented" (`__guard_flags` has 0x100) though none
of its objects is: link.exe counts its own `.exp`.

## The PDB's types

The PDB's types are those the objects' symbols and inlinee lines name, and what
those name (the merge's walk from them), as link.exe's. `/OPT:REF` and
`/OPT:ICF` don't change them: link.exe 14.52 keeps the types of a COMDAT that
won its selection but isn't in the image (an unreferenced function, a folded
one), though its symbols aren't in its module, so a Rust program (rustc passes
`/OPT:REF,ICF` with `/DEBUG`) has the 19,202 types it has with `/OPT:NOREF`.
Such a COMDAT's `.debug$S` is read for its index fields alone, unrelocated. (An
incremental link keeps every type, pruning none.)

## `* Linker *`'s symbols

`* Linker *`'s symbols, as link.exe 14.52's:
- An `S_COFFGROUP` for each COFF group: the image's own list, and the groups
  whose sections are all empty (`.gfids$y`), of size 0.
- `S_ENVBLOCK`'s `cmd`: the options given (`LINK`'s, response files' and
  `_LINK_`'s too), each after a space and in quotes if it has a space, without
  the inputs; left out where the record would be over 64 KB. `/TURBONOP:`
  options aren't listed.

## The export object's module

An image with exports has its `.exp` as a module of the PDB, as link.exe 14.52
links it as an object:
- It comes after the files loaded before the exports were looked up, so before
  a library member loaded for an export, and before the `Import:` modules. Its
  names are the `.exp`'s full path.
- It has what the `.exp`'s `.debug$S` has: `S_OBJNAME`, `S_COMPILE3`,
  `S_ENVBLOCK`, an `S_EXPORT` for each export, and the `.def` file as its
  source. The export directory is its contribution.
- It is there with `/NOEXP` and `/NOIMPLIB` too. With `/NOEXP` link.exe names
  it for a temporary file (`lnk{GUID}.tmp`), turbonop-link for the `.exp` there
  would be.

## x86's frames

x86's frames (`FRAMEDATA`) are in the PDB by address, each naming its program
in `/names`. (Those of functions folded to one address are the same as
link.exe's in another order.) A patch relink can't make them again, so a PDB
with frames is linked in full; so is one with `/PDBINJECT:MAPFILE`'s map.

## `/NATVIS` files

`/NATVIS` files go in the PDB as link.exe 14.52 puts them (`pdb_sources`; rustc
passes four):
- Each is an injected source. `/src/headerblock` is a `SrcHeaderBlock` (version
  19980827, its size, a FILETIME (ours the image's time stamp's), the PDB's
  age, 44 zero bytes), then the reference implementation's `Map<NI,
  SrcHeaderOut>`. The map is keyed by virtual name, starts with one bucket, and
  grows to `2(n·2/3+1)` when its count reaches `n·2/3+1`. A key's bucket is its
  low 16 bits modulo the capacity, probing on. Each 40-byte entry holds the
  file's name as given, an empty object name, its virtual name (the name in
  lower case), the PDB's CRC-32 of its bytes (`SigForPbCb` from 0), and its
  size. The bytes are in `/src/files/<virtual name>`. A later file of the same
  virtual name replaces the earlier (`ONE.natvis` after `one.natvis`).
  `.\one.natvis` is another file.
- `* Linker *` lists each one as a source file by its full path (one given
  twice, twice), with its SHA-256 among its file checksums (kind 3).
- A file that can't be read is LNK1104 (`cannot open file 'x.natvis'`), an
  empty one LNK1136. Without `/DEBUG` the files aren't read.
- A patch relink keeps the last PDB's `/src/` streams if every file's bytes are
  as they were. Otherwise it links in full; a changed list is a changed command
  line.

## `/SOURCELINK` files

`/SOURCELINK` files (the option may be given several times) go in the PDB as
link.exe 14.52 puts them (`pdb_sources`):
- Each is a named stream of its bytes (whatever they are: JSON isn't checked),
  `sourcelink$1`, `sourcelink$2` and so on, and one more stream after the last,
  empty.
- `* Linker *` lists each as it does a `/NATVIS` file, the two options' files
  in the command line's order.
- The errors are `/NATVIS`'s: LNK1104, then LNK1136, of each the `/NATVIS`
  files' first. A patch relink keeps or refuses them as it does those.

## `/PDBSTRIPPED[:file]`

`/PDBSTRIPPED[:file]` writes a second PDB without private symbols, made from
the first once that is written (`pdb_write::strip`), after a patch relink too.
Without a name it is `x.stripped.pdb` beside `x.pdb`. As link.exe 14.52's:
- The GUID, signature and age are the PDB's. The DBI's flags say stripped (2).
- It has the publics, the modules' names, the section contributions (CRCs 0),
  the section headers, and what unwinding needs: `FPO`, `FRAMEDATA` (with the
  programs it names in `/names`), and the copies of the function table and
  unwind data. Not the fixups.
- A module's symbols are its `S_LPROC32`s, type 0, each with an `S_END`, and
  their references among the globals. No types, lines, source files or named
  streams of files.
- LNK1201 if it can't be written or the file there isn't a PDB, LNK1212 if it
  is the PDB itself.
- Differing: the modules' lists of the globals they refer to, which
  turbonop-link leaves empty in both PDBs.

## `/DEBUGTYPE`

`/DEBUGTYPE` takes `CV`, `PDATA` and `FIXUP`, as link.exe 14.52 does (it
rejects every other value with LNK1117). `PDATA` and `FIXUP` add streams to the
PDB (the DBI's optional debug streams), not entries to the image's debug
directory:
- `PDATA`: a copy of the function table (slot 8: `.pdata`, sorted) and of the
  unwind data (slot 7: the `.xdata` group), each after a 32-byte header:
  version 1, the header's size, the bytes' size and RVA, the image base (u64),
  and 0 (u64). Both are byte-identical to link.exe's.
- `FIXUP` (slot 2): each relocation the image applied, 12 bytes:
  - its type (u16);
  - flags (u16): 0x8000 if the symbol is a function (its definition's type, or
    an import's thunk), 0x4000 if a label, else 0;
  - the site's RVA (in `.pdata`, the sorted entry's) and the symbol's RVA (u32
    each, without the addend).

  The list covers the objects' sections in the image, and the tables
  turbonop-link builds where link.exe relocates import library pieces: the
  import and delay-load tables, thunks, tail merges and descriptors. It also
  holds the debug directory's CodeView entry. The function table's entries come
  last, by address. The files come in link.exe's module order: the command
  line's objects from the last to the first, then each library's members from
  the last in the archive to the first. The records for what the linker makes
  have the machine's relocation types (x64's, ARM64's, x86's), as link.exe's.
- `FIXUP` makes the image non-incremental, as link.exe's (no
  `/TURBONOP:incremental`). A patch relink doesn't make `PDATA`'s copies yet,
  so with `PDATA` a relink links in full.
