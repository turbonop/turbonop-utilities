# Raising PE images, and lowering them back

The design for step 8.6 of [raising.md](raising.md#plan): raising a
linked PE image (an `.exe` or `.dll`, with its PDB) into the same module
that objects raise into, transforming it, and lowering it back to an
image and a PDB that are correct for the new layout.

Read [raising.md](raising.md) first. This uses its terms (*raise*,
*lower*, *module*, the layers), its module and its functions of blocks,
and its unwind, EH, and CodeView regeneration. What follows is what
images add.

## What is different about images

An object says where every address is: each one has a relocation. An
image has been linked, so most of that is gone:

- **Absolute addresses** keep a trace: a base relocation names each
  site, but not what it points at. Where two things meet (the end of one
  array, the start of the next), the target is ambiguous.
- **PC-relative operands** in code are found by decoding. The site is
  certain on x64; on ARM64, an `ADRP` must be paired with the
  instruction that completes it.
- **Image-relative words** (RVAs) in data leave no trace at all, unless
  they belong to a table the format defines (`.pdata`, the EH tables,
  the load config's tables, exports, resources, the debug directory).
  MSVC's x64 switch tables and RTTI are made of them.
- **The linker made things** that no object had: the import and export
  directories, base relocations, the guard tables, the debug directory's
  entries, ARM64 range thunks, the headers. Lowering must make them
  again, for the new layout.
- **The PDB describes the old layout.** Every address in it changes.

The FIXUP stream fills most of that gap.

## Where the references come from

Raising an image has three tiers, by what it is given. Every reference
says how it was found, as its `Certainty`: `Certain` or `Inferred`.

| Tier | Given | References | What can move |
|---|---|---|---|
| **A** | the image, its PDB, and the PDB's `/DEBUGTYPE:FIXUP` stream | all `Certain`: the FIXUP stream, plus the tables the format defines | anything |
| **B** | the image and its PDB, no FIXUP stream | `Certain` where the format or the decoder says so; `Inferred` where we chose a target or found an RVA in data | code, when every reference into it is accounted for; data stays where it was |
| **C** | the image alone | as B, with function bounds from `.pdata`, exports, and the guard tables, and no pieces for data | code inside functions; data stays where it was |

**v1 is tier A** (decided; see [Decisions](#decisions)).
Tiers B and C come after, scored against tier A's truth.

### Tier A: the FIXUP stream

The stream ([rtti-strip.md](rtti-strip.md#the-fixup-stream)) is in the
PDB, in the DBI optional debug header's slot 2. It has one 12-byte
record per relocation the linker applied:
`u16 type, u16 flags, u32 site_rva, u32 target_rva`.

- **The type is a COFF relocation type**, so the object path's
  relocation maps read it, unchanged.
- **The target is the symbol, not the symbol plus addend.** That is what
  makes it certain: `array + 8` and `next_array` differ even when they
  are the same address. The addend comes from the bytes at the site.
  With the target known, every type's value gives it exactly:
  - `ADDR64`, `ADDR32`: value − image base − target;
  - `ADDR32NB`: value − target;
  - `REL32_n`, `BRANCH26`, ...: from the decoded field, as for objects;
  - `SECREL`: value − (target − its section's start);
  - ARM64 `PAGEBASE_REL21` with its `PAGEOFFSET_12A`/`12L`: the pair
    gives the full address, and the addend is that minus the target.
- **The flags** say whether the target is a function (`0x8000`) or a
  `LABEL` symbol (`0x4000`).

**What the stream covers.** Measured on link.exe 14.52's
(testdata/fixup: x64, ARM64, and x64 with LTCG; `turbonop-pdb`'s
`tests/fixup.rs`):

- every relocation of every non-discardable input section, code and data
  alike: `.pdata`, `.xdata`, EH tables, `.CRT$X*`, the load config, TLS;
- what the linker made for imports (descriptors, the IAT, thunks),
  delay-load imports, and local imports;
- the guard CF function table and the EH continuation table, every
  entry;
- of the debug directory, only the CodeView entry's data.

So every base relocation and every `.pdata` field is a record's, and
LTCG changes none of this. turbonop-link's stream matches: PR #352 made
its types, sites, and order link.exe's on x64, ARM64, and x86, and
PR #355 made it name the guard tables' entries, as link.exe's does.

**What it does not cover,** and where raising gets each instead:

| Missing from FIXUP | Raised from |
|---|---|
| the guard tables' flags | the load config's tables, parsed: each entry a reference with its flags |
| the export directory | exports, parsed |
| `.rsrc` | the resource tree, parsed: each data entry's RVA a reference |
| the debug directory's other entries (POGO, VC feature, repro, ex-DLL-characteristics) | the debug directory, parsed |
| the SafeSEH table, volatile metadata | the load config, parsed |
| ARM64 range thunks | decoded: a branch to a thunk becomes a branch to the thunk's target, and lowering makes thunks again |
| relocations inside sections that ICF folded away | none needed: only the leader is in the image |
| the base relocation table | it is derived; see [lowering](#lowering-a-module-to-an-image) |
| label differences inside one section (clang's jump tables) | none in objects either; layer 3's jump-table recognition, as `Relation::Difference` references, as for objects |

**The cross-check.** A tier A raise fails, and says where, when:

- a base relocation's site has no `ADDR64`/`ADDR32` reference;
- a reference's site doesn't hold the value its target and addend give;
- a decoded PC-relative operand has no reference;
- a parsed table's entry disagrees with a FIXUP record at the same site.

So the FIXUP stream and the format's own tables vouch for each other,
and a missing record is found rather than guessed.

### Tier B: inference with a PDB

- **Sites:**
  - base relocations give every absolute address's site, `Certain`;
  - decoded RIP-relative operands, and ARM64 `ADRP` pairs that
    `turbonop-xref`'s register tracking completes, give PC-relative
    sites, `Certain` for x64's and `Inferred` for an `ADRP` paired
    across blocks;
  - the format's tables give their RVAs, `Certain`;
  - MSVC's x64 switch tables (`[base + index*4 + table]` with `base =
    __ImageBase`) give their RVAs, as `turbonop-verify` reads them,
    `Inferred`.
- **Targets:** the PDB's contributions, procedures, publics, and data
  symbols name the piece a value lands in. A value at a boundary (one
  piece's end, the next one's start) takes the piece a decoded access
  implies, and is `Inferred`.
- **What can't be found:** an RVA held in data that no table defines.
  So in tier B, **data keeps its RVA** (it is pinned), and code moves
  only when every reference into it is accounted for. A function that a
  value in pinned data might point into is pinned too.
- **Scored against tier A:** we build programs with the FIXUP stream,
  raise them both ways, and report for each kind of site the references
  tier B found, missed, and got wrong. Tier B ships when those numbers
  are measured, not before.

Tier C is tier B without the PDB: functions from `.pdata`, exports, the
guard CF table, and the entry point; no pieces for data, so all of it is
pinned.

## The layers, for images

The same layers as objects. Each boundary is its own round trip.

| Layer | What it holds | Raise up to it | Lower back down |
|---|---|---|---|
| **0. Bytes** | the image file; the PDB file | — | — |
| **1. Format model** | the editable PE image (new; below), and the PDB's streams (`turbonop-pdb`) | parse | write; byte-exact |
| **2. Module** (`turbonop-raise`) | pieces of code and data, each with its references; symbols at labels; the image's own data; the derived tables, as references to be regenerated | split the image into pieces; read references from FIXUP and the tables; disassemble code with a symbolizer that answers from them | lay the pieces out; assemble; derive the tables; build the format model |
| **3. Functions of blocks** | as for objects | as for objects, with `.pdata`, `.xdata`, EH tables, and CodeView read from the image and PDB | as for objects; then the PDB, rebuilt for the new layout |
| **4. Semantics IR** (later) | | | |

### Layer 1: the editable PE image

A new editable model, in `turbonop-pe-image` (which today only reads,
and whose docs already promise one). It is built apart from
turbonop-link's `Layout` and `Image`.

- **What it holds:**
  - the DOS header and stub, and the Rich header, as bytes;
  - the file and optional headers, as values;
  - the data directories, as (RVA, size);
  - the section table, with each section's bytes;
  - the padding between sections, and each section's tail, as bytes;
  - the certificate table and the overlay, as bytes.
- **What it writes:** the same bytes, given the same values. Given new
  values, it lays sections out by the file and section alignments, and
  recomputes the checksum.
- **Its check:** every PE we have round-trips byte for byte (testdata,
  System32, the Windows SDK's and the toolchains' binaries), in
  parallel. A fuzz target does the same on arbitrary bytes.

### Layer 2: the module, for images

Raising an image gives the same `Module` that objects give, so every
transform written for objects works on images.

- **Pieces are the object sections the image was linked from.** The
  PDB's section contributions name each one: its module, RVA, size, and
  characteristics. Each becomes a module `Section`. Its
  `SectionFormat::Pe` records:
  - its output section, and its place there;
  - its original RVA;
  - its contributing module (the object or library member);
  - its grouped-section name (`.CRT$XCU`, `.text$mn`), where the POGO
    debug entry's COFF groups give one. Lowering keeps grouped sections
    sorted by their `$` suffix, as the linker did.

  So an image raised in tier A looks like its objects' sections, already
  resolved against each other. Bytes that no contribution covers (the
  linker's own: import thunks, range thunks, padding) become pieces of
  their own, by what they are.
- **Symbols** come from the PDB: publics, procedures, and global and
  static data, each bound to a label in its piece. A reference's target
  with no symbol gets a label of its own (`Referent::Label`).
- **References** are those of [the tiers above](#where-the-references-come-from).
  isa/core already has what images need (`Referent::Image` for
  `__ImageBase`, `Relation::ImageRelative`, `Relation::Difference`),
  except one new relation:
  - `FileOffset`: the debug directory's `PointerToRawData`.
- **The image's own data** goes in `FormatData::Pe`: the DOS stub, the
  Rich header, header values that aren't derived (subsystem, versions,
  DLL characteristics, stack and heap sizes, time stamp), the output
  sections' names, order, characteristics, and fill byte, and the
  overlay.

### Carried and derived

Each of the image's tables is one of two kinds, and the split decides
most of lowering:

- **Carried:** data with references, in a piece, moved like any data.
  It needs nothing at lowering but its references patched. These are:
  - the import directory, lookup tables, IAT, and hint/name entries;
  - the delay-load descriptors and their tables;
  - the export directory, address table, and name tables;
  - `.rsrc`;
  - the load config (the CRT's `_load_config_used`) and the TLS
    directory (`_tls_used`);
  - the debug directory, and its CodeView entry's data;
  - `.xdata` and the EH tables (regenerated by layer 3 when blocks
    move, as for objects).
- **Derived:** computed from the module at lowering:
  - the headers' sizes, bases, entry point, and data directories;
  - the base relocations, from every `Address` reference;
  - `.pdata`, sorted by start (layer 3 regenerates its entries);
  - the guard tables, sorted, from their entries' references and flags;
  - the SafeSEH table and volatile metadata, sorted;
  - the POGO entry's COFF groups, from the pieces' placement;
  - ARM64 range thunks, for branches out of reach;
  - the `/Brepro` hash and time stamps, by link.exe's rule (which
    turbonop-link already follows);
  - the checksum.

**The identity check covers derivation.** Raise, then lower with nothing
moved, and each derived table must equal the original. That holds in
every tier, so it runs on images with no PDB too (System32): if our base
relocations are the original's, every absolute address was found.

## Lowering a module to an image

1. **Order** the pieces: the original order unless a transform changed
   it. Pinned pieces keep their RVAs. Grouped sections stay sorted.
2. **Lay out:** assign each piece an RVA by its output section and
   alignment, padding with the section's fill byte (`CC` for code). Code
   is assembled across the whole image, because every reference
   resolves now; branches relax from their original lengths, as for
   objects, and ARM64 branches that no longer reach get range thunks.
3. **Patch** every reference's field: the address, RVA, section offset,
   or file offset that its target's new place gives.
4. **Derive** the tables above.
5. **Build** the format model, and write it.
6. **The PDB:** see [below](#the-pdb).
7. **The certificate** no longer matches. It is dropped, and the driver
   warns that a signed image was lowered changed. Raising alone never
   warns.

The image layout is our own, in `turbonop-raise`. It uses nothing from
turbonop-link. The leaf pieces it needs (base relocation blocks, the
checksum) are small and are written again in `turbonop-pe-image`; turbonop-link may adopt them later only if that costs it
nothing, measured.

## The PDB

The PDB must describe the new layout, so that debuggers, dbghelp, and
our own tools see lines, locals, inline frames, and stacks at the moved
addresses. Two ways:

- **Rewrite** (decided). Every stream with an address in it is rebuilt
  over a `CodeMap` from old addresses to new ones, given by the labels:
  - module streams: symbols through `turbonop_codeview::rebuild_symbols`
    (8.4), and their C13 lines;
  - the DBI's section contributions, section map, and section headers;
  - publics (their address map re-sorted) and globals;
  - FPO and frame data, for x86;
  - a new FIXUP stream, from the module's references, so the output can
    be raised again in tier A, and transforms compose.

  Types, IDs, names, and named streams (`/natvis`, source link) are
  unchanged and carried over, copied block for block into a new MSF
  file with no dead blocks (`turbonop-pdb-write`'s `msf::compact`). This is the same regeneration
  as objects, so it is tested the same way.
- **OMAP** (decided against). Keep the PDB as it is, and add the `OMAP_TO_SRC` and
  `OMAP_FROM_SRC` streams and the original section headers. It is
  small and fast, and dbghelp and WinDbg apply it. But our own reader,
  symbolizer, and debugger don't (nothing here applies OMAP today), a
  re-raise would see the old addresses, and an S_BLOCK32 widened by
  layer 3 can't be said in OMAP.

**The PDB's identity:** the rewritten PDB and its image get a new GUID
(derived from the new image, so it is reproducible), with age 1
(decided). Keeping the old GUID would give two different PDBs one
name on a symbol server.

## Images we won't raise yet

Each is refused with a clear reason, never raised wrong:

- **ARM64EC and ARM64X**: the hybrid code map, the second `.pdata`
  table, and DVRT ARM64X fixups. They come after x64 and ARM64. We have
  no hybrid test images yet, and turbonop-link can't make them.
- **`/clr` and IL-only images**: raised as pinned bytes at most.
- **XFG**: the hash before each function moves with it, as part of the
  function's piece. That needs the piece to start at the hash, which
  the PDB's contribution does; it is checked, not assumed.
- **Images with a dynamic relocation table** other than ARM64X's
  (function overrides, guard RF): pinned, until we model them.

## Checks

- **Layer 1:** every PE round-trips byte for byte, as above.
- **Identity:** raise, lower with nothing moved, and the image is
  byte-identical, and the PDB too where nothing in it changed. Over:
  - testdata's images;
  - programs we build with `/DEBUGTYPE:CV,FIXUP`, with link.exe and
    turbonop-link, x64 and ARM64, with `/guard:cf`, `/guard:ehcont`,
    C++ EH, SEH, delay loads, TLS, resources, LTCG, and Rust;
  - in tiers B and C, System32 and the SDK's binaries (read only: what
    they hold is checked here and never leaves this PC).
- **Two roads, one image.** The strongest check: shuffle the objects
  with a seed and link them with turbonop-link; and separately, link
  them, raise the image, and shuffle it with the same seed. The two
  images must be byte-identical, and the two PDBs equal by
  `turbonop-verify`. Raising an image and raising its objects then agree
  exactly.
- **Spread.** Lower with padding between every pair of pieces (fixed,
  then seeded random), so every address changes, and run the program's
  tests. A reference raising missed points at the wrong place, and the
  program fails. This is what scores tiers B and C in practice.
- **Shuffled programs run:** the workspace's own tools (turbonop-link
  linking its test corpus), C++ programs that throw and catch, SEH
  programs that fault and recover. Only programs we built ourselves;
  never System32's, never the corpus's.
- **Equivalence by name:** `turbonop-verify compare-images` between the
  original and the lowered image, each with its PDB. It pairs
  contributions by name and compares their bytes modulo addresses, and
  compares imports, exports, initializers, TLS callbacks, load config,
  guard tables, and unwind information.
- **Debug information:** every line, local, and inline frame the
  original's PDB gives at an address, the new PDB gives at the moved
  address; our unwinder walks every block's stack the same; WinDbg and
  dbghelp agree.
- **Tier B's score:** found, missed, and wrong references against tier
  A's truth, per kind of site, over the programs above.
- **Fuzz:** an `image-raise` target: arbitrary bytes as an image, and
  raising must not panic. (Run on a machine we are allowed to fuzz on,
  never the laptop.)
- **Throughput:** raise and lower per MB of image, every core busy:
  pieces raise in parallel, functions assemble in parallel, the derived
  tables sort in parallel, and the PDB's module streams rebuild in
  parallel. The yardstick is turbonop-link's time to link the same
  program from its objects; raising and lowering should beat it.

## Plan

In order. Each step is a PR, merged after green CI. Agent time, with the
real bottlenecks named.

| # | Piece | Agent time | What gates it |
|---|---|---|---|
| 8.6.0 | The FIXUP stream: a reader in `turbonop-pdb`; fixtures built with `/DEBUGTYPE:CV,FIXUP` by link.exe and turbonop-link (x64, ARM64; `/guard:cf`, EH, delay loads, TLS, LTCG, Rust); link.exe's coverage measured (rtti-strip's phase 0); turbonop-link's stream made machine-correct and equal to link.exe's where it differs | 1 day | what link.exe's stream holds under LTCG and on ARM64 — **done** |
| 8.6.1 | Layer 1: the editable PE image in `turbonop-pe-image`; the byte-exact round trip over every PE we have; a fuzz target | 1 day | odd images: overlays, unaligned sections, data in the headers — **done** |
| 8.6.2 | Layer 2, tier A, x64: pieces from contributions, symbols from the PDB, references from FIXUP and the tables, the cross-check; lowering with layout, assembly, and derived tables; the identity check | 2–3 days | reproducing link.exe's padding, fill, and table order exactly — **done**, see *As built, 8.6.2* below |
| 8.6.3 | The PDB rewritten for the new layout, with a new FIXUP stream; the spread check; `compare-images` | 2 days | publics' address map; section contributions under ICF — **done**, see *As built, 8.6.3* below |
| 8.6.4 | Layer 3 on images, and `turbonop-shuffle` on images within functions: the two-roads check, shuffled programs running; then ARM64, with range thunks | 2 days | 8.5; ARM64 thunk placement — **done**, see *As built, 8.6.4* below (x64, then ARM64) |
| 8.6.5 | Tiers B and C: inference without FIXUP, pinned data, scored against tier A; the identity check over this PC's system directory | 2–3 days | `ADRP` pairs across blocks; RVAs in data no table defines — **done**, see *As built, 8.6.5* below (moving: *Moving in tiers B and C*) |
| 8.6.6 | x86: SafeSEH, FPO and frame data, x86 EH tables as values | 2 days | x86 EH tables — **done** (tiers A, B and C), see *As built, 8.6.6* below |
| 8.6.7 | ARM64EC and ARM64X | 3 days | hybrid test images; DVRT ARM64X fixups as values |

Shuffling across functions (8.5b) applies to images as soon as it works
for objects: in an image it means moving blocks between pieces, which
the layout already allows.

## As built, 8.6.2

`turbonop_raise::pe` raises an x64 image in tier A and lowers it back.
`pe::Debug::read` takes what raising needs from the PDB (the FIXUP
stream, the section contributions, the modules' names, the publics, and
the modules' procedures and data), reading the module streams in
parallel. `pe::raise` makes the module; `pe::lower` makes the image.
The `image` example raises and lowers images given on its command line,
reports what it found and how fast, and explains any difference; with
`--spread N` it runs the move check.

**Raising.**

- **Pieces** are the section contributions, each a module `Section`
  with `SectionFormat::Pe`: its output section, original RVA, module,
  POGO group name, and, for a sorted table, its stride. Bytes no
  contribution covers become pieces of their own, unless they are the
  section's fill byte and exactly the padding the next piece's
  alignment asks for. Such gaps are always data, even in code: in every
  image tried they were `CC` that turbonop-link put before an import
  thunk aligned beyond its contribution's alignment. A piece is
  zero-fill where the file holds none of it, or where it is
  uninitialized data with no references and all zeros.
- **Symbols:** `__ImageBase`, then the PDB's publics, procedures, and
  data, each at its place. Every FIXUP target with no symbol there gets
  a nameless local symbol (`SymbolKind::Target`, with the record's
  flags), not a `Referent::Label`: the code raiser and the resolver it
  shares with objects name what they refer to by symbol. Code pieces
  take a range of label numbers as long as they are, so pieces raise in
  parallel and still number labels the same way every time.
- **References** come from FIXUP. Each record's addend is read from the
  image: the field's value, less what the relocation would make of the
  target alone, at the field's width. The piece's bytes then hold the
  addend, as an object's would, so code raises through the same
  symbolizer as objects' code. The tables FIXUP doesn't cover are
  parsed: each debug directory entry's `AddressOfRawData` and
  `PointerToRawData` (the new `Relation::FileOffset`), the POGO
  groups' starts and sizes (a size is a `Difference` from the group's
  start), the export directory and its tables, the resource tree's data
  entries, and the guard tables' entries. Where FIXUP covers one of
  these fields too, the two must agree.
- **The cross-check** fails the raise, naming the RVA, when a base
  relocation has no `ADDR64` reference at its site, when an `ADDR64`
  reference has no base relocation, when a field doesn't hold its
  target plus addend, when two fields overlap, or when a code piece
  has a RIP-relative operand with no reference.
- **Carried and derived** as above: `.reloc` is an output section of
  its own made from `Address` references; `.pdata` and the guard tables
  are pieces sorted by their first word (a guard table's entries may be
  5 bytes, with padding after them); the data directories are ranges
  between symbols; the headers' sizes and the checksum (where the
  original had one) are computed. The certificate is dropped when the
  sections change.

**Lowering** lays the pieces out with each output section's fill byte,
assembles code at its original instruction lengths, patches every
reference, sorts the sorted tables, derives the tables, and writes
through `model::Image`. Pieces lower and patch in parallel, each thread
taking pieces as it finishes (code is a few contiguous pieces of many,
and an equal share up front left one thread with all of it).

**Identity.** Byte-identical, raised and lowered:

| Image | Linker | Pieces | Instructions | Data references |
|---|---|---|---|---|
| testdata/fixup/fixup-x64.exe | link.exe | 446 | 1,607 | 540 |
| testdata/fixup/fixup-x64-ltcg.exe | link.exe, LTCG | 446 | 1,619 | 544 |
| testdata/raise-image/image.dll (exports, a forwarder, an ordinal-only export, resources, TLS, EH, `/guard:cf`) | link.exe | 283 | 1,086 | 430 |
| testdata/raise-image/image-tnl.dll, the same objects | turbonop-link | 325 | 1,086 | 430 |
| testdata/raise-image/fixup-tnl.exe (`/guard:ehcont`, delay loads) | turbonop-link | 494 | 1,607 | 540 |
| hexcavator.exe, release (19 MB, Rust), not committed | link.exe | 92,110 | 2,686,327 | 320,509 |
| the same | turbonop-link | 102,638 | 2,686,327 | 320,509 |

tools/raise-image/build.cmd builds testdata/raise-image (registered in
tools/fixtures.py).

**The move check** (tests/it/spread.rs, and the example's `--spread`):
every code piece gets 1, 16, or 4096 bytes of `CC` before it; the
module lowers; the moved image is raised again from a PDB moved to
match (records, contributions, symbols), and every FIXUP field's addend,
every contribution's POGO group, every contribution's bytes outside its
fields, the entry point, and every data directory but `.reloc`'s and
the certificate's must be what they were, moved. All the images above
pass, hexcavator.exe's 478,908 records included. The moved images are
never run here, and their PDBs aren't rewritten (8.6.3 does both).

**Throughput**, release, 8 threads, on hexcavator.exe (19 MB): the PDB
read in 25 ms, raised in 0.79 s (24 MB/s), lowered in 85 ms
(220 MB/s). Raising is the bottleneck, and within it the code
symbolizer shared with objects: about 4 s of CPU for 2.7 million
instructions, 1.5 µs each, spread across the cores; the rest of raising
is about 150 ms, mostly on one thread (the references sorted and handed
to their pieces, the symbols' places). Lowering is copying and
patching, every core busy.

**Refused,** each with its reason, never raised wrong:

- any machine but x64 (ARM64 is 8.6.4, x86 8.6.6), and a PDB of
  another machine;
- no FIXUP stream (tier A only; tiers B and C are 8.6.5);
- `/clr` and IL-only images; ARM64EC and ARM64X (hybrid metadata);
  dynamic value relocation tables; XFG;
- base relocations that aren't an output section of their own (link.exe
  records no contribution there; turbonop-link records one, exactly the
  table, which is accepted), or of a type other than `DIR64` and
  `HIGHLOW`;
- and, at an RVA, an image that doesn't add up: contributions outside
  their section or overlapping, a record of an unknown type, a site or
  target outside every piece, a site in bytes the file doesn't hold, a
  target inside a sorted table, fields that overlap, a value outside the
  image, the cross-check's failures above, a table field FIXUP gives
  differently, or a data directory that ends outside every piece.

**Not done here:** the PDB isn't rewritten for a moved image (done in
8.6.3, below); branches aren't relaxed, as code keeps its
instruction lengths; gaps in code sections are data, so a gap that held
real code would have its RIP-relative operands unchecked (none of the
images above has one); an `image-raise` fuzz target raises arbitrary
images from a FIXUP stream made of their own base relocations, and is
smoke-run by CI only.

## As built, 8.6.3

`turbonop_raise::pe::with_pdb` takes the original image, the lowered
one, and the original PDB, and gives the image and a PDB that
describes its layout. The rewriting itself is
`turbonop_pdb_write::moved`, which knows nothing of modules: it takes
an `AddressMap` from old RVAs to new ones, the new section headers,
the GUID and age, and the FIXUP records, and gives the new PDB.
The `image` example's `--pdb` runs the checks below; `--time` gives
the rewrite's phases.

**The address map** comes from the labels. The module is lowered once
as raised (the original layout) and once as changed, and each original
piece is cut at its labels; each cut is a stretch from its old RVA to
its new one. Neighbours that moved together are joined (hexcavator.exe:
17,253 stretches). A sorted table whose entries moved is mapped entry
by entry, and `.reloc` is one stretch from the old table to the new.
An address in no stretch keeps its distance from the stretch after it
(or, past the last, from the last's end); a range's end maps to the
end of the stretch it ends in, so a size covers what it covered.

**What is rewritten** (every stream that holds an address, and only
those):

- module streams, in parallel: each symbol record's addresses, and the
  C13 lines and the other C13 subsections' addresses. Where a function
  moved in pieces, its records go through
  `turbonop_codeview::rebuild_symbols` and its lines through
  `rebuild_lines`, over a `CodeMap` for that function; otherwise an
  address in the function moves by the function's distance. Lowering
  never moves a function in pieces yet, so that path is tested with a
  synthetic map (pdb-write's tests/it/moved.rs). `S_SECTION` takes its
  RVA from the new headers, and its length grows by what the section
  grew (link.exe's `.reloc` length isn't the section's virtual size);
- the DBI: the age, each module's contribution, the section
  contributions (moved, then sorted), the section map's lengths, and
  the stream index of a FIXUP stream it didn't have;
- the section headers stream; FPO and new FPO data, where present;
- the symbol records stream (publics, globals, and the references
  that point into module streams), and the publics' address map,
  re-sorted;
- a new FIXUP stream in link.exe's record format: each old record moved
  to its reference's new site and target, in the old order and with
  the old flags (link.exe's order is by input section, and its flags
  aren't derivable from the target), then any code relocation no old
  record had.

Types, IDs, names, and named streams are kept as they were.

**The file** is made again whole by `msf::compact`, on every core: the
old file's live blocks in their old order, each kept stream's copied
block for block, a rewritten stream in its old blocks' places (those
it needs beyond them after its last), a new stream after all of them,
then the directory and its block map. Stream 0 (the directory before
last, which MSVC counts as free) is emptied, and the free block map
frees only what is past the file. So the file has no dead blocks, and
is no larger than it needs to be. (`msf::Update`, which writes only
what changed over the old file, stays for turbonop-link's incremental
links; it leaves the old blocks dead, and grew hexcavator.exe's PDB
from 190 MB to 297 MB here.)

**The identity:** the new GUID is `content_guid` over the new image
with its RSDS GUID, age, and checksum zeroed, so it is reproducible;
the age is 1. The RSDS entry, the info stream, the DBI, and
`/src/headerblock` all carry them. Rewriting a PDB for an image that
didn't move changes only those bytes: the info stream (the GUID and
age) on every image above, and the DBI's age where it wasn't 1 already
(image.dll); hexcavator.exe's PDB has 1 stream of 692 changed. The
FIXUP stream comes out byte-identical. A PDB with no dead blocks
(turbonop-link's: image-tnl.pdb, fixup-tnl.pdb) comes out the same
bytes, the whole file, but for the identity's bytes. link.exe's PDBs
hold dead blocks (blocks 3 to 6 and 10, the last block, and stream 0's
block: 7 in fixup-x64.pdb and in hexcavator.exe's), which the new file
leaves out, so every block after them moves down: fixup-x64.pdb goes
from 782,336 bytes to 753,664, hexcavator.exe's from 189,698,048 to
189,669,376. Its streams are the same bytes but the identity's.

**The checks** (tests/it/pe.rs, tests/it/rewrite.rs, and the example),
on the five fixtures in 8.6.2's table with every code piece spread by
1, 16, and 4096 bytes, and on hexcavator.exe (link.exe's) spread by 16:

- `compare-images` reports the original and moved images equivalent,
  for every image but hexcavator.exe (below);
- every public, procedure, and line is at its moved address, read back
  from the new PDB; and our symbolizer (`FunctionTable::from_pdb`)
  gives the same function, offset, and line at each function's start
  and each line's address as it gives at the old address in the old
  PDB;
- the new FIXUP stream raises the moved image again in tier A, and it
  lowers byte-identical;
- the moved programs run and print what the originals print:
  fixup-x64.exe, fixup-x64-ltcg.exe, and fixup-tnl.exe (with and
  without arguments, the SEH path), and image.dll and image-tnl.dll
  through a host that calls their exports (EH, TLS, an ordinal-only
  export, exported data, resources, the forwarder);
- `hexcavator symbolize` on the moved fixup-x64.exe finds the new PDB by
  its GUID and gives the same functions and lines as on the original.

| Image | Publics | Procedures | Lines | Addresses symbolized | FIXUP records |
|---|---|---|---|---|---|
| fixup-x64.exe | 312 | 81 | 538 | 583 | 791 |
| fixup-x64-ltcg.exe | 312 | 83 | 549 | 583 | 793 |
| image.dll | 213 | 63 | 354 | 381 | 562 |
| image-tnl.dll | 203 | 63 | 354 | 377 | 545 |
| fixup-tnl.exe | 293 | 81 | 538 | 559 | 791 |
| hexcavator.exe, link.exe | 59,509 | 14,474 | 185,745 | 217,089 | 478,908 |

hexcavator.exe, moved by 16, ran 18 of its commands (`dump`, `pdb`,
`size`, `checksec`, `xref`, `types`, `diff`, `symbolize`, and others)
with output identical to the original's. Its 1,260,788 addresses
moved; 547 streams were written and 145 kept. `compare-images` finds
885 differences, all in `.rdata` contributions: LLVM's jump tables,
whose entries are `REL32` FIXUP records in data. Lowering patches them
right (the move check's addends hold, and the program runs), but
`compare-images` only follows PC-relative operands in code; teaching
it data `REL32` is a change to turbonop-link's verifier, left for
later.

**Throughput**, release, 8 threads, on hexcavator.exe (190 MB PDB):
`with_pdb` takes about 74 ms, about 2.6 GB/s of PDB (the PDB read is
27–38 ms, the raise 740 ms, the lowering 100 ms). Of that: the address
map 15 ms, on one thread; the FIXUP stream 10–14 ms; the module
streams, symbol records, and publics together 21–29 ms, every core
busy; the DBI 4 ms; the other streams 4 ms; the file made 10 ms, every
core busy (it was 25–30 ms under `msf::Update`, which copied the old
file and then wrote 107 MB more); and the image's GUID and checksum
about 10 ms. The bottlenecks are the serial address map, the FIXUP
stream's serial ordering pass, and the DBI on one thread.

**Refused,** each with its reason: an OMAP PDB or one with the
original section headers; PDATA, XDATA, or exception debug streams;
C11 lines; incremental-link thunks in the publics; a FIXUP record
whose reference the lowered module no longer has; and, where a
function moved in pieces, a record `rebuild_symbols` doesn't support
(for example `S_DEFRANGE_GLOBALSYM_ON_ENTRY`, in the LTCG PDB).

**Not done here:** branches still aren't relaxed and functions don't
move in pieces, so the rebuild path is exercised only by the synthetic
test; dbghelp wasn't tried on the moved images (our symbolizer was);
`compare-images` and data `REL32`, above.

## As built, 8.6.4

`turbonop_raise::pe::ImageFunctions` raises an image's module (8.6.2)
to functions of blocks, as `function::raise` raises an object's, and
lowers them in any order. `turbonop-shuffle` takes an image (with its
PDB, by default beside it) as it takes objects:

    turbonop-shuffle --seed N --out <dir> [--moves FILE] [-v] <image> [--pdb <its PDB>]

and writes the shuffled image and its PDB to `<dir>` under their names.
`--seed 0` (`--identity`) gives the image's bytes. `check` takes the
original image, the shuffled one, and the moves file, as for a link.
x64 first; ARM64 followed (*ARM64*, below).

**What an image's functions are made of:**

- *Functions*: the image's symbols that start one (the PDB's procedures,
  and its publics marked as functions) and `.pdata`, as an object's
  function symbols and `.pdata` are; each piece is a COMDAT's section.
- *Unwind and EH data* are the image's own `.pdata`, `.xdata`, and EH
  tables, raised as data with their references (tier A); a function's
  are found as an object's are, through `.pdata`. Regenerating them is
  8.5's: what grows is appended to the piece, as an object's is.
- *Debug information* is the PDB's module streams. Each module's is laid
  into the module as a `.debug$S` section of its own (its symbols as one
  `0xF1` subsection, then its C13 subsections), and each address in it
  that is in a function's code becomes the reference an object's
  relocation would be: a procedure's own addresses, its end included,
  relative to the symbol at its start; an assembler's labels outside
  procedures relative to the symbol before them; a lines subsection's
  start, to the symbol there. So the blocks split where an object's
  would (at every label MASM's `S_LABEL32` names, too), and 8.5's
  rebuild of `.debug$S` gives each moved procedure's code map. Those
  maps go to the PDB rewrite (8.6.3), which rebuilds each moved
  procedure's records and lines over its map rather than over the
  address map's stretches (which can't say where code was inserted
  after a function's last old byte). The `.debug$S` sections are
  dropped before the image is lowered.
- *The seed* is per function, from its contents (its blocks' count,
  each block's length, items, and terminator), not its place, for
  objects too: the same function shuffles the same way raised from its
  object or from the image. (Objects' shuffles changed with this:
  object seeds were by index.)

**What the image raise learned:**

- An empty section the PDB doesn't list (an object's empty `.text$mn`,
  aligned to 16) still aligns what follows it. A contribution whose
  padding reaches past its own alignment now takes the least alignment
  (up to 16) that the padding reaches, rather than leaving the padding
  as a piece of its own; otherwise a function after one that grew is
  placed 4 bytes off the link's placement.
- The PDB's section contributions are moved as their pieces moved:
  each piece's new place and size from the lowering (a shuffled
  function's contribution grows by the jumps it gained). A piece whose
  bytes changed, beyond the fields a linker relocates and their
  addends, has its contribution's CRCs made 0, as a linker leaves them
  when it doesn't know them: they are the CRCs of the object's bytes
  before relocation, which the image doesn't hold.
- The image's identity: an image lowered unchanged keeps its GUID and
  age (seed 0 gives the same bytes). A changed one built with `/Brepro`
  gets link.exe's own: the SHA-256 of the image with its time stamps
  (the file header's, each debug entry's, the export directory's) and
  the RSDS GUID and age set to `0xFF`, the repro entry's 36 bytes and
  the checksum zeroed; the hash is the repro entry, its bytes 28–31 the
  time stamps, its first 16 the GUID, and the age is 1. So an image
  shuffled from its objects and linked again and the same image
  shuffled as an image get the same identity. Without `/Brepro`, the
  content GUID of 8.6.3.

**Two roads, one image.** Road 1 shuffles the objects and libraries
with seed S and links them with turbonop-link; road 2 links the
originals with `/DEBUGTYPE:CV,FIXUP`, raises the image, and shuffles it
with seed S. tools/shuffle's programs (`eh.cpp` with FH4 and FH3,
`seh.c`; `/O2 /Zi` and `/Od /Z7`), linked with `/NODEFAULTLIB` and the
CRT's libraries by path (so road 1 shuffles them too), `/Brepro`,
`/OPT:REF`, `/OPT:NOICF`, for seeds 1, 2, and 3:

| Program | Functions moved (seeds 1, 2, 3) | Images |
|---|---|---|
| eh, `/O2`, FH4 | 427, 437, 438 | byte-identical |
| eh, `/O2`, FH3 | 394, 403, 404 | byte-identical |
| eh, `/Od`, FH4 | 455, 465, 463 | byte-identical |
| eh, `/Od`, FH3 | 422, 432, 430 | byte-identical |
| seh, `/O2` | 374, 387, 384 | byte-identical |
| seh, `/Od` | 377, 391, 386 | byte-identical |

All 18 images are byte-identical, headers, GUID, and time stamps
included, and every function road 2 moved, road 1 moved the same way.
The PDBs, compared by content (`compare-images`, with road 1 linked
again with its shuffled program object where the original was, so the
module's name is the same, and the libraries' type-server PDBs beside
the shuffled libraries), differ in four things, 5 to 16 per program:

- the linker's record of the PDB's path: each road writes its own;
- 1 to 4 line blocks, of MASM modules (`strncmp`, `strlen`, `chkstk`,
  `amdsecgs`) whose lines start before the procedure: road 1 keeps the
  block's old code size; road 2 gives the new one;
- 2 to 7 funclets (`catch`, `filt`, `fin`) whose `S_LABEL32` or
  `S_CALLSITEINFO` names an address in its parent's code, or the
  parent's end where the next function starts: road 1's object knows
  which function the relocation names; road 2 takes the address map's
  word for it, and the end of one function is the start of the next.

Rust's `panic.rs` (`-O0` and `-O2`, its libraries and `msvcrt.lib`'s by
path) doesn't reach one image: 24 to 45 KB differ. The cause is two
functions of `core` (`Display::fmt` for `Wtf8` and for `char`) with
LLVM jump tables in `.rdata`: in the object each entry is a `REL32` to
the function's symbol plus an addend, a distance to code no label
describes, so road 1 keeps the function in order; the image's FIXUP
records name the targets themselves, so road 2 moves it. Every other
function of the 253 road 2 moved, road 1 moved the same way. There is
no clang-cl on this machine, so clang's builds weren't tried.

**Shuffled programs run.** Every shuffled program above prints what its
original prints, and `check` finds no difference: tools/shuffle's six
programs linked by turbonop-link (seeds 1–3) and five linked by
link.exe (seeds 1 and 2; the same functions move, as the seeds are by
content), 21,720 to 25,764 instructions each unwound the same and with
the same lines and inline frames; Rust's `panic.rs` (`-O0`, `-O2`, by
both linkers, seeds 1 and 2), 19,398 to 30,912 instructions. With seed
0, every image comes out the same bytes. hexcavator.exe (release, 20.1
MB, its PDB 190 MB, linked by turbonop-link with
`/DEBUGTYPE:CV,FIXUP`): 35,420 functions, 21,490 moved, 8,284 lexical
blocks widened; `check` unwinds 2,176,770 instructions the same, with
the same lines, and the shuffled program's `dump`, `pdb`, `size`,
`checksec`, `symbolize`, `xref`, `info`, and `diff` print what the
original's do. Seed 2: 21,648 moved, 126 kept for chained unwind
information, 2,176,539 instructions unwound the same.

**`compare-images`** (turbonop-verify) now reads a distance in data as
what it names: a word whose difference from the datum's start, from
the last such word's table, from itself, or from a word before it,
names the same thing in both images (LLVM's jump tables for COFF, each
entry its target's distance from the table). hexcavator.exe spread by
16 (8.6.3's check) was 885 differences; it is now equivalent, with
34,479 such entries matched.

**Throughput**, release, every core allowed, on hexcavator.exe (20.1 MB
image, 190 MB PDB), seed 2: 162 s, about 0.12 MB/s of image; seed 0
(nothing moved, the same bytes out): 72 s. Of seed 2's 162 s: the PDB
read 0.05 s; the raise 0.8 s; the raise to functions 4.8 s (the
`.debug$S` sections laid in, on every core, then 8.5's raise); the
image lowered as raised (the address map's original) 8.1 s; the
orders 34 s; 8.5's lowering with its metadata 81 s; the image lowered
15 s; the PDB rewritten 1.1 s. Keeping the functions with chained
unwind information before the first lowering, rather than after a
pass that finds them, halved the lowering (it was 159 s): every pass
lowers the whole module. The bottlenecks, likely (measured by step,
not profiled): 8.5's lowering and its `placements`, which run over
the image as one module of 35,420 functions, assembling every code
piece's layout more than once (for the orders' placements, for the
old layout, for the new) and materializing every data section's bytes
(the PDB's module streams among them) on one thread; and the image
lowering of a module whose code carries every block's label (15 s,
against 0.1 s for the image as raised). (All since fixed: *As built: lowering
at speed*.)

**Refused,** each with its reason: an image without a FIXUP stream;
ARM64EC and ARM64X (8.6.7); anything 8.5
refuses for an object (a function is kept in order, with its reason:
chained unwind information, a prolog that would move, CodeView records
the rebuild doesn't support, ...).

**Not done here:** clang builds; the funclet and MASM line differences
above; running shuffled ARM64 programs (checked statically only);
turbonop-link's FIXUP and PDB records of thunks (TODO.md).

### ARM64

ARM64 images raise and shuffle as x64's do, from the same FIXUP stream
(`/DEBUGTYPE:CV,FIXUP`, link.exe's or turbonop-link's):

- *References.* `BRANCH26`, `BRANCH19`, and `BRANCH14` are branches to
  their targets. An `ADRP` (`PAGEBASE_REL21`) and the `ADD` or load
  that completes it (`PAGEOFFSET_12A`, `PAGEOFFSET_12L`) are two
  references to one target, each with its part of the addend.
  `SECREL` to a thread-local is from the TLS template's start, as for
  x64.
- *Fill and tables.* Code's fill is 0. `.pdata` entries are 8 bytes:
  packed unwind data, or an RVA of `.xdata`. Where 8.5 turns a packed
  entry into an `.xdata` record, the record goes where the link would
  put it. Non-COMDAT code's record goes at the end of its object's
  non-COMDAT `.xdata` piece at once. The others' go after the object's
  other `.xdata` pieces, in order.
- *Range-extension thunks.* Under `/DEBUG`, once the code is 32 KB,
  link.exe and turbonop-link leave room after each piece of code that
  branches out of itself: 12 bytes for each place it branches to. A
  thunk is `adrp x16; add x16, x16, #lo12; br x16`. The raise finds the
  rooms from the FIXUP stream's branches and the bytes after each
  piece (zeros, or thunks to those places). It drops them, with
  link.exe's `* Linker *` contributions there. A branch to a thunk
  becomes a branch to the thunk's target.

  Lowering makes the rooms again, by the same rule, after every piece
  of code. That includes the linker's own code, such as delay-load
  thunks. It puts a thunk in the room for each branch that no longer
  reaches. An image that had no room (code under 32 KB) gets rooms
  once a change makes its code 32 KB.
- *Groups.* A COFF group's first piece is aligned to its most aligned
  piece's alignment, as both linkers place it (the CRT's `memcpy` in
  `.text$mn$21`, aligned to 64). The groups come from the image's POGO
  debug entry.
- *Functions' blocks.* Two things that split blocks differently in an
  image than in the object are fixed:
  - A local symbol that nothing refers to no longer starts a block. An
    example is a compiler's `$LN` mark in a literal pool.
  - A branch to a function's entry is no longer read as one of the
    function's tables, so callers' tail calls into it don't count.

  With both, the same function shuffles the same way from its object
  and from the image.

**The PDB, with thunks.** The rewrite keeps each linker's style:

- link.exe lists each thunk's `ADRP` and `ADD` in FIXUP, and a branch
  through a thunk as a branch to the thunk. It also lists an
  `S_TRAMPOLINE` (branch island) for each thunk in `* Linker *`, by
  target, and a `* Linker *` contribution for each room.
- turbonop-link lists none of these, and a branch to its final target
  (TODO.md).

The rewrite writes the new thunks' records only where the old PDB had
them:

- the old thunks' FIXUP records are replaced by the new thunks';
- the `S_TRAMPOLINE` records are written again for the new thunks;
- the rooms' contributions are written for the new rooms.

The old thunks' records that find nothing, and the new thunks' that
nothing found, are counted apart from the records a transform added
or dropped (`FixupCounts::thunks_added`, `thunks_dropped`). link.exe's
PDB whose globals stream is empty, or a header alone (no module has
globals), now reads as an empty hash (`turbonop-pdb`).

**Fixtures** (testdata/raise-image, `tools/fixtures.py raise-image-arm64`,
which needs the MSVC ARM64 cross tools and llvm-mc):

- `image-arm64.dll`, `image.cpp` built for ARM64 and linked by link.exe;
  `image-arm64-tnl.dll`, the same objects linked by turbonop-link.
- `fixup-arm64-tnl.exe`: testdata/fixup's program, linked by
  turbonop-link.
- `thunk-arm64.exe` and `thunk-arm64-tnl.exe`, by each linker. They are
  assembled by llvm-mc from `thunk-near.s`, `thunk-filler.s`, and
  `thunk-far.s`: 36 KB of `nop`s between `tbz`, `tbnz`, `cbz`, and `b`
  and their targets, in both directions. So `BRANCH14` needs thunks
  each way, and `BRANCH19` and `BRANCH26` don't.

Each fixture, and fixup-arm64.exe, does all of the following:

- it lowers to its own bytes;
- moved by 1, 16, and 4096 bytes before every code piece, it raises
  again the same, reference by reference;
- its PDB rewritten is equivalent by `compare-images`, raises again from
  its new FIXUP stream, and lowers to the same bytes;
- seed 0 gives the same image.

image-arm64, image-arm64-tnl, fixup-arm64, and fixup-arm64-tnl were
raised to functions and shuffled with seeds 1 and 2. Each shuffled
image, with its rewritten PDB, raises again and lowers to the same
bytes. image-arm64
moved 34 and 32 functions, and `check` unwound 910 and 895 of their
instructions the same. fixup-arm64-tnl moved 41 and 42, and `check`
unwound 1,535 and 1,554 instructions the same. The thunk images shuffle
(2 of 4 functions moved), but `check` can't follow them: llvm-mc writes
no CodeView procedures, so it has no functions to compare.

**Two roads, one image, ARM64.** tools/shuffle/roads.py builds the same
six programs for ARM64 (`vcvarsall amd64_arm64`): the CRT's libraries
by path, `libcpmt.lib` among them, linked by link.exe and by
turbonop-link. The table gives the functions moved for seeds 1, 2, and
3:

| Program | Functions moved (seeds 1, 2, 3) | Images |
|---|---|---|
| eh, `/O2`, FH4 | 432, 433, 428 | byte-identical |
| eh, `/O2`, FH3 | 432, 433, 428 | byte-identical |
| eh, `/Od`, FH4 | 450, 455, 445 | byte-identical |
| eh, `/Od`, FH3 | 450, 455, 445 | byte-identical |
| seh, `/O2` | 408, 412, 404 | byte-identical |
| seh, `/Od` | 412, 413, 407 | byte-identical |

All 24 images (seeds 0–3) are byte-identical, and seed 0 gives each
original's bytes. This machine doesn't run ARM64 code, so the shuffled
programs are checked statically. Every road 2 image, from link.exe's
link and from turbonop-link's (36), passes `check`. Each check covered
388 to 436 moved functions and 20,476 to 22,028 instructions. Every
instruction unwound the same, with the same lines and inline frames: 0
differences. The x64 builds, run again with this change, still give 24
of 24 one image. Their 36 checks show 0 differences, and their 36 runs
print what the originals print.

**Throughput**, release, on the 0.2 MB programs: road 2's shuffle takes
0.14 to 0.19 s (about 1.0–1.1 MB/s of image), and seed 0 takes 0.05 to
0.07 s (not profiled at this size). The thunk fixtures' PDB rewrite
takes 0.1 to 0.2 ms.

**The driver warns** when it lowers an Authenticode-signed image
changed (a security directory that isn't empty):

    turbonop-shuffle: warning: <image> was Authenticode-signed; its signature would be invalid for the shuffled image, so its certificate was dropped (sign the new image again)

It doesn't warn on a raise alone, or on seed 0, which lowers the same
bytes and keeps the certificate. A test signs `image-arm64.dll` with a
fake `WIN_CERTIFICATE`: seed 1 drops the certificate and warns, and
seed 0 keeps it.

## As built, 8.6.5

Tiers B and C raise and lower images without a FIXUP stream:
`pe::infer` (crates/analysis/raise/src/pe/infer.rs) makes FIXUP-shaped
records from the image (and, in tier B, the PDB's contributions and
symbols), each with a confidence and a source, and `pe::raise_inferred`
raises them through tier A's own path (`raise_with`), every inferred
reference marked `Certainty::Inferred`. Nothing new is lowered: the same
lowering, the same derived tables. `pe::score` compares an inference with
tier A's references (`pe::references`), and the `infer` example prints the
scores, or, with `--identity <directory>...`, raises and lowers every PE
file under the directories in tier C on every core.

**Where the references come from**, each with its confidence:

| Source | What it gives | Confidence |
|---|---|---|
| base relocations | `ADDR64` (and `HIGHLOW`) sites, their values' targets | certain; one of two at a boundary between data pieces |
| `.pdata` | each function's begin, end, unwind information | certain |
| unwind information | chained entries; handlers; handler data by the handler's name (`__C_specific_handler`'s scope tables, FH3 and FH4 tables) | certain |
| imports, delay imports | descriptors, lookup tables, unbound IATs | certain |
| guard tables | every entry of the CF, IAT, long-jump and EH-continuation tables | certain |
| RTTI and throw information | type descriptors (a base relocation's site followed by `.?A`), complete object locators (signature 1, their own RVA), class hierarchies, catchable types, throw information | likely |
| x64 operands | RIP-relative displacements, `rel32` branches out of their piece | certain in code; one of two at a data boundary |
| x64 image-base operands | `[base + index*4 + T]` after `lea base, [__ImageBase]` | likely |
| x64 switch tables | the entries of those tables, each a case label | likely |
| ARM64 operands | `B`/`BL`, `B.cond`/`CBZ`/`TBZ`, `ADR`, `ADRP` with every `ADD` or load/store that completes it, followed through the piece's branches (register copies followed; a write, a call or a return ends the search) | certain; likely across a branch target, when an `ADRP` of another page completes it too, for an unpaired `ADRP` or code not reached |
| thread-local operands | x64: an offset (`mov r32, imm32` or a displacement) added to the block found from `_tls_index`, `gs:[58h]` and the array; ARM64: `ADD ..., LSL #12` and its low 12 bits on the block found from `[x18, #58h]` | likely |
| range-extension thunks (ARM64) | the thunk rooms tier A finds, found from the inferred records: references inside a room dropped, a branch to a thunk named by the thunk's final target | as the branch |

Certain means the place the field names is proved (the bytes and a
format say so). Which piece is named is the cuts': in tier C, a
reference into a function that starts no piece names the piece before it
plus an offset. Data the references don't fully explain stays where it
is: a code piece whose operands don't all account for themselves is kept
as data (pinned), as are data spans found inside code (switch tables).

**Tier C's pieces**: code sections cut at `.pdata` begins (abutting
entries merged), the entry point, exports, guard CF entries, and direct
call targets (x64 `call rel32`, ARM64 `BL`) decoded from the `.pdata`
functions on every core; data sections at the data directories', guard
tables' and TLS template's bounds. One module, `* Image *`; exports name
publics.

**Scores against tier A** on the fixtures with FIXUP (all byte-identical
in both tiers; same = same target and addend, place = the same address
named another way, other = the same address in another piece, label =
a branch to a label tier A names otherwise):

| Image | Tier | Tier A's | Same | Place | Other | Label | Missed | Wrong | False positives | Certain (right) | One of two (right) | Likely (right) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| fixup-x64.exe (and fixup-tnl.exe) | B | 900 | 890 | 6 | 4 | 0 | 0 | 0 | 0 | 570 (570) | 159 (155) | 61 (61) |
| fixup-x64.exe (and fixup-tnl.exe) | C | 900 | 882 | 16 | 1 | 1 | 0 | 0 | 0 | 721 (720) | 7 (7) | 61 (61) |
| fixup-x64-ltcg.exe | B | 902 | 892 | 6 | 4 | 0 | 0 | 0 | 0 | 574 (574) | 157 (153) | 61 (61) |
| fixup-x64-ltcg.exe | C | 902 | 884 | 17 | 0 | 1 | 0 | 0 | 0 | 720 (720) | 10 (10) | 61 (61) |
| image.dll, image-tnl.dll | B | 653 | 647 | 2 | 3 | 1 | 0 | 0 | 0 | 399 (399) | 92 (89) | 52 (52) |
| image.dll, image-tnl.dll | C | 653 | 638 | 14 | 0 | 1 | 0 | 0 | 0 | 486 (486) | 5 (5) | 52 (52) |
| fixup-arm64.exe (and -tnl) | B | 976 | 959 | 12 | 5 | 0 | 0 | 0 | 0 | 533 (533) | 268 (263) | 67 (67) |
| fixup-arm64.exe (and -tnl) | C | 976 | 941 | 24 | 10 | 1 | 0 | 0 | 0 | 741 (725) | 48 (48) | 84 (84) |
| image-arm64.dll (and -tnl) | B | 694 | 687 | 2 | 5 | 0 | 0 | 0 | 0 | 365 (365) | 157 (152) | 65 (65) |
| image-arm64.dll (and -tnl) | C | 694 | 667 | 16 | 11 | 0 | 0 | 0 | 0 | 486 (469) | 21 (21) | 86 (86) |
| thunk-arm64.exe (and -tnl) | B | 38 | 37 | 1 | 0 | 0 | 0 | 0 | 0 | 16 (16) | 0 | 0 |
| thunk-arm64.exe (and -tnl) | C | 38 | 34 | 3 | 0 | 1 | 0 | 0 | 0 | 13 (13) | 0 | 2 (2) |

Nothing is missed, nothing is wrong and nothing is made up in any
fixture, in either tier (before the gaps below were closed: 2 missed in
each x64 image, 11 missed and up to 3 wrong in each ARM64 image, 5 wrong
and 6 false positives in the thunk images). "Right" is naming tier A's
place; the certain references that name another place in tier C are
branches and operands into a function that starts no piece of tier C's
cuts (it names the piece before plus an offset: the same address), and
one of two names tier A's place 96-98% of the time in tier B. The gaps
closed:

- `SECREL` (TLS) operands in code (the x64 misses): the thread-local
  chains above.
- `ADRP` completions farther than 32 words or across blocks (the ARM64
  misses and wrongs): the search follows the piece's control flow, as
  far as 4,096 instructions.
- Range-extension thunks (the thunk images' wrongs and false
  positives): rooms found from the inferred records, so tiers B and C
  name the final target as tier A does.

A test (tests/it/infer.rs) holds these: tiers B and C lower all eleven
fixtures to themselves; tier B's certain references name tier A's
place; 90% or more found and at most 2% missed in every image; no wrong
reference and no false positive in the x64 images. The `image-infer`
fuzz target raises arbitrary bytes in tier C.

**The identity check over this PC's system directory** (tier C, every
PE file under it, release, 8 threads, read only, nothing run): 21,751
files, 9,870 images, 8,878.5 MB, in 258 s (34.5 MB/s, reading included;
the time is the large images'). Raised and lowered: 1,569 images, **all
1,569 byte-identical (4,996.0 MB)**, 99.0 M references inferred, 6.4 M
code pieces. Refused, each with its reason:

| Count | Refused because |
|---|---|
| 4,880 | a dynamic value relocation table (ARM64X, hot patching, retpoline: their fixups aren't values yet) |
| 3,281 | x86 (8.6.6) |
| 126 | `/clr` or IL-only (a COM descriptor) |
| 14 | XFG (the function hashes aren't modelled) |

The first run failed 32 images; each cause, fixed:

| Count | Failed because | The cause, and the fix |
|---|---|---|
| 17 | a reference's target inside a table lowering sorts | a POGO group's bounds inside `.pdata` or a guard table (a field naming a place inside a sorted table, or its end): named from the piece holding it rather than from an entry, which moves |
| 8 | a reference's target in no piece | resource-only DLLs whose POGO group ends past their sections, or past the image: named from the last piece before it, plus an offset |
| 5 | a site not holding its target plus an addend in the image | a 32-bit image's far pointer, a `HIGHLOW` in a 64-bit image (the base's low 32 bits), a `DIR64` of a constant far outside the image: an absolute value outside the image names the image's base (or, for `HIGHLOW`, the place its low 32 bits name), likely |
| 2 | an `ADDR64` with no mapping | hypervisor images based at 2^63 or above (the base read as signed) |

Along the way two images that lowered differently (24 bytes, a TLS
offset in code kept as data, named from its section rather than the TLS
template) were fixed, and the tier C pieces of `.pdata` entries that
abut were merged only when the second is a part of the first (x64
chained unwind information; ARM64 packed fragments, or unwind data with
no prolog).

Lowering learned other linkers' habits on the way, all carried as the
original had them: section sizes counted in the file (not in memory) in
the optional header's code and data sizes, or neither rule (counts kept
where every section is as big as it was); bytes past a section's size in
memory up to its size in the file (`PADDINGXX`); a base relocation
section longer than its blocks; and a base relocation table in other
blocks but saying the same (the original's kept).

**Speed** (release): the fixtures infer in 0.2–0.5 ms, raise in
0.4–3.8 ms and lower in 0.1–0.4 ms. A 3.1 MB DLL with 13,546 code pieces
infers 141,136 references in 33 ms, raises in 149 ms and lowers in 21
ms. Inference decodes every code piece on every core
(`turbonop_par::map_balanced`), and the identity check runs one image per
core.

### Moving in tiers B and C

`turbonop-shuffle` shuffles images without a FIXUP stream: in tier B
(the image and its PDB; the PDB is rewritten, with no FIXUP stream) and
in tier C (the image alone). `--tier A|B|C` chooses; by default the
best the PDB allows. `pe::raise_for_moving`
(crates/analysis/raise/src/pe/pin.rs) raises the inference, pins what
can't move (`pe::pin`), and raises to functions (layer 3);
`ImageFunctions::lower_pinned` lowers the shuffled functions around the
pinned pieces. Seed 0 (`--identity`) gives the image's bytes in every
tier.

**The pinning rule.** A piece is pinned (it keeps its RVA and its size;
`PieceFormat::pinned`) when:

- it is data, or code that didn't raise as code (`Data`): every data
  piece of tiers B and C, as a table no format defines may hold an RVA
  into it;
- the image has no base relocations (`NotRelocatable`): no code moves;
- a reference the inference doesn't vouch for may name it
  (`Uncertain`): by default (`Trust::Certain`) every reference that is
  one of two (both pieces pinned) or likely (switch tables, RTTI, TLS
  offsets, `ADRP` pairs across blocks), and an ARM64 `ADRP` pins every
  piece its 4 KB page overlaps. `--trust-likely` moves code that they
  name as if they were certain. The site of such a reference may move:
  what it names keeps its place, so its field is written as it was;
- a 32-bit word in data that no reference's field covers lands in it,
  read as an RVA (`Value`), at every byte: FH4's compressed tables hold
  RVAs unaligned (a shuffled `/Od` FH4 program crashed when only aligned
  words were read);
- code kept as data names it with a PC-relative operand that no
  reference accounts for (`Operand`);
- x64: an instruction's 32-bit immediate or displacement (not
  RIP-relative) lands in it, read as an RVA (`Immediate`): code can add
  the image's base to it;
- it holds an indirect jump through a register that the instruction
  just before didn't load whole from memory (`IndirectJump`): its
  targets may come from a table of distances (LLVM's jump tables, MSVC's
  on ARM64) that names no address. A jump through a pointer just loaded
  (an import, a tail call through a table of pointers) names its targets
  by their addresses, which base relocations cover;
- code runs on from it into the next piece, or into it from the one
  before (`FallThrough`): both keep their places. Its last instruction
  but padding `nop`s decides (LLVM pads between functions with them;
  read as running on, they pinned 22,719 of hexcavator.exe's pieces).

A piece that layer 3 can't raise to functions (in tier C, a function
starting inside an instruction where decoding and `.pdata` disagree) is
kept as data, and so pinned, and the image raised again (at most 32
times). A pinned piece's functions keep their block order; layer 3
refuses a change that would grow a table in a pinned piece of data
(`KeepReason::Pinned`: an FH4 IP-to-state map, a grown `.xdata`
record), keeping that function in order. "Likely" and "one of n" are
pinned rather than moved, as moving on a guess could break the program
with nothing to show it.

**Lowering around pinned pieces.** A pinned piece is placed at its RVA;
every other piece goes after the last at its alignment, past any pinned
piece it would overlap (it leaves its order). A section with a pinned
piece starts where it did: after one that shrank, the one before keeps
its old end in memory. Where a sorted table is more than one piece (a
PDB's contributions cut `.pdata` or a guard table, as turbonop-link
records them), no piece goes past a pinned one: its entries are sorted
piece by piece, and the order across pieces must hold. Tier B drops the
PDB's contributions inside the exception directory, so `.pdata` is one
piece, sorted whole, as link.exe's PDBs have it (before, tier B's
shuffles of turbonop-link's images had `.pdata` out of order; `check`
now finds that).

In tiers B and C every data section is pinned, so a code section can't
end past the next section's start. `pe::fit` lays the pieces out as
lowering will and finds the fewest pieces that grew (those that grew
most first, by a binary search) that must not stay. They go to a code
section of their own, `.moved`, after the image's last
(`pe::overflow`): its header fits in the headers' room before the first
section, and nothing after it is pinned. A piece stays if it is the
first or last of a COFF group (the POGO entry gives each group as a
range), and, ARM64, if code there can't reach what it names (a `TBZ`'s
32 KB, a `B.cond`'s 1 MB): the lowering that fails names the piece,
which goes back, at most 8 times before none go. What still doesn't fit
takes its old size back, its functions in order (`Room`). In tier B
the PDB is rewritten with the new section: its section headers, a
section map entry like the code section's (before the absolute one),
and contributions and symbols that name it. (Its `* Linker *` module
gets no `S_SECTION` record for it.)

**`check` without a PDB.** Each line of the moves file now ends with
the function's old and new RVA, so `turbonop-shuffle check` unwinds
from every instruction of a tier C shuffle with no PDB (lines and
inline frames are compared only where both images have a PDB). It also
checks that the shuffled image's `.pdata` is in order.

**`turbonop-shuffle survey <dir>...`** shuffles every image under the
directories in tier C in memory, one image per core, checks each as
`check` does, and prints totals: images
shuffled, functions moved, pieces pinned by reason, differences, and
failures by cause (paths only with `--list`). Nothing is written or run.
Lowering takes some hundreds of times an image's size in memory (all
the largest at once took 55 GB), and some images far more than their
size suggests, so the images in flight total at most `--budget-mb`
(64 MB; one larger alone), the largest that fits taken first and the
smallest filling in; while less memory than `--reserve-mb` (6 GB) is
available, no image starts but the first; and images over `--max-mb`
(16 MB) are counted and skipped. Lowering faults pages in fast (some
200,000 a second), and a process's faults are served one at a time: one
survey process kept 3 to 4 of 8 cores busy however many threads it ran.
`--part K/N` surveys every Nth image by size, so N processes share the
work.

**tools/shuffle/tiers.py** builds run.py's MSVC programs (eh.cpp FH4
and FH3, seh.c; `/O2 /Zi` and `/Od /Z7`) by link.exe and turbonop-link
with the FIXUP stream and by link.exe without, or takes `--images`; it
shuffles each in every tier its PDB allows, checks seed 0 gives the
same bytes, runs `check`, runs the programs it built and compares their
output, and compares each tier B or C shuffle with tier A's of the same
image and seed.

### Measurements, moving in tiers B and C

**The fixtures** (seed 1; seed 0 gives every image's bytes in every
tier; `check` finds no difference in any):

| Image | Tier A | Tier B | Tier C |
|---|---|---|---|
| fixup-tnl.exe | 33 of 104 | 29 of 104 | 24 of 46 |
| image.dll, image-tnl.dll | 33 of 75 | 26 of 75 | 19 of 42 |
| fixup-arm64-tnl.exe | 41 of 117 | 16 of 117 | 14 of 55 |
| image-arm64.dll, image-arm64-tnl.dll | 34 of 89 | 2 of 89 | 3 of 51 |
| thunk-arm64.exe, thunk-arm64-tnl.exe | 2 of 4 | 0 of 4 | 0 of 4 |

(Tier C counts fewer functions: its pieces are `.pdata`'s, and a
function no `.pdata` entry starts is part of the one before.)

**tools/shuffle's programs** (`tiers.py`, seeds 1 and 2: eh.cpp with FH4
and FH3, seh.c, `/O2` and `/Od`, x64 and ARM64; linked by link.exe and
turbonop-link with the FIXUP stream, and by link.exe without):

| | Shuffles | Functions moved | Instructions checked | Differences |
|---|---|---|---|---|
| x64, tier A | 24 | 9,892 of 15,944 (62.0%) | 558,520 | 0 |
| x64, tier B | 36 | 9,261 of 23,778 (38.9%) | 368,043 | 0 |
| x64, tier C | 36 | 5,631 of 17,934 (31.4%) | 239,274 | 0 |
| ARM64, tier A | 24 | 10,370 of 15,996 (64.8%) | 509,800 | 0 |
| ARM64, tier B | 36 | 3,282 of 23,994 (13.7%) | 147,795 | 0 |
| ARM64, tier C | 36 | 1,815 of 18,366 (9.9%) | 89,256 | 0 |

Every x64 shuffle (96, all tiers) printed what its original prints;
ARM64's are checked statically only (this machine runs x64). Seed 0 gave
every image's bytes (96 of 96, both architectures). Tiers B and C shuffle
the builds without the FIXUP stream too: 18 images per machine and
seed, tier A 12.

**Against tier A** (the same image and seed): every function tier B
moved, tier A moved, and the same way (6,174 of 6,174 on x64, 2,164 of
2,164 on ARM64). Tier C moved 3,744 functions tier A moved too on x64
(774 the same way) and 1,154 on ARM64 (512); it alone moved 10 and 56. The orders differ, not the code: of 135 functions moved by
both one way and another in one program, 133 have the same blocks and
length. A function's seed is a hash of its contents, and tier C's
references name pieces rather than the PDB's symbols, so (likely) the
hash, and so the order, differs.

**hexcavator.exe** (release, 19.5 MB, linked by link.exe with and
without `/DEBUGTYPE:CV,FIXUP`; seed 1):

| Tier | Functions moved | Instructions checked | Unwinding differences | Commands printed the same |
|---|---|---|---|---|
| A | 18,616 of 32,473 (57.3%) | 2,031,260 | 0 | 12 of 12 |
| B | 5,371 of 32,471 (16.5%) | 452,197 | 0 | 12 of 12 (both builds) |
| C | 9,841 of 31,271 (31.5%) | 440,331 | 0 | 12 of 12 |

Seed 0 gave the image's bytes in all three tiers. Tier B moves fewer
than tier C here: a function moves in tier B only where the PDB's
references and the image agree, and 6,792 functions were kept in order
because their piece is pinned (4,866 by a word in data that no
reference accounts for) or a table of theirs would grow pinned data
(1,922). Line and inline frames compared in tiers A and B differ at 398
and 158 instructions, all in the functions shown that share their code
with another by identical code folding (likely `check` choosing one of
the procedures at the address differently in the two PDBs). Tier B
lowered in 199 s on an otherwise idle machine (layer 3 runs on one
core).

**This PC's system directory** (`survey --seed 1 --max-mb 2`, tier C,
read only, in 8 processes of one thread, `--part K/8`): 20,680 files,
9,387 of them images (2,162 MB), in 1,398 s (1.5 MB/s of images read,
0.28 MB/s shuffled). 724 images over 2 MB were skipped.

| | Images |
|---|---|
| shuffled and checked | 1,297 (392 MB) |
| ... with a function moved | 719 |
| ... nothing to move (the same bytes) | 580 |
| ... with a difference in `check` | 0 |
| refused: a dynamic value relocation table | 4,720 |
| refused: x86 (8.6.6) | 3,220 |
| refused: /clr or IL-only | 121 |
| refused: `.pdata` entry naming no function | 15 |
| refused: XFG | 14 |

Of the shuffled images' 829,207 functions, 222,906 moved (26.9%), and
`check` unwound all 11,565,672 of their instructions as the originals
did. Of 900,623 pieces of code, 319,287 were pinned: by a data word no
reference accounts for 251,289, by not raising as code 43,565, by a
reference that isn't certain 13,716, by an immediate or displacement
5,055, by an unknown indirect jump 2,909, by falling through 2,173, by
code kept as data 470, and in images without base relocations 110. So
the `Value` rule pins most: narrowing it (TODO) is where tier C gains
most.

## As built, 8.6.6

Tier A raises and lowers x86 (32-bit, machine `0x14c`) images linked
with `/DEBUGTYPE:CV,FIXUP`, through the x64 path; what is x86's own:

- **References:** `DIR32` (`HIGHLOW`, given a base relocation),
  `DIR32NB` and `REL32` from FIXUP, as an object's relocations of those
  types. x86 code is padded with `int3`, as x64's.
- **Functions:** x86 has no `.pdata`, so functions start at the PDB's
  procedures, its publics marked as functions, and a FIXUP record's
  target marked as a function's (`0x8000`: an object's function symbol
  named it). The last is how a catch block (`__catch$...`, which no
  procedure or public names) starts a function of its own, as it does
  raised from its object.
- **The SafeSEH table** (the load config's `SEHandlerTable`, 4-byte
  RVAs): a table lowering sorts, as the guard tables are.
- **x86's EH and SEH tables** (FuncInfo, its try and unwind maps,
  `_except_handler4`'s scope tables with their `/GS` cookie offsets):
  values. Their code addresses are `DIR32` references, so they name
  labels and move with the code. The state numbers are stored by the
  code itself (no IP-to-state map), so nothing is regenerated.
- **FPO and frame data:** the PDB's FPO stream (16-byte `FPO_DATA`) and
  the DBI's new FPO stream (32-byte `FRAMEDATA`; link.exe writes no
  `DEBUG_S_FRAMEDATA` in the modules) are read as a module of their own:
  frame data in a subsection for each procedure, an FPO record in one of
  its own whose base is its start (as an object relocates each). Layer 3
  finds a function's frame records there as it finds an object's (and an
  object's `.debug$F`), and keeps each record's prolog in one block run.
  The PDB's rewrite moves a record in a function whose code moved in
  pieces by rebuilding it (`turbonop_codeview::rebuild::rebuild_frames`):
  the old code is cut into runs by the record found there (records nest
  and overlap: one from the function's start, one after each push of its
  prolog, one for an `__except` block's code; the one found is the last
  to start that still holds the address), and each run's new ranges
  become parts of its record, so each new address finds the record its
  old address found. The part at a record's start keeps its prolog and
  function-start flag; the others have neither.
- **Placing pieces as link.exe does:** link.exe never lets a field a base
  relocation patches cross a page (it moves a piece on until none does),
  in an image that may move anywhere. x86's code is full of such fields,
  so a gap before a piece that this explains is no gap piece: lowering
  places every piece so (the image flag `pages_uncrossed`, set where the
  original has no field across a page). PE32's `BaseOfData` follows the
  first section that isn't code.
- **Jump tables:** an indirect jump's table is data in the same object
  (the same PDB module) that refers into the function. An image's raise
  sees other objects' references too (an x87 helper's labels, named from
  another object's table); counting them would move a function its
  object's raise keeps whole.

`compare-images` (turbonop-verify) decodes x86 code by its instructions
too; a switch table in code (a `[disp32 + reg*4]` operand naming a place
later in the function) is compared as data.

`turbonop-shuffle check` on x86 compares, at each moved instruction, the
frame record found (its sizes, saved registers, program and flags; not
its start or size), the offset into its prolog, how the frame unwinds,
and the caller's registers unwound with memory hashed, plus the line and
inline frames, as for x64.
It also checks every absolute address in data (the k-th `HIGHLOW` site
outside code in each image): one naming a moved function names the place
its code moved to. Without a PDB, x86 instructions are compared by
mnemonic.

**Fixtures** (testdata/raise-image, `tools/raise-image/build-x86.cmd`,
the `raise-image-x86` step of tools/fixtures.py): image-x86.dll
(image.cpp, `/O2 /guard:cf /SAFESEH`) and fixup-x86.exe (fixup.cpp:
C++ EH, SEH, a delay load, TLS, `/SAFESEH /guard:cf`), each linked by
link.exe and by turbonop-link (`-tnl`), and fixup-x86-od.exe (`/Od`:
frames with EBP, `_except_handler4`'s scope tables).

**Results:**

- Identity: all five lower to their own bytes, raised as modules and as
  functions of blocks, and their PDBs rewrite to themselves.
- The spread check (1, 16 and 4,096 bytes before each code piece): every
  image equivalent by `compare-images`, its frame records at their moved
  addresses, raised again from the new PDB to the same bytes; the moved
  programs print what the originals print.
- Shuffled (seeds 1–3, 15 shuffles): 32–48 functions moved per image,
  24,011 instructions checked, 0 differences; 238 addresses in data
  checked. The shuffled programs and DLLs (loaded by a host program of
  our own) print what the originals print under WOW64 (but for
  fixup.cpp's tick count).
- Two roads, one image (tools/shuffle/roads.py `--arch x86`: eh.cpp
  with FH4 and FH3 and seh.c, `/O2` and `/Od`, with the static CRT; seeds
  0–3): all 24 byte-identical, from link.exe's and turbonop-link's links
  alike. 36 road 2 images checked (each about 26,000 instructions of
  450–490 moved functions), 0 differences; each printed what its
  original prints; seed 0 gave the originals' bytes. The x64 and ARM64
  roads (48) stay byte-identical with the rules above.

Getting the two roads to one image took, besides the frame records: the
`.debug$F` prologs glued (an assembler function's FPO record), the
labels an FPO record's start makes in the image as in the object, the
page rule, catch blocks as functions, jump tables of the same object
only, and `BaseOfData`.

**Not done:** an object's `DEBUG_S_FRAMEDATA` and `.debug$F` records
aren't rebuilt when its functions move (road 1's PDB has them as they
were: its image is right, its frame records describe the old code); the
two roads haven't been tried with delay loads on x86 (turbonop-link's
x86 delay-load thunks are laid out unlike link.exe's).

### x86 in tiers B and C

Inference reads x86 as it reads x64, but for what is x86's own:

- **References:** every absolute address has a base relocation
  (`HIGHLOW`): a `DIR32` record, certain. Decoding (32-bit) adds the
  `REL32` branches and calls that leave their piece, and thread-locals'
  offsets (`SECREL`: `mov ecx, [_tls_index]`, `mov eax, fs:[2Ch]`,
  `mov eax, [eax + ecx*4]`, then `[eax + offset]`). The import tables'
  entries are 4 bytes (PE32), and an import thunk is `jmp [slot]`.
  There is no `.pdata`, and RTTI's fields are absolute addresses (base
  relocations), so neither is read for image-relative fields. The
  SafeSEH table is a guard table to infer and to cut at.
- **Switch tables** are in code, after the function, their entries
  absolute addresses: an operand's absolute address later in its piece
  starts a span of data, which ends at the next anchor, the next place an
  absolute address names in code (a case, or code after the table), or
  the next place a branch in the piece goes to.
- **Tier C's functions:** without `.pdata`, code is cut at the entry
  point, the exports, the guard CF and SafeSEH tables' functions, and
  the targets of the direct calls in the code reached from those and
  from the places absolute addresses name in code (vtables, callbacks,
  cases), decoding along the flow of control (stopping at an indirect
  jump, a trap, or a base relocation's site). Each piece of code is a
  function (a public named by its RVA).

Three bugs found on the way, each with a regression test:

- **The base relocations' table** was made before the pieces of a
  section after it were placed: the overflow section (`.moved`, after
  the original's last section, `.reloc`) had its sites at their offsets
  in the section, not their RVAs. The table is now made from where every
  piece ends up, and the layout repeated until its size agrees (it
  starts from the original's size: one pass where nothing moves).
- **`fit`** failed where restoring every piece that grew didn't fit:
  pieces that shrank move what follows them earlier, and on x86 a piece
  then needs room to keep a field from crossing a page, or no longer
  fits before a pinned piece and goes past it. It now restores those
  that shrank after those that grew, and where even all of them don't
  fit by its estimate (it can't know a restored piece's fields), it
  restores them all and lets lowering try.
- **A switch table's span** ran on to the next anchor (in tier C, the
  piece's end), over code after it; that code's calls got no records,
  so a moved callee left them naming its old place (an `int3`).

**Results** (seeds 1–3 unless said):

- The fixtures: all five lower to their own bytes in tiers B and C. Scored
  against tier A (tier B, fixup-x86.exe): 746 of 749 references found
  (727 the same, 19 at the same place), 3 a boundary's other side, none
  missed, wrong, or made up; every certain one names tier A's place.
  Tier C: 745 found, 3 on a boundary's other side, 1 a label. The DLLs:
  tier B finds 523 of 526 (3 a boundary's other side), tier C all 526
  (20 at the same place); none missed, wrong, or made up.
- seh-x86.exe (tools/shuffle/seh.c with the static CRT, no PDB): moved
  in tier C with three seeds, every direct call names where its callee
  went, and it raises again to itself.
- tools/shuffle's programs (`tiers.py --arch x86`: eh.cpp with FH4 and
  FH3, seh.c, `/O2` and `/Od`, linked by link.exe and turbonop-link with
  the FIXUP stream and by link.exe without; run under WOW64):

| | Shuffles | Functions moved | Instructions checked | Differences | Printed the same |
|---|---|---|---|---|---|
| x86, tier A | 36 | 16,916 of 25,038 (67.6%) | 947,390 | 0 | 36 of 36 |
| x86, tier B | 54 | 18,471 of 36,387 (50.8%) | 828,249 | 0 | 54 of 54 |
| x86, tier C | 54 | 16,623 of 32,526 (51.1%) | 763,635 | 0 | 54 of 54 |

  Seed 0 gave every image's bytes (48 of 48). Against tier A: tier B
  moved 12,314 functions tier A moved too, 12,290 the same way; the 24
  others are one function in each program (the CRT's
  `CallUnexpected`), whose first run tier B cuts into blocks where tier A
  doesn't. Tier C moved 8,776 that tier A moved (868 the same way, its
  keys differing as on x64) and 2,306 that tier A didn't.

**This PC's system directory**, again, with x86 raised (the same 9,387
images as 8.6.5's survey, the same options; 8 processes of one thread,
idle priority, every core busy): 2,162 MB of images in 1,292 s (1.7 MB/s
read, 0.41 MB/s shuffled; 8.6.5's: 1,398 s). 724 images over 2 MB were
skipped.

| | Images | 8.6.5 |
|---|---|---|
| shuffled and checked | 4,278 (528 MB) | 1,297 (392 MB) |
| ... with a function moved | 795 | 719 |
| ... with a difference in `check` | 0 | 0 |
| refused: a dynamic value relocation table | 4,720 | 4,720 |
| refused: x86 | 0 | 3,220 |
| refused: /clr or IL-only | 354 | 121 |
| refused: `.pdata` entry naming no function | 15 | 15 |
| refused: XFG | 14 | 14 |
| refused: a reference's target in no piece | 5 | — |
| refused: a FIXUP record's field in no one piece | 1 | — |

Of the shuffled images' 1,021,217 functions, 348,786 moved, and `check`
unwound all 18,818,040 of their instructions as the originals did; the
images 8.6.5 refused as x86 add (likely, the x64 images' counts barely
changing) 192,010 functions, 125,880 of them moved, and 7.3 M
instructions checked. Most of the x86 images are resource-only language
images, nothing to move. Pinned: 359,826 of 1,095,267 pieces of code
(281,833 by a data word no reference accounts for).

The five refused for a target in no piece were language images whose
POGO entry names a group (`.rsrc$02`) starting past the image: the tool
that took the resources out left it. A table's field past the image is
now named from the image's last piece, as a group's end past it was
(regression test: `a_pogo_group_past_the_image_lowers_to_itself`); all
of the directory's language images then lower to their own bytes. The
one image refused for a FIXUP record's field is a printer driver with a
record in its FIXUP stream whose field straddles two pieces (not looked
into: TODO).

**The identity check over this PC's system directory** with x86 (tier
C, read only, 8 threads, idle priority): 9,870 images, 8,878.5 MB, in
440 s to 564 s (15.7 to 20.2 MB/s; the files' cache warm or not).
Raised and lowered: 4,611 images, **all 4,611 byte-identical (6,374.4
MB)** (8.6.5: 1,569), 121.1 M references inferred, 8.1 M code pieces.
Refused: 4,880 with a dynamic value relocation table, 364 `/clr` or
IL-only, 14 XFG, and the printer driver above; none for x86.

## As built: lowering at speed

Shuffling an image was minutes of work for seconds of output: 8.6.4's
hexcavator.exe took 162 s, and the survey of 8.6.5 kept 3 to 4 cores
busy faulting pages in. Measured first (`turbonop-shuffle -v` now gives
each step's CPU time, page faults, and working set: turbonop-process
reads a process's peak working set and peak commit too), then fixed,
with every output byte for byte as before.

**What it was**, found by timing each step and the work within it
(the first change measured alone):

- *The assembler's label table spanned every label number between a
  section's least and greatest.* A module numbers its labels across its
  sections, and layer 3 binds each block's label after the raise has
  numbered every piece's: so every piece of an image raised to functions
  spans nearly the module's every label, and each assembly of each piece
  allocated, zeroed and faulted in a table that long (hexcavator.exe:
  31,000 pieces, each assembled several times). This was nearly all of the page
  faults, and every step that assembled code (the lowering as raised,
  the shuffle's placements and keys, layer 3's layouts, the image's
  lowering) paid it. `assemble` now keeps a dense table only where the
  numbers are dense, and else the bound labels sorted
  (`far_apart_labels` in turbonop-isa-code's tests). Alone, hexcavator.exe
  seed 1 went from 332 s to 39 s, and its page faults from 27 M to 1.8 M.
- *Layer 3 assembled, lowered and rebuilt one section at a time.* Each
  code section's assembly and decoding (the raise to functions), the
  layouts old and new, each section's lowering, the displaced
  references' assembly, the placements and the shuffle's keys now run on
  every core (`turbonop_par`), the first error by section order kept.
- *The `.debug$S` rebuild ran one module at a time, and on a failure
  cloned the whole module for each procedure.* Each module's records are
  now rebuilt apart, in parallel, into new contents applied in order;
  what fails alone is found without a copy. A function's place in
  scope and FH3 tables was found by a scan of every function
  (`function_at`); now of its section's.
- *Lowering cloned each code section before replacing it*; now it copies
  only what it keeps.

Suspected and not so: mimalloc's returning freed memory. With
`MIMALLOC_PURGE_DELAY` long (as `for_batch_work` sets for the linker),
hexcavator.exe's faults fell by a fifth but its peak rose and its wall
time grew, so turbonop-shuffle keeps mimalloc's defaults. Lowering the
whole image as one module on each pass costs little now (one pass:
0.2 s of assembly), so incremental fitting wasn't needed.

**Before and after**, release, this laptop (8 cores, normal priority,
before and after alike; one run each, so wall times vary by some tens
of percent from run to run), each image linked
by turbonop-link with `/DEBUGTYPE:CV,FIXUP` (hexcavator.exe 19.5 MB,
turbonop-link.exe 8.6 MB, turbonop-shuffle.exe 10.2 MB); CPU time, page
faults and the peak working set are the process's over all steps; every
output (image, PDB, moves file) byte-identical before and after:

| Image | Tier | Seed | Wall s (before → after) | CPU s | Page faults | Peak working set MB |
|---|---|---|---|---|---|---|
| turbonop-link | A | 0 | 39.0 → 3.7 (10×) | 81 → 10 | 3.93 M → 0.71 M (6×) | 2,930 → 2,202 |
| turbonop-link | A | 1 | 138.4 → 8.4 (16×) | 213 → 31 | 11.18 M → 1.06 M (11×) | 3,309 → 2,768 |
| turbonop-link | B | 0 | 38.3 → 3.1 (12×) | 109 → 10 | 4.76 M → 0.74 M (6×) | 3,038 → 2,158 |
| turbonop-link | B | 1 | 134.3 → 6.0 (22×) | 250 → 20 | 13.34 M → 1.15 M (12×) | 3,093 → 2,742 |
| turbonop-link | C | 0 | 140.0 → 4.2 (33×) | 337 → 18 | 13.91 M → 0.71 M (20×) | 2,302 → 1,482 |
| turbonop-link | C | 1 | 316.3 → 5.6 (56×) | 634 → 23 | 29.33 M → 0.91 M (32×) | 2,393 → 1,742 |
| turbonop-shuffle | A | 0 | 27.8 → 2.3 (12×) | 64 → 6 | 3.06 M → 0.53 M (6×) | 2,310 → 1,656 |
| turbonop-shuffle | A | 1 | 103.5 → 4.0 (26×) | 139 → 16 | 9.01 M → 0.69 M (13×) | 2,586 → 1,968 |
| turbonop-shuffle | B | 0 | 34.4 → 2.5 (14×) | 91 → 7 | 4.34 M → 0.54 M (8×) | 2,387 → 1,669 |
| turbonop-shuffle | B | 1 | 88.6 → 3.8 (23×) | 163 → 12 | 8.79 M → 0.75 M (12×) | 2,555 → 2,008 |
| turbonop-shuffle | C | 0 | 134.2 → 2.9 (46×) | 169 → 12 | 13.17 M → 0.49 M (27×) | 1,810 → 1,112 |
| turbonop-shuffle | C | 1 | 352.8 → 4.3 (82×) | 322 → 15 | 30.63 M → 0.62 M (50×) | 1,778 → 1,234 |
| hexcavator | A | 0 | 159.0 → 6.0 (27×) | 126 → 16 | 14.43 M → 1.28 M (11×) | 4,275 → 3,639 |
| hexcavator | A | 1 | 446.8 → 9.5 (47×) | 335 → 43 | 35.13 M → 1.72 M (20×) | 4,833 → 4,496 |
| hexcavator | B | 0 | 113.0 → 4.5 (25×) | 184 → 15 | 13.95 M → 1.27 M (11×) | 4,347 → 3,641 |
| hexcavator | B | 1 | 266.6 → 6.7 (40×) | 399 → 24 | 26.88 M → 1.82 M (15×) | 4,548 → 4,587 |
| hexcavator | C | 0 | 192.6 → 6.1 (31×) | 399 → 28 | 19.08 M → 1.26 M (15×) | 3,362 → 2,422 |
| hexcavator | C | 1 | 544.3 → 7.3 (75×) | 691 → 33 | 56.20 M → 1.52 M (37×) | 3,359 → 2,845 |

hexcavator.exe, tier A, seed 1, by step:

| Step | Wall s | CPU s | Page faults |
|---|---|---|---|
| read the PDB | 0.1 → 0.05 | 0.2 → 0.1 | 42,182 → 41,937 |
| raise | 2.4 → 0.97 | 8.1 → 5.7 | 294,815 → 276,754 |
| raise to functions | 11.4 → 1.98 | 8.5 → 7.3 | 494,269 → 501,695 |
| lower as raised | 25.7 → 0.20 | 39.3 → 0.5 | 5,571,203 → 25,924 |
| shuffle | 73.8 → 0.23 | 55.5 → 1.1 | 4,707,168 → 40,201 |
| lower functions and the image | 284.5 → 3.17 | 212.4 → 18.4 | 23,732,325 → 616,467 |
| rewrite the PDB | 5.3 → 1.50 | 11.3 → 9.9 | 283,469 → 221,152 |

Tier C, seed 1, by step:

| Step | Wall s | CPU s | Page faults |
|---|---|---|---|
| read the PDB | 0.0 → 0.00 | 0.0 → 0.0 | 1,205 → 880 |
| infer | 0.3 → 0.18 | 1.0 → 0.7 | 12,438 → 12,526 |
| raise to functions | 31.8 → 4.70 | 31.9 → 25.1 | 1,080,707 → 933,170 |
| lower as raised | 26.2 → 0.14 | 83.7 → 0.5 | 6,675,368 → 19,928 |
| shuffle | 118.9 → 0.25 | 105.9 → 0.9 | 7,230,455 → 42,805 |
| lower functions and the image | 312.0 → 1.27 | 468.4 → 5.3 | 41,195,270 → 502,709 |
| rewrite the PDB | 0.1 → 0.04 | 0.1 → 0.0 | 6,783 → 4,370 |

The same outputs, byte for byte, before and after, too: testdata's 13
raise-image fixtures in tiers A, B and C with seeds 0, 1 and 2 (117
shuffles), and tools/shuffle/tiers.py's 54 x64, x86 and ARM64 programs
(by link.exe with and without FIXUP, and by turbonop-link) in each tier
and seeds 0 to 2 (432 shuffles); tiers.py itself passes (seed 0 the same
bytes, `check` 0 differences, the programs print what they printed).

What is left: the memory (a 20 MB image still peaks at some 200 times
its size, and the faults that remain are first touches of it: the raise
to functions' module, the PDB's module streams laid in, and lowering's
copy of the module); tier C's raise to functions (4.7 s of hexcavator.exe's
7.3 s, mostly the inference and pinning); one `.debug$S` module's
rebuild that takes most of a second alone; and the PDB rewrite (1.5 s).

## Decisions

Decided (2026-12-12), all of them:

1. **v1 is tier A:** images raise from the FIXUP stream and the PDB,
   every reference certain. Tiers B and C come after, scored against
   tier A, with data pinned.
2. **turbonop-link's FIXUP stream** is fixed to be machine-correct (it
   writes amd64 relocation types for ARM64 and x86 thunks and delay
   loads today) and matched to link.exe's. It is written only under
   `/DEBUGTYPE:FIXUP`, so links without it don't change by a
   nanosecond. The fix is its own PR, changing as little of
   turbonop-link as it can (other work on the linker is under way).
5. **The lowered PDB gets a new GUID** derived from the new image, age 1.
6. **The certificate is dropped** when an image is lowered changed.
   Raising a signed image is fine and says nothing (raising for
   analysis is expected); the driver warns when it is asked to lower,
   changed, an image that was signed.
7. **Order after x64:** ARM64, then x86, then ARM64EC and ARM64X.

3. **The PDB is rewritten, never given OMAP.** The lowered PDB is clean:
   every stream says the new layout.
4. **The editable PE image lives in `turbonop-pe-image`,** and lowering's
   layout in `turbonop-raise`, sharing no code with turbonop-link, for
   now. Consolidating the linker and the lowerer is for later, once
   images work.

The plan (8.6.0–8.6.7) is approved.
