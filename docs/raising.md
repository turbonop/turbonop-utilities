# Raising: from objects and images to a program model, and back

A design and plan for step 8 of [isa-encoding.md](isa-encoding.md#plan):
raising a binary's sections into a model where every address is a
[`Reference`](isa-encoding.md#references), transforming that model, and
lowering it back to bytes. COFF objects come first, then ELF objects,
then PE images. The test program is a basic-block shuffler, described
[below](#the-test-program-a-basic-block-shuffler).

Read [isa-encoding.md](isa-encoding.md) first. This builds on its
machine instructions, references, `Code`, `disassemble`, and `assemble`,
and on [isa.md](isa.md)'s rules.

## What we want

1. **Exact round trip.** Raising an object and lowering it back, with
   nothing changed, gives the same bytes. Nothing is dropped or
   re-derived unless the original is reproduced.
2. **Addresses become references.** Every address and offset the
   format's relocations or symbols describe becomes a typed
   `Reference`, in code and in data. Every branch inside a section
   becomes a reference to a `Label`. After raising, nothing in the model
   depends on where anything is placed.
3. **Correct after any edit.** Debug information is preserved, and
   unwind information (`.pdata`/`.xdata`) and exception-handling tables
   are generated correctly for whatever the code has become: moved,
   split, or reordered. Nothing is dropped.
4. **What isn't understood stays bytes, pinned.** A region that doesn't
   decode, or doesn't re-encode exactly, is kept as bytes. Moving those
   bytes is refused when they hold an address we couldn't account for.
   Raising never guesses silently: every inferred reference says
   `Certainty::Inferred`.
5. **One model for every format.** COFF, ELF, and later PE share the
   model. What one format has that the model doesn't interpret is kept
   verbatim, so it still round-trips.

## Terms

| Term | Meaning |
|---|---|
| raise | a binary's sections, symbols, and relocations → a module, with its addresses as references; a module's code → functions of blocks |
| module | the program model: sections of code and data, symbols, groups, all named by typed handles |
| lower | the reverse, through each layer: functions of blocks → code; a module → the format's bytes, with code assembled, sections laid out, and unresolved references made relocations |
| relocation map | per format and machine: a relocation type ↔ an ISA `Field` (in code) or a data width (in data), plus a `Relation` and a `Part` |

*Lower* is used for every layer, downward: from the semantics IR to
machine instructions ([isa.md](isa.md#goals)), and from the module to
bytes here. *Raise* is its opposite at every layer.

## Where things live

| What | Where |
|---|---|
| the module, raising, lowering | new crate `crates/analysis/raise` (`turbonop-raise`) |
| functions and blocks over a module's code | `turbonop-raise`, on `turbonop-flow`'s control flow |
| the editable COFF object | `turbonop-coff-object` (exists: round-trips byte for byte, renumbers references on edits) |
| the editable ELF object | `turbonop-elf-object` (exists: REL, RELA, CREL; written back unchanged, or laid out afresh) |
| code: disassemble and assemble | `turbonop-isa-code`, through `turbonop-isa-any` (step 7) |
| relocation maps | `turbonop-raise`, as checked-in tables; the format crates don't depend on the ISA crates, and the ISA crates don't depend on the format crates |
| unwind information: decode and encode | `turbonop-pe-image::exception` decodes today; the encoders (x64 `UNWIND_INFO`, ARM64 `.xdata`) are new, beside the decoders |
| C++ EH and SEH tables: decode and encode | `turbonop-pe-image`'s `eh`/`eh4` decode today; encoders are new |
| CodeView records | `turbonop-codeview` (exists: reads and writes records, `.debug$S` subsections, and line tables) |
| the shuffler | `apps/turbonop-shuffle` (proposed name) |

`turbonop-raise` depends on the format models and on `turbonop-isa-code`.
Nothing in the ISA or format layers depends on it.

**turbonop-link is untouched.** It keeps its own zero-copy input model
(`crates/link/linker/src/object.rs`), and nothing here may slow it down
by a nanosecond. These models are built separately. If they become fast
enough for turbonop-link to use with no loss, it may adopt them later,
measured, but that is not a goal of this work.

## The layers

Raising goes up one layer at a time, and lowering comes back down the
same layers. Each boundary is its own round trip, tested on its own.

| Layer | What it holds | Raise up to it | Lower back down |
|---|---|---|---|
| **0. Bytes** | the `.obj` file | — | — |
| **1. Format model** (`turbonop-coff-object`) | headers; sections with raw bytes; symbol records; relocations as `(offset, symbol, type)` records | parse | write (exists; byte-exact) |
| **2. Module** (`turbonop-raise`) | sections of code (machine instructions, labels, and data items with references) or of data with references; symbols bound to labels; groups | the relocation map turns `(type, bytes)` into `(Field or width, Reference)`; code is disassembled with a symbolizer that answers from the relocations; branches become labels; what doesn't re-encode exactly stays bytes | code is assembled, and its fixups go through the map in reverse to give relocation types; data references become relocations; the format model is rebuilt |
| **3. Functions of blocks** (`turbonop-raise`) | functions: an entry block and blocks, each ending in its terminator, with successors and fall-through edges; each function's metadata (unwind operations, EH states, CodeView records) as ranges over labels | split each function's code at block boundaries; interpret `.pdata`/`.xdata`, the EH tables, and `.debug$S` against labels | place blocks in an order, add jumps where a fall-through no longer falls through, join them back into code, and regenerate the metadata sections from the labels |
| **4. Semantics IR** (later) | instructions as expressions | lift | lower |

Inside layer 2, the ISA layers do the same for each instruction: bytes ↔
`EncodedInstruction` ↔ `MachineInstruction` ↔ `Code`.

A transform works at the lowest layer that has the concepts it needs:

- renaming a symbol is a layer 2 edit;
- reordering blocks is a layer 3 edit;
- an optimisation would work at layer 4.

Everything below the transform is lowered mechanically.

Each boundary has its own check:

- **Layer 1** round-trips byte for byte, as it does today.
- **Layer 2:** raise to it and lower back, and the bytes are the same.
- **Layer 3:** raise to it and lower in the original order. The output
  is byte-exact wherever the compiler's own encodings are reproduced,
  and means the same everywhere else.
- **The shuffler** checks layer 3's regeneration when the layout really
  changes.

## The module

As built (8.0):

```rust
pub struct Module<'data> {
    pub isa: Option<AnyIsa>,         // the instruction set and mode; None for a machine raising has no map for
    pub sections: Vec<Section<'data>>,   // indexed by SectionId
    pub symbols: Vec<Symbol<'data>>,     // indexed by SymbolId
    pub groups: Vec<Group>,          // COMDATs: selection, leader symbol, member sections
    pub labels: u32,                 // the next Label: unique across the module
    pub format: FormatData<'data>,   // what the module doesn't interpret, kept for the round trip
}

pub struct Section<'data> {
    pub name: Cow<'data, [u8]>,
    pub kind: SectionKind,           // Code, Data, ReadOnly, Uninitialized, Debug, Unwind, Other
    pub alignment: u32,
    pub flags: u64,                  // the format's characteristics or flags, verbatim
    pub contents: Contents,
    pub format: SectionFormat<'data>,    // New, or Coff: name record, line numbers, relocation order, kind choices
}

pub enum Contents {
    Code(AnyCode),                   // isa-code's Code, behind isa-any's dispatch
    Data(Data<AnyField>),            // isa-code's Data
    Uninitialized(Uninitialized),    // { size, labels: Vec<(Label, u64)> }
}

// In turbonop-isa-code (data.rs): one kind of Code item, and a data
// section's contents.
pub struct Data<F> {
    pub bytes: Vec<u8>,              // a reference's field holds 0
    pub references: Vec<DataReference<F>>,  // sorted by offset; fields don't overlap
    pub labels: Vec<(Label, u32)>,   // labels bound in the bytes
}

pub struct DataReference<F> {
    pub offset: u32,
    pub field: DataField<F>,         // Width(1|2|4|8), Relative(w) (value - end of field), Instruction(F)
    pub reference: Reference,        // Relation: Address, ImageRelative, SectionRelative, SectionIndex, ...
}

pub struct Symbol<'data> {
    pub name: Cow<'data, [u8]>,
    pub binding: Binding,            // Local, Global, Weak { default: Option<SymbolId> }
    pub definition: Definition,      // Label { section, label }, Undefined, Common { size, alignment }, Absolute(u64), Format
    pub format: SymbolFormat<'data>, // New, or Coff: the record as read (storage class, aux records)
}

pub struct Group {
    pub selection: Selection,        // NoDuplicates, Any, SameSize, ExactMatch, Largest, Newest
    pub symbol: Option<SymbolId>,    // the COMDAT symbol
    pub sections: Vec<SectionId>,    // the leader, then its associates
}
```

- **`DataField::Instruction`** holds an instruction kept as data (one
  that doesn't re-encode exactly): its reference is written by the ISA's
  `patch`, as an instruction's would be. `DataField::Relative` is a
  PC-relative datum (ARM64's `REL32`).
- **`Definition::Format`** is a symbol the module doesn't interpret
  (a debug-section number, `@feat.00`'s value): its record says.
- **`Code::lengths`** (isa-code): each item's disassembled length.
  `assemble` relaxes from those lengths rather than from the shortest,
  so unchanged code keeps its layout. (A long x86 `jae` whose target
  would be in reach if it were short is canonical where it is; relaxing
  from the shortest finds the other fixed point, where it's short.)
- **Kind choices** (`coff::SectionFormat::kinds`): where the relocation
  map read backwards gives another type than the object had (clang's
  `REL32` before an immediate, where `REL32_4` would do; ARM64's
  `PAGEOFFSET_12A` on a byte load, where `PAGEOFFSET_12L` would do), the
  type is recorded by label and offset, and lowering uses it.

- **Symbols point at labels, not offsets.** A symbol defined in code is
  bound to a `Label` there, so it moves with the code. The same goes for
  symbols in data, and for any data offset that a reference targets.
- **Handles are isa/core's.** `SectionId`, `SymbolId`, `DataId`, and
  `Label` index the module. A `Reference` to `Referent::Symbol(id)` with
  addend 8 means `symbol + 8`, wherever the symbol ends up.
- **Code and data in one section.** isa-code's `Item::Bytes` today holds
  data without references, but a code section can contain data that does
  (for example, a switch's jump table in `.text`). isa-code's
  `Item::Data` carries references, so one `Code` holds both.
- **`FormatData`** holds what the module doesn't interpret: COFF's
  header fields, the string table order, the `@feat.00` and `@comp.id`
  symbols as they were, aux records, and ELF section headers it doesn't
  model. Lowering starts from it.

## Functions and blocks

The second layer of raising works on a module's code:

- **Functions** come from symbols, `.pdata`, and the debug information.
  In an object these agree. Where they don't, the raise fails and says
  where.
- **Blocks** come from control flow: `turbonop-flow`'s sweep and blocks,
  over machine instructions with references.
  - **Branch targets** are labels.
  - **Jump tables** are data whose entries reference block labels. In an
    object they are found through their relocations.
  - **A block that falls through** records its successor, so lowering
    knows where a jump must be added if the successor is no longer next.
  - **A call's return** is a fall-through too.
  - **An indirect jump whose targets aren't known** ends a region that is
    kept whole.
- **Each function's metadata** is raised, so it can be regenerated for
  any layout rather than copied:
  - its unwind information: the prologue's operations and the epilogues;
  - its exception-handling state: C++ FH3/FH4 IP-to-state maps, try
    blocks, and SEH scope tables, as label ranges;
  - its debug information: CodeView procedure records, line tables,
    inline sites, and variable ranges, as label ranges.

Lowering a function places its blocks in a given order (in v1 inside the
function, the entry block first; later anywhere in the program) and
regenerates the jumps, unwind information, EH tables, and debug records
from the labels.

## Raising a COFF object

COFF objects come first. Every address a COFF object holds is covered
by a relocation, or is a PC-relative branch inside one section, so
raising one is exact: every reference is `Certain`.

1. **Read** the object with `turbonop-coff-object`.
2. **Symbols:** one `Symbol` per symbol record. Its aux records and
   storage class go in its `format`. A defined symbol gets a label at its
   offset.
3. **Relocations to references:** each relocation's type, looked up in
   the relocation map for the machine, gives:
   - in a code section, the ISA `Field` its bytes are, and the `Relation`
     and `Part`. For example, `IMAGE_REL_AMD64_REL32_1` gives
     `RipRelative { after: 1 }` with `Address`, and
     `IMAGE_REL_ARM64_PAGEBASE_REL21` gives `Page21` with `Address` and
     `Part::Page`;
   - in a data section, its width and `Relation`. For example,
     `ADDR32NB` gives width 4 with `ImageRelative`, `SECREL` gives
     width 4 with `SectionRelative`, and `SECTION` gives width 2 with
     `SectionIndex`.

   The referent is `Symbol(id)`. The addend is the bytes' own value (COFF
   relocations are REL: the addend is in the bytes), which is read and
   then zeroed in the model.
4. **Code sections:** `disassemble` gets a symbolizer that answers
   `number(at, value)` from the relocation at `at` and makes PC-relative
   targets labels. What it decodes is then checked: each instruction must
   re-encode, at its place with its references resolved as they were, to
   its own bytes. Bytes that don't re-encode, and bytes covered by a
   data-width relocation (jump tables in `.text`), become data items with
   their references. The check is done before the module is used, not
   left to lowering.
5. **Data sections**, `.pdata`, `.xdata`, `.debug$S`, and `.debug$T`
   become `Data` with their relocations as references. The functions and
   blocks layer then interprets `.pdata`, `.xdata`, the EH tables, and
   `.debug$S` per function.
6. **Groups:** the COMDAT sections, their selection, and their
   associations become `Group`s naming `SectionId`s.

**The relocation map** is a checked-in table per machine: AMD64, ARM64,
I386, and later ARMNT. Each row is `(relocation type, code field or data
width, Relation, Part)`, read in both directions: raising looks up a
type, and lowering looks up a fixup. A type with no row fails the raise
and names the type. It is never guessed.

As built (`src/relocation.rs`): each row is a `Mapping` of the type, its
fields (in code an ISA field, in data a width; ARM64's `PAGEOFFSET_12L`
lists one field per access size), the `Relation` and `Part`, how its
addend is stored in the bytes, and, for x86's `REL32_x`, how many bytes
follow the field (an addend in the model is what the instruction means;
the bytes hold it less `after`'s difference from the instruction's own).
Rows: AMD64 `ADDR64`, `ADDR32`, `ADDR32NB`, `REL32` to `REL32_5`,
`SECTION`, `SECREL`, `SECREL7`, `TOKEN`; I386 `DIR16`, `REL16`, `DIR32`,
`DIR32NB`, `SECTION`, `SECREL`, `TOKEN`, `SECREL7`, `REL32`; ARM64
`ADDR32`, `ADDR32NB`, `BRANCH26`, `PAGEBASE_REL21`, `REL21`,
`PAGEOFFSET_12A`, `PAGEOFFSET_12L`, `SECREL`, `SECREL_LOW12A`,
`SECREL_HIGH12A`, `SECREL_LOW12L`, `TOKEN`, `SECTION`, `ADDR64`,
`BRANCH19`, `BRANCH14`, `REL32`. Without rows, so failing the raise:
`ABSOLUTE`, AMD64 `SREL32`, `PAIR`, `SSPAN32`, I386 `SEG12`; ARMNT
objects aren't raised. A test writes a value through every row in both
directions, through the ISA's `patch` and the decoder's `number`.

**The check** is lowering itself: a code section is raised, then
lowered on its own, and kept as code only if its bytes and relocations
come back the same; otherwise the spans that didn't (data-width
relocations inside a run) are retried as data, up to three passes, and
then the whole section is kept as data.

## Lowering to a COFF object

1. **Assemble** each code section with `turbonop-isa-code`. A reference
   to the section's own label resolves in place. Every other reference
   (a symbol, another section's label) becomes a fixup. The fixup's
   `Field`, `Relation`, and `Part` give the relocation type, through the
   map read backwards, and the addend is written into the bytes.
2. **Data:** each `DataReference` becomes a relocation in the same way,
   its addend written into its bytes.
3. **Rebuild** `turbonop-coff-object`'s `Object` from the module and its
   `FormatData`: sections in order, symbols in order with their aux
   records, and section definitions' lengths and checksums recomputed only
   when a section's bytes changed. Then `write()`.

**Exactness.** A COFF relocation must name a symbol. A reference to a
label inside the same section is resolved by `assemble`. A reference to
a label in another section is written as relative to that section's
symbol plus an addend, as compilers do: the section symbol is a symbol
like any other, and lowering uses it when the original object did.

Encoding choices make the round trip exact. Each machine instruction
records how its bytes differ from the canonical encoding. `assemble`'s
relaxation starts from the lengths disassembly recorded (`Code::lengths`),
and those choices hold, so an unchanged instruction's bytes come back the
same.

## Debug, unwind, and exception information

All of it is preserved, and it is correct for whatever layout lowering
produces. An unchanged function's records come back byte for byte. A
function whose blocks moved has its records regenerated from its
labels. In v1 a function's blocks stay inside the function, and the
entry block, which holds the prologue, stays first.

- **`.pdata` and `.xdata`.**
  - `.pdata` keeps one entry per function, with the same start and the
    end at the function's last byte.
  - **x64:** the prologue doesn't move, so its unwind codes stay.
    Version 1 unwind information has nothing else to change, because x64
    recognises epilogues from the code. Version 2's epilogue offsets are
    regenerated.
  - **ARM64:** epilogue scopes' start offsets are regenerated. Packed
    unwind data, which assumes one epilogue at the end, is re-expressed
    as full `.xdata` when the epilogue moves.

  The ARM64 `.xdata` encoder, and the x64 one for version 2, are new.
  They sit beside the decoders in `turbonop-pe-image::exception`. Each
  is tested by decoding what it encodes, and by our unwinders
  (`turbonop-unwind`) walking through every block.
- **C++ EH and SEH tables.**
  - The FH3 and FH4 IP-to-state maps are regenerated from label ranges.
  - Try blocks and catch handlers keep their labels.
  - `__C_specific_handler`'s scope tables get one entry per contiguous
    piece of each scope.
- **CodeView.**
  - Line tables are regenerated and re-sorted by offset.
  - Inline-site annotations and def-ranges are rewritten over the
    pieces. Def-ranges have gaps, which describe this exactly.
  - Procedure records keep their range: the function is still
    contiguous.
  - `S_BLOCK32` (a lexical block) holds one range. A block whose pieces
    are no longer contiguous widens to cover them, and lowering reports
    where it did.

  `turbonop-codeview` already reads and writes these records, and knows
  where their index and offset fields are.
- **`.debug$T`** has no code references. It round-trips as data.

Moving blocks across functions comes later. It needs:

- chained x64 unwind information and ARM64 fragments;
- `S_SEPCODE` records;
- one block per COMDAT, placed by an `/ORDER` file.

## The test program: a basic-block shuffler

`turbonop-shuffle` raises each object to functions of blocks, shuffles
each function's blocks (the entry block first, the rest in a seeded
random order), and lowers it again. The program is silly, but it needs
every layer to work, and a shuffled program that still runs its tests
shows that they do:

- **Control flow:**
  - every block found;
  - jump tables;
  - a fall-through made a jump, including after a call;
  - branches widened when they reach further.
- **Unwind information:** correct for every block, wherever epilogues
  ended up.
- **EH tables:** regenerated. A C++ exception or a Rust panic thrown
  through shuffled code must still be caught.
- **CodeView:** lines and inline frames at the moved addresses. A
  debugger must still step through the program and walk its stack.

**How it works.** It reads the link's inputs, archive members included,
writes shuffled objects, and links them with turbonop-link and with
link.exe. The seed makes every run reproducible.

**Checks.**

- **Every program's own tests pass shuffled:**
  - the workspace's Rust tools (turbonop-link, for one, linking its own
    test corpus);
  - C++ test programs that throw and catch through shuffled code;
  - SEH programs that fault and recover.
- **Unwinding:**
  - our unwinder (`turbonop-unwind`) walks every block's stack the same
    as the original's;
  - WinDbg (`k`) and dbghelp agree.
- **Debug information:** every line, local, and inline frame that the
  original's PDB gives at an address, the shuffled PDB gives at the
  moved address.
- **No shuffle:** with the identity order, the output is byte-identical
  to the original link. That checks the whole pipeline with nothing
  moved.

**Later:** across functions, as above, and on images once PE images can
be raised (8.6).

## Checks, overall

- **Object round trip:** raise, then lower with nothing changed, must
  give the same bytes, across every object we have:
  - the testdata COFF objects;
  - the members of the MSVC and UCRT static libraries (`libcmt.lib`,
    `libucrt.lib`, `libvcruntime.lib`, ...);
  - the workspace's own Rust crates built for the MSVC target;
  - clang-cl and LLVM objects.

  It runs in parallel over members, across every core.
- **Link equivalence:** link the lowered objects with turbonop-link, and
  the image and PDB must be byte-identical to linking the originals.
  turbonop-link's own byte-identity with link.exe makes this cheap, and
  stronger than the object round trip alone: it checks that nothing
  changed meaning.
- **Regenerated metadata:** raise functions, then lower them with their
  blocks in the original order and their metadata regenerated rather
  than kept. The output must decode to the same unwind, EH, and debug
  meaning as the original (byte-identical where the compiler's choices
  are reproduced).
- **The shuffler**, as above.
- **Fuzz:** a `raise` target in apps/fuzz runs on bytes as an object.
  Raising must not panic, and when it succeeds, lowering gives back the
  same bytes.
- **Throughput:** raising and lowering are measured per MB of objects,
  with every core busy.

## ELF objects

ELF objects come later, through the same module. They differ from COFF
in three ways:

- **RELA relocations carry their addend.** The addend goes into the
  reference, and the section bytes keep what was there (usually 0).
- **Section symbols, groups, and `SHF_MERGE` strings.** References into a
  merge section keep their addends; the strings are not split in v1.
- **More `Part` and `Relation` cases:**
  - RISC-V's `%pcrel_hi`/`%pcrel_lo` pairs (`PcRelativeLow(Label)`);
  - GOT and PLT relations;
  - TLS models;
  - PowerPC's TOC;
  - MIPS's GP.

  The relocation maps grow by a table per machine, generated where
  `turbonop-elf`'s relocation constants already are, from LLVM's `.def`
  files.

Their unwind and debug information is `.eh_frame` and DWARF: CIEs and
FDEs per piece, DWARF line programs, and `DW_AT_ranges` for split
functions. `turbonop-fold` already rewrites DWARF line programs and
`.eh_frame`; the parts this needs move into a reusable crate when this
step comes.

## PE images

Their design is its own doc: [raising-images.md](raising-images.md).
In short:

[rtti-strip.md](rtti-strip.md#phase-3-the-rewriter-and-compact-mode)
describes the image rewriter. It belongs to this model, with these
differences from objects:

- **Raising needs inference.**
  - **Certain:** the PDB's `/DEBUGTYPE:FIXUP` stream, which turbonop-link
    already emits, gives every relocation the linker applied, and makes
    raising an image almost as exact as raising an object.
  - **Fallbacks, each reference `Inferred`:** without that stream,
    raising uses base relocations, `.pdata`, the load config, exports,
    imports, TLS, and the debug directory, with RIP-relative and ADRP
    operands found by decoding.

  A pinned-bytes region can't move.
- **An editable PE model of our own,** built separately from
  turbonop-link's `Layout` and writer, as the object models are.
- **The PDB** is rewritten through the same CodeView regeneration as
  objects, or through OMAP first, as rtti-strip.md says.

## Plan

In order. Each step is a PR, merged after green CI.

| # | Piece | Agent time | What gates it |
|---|---|---|---|
| 8.0 | `turbonop-raise`: the module types; isa-code's data item with references; the COFF relocation maps (AMD64, ARM64, I386) with a test that every type's row round-trips through its ISA's `Field` | ½–1 day | step 7 (`Code` through isa-any) — **done**, see *As built* below |
| 8.1 | COFF: raise and lower; the object round trip over the corpus; link equivalence through turbonop-link | 1–2 days | jump tables and other data inside `.text`; odd objects (`/GL`, which stays opaque; `.drectve`; `.sxdata`) — **done**, see *As built* below |
| 8.2 | Functions and blocks: raise from the module's code; lower in any order, with fall-through jumps | 1 day | indirect jumps with unknown targets — **done**, see *As built* below |
| 8.3 | Unwind information: x64 and ARM64 `.xdata` decode to operations and encode back, with epilogues where blocks put them; the regenerated-metadata check | 1 day | ARM64 packed forms and epilogue scopes |
| 8.4 | EH tables (FH3, FH4, SEH scope tables) and CodeView (lines, inline sites, def-ranges, lexical blocks): raise and lower over moved blocks | 2–3 days | FH4's compressed maps; inline-site annotations |
| 8.5 | `turbonop-shuffle` within functions: the checks above, on x64 then ARM64 | 1 day | whatever 8.0–8.4 missed — **done**, see *As built, 8.5* below |
| 8.5b | Across functions: chained x64 unwind information, ARM64 fragments, `S_SEPCODE`, one block per COMDAT with `/ORDER` | 1–2 days | 8.5 |
| 8.6 | PE images: [raising-images.md](raising-images.md#plan) (8.6.0–8.6.7), on the FIXUP stream first | about 16 days, summed over its steps | 8.5 |
| 8.7 | ELF objects: raise and lower; relocation maps from LLVM's `.def` files; `.eh_frame` and DWARF per piece | 2 days | RELA and section-symbol subtleties |

### As built: 8.0, 8.1 and 8.2

- **8.0.** The module types are in [The module](#the-module) above.
  isa-code gained `Item::Data` (`Data`, `DataReference`, `DataField`,
  in `data.rs`), `Section::data_relocations`, `Code::lengths` (where
  relaxation starts), and `AnyEncode`/`VisitCode`/`visit`/`patch` in
  `any.rs` (code of any instruction set, generically). The relocation
  maps are `turbonop-raise`'s `relocation.rs`; `tests/it/relocation.rs`
  writes a value through every row and reads it back, both directions.
- **8.1.** `coff::raise` and `coff::lower`. Every reference is
  `Certain`; code is raised only where lowering it gives its bytes and
  relocations back (else that span, then the section, is data). Objects
  `/GL` made, and import objects, are `RaiseError::Opaque`. Results
  (`examples/roundtrip.rs`, every object and library member):

  | Corpus | Raised | Identical | Code sections as code | Instructions | Opaque |
  |---|---|---|---|---|---|
  | testdata | 506 | 506 | all | — | 564 import, 8 `/GL` |
  | MSVC 14.52 + UCRT, x64, x86, ARM64 (2.2 GB, 175,271 files) | 74,393 (AMD64 31,461; I386 12,971; ARM64EC 10,287; ARM64 9,258; machine 0 10,416) | 74,393 | 923,017 of 923,017 | 28.3 M | 100,878 import |
  | the workspace's Rust objects and rlibs | 1,957 | 1,957 | 57,574 of 57,574 | 6.35 M | 3 import |

  No raise errors and no lower errors. Of 111 MB of code, 136 KB stays
  plain bytes (padding, bytes that don't decode) and 445 KB data with
  references (jump tables, instructions that don't re-encode exactly);
  10,988 relocations keep a type the map wouldn't choose.
  Link equivalence: a four-file C++ program (`tools/turbonop-lib/loose`)
  built three ways (cl `/O2 /Gy`, cl `/Od`, clang-cl `/O2`), linked from
  its lowered objects and from its originals, with link.exe and with
  turbonop-link: the images are identical, and turbonop-link's PDBs too.
  (link.exe's PDBs differ from run to run even from the same objects.)
  Throughput, x64 MSVC + UCRT (607 MiB, 8 threads): raise 22 MB/s,
  lower 27 MB/s; x86's encoder and decoder (about 5 µs an instruction
  each) were most of it. With the encoder's replay (2026-12-10, see
  isa-encoding.md): raise 193–328 MB/s, raise and lower 172–267 MB/s. The `raise` fuzz target replays its seeds
  clean.
- **8.2.** `function::raise` and `FunctionModule::lower`, in
  `src/function/`. The types (`mod.rs`):
  - `FunctionModule`: the module, each code section's layout (`Piece`s:
    items outside any function, and functions, in order), the functions,
    and the *displaced references* (a symbol plus a nonzero addend that
    lands in code: held as a label plus an offset, and written back with
    the new layout's addend).
  - `Function`: its section, symbols, entry and end labels, items,
    blocks, pinned regions, `Unwind` (its `.pdata` entry, its unwind
    information, and the handler that information names, with the
    handler data reachable from it, all as `DataRange`s), and
    `DebugRecords` (its `S_*PROC32*` records, found through their SECREL
    relocations, and its line subsections). 8.3 and 8.4 plug in there.
  - `Block`: label, items, `Terminator`, successors (labels),
    fall-through (a label), pinned region, and the `DataItem`s it holds.

  **Functions** come from function symbols, COMDAT leaders and `.pdata`
  (x64's 12-byte entries; ARM64's 8-byte ones, with the length from the
  packed word or the `.xdata` header). A function symbol inside a
  `.pdata` range is an extra entry point (MSVC's ARM64EC catch funclets),
  so a block, not a function. Overlapping `.pdata` ranges, and a
  function boundary inside an instruction, fail the raise and say where.
  **Blocks** start at every symbol, branch target and jump-table target,
  and after jumps, returns, calls, unconditional traps and data.

  **Data in a function's range stays where the compiler put it**: in the
  block it follows (a jump table after its `jmp`, an ARM64 literal pool
  after its `ret`), moving with that block. When a section is laid out
  anew, each such item, with the labels just before it, gets an
  `Item::Align` of the largest power of two dividing its original offset
  (at most 16). Why: the block that owns the data is the one that reads
  it, the item keeps whatever alignment the compiler gave it, and
  nothing in the function has to be re-pointed; moving all data to the
  function's end would only add distance. Pinned regions keep their own
  distances: no alignment items there.

  **Pinned regions** keep blocks together in their order. In v1 a pin
  covers the whole function, for one of these reasons (`Pin`):
  `IndirectJump` (no jump-table targets can be tied to it, or the
  function holds bytes with no references: a table of distances only
  the code knows), `FallsIntoData`, `StartsWithData`,
  `BranchIntoInstruction`, `DelaySlot`, `NoJump` (the instruction set
  has no jump to add: MIPS, Wasm, MSIL), and `Distance`: the section's
  layout must stay as it is, because data holds a distance to it through
  a field relative to itself with an addend (clang's REL32 jump tables in
  `.rdata`), an instruction computes an address past the section or
  inside an instruction (bytes in code that decode as instructions), or
  an instruction reads another function's bytes with no references.

  **Lowering** takes, per function, a permutation of its blocks (entry
  first, pinned regions whole, checked) and adds the instruction set's
  canonical jump (`AnyEncode::jump`, from a template: x86, ARM64, A32,
  T32, RISC-V, LoongArch, PowerPC) wherever a fall-through, including
  after a conditional branch or a call, is no longer next. It never
  drops an original instruction. Relaxation widens branches (a test
  moves an x64 `je` out of short range: it becomes 6 bytes). The
  identity order gives byte-identical objects. `shuffle(function, seed)`
  gives a seeded permutation (SplitMix64, Fisher–Yates over pinned
  regions and single blocks, the entry's first).

  **Checks** (`tests/it/check.rs`, shared with `examples/roundtrip.rs
  --blocks --shuffle N`): the shuffled object is raised again, and every
  original instruction is found once, encoding to the same bytes and
  fixups at its new place with references mapped through the new
  layout; every fall-through edge is found, directly or through an added
  jump; every data reference (jump tables, `.pdata`, `.xdata`, `.debug$S`)
  still points at its target; and the new object round-trips. Results
  (three seeds):

  | Corpus | Modules to blocks | Identical in order | Functions | Blocks | Pinned | Shuffle-checked modules | Instructions checked | Jumps added | Failures |
  |---|---|---|---|---|---|---|---|---|---|
  | testdata | 506 of 506 | 506 | 3,660 | 22,694 | 56 (32 FallsIntoData, 24 IndirectJump) | 506 | 229,191 | 32,624 | 0 |
  | MSVC 14.52 + UCRT, every 16th member shuffled | 102,515 of 102,549 | 102,515 | 1,483,231 | 10,758,074 | 90,252 (69,735 IndirectJump, 13,400 FallsIntoData, 6,537 Distance, 580 StartsWithData) | 6,407 | 7,294,311 | 1,138,445 | 0 |

  The 34 modules not raised are `/clr` objects (`msvcmrt*.lib`, x64 and
  ARM64): their code sections hold MSIL, so symbols fall inside what
  decodes as machine instructions. Throughput, x64 MSVC + UCRT (607 MiB,
  8 threads, per thread-second times threads): raise to blocks (from the
  module) 11.3 MB/s, lower in order 552 MB/s, lower shuffled 11.7 MB/s.
  Raising decodes each instruction's references once more (x86's
  decoder again), and lowering a shuffled function assembles its
  section to relax the added jumps.

  Left for later: ARM64's short branches (`tbz`, `cbz`, `b.cond`) aren't
  relaxed, so a block moved out of their reach fails to lower; gaps
  between functions don't keep a function's alignment; a pin covers the
  whole function rather than the blocks it needs.

**As built, 8.3** (the encoders; the regenerated-metadata check comes
with 8.5):

- **Encoders**, in `turbonop-pe-image::exception`: x64 `UNWIND_INFO`
  versions 1 and 2 (`X64Unwind`: settable epilogue offsets, chained
  information, handlers) and ARM64 `.xdata` (`Arm64Unwind`: epilogue
  scopes or the E bit, the extension word, settable epilogue offsets,
  fragments), with packed ARM64 data re-expressed as `.xdata`. They own
  no relocations: `encode` returns the offsets of the handler, its data,
  and the chained function's entry.
- **Round trip**, decoded and encoded back byte for byte: testdata's
  545 files (4,699 x64, 155 ARM64 `.xdata`, 54 packed records), a test;
  and the installed MSVC 14.29–14.52 and UCRT x64 and ARM64 libraries,
  the `unwind_round_trip` example (875 files: 386,601 x64 records, 147
  of them version 2; 377,393 ARM64 `.xdata`; 523,497 packed), none
  unsupported or different.
- **Unwinder equivalence** through `turbonop-unwind`, at every
  instruction, with the blocks shuffled and the epilogues' new offsets
  encoded: every packed form (421,888 functions) and testdata's
  functions, tests; 4,000 synthetic x64 functions, a test; and the same
  libraries, the `unwind_encoding_equivalence` example (608,149 ARM64
  functions, 30.6 million instructions, 579,793 with epilogues moved;
  147 x64 version 2 functions), no differences. With the old offsets
  left in place, most moved functions unwind otherwise.
- **Left:** ARM32 `.xdata`; x64 version 3; and the shapes fragments
  take (8.5b decides how a function splits).

**As built, 8.4 (EH tables)** (the encoders and rebuilds; CodeView, and
raising the tables to label ranges, come with the rest of 8.4):

- **Values and encoders**, in `turbonop-pe-image::eh_tables`, x64 and
  ARM64:
  - FH3: `Fh3FuncInfo` (VC6 to VC8) and the records of the tables it
    names (unwind map, try blocks, catch handlers, IP-to-state map,
    exception specification);
  - FH4: `Fh4FuncInfo`, the unwind map (each entry's next state as a
    state, not a distance), try blocks, catch handlers and their
    continuations, IP-to-state maps (offsets, not deltas), and separated
    functions' segment maps. Integers are compressed in the fewest bytes,
    which is what MSVC writes: a decoded value encodes back to its bytes;
  - SEH: `ScopeTable`.

  Decoding is strict: what wouldn't encode back is refused. The encoders
  own no relocations: each returns its image-relative fields' offsets and
  what they refer to (`EhReference`). `Fh3Tables::read` and
  `Fh4Tables::read` follow a `FuncInfo` to every table through an
  `EhSource`: an image by RVA, or an object through its relocations.
- **Round trip**, byte for byte, through `.pdata`, unwind information,
  and the handler's data (an object's relocations, the handler named by
  its symbol; in an image, by which reading fits all its functions'
  data). In objects, every relocation inside a table is an `ADDR32NB` at
  a field the encoder lists. None unsupported or different:
  - testdata's 545 files: 72 FH3 `FuncInfo`s (240 tables), 129 FH4 (408),
    189 scope tables; a test;
  - the installed MSVC 14.29–14.52 (with ATL) and UCRT libraries, x64,
    ARM64, and ARM64EC (1,840 files, 239,092 objects): 89,637 FH3
    (260,165 tables), 42,180 FH4 (121,994), 4,212 scope tables; the
    `eh_round_trip` example;
  - System32's x64 images (6,483): 178,324 FH3 (577,369 tables), 1,200,099
    FH4 (3,906,287; 7,198 separated), 88,676 scope tables; the same
    example.
- **Rebuilds:** `ip_to_state_transitions` builds an FH3 or FH4
  IP-to-state map from code ranges and their states, merging adjacent
  ranges in one state; `ScopeTable::from_pieces` gives each contiguous
  piece of each scope an entry, keeping the scopes' order. Checked:
  - with synthetic functions shuffled (entry block first, jumps added
    where a block no longer falls through), the rebuilt maps, encoded and
    decoded, give every instruction's new address the state the original
    gives its old one, and the rebuilt scope tables the same scopes in the
    same order; a test, 4,000 functions;
  - with System32's maps and scope tables cut at every transition (and
    elsewhere) and shuffled: 1,338,460 maps and 88,555 scope tables, every
    byte (5.25 billion) the same; the example. Rebuilt in place, 1,339,869
    of 1,369,586 maps come back as they were; the other 29,717 repeat a
    state, a transition MSVC writes that changes nothing, and come back
    without it.
- **Left:**
  - x86's tables (FH3's 32-bit layout, `_except_handler3`/`4` scope
    tables): code, not `.pdata`, reaches them;
  - (settled in 8.5: a local unwind to a target in another piece of an
    enclosing `__finally`'s scope does not run that `__finally` early;
    see *As built, 8.5*);
  - in images, handlers are found by which reading fits their functions'
    data; with a PDB they would be named.

### As built, 8.4 (CodeView)

`turbonop_codeview::rebuild` rebuilds a function's CodeView over its
moved code. It knows nothing of the raise crate.

**The map.** A `CodeMap` holds pieces, each `(old_start, new_start,
len)`:

- the pieces tile the old code, and the first stays at 0;
- bytes the pieces don't cover in the new code are inserted (jumps).

**Entry points:**

- `rebuild_lines`: a function's `DEBUG_S_LINES`;
- `rebuild_function`: its records, from procedure to `S_END`;
- `rebuild_symbols`: functions in a buffer of records, such as a PDB
  module's;
- `rebuild_debug_s`: a COFF object's whole `.debug$S`.

**Relocations.**

- `rebuild_debug_s` and `rebuild_symbols` report a `FieldMove` for every
  relocated field (SECREL and SECTION, frame data's ADDR32NB, TOKEN).
  The caller moves the relocations; nothing here edits them.
- A def-range split into several records carries the same fields in
  each.
- A PDB module's record links (parent, end, next) are remapped.

**Which addresses move.** The caller says which address fields are in
the function's code:

- in an object, those relocated against the function's own symbol;
- in a PDB, those in its section and inside it.

Other addresses (static locals, other functions) are left alone.

**Inserted bytes.**

- **Lines, inline frames and lexical blocks:** an inserted byte takes
  the attributes of the byte before it, and no line entry starts there.
  MSVC treats the jumps its own layout adds this way. A debugger stepping
  off a piece stays on its line until the jump lands.
- **Variable locations:** an inserted byte takes those of the byte the
  jump goes to, the old code after the piece. The jump changes no
  register or stack slot, so a variable live there is live across the
  jump.

**Line tables.**

- Entries at one offset form a group, which a debugger reads in order.
  MSVC puts the opening line and the first statement at a function's
  first byte.
- Each group is written where its first byte went. Where a piece starts
  in the middle of a run, the group's last entry is written again
  there.
- Runs are joined only where they were adjacent in the old code. This
  makes the identity exact.
- Code before the first entry has no line. Zig emits such functions.
  Where a piece of that code now follows other code, an entry with the
  hidden line 0xFEEFEE starts it, in the first entry's file. That is the
  only way a line table can say a byte has no line.

**Inline sites.**

- Annotations are re-encoded in the style they were written in:
  - MSVC's: deltas from the previous entry's start, and
    `ChangeCodeLengthAndCodeOffset` before a gap;
  - LLVM's: `ChangeCodeLength` after a range.

  The style is LLVM's if any `ChangeCodeLength` appears.
- `annotations::entries` and `annotations::encode` round-trip what MSVC
  and clang write.
- Changing back to the inlinee's own file needs its file. That comes
  from the section's `DEBUG_S_INLINEELINES`, or from the caller, because
  clang writes all of them in an object's first `.debug$S`.
- LLVM's zero-length entries are kept by the identity. In moved code
  they cover nothing, so they are dropped.

**Def-ranges.**

- Def-ranges are rebuilt with gaps.
- They are split as LLVM splits them: a record reaches at most
  `MAX_DEF_RANGE` (0xF000) and holds as many gaps as fit in a record.

**Lexical blocks.**

- An `S_BLOCK32` or `S_WITH32` whose code is no longer contiguous widens
  to cover its pieces.
- Each widening is reported (`Widening`). Code of other blocks inside
  the hull then also appears in the widened block.

**Procedures.**

- The length becomes the new code's.
- The debug start and end are mapped as points: the old end maps to the
  new end.

**Other records.** Every other record with an address in the function's
code, found by `symbol_refs::fields`, has it mapped as a point. This
covers labels, call sites, heap allocation sites and annotations.
`S_FRAMEREG`, which MSVC writes in ARM64 funclets, holds a register and
no address, so it is kept. `rebuild` knows this itself: teaching
`symbol_refs` the kind would change what the linker does with it.

**What isn't moved.** A function with any of these records is an error
(`Unsupported`), and the caller keeps its code in place. The identity
map always succeeds.

- `S_SEPCODE`: separated code, for 8.5b;
- thunks, trampolines, procedures and COFF groups inside a function;
- HLSL and DPC def-ranges;
- kinds whose fields `symbol_refs` doesn't know. In testdata's PDBs that
  is 1 function, with `S_DEFRANGE_CONSTVAL_ON_ENTRY`;
- annotations of columns, line ends, range kinds, or a code offset base.
  None of the runs below met one.

x86 `DEBUG_S_FRAMEDATA` is copied, not rebuilt, and only its field
moves are reported. Its prologue sizes stay right, because the prologue
doesn't move. Its code length (`cbBlock`) goes stale when inserted bytes
make the function longer: that is left for x86 lowering.

**Checks.** The `rebuild` example takes directories of objects,
libraries and PDBs. Its test runs the same checks over testdata. For
every function:

- the identity gives back the exact bytes, as one piece and as many;
- each inline site re-encodes to its bytes;
- random permutations, with inserted bytes, are decoded the way a
  debugger reads them. Per byte, they must give the same line and
  column, line groups, inline call stack and variable locations. The
  lexical blocks must be the same, plus blocks that widened.

Whole sections are also rebuilt by identity maps (the same bytes) and by
random maps (every relocation's field is in `field_moves`). The fuzz
target `codeview-rebuild` rebuilds each `.debug$S` of mutated objects.

| Run | Functions | Identity exact | Permutations | Blocks widened | Failures |
|---|---|---|---|---|---|
| testdata objects (90) | 901 | 901 | 2,697 | 720 | 0 |
| testdata PDBs (63, 2,345 modules) | 6,462 | 6,462 | 6,456 | 309 | 0 |
| MSVC 14.52 x64 and UCRT 10.0.26100 libraries (18,603 objects) | 229,765 | 229,765 | 459,486 | 50,521 | 0 |

In the MSVC and UCRT run, every one of the 529,114 inline sites
re-encodes to MSVC's bytes. In testdata, all 34 LLVM and 57 MSVC sites
in objects re-encode exactly, as do 6,513 LLVM and 1,704 MSVC sites in
PDBs. No def-range needed splitting in any of these; unit tests cover
the splits.

### As built, 8.5

`FunctionModule::lower_with_metadata(orders)` lowers as `lower` does and
then regenerates the metadata of every moved function. A function whose
metadata can't be regenerated goes back to its old order, with a
`KeepReason` in `Lowered::kept`; lowering repeats until nothing more
fails. `Lowered` also gives each function's `CodeMap` and the lexical
blocks CodeView widened.

**Lowering for metadata.** Code is assembled with `Code::keep_lengths`:
an instruction is never shorter than it was (a long branch that could
relax is padded instead), so every old instruction is one piece of the
map. `FunctionModule::placements()` says which blocks must stay together
and which must stay last, and `shuffle_placed` honours it:

- the prolog stays whole and first; each epilog stays whole, and on x64
  so does a block that falls into an epilog instruction (an x64 epilog is
  recognized by its code, and a jump added after `add rsp`/`pop` would
  split it);
- on x64, a block that runs off the end of the function stays last, and
  a jump added out of the function would read as an epilog: that is a
  `LeavesFunction` keep.

**Metadata, per moved function.**

- `.pdata`: its begin and end must still bound the function.
- x64 `.xdata`: the prolog must not have moved. Version 2's epilog starts
  are rewritten from the map; a version 2 record keeps its size (spare
  epilog slots are zero-distance entries). Chained information is kept in
  order (8.5b).
- ARM64 `.xdata`: epilog scopes are rewritten, and the epilogs' starts
  must still fit. Packed `.pdata` stays packed while the epilog is still
  at the end; otherwise it becomes an `.xdata` record, appended to the
  function's `.xdata` section (a new associative one if it has none).
- A record that changes length is appended to its section and its
  `.pdata` reference repointed; one shared by several functions is never
  rewritten in place.
- SEH scope tables (`__C_specific_handler` and its GS and noexcept
  forms): each scope becomes one entry per piece of it, in the order a
  nested scope's entries come before its parent's.
- FH3 (`__CxxFrameHandler3`, `__GSHandlerCheck_EH`): the IP-to-state map,
  which a parent shares with its funclets, is rebuilt for all of them,
  appended, and its count updated.
- FH4: the compressed IP-to-state map is rebuilt and appended; catch
  continuations given as offsets are mapped (as addresses, the function
  is kept).
- `.debug$S`: `rebuild_debug_s` with the moved functions' maps. A
  procedure shorter than its function (padding after it) gets the map of
  its own bytes. A procedure may cover several functions: LLVM writes a
  parent and its funclets (catch and cleanup pads, every Rust function
  with a landing pad) as one procedure, and MSVC's ARM64 shrink-wrapped
  fragments (and its `/Od` jump tables in `.text`) put code that is in no
  function inside one. Such a procedure is rebuilt when any of its
  functions moved, with their maps joined. The padding between them is
  mapped to the new padding, if it has room. Bytes after the last one
  must be the same bytes right after its new end. `Lowered::procedures`
  gives the joined maps. The section's relocations move with
  `field_moves`, and their addends are read back from the rebuilt bytes.

**turbonop-shuffle** (`apps/turbonop-shuffle`) raises each object (and,
with `--libraries`, each library member; libraries are written back as
libraries), shuffles each function's blocks by a per-function seed, and
lowers it with its metadata, across every core. Seed 0 (`--identity`)
gives the same bytes. `link` runs link.exe or turbonop-link with its own
command line, its inputs replaced by shuffled copies. `--moves` writes
where each moved function's code went. `check` takes the original image,
the shuffled one and the moves. From every moved instruction it unwinds
both images (turbonop-unwind) and compares the callers' registers, and
it compares each instruction's line and inline frames from the PDBs.

**Checks.** `tools/shuffle/run.py` builds `eh.cpp` and `seh.c` with cl
(`/O2 /Zi` and `/Od /Z7`, `eh.cpp` with FH4 and with `/d2FH4-`) for x64
and ARM64, and with clang-cl for x64. With `--rust` it also builds
`panic.rs` with rustc at `-Copt-level=2` and 0, with every std rlib
shuffled. Each build is linked by link.exe and by turbonop-link. Then
seed 0 and seeds 1, 2 and 3 are linked through `turbonop-shuffle link`.
x64 programs are run and their output compared; ARM64 is checked
statically.

| Programs | Links | Seed 0 identical | Same output | Functions checked | Instructions: same unwind, same lines | Differences |
|---|---|---|---|---|---|---|
| x64, C and C++ (10 builds) | 60 | 20 of 20 | 60 of 60 | 1,670 | 53,834 | 0 |
| ARM64, C and C++ (6 builds) | 36 | 12 of 12 | not run | 980 | 34,070 | 0 |
| x64, Rust with std (2 builds) | 12 | 4 of 4 | 12 of 12 | 3,752 | 293,372 | 0 |

The checks count only moved functions that are still in the image
(`/OPT:REF` drops many), and only those with a procedure: about 180
moved functions per Rust link, in compiler_builtins and rustc_demangle
(built without CodeView), are run but not checked. Rust is linked with `/OPT:NOICF`. With ICF, a
shuffle changes which functions are identical, so the image keeps
different copies: same code, but other lines.

The `turbonop-raise` test `metadata` lowers testdata's objects with
seeds 1–3 and raises the result again. It moves 4,404 functions; seed 0
gives the same bytes.

**The SEH `goto`.** `seh.c`'s `goto_out` leaves a nested `__try` for a
label in its enclosing `__try`/`__finally`. cl compiles that to
`_local_unwind(frame, label)`. In the seed 1 x64 `/O2` image, the outer
scope is split into 9 entries. The call returns into the piece
`0x12A1–0x12BA`, and the label is at `0x123C`, in the piece
`0x1212–0x1251`. The outer `__finally` still runs once, after the label
(the log reads `([]o)`, as the original's does), so a target in another
entry of the same scope (same handler and target) counts as inside it.
Splitting scopes needs nothing more.

**Kept in order**, with the reason (`-v`):

- chained x64 unwind information (8.5b): MSVC's `/O2` functions in
  parts, 1 to 11 per x64 cl `/O2` build, and 4 in testdata;
- in ARM64EC FH3 objects, a table that names code outside its function
  (4 in testdata).

Nothing else is kept in these runs. Before procedures were joined, the
most common reason was a procedure longer than its function, 314 per
Rust link. Funclets also moved while their parent was kept, so their
lines went stale unchecked.

**Left.** 8.5b (functions in parts, chained unwind information,
`S_SEPCODE`, ARM64 fragments); x86; FH4 continuations given as
addresses; running ARM64 programs.

## Decided (2026-12-10)

- **Names:** `crates/analysis/raise` (`turbonop-raise`); the model is the
  *module*; *raise*, and *lower* for every layer downward (no new verb).
- **turbonop-link** is untouched and must not get a nanosecond slower.
  These models are our own, built separately. turbonop-link may use them
  later only if they cost it nothing.
- **The v1 bar:** a byte-identical object round trip, and byte-identical
  links of the lowered objects.
- **Debug information is preserved, and `.pdata`/`.xdata` are correct**
  for any layout. EH tables and CodeView are regenerated, not cut back.
- **The test program** is a basic-block shuffler: within each function
  first (objects before images), across functions later.
- **Layers:** raising and lowering go one layer at a time (bytes, format
  model, module, functions of blocks, later the semantics IR), each
  boundary a round trip tested on its own.
