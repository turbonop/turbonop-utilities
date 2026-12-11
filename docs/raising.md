# Raising: from objects and images to a program model, and back

A design and plan for step 8 of [isa-encoding.md](isa-encoding.md#plan):
raising a binary's sections into a model where every address is a
[`Reference`](isa-encoding.md#references), transforming that model, and
writing it back. COFF objects come first, then ELF objects, then PE
images.

Read [isa-encoding.md](isa-encoding.md) first. This builds on its
machine instructions, references, `Code`, `disassemble`, and `assemble`,
and on [isa.md](isa.md)'s rules.

## What we want

1. **Exact round trip.** Raising an object and writing it back, with
   nothing changed, gives the same bytes. Nothing is dropped or
   re-derived unless the original is reproduced.
2. **Addresses become references.** Every address and offset the
   format's relocations or symbols describe becomes a typed
   `Reference`, in code and in data. Every branch inside a section
   becomes a reference to a `Label`. After raising, nothing in the model
   depends on where anything is placed.
3. **What isn't understood stays bytes, pinned.** A region that doesn't
   decode, or doesn't re-encode exactly, is kept as bytes. Moving those
   bytes is refused when they hold an address we couldn't account for.
   Raising never guesses silently: every inferred reference says
   `Certainty::Inferred`.
4. **Edits are local.** Inserting, removing, or replacing an
   instruction, or a whole function, changes only the layout. Labels,
   symbols, and references follow the edit.
5. **One model for every format.** COFF, ELF, and later PE share the
   model. What one format has that the model doesn't interpret is kept
   verbatim, so it still round-trips.

## Terms

[isa.md](isa.md#goals) reserves *lift* and *lower* for the semantics IR,
so this layer uses these words:

| Term | Meaning |
|---|---|
| raise | a binary's sections, symbols, and relocations → a module, with its addresses as references |
| module | the program model: sections of code and data, symbols, imports, groups, all named by typed handles |
| emit | a module → the format's bytes: assemble its code, lay out its sections, and turn unresolved references into relocations |
| relocation map | per format and machine: a relocation type ↔ an ISA `Field` (in code) or a data width (in data), plus a `Relation` and a `Part` |

*Emit* is proposed; isa-encoding.md's goal statement says "lower", and
the user's own words were "re-lower and re-assemble". (Decision 1.)

## Where things live

| What | Where |
|---|---|
| the module, raising, emitting | new crate, proposed `crates/analysis/raise` (`turbonop-raise`); the plan's `crates/analysis/program` is taken by `turbonop-program`, the program loader (Decision 1) |
| the editable COFF object | `turbonop-coff-object` (exists: round-trips byte for byte, renumbers references on edits) |
| the editable ELF object | `turbonop-elf-object` (exists: REL, RELA, CREL; written back unchanged, or laid out afresh) |
| code: disassemble and assemble | `turbonop-isa-code`, through `turbonop-isa-any` (step 7) |
| relocation maps | `turbonop-raise`, as checked-in tables; the format crates don't depend on the ISA crates, and the ISA crates don't depend on the format crates |
| the PE image model (later) | not built yet: `turbonop-pe-image` only reads, and turbonop-link writes images through its own `Layout`; see [PE images](#pe-images-later) |

`turbonop-raise` depends on the format models and on `turbonop-isa-code`.
Nothing in the ISA or format layers depends on it.

## The module

```rust
pub struct Module {
    pub machine: Machine,            // with the ISA mode (x64, A32/T32, ...)
    pub sections: Vec<Section>,      // indexed by SectionId
    pub symbols: Vec<Symbol>,        // indexed by SymbolId
    pub imports: Vec<Import>,        // indexed by ImportId (images; objects have none)
    pub groups: Vec<Group>,          // COMDATs and ELF groups: members and selection
    pub labels: u32,                 // the next Label: unique across the module
    pub format: FormatData,          // what the module doesn't interpret, kept for the round trip
}

pub struct Section {
    pub name: Name,
    pub kind: SectionKind,           // Code, Data, ReadOnly, Uninitialized, Debug, Unwind, Other
    pub alignment: u32,
    pub flags: u64,                  // the format's characteristics or flags, verbatim
    pub contents: Contents,
}

pub enum Contents {
    Code(AnyCode),                   // isa-code's Code, behind isa-any's dispatch
    Data(Data),
    Uninitialized(u64),
}

/// Bytes with references in them: a pointer table, a jump table,
/// `.pdata`, CodeView records.
pub struct Data {
    pub bytes: Vec<u8>,
    pub references: Vec<DataReference>,  // sorted by offset; fields don't overlap
    pub labels: Vec<(Label, u32)>,       // offsets other things refer to
}

pub struct DataReference {
    pub offset: u32,
    pub width: u8,                   // 1, 2, 4, 8
    pub reference: Reference,        // Relation: Address, ImageRelative, SectionRelative, SectionIndex, Difference, ...
}

pub struct Symbol {
    pub name: Name,
    pub binding: Binding,            // Local, Global, Weak { default }
    pub definition: Definition,      // Label(SectionId, Label), Undefined, Common { size, alignment }, Absolute(u64)
    pub format: SymbolFormat,        // storage class, aux records, ELF type and visibility: verbatim
}
```

- **Symbols point at labels, not offsets.** A symbol defined in code is
  bound to a `Label` there, so it moves with the code. The same goes for
  symbols in data, and for any data offset that a reference targets.
- **Handles are isa/core's.** `SectionId`, `SymbolId`, `ImportId`,
  `DataId`, and `Label` index the module. A `Reference` to
  `Referent::Symbol(id)` with addend 8 means `symbol + 8`, wherever the
  symbol ends up.
- **Code and data in one section.** isa-code's `Item::Bytes` today holds
  data without references, but a code section can contain data that does
  (MSVC x64 places switch tables in `.text`). isa-code gets a data item
  that carries references, so one `Code` can hold both. (Plan step 8.0.)
- **`FormatData`** holds what the module doesn't interpret: COFF's
  header fields, the string table order, the `@feat.00` and `@comp.id`
  symbols as they were, aux records, and ELF section headers it doesn't
  model. Emitting starts from it.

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
   left to emit.
5. **Data sections**, `.pdata`, `.xdata`, `.debug$S`, and `.debug$T`
   become `Data` with their relocations as references. Their contents are
   not interpreted in v1. See [Debug and unwind
   information](#debug-and-unwind-information).
6. **Groups:** the COMDAT sections, their selection, and their
   associations become `Group`s naming `SectionId`s.

**The relocation map** is a checked-in table per machine: AMD64, ARM64,
I386, and later ARMNT. Each row is `(relocation type, code field or data
width, Relation, Part)`, read in both directions: raising looks up a
type, emitting a fixup. A type with no row fails the raise and names the
type. It is never guessed.

## Emitting a COFF object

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
like any other, and emit uses it when the original object did.

Encoding choices make the round trip exact. Each machine instruction
records how its bytes differ from the canonical encoding. `assemble`'s
relaxation starts from the shortest lengths, but those choices hold, so
an unchanged instruction's bytes come back the same.

## Debug and unwind information

In v1, unchanged sections round-trip and edited functions are flagged:

- **`.pdata` and `.xdata`.** `.pdata`'s entries are image-relative
  references to a function's start and end and to its unwind
  information. Raising makes the end a label at that offset, so it moves
  when the function grows. `.xdata` is data. Its prologue offsets and
  codes are correct only while the prologue is unchanged, so an edit
  inside a prologue is refused (v1). A later step regenerates unwind
  information from the prologue, through an unwind encoder that doesn't
  exist yet.
- **`.debug$S`.** Its records refer to code through `SECREL` and
  `SECTION` relocations, which become references, but some of their
  fields are lengths or offsets with no relocation: a procedure's length,
  line tables' code offsets, and the offsets of inline sites and
  variable ranges. While a function is unchanged, all of them stay right.
  For an edited function, v1 rewrites the procedure length and the line
  table's offsets from the labels, and drops what it can't: inline-site
  annotations and def-ranges are cut back to the procedure, and the
  module notes it. `turbonop-codeview` already reads and writes these
  records, and knows where their index and offset fields are.
- **`.debug$T`** has no code references. It round-trips as data.

## Checks

- **Object round trip:** raise, then emit with nothing changed, must give
  the same bytes, across every object we have:
  - the testdata COFF objects;
  - the members of the MSVC and UCRT static libraries (`libcmt.lib`,
    `libucrt.lib`, `libvcruntime.lib`, ...);
  - the workspace's own Rust crates built for the MSVC target;
  - clang-cl and LLVM objects.

  It runs in parallel over members, across every core.
- **Link equivalence:** link the emitted objects with turbonop-link, and
  the image and PDB must be byte-identical to linking the originals.
  turbonop-link's own byte-identity with link.exe makes this cheap, and
  stronger than the object round trip alone: it checks that nothing
  changed meaning.
- **Edits:** for a sample of functions, insert a `nop` at the entry and
  in the middle, then link, and compare with the original:
  - everything outside the edited function is the same;
  - the function decodes to the same instructions with the `nop` added;
  - `.pdata` covers the function's new length;
  - the PDB's procedure length and lines agree.
- **Fuzz:** a `raise` target in apps/fuzz runs on bytes as an object.
  Raising must not panic, and when it succeeds, emitting gives back the
  same bytes.
- **Throughput:** raising and emitting are measured per MB of objects,
  with every core busy.

## ELF objects

ELF objects come second, through the same module. They differ from COFF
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

`.eh_frame` and DWARF are kept as data in v1, with the same rule as
CodeView: an edited function updates its FDE's range and its DWARF line
and range entries from labels where those are direct. `turbonop-fold`
already rewrites DWARF line programs and `.eh_frame`; the parts it needs
move into a reusable crate when this step comes.

## PE images (later)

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
- **An editable PE model doesn't exist.** turbonop-link writes images
  through its own `Layout`, and `turbonop-pe-image` only reads. Emitting
  an image means either a PE model, or feeding the module to
  turbonop-link's layout and writer as if it were objects. The second is
  attractive, because the module after raising is close to a set of
  objects. (Decision 2.)
- **The PDB** goes through OMAP first, as rtti-strip.md says.

This gets its own section of this doc, or its own doc, when objects are
done.

## Plan

In order. Each step is a PR, merged after green CI.

| # | Piece | Agent time | What gates it |
|---|---|---|---|
| 8.0 | `turbonop-raise`: the module types; isa-code's data item with references; the COFF relocation maps (AMD64, ARM64, I386) with a test that every type's row round-trips through its ISA's `Field` | ½–1 day | step 7 (`Code` through isa-any) |
| 8.1 | COFF: raise and emit; the object round trip over the corpus | 1–2 days | jump tables and other data inside `.text`; odd objects (`/GL`, which stays opaque; `.drectve`; `.sxdata`) |
| 8.2 | COFF: link equivalence through turbonop-link | ½ day | 8.1 |
| 8.3 | Edits: insert, remove, and replace instructions and functions; `.pdata` ends and CodeView lengths and lines from labels; the edit checks | 1–2 days | the CodeView fields with no relocation |
| 8.4 | ELF objects: raise and emit; relocation maps for x86-64, AArch64, RISC-V, and the rest from LLVM's `.def` files | 1–2 days | RELA and section-symbol subtleties; `.eh_frame` |
| 8.5 | PE images: its own design, on the FIXUP stream first | — | Decision 2 |

## Decisions

1. **Names.** I propose `crates/analysis/raise` (`turbonop-raise`) for
   the crate, *module* for the model, and *raise* and *emit* for the two
   directions, keeping *lower* for the semantics IR as isa.md does. The
   alternative is to rename `turbonop-program` and put this at
   `crates/analysis/program`, as isa-encoding.md planned.
2. **The linker.** turbonop-link keeps its own fast, zero-copy input
   model (`linker/src/object.rs`), and does not read modules. For
   images (8.5), the choice is a PE model of our own, or emitting
   through turbonop-link's layout and writer.
3. **The bar for v1** is a byte-identical object round trip, plus
   byte-identical links of the emitted objects. Edits are judged by link
   equivalence outside the edited function.
4. **Debug information on edits (v1):** rewrite what labels determine,
   which is procedure lengths, line offsets, and `.pdata` ends. Cut
   inline sites and variable ranges back, and say so. Prologue edits
   are refused until there is an unwind encoder.
