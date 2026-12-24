# Encoding: from machine instructions back to bytes

A design and plan for assemblers in `crates/isa`: every instruction set
that decodes can also encode, through one interface, with x86 (16-, 32-
and 64-bit) and ARM64 first. Text is out of scope: we assemble typed
values, not source. A parser can come later, on top.

The goal it serves: disassemble and raise binaries, transform them, then
lower and reassemble them. Everything here is judged by that.

Read [isa.md](isa.md) first: everything here extends its traits and keeps
its rules (no strings at run time, no allocation per instruction, tables
checked in, no panics, an oracle for everything).

## What we want

1. **Decode, edit, encode.** Bytes decode to an instruction; an
   instruction gives an *machine instruction*: a value with its opcode and typed
   operands, which a caller can change; a machine instruction encodes back to
   bytes.
2. **No addresses, references.** An operand that names something (a
   branch's target, a RIP-relative datum, an import's slot, an absolute
   address a relocation covers, a WebAssembly function index, an MSIL
   token) holds a [`Reference`](#references) to it: what it refers to,
   strongly typed, and which value of it. Code and data use the same
   type, so a jump table's entries and the code that indexes it agree.
3. **Exact round trip.** For every byte sequence that decodes, encoding
   its machine instruction at the same place, with the same references resolved
   as they were, gives the same bytes: redundant prefixes, padded
   LEB128s, non-preferred forms and should-be bits included. Tested
   exhaustively where the space allows.
4. **Canonical encoding.** A machine instruction built by hand encodes the way
   llvm-mc encodes it, to start with: the shortest form, LLVM's choice
   among equals. A starting point, not a rule: where we find a better
   encoding for an instruction, we take it (and record why).
5. **Labels.** Code is assembled with labels: forward references,
   relaxation, references between instructions (RISC-V's `%pcrel_lo`).
6. **One interface.** The same trait, the same verbs, the same error and
   reference types for every instruction set; generic tools are written
   once.

## Terms

*Lift* is the semantics layer's ([isa.md](isa.md#goals)): instructions
as IR expressions. *Raise* and *lower* go between layers, in both
directions ([raising.md](raising.md#terms)). Within this layer, the
words are:

| Term | Meaning |
|---|---|
| decode | bytes → encoded instruction |
| encoded instruction | a small `Copy` value holding its bytes (`EncodedInstruction`, `Isa::EncodedInstruction`) |
| machine instruction | an instruction set's own typed value: opcode, operands, encoding choices; no bytes, no address (LLVM's `MCInst`) |
| `machine_instruction` | encoded instruction → machine instruction, its numbers made references by a symbolizer |
| encode | machine instruction → encoded instruction (its bytes) and fixups, at a place, references resolved by a resolver |
| code | a run of machine instructions, labels bound between them, and data: what is disassembled and assembled |
| disassemble | bytes of a section or function → code |
| assemble | code → a section's bytes, its labels' offsets, and relocations |
| reference | what an operand names (a referent) and which value of it |

`BinaryOperation` (in `value.rs`) became `BinaryOperator`, and the
TableGen engine's `Operation` `ValueSpec`, so that nothing else is an
operation.

## Where things live

| What | Where | Peer on the decoding side |
|---|---|---|
| `Encode`, `EncodeError`, `Reference`, `Referent`, handles, `Label` | `crates/isa/core` (`turbonop-isa`) | `Isa`, `DecodeError` |
| each instruction set's encoder (`encode.rs`) and `MachineInstruction` | its crate, `crates/isa/<isa>` | its `decode.rs` |
| dispatch over every instruction set, both directions (`AnyIsa`, `AnyField`) | `crates/isa/any` | (the same crate) |
| code, `disassemble` and `assemble` (labels, relaxation, padding, relocations out), `relocate`, `AnyCode`; sweeps (`sweep`, `decode`, `InstructionFlow`) | `crates/isa/code` (`turbonop-isa-code`) | (the same crate) |
| control-flow graphs and blocks | `crates/analysis/flow` (`turbonop-flow`; was `crates/analysis/code`) | |
| raising: a format's relocations and symbols to references; the program model | analysis layer (its own design doc, to come) | `crates/analysis/program` |

Every layer has both directions in one place:

- **One instruction**: an instruction set's crate decodes and encodes.
- **Any instruction set**: `turbonop-isa-any` is dispatch, not a
  direction: it picks the instruction set once per buffer, for decoding
  and encoding alike (`Capabilities` gains `Encode`).
- **Many instructions**: `turbonop-isa-code` disassembles bytes into
  code and assembles code into bytes; the two share the code type, and
  `assemble(disassemble(section))` giving the section back is its test.
  The linear and recursive sweeps move here from `crates/analysis/flow`
  (with its own per-architecture special cases replaced by
  `turbonop-isa-any`); what stays there is control flow (blocks, graphs),
  so it is renamed for it.

Code needs no container format, only the traits and references, so it is
in the ISA layer. Raising needs the formats, so it isn't.

## Encoded and machine instructions: why two types

They are the two sides of encoding, and they differ in what they can
hold, where they are, and what they cost:

| | encoded instruction | machine instruction |
|---|---|---|
| is | encoded: its bytes | meaning: opcode, operands, choices |
| an address operand | a number (bytes hold nothing else) | a reference (resolved or not) |
| place | depends on it (a branch's bytes mean its target only at an address) | has none: the same machine instruction encodes anywhere |
| validity | always (it decoded) | checked when encoded (an edit may make it invalid) |
| cost | a few bytes, `Copy`; operands read lazily | larger (references), built only when asked |
| for | sweeps, flow, cross-references, fingerprints, listings: billions of instructions | raising, transforming, lowering |

One type would have to be both: either every decode builds the owned,
symbolic form (a symbolizer per instruction, for a sweep that wants a
length and a flow), or operands are numbers and nothing unresolved can
be built. Decoding gives an `EncodedInstruction`, and so does encoding; an
`MachineInstruction` is made from one (`Encode::machine_instruction`) and encodes to one
(`Encode::encode`).

### The same `EncodedInstruction` everywhere

Today each family's `EncodedInstruction` is a different shape: ARM64's is its
word and encoding (6 bytes); x86's holds its decoded operands, prefixes
and decorations; the TableGen family's a target pointer, its word, and
eight decoded operands; WebAssembly's a `&'static Op` and its immediate;
32-bit ARM's a `&'static Encoding`. x86's was built so for speed: its
length needs the whole parse, so the parse's results were kept.

Every `EncodedInstruction` becomes the same shape: its bytes, its opcode (or
the table entry it decoded as), and what the parse found that reading
its operands would otherwise repeat, packed in a few bytes (x86: where
its prefixes end, its opcode map, its ModRM, SIB, displacement and
immediate offsets, its operand and address sizes); `Copy`, a `size_of`
assertion, operands read lazily. The rich, owned form is the
`MachineInstruction`, everywhere. Each family moves when its encoder is built,
with sweep and query throughput measured before and after: no
regression.

## References

```rust
/// Handles into tables the program model owns: one type per kind, so a
/// label can't be passed where a section is expected.
pub struct Label(u32);     // a point in code: an instruction, a block, an entry
pub struct DataId(u32);    // a data object raised from a section
pub struct SectionId(u32);
pub struct SymbolId(u32);  // defined elsewhere: external, or the linker's (__ImageBase, _gp, .TOC.)
pub struct ImportId(u32);  // an imported function or datum (its slot, GOT entry, stub)

/// What a reference refers to.
#[non_exhaustive]
pub enum Referent {
    Label(Label),
    Data(DataId),
    Section(SectionId),
    Symbol(SymbolId),
    Import(ImportId),
    // Index spaces (WebAssembly, MSIL), each typed:
    Function(FunctionIndex),
    Type(TypeIndex),
    Global(GlobalIndex),
    Table(TableIndex),
    Memory(MemoryIndex),
    Tag(TagIndex),
    Token(MetadataToken),
}

/// A value an operand (or a datum) holds, symbolically.
pub struct Reference {
    pub referent: Referent,
    pub addend: i64,
    pub relation: Relation,
    pub part: Part,
    pub certainty: Certainty,
}

#[non_exhaustive]
pub enum Relation {
    Address,               // where it is: absolute, or PC-relative (the field says which)
    ImageRelative,         // its RVA (ADDR32NB)
    SectionRelative,       // its offset in its section (SECREL)
    SectionIndex,          // its section's number (SECTION)
    Difference(Referent),  // less another's address: jump tables, .eh_frame, SUBTRACTOR
    GotEntry,              // its GOT slot (GOTPCREL, GOT page and offset)
    GotRelative,           // its offset from the GOT (x86-32 GOTOFF)
    ProcedureLinkage,      // its PLT stub, or an import's thunk
    BaseRelative(Base),    // from a base a register holds: PowerPC's TOC, MIPS's $gp
    Tls(TlsAccess),        // local exec, initial exec, general and local dynamic, descriptors
    Size,                  // its size (SIZE32)
    Index,                 // its index in its space (WebAssembly, MSIL)
}

#[non_exhaustive]
pub enum Part {
    Whole,
    Page,                                 // ARM64 adrp, LoongArch pcalau12i
    PageOffset,                           // :lo12:
    High { shift: u8, adjusted: bool },   // %hi, @ha, @h, @higher, movt, movz's G1-G3
    Low { bits: u8 },                     // %lo, @l, movw, movk's G0
    PcRelativeLow(Label),                 // %pcrel_lo: of what the auipc at the label computed
}

pub enum Certainty {
    /// A relocation says so, or the field holds only addresses (PC-relative).
    Certain,
    /// Inferred (an immediate in an image without relocations that falls
    /// in a section): a transform may refuse to move what it might name.
    Inferred,
}
```

- An operand that holds a number is an `Immediate` or a `Reference`.
  Where the instruction set fixes the part (`adrp` is a page), the
  encoder checks the reference agrees; where the field could hold either
  (`addis` with `@ha` or `@h`, `lui` with `%hi`, `movw`/`movt`), the
  reference chooses.
- Handles are plain newtypes (no generic parameter, no lifetime brand),
  so machine instructions stay `Copy` and small; the program model checks in debug
  builds that a handle is its own.
- Today's `turbonop_isa::Reference` (`Address(u64)`, `Index`, `Token`)
  and `IndexSpace` fold into `Referent` in the PR that introduces it;
  formatters and their callers are updated with it, and a formatter's
  `Resolver` names referents.

## The interface

In `turbonop-isa` (`crates/isa/core/src/encode.rs`), next to `Isa`:

```rust
pub trait Encode: Isa {
    /// An instruction as a value: opcode, operands (references where they
    /// name something), encoding choices.
    type MachineInstruction: Clone + Eq + Hash + Debug + Send + Sync;

    /// Where in an instruction a reference's value goes, and how: the
    /// instruction set's own kinds, which format crates map to relocations.
    type Field: Copy + Eq + Hash + Debug + Send + Sync;

    /// An encoded instruction, at `place`, as a machine instruction.
    fn machine_instruction<S: Symbolizer + ?Sized>(
        &self, cx: &Self::Context, i: &Self::Instruction, place: u64, symbols: &S,
    ) -> Self::MachineInstruction;

    /// A machine instruction encoded at `place` (its bytes also written
    /// to `out`); what `resolver` can't resolve, and every absolute
    /// reference, goes to `fixups`.
    fn encode<R: Resolver + ?Sized, F: FnMut(Fixup<Self::Field>)>(
        &self, cx: &Self::Context, m: &Self::MachineInstruction, place: u64, resolver: &R,
        out: &mut [u8], fixups: F,
    ) -> Result<Self::Instruction, EncodeError>;

    /// A fixup's value written into its field, as `encode` would have.
    fn patch(&self, fixup: &Fixup<Self::Field>, place: u64, value: i64, bytes: &mut [u8])
        -> Result<(), EncodeError>;

    /// `out.len()` bytes that do nothing.
    fn padding(&self, cx: &Self::Context, out: &mut [u8]) -> Result<(), EncodeError>;

    /// The lengths a machine instruction may encode to: for relaxation.
    fn lengths(&self, cx: &Self::Context, m: &Self::MachineInstruction) -> Lengths;
}

/// What an encoded instruction's numbers name.
pub trait Symbolizer {
    /// The reference the number in a field (its first byte at `at`,
    /// holding `value`) is, if one: a relocation's, or inferred.
    fn number(&self, at: u64, value: i64) -> Option<Reference>;
    /// What an address an instruction computes from its own refers to.
    fn address(&self, address: u64) -> Reference;
}

/// References' values, where known.
pub trait Resolver {
    /// Its referent's value as its relation says, plus its addend.
    fn value(&self, reference: &Reference) -> Option<i64>;
}
```

`Numeric` is both, with addresses as numbers (the image at 0); with it,
every instruction round-trips. `Unresolved` resolves nothing. The
formatters' naming trait, which was `Resolver`, is now `Names` (with
`address` and `referent` methods), so that each term means one thing.

`place` is a number in whatever space the caller lays code out in (an
image's VAs, a section's offsets); only the resolver gives it meaning.

`EncodeError` mirrors `DecodeError`:

```rust
#[non_exhaustive]
pub enum EncodeError {
    /// `out` is shorter than the encoding: at least `needed` bytes.
    Truncated { needed: u32 },
    /// No encoding of this opcode takes these operands (kinds, widths,
    /// a register of the wrong class, a combination the set forbids, a
    /// reference whose part or relation the field can't hold).
    InvalidOperands,
    /// Operand `operand` doesn't fit its field.
    OutOfRange { operand: u8 },
    /// Operand `operand` isn't aligned as its field requires.
    Misaligned { operand: u8 },
    /// Encodable, but not in this configuration (mode, features).
    Unsupported,
}
```

`Encoded` is the instruction and the fixups: each the byte offset, the
`Field` (its kind: PC-relative from where, page, absolute of so many
bits, scaled low bits, padded LEB128; its bit layout is the instruction
set's), and the reference. The format crates map fixups to their
relocation types; the instruction set never knows its container.

## The machine instruction type

Each crate defines its `MachineInstruction`:

```rust
pub struct MachineInstruction {
    pub opcode: Opcode,
    operands: Operands,      // the crate's rich, typed operands
    pub encoding: Encoding,  // choices where bytes differ but meaning doesn't
}
```

- **Operands are the crate's rich ones**, not the common
  `turbonop_isa::Operand<R>` (which is lossy: `Other`). Each crate's
  detailed operands become constructible and complete: every value an
  encoding can hold is representable, nothing is a string. ARM64's
  `OperandKind::Name(&'static str)` (barrier options, prefetch
  machine instructions, SVE patterns, system machine instructions) becomes typed enums
  first. A field that can hold an address holds an `Immediate` or a
  `Reference`.
- **`Encoding` records choices**, `Default` meaning canonical.
  `machine instruction()` fills it so the round trip is exact; a hand-built
  machine instruction leaves it default. Choices are preferences: one that can no
  longer hold after an edit (a disp8 whose displacement grew) is widened
  to the canonical one; a strict mode for tests makes that an error.
- **Construction checks.** `MachineInstruction::new(opcode, &[operands])` returns
  `Result`, checking kinds against the opcode's template; `encode` checks
  everything again. No input panics an encoder: fuzzed.
- **Size.** `Copy` and small where the set allows (asserted with
  `size_of`). MSIL's `switch` and WebAssembly's `br_table` hold their
  tables boxed: the documented exception to no allocation.
- **Opcode means the same as in decoding.** ARM64's is an encoding (an
  alias its own: `mov` encodes as `orr`'s bits), TableGen's an LLVM
  instruction (`C_ADDI` apart from `ADDI`), x86's a mnemonic (the
  encoder chooses the form by the operands; the decoded form is a choice
  in `Encoding`).

## Code: disassembling and assembling

`turbonop-isa-code`, generic over the traits. Code is a run of items:
machine instructions, labels bound between them, data (literal pools, jump
tables, with references), and alignment. Both directions make and take
the same type:

```rust
// Disassemble: a function's or section's bytes, at `place`, into code;
// branch targets inside it become labels, the rest references.
let code: Code<Arm64> = disassemble(&isa, &cx, bytes, place, &symbolizer)?;

// Assemble: code into bytes.
let section = assemble(&isa, &code, &resolve)?;
assert_eq!(section.bytes, bytes); // with the same references resolved as they were

// Or built by hand, with labels:
let mut asm = Assembler::new(&isa);
let top = asm.label();
let done = asm.label();

asm.bind(top);
asm.push(MachineInstruction::new(opcodes::CBZ_64_COMPBRANCH, &[X(0).into(), Reference::to(done).into()])?);
asm.push(MachineInstruction::new(opcodes::LDR_64_LDST_POS, &[X(0).into(), MemoryOperand::offset(X(0), 8).into()])?);
asm.push(MachineInstruction::new(opcodes::B_ONLY_BRANCH_IMM, &[Reference::to(top).into()])?);
asm.bind(done);
asm.push(MachineInstruction::new(opcodes::RET_64R_BRANCH_REG, &[X(30).into()])?);

let section = asm.finish(&resolve)?;
// section.bytes; section.labels (each label's offset); section.relocations:
// each reference not resolved within it, as (offset, field, reference).
```

- **Relaxation**: lengths from `Encode::lengths`, grown until stable
  (x86 `jmp` rel8 or rel32, MSIL `br.s` or `br`, Thumb narrow or wide).
  Out-of-range branches with no longer form (ARM64's) are an error the
  caller handles: a veneer, or the linker's.
- Labels within the section resolve there; everything else is a
  relocation.
- Alignment with `Encode::padding`.
- Data in code (literal pools, jump tables) is pushed as data with
  references, the same `Reference` type.

## The round trip, end to end

```rust
// Raise (analysis layer): the model reads the binary (sections, symbols,
// imports, relocations); its symbolizer makes numbers references.
for (place, i) in model.code() {
    let m = isa.machine_instruction(&cx, &i, place, &model)?;
    // lea rcx, [__ImageBase]       -> Reference(Symbol(image_base), Address)
    // mov eax, [rcx+rax*4+0x1234]  -> displacement: Reference(Data(jump_table), ImageRelative)
    // call [__imp_CreateFileW]     -> Reference(Import(create_file_w), Address)
    // jmp target                   -> Reference(Label(block_17), Address)
}
// The jump table's entries: Reference(Label(case_3), ImageRelative).

// Transform: code names labels and data, not addresses; inserting and
// moving code changes nothing but the layout.

// Lower and reassemble: machine instructions into an Assembler per section; the
// format writer lays sections out, resolves, and writes relocations.
```

## Per instruction set

### ARM64 (first)

Tables already have, for each encoding, `mask`/`value`, its symbols as
bit pieces (`Piece::Bits`/`Piece::Lit`), conditions (`when`), table
lookups, should-be bits, and alias links. Encoding inverts each symbol:

- the generator (`tools/isa-gen/src/arm64.rs`) emits, per symbol, its
  inverse: a field written as is, a scaled or offset immediate, a table
  looked up backwards, a logical immediate (the bitmask encoder), an
  8-bit float, a register number with its class's rules (`sp` vs `xzr`);
  and each address-bearing symbol's `Field` (branch26, cond19, adr21,
  page21, the scaled lo12s, movw's groups);
- the word is `value | fields`; `encode` checks `ne` pairs and the
  UNDEFINED conditions (so the word decodes back to the same opcode);
- `Encoding` holds the should-be bits as decoded, so CONSTRAINED
  UNPREDICTABLE words round-trip.

Evidence: every 32-bit word that decodes round-trips (2³² words, across
the ThreadRipper's cores at idle priority); each encoding's operands
sampled and checked against `llvm-mc -triple=aarch64 -show-encoding`
(and its `-filetype=obj` relocations for references).

#### As built (step 1, 2026-12-08)

Where it differs from the plan above, and why:

- **No per-symbol inverses from the generator.** The decoder's operand
  code (`src/operand.rs`) is the only statement of what a word's bits
  mean, and it has rules no table states (an extended register's `LSL`
  versus `UXTX`, the bitfield aliases, SVE's shifts by `tsz`). The
  encoder (`src/encode.rs`) inverts that code instead of a second
  description of it: for each operand's parts, in template order, a
  symbol reading at most 10 unsettled bits is solved by trying their
  values and asking the operand code which matches (every part solved
  before must still hold: `<R>` and `<extend>` share `option`); a wider
  one is inverted (scaled and offset immediates, label distances, table
  rows, the logical-immediate encoder, wide moves). The word must then
  decode to the opcode and operands; bits no operand reads are 0 (Rt 31
  where a SYS alias has no `<Xt>`, as LLVM), searched when that doesn't
  decode back (`LSL`'s imms). The generator emits what this needs: each
  symbol's bits, typed texts (no strings at run time: `Name` replaces
  `OperandKind::Name(&str)`), the encoding-specific rules format.rs read
  from names, and mnemonic operands.
- **Mnemonic operands.** `B.<cond>`'s condition and `BFMLAL<bt>`'s B or
  T are in the mnemonic, so the decoder's operands left them out; machine
  instructions have them after the decoder's (`[target, Condition]`).
- **`Encoding` is one `u32`**, the bits the word differs from the
  canonical encoding of its operands: should-be bits as decoded, and the
  equal alternatives (a logical immediate's unreduced element or
  rotation, ignored index bits, `ldrb [x0, x1, lsl #0]`'s S). When an
  edit makes those bits change the meaning, the canonical word is used;
  there is no strict mode yet.
- **Base opcodes encode where an alias is preferred** (`movz x0, #1`,
  which decodes as `mov`): the word must decode, as the base encoding, to
  the operands. Its round trip gives the alias's opcode.
- **Fixups' offset is 0**: every field is in the word. `Field`s:
  `Branch26`, `Branch19`, `Branch14`, `Relative` (CB<cc>'s 9 bits),
  `Adr21`, `Page21`, `Low12 { scale }`, `MoveWide`, and `Immediate` (any
  other, patched by re-encoding). `machine_instruction` asks the
  symbolizer's `number` (a relocation, in an object) before `address`
  for PC-relative fields too, and only for `Low12`/`MoveWide` fields
  among the others.
- **Size: 48 bytes** (it was 520: 8 operands of 64, a `Reference` being
  40). A `MachineInstruction` holds its word and its encoding (an
  `EncodedInstruction`, 6 bytes), its reference (`Option<Reference>`,
  40), how many of the word's operands are its own (a hand-built one may
  leave optional ones out), and which operand and spec the reference is.
  The word is as it encodes, its choices in it, with the reference's
  field holding the unresolved value (a distance of 0, an immediate or
  offset of 0), so it doesn't depend on its place. Operands are read from
  the word when asked (`operands()`, a `MachineOperands` that derefs to a
  slice; `operand(i)`); `set_operand`/`set_operands` encode the operands
  again, keeping the choices where they still hold; `new` encodes, so it
  reports what doesn't fit (`OutOfRange`, `Misaligned`) where `encode`
  did. `encoding()` is computed (the word against the canonical encoding
  of its operands) and `set_encoding` replaces the public field. A
  `MemoryReference`'s displacement reads as 0 (the reference holds the
  value).
- **One reference at most.** Every field that holds an address or a
  relocated value (each label symbol's bits in the tables, `Low12`,
  `MoveWide`) has bits 10 to 13, so no encoding has two; a hand-built
  instruction with a second `Address`/`Reference`/`MemoryReference` is
  `InvalidOperands`.
- **Speed** (`examples/encode_speed.rs`, every 1021st word, 1.7 million
  instructions, one thread at below-normal priority on the laptop, best
  of 5, the old and new builds run alternately): `machine_instruction`
  1,509 to 28 ns (it no longer solves for the canonical word: that is
  `encoding()`'s, when asked), `encode` 1,400 to 3–4 ns (the word, its
  reference's field patched), reading every operand 18 to 74 ns (decoded
  from the word, where it was a copy).

Evidence so far: every 17th word (252,645,136 words, 102,133,751 that
decode, 964 more than before SYSP's Rt 31) round-trips exactly,
canonically, and moved (13,369,828 out of reach there), on the laptop,
with the 48-byte machine instruction; the
full 2³² is for the ThreadRipper (`examples/roundtrip_all.rs`, about 45
minutes on 8 cores). LLVM: no llvm-mc on the laptop; clang 21's
integrated assembler in WSL (`clang -cc1as`, the same MC layer) agrees on
483,588 canonical encodings (8 random words of each encoding, every
4099th word); the 8 that differ are STSHH, which LLVM 21 encodes as
`d501961f`/`d501963f`, an LLVM bug since fixed (llvm-project #189588:
the Arm ARM's, and ours, is the hint `d503261f`/`d503263f`); LLVM rejects
5,162 (instructions LLVM 21 lacks, CONSTRAINED UNPREDICTABLE operands it
refuses). The check found and fixed: AUTIASPPC's and RETAASPPC's labels
(unsigned, behind the instruction, not signed), Rt of SYS aliases without
`<Xt>`, UXTX shown as LSL without SP; DSB nXS's options (one row, of the
wrong value: imm2 is CRm<3:2> of OSH, NSH, ISH, SY); SYSP's and TLBIP's
`<Xt2>` and MRRS's and MSRR's `<Xt+1>` (Xt+1, XZR after X30), SYSP's Rt
31 (its pair left out, not UNDEFINED), TLBIP never preferred
(`SysOp128`); and SVE's floating-point constants (`#0.5`/`#1.0`,
`#0.0`/`#1.0`, `#0.5`/`#2.0`), decoded as the float and shown as dumpbin
shows them (the single-precision bits).

### x86 (16-, 32-, 64-bit; second)

The decoder's form table (`Entry`: map, mandatory prefix, ModRM
constraints, W, L, mode, operand and address sizes, tuple, APX bits) is
the encoder's table too. The generator adds a reverse index: mnemonic →
its forms, in preference order, with each operand's `Loc`/`Size`. The
encoder:

1. picks the form: the one in `Encoding` if it still takes the operands,
   else the first (canonical) that does, by operand kinds and sizes in
   the configured mode;
2. decides the prefixes: operand size (66), address size (67), segment,
   `lock`/`rep`, and REX/REX2/VEX (2- or 3-byte)/EVEX/XOP by the
   registers used (r8–r31, high byte registers' exclusions), W, L, masks,
   broadcast, rounding, APX's ND/NF;
3. writes ModRM/SIB and the shortest displacement (EVEX disp8×N by the
   tuple; a reference's displacement is always disp32), then immediates
   (`ImmSx8` vs `Imm`), then 3DNow!'s suffix opcode.

`Encoding` holds what a decode can't otherwise reproduce: the legacy
prefix bytes in order (redundant and ignored ones included), the form,
REX's presence and ignored bits, VEX2/VEX3, the displacement width, a
SIB without an index, ignored ModRM and EVEX bits. It is read from the
instruction's bytes, which `EncodedInstruction` keeps.

References: rel8/rel32 branches, RIP-relative displacements, absolute
disp32 (x86-32, and x64 jump tables' RVAs), `moffs`, imm32 and imm64,
far pointers' offsets and segments (16-bit code).

Evidence: exact round trip on every instruction of the golden and
corpus files and under the fuzzer; generated machine instructions per form in each
mode, canonical bytes against `llvm-mc -x86-asm-syntax=intel
-show-encoding` (and XED's encoder, Apache-licensed, where they differ).

The largest piece: about as much code as the decoder.

#### The CPU

An `X86` is a mode and the CPU's `Features` (`X86::new(mode, features)`):
a bit set of about 170 features (`Feature`: the generation levels
`i186` to `p6`, `long-mode`, XED's CPUID features in LLVM's spelling,
and the vendors' and generations' own: `i8086-aliases`, `pop-cs`,
`loadall286`, `umov`, `via-padlock-*`, `cyrix-*`), from a `CpuModel`
(the 8086 to the Pentium 4, the x86-64 psABI's levels `x86-64` to
`x86-64-v4`, and XED's chip models) or `Features::parse` (a command
line's `x86-64-v3,-avx2,+gfni`). Every table form belongs to an Intel
XED ISA set (`isa:` in the tables; `IsaSet`, `EncodedInstruction::isa_set`),
and each ISA set needs any one of a few feature lists
(`tables/isa-sets.txt`, from XED's CPUID data); per form the set may
depend on the vector length (AVX's 128-bit forms, AVX2's 256-bit ones;
AVX-512's narrow forms also need AVX512VL) or on APX's ND and NF.
`tools/x86/xedisa.py` assigns the sets from XED's instruction data and
writes the features, sets, and models; the decoder's tests check every
sample's set against XED's.

Decoding takes it into account: a form whose set is off is
`DecodeError::Unsupported`, unless the same bytes are another form on
that CPU (an F3-prefixed form the CPU lacks is the plain one, `lzcnt`
`bsr`; the 80286's `0F 05` is `loadall286`; the 8086's `0F` is `pop
cs`). The default features decode what `dumpbin` does: everything but
the forms that take others' encodings.

The encoder uses the same data in reverse: it refuses a machine
instruction whose form's ISA set (for the variant it would encode) the
configured features don't allow, and among a mnemonic's forms it picks
only those the CPU has (no EVEX form on an AVX2 target, no APX NDD
without `apx-f-nci-ndd-nf`). Encodings that differ by generation (`ud0`
with or without a ModRM byte, `0F 05`) follow from the CPU's forms, as
decoding does.

#### As built (steps 3a and 3b, 2026-12-09)

Where it differs from the plan above, and why:

- **`EncodedInstruction` is 28 bytes**: its bytes, its length, its
  mnemonic and form, the operand and address sizes, where the opcode is
  and whether a ModRM, a SIB, and how wide a displacement follow, where
  the prefixes end, the mode and encoding, the legacy prefixes' meaning
  (segment, `lock`, the last of F2/F3, 66, 67), REX/VEX/EVEX's extension
  bits, vvvv, L, the opmask, the vector length, and APX's flags (it was
  ~250 bytes of decoded operands). `operands()` builds them from the bytes
  (`Operands`: up to five by value, a slice by `Deref`); decoding runs the
  same operand code without building them, only checking them and
  finding the immediates. `flow` and `branch_target` read the target from
  the last bytes. Decoding is 16–19% faster than before step 3
  (edgehtml.dll's `.text`, 5.8 million instructions, alternated
  processes, best of 60 sweeps: laptop 48.5 vs 59.6 ns, ThreadRipper
  under other jobs' load 202.6 vs 241.3), and asking each one's flow 11%;
  asking each one's operands costs reading them from the bytes, which
  decoding then building them cost less: 29% more than before (313.9 vs
  243.2 on the ThreadRipper).
- **`MachineInstruction` is 128 bytes**, not 64: its numbers (at most two:
  a displacement and an immediate, two immediates, a far pointer's parts)
  are packed (20 bytes each, not a `Reference`'s 40: every referent and
  relation, `Part::Whole` only, which is all x86's fields hold), its
  operands are slots into them; `EncodingChoices` (28 bytes) must hold up
  to 14 legacy prefix bytes for the exact round trip of what decodes.
  Operands are read and set by value (`operands`, `set_operand`).
- **Sizes where the operands don't say them** are the machine
  instruction's (`operand_size`, `address_size`: `66 C3` is a 16-bit
  `ret`, `67 E2` a `loop` with `cx`), only where the form's meaning
  depends on them (an operand of the operand size, an implicit push or
  pop, a branch's width, an implicit address); elsewhere 66 and 67 are
  encoding choices. A 64-bit-mode branch with 66 (its target truncated to
  16 bits) has operand size 2.
- **`EncodingChoices` is what the bytes have that the form's canonical
  encoding doesn't**: the form (when not the canonical one), the legacy
  prefix bytes in order (with REX bytes they cancel), the REX byte or
  REX2's payload, a three-byte VEX, the VEX/EVEX/XOP payload's bits that
  differ, the displacement's width, a SIB byte without an index, ModRM and
  SIB bits that differ, an `is4`'s unread bits, and a 16-bit target's
  rel32 high half. They are applied where they can be and kept if the
  result decodes to the same form, sizes, and operands; else the
  canonical encoding is used (no strict mode yet).
- **Selection**: every form of the mnemonic (the generator's reverse
  index, `pref` forms first, then the decoder's order) that takes the
  operands for some L, W, and 66, laid out; ranked: VEX/legacy before
  EVEX, a reference in an immediate in the widest field, the shortest, a
  sign-extended imm8 among equals, then order; the first whose bytes
  decode back to it wins (a later plan of the same form where the first
  decodes as another: `rep` and 66 before `90`).
- **Fields**: `Relative8/16/32`, `RipRelative { after }` (COFF's
  REL32_n), `Displacement { size }`, `Immediate { size, signed }`,
  `MemoryOffset { size }`, `FarOffset { size }`, `FarSegment`. A
  reference's displacement is always 32 bits (16 in 16-bit addressing);
  an unresolved branch is near. `machine_instruction` asks `number` at a
  field's place first, then `address` (branches, RIP-relative data), for
  fields of two bytes or more.
- **`padding`**: Intel's NOPs of 1 to 9 bytes (16-bit code's with 66 and
  67), only those the CPU decodes as one `nop`.
- **Speed (2026-12-10)**: `MachineInstruction` is 216 bytes, its fields
  private (read and set by accessors: `prefixes`, `mask`, `operand_size`,
  `encoding`...). It keeps a *replay* of how it last encoded: the bytes
  (decoded), up to two patches (where a reference's or number's field
  goes) and a trace of the questions the encoder asked about its numbers'
  values (known? fits a size? sign-extends? reaches from the place?), up
  to six, with their answers. Every decision that depends on a value
  goes through one `ask`, so the trace is complete. `encode` and
  `lengths` check the trace against the new values and place; if every
  answer is the same, the result is the bytes with the patches written,
  else the full search runs. A replay counts only for the same mode and
  the default features, and isn't part of the instruction's meaning
  (equality and hashing ignore it); every setter drops it.
  `machine_instruction` makes it from its own search. The search
  (`select`) reads the operands once (`Unpacked`, not per form and per
  L, W, and 66); passes forms by operand count and kind, register class,
  and (per L, W, and 66) register, immediate, and memory sizes, only
  where it would fail with `InvalidOperands` before anything could fail
  otherwise; passes forms of the other mode or that the CPU lacks
  first, searching them only for their error if nothing fits; ranks the
  forms that fit by length and reach without emitting them; and reuses
  the best form's plan. Verifying a candidate compares the decoded
  operands directly. Per instruction, one thread, 607,188 instructions
  of testdata's x64 and x86 images (`examples/encode_speed.rs`, best of
  5, base and new alternated, with another session loading the machine):
  decode 46.9 → 46.0 ns, `machine_instruction` 4,509 → 1,055 ns,
  `encode` 4,265 → 33 ns, `lengths` 4,739 → 44 ns. A behaviour digest
  (`encode_speed --digest`: 907,188 cases, encoded at their place and
  elsewhere, with each resolver, resolved and not, with too little room,
  and changed) is the same before and after; LLVM's counts too.
  Decoding and the sweeps are unchanged (ntdll.dll, alternated: 51.4–53.8
  ns either way). `turbonop-raise`'s round trip (8 threads, alternated,
  counts identical): x64 MSVC + UCRT, 18,603 objects, raise 29.3 and 13.0
  → 192.8 and 327.9 MB/s, raise and lower 16.5 and 15.1 → 172.3 and
  267.1 MB/s; x86, 17,487 objects, raise 27.9 → 143.9 MB/s, both 7.5 →
  174.1 MB/s.

Evidence: the decoder's test data (22,530 instructions) and 300,000
random instructions (100,000 in each mode) round-trip exactly, moved, and
canonically (`tests/it/encode.rs`); hand-built instructions of every
operand kind and encoding, references and fixups, errors, and arbitrary
machine instructions (no panics). The fuzz target checks the exact round
trip. LLVM (clang 21's integrated assembler in WSL,
`examples/llvm_encode.rs`) on the test data and 50,000 random
instructions per mode: 109,468 agree, 1,624 differ, 1,881 rejected (forms
it lacks or that the text can't say). Every difference is classified: its
Intel-syntax parser picks another operand size (16-bit `ret`, `retf`,
`call` as 32-bit; `push`/`pop fs` as 16-bit; `mov sreg` with 66: about
1,180); `sal` (ours is `/6`, dumpbin's name; LLVM's is `shl`: 346); it
drops a default segment (`ds:` on string instructions) or commutes
`xchg`'s and VEX sources for a shorter form; we keep sizes it doesn't
(`qword` vs `mmword`, a register W widens, `st` vs `st(0)`); its
`data32` on 16-bit branches is ignored; LLVM 21's `urdmsr` operands are
reversed (XED agrees with ours); ours is shorter (`moffs` with `addr32`).
What it found, and fixed: the decoder rejected 66 with `popcnt`'s,
`lzcnt`'s, `tzcnt`'s, and `crc32`'s F3/F2; LLVM's choices among equals
(`0F 1F` for `nop`, the MR forms of APX `movbe` and `cfcmov`, FMA4's W1
forms, imm8 forms, VEX over EVEX, its prefix order).

### TableGen family (RISC-V, LoongArch, PowerPC, MIPS)

One encoder in `turbonop-tablegen` covers all four. Each `Op` lists its
`fields` (instruction bit, field bit, length), already invertible; each
`Decode` kind gets its inverse (`RegSimple`: number minus base; `SImm`:
range check; `RegS07`, `VMask`...). The word is `inst.value | fields`.

- RISC-V compressed instructions are opcodes of their own; a
  `compress(op)` helper inverts the `Uncompress` table. `auipc` +
  `addi`/`ld` pairs refer by `Part::PcRelativeLow(label)`.
- Aliases are print-only there: a machine instruction is always the real
  instruction.
- MIPS delay slots are the caller's business (two machine instructions); `$gp`
  and PowerPC's TOC are `Relation::BaseRelative`.

Evidence: exhaustive for every 16-bit space, and each 32-bit space per
configuration; llvm-mc on samples.

#### As built (step 4, 2026-12-08)

- **`EncodedInstruction`** is each crate's own small `Copy` value: its
  bytes and its instruction's number, and what reading its operands needs
  that the bytes don't say: RISC-V's full form's uncompress entry (for
  `uncompress`), PowerPC's and MIPS's size and byte order (8, 6, 12 and 8
  bytes: RISC-V, LoongArch, PowerPC, MIPS). Its operands are decoded from
  its bytes when asked (`decoded()`, the engine's `Instruction`, which is
  now only that: a view, built on the stack); MIPS's by hand as its
  decoder does (`dext`/`dins` by the word, microMIPS R6's compact branches
  by their fields). Each query decodes once (flow only for an
  instruction that may transfer control).
- **Throughput**, measured against main before the change
  (`turbonop-isa-any`'s `examples/tablegen_throughput.rs`: 500,000 random
  words, each decoded, then asked one query; the best of 3×3 runs (5×3
  for MIPS32 and microMIPS) on the
  laptop, before and after alternating; ns per word): every query is as
  fast or faster on every ISA. Decoding keeps only the instruction (its
  operands checked into a local array, not kept), so it is 8–21% faster.
  A query decodes the operands again, but cheaply: without the checks
  decoding made (`redecode_into`: each kind's value straight from its
  fields), in place (`decoded_into`, `Instruction::empty`: no copy of the
  152-byte view, whose `memcpy` after narrow stores cost more than the
  decoding), and only where the query needs operands (memory only for
  loads and stores, assignments only where the tables have some; flow only
  for what may transfer control; MIPS's by-hand decodings by a bitmap
  first). That the fast path gives what the checked one does is tested
  on every sampled word.

  | | decode | +flow | +operands | +registers | +sets | +memory | +assign | +format |
  |---|---|---|---|---|---|---|---|---|
  | RV64 | 46.8 → 38.6 | 53.7 → 46.5 | 80.5 → 71.2 | 74.0 → 68.1 | 67.2 → 60.4 | 53.7 → 47.3 | 101.9 → 90.4 | 204.7 → 198.6 |
  | LA64 | 26.1 → 21.3 | 31.4 → 25.5 | 41.7 → 34.9 | 40.4 → 34.9 | 34.0 → 30.0 | 29.4 → 23.9 | 39.8 → 31.5 | 83.7 → 83.5 |
  | PPC64LE | 42.8 → 33.7 | 50.5 → 35.7 | 81.8 → 71.6 | 72.0 → 66.5 | 61.7 → 58.2 | 54.6 → 46.7 | 73.7 → 62.5 | 256.3 → 253.4 |
  | PPC32BE | 42.1 → 35.1 | 49.6 → 37.0 | 80.2 → 72.2 | 71.7 → 66.8 | 59.4 → 58.3 | 52.1 → 47.4 | 72.7 → 62.4 | 254.8 → 251.8 |
  | MIPS32R2BE | 50.3 → 43.4 | 60.4 → 51.2 | 77.1 → 69.3 | 71.4 → 67.9 | 62.1 → 57.3 | 60.2 → 53.8 | 75.0 → 63.9 | 184.0 → 180.7 |
  | MIPS64R6 | 53.0 → 44.9 | 62.5 → 53.8 | 80.1 → 70.1 | 75.8 → 69.9 | 63.9 → 60.2 | 60.4 → 53.6 | 78.4 → 65.9 | 190.9 → 188.5 |
  | microMIPS | 52.5 → 44.5 | 63.7 → 51.6 | 84.1 → 74.3 | 75.9 → 74.7 | 65.1 → 61.5 | 61.3 → 53.2 | 80.0 → 69.3 | 194.0 → 182.7 |

  The laptop's runs vary by some 5%; the smallest margins (text, and
  microMIPS's registers) are within it, every other well outside.
- **The encoder** (`turbonop_tablegen::encode`) inverts each `Decode`
  kind (`invert`), places the value in the operand's fields, and requires
  the word to decode back as the same instruction to the same operands
  (tied operands, constants and the many-to-one kinds are checked so, not
  inverted); then, in the configuration, that the decoder's tables don't
  make it another instruction first. Where they do, the bits no operand
  reads (at most 12) are searched for a word that decodes as itself (`mbar
  0` is `eieio`'s word; with bit 0 set it is `mbar`'s). MIPS's by-hand
  decodings are encoded by hand (`dext`'s three encodings by position and
  size; microMIPS R6's compact branches' register order and offset units).
  microMIPS's `movep` pair is found from both its operands.
- **`MachineInstruction` holds its word** (56 bytes: the word, one
  `Reference`, the opcode, which operand the reference is): its operands
  are read from the word as an encoded instruction's are, and its
  encoding choices are the bits it differs in from its operands'
  canonical encoding (kept through `with_operand` where they still decode
  the same; dropped by `canonical()`). One operand may be a reference
  (every instruction has at most one address or relocated field); its
  field is 0 in the word. Built with `MachineInstruction::new(opcode,
  &[MachineOperand])` (`Register`, `Immediate`, `Reference`), checked by
  encoding. One engine type, each crate's a newtype by a macro
  (`machine_instruction!`), its `Debug` by name.
- **Addresses**: an operand is an address by its kind's printer (a branch's
  offset, PowerPC's absolute `ba`, MIPS's jump region) or the
  instruction's `pc_relative` (`auipc`, `pcaddi`, `pcalau12i`,
  `pcaddu12i`/`18i`, PowerPC's prefixed `...pc`, MIPS's `lwpc`, `auipc`,
  `aluipc`): `Address::{Relative, Absolute, Region, Computed}`. A computed
  address is exact (`Part::Whole`: misaligned if its low bits aren't 0),
  a page (`Part::Page`, `pcalau12i`'s, as decoded), or a `Part::Bits`
  high part, rounded if adjusted (`%pcrel_hi`). 32-bit PowerPC's
  addresses wrap at 32 bits.
- **References and fixups**: `machine_instruction` asks the symbolizer's
  `number` at the field before `address`, for an address; and only
  `number` for the immediates relocations fill (each crate's absolute
  `Field`s: RISC-V's U-, I- and S-type and `c.lui`'s, LoongArch's 20- and
  12-bit, PowerPC's D-, DS-, DQ-form and prefixed 34-bit, MIPS's `lui`'s
  and I-type 16). Absolute parts: `Whole`, `PageOffset`, `Bits`, a signed
  field's low part sign-extended; `PcRelativeLow(label)` (RISC-V's
  `%pcrel_lo`) resolves by the label's value (the `auipc`'s place), and
  `patch` takes, for it, the offset from the `auipc`. `Field`s name each
  layout (a representative instruction's operand patches it), `Other {
  opcode, operand }` the rest; a fixup's offset is 0, but for PowerPC's
  16-bit fields big-endian (2).
- **`compress`** (RISC-V) inverts the uncompress table: the first entry
  whose full form takes the operands, its operands mapped back (tied ones
  either way, fixed ones by their one value), checked by its checks;
  every compressed instruction's full form compresses back to one that
  uncompresses to it (tested).
- **`padding`**: `addi x0, x0, 0` (and `c.nop` for 2 bytes with Zca),
  `andi $zero, $zero, 0`, `ori 0, 0, 0`, `sll $0, $0, 0` (and microMIPS's
  `move $0, $0`), in the configuration's byte order. `lengths`: exact.
- **Errors**: a configuration without the instruction (its features, or a
  word it doesn't decode) is `Unsupported`; a word decoding as another,
  `InvalidOperands`.

Evidence (laptop): every 61st 32-bit word (70,409,300 per configuration)
in 20 configurations (RV32, RV64 with every standard extension; LA32,
LA64; PowerPC 32 and 64, big and little; MIPS32 R2 and R6, MIPS64 R2,
Octeon, microMIPS R2 and R6, each big and little; PowerPC prefixes with
five suffixes each): every decoded word exact, canonical, and moved 1 MiB
(or out of reach there); every 16-bit RISC-V word and every microMIPS
halfword (with four second halves) in the tests. The full 2³² per
configuration (`examples/tablegen_roundtrip_all.rs`) is the ThreadRipper's.
llvm-mc (the same LLVM as the tables): up to 8 words per opcode per
configuration (13 configurations, 71,313 samples), disassembled by
llvm-mc and assembled again: no encoding differs. What only we encode is
what LLVM's assembler rejects of what its disassembler accepts (vector
operands overlapping the mask, `aes64ks1i` rnum above 10, LoongArch's
`am*` with rd = rj, `bstrins` with msb below lsb, MIPS's `dext`/`dins`
forms under `nomacro`); LLVM's text is another instruction for aliases
(`move` is `or`, `mftb` `mfspr`); and MIPS's branches' text doesn't
round-trip in LLVM (its printer's offset is from the branch, its parser's
from the delay slot), where ours give the original words.

### 32-bit ARM (A32, T32)

As ARM64, over its own tables. T32 narrow/wide is a choice in
`Encoding`; inside an IT block (the `Context`) a 16-bit encoding's flag
setting differs, so `encode` takes `cx`. A function's address has the
Thumb bit (a reference to a Thumb label says so). Needs its decoder on
the `Isa` interface first.

#### As built (step 5, 2026-12-09)

- **Two `Isa`s, one shape.** `A32` (4/4/4: lengths and alignment) and
  `T32` (2/4/2) share `EncodedInstruction` (6 bytes: the bytes as in
  memory and a 16-bit `Opcode`, an index into one table of 2,220
  encodings, A32 then T16 then T32) and `MachineInstruction` (48 bytes:
  `Option<Reference>`, the held `EncodedInstruction`, the reference's
  operand, flags). The old public fields became accessors (`word()`,
  `size()`, `thumb()`, `encoding()`); the table struct is now
  `EncodingDescription`, so `Encoding` is the choices, as on ARM64.
  `A32`'s context is `()`; `T32`'s `Context` is the sorted
  `(address, Condition)` list of the instructions IT blocks make
  conditional: `context()` finds them from each instruction's first
  halfword (nothing else decoded), `insert` adds them by hand. Keyed by
  address, so code moved elsewhere needs a context for its new place.
- **Flow** is generated (`FlowKind` per encoding with the low bits of the
  fields it reads), not matched on names at run time. A T32 instruction
  in an IT block with a condition other than AL is now conditional.
  `turbonop_flow::decode_arm32` goes through the `Isa` (no IT context:
  as before).
- **Operands** are the template's, typed by tools/isa-gen (`Spec`: a kind,
  a parameter, its fields): registers (R/S/D/Q), conditions, immediates
  as the architecture means them (modified immediates' values, scaled
  offsets, `+1`, `0 is 32`), shifts, register lists, VFP register ranges,
  writeback, subtract, branch and literal targets (18 `Layout`s), and
  `Field(u32)` for what stays bits (Advanced SIMD's types, sizes,
  alignments; the bits no operand names, an optional last operand).
  Every kind has an exact inverse; a built word is checked by decoding it
  again (its opcode and every operand).
- **Narrow and wide are one machine instruction**, of the 32-bit form's
  opcode. The generator pairs each 16-bit encoding with its 32-bit
  equivalent outside an IT block and inside one (the flag-setting ones
  differ: `ADD_r_T1` is `ADDS_r_T3` outside, `ADD_r_T3` inside), with a
  map of where each operand comes from. A hand-built or canonical
  instruction holds the 16-bit form where its operands fit one (outside
  first); `encode` writes it where it does the same at that place (`cx`'s
  IT state) and its label, resolved, reaches; else the 32-bit form.
  Decoded 32-bit where the 16-bit form would do there: `Encoding::wide`,
  kept. Unresolved: the form held. ADR's adding and subtracting forms are
  likewise one (the adding form's opcode), chosen by the distance's sign.
- **References.** A label's reference is `symbols.number` at the
  instruction, else `symbols.address` of the target; a branch to T32 code
  adds 1 (the Thumb bit), which `encode` strips; an odd value for a
  branch to A32 code is `Misaligned`. MOVW/MOVT's 16 bits are a
  `Reference` where `number` gives one (its part `Bits{0 or 16, 16}`),
  always a fixup. `Field` is `Label{layout, thumb}` or `Move{high, thumb}`.
  Choices a label's field holds are kept: a literal's `#-0`, A32 ADR's
  non-canonical rotation.
- **Generator fixes at the source**: literal `P` defaults to 1 (an
  offset, as LLVM encodes `LDC` literals); SHA's fixed Q and size, and
  VCVT (half/single)'s size, default as LLVM's; AES's unread bits are
  choices.
- **The Arm ARM's decode rules** (`tables/aarch32-decode.txt`, by hand:
  what the decode pseudocode says that AARCHMRS doesn't carry). UNDEFINED
  words don't decode: single-lane `index_align`'s reserved values,
  all-lanes and multiple-structure alignments, fixed sizes (AES, VREV16,
  VCNT, VMVN, SHA, VCVT half/single, VSHLL), SHA's and VPADD's Q, VEXT's
  `imm4<3>`, VDUP's and VMOV scalar's reserved values; from the tables,
  odd Q registers and data types no alternative names. CONSTRAINED
  UNPREDICTABLE words with no assembler syntax don't decode either (the
  Arm ARM allows UNDEFINED; LLVM's own precedent is CPS's `imod` 01):
  register lists past D31 (VLDn/VSTn, VTBL/VTBX, VLDM/VSTM/FLDMX, which
  LLVM clamps or wraps into `fpinst2, mvfr0`), BFI/BFC with msb below
  lsb, MSR with no fields, unallocated banked and VFP system registers,
  negative VCVT `#<fbits>`, VMOV's S32, T32 CLZ/RBIT/REV whose two Rm
  copies differ. UNPREDICTABLE values of bits no operand reads are
  encoding choices (CPS, CPSID/CPSIE, SUBS PC, LR), canonical as LLVM
  encodes them. UNPREDICTABLE values the syntax can express (PC operands,
  the base register in a list, SBFX past bit 31) still decode. DMB/DSB/ISB
  options are by value (a number where there is no name); DBG has no
  braces; T32's `#-0` and LDREX/STREX's missing offset are written as
  LLVM writes them. `tests/it/corrections.rs` pins each.
- **Round trips** (`examples/roundtrip_all.rs`: exact, canonical, moved
  1 MiB, fixups): T16 every halfword, outside and inside an IT block:
  58,710 decode, all four checks pass (6,912 moved out of range). Stride
  17 on the laptop at low priority: A32 252,645,136 words, 190,222,572
  decode (192,931,924 before the Arm ARM's rules), every one exact,
  canonical and fixups; moved 188,795,817, out of range 1,420,207, 6,548
  whose choice (ADR's rotation) doesn't hold there. T32 32-bit
  23,685,482 words, 11,210,863 decode (12,423,477 before), all exact,
  canonical, fixups; moved 10,614,442, out of range 596,194, 227 with a
  32-bit choice out of the 16-bit form's reach there; the same inside an
  IT block. No failures. (The full 2³² A32 run is the ThreadRipper's.)
- **Throughput** (`examples/throughput.rs`, before and after alternating,
  3 runs each, ns): A32 21.7–21.9 → 19.9–20.4 per word, T32 17.5–18.0 →
  15.7–16.4, T16 3.0–3.2 → 2.24–2.26 per halfword. The Arm ARM's rules
  cost T32 about 10% at first (more words searched to the end of their
  bucket); the search now reads one array (each candidate's fixed bits
  and condition, a Q register's even number among the fixed bits, a flag
  where no later candidate can match), and 32-bit T32 encodings drop
  AARCHMRS's always-true `!([28:25] IN {'00xx'})`: best of 5, A32 20.2 →
  19.0, T32 16.3 → 16.0, T16 2.25 → 2.31.
- **LLVM** (`examples/llvm_encode.rs`, clang 21 `-cc1as` in WSL,
  armv8.7-A with its extensions, 8 random words of every encoding and
  every 65,537th word, canonical encodings written by the formatter with
  `.w` left out, IT excluded): first A32 56,753 agree, 386 differ, 2,185
  rejected; T32 10,939 agree, 379 differ, 1,361 rejected. After the Arm
  ARM's rules: A32 55,502 agree, 0 differ, 1,431 rejected; T32 9,841
  agree, 3 differ, 617 rejected (llvm-mc 24: the same but for the
  rejections, 1,432 and 639). The three: `fstmdbx r8!, {d23-d31}`, whose
  D bit LLVM's assembler drops for FLDMX/FSTMX lists from D16 up (LLVM's
  bug: ed287b13 is d7-d15); `mov lr, #35584`, which LLVM writes as MOVW
  once `.w` is left out; `vmvn.i32 d27, #0xffff`, which LLVM writes as
  the equivalent VMOV. The rejections are UNPREDICTABLE operands the
  syntax expresses and LLVM's assembler refuses (PC or SP operands, the
  base register in a list or as Rt, Rt odd, RdHi = RdLo, SBFX/UBFX past
  bit 31, a condition on ESB/TSB/CSDB or FP16 forms) and UDF.W with its
  `.w` left out. The disassembler (`tools/arm32/oracle.py`) agrees on
  every word both decode; those only LLVM decodes are generic LDC/STC,
  T32 STRD with PC, and UNPREDICTABLE words above (soft-failed: clamped
  lists, negative `#<fbits>`, `fpinst2` in lists).
- **Not done**: fuzzing (the target `arm32-encode` exists; the
  ThreadRipper runs it). CPSID/CPSIE and LDM (T1) now have 32-bit
  partners (LDM's writeback is implied by Rn not listed), and the
  `index_align` bits are UNDEFINED, not choices.

### WebAssembly and MSIL

- WebAssembly: `Encoding` holds each LEB128's width (relocatable objects
  pad to 5 bytes); indices are references (`Referent::Function`, ...);
  `br_table`'s targets boxed. Needs its decoder on the `Isa` interface
  first.
- MSIL: `br.s` and `br` are distinct opcodes; the assembler's relaxation
  picks. Tokens are references (`Referent::Token`). `switch` holds its
  targets.

#### As built (step 6, 2026-12-09)

- **WebAssembly on `Isa`.** `EncodedInstruction` is 36 bytes: the bytes
  (up to `MAX_LENGTH`, 29), how many it holds, a 16-bit `Opcode` (an
  index into the table of 611; `Opcode::new(prefix, code)` by a
  one-byte table, else a binary search) and the length. A `br_table`,
  typed `select` or `try_table` longer than 29 bytes holds its head (the
  opcode, block type and count); its bytes are the function's `Context`'s,
  which `context()` (one scan of the body after its locals) also fills
  with where each branch goes: a block's label to its `end`, a loop's to
  the `loop`, the function's to its last `end` (which returns); `if` when
  false past its `else` or to its `end`; `else` and a legacy `catch` to
  their block's `end`. Keyed by address, like T32's. Immediates are read
  on demand (`immediates()`, its vectors lazy iterators); decoding only
  validates and skips them. `Wasm` implements `Isa` (flow, `br_table`'s
  table targets, attributes: `nop`, the fences as barriers, the other
  atomics), `Format` and `Encode`. Fixed in the decoder: an `i64.const`'s
  10th byte's unused bits are checked (as an `i32.const`'s 5th's were);
  `br_on_cast` flags above 3 are rejected. The size crate's listing and
  xrefs match opcodes, not names.
- **WebAssembly `MachineInstruction`** (88 bytes, asserted) holds its
  bytes as it encodes (the `EncodedInstruction`, or for a long one a
  boxed copy) and any reference the bytes can't say: a relocation's
  symbol, an address, an index with an addend, its field written 0 at its
  width. One is inline; more (`call_indirect`'s type and table both
  relocated, `try_table`'s tags) and a long instruction's bytes are in a
  box, the only allocation. An index that is its own number
  (`Reference::index(Referent::Function(..))`: `Referent::number`,
  `Reference::own_value`, new in turbonop-isa) lives in the bytes: no
  resolver needed. Operands (`MachineOperand`: `Depth`, `Reference`,
  `Immediate`, `Offset`, `Alignment`, `Lane`, `Float32`, `Float64`,
  `Vector`, `Lanes`, `Block`, `Heap`, `Value`, `Catch`) are read from the
  bytes on demand; a memory access's are its alignment, its memory (a
  `Referent::Memory`, 0 included) and its offset. Indices are typed by
  space: function, type, table, memory, global, local, tag, data and
  element segment, field; one of another space is `InvalidOperands`.
  `Encoding` holds each LEB128's width where it isn't canonical (the
  prefixed opcode's number, each operand's, a `catch`'s depth, the
  vector's count; 4 operands inline). Canonical is the fewest bytes; a
  held reference's field is padded as relocatable objects pad: 5 bytes
  (10 for `i64.const`; a memory offset 5, as a 32-bit memory's: a 64-bit
  memory's relocation needs its width chosen). `Field` (2 bytes) is
  `Unsigned32`, `Unsigned64`, `Signed32` or `Signed64`, each with its
  width: the fields of `R_WASM_*_LEB`/`_SLEB` relocations. `padding` is
  `nop`s; `lengths` exact. A long instruction decoded without its
  function's context holds only its head and doesn't encode
  (`InvalidOperands`).
- **MSIL `MachineInstruction`** (72 bytes: the 16-byte `EncodedInstruction`
  with the operand's bytes as it encodes, `Option<Reference>`, and a
  `switch`'s boxed targets). Tokens, arguments and locals are references
  (`Referent::Token`, `Argument`, `Local`, by opcode: an argument's opcode
  refuses a local); a token `symbols.number` names otherwise is held, its
  bytes 0. A branch's target is `symbols.address`'s. `br.s` and `br` are
  distinct opcodes, kept as decoded; a short branch whose target is out
  of a byte's reach encodes as its long form (`Opcode::long_form`,
  `short_form`), so `lengths` is 2 to 5 and isa-code's relaxation settles
  it; a long one stays long (build the short form to let relaxation pick).
  Unresolved, a short branch's fixup is its byte. A `switch` holds its
  targets (`MachineInstruction::switch`); decoded without its method's
  context it knows none and doesn't encode. `Field` is `Branch8{next}`,
  `Branch32{next}` (from the next instruction; a `switch`'s targets from
  its end), `Token`, `Variable8`, `Variable16`. `padding` is `nop`s.
- **turbonop-isa**: the round-trip checks make room for an instruction's
  longest `lengths` (a long `br_table`, a `switch`).
- **Round trips.** WebAssembly (`tests/it/encode.rs`): 611 opcodes with
  representative immediates (every block, heap and value type form,
  memory arguments with and without a memory index, LEB128s minimal and
  padded, the prefixed opcode's number padded), 6,287 instructions, all
  decode; each exact, moved, exact with every number a relocation
  (held, fixups patched back), built again canonically (no longer, its
  encoding default), canonical and fixups checked, its encoding chosen
  again giving its bytes. Every LEB128 width of an index, `i32.const`,
  `i64.const` and memory offset. testdata/wasm's 11 modules and objects:
  2,406 instructions exact, sample.o's and data.o's 26 code relocations
  held as symbols and resolved back. MSIL (`tests/it/encode.rs`): 219
  opcodes, 455 instructions with representative operands (exact,
  canonical, moved, fixups); widening for every short branch; every
  method body of testdata/clr and System.Private.CoreLib (10.0.15):
  40,184 bodies, 649,070 instructions (49,153 branches) exact and built
  again the same. isa-code: every function body of testdata/wasm and
  every method body of testdata/clr disassembled and assembled to their
  bytes; `br.s` relaxed to `br` when a target is out of reach.
- **Oracle**: wabt 1.0.36's `wat2wasm` (`examples/wat2wasm_check.rs`, by
  hand in WSL; `--enable-all --no-check`), one module per canonical
  instruction: of 2,990 distinct canonical encodings, wat2wasm assembles
  2,568: 2,544 the same; 24 differ, all wabt's: a table index written as
  a signed LEB128 (`table.get 127` as `ff 00`; 18), a reference-typed
  block or `select` result without GC support (5), a tag index of
  u32::MAX (1). The 422 it can't assemble are what its parser lacks (82
  mnemonics: GC's types and instructions, f16, wide arithmetic,
  `throw_ref`, ...); LLVM's encodings of every instruction it knows
  already match (`tests/it/objdump.rs`, testdata/wasm/ops.wasm).
- **Throughput** (decode, alternating before and after, 3 runs each, ns
  per instruction): WebAssembly (testdata/wasm, 2,406
  instructions) 43.9–44.3 → 17.8–20.0, 27.6–33.5 with every immediate
  read (the old decoder parsed them eagerly and allocated for vectors);
  an earlier quiet pair 30.5–31.6 → 12.7–13.5. MSIL (testdata/clr and
  CoreLib, 649,070 instructions; its decoder unchanged) 20.0–25.9 before,
  21.6–24.6 after, 6 runs each: within the machine's noise.
- **Fuzz targets** `wasm-encode` and `msil-encode` (the input as code:
  every instruction exact, encoded elsewhere and unresolved, built again)
  exist; seeds replayed, not run on the laptop.
- **Not done**: a block type's type index stays a number
  (`BlockType::Index`), not a reference (no relocation names one);
  WebAssembly and MSIL in turbonop-isa-any (step 7).

### LLVM IR

No bytes: not an `Encode` implementor.

### Any instruction set

`turbonop-isa-any` dispatches; `turbonop-isa-code` holds code and sweeps
of any.

#### As built (step 7, 2026-12-10)

- **Two levels of dispatch, one enum.** `AnyIsa` has every instruction
  set that encodes: x86 (every mode), ARM64, `A32` and `T32`, RISC-V,
  LoongArch, PowerPC, MIPS, WebAssembly and MSIL (LLVM IR has no bytes).
  `Capabilities` is every trait, `Encode` now among them: `Encode +
  Assignments + Operands + Format`. Only x86, ARM64 and the TableGen
  family have them all, so a `Visit` (generic over `I: Capabilities`)
  runs through `AnyIsa::visit`, which returns `None` for the others; a
  `VisitEncode` (generic over `I: Encode`) runs on any through
  `AnyIsa::visit_encode`. Both pick the compiled copy once per buffer.
  `AnyField` is any instruction set's `Encode::Field` (A32's and T32's
  are one), for relocations out of code of any.
- **Configuration.** `Config::thumb` picks T32 for `Arch::Arm` (else
  A32); `Arch::Wasm32` and `Arch::Wasm64` are WebAssembly; `Arch::Msil` is
  new in turbonop-core (an image's machine doesn't say MSIL: its CLI
  header does).
- **Sweeps moved.** turbonop-flow's `Flow`, `Insn` (now
  `InstructionFlow`), `Mode`, `decodes`, `decode`, `decode_in`, `isa`,
  `sweep`, `sweep_in` and `delay_slots` are turbonop-isa-code's
  (`src/sweep.rs`), over `VisitEncode`. Flow's own 32-bit ARM paths
  (`decode_arm32`, `arm32_flow`, the odd-address special case in
  `sweep_in`) are gone: `isa(arch, mode, address)` makes A32 or T32 by
  the address's low bit, as ELF symbols say, and the sweep is the same
  generic code as every other's. What stays in turbonop-flow is control
  flow: `Edge`, `Block`, `blocks`, `branch_targets`. A sweep reads the
  code's context once (T32's IT blocks: an instruction in one is now
  conditional; WebAssembly's blocks; MSIL's `switch` tables); one
  instruction alone (`decode`) has an empty context, as flow's had for
  T32. A delayed branch's flow moves to its slot as the sweep goes (no
  second array). The flow tests moved with their expectations
  (`tests/it/sweep.rs`); `decodes(Wasm32)` is now true, and a T32 sweep's
  stop address is even.
- **Callers.** fingerprint, xref, size, the debugger's frames and paths,
  stackrabbit and the fuzzer take `Mode`, `Flow`, `InstructionFlow`,
  `decode` and `sweep` from turbonop-isa-code; fingerprint's and xref's
  generic paths now see A32/T32/WebAssembly/MSIL (`visit` is `None`, the
  match arm returns `false`) and keep their own Thumb scanners. size's
  listing asks each instruction set's own flow where it already holds
  the decoded instruction (x86, ARM64, A32/T32), instead of a second
  decode through the dispatcher per instruction. hexcavator,
  binary-diff and link verify call no sweep (their x86 and ARM64
  operand comparisons are their own); they build against the changes
  through size and xref.
- **Code of any instruction set.** `AnyCode` is one `Code<I>` per
  variant: `AnyCode::disassemble(&AnyIsa, bytes, place, first_label,
  symbols)` (in the context the bytes give) and `AnyCode::assemble(&AnyIsa,
  place, resolver)` (`Section<AnyField>`; another instruction set's
  code is `AssembleError::InstructionSet`), so a caller with an `Arch`
  and bytes round-trips without naming a type.
- **Moving code.** `relocate(isa, bytes, from, to)` (generic, and
  `any::relocate` through `AnyIsa`): disassembled with `Numeric`, so
  each reference holds (to the code's own instructions and bytes,
  labels that move with it; to anything else, the same address), and
  assembled at `to`. `from == to` is the round trip. T32's context is
  keyed by address, so `assemble_in_own_context` assembles again in the
  context of its own bytes until they hold (at most 8 times; once where
  the context is `()`).
- **`disassemble` labels every address in the code**, not only
  instructions' starts: one inside an instruction is its label and how
  far in (`addend`), one in bytes that didn't decode (a literal pool)
  splits them there, and the end has one. Before, a literal load from a
  pool that didn't decode kept the pool's absolute address and didn't
  move with the code.
- **Round trips through `AnyIsa`** (`tests/it/any.rs`): every code
  section of 22 testdata images (x86 and x64 PE and ELF, ARM64 both byte
  orders, A32, T32 ELF and PE, RISC-V 32 and 64, LoongArch 32 and 64,
  PowerPC 32, 64 and 64le, MIPS, mipsel, MIPS64el, microMIPS both byte
  orders, PIC MIPS), every function body of testdata/wasm, every method
  body of testdata/clr: assembled where it was, exactly; relocated in
  place, exactly; moved (by a page; 32-bit ARM's by 64 bytes, as a
  literal load's pool in another section stays in reach; WebAssembly's
  and MSIL's by 64 KiB), the same length, the same instructions and flow,
  branches into the code moved with it and others where they were. T32
  code with an IT block moved to three places gives its bytes.
- **Throughput** (`examples/sweep_throughput.rs`: every code section
  of 13 testdata images swept, restarted past each stop, about 4 million
  instructions a round, best of 5 rounds; the old flow build and the new
  alternated 6 times on the laptop; ns per instruction, best and median
  of the 6): every one as fast or faster: the second array
  of delay-slot flags gone, and 32-bit ARM on the generic path (T32's
  now reading its IT blocks too). Sweeps run one buffer per thread, as
  before; their callers (size's listings, xref's and fingerprint's
  passes) spread functions over the cores.

  | Image | Instruction set | before (best, median) | after (best, median) |
  |---|---|---|---|
  | binary-diff/incremental/inc.exe | x64 | 52.97, 55.22 | 51.67, 54.53 |
  | SizeBenchV2...Tests.Zig.exe | x64 | 59.40, 62.26 | 58.70, 61.72 |
  | x86fpo/frames-fp.exe | x86 | 56.61, 59.70 | 55.97, 58.35 |
  | arm32/program.exe | T32 | 16.26, 17.21 | 12.95, 13.42 |
  | elf/program-thumb-linux-gnueabihf | T32 | 17.35, 18.37 | 16.03, 16.69 |
  | elf/program-arm-linux-gnueabihf | A32 | 19.53, 20.28 | 16.33, 17.07 |
  | elf/program-aarch64-linux-gnu | ARM64 | 34.37, 35.12 | 31.25, 32.36 |
  | elf/program-riscv64-linux-gnu | RV64 | 153.12, 160.45 | 151.70, 158.48 |
  | elf/program-loongarch64-linux-gnu | LA64 | 57.71, 61.02 | 57.42, 60.74 |
  | elf/program-powerpc64-linux-gnu | PPC64 | 281.60, 296.18 | 277.20, 288.19 |
  | elf/program-powerpc64le-linux-gnu | PPC64LE | 239.60, 252.60 | 236.93, 245.20 |
  | elf/program-mips-linux-gnu | MIPS32 | 52.46, 55.59 | 43.72, 45.52 |
  | elf/program-mipsel-micromips-linux-gnu | microMIPS | 56.64, 59.22 | 47.78, 49.74 |

  (The small images' sweeps stop often, at data: their numbers include
  each restart's allocation and context, which is why RISC-V's and
  PowerPC's are high.)
- **Not done**: no recursive (control-flow-following) sweep: flow had
  only the linear one. hexcavator's `/disasm`, binary-diff's and link
  verify's x86/ARM64 comparisons, and size's listings still match on
  the architecture for their text and operands (they need no sweep);
  xref's and fingerprint's Thumb scanners still read encodings by name,
  until 32-bit ARM has `Assignments`.

## Testing, shared

A test-support module in `turbonop-isa` (behind a `testing` feature):

- `check_exact(isa, bytes)`: decode → machine instruction → encode == bytes, with
  the trivial symbolizer and its resolver.
- `check_canonical(isa, op)`: encode → decode → machine instruction == op (default
  `Encoding`).
- `check_moved(isa, bytes, from, to)`: encoded elsewhere with the same
  references, it decodes to the same machine instruction.
- `check_fixups(isa, op)`: with nothing resolved, the fixups say exactly
  where each reference's bits are (patching their values in gives the
  resolved encoding).
- exhaustive runners for fixed-width spaces, sharded across every core,
  for the ThreadRipper at idle priority;
- fuzz targets in `apps/fuzz` per instruction set: bytes → exact round
  trip; arbitrary machine instruction → no panic, and a canonical round trip when
  it encodes.

## Plan

In order; each a PR, CI green, callers updated in the same PR. Times are
agent time.

| # | Piece | Agent time | What gates it |
|---|---|---|---|
| 0 | `turbonop-isa`: `Encode`, `EncodeError`, `Encoded`, `Field`, references and handles (today's `Reference` and `IndexSpace` folded in, formatters and callers updated); test support; isa.md's rules extended | ½–1 day | the fold's callers |
| 0b | `Instruction` → `EncodedInstruction` in `Isa` and every instruction set's crate and caller (done) | hours | |
| 1 | ARM64: typed named operands (no `Name(&str)`), references, generator inverses, `Encode`; exhaustive round trip; llvm-mc check (built: see [As built](#as-built-step-1-2026-12-08); the full 2³² run is the ThreadRipper's) | 1–2 days | the exhaustive run; llvm-mc disagreements |
| 2 | `turbonop-isa-code`: code, `disassemble`, `assemble` (labels, relaxation, padding, relocations out); first on ARM64 | 1–2 days | 1 |
| 3 | x86 CPUs: a CPU level (8086 → x86-64 v4) and feature set on the decoder, from XED's ISA sets and chip models; generation-dependent encodings (8086's `pop cs`, 286/386 `loadall`, `umov`); missing opcodes (`ud1`, `ud0`, `int1`, `salc`, `mcommit`, AMX-TRANSPOSE, what else XED has); vendor sets (PadLock, Cyrix) | 1–2 days | XED as the oracle |
| 3a | x86: `EncodedInstruction` to the common shape (measured: no regression); `MachineInstruction` with exact `Encoding`, references, exact round trip over corpus and fuzzing, all three modes (built: see [As built](#as-built-steps-3a-and-3b-2026-12-09)) | 2–3 days | fuzz time; legacy oddities (3DNow!, `moffs`, far pointers) |
| 3b | x86: canonical selection, VEX/EVEX/APX choices, checked against llvm-mc and XED (built, as 3a) | 2–3 days | oracle disagreements, one by one |
| 4 | TableGen family: `EncodedInstruction` to the common shape; one encoder for RISC-V, LoongArch, PowerPC, MIPS; RVC `compress` (built: see [As built](#as-built-step-4-2026-12-08); the full 2³² runs are the ThreadRipper's) | 1–2 days | exhaustive runs |
| 5 | 32-bit ARM: `EncodedInstruction` to the common shape, on `Isa`, then `Encode` (built: see [As built](#as-built-step-5-2026-12-09); the full 2³² A32 run is the ThreadRipper's) | 1–2 days | IT-block context |
| 6 | WebAssembly: `EncodedInstruction` to the common shape, on `Isa`, then `Encode`; MSIL `Encode` (built: see [As built](#as-built-step-6-2026-12-09)) | 1 day | |
| 7 | `turbonop-isa-any`: `Encode` in `Capabilities`; the sweeps into `turbonop-isa-code` (built: see [As built](#as-built-step-7-2026-12-10)) | hours | all of the above |
| 8 | Raising and the program model: see [raising.md](raising.md) | its own design doc | 0–2, 7 |

3a and 4 are independent and can run side by side once 1 has settled
the trait. The real bottlenecks are oracle triage (every llvm-mc
difference needs a verdict: ours wrong, theirs a preference, or a
choice to record) and CI's queue, not code volume.

## Decided (2026-12-08)

- Hand-built machine instructions encode canonically; decoded ones exactly.
- Machine instructions use each instruction set's rich, typed operands.
- No absolute addresses: operands that name things hold references.
- Referents are strongly typed: one newtype handle per kind, no generic
  parameter on `MachineInstruction`.
- Today's `Reference` and `IndexSpace` fold into `Referent`.
- No asymmetry: each layer holds both directions.
- Canonical starts as llvm-mc's choices; not a rule: a better encoding
  found for an instruction replaces it.
- Encoding choices are preferences: widened silently after an edit,
  with a strict mode for tests.
- Every instruction set's `EncodedInstruction` has the same shape (bytes,
  opcode, packed parse facts; operands lazy; size asserted), measured
  for no regression.
- The editable value is `MachineInstruction` (LLVM's `MCInst`); what
  was `Instruction` is `EncodedInstruction` (it is what decoding and
  encoding both give: an encoding), in its own step.
- `turbonop-isa-code` holds code, `disassemble` and `assemble`;
  `crates/analysis/code` is now `crates/analysis/flow` (done); its
  `Arch`-dispatched sweeps move into `turbonop-isa-code` once every
  instruction set encodes (step 7).
