# Encoding: from operations back to bytes

A design and plan for assemblers in `crates/isa`: every instruction set
that decodes can also encode, through one interface, with x86 (16-, 32-
and 64-bit) and ARM64 first. Text is out of scope: we assemble typed
values, not source. A parser can come later, on top.

Read [isa.md](isa.md) first: everything here extends its traits and keeps
its rules (no strings at run time, no allocation per instruction, tables
checked in, no panics, an oracle for everything).

## What we want

1. **Decode, edit, encode.** Bytes decode to an instruction; an
   instruction gives an *operation*: a value with its opcode and typed
   operands, which a caller can change; an operation encodes back to
   bytes.
2. **Exact round trip.** For every byte sequence that decodes, encoding
   its operation, at the same address, gives the same bytes: redundant
   prefixes, padded LEB128s, non-preferred forms and should-be bits
   included. Tested exhaustively where the space allows.
3. **Canonical encoding.** An operation built by hand encodes the way the
   reference assembler (llvm-mc) encodes it: the shortest form, LLVM's
   choice among equals.
4. **Moving code is re-encoding it.** Addresses in an operation are
   absolute. Encoding at another address recomputes every PC-relative
   field, or says which doesn't fit. This is the primitive a rewriter, a
   linker's thunks and incremental patching need.
5. **One interface.** The same trait, the same verbs and the same error
   type for every instruction set; generic tools (`fn relocate<I:
   Encode>`) are written once.

## Terms

The doc's [goals](isa.md#goals) already reserve *lift* and *lower* for
the semantics layer's IR (instructions as expressions), so this layer
uses other words:

| Term | Meaning |
|---|---|
| decode | bytes → `Instruction` (exists) |
| instruction | a small `Copy` value holding its bytes (exists) |
| operation | an instruction set's own typed value: opcode, operands, encoding choices; no bytes, no address |
| `operation` | `Instruction` → `Operation` |
| encode | `Operation` → bytes, at an address |
| assemble | encode, then decode: `Operation` → `Instruction` |

The name *operation* is the one decision here most worth a second look
(see [questions](#questions)). If it stays, `BinaryOperation` (in
`value.rs`) becomes `BinaryOperator`, so that the term means one thing.

## The interface

In `turbonop-isa`, next to `Isa`:

```rust
/// Instructions as values that can be built, changed, and encoded.
pub trait Encode: Isa {
    /// An instruction as a value: its opcode, its operands (typed, the
    /// instruction set's own), and how it's encoded where there's a
    /// choice. Addresses in it are absolute.
    type Operation: Clone + Eq + Hash + Debug + Send + Sync;

    /// `i` (at `address`) as an operation: encoding it at `address`
    /// gives `i`'s bytes.
    fn operation(&self, cx: &Self::Context, i: &Self::Instruction, address: u64)
        -> Self::Operation;

    /// Writes `op`, at `address`, to the start of `out`; its length.
    ///
    /// # Errors
    ///
    /// [`EncodeError`]: `out` is too short; no encoding of the opcode
    /// takes these operands; an operand is out of range (a branch too
    /// far, an immediate too wide) or misaligned; or the configuration
    /// (mode, features) lacks the instruction.
    fn encode(&self, cx: &Self::Context, op: &Self::Operation, address: u64, out: &mut [u8])
        -> Result<Encoded, EncodeError>;

    /// `op` encoded at `address`, as an instruction (every query works
    /// on it).
    fn assemble(&self, cx: &Self::Context, op: &Self::Operation, address: u64)
        -> Result<Self::Instruction, EncodeError> {
        // Default: encode into a MAX_LENGTH buffer, decode it.
    }

    /// The shortest padding of `len` bytes that does nothing (multi-byte
    /// NOPs on x86; `nop`s on fixed-width sets), at `address`.
    fn padding(&self, cx: &Self::Context, len: usize, address: u64, out: &mut [u8])
        -> Result<(), EncodeError>;
}
```

`EncodeError` mirrors `DecodeError`:

```rust
#[non_exhaustive]
pub enum EncodeError {
    /// `out` is shorter than the encoding: at least `needed` bytes.
    Truncated { needed: u32 },
    /// No encoding of this opcode takes these operands (kinds, widths,
    /// a register of the wrong class, a combination the set forbids).
    InvalidOperands,
    /// Operand `operand` doesn't fit its field: a branch's target too
    /// far, an immediate too wide, a displacement outside disp32.
    OutOfRange { operand: u8 },
    /// Operand `operand` isn't aligned as its field requires.
    Misaligned { operand: u8 },
    /// Encodable, but not in this configuration (mode, features).
    Unsupported,
}
```

`Encoded` is the length and where the address-bearing fields are:

```rust
pub struct Encoded {
    pub len: u32,
    /// Each field holding an address (a branch's offset, an `adrp`'s
    /// page, a RIP-relative displacement): its operand, its kind, its
    /// byte offset. At most two (x86: a RIP-relative operand and a
    /// branch don't occur together; ARM64's `adrp` is one).
    pub fields: Fields,
}
```

Each field's kind is a small enum in `turbonop-isa` (`Relative { bits,
shift, from }`, `PageRelative`, `Absolute { bits }`, `Leb128 { padded }`
...), not a relocation type: the format crates map kinds to ELF, COFF
and Mach-O relocations. That keeps the layering (a decoder never knows
its container) and gives an object writer and turbolink's patcher what
they need without re-deriving bit layouts.

`Context` is passed as everywhere else: Thumb's IT state decides whether
a 16-bit encoding sets the flags; nothing else needs it today.

## The operation type

Each crate defines its `Operation`. The common shape:

```rust
pub struct Operation {
    pub opcode: Opcode,
    operands: Operands,      // the crate's rich, typed operands
    pub encoding: Encoding,  // choices where bytes differ but meaning doesn't
}
```

- **Operands are the crate's rich ones**, not the common
  `turbonop_isa::Operand<R>` (which is lossy: `Other`). Each crate's
  `detailed_operands` type becomes constructible and complete: every
  value an encoding can hold is representable, nothing is a string.
  ARM64's `OperandKind::Name(&'static str)` (barrier options, prefetch
  operations, SVE patterns, system operations) becomes typed enums
  first.
- **Addresses are absolute**: a branch's target, an `adr`'s address, a
  RIP-relative operand's address (x86's `Memory` today holds the offset
  from the next instruction; the operation holds the address, `Base::Pc`
  as the common form already does).
- **`Encoding` records choices**, with `Default` meaning canonical. What
  it holds is per instruction set (below). `operation()` fills it so the
  round trip is exact; a caller who builds an operation leaves it
  default, or keeps a decoded one's to keep its form. Choices are
  preferences: one that can no longer hold after an edit (a disp8 whose
  displacement grew) is widened to the canonical one. A strict mode for
  tests (`Encoding::exact()`) makes that an error instead.
- **Construction checks.** `Operation::new(opcode, &[operands])` returns
  `Result`, checking kinds against the opcode's template; `encode` checks
  everything again (an operation built from fields isn't trusted). No
  input panics an encoder: fuzzed.
- **Size.** Copy and small where the set allows (asserted with
  `size_of`). CIL's `switch` and WebAssembly's `br_table` hold their
  tables boxed: the documented exception to no allocation, and only for
  those.
- **Opcode means the same as in decoding.** ARM64's opcode is an encoding
  (an alias is its own: `mov` encodes as `orr`'s bits), TableGen's an
  LLVM instruction (`C_ADDI` apart from `ADDI`), x86's a mnemonic
  (encoders choose the form by the operands, as an assembler does; the
  form chosen in decoding is a choice in `Encoding`).

## Generic tools on top

Written once, over `Encode` (and `Operands`, `Registers`):

- `relocate(code, from, to)`: decode each instruction, re-encode at the
  new address; report what no longer fits.
- `map_registers(op, f)`: a later trait method, for register renaming.
- `retarget(op, target)`: change a direct branch's target (via the
  common view: the operand that is `Operand::Target`).
- Round-trip checkers used by every crate's tests (below).

An assembler of whole functions (labels, sections, branch relaxation,
alignment, relocations out) is a layer above, `turbonop-asm`, designed
after the first two encoders exist. It uses `Encoded::fields` and
`padding`; the ISA layer encodes one instruction at a time and stays
free of symbols.

## Per instruction set

### ARM64 (first)

Tables already have, for each encoding, `mask`/`value`, its symbols as
bit pieces (`Piece::Bits`/`Piece::Lit`), conditions (`when`), table
lookups, should-be bits, and alias links. Encoding inverts each symbol:

- the generator (`tools/isa-gen/src/arm64.rs`) emits, per symbol, its
  inverse: a field written as is, a scaled or offset immediate, a table
  looked up backwards, a logical immediate (the bitmask encoder), an
  8-bit float, a register number with its class's rules (`sp` vs `xzr`);
- the word is `value | fields`; `encode` checks `ne` pairs and the
  UNDEFINED conditions (so the word decodes back to the same opcode);
- `Encoding` holds the should-be bits (`should.0`'s bits, as decoded),
  so CONSTRAINED UNPREDICTABLE words round-trip.

Evidence: **every** 32-bit word that decodes round-trips (2³² words: a
few minutes across the ThreadRipper's cores, at idle priority); each
encoding's operands sampled and checked against `llvm-mc
-triple=aarch64 -show-encoding` on the formatted text.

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
   tuple), then immediates (`ImmSx8` vs `Imm`, as the form says), then
   3DNow!'s suffix opcode.

`Encoding` holds what a decode can't otherwise reproduce: the legacy
prefix bytes in order (redundant and ignored ones included), the form,
REX's presence and ignored bits, VEX2/VEX3, the displacement width, a
SIB without an index, ignored ModRM bits and EVEX bits. It is read from
the instruction's bytes, which `Instruction` keeps.

Evidence: exact round trip on every instruction of the golden and
corpus files and under the fuzzer (the space isn't enumerable);
generated operations per form in each mode, canonical bytes against
`llvm-mc -x86-asm-syntax=intel -show-encoding` (and XED's encoder,
Apache-licensed, as a second oracle where they differ).

This is the largest piece: about as much code as the decoder.

### TableGen family (RISC-V, LoongArch, PowerPC, MIPS)

One encoder in `turbonop-tablegen` covers all four. Each `Op` lists its
`fields` (instruction bit, field bit, length), already invertible; each
`Decode` kind gets its inverse (`RegSimple`: number minus base; `SImm`:
range check; `RegS07`, `VMask`...). The word is `inst.value | fields`.

- RISC-V compressed instructions are opcodes of their own; a
  `compress(op)` helper inverts the `Uncompress` table for callers who
  want the short form.
- Aliases are print-only there: an operation is always the real
  instruction.
- MIPS delay slots are the caller's business (two operations).

Evidence: exhaustive for every 16-bit space, and for each 32-bit space
(2³² words per configuration); llvm-mc on samples.

### 32-bit ARM (A32, T32)

The same approach as ARM64 over its own tables. T32 narrow/wide is a
choice in `Encoding` (`.n`/`.w`); inside an IT block (the `Context`) a
16-bit encoding's flag setting differs, so `encode` takes `cx`. Needs
its decoder on the `Isa` interface first (it isn't yet).

### WebAssembly and CIL

Opcodes and immediates: small encoders.

- WebAssembly: `Encoding` holds each LEB128's width (relocatable objects
  pad to 5 bytes); `br_table`'s targets boxed. Needs the decoder on the
  `Isa` interface first.
- CIL: `br.s` and `br` are distinct opcodes (as in decoding);
  `relax_branches` in the generic layer picks the short one when it
  fits. `switch` holds its targets.

### LLVM IR

No bytes: not an `Encode` implementor. A bitcode writer belongs with the
format.

## Testing, shared

A test-support module (`turbonop-isa`'s `testing` feature, or a small
crate) with:

- `check_exact(isa, bytes)`: decode → operation → encode == bytes.
- `check_canonical(isa, op)`: encode → decode → operation == op (with
  default `Encoding`).
- `check_relocation(isa, bytes, from, to)`: encoded elsewhere, every
  absolute address in the operation is unchanged.
- exhaustive runners for fixed-width spaces, sharded across every core
  (rayon), meant for the ThreadRipper at idle priority;
- fuzz targets in `apps/fuzz` per instruction set: bytes → exact round
  trip; arbitrary operation → no panic, and canonical round trip when it
  encodes.

## Plan

In order; each a PR, CI green, callers updated in the same PR. Times are
agent time.

| # | Piece | Agent time | What gates it |
|---|---|---|---|
| 0 | `Encode`, `EncodeError`, `Encoded`, field kinds, test support; isa.md's rules extended | hours | naming decisions below |
| 1 | ARM64: typed named operands (no `Name(&str)`), absolute addresses, generator inverses, `Encode`; exhaustive round trip; llvm-mc check | 1–2 days | the exhaustive run on the ThreadRipper; llvm-mc disagreements |
| 2a | x86: `Operation` with exact `Encoding`, exact round trip over corpus and fuzzing, all three modes | 2 days | fuzz time; legacy oddities (3DNow!, `moffs`, far pointers) |
| 2b | x86: canonical selection, VEX/EVEX/APX choices, checked against llvm-mc and XED | 2–3 days | oracle disagreements to classify, one by one |
| 3 | TableGen engine encoder: RISC-V, LoongArch, PowerPC, MIPS; RVC `compress` | 1 day | exhaustive runs (four sets, several configurations) |
| 4 | 32-bit ARM on `Isa`, then `Encode` | 1–2 days | IT-block context |
| 5 | WebAssembly on `Isa`, then `Encode`; CIL `Encode` | 1 day | |
| 6 | `turbonop-isa-any`: `Encode` in `Capabilities`; generic `relocate`, `retarget` | hours | all of the above |
| 7 | `turbonop-asm`: functions, labels, relaxation, relocations out | separate design | 1–2 |

2a and 3 are independent and can run side by side once 1 has settled
the trait. The real bottlenecks are oracle triage (every llvm-mc
difference needs a verdict: ours wrong, theirs a preference, or a
choice to record) and CI's queue, not code volume.

## Questions

1. **The name.** `Operation` for the editable value (and
   `BinaryOperation` → `BinaryOperator`)? Others considered:
   `MachineInstruction` (long), `Draft`, `Form` (x86 uses *form* for
   its table entries).
2. **Canonical means llvm-mc's choices**, for every set (it's the oracle
   we have for all of them; MASM and armasm64 only for two)? Where
   Microsoft's tools choose differently, a second canonical flavour can
   be added later as an option.
3. **Choices are preferences** that widen silently after an edit, with a
   strict mode for tests; or errors by default?
4. **x86's `Instruction`** is a fully decoded object (five operands
   inline; it has no `size_of` assertion, against isa.md's rule);
   ARM64's is 6 bytes. With `Operation` as the owned, rich form, x86's instruction
   could become a raw view (bytes, form, sizes) and operands be read
   lazily, as everywhere else: the open trade-off in the architecture
   review. Measure after 2a and decide then?
