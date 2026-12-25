# The instruction-set layer

How `crates/isa` is built: what every instruction set's crate offers, and
the conventions they share. `turbonop-isa` (`crates/isa/core`) holds the
traits; this says how crates implement them.

## Goals

Tools are written once, over any instruction set: sweeps, control-flow
graphs, cross-references, fingerprints, diffs, listings; and later
lifters into an IR, decompilers, lowering from the IR, assemblers, and
binary rewriters. Adding an instruction set means writing its crate, not
editing the tools.

## Layers

| Layer | Per instruction set | General |
|---|---|---|
| `turbonop-isa` | | the traits; flow, registers, memory, operands, text |
| each ISA's crate | decode, encode, effects, memory, operands, text; later parse | |
| `turbonop-isa-any` | | one enum over every ISA: dispatch once per buffer |
| semantics (later) | each instruction as IR, generated from formal specifications where they exist (Arm's ASL, RISC-V's Sail) | the IR |
| analysis | ABIs (per platform) | CFG, SSA, data flow, stack machines lifted to registers |
| decompiler, rewriter (later) | instruction selection, encoding choice | everything else |

A layer depends only on those above it in this table. A decoder never
depends on a container format: what an instruction names in its
container (a .NET token, a WebAssembly index, a symbol) is resolved by a
[`Names`] the format crate implements; what an encoded number refers
to, by a [`Symbolizer`], and what a reference's value is, by a
[`Resolver`].

## The traits

- `Isa` (everyone): `decode`, `bytes`, `len`, `opcode`, `flow`,
  `table_targets`, `attributes`, and `context` (a function's pre-scan,
  `()` for most).
- `Registers`: every register read and written, explicit and implicit,
  typed (the ISA's own `Register`), with how a write treats the rest of
  its storage.
- `Memory`: every memory access, explicit and implicit, typed (base,
  index, displacement, segment, write-back, size).
- `Operands`: the explicit operands in a common form; each ISA's richer
  form is its own crate's, used directly by ISA-specific code.
- `Format`: text as classified tokens, in one of the ISA's syntaxes.
- `Assignments`: what each instruction computes: each write's value as
  an expression over the registers and memory before it (a term, a
  binary operator of two, a memory operand's address, a load), to a
  register, memory, or the PC (an indirect target). Only exact values,
  of writes it always makes; what it doesn't list is unknown. The first
  slice of the semantics layer: enough to follow constants and
  addresses through registers, and to say where a written value comes
  from.
- `Encode`: machine instructions, instructions as values that can be
  built, changed and encoded (see [isa-encoding.md](isa-encoding.md)).
  Each number that names something is a [`Reference`]: what it names
  (a typed `Referent`) and which value of it, never an address.
- Later: stack effects (WebAssembly, MSIL, JVM), parsing.

## What answers, by instruction set

Every native instruction set has every trait above; WebAssembly and MSIL,
whose operands are on a stack, have `Isa`, `Format`, and `Encode`, and
analyses of their own. (`turbonop_isa_any::AnyIsa::visit` hands an analysis
whichever it is.)

| | x64, x86 | ARM64 | A32, T32 | MIPS | PowerPC | RISC-V | LoongArch |
|---|---|---|---|---|---|---|---|
| Size of an access (`MemoryAccess::size`) | yes | yes, but SVE's and SME's | yes | yes | yes | yes | yes |
| References (`turbonop-xref`) | yes | yes | yes | yes | yes | yes | yes |
| ... from | RIP, constants, `ebx` | `adrp` | literal pools, `movw` and `movt`, the PC | `$gp`, `$t9` | `r2`, `r12`; 32-bit: `r30` | `auipc`, `gp` | `pcalau12i`, `pcaddi` |
| Masked in fingerprints and diffs: an address's parts | yes | yes | yes | yes | yes | yes | yes |
| Functions of a stripped image | yes | yes | yes | yes | yes | yes | yes |
| Libraries loaded by name (`deps --dynamic`) | yes | yes | yes | yes | yes | yes | yes |
| Why two copies differ (a field, a branch's distance) | yes | yes | yes | yes | yes | yes | yes |
| Unnamed data charged to the code that refers to it (`size`) | yes | yes | yes | yes | yes | yes | yes |

What an image must say for that, and what is weaker without it:

- **32-bit ARM**: which code is T32. A symbol, a pointer, and an entry
  point say it by an odd address, and a `bl` or `blx` by its kind
  (`turbonop_image::ThumbCode`); with no symbols, how each function is
  reached says it, or else how its code looks. An address is odd for T32 everywhere here, as in a
  register. Big-endian images' code is little-endian if they were linked so
  (BE8), and the listing has no disassembler for those that weren't (BE32).
- **MIPS**: `$gp`'s value, from `.reginfo`, `.MIPS.options`, or `_gp`. The
  symbols whose addresses the loader puts in the global offset table are
  named by no relocation, but by the table's order.
- **64-bit PowerPC**: `r2`'s value is taken to be 32 KiB into `.got`, as
  its ABIs have it. (GNU's linker gives a program too large for one table
  several, each function's own; a function that computes its own is still
  read with this one.) ELFv1's symbols name descriptors
  (`.opd`), not code: a function there isn't tied to its name.
- **32-bit PowerPC**: a linker's stub in position-independent code reads the
  import's slot from its caller's `r30`, and is followed from there.
- **RISC-V**: `gp`'s value, from `__global_pointer$`; without it, what a
  linker relaxed to `gp` isn't seen.

`testdata/alike` is one program built for all of them, whose references,
functions without symbols, and differences after a change are to be the
same (its README names the tests).

## Rules

- **No strings at run time.** Opcodes, registers, operand slots, fields,
  and features are numbers (generated enums and constants). Strings
  appear only in formatting, and in parsing user input once at the
  boundary (a feature list on a command line, assembly text). Never
  `operand("rs1")`, `field("imm12")`, `contains("64bit")`, or a match
  on a mnemonic.
- **Encoded instructions are values that hold their bytes** (`EncodedInstruction`). `Copy`, small (a
  `size_of` assertion says how small), and decoding then re-encoding one
  gives the same bytes. Operands are read from the bytes when asked. An
  instruction doesn't hold its address; queries that need it take it.
- **Effects are complete.** Every implicit register (flags, the stack
  pointer, link registers) and every implicit memory access is reported;
  an instruction whose effects aren't all known says so
  (`Attributes::UNMODELED`). Effects are checked against an oracle.
- **Addresses are typed as addresses.** A branch's target, a
  PC-relative address, an absolute address in an instruction: each is an
  `Operand::Target`, `Operand::Address`, or a `Base::Pc`/`Base::None`
  memory access, never a bare immediate. Rewriting depends on it.
- **No allocation per instruction.** Lists are iterators; text goes to a
  `TokenSink`.
- **Generated tables are checked in**, never generated by `build.rs`:
  build time matters more than anything a build script would save. The
  generator lives in `tools/<isa>/`, and the generated file's first lines
  say which generator and which source (and version) made it, and not to
  edit it.
- **Decoders don't panic** on any bytes, and are fuzzed (`apps/fuzz`).
- **Encoders round-trip.** Every instruction that decodes encodes back
  to its bytes exactly, and a machine instruction built by hand encodes
  canonically and decodes back to itself: `turbonop_isa::testing`'s
  checks, run exhaustively where the space allows. Encoders don't panic
  on any machine instruction.

## Crate conventions

- Crate `turbonop-<isa>` in `crates/isa/<isa>`; `#![no_std]` with
  `alloc`; `#![warn(missing_docs)]`.
- The crate's documentation says what it decodes, what it doesn't, which
  oracle it matches, and where its tables come from.
- Files: `lib.rs` (the `Isa` value and re-exports), `decode.rs`,
  `register.rs`, `operand.rs`, `access.rs` (registers and memory),
  `flow.rs`, `format.rs`, `tables.rs` (generated); more as an ISA needs.
- Tests: one integration binary, `tests/it/main.rs` and its modules (one
  binary links once), golden files in `tests/data/`; and `[lib] test =
  false`, so that `cargo test` doesn't build the crate a second time
  (`hexcavator`'s tests check that such a crate has no unit tests). Unit
  tests (`src/tests.rs`, the lib's tests on) only for what can't be
  reached from outside.
- Licenses of what tables are generated from (`LICENSE-LLVM`,
  `LICENSE-ARM`, `NOTICE-XED`) at the crate's root, and in its
  `license` field.

[`Names`]: ../crates/isa/core/src/format.rs
[`Symbolizer`]: ../crates/isa/core/src/encode.rs
[`Resolver`]: ../crates/isa/core/src/encode.rs
[`Reference`]: ../crates/isa/core/src/reference.rs
