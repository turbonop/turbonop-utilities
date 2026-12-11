//! Code of whichever instruction set an [`AnyIsa`] is: disassembled and
//! assembled without naming the instruction set's types, dispatched once
//! per buffer.

use alloc::vec::Vec;

use turbonop_isa::{Encode, Isa, Resolver, Symbolizer};
use turbonop_isa_any::{AnyField, AnyIsa};

use crate::{AssembleError, Code, Relocation, Section};

/// Code ([`Code`]) of one of the instruction sets an [`AnyIsa`] can be.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyCode {
    /// x86's.
    X86(Code<turbonop_x86::X86>),
    /// ARM64's.
    Arm64(Code<turbonop_arm64::Arm64>),
    /// A32's.
    A32(Code<turbonop_arm32::A32>),
    /// T32's.
    T32(Code<turbonop_arm32::T32>),
    /// RISC-V's.
    RiscV(Code<turbonop_riscv::RiscV>),
    /// LoongArch's.
    LoongArch(Code<turbonop_loongarch::LoongArch>),
    /// PowerPC's.
    PowerPc(Code<turbonop_powerpc::PowerPc>),
    /// MIPS's.
    Mips(Code<turbonop_mips::Mips>),
    /// WebAssembly's.
    Wasm(Code<turbonop_wasm_isa::Wasm>),
    /// CIL's.
    Cil(Code<turbonop_cil::Cil>),
}

/// Runs `$body` with `$isa` the instruction set `$any` (an [`AnyIsa`]) is
/// (and `$variant` its [`AnyCode`]'s variant).
macro_rules! each_isa {
    ($any:expr, |$isa:ident| $body:expr) => {
        match $any {
            AnyIsa::X86($isa) => $body,
            AnyIsa::Arm64($isa) => $body,
            AnyIsa::A32($isa) => $body,
            AnyIsa::T32($isa) => $body,
            AnyIsa::RiscV($isa) => $body,
            AnyIsa::LoongArch($isa) => $body,
            AnyIsa::PowerPc($isa) => $body,
            AnyIsa::Mips($isa) => $body,
            AnyIsa::Wasm($isa) => $body,
            AnyIsa::Cil($isa) => $body,
        }
    };
    ($any:expr, |$isa:ident, $variant:ident| $body:expr) => {
        match $any {
            AnyIsa::X86($isa) => {
                use AnyCode::X86 as $variant;
                $body
            }
            AnyIsa::Arm64($isa) => {
                use AnyCode::Arm64 as $variant;
                $body
            }
            AnyIsa::A32($isa) => {
                use AnyCode::A32 as $variant;
                $body
            }
            AnyIsa::T32($isa) => {
                use AnyCode::T32 as $variant;
                $body
            }
            AnyIsa::RiscV($isa) => {
                use AnyCode::RiscV as $variant;
                $body
            }
            AnyIsa::LoongArch($isa) => {
                use AnyCode::LoongArch as $variant;
                $body
            }
            AnyIsa::PowerPc($isa) => {
                use AnyCode::PowerPc as $variant;
                $body
            }
            AnyIsa::Mips($isa) => {
                use AnyCode::Mips as $variant;
                $body
            }
            AnyIsa::Wasm($isa) => {
                use AnyCode::Wasm as $variant;
                $body
            }
            AnyIsa::Cil($isa) => {
                use AnyCode::Cil as $variant;
                $body
            }
        }
    };
}

/// A section of one instruction set, its fields as any's.
fn any_fields<F: Copy>(section: Section<F>, field: fn(F) -> AnyField) -> Section<AnyField> {
    Section {
        bytes: section.bytes,
        labels: section.labels,
        relocations: section
            .relocations
            .into_iter()
            .map(|r| Relocation {
                offset: r.offset,
                fixup: turbonop_isa::Fixup {
                    offset: r.fixup.offset,
                    field: field(r.fixup.field),
                    operand: r.fixup.operand,
                    reference: r.fixup.reference,
                },
            })
            .collect::<Vec<_>>(),
    }
}

impl AnyCode {
    /// `bytes`, at `place`, as `isa`'s code: [`disassemble`](crate::disassemble)'s,
    /// in the context `bytes` give (T32's IT blocks, WebAssembly's
    /// blocks, CIL's `switch` tables).
    // (Most instruction sets' context is `()`.)
    #[allow(clippy::let_unit_value)]
    pub fn disassemble<S: Symbolizer + ?Sized>(
        isa: &AnyIsa,
        bytes: &[u8],
        place: u64,
        first_label: u32,
        symbols: &S,
    ) -> AnyCode {
        each_isa!(isa, |isa, Variant| {
            let cx = isa.context(bytes, place);
            Variant(crate::disassemble(
                isa,
                &cx,
                bytes,
                place,
                first_label,
                symbols,
            ))
        })
    }

    /// The code assembled as `isa` encodes it, at `place`:
    /// [`assemble_in_own_context`](crate::assemble_in_own_context)'s, from
    /// no context.
    ///
    /// # Errors
    ///
    /// [`AssembleError`]: as [`assemble`](crate::assemble)'s; and
    /// [`AssembleError::InstructionSet`] if the code isn't `isa`'s.
    pub fn assemble<R: Resolver + ?Sized>(
        &self,
        isa: &AnyIsa,
        place: u64,
        resolver: &R,
    ) -> Result<Section<AnyField>, AssembleError> {
        each_isa!(isa, |isa, Variant| {
            let Variant(code) = self else {
                return Err(AssembleError::InstructionSet);
            };
            let section =
                crate::assemble_in_own_context(isa, Default::default(), code, place, resolver)?;
            Ok(any_fields(section, field_of(isa)))
        })
    }
}

/// How an instruction set's fields are [`AnyField`]s.
trait FieldOf: Encode {
    /// `field`, as any's.
    fn any(field: Self::Field) -> AnyField;
}

/// `I`'s fields, as any's.
fn field_of<I: FieldOf>(_: &I) -> fn(I::Field) -> AnyField {
    I::any
}

macro_rules! field_of {
    ($($isa:ty => $variant:ident),* $(,)?) => {
        $(impl FieldOf for $isa {
            #[inline]
            fn any(field: Self::Field) -> AnyField {
                AnyField::$variant(field)
            }
        })*
    };
}

field_of! {
    turbonop_x86::X86 => X86,
    turbonop_arm64::Arm64 => Arm64,
    turbonop_arm32::A32 => Arm32,
    turbonop_arm32::T32 => Arm32,
    turbonop_riscv::RiscV => RiscV,
    turbonop_loongarch::LoongArch => LoongArch,
    turbonop_powerpc::PowerPc => PowerPc,
    turbonop_mips::Mips => Mips,
    turbonop_wasm_isa::Wasm => Wasm,
    turbonop_cil::Cil => Cil,
}

/// `bytes`, `isa`'s code at `from`, at `to` instead: [`relocate`](crate::relocate)'s,
/// whichever instruction set `isa` is. `from == to` is the round trip:
/// the bytes, exactly.
///
/// # Errors
///
/// [`AssembleError`]: an instruction doesn't encode at `to` (a branch out
/// of the code no longer reaches its target).
pub fn relocate(
    isa: &AnyIsa,
    bytes: &[u8],
    from: u64,
    to: u64,
) -> Result<Section<AnyField>, AssembleError> {
    each_isa!(isa, |isa| Ok(any_fields(
        crate::relocate(isa, bytes, from, to)?,
        field_of(isa)
    )))
}
