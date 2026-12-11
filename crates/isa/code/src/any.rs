//! Code of whichever instruction set an [`AnyIsa`] is: disassembled and
//! assembled without naming the instruction set's types, dispatched once
//! per buffer.

use alloc::vec::Vec;

use turbonop_isa::{Encode, EncodeError, Fixup, Isa, Resolver, Symbolizer};
use turbonop_isa_any::{AnyField, AnyIsa};

use crate::{AssembleError, Code, DataRelocation, Relocation, Section};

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
        data_relocations: section
            .data_relocations
            .into_iter()
            .map(|r| DataRelocation {
                offset: r.offset,
                field: r.field.map(field),
                reference: r.reference,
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

/// An instruction set an [`AnyIsa`] can be: its code an [`AnyCode`], and
/// its fields [`AnyField`]s.
pub trait AnyEncode: Encode {
    /// `field`, as any's.
    fn any_field(field: Self::Field) -> AnyField;

    /// `field`, if it is this instruction set's.
    fn field(field: AnyField) -> Option<Self::Field>;

    /// `code`, as any's.
    fn any_code(code: Code<Self>) -> AnyCode;

    /// `code`, if it is this instruction set's.
    fn code(code: &AnyCode) -> Option<&Code<Self>>;
}

/// Code to run on whichever instruction set an [`AnyIsa`] is, with its
/// code and fields as any's ([`AnyEncode`]): generic, compiled once for
/// each.
pub trait VisitCode {
    /// What it returns.
    type Output;

    /// Runs on `isa`.
    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output;
}

/// Runs `v` on the instruction set `isa` is.
pub fn visit<V: VisitCode>(isa: &AnyIsa, v: V) -> V::Output {
    each_isa!(isa, |isa| v.visit(isa))
}

/// Writes `value` into `fixup`'s field of the instruction at `place` whose
/// bytes are `bytes`, as `isa`'s [`Encode::patch`] does.
///
/// # Errors
///
/// [`EncodeError`]: as `patch`'s; and
/// [`EncodeError::InvalidOperands`] if the field isn't `isa`'s.
pub fn patch(
    isa: &AnyIsa,
    fixup: &Fixup<AnyField>,
    place: u64,
    value: i64,
    bytes: &mut [u8],
) -> Result<(), EncodeError> {
    each_isa!(isa, |isa| patch_in(isa, fixup, place, value, bytes))
}

fn patch_in<I: AnyEncode>(
    isa: &I,
    fixup: &Fixup<AnyField>,
    place: u64,
    value: i64,
    bytes: &mut [u8],
) -> Result<(), EncodeError> {
    let field = I::field(fixup.field).ok_or(EncodeError::InvalidOperands)?;
    let fixup = Fixup {
        offset: fixup.offset,
        field,
        operand: fixup.operand,
        reference: fixup.reference,
    };
    isa.patch(&fixup, place, value, bytes)
}

/// `I`'s fields, as any's.
fn field_of<I: AnyEncode>(_: &I) -> fn(I::Field) -> AnyField {
    I::any_field
}

macro_rules! any_encode {
    ($($isa:ty => $field:ident, $code:ident),* $(,)?) => {
        $(impl AnyEncode for $isa {
            #[inline]
            fn any_field(field: Self::Field) -> AnyField {
                AnyField::$field(field)
            }

            #[inline]
            fn field(field: AnyField) -> Option<Self::Field> {
                match field {
                    AnyField::$field(f) => Some(f),
                    _ => None,
                }
            }

            #[inline]
            fn any_code(code: Code<Self>) -> AnyCode {
                AnyCode::$code(code)
            }

            #[inline]
            fn code(code: &AnyCode) -> Option<&Code<Self>> {
                match code {
                    AnyCode::$code(c) => Some(c),
                    _ => None,
                }
            }
        })*
    };
}

any_encode! {
    turbonop_x86::X86 => X86, X86,
    turbonop_arm64::Arm64 => Arm64, Arm64,
    turbonop_arm32::A32 => Arm32, A32,
    turbonop_arm32::T32 => Arm32, T32,
    turbonop_riscv::RiscV => RiscV, RiscV,
    turbonop_loongarch::LoongArch => LoongArch, LoongArch,
    turbonop_powerpc::PowerPc => PowerPc, PowerPc,
    turbonop_mips::Mips => Mips, Mips,
    turbonop_wasm_isa::Wasm => Wasm, Wasm,
    turbonop_cil::Cil => Cil, Cil,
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
