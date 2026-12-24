//! Code of whichever instruction set an [`AnyIsa`] is: disassembled and
//! assembled without naming the instruction set's types, dispatched once
//! per buffer.

use alloc::vec::Vec;

use turbonop_isa::{Encode, EncodeError, Fixup, Isa, Reference, Resolver, Symbolizer};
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
    /// MSIL's.
    Msil(Code<turbonop_msil::Msil>),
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
            AnyIsa::Msil($isa) => $body,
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
            AnyIsa::Msil($isa) => {
                use AnyCode::Msil as $variant;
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
        items: section.items,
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
    /// blocks, MSIL's `switch` tables).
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

    /// `code`, if it is this instruction set's, to change.
    fn code_mut(code: &mut AnyCode) -> Option<&mut Code<Self>>;

    /// The instruction set's canonical unconditional jump to `target`, a
    /// direct one (x86's `jmp`, which relaxes from 2 bytes to 5; ARM64's,
    /// A32's, T32's, LoongArch's and PowerPC's `b`; RISC-V's
    /// `jal zero`), as a machine instruction: what code adds where control
    /// no longer falls through. `None` for an instruction set none can be
    /// added to so: MIPS's (its jumps have a delay slot), WebAssembly's
    /// and MSIL's (structured, or methods' bodies).
    fn jump(&self, target: Reference) -> Option<Self::MachineInstruction>;
}

/// The machine instruction `template` (a direct jump's bytes, at 0) is,
/// its target `target`.
fn from_template<I: Encode>(
    isa: &I,
    template: &[u8],
    target: Reference,
) -> Option<I::MachineInstruction> {
    /// Every address is the target; no field holds a reference.
    struct To(Reference);
    impl Symbolizer for To {
        fn number(&self, _: u64, _: i64) -> Option<Reference> {
            None
        }
        fn address(&self, _: u64) -> Reference {
            self.0
        }
    }
    let cx = isa.context(template, 0);
    let i = isa.decode(&cx, template, 0).ok()?;
    (I::len(&i) == template.len()).then(|| isa.machine_instruction(&cx, &i, 0, &To(target)))
}

/// x86's `jmp`: `jmp $` (`EB FE`), canonical, so that it relaxes.
fn jump_x86(
    isa: &turbonop_x86::X86,
    target: Reference,
) -> Option<turbonop_x86::MachineInstruction> {
    from_template(isa, &[0xEB, 0xFE], target).map(turbonop_x86::MachineInstruction::canonical)
}

/// ARM64's `b` (`b .`).
fn jump_arm64(
    isa: &turbonop_arm64::Arm64,
    target: Reference,
) -> Option<turbonop_arm64::MachineInstruction> {
    from_template(isa, &0x1400_0000u32.to_le_bytes(), target)
}

/// A32's `b` (`b .`, always).
fn jump_a32(
    isa: &turbonop_arm32::A32,
    target: Reference,
) -> Option<turbonop_arm32::MachineInstruction> {
    from_template(isa, &0xEAFF_FFFEu32.to_le_bytes(), target)
}

/// T32's `b.w` (`b.w .`: two halfwords, each little-endian).
fn jump_t32(
    isa: &turbonop_arm32::T32,
    target: Reference,
) -> Option<turbonop_arm32::MachineInstruction> {
    from_template(isa, &[0xFF, 0xF7, 0xFE, 0xBF], target)
}

/// RISC-V's `jal zero, .`.
fn jump_riscv(
    isa: &turbonop_riscv::RiscV,
    target: Reference,
) -> Option<turbonop_riscv::MachineInstruction> {
    from_template(isa, &0x0000_006Fu32.to_le_bytes(), target)
}

/// LoongArch's `b .`.
fn jump_loongarch(
    isa: &turbonop_loongarch::LoongArch,
    target: Reference,
) -> Option<turbonop_loongarch::MachineInstruction> {
    from_template(isa, &0x5000_0000u32.to_le_bytes(), target)
}

/// PowerPC's `b .`, in its words' byte order.
fn jump_powerpc(
    isa: &turbonop_powerpc::PowerPc,
    target: Reference,
) -> Option<turbonop_powerpc::MachineInstruction> {
    let word = 0x4800_0000u32;
    let bytes = if isa.big_endian {
        word.to_be_bytes()
    } else {
        word.to_le_bytes()
    };
    from_template(isa, &bytes, target)
}

/// None: MIPS's jumps have a delay slot; WebAssembly's and MSIL's code
/// isn't laid out in blocks so.
#[allow(clippy::unnecessary_wraps)] // (One signature for every instruction set.)
fn no_jump<I: Encode>(_: &I, _: Reference) -> Option<I::MachineInstruction> {
    None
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
    ($($isa:ty => $field:ident, $code:ident, $jump:expr),* $(,)?) => {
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

            #[inline]
            fn code_mut(code: &mut AnyCode) -> Option<&mut Code<Self>> {
                match code {
                    AnyCode::$code(c) => Some(c),
                    _ => None,
                }
            }

            #[inline]
            fn jump(&self, target: Reference) -> Option<Self::MachineInstruction> {
                $jump(self, target)
            }
        })*
    };
}

any_encode! {
    turbonop_x86::X86 => X86, X86, jump_x86,
    turbonop_arm64::Arm64 => Arm64, Arm64, jump_arm64,
    turbonop_arm32::A32 => Arm32, A32, jump_a32,
    turbonop_arm32::T32 => Arm32, T32, jump_t32,
    turbonop_riscv::RiscV => RiscV, RiscV, jump_riscv,
    turbonop_loongarch::LoongArch => LoongArch, LoongArch, jump_loongarch,
    turbonop_powerpc::PowerPc => PowerPc, PowerPc, jump_powerpc,
    turbonop_mips::Mips => Mips, Mips, no_jump,
    turbonop_wasm_isa::Wasm => Wasm, Wasm, no_jump,
    turbonop_msil::Msil => Msil, Msil, no_jump,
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
