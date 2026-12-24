//! Every instruction set on [`turbonop_isa`]'s interface, as one value: the
//! instruction set an image's architecture and flags say
//! ([`AnyIsa::new`]), made once, and generic code run on it
//! ([`AnyIsa::visit`], [`AnyIsa::visit_encode`]), dispatched once per
//! buffer, for decoding and encoding alike.
//!
//! A tool written over [`turbonop_isa`]'s traits (`fn sweep<I: Isa>(isa:
//! &I, ...)`) is compiled once per instruction set, with no dispatch per
//! instruction; a caller that learns the instruction set only from an
//! image picks the compiled copy once, per buffer:
//!
//! ```
//! use turbonop_isa::Isa;
//! use turbonop_isa_any::{AnyIsa, Config, VisitEncode};
//!
//! /// How many instructions decode from the start of `code`.
//! struct Count<'a>(&'a [u8]);
//!
//! impl VisitEncode for Count<'_> {
//!     type Output = usize;
//!     fn visit<I: turbonop_isa::Encode>(self, isa: &I) -> usize {
//!         let cx = isa.context(self.0, 0);
//!         let (mut at, mut n) = (0, 0);
//!         while let Ok(i) = isa.decode(&cx, &self.0[at..], at as u64) {
//!             at += I::len(&i);
//!             n += 1;
//!         }
//!         n
//!     }
//! }
//!
//! let isa = AnyIsa::new(turbonop_core::Arch::Arm64, &Config::default()).unwrap();
//! // (nop; ret)
//! assert_eq!(isa.visit_encode(Count(&[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6])), 2);
//! ```
//!
//! Two levels, by what an instruction set offers:
//!
//! - every one here decodes and encodes ([`Encode`]): x86 in every mode,
//!   ARM64, A32 and T32, RISC-V, LoongArch, PowerPC, MIPS, WebAssembly,
//!   and MSIL. A [`VisitEncode`] runs on any ([`AnyIsa::visit_encode`]).
//! - [`Capabilities`] are every trait: registers, memory, operands in the
//!   common form, assignments, and text as well. The machines' instruction
//!   sets have them (all but WebAssembly and MSIL); a [`Visit`] runs on
//!   those ([`AnyIsa::visit`]: `None` for the others).
//!
//! What a reference goes into when encoded, a [`Fixup`]'s field, is each
//! instruction set's own type; [`AnyField`] is any of them.
//!
//! LLVM IR has no bytes: it isn't here.
//!
//! [`Fixup`]: turbonop_isa::Fixup

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use turbonop_core::Arch;
use turbonop_isa::{Assignments, Encode, Format, Operands};

/// Every one of [`turbonop_isa`]'s traits, decoding and encoding included
/// (a [`Visit`] asks for any). Every instruction set here encodes; not
/// every one has these (see the crate's documentation).
pub trait Capabilities: Encode + Assignments + Operands + Format {}

impl<I: Encode + Assignments + Operands + Format> Capabilities for I {}

/// What an image says of how its code is read, beyond its architecture.
#[derive(Clone, Debug, Default)]
pub struct Config {
    /// Its words are big-endian (PowerPC's and MIPS's may be).
    pub big_endian: bool,
    /// MIPS: its ELF header's `e_flags` (its ISA level, microMIPS, MIPS16);
    /// not known, Release 2's (see [`AnyIsa::new`]).
    pub mips_flags: Option<u32>,
    /// RISC-V: the extensions its attributes say (`Tag_RISCV_arch`); not
    /// known, every standard one.
    pub riscv_features: Option<turbonop_riscv::Features>,
    /// x86: the CPU's features; not known, the default (every instruction
    /// `dumpbin` decodes).
    pub x86_features: Option<turbonop_x86::Features>,
    /// 32-bit ARM: its code is T32 (Thumb), as an odd symbol's address
    /// says; else A32.
    pub thumb: bool,
}

/// One instruction set, configured: its decoder and encoder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyIsa {
    /// x86 and x86-64.
    X86(turbonop_x86::X86),
    /// ARM64 (A64; its instructions little-endian whatever the data's
    /// byte order).
    Arm64(turbonop_arm64::Arm64),
    /// 32-bit ARM's A32.
    A32(turbonop_arm32::A32),
    /// 32-bit ARM's T32 (Thumb).
    T32(turbonop_arm32::T32),
    /// RISC-V, 32- and 64-bit.
    RiscV(turbonop_riscv::RiscV),
    /// LoongArch, 32- and 64-bit.
    LoongArch(turbonop_loongarch::LoongArch),
    /// PowerPC, 32- and 64-bit.
    PowerPc(turbonop_powerpc::PowerPc),
    /// MIPS and microMIPS, 32- and 64-bit.
    Mips(turbonop_mips::Mips),
    /// WebAssembly (its code a function's body, after its locals).
    Wasm(turbonop_wasm_isa::Wasm),
    /// MSIL, .NET's (its code a method's body, after its header).
    Msil(turbonop_msil::Msil),
}

/// Code to run on whichever instruction set an [`AnyIsa`] is, if it has
/// every capability: generic, compiled once for each.
pub trait Visit {
    /// What it returns.
    type Output;

    /// Runs on `isa`.
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output;
}

/// Code to run on whichever instruction set an [`AnyIsa`] is, decoding and
/// encoding: generic, compiled once for each.
pub trait VisitEncode {
    /// What it returns.
    type Output;

    /// Runs on `isa`.
    fn visit<I: Encode>(self, isa: &I) -> Self::Output;
}

/// Where in an instruction a reference's value goes ([`Encode::Field`]),
/// of whichever instruction set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AnyField {
    /// x86's.
    X86(turbonop_x86::Field),
    /// ARM64's.
    Arm64(turbonop_arm64::Field),
    /// 32-bit ARM's (A32's and T32's).
    Arm32(turbonop_arm32::Field),
    /// RISC-V's.
    RiscV(turbonop_riscv::Field),
    /// LoongArch's.
    LoongArch(turbonop_loongarch::Field),
    /// PowerPC's.
    PowerPc(turbonop_powerpc::Field),
    /// MIPS's.
    Mips(turbonop_mips::Field),
    /// WebAssembly's.
    Wasm(turbonop_wasm_isa::Field),
    /// MSIL's.
    Msil(turbonop_msil::Field),
}

impl AnyIsa {
    /// The instruction set of `arch`'s code, as `config` says it's read;
    /// `None` for an architecture none here decodes. 32-bit ARM's is A32,
    /// or T32 if `config` says so; WebAssembly's is the same for 32- and
    /// 64-bit memories. MIPS's features are as
    /// llvm-objdump takes them from an image's flags; not knowing them,
    /// Release 2's (MIPS32R2's, or MIPS64R2's), the commonest, and a
    /// superset of the earlier levels' (Release 6's encodings differ).
    pub fn new(arch: Arch, config: &Config) -> Option<AnyIsa> {
        Some(match arch {
            Arch::X86 | Arch::X64 => AnyIsa::X86(turbonop_x86::X86::new(
                if arch == Arch::X64 {
                    turbonop_x86::Mode::Bits64
                } else {
                    turbonop_x86::Mode::Bits32
                },
                config.x86_features.unwrap_or_default(),
            )),
            Arch::Arm64 => AnyIsa::Arm64(turbonop_arm64::Arm64),
            Arch::Arm if config.thumb => AnyIsa::T32(turbonop_arm32::T32),
            Arch::Arm => AnyIsa::A32(turbonop_arm32::A32),
            Arch::RiscV32 | Arch::RiscV64 => AnyIsa::RiscV(turbonop_riscv::RiscV {
                features: config
                    .riscv_features
                    .clone()
                    .unwrap_or_else(|| turbonop_riscv::Features::standard(arch == Arch::RiscV64)),
            }),
            Arch::LoongArch32 | Arch::LoongArch64 => {
                AnyIsa::LoongArch(turbonop_loongarch::LoongArch {
                    features: if arch == Arch::LoongArch64 {
                        turbonop_loongarch::Features::standard(true)
                    } else {
                        turbonop_loongarch::Features::standard(false)
                    },
                })
            }
            Arch::PowerPc | Arch::PowerPc64 => AnyIsa::PowerPc(turbonop_powerpc::PowerPc {
                features: turbonop_powerpc::Features::standard(arch == Arch::PowerPc64),
                big_endian: config.big_endian,
            }),
            Arch::Mips | Arch::Mips64 => AnyIsa::Mips(turbonop_mips::Mips {
                features: mips_features(arch, config.mips_flags),
                big_endian: config.big_endian,
            }),
            Arch::Wasm32 | Arch::Wasm64 => AnyIsa::Wasm(turbonop_wasm_isa::Wasm),
            Arch::Msil => AnyIsa::Msil(turbonop_msil::Msil),
            _ => return None,
        })
    }

    /// Runs `v` on the instruction set this is, if it has every capability
    /// (`None`: WebAssembly, MSIL).
    pub fn visit<V: Visit>(&self, v: V) -> Option<V::Output> {
        Some(match self {
            AnyIsa::X86(i) => v.visit(i),
            AnyIsa::Arm64(i) => v.visit(i),
            AnyIsa::RiscV(i) => v.visit(i),
            AnyIsa::LoongArch(i) => v.visit(i),
            AnyIsa::PowerPc(i) => v.visit(i),
            AnyIsa::Mips(i) => v.visit(i),
            AnyIsa::A32(i) => v.visit(i),
            AnyIsa::T32(i) => v.visit(i),
            AnyIsa::Wasm(_) | AnyIsa::Msil(_) => return None,
        })
    }

    /// Runs `v` on the instruction set this is.
    pub fn visit_encode<V: VisitEncode>(&self, v: V) -> V::Output {
        match self {
            AnyIsa::X86(i) => v.visit(i),
            AnyIsa::Arm64(i) => v.visit(i),
            AnyIsa::A32(i) => v.visit(i),
            AnyIsa::T32(i) => v.visit(i),
            AnyIsa::RiscV(i) => v.visit(i),
            AnyIsa::LoongArch(i) => v.visit(i),
            AnyIsa::PowerPc(i) => v.visit(i),
            AnyIsa::Mips(i) => v.visit(i),
            AnyIsa::Wasm(i) => v.visit(i),
            AnyIsa::Msil(i) => v.visit(i),
        }
    }
}

/// MIPS's features for `arch` (MIPS or MIPS64) as its ELF flags say (see
/// [`AnyIsa::new`]).
pub fn mips_features(arch: Arch, flags: Option<u32>) -> turbonop_mips::Features {
    // (EF_MIPS_ARCH_32R2, EF_MIPS_ARCH_64R2.)
    let flags = flags.unwrap_or(if arch == Arch::Mips64 {
        0x8000_0000
    } else {
        0x7000_0000
    });
    turbonop_mips::Features::from_elf(flags, arch == Arch::Mips64)
}
