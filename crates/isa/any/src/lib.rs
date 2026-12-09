//! Every instruction set on [`turbonop_isa`]'s interface, as one value: the
//! decoder an image's architecture and flags say ([`AnyIsa::new`]), made
//! once, and generic code run on it ([`AnyIsa::visit`]).
//!
//! A tool written over [`turbonop_isa`]'s traits (`fn sweep<I:
//! Assignments>(isa: &I, ...)`) is compiled once per instruction set, with
//! no dispatch per instruction; a caller that learns the instruction set
//! only from an image picks the compiled copy once, per buffer:
//!
//! ```
//! use turbonop_isa::{Isa, Operands};
//! use turbonop_isa_any::{AnyIsa, Config, Visit};
//!
//! /// How many instructions decode from the start of `code`.
//! struct Count<'a>(&'a [u8]);
//!
//! impl Visit for Count<'_> {
//!     type Output = usize;
//!     fn visit<I: turbonop_isa_any::Capabilities>(self, isa: &I) -> usize {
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
//! assert_eq!(isa.visit(Count(&[0x1f, 0x20, 0x03, 0xd5, 0xc0, 0x03, 0x5f, 0xd6])), 2);
//! ```
//!
//! 32-bit ARM and WebAssembly aren't here until their decoders are on the
//! interface.

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use turbonop_core::Arch;
use turbonop_isa::{Assignments, Format, Operands};

/// What every instruction set here offers: [`turbonop_isa`]'s traits, all
/// of them (a [`Visit`] asks for any).
pub trait Capabilities: Assignments + Operands + Format {}

impl<I: Assignments + Operands + Format> Capabilities for I {}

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
}

/// One instruction set's decoder, configured.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnyIsa {
    /// x86 and x86-64.
    X86(turbonop_x86::X86),
    /// ARM64 (A64; its instructions little-endian whatever the data's
    /// byte order).
    Arm64(turbonop_arm64::Arm64),
    /// RISC-V, 32- and 64-bit.
    RiscV(turbonop_riscv::RiscV),
    /// LoongArch, 32- and 64-bit.
    LoongArch(turbonop_loongarch::LoongArch),
    /// PowerPC, 32- and 64-bit.
    PowerPc(turbonop_powerpc::PowerPc),
    /// MIPS and microMIPS, 32- and 64-bit.
    Mips(turbonop_mips::Mips),
}

/// Code to run on whichever instruction set an [`AnyIsa`] is: generic,
/// compiled once for each.
pub trait Visit {
    /// What it returns.
    type Output;

    /// Runs on `isa`.
    fn visit<I: Capabilities>(self, isa: &I) -> Self::Output;
}

impl AnyIsa {
    /// The decoder for `arch`'s code, as `config` says it's read; `None`
    /// for an architecture none here decodes. MIPS's features are as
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
            _ => return None,
        })
    }

    /// Runs `v` on the instruction set this is.
    pub fn visit<V: Visit>(&self, v: V) -> V::Output {
        match self {
            AnyIsa::X86(i) => v.visit(i),
            AnyIsa::Arm64(i) => v.visit(i),
            AnyIsa::RiscV(i) => v.visit(i),
            AnyIsa::LoongArch(i) => v.visit(i),
            AnyIsa::PowerPc(i) => v.visit(i),
            AnyIsa::Mips(i) => v.visit(i),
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
