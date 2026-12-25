//! The machine an ELF file is for (`e_machine`, `EM_*`).

use turbonop_core::Arch;

use crate::Class;

/// The `e_machine` field of an ELF file header (`EM_*`): the gABI's
/// registry, and the values in use beyond it.
///
/// Any value can be held, not only those named here: a file written back
/// keeps the value it was read with. The names are the gABI's without
/// `EM_`; those that start with a digit get the letter of their maker's
/// line (`EM_386` is [`Machine::I386`], `EM_68K` [`Machine::M68K`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Machine(pub u16);

impl Machine {
    pub const NONE: Machine = Machine(0);
    pub const M32: Machine = Machine(1);
    pub const SPARC: Machine = Machine(2);
    /// `EM_386`.
    pub const I386: Machine = Machine(3);
    /// `EM_68K`.
    pub const M68K: Machine = Machine(4);
    /// `EM_88K`.
    pub const M88K: Machine = Machine(5);
    pub const IAMCU: Machine = Machine(6);
    /// `EM_860`.
    pub const I860: Machine = Machine(7);
    pub const MIPS: Machine = Machine(8);
    pub const S370: Machine = Machine(9);
    pub const MIPS_RS3_LE: Machine = Machine(10);
    pub const PARISC: Machine = Machine(15);
    pub const VPP500: Machine = Machine(17);
    pub const SPARC32PLUS: Machine = Machine(18);
    /// `EM_960`.
    pub const I960: Machine = Machine(19);
    pub const PPC: Machine = Machine(20);
    pub const PPC64: Machine = Machine(21);
    pub const S390: Machine = Machine(22);
    pub const SPU: Machine = Machine(23);
    pub const V800: Machine = Machine(36);
    pub const FR20: Machine = Machine(37);
    pub const RH32: Machine = Machine(38);
    pub const RCE: Machine = Machine(39);
    pub const ARM: Machine = Machine(40);
    /// Digital Alpha (the gABI's old number; see also [`Machine::ALPHA_UNOFFICIAL`]).
    pub const ALPHA: Machine = Machine(41);
    pub const SH: Machine = Machine(42);
    pub const SPARCV9: Machine = Machine(43);
    pub const TRICORE: Machine = Machine(44);
    pub const ARC: Machine = Machine(45);
    pub const H8_300: Machine = Machine(46);
    pub const H8_300H: Machine = Machine(47);
    pub const H8S: Machine = Machine(48);
    pub const H8_500: Machine = Machine(49);
    pub const IA_64: Machine = Machine(50);
    pub const MIPS_X: Machine = Machine(51);
    pub const COLDFIRE: Machine = Machine(52);
    /// `EM_68HC12`.
    pub const M68HC12: Machine = Machine(53);
    pub const MMA: Machine = Machine(54);
    pub const PCP: Machine = Machine(55);
    pub const NCPU: Machine = Machine(56);
    pub const NDR1: Machine = Machine(57);
    pub const STARCORE: Machine = Machine(58);
    pub const ME16: Machine = Machine(59);
    pub const ST100: Machine = Machine(60);
    pub const TINYJ: Machine = Machine(61);
    pub const X86_64: Machine = Machine(62);
    pub const PDSP: Machine = Machine(63);
    pub const PDP10: Machine = Machine(64);
    pub const PDP11: Machine = Machine(65);
    pub const FX66: Machine = Machine(66);
    pub const ST9PLUS: Machine = Machine(67);
    pub const ST7: Machine = Machine(68);
    /// `EM_68HC16`.
    pub const M68HC16: Machine = Machine(69);
    /// `EM_68HC11`.
    pub const M68HC11: Machine = Machine(70);
    /// `EM_68HC08`.
    pub const M68HC08: Machine = Machine(71);
    /// `EM_68HC05`.
    pub const M68HC05: Machine = Machine(72);
    pub const SVX: Machine = Machine(73);
    pub const ST19: Machine = Machine(74);
    pub const VAX: Machine = Machine(75);
    pub const CRIS: Machine = Machine(76);
    pub const JAVELIN: Machine = Machine(77);
    pub const FIREPATH: Machine = Machine(78);
    pub const ZSP: Machine = Machine(79);
    pub const MMIX: Machine = Machine(80);
    pub const HUANY: Machine = Machine(81);
    pub const PRISM: Machine = Machine(82);
    pub const AVR: Machine = Machine(83);
    pub const FR30: Machine = Machine(84);
    pub const D10V: Machine = Machine(85);
    pub const D30V: Machine = Machine(86);
    pub const V850: Machine = Machine(87);
    pub const M32R: Machine = Machine(88);
    pub const MN10300: Machine = Machine(89);
    pub const MN10200: Machine = Machine(90);
    pub const PJ: Machine = Machine(91);
    pub const OPENRISC: Machine = Machine(92);
    pub const ARC_COMPACT: Machine = Machine(93);
    pub const XTENSA: Machine = Machine(94);
    pub const VIDEOCORE: Machine = Machine(95);
    pub const TMM_GPP: Machine = Machine(96);
    pub const NS32K: Machine = Machine(97);
    pub const TPC: Machine = Machine(98);
    pub const SNP1K: Machine = Machine(99);
    pub const ST200: Machine = Machine(100);
    pub const IP2K: Machine = Machine(101);
    pub const MAX: Machine = Machine(102);
    pub const CR: Machine = Machine(103);
    pub const F2MC16: Machine = Machine(104);
    pub const MSP430: Machine = Machine(105);
    pub const BLACKFIN: Machine = Machine(106);
    pub const SE_C33: Machine = Machine(107);
    pub const SEP: Machine = Machine(108);
    pub const ARCA: Machine = Machine(109);
    pub const UNICORE: Machine = Machine(110);
    pub const ALTERA_NIOS2: Machine = Machine(113);
    pub const CRX: Machine = Machine(114);
    pub const M32C: Machine = Machine(120);
    pub const MT: Machine = Machine(129);
    pub const TI_C6000: Machine = Machine(140);
    pub const MICROBLAZE: Machine = Machine(189);
    pub const HEXAGON: Machine = Machine(164);
    pub const NDS32: Machine = Machine(167);
    pub const AARCH64: Machine = Machine(183);
    pub const AVR32: Machine = Machine(185);
    pub const CUDA: Machine = Machine(190);
    pub const TILEGX: Machine = Machine(191);
    pub const Z80: Machine = Machine(220);
    pub const AMDGPU: Machine = Machine(224);
    pub const RISCV: Machine = Machine(243);
    pub const BPF: Machine = Machine(247);
    pub const CSKY: Machine = Machine(252);
    pub const ARC_COMPACT2: Machine = Machine(195);
    pub const LOONGARCH: Machine = Machine(258);
    /// Digital Alpha, as Linux and the GNU tools number it.
    pub const ALPHA_UNOFFICIAL: Machine = Machine(0x9026);

    /// Its `EM_*` name, as llvm-readobj spells it, or `None` if the value
    /// is not a known machine.
    pub fn name(self) -> Option<&'static str> {
        crate::spelling::machine(u64::from(self.0))
    }

    /// Whether the value is a known machine.
    pub fn is_known(self) -> bool {
        self.name().is_some()
    }

    /// The instruction set of this machine in a file of `class` (some
    /// machines name an architecture of either width).
    pub const fn arch(self, class: Class) -> Arch {
        let wide = matches!(class, Class::Elf64);
        match self {
            Machine::I386 | Machine::IAMCU => Arch::X86,
            // (The x32 ABI is ELF32 on x86-64: the instructions are x64's.)
            Machine::X86_64 => Arch::X64,
            Machine::ARM => Arch::Arm,
            Machine::AARCH64 => Arch::Arm64,
            Machine::MIPS | Machine::MIPS_RS3_LE if wide => Arch::Mips64,
            Machine::MIPS | Machine::MIPS_RS3_LE => Arch::Mips,
            Machine::PPC => Arch::PowerPc,
            Machine::PPC64 => Arch::PowerPc64,
            Machine::RISCV if wide => Arch::RiscV64,
            Machine::RISCV => Arch::RiscV32,
            Machine::LOONGARCH if wide => Arch::LoongArch64,
            Machine::LOONGARCH => Arch::LoongArch32,
            // 31-bit ESA/390 has no architecture of its own here.
            Machine::S390 if wide => Arch::S390x,
            Machine::SPARC | Machine::SPARC32PLUS => Arch::Sparc,
            Machine::SPARCV9 => Arch::Sparc64,
            Machine::IA_64 => Arch::Ia64,
            // Alpha under ELF is the 64-bit architecture.
            Machine::ALPHA | Machine::ALPHA_UNOFFICIAL => Arch::Alpha64,
            Machine::SH => Arch::SuperH,
            Machine::M68K => Arch::M68k,
            _ => Arch::Unknown,
        }
    }

    /// Whether a symbol named `name` is one this machine's tools keep to
    /// themselves (what LLVM's `ELFObjectFile::getSymbolFlags` marks
    /// `SF_FormatSpecific` by name): mapping symbols (ARM's `$a`, `$t`, and
    /// `$d`, AArch64's and RISC-V's `$x` and `$d`, C-SKY's `$t` and `$d`,
    /// with whatever follows), RISC-V's `.L0 `, and ARM's unnamed symbols.
    pub fn is_format_specific(self, name: &[u8]) -> bool {
        let starts = |prefixes: &[&[u8]]| prefixes.iter().any(|p| name.starts_with(p));
        match self {
            Machine::AARCH64 => starts(&[b"$d", b"$x"]),
            Machine::ARM => name.is_empty() || starts(&[b"$d", b"$t", b"$a"]),
            Machine::CSKY => starts(&[b"$d", b"$t"]),
            Machine::RISCV => name == b".L0 " || starts(&[b"$d", b"$x"]),
            _ => false,
        }
    }
}

impl From<u16> for Machine {
    fn from(value: u16) -> Self {
        Machine(value)
    }
}
