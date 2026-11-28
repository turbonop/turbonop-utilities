//! Decoded operands.

use crate::Register;

/// The size of a memory operand, as the assembler names it.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum MemorySize {
    /// No size is implied (`lea`, `prefetch`, `fxsave`, ...).
    None,
    /// One byte.
    Byte,
    /// Two bytes.
    Word,
    /// Four bytes.
    Dword,
    /// 8 bytes of integer or x87 data.
    Qword,
    /// 8 bytes of MMX/SSE data.
    Mmword,
    /// 16 bytes of integer data (`cmpxchg16b`).
    Oword,
    /// Sixteen bytes of vector.
    Xmmword,
    /// Thirty-two bytes of vector.
    Ymmword,
    /// Sixty-four bytes of vector.
    Zmmword,
    /// 10 bytes (x87 extended precision, far pointers with a 64-bit offset).
    Tbyte,
    /// 6 bytes (far pointers with a 32-bit offset, descriptor tables).
    Fword,
    /// 64 bytes of AMX tile configuration.
    Zword,
    /// An AMX tile (its size depends on the tile configuration).
    Tile,
}

impl MemorySize {
    /// Its size in bytes.
    pub const fn bytes(self) -> u16 {
        match self {
            MemorySize::None => 0,
            MemorySize::Byte => 1,
            MemorySize::Word => 2,
            MemorySize::Dword => 4,
            MemorySize::Qword | MemorySize::Mmword => 8,
            MemorySize::Oword | MemorySize::Xmmword => 16,
            MemorySize::Ymmword => 32,
            MemorySize::Zmmword => 64,
            MemorySize::Tbyte => 10,
            MemorySize::Fword => 6,
            MemorySize::Zword => 64,
            MemorySize::Tile => 0,
        }
    }

    /// Its name, as Intel syntax writes it (`dword`).
    pub const fn name(self) -> &'static str {
        match self {
            MemorySize::None => "",
            MemorySize::Byte => "byte",
            MemorySize::Word => "word",
            MemorySize::Dword => "dword",
            MemorySize::Qword => "qword",
            MemorySize::Mmword => "mmword",
            MemorySize::Oword => "oword",
            MemorySize::Xmmword => "xmmword",
            MemorySize::Ymmword => "ymmword",
            MemorySize::Zmmword => "zmmword",
            MemorySize::Tbyte => "tbyte",
            MemorySize::Fword => "fword",
            MemorySize::Zword => "zword",
            MemorySize::Tile => "tile",
        }
    }

    /// The conventional name for a size in bytes (8 is `qword`).
    pub const fn from_bytes(bytes: u16) -> Self {
        match bytes {
            1 => MemorySize::Byte,
            2 => MemorySize::Word,
            4 => MemorySize::Dword,
            6 => MemorySize::Fword,
            8 => MemorySize::Qword,
            10 => MemorySize::Tbyte,
            16 => MemorySize::Xmmword,
            32 => MemorySize::Ymmword,
            64 => MemorySize::Zmmword,
            _ => MemorySize::None,
        }
    }
}

/// A memory operand: `segment:[base + index*scale + disp]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Memory {
    /// An explicit segment override, if any.
    pub segment: Option<Register>,
    /// The base register; `rip`/`eip` for RIP-relative addressing.
    pub base: Option<Register>,
    /// The index register (a vector register for VSIB).
    pub index: Option<Register>,
    /// The index's scale (1, 2, 4, or 8).
    pub scale: u8,
    /// The displacement, sign-extended (and, for EVEX, already scaled). For
    /// RIP-relative operands this is relative to the next instruction.
    pub displacement: i64,
    /// The encoded displacement width in bytes (0, 1, 2, 4, or 8).
    pub displacement_size: u8,
    /// The size of what is accessed.
    pub size: MemorySize,
    /// The address size in bytes (2, 4, or 8).
    pub address_size: u8,
    /// For an EVEX broadcast, the number of elements (otherwise 0); `size`
    /// is then the element size.
    pub broadcast: u8,
    /// Whether this is a direct `moffs` operand (A0-A3), whose address is
    /// always shown with at least 32 bits.
    pub moffs: bool,
}

impl Memory {
    /// Whether it is relative to the next instruction.
    #[inline]
    pub fn is_rip_relative(&self) -> bool {
        self.base
            .is_some_and(|b| b.class() == crate::RegisterClass::Ip)
    }
}

/// A branch's target, relative to the instruction after it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Relative {
    /// What's added to the next instruction's address.
    pub displacement: i64,
    /// The target's width in bytes (2, 4, or 8): the sum is truncated to
    /// it (as the processor does).
    pub width: u8,
}

impl Relative {
    /// The target, for the next instruction at `next`.
    #[inline]
    #[allow(clippy::cast_sign_loss)] // Two's complement arithmetic.
    pub fn target(self, next: u64) -> u64 {
        crate::decode::truncate(next.wrapping_add(self.displacement as u64), self.width)
    }
}

/// An immediate value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Immediate {
    /// The value, sign- or zero-extended to `size` bytes as the instruction
    /// defines, and zero above that.
    pub value: u64,
    /// The operand size in bytes the value applies to.
    pub size: u8,
}

/// One decoded operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Hash)]
#[non_exhaustive]
pub enum Operand {
    /// None.
    #[default]
    None,
    /// A register.
    Register(Register),
    /// Memory.
    Memory(Memory),
    /// An immediate.
    Immediate(Immediate),
    /// A direct branch's target, relative to the next instruction:
    /// [`Relative::target`] resolves it.
    Relative(Relative),
    /// A direct branch's absolute target (APX's `jmpabs`).
    Absolute(u64),
    /// A far pointer immediate.
    Far {
        /// The segment.
        segment: u16,
        /// The offset.
        offset: u32,
        /// The offset's size in bytes (2 or 4).
        offset_size: u8,
    },
}
