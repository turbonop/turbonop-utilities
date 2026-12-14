// Field extraction truncates by design: values are read as u64 and narrowed
// to the width the encoding defines.
#![allow(clippy::cast_possible_truncation)]

//! The instruction decoder.
//!
//! Decoding is a single forward pass over at most 15 bytes: legacy prefixes,
//! REX/REX2/VEX/EVEX, the opcode, ModRM/SIB/displacement, then a match
//! against the opcode table's candidate forms, then immediates.

use crate::cpu::Features;
use crate::instruction::{EncodedInstruction, Encoding, Operands, layout, legacy, prefix, state};
use crate::spec::{self, Entry, Loc, OpSpec, Size, Tuple, attr, map};
use crate::tables::{
    ALT_FORMS, DEFAULT_ISA_SETS, ENTRIES, FEATURES, Feature, HAS_MODRM, INDEX, ISA_ROWS,
    ISA_SET_WORDS,
};
use crate::{Immediate, Memory, MemorySize, Mnemonic, Operand, Register, RegisterClass, Relative};

/// The processor mode, which sets default operand and address sizes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mode {
    /// 16-bit code (real mode, or a 16-bit segment).
    Bits16,
    /// 32-bit code.
    Bits32,
    /// 64-bit code (long mode).
    Bits64,
}

pub use turbonop_isa::DecodeError;

/// The maximum length of an instruction.
pub const MAX_LENGTH: usize = 15;

/// Decodes one instruction at the start of `bytes` (more may follow), for
/// a CPU with the default [`Features`].
///
/// # Errors
///
/// [`DecodeError::Truncated`]: `bytes` ends before the instruction does;
/// [`DecodeError::Undefined`]: no instruction is encoded so (or one
/// longer than [`MAX_LENGTH`] would be); [`DecodeError::Unsupported`]:
/// one is, but its features are off by default.
pub fn decode(bytes: &[u8], mode: Mode) -> Result<EncodedInstruction, DecodeError> {
    let bytes = &bytes[..bytes.len().min(MAX_LENGTH)];
    let mut d = Decoder::<true>::new(bytes, mode, &DEFAULT_CONFIG);
    d.run()
}

/// Decodes one instruction at the start of `bytes` (more may follow), in
/// `x86`'s mode for a CPU with its features.
///
/// # Errors
///
/// As [`decode`]'s; [`DecodeError::Unsupported`] also for an instruction
/// whose features `x86` doesn't have (in a mode it has none of: every
/// instruction).
pub fn decode_with(bytes: &[u8], x86: &crate::X86) -> Result<EncodedInstruction, DecodeError> {
    let bytes = &bytes[..bytes.len().min(MAX_LENGTH)];
    // (Most configurations have no quirks: the default's, and those that
    // only add features. Theirs is the decoder without the checks.)
    if x86.config.quirks == 0 {
        Decoder::<true>::new(bytes, x86.mode, &x86.config).run()
    } else {
        Decoder::<false>::new(bytes, x86.mode, &x86.config).run()
    }
}

/// What decoding needs of a CPU's features: which ISA sets they allow,
/// and how they change the decoding of prefixes and opcodes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Config {
    /// The ISA sets allowed (bit `IsaSet as usize`).
    isa_sets: [u64; ISA_SET_WORDS],
    /// [`quirk`] bits.
    quirks: u8,
    /// The opcodes read from the `ALT` maps: one-byte (bits 0 to 255) and
    /// `0F` (256 to 511).
    reroute: [u64; 8],
}

/// How a CPU's features change decoding beyond its ISA sets.
mod quirk {
    /// The mode isn't the CPU's: nothing decodes.
    pub const NO_MODE: u8 = 1 << 0;
    /// Before the 80386: 64, 65, 66, and 67 aren't prefixes.
    pub const NO_386_PREFIXES: u8 = 1 << 1;
    /// Before the 80286: 0F isn't an escape.
    pub const NO_0F: u8 = 1 << 2;
    /// The 8086: F1 is a `lock` prefix.
    pub const LOCK_F1: u8 = 1 << 3;
    /// Without APX: no REX2 prefix.
    pub const NO_REX2: u8 = 1 << 4;
    /// Some opcodes are read from the `ALT` maps.
    pub const REROUTE: u8 = 1 << 5;
    /// Some ISA set that is on by default is off.
    pub const NARROW: u8 = 1 << 6;
}

/// The default features' configuration (built so by the generator: every
/// default ISA set, no quirks, and no opcode from the `ALT` maps).
pub(crate) const DEFAULT_CONFIG: Config = Config {
    isa_sets: DEFAULT_ISA_SETS,
    quirks: 0,
    reroute: [0; 8],
};

impl Config {
    pub(crate) fn new(mode: Mode, features: &Features) -> Self {
        let isa_sets = features.isa_sets();
        let mut quirks = 0;
        let has = |f: Feature| features.contains(f);
        if (mode == Mode::Bits32 && !has(Feature::I386))
            || (mode == Mode::Bits64 && !has(Feature::LongMode))
        {
            quirks |= quirk::NO_MODE;
        }
        if !has(Feature::I386) {
            quirks |= quirk::NO_386_PREFIXES;
        }
        if !has(Feature::I286) {
            quirks |= quirk::NO_0F;
        }
        if has(Feature::I8086Aliases) && !has(Feature::I186) {
            quirks |= quirk::LOCK_F1;
        }
        if !has(Feature::ApxF) {
            quirks |= quirk::NO_REX2;
        }
        if isa_sets
            .iter()
            .zip(DEFAULT_ISA_SETS)
            .any(|(&on, default)| on & default != default)
        {
            quirks |= quirk::NARROW;
        }
        let mut config = Config {
            isa_sets,
            quirks,
            reroute: [0; 8],
        };
        // An ALT map's form takes its opcode when its ISA set is on and the
        // feature of the opcode's other instruction is off.
        for &(table, opcode, set, unless) in &ALT_FORMS {
            let other = FEATURES
                .get(usize::from(unless))
                .is_some_and(|&f| features.contains(f));
            if config.allows(set) && !other {
                let bit = usize::from(table) * 256 + usize::from(opcode);
                config.reroute[bit / 64] |= 1 << (bit % 64);
                config.quirks |= quirk::REROUTE;
            }
        }
        config
    }

    /// Whether form `e`'s ISA set, for the variant of it of vector length
    /// `vector_length` (16 for none) or with ND or NF, is allowed.
    #[inline]
    pub(crate) fn allows_form(&self, e: &Entry, vector_length: u16, nd_or_nf: bool) -> bool {
        self.allows(
            ISA_ROWS[usize::from(e.isa & spec::ISA_ROW)][isa_variant(e, vector_length, nd_or_nf)],
        )
    }

    /// Whether form `e` is allowed in some variant ([`isa_variant`]).
    pub(crate) fn allows_some_variant(&self, e: &Entry) -> bool {
        ISA_ROWS[usize::from(e.isa & spec::ISA_ROW)]
            .iter()
            .any(|&set| self.allows(set))
    }

    /// Whether ISA set `set` (an index) is allowed.
    #[inline]
    fn allows(&self, set: u16) -> bool {
        let i = usize::from(set);
        self.isa_sets[i / 64] >> (i % 64) & 1 != 0
    }

    /// Whether `opcode` of `table` (0: one-byte, 1: `0F`) is read from its
    /// `ALT` map.
    #[inline]
    fn reroutes(&self, table: usize, opcode: u8) -> bool {
        let bit = table * 256 + usize::from(opcode);
        self.reroute[bit / 64] >> (bit % 64) & 1 != 0
    }
}

/// The variant of a form's ISA sets an instruction is: its vector length
/// (VEX, EVEX, XOP: 16, 32, or 64 bytes), or for an APX form whether it
/// has ND or NF.
#[inline]
pub(crate) fn isa_variant(e: &Entry, vector_length: u16, nd_or_nf: bool) -> usize {
    if e.attrs & attr::APX != 0 {
        usize::from(nd_or_nf)
    } else {
        match vector_length {
            32 => 1,
            64 => 2,
            _ => 0,
        }
    }
}

/// Why `needed` bytes (from the instruction's start) weren't there: the
/// bytes ended, or the instruction would be longer than any is.
#[allow(clippy::cast_possible_truncation)] // At most MAX_LENGTH + 8.
fn short(needed: usize) -> DecodeError {
    if needed > MAX_LENGTH {
        DecodeError::Undefined
    } else {
        DecodeError::Truncated {
            needed: needed as u8,
        }
    }
}

#[derive(Clone, Copy, Default)]
pub(crate) struct ModRm {
    pub md: u8,
    pub reg: u8,
    pub rm: u8,
    // Memory form:
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub displacement: i64,
    pub displacement_size: u8,
    pub rip: bool,
    /// The SIB index field (with extensions), even when it means "none":
    /// VSIB uses it unconditionally.
    pub sib_index: Option<u8>,
}

/// The decoder, for a configuration with no quirks (`PLAIN`), or any.
struct Decoder<'a, const PLAIN: bool> {
    bytes: &'a [u8],
    pos: usize,
    mode: Mode,
    config: &'a Config,

    lock: bool,
    /// The last of F2/F3, if any.
    rep: u8,
    has_66: bool,
    has_67: bool,
    /// The last segment override (as a segment register index).
    segment: Option<u8>,
    /// The last of 66/F2/F3, which dumpbin treats as the mandatory prefix.
    last_simd: u8,
    seen_simd: u8,
    /// Overrides the mandatory prefix selector (0 = no override).
    mp_override: u8,

    encoding: Encoding,
    rex: bool,
    w: bool,
    /// Register extensions: bit 0 is REX's (R3, X3, B3), bit 1 APX's R4,
    /// X4, B4 (for EVEX.R, EVEX.R').
    r: u8,
    x: u8,
    b: u8,
    // VEX/EVEX:
    vvvv: u8,
    l: u8,
    pp: u8,
    evex_aaa: u8,
    evex_z: bool,
    evex_b: bool,
    /// The raw last EVEX payload byte (APX reads it as ND, NF, and SCC).
    evex_p2: u8,

    map: usize,
    opcode: u8,
    modrm: Option<ModRm>,
    /// Where the legacy prefixes (and REX) end.
    prefix_end: usize,
    /// Where the opcode byte is (the last before ModRM).
    opcode_at: usize,
}

impl<'a, const PLAIN: bool> Decoder<'a, PLAIN> {
    /// The configuration's [`quirk`]s (none, known so at compile time, for
    /// a plain decoder).
    #[inline(always)]
    fn quirks(&self) -> u8 {
        if PLAIN { 0 } else { self.config.quirks }
    }

    /// Whether `opcode` of `table` is read from its `ALT` map.
    #[inline(always)]
    fn reroutes(&self, table: usize, opcode: u8) -> bool {
        self.quirks() & quirk::REROUTE != 0 && self.config.reroutes(table, opcode)
    }

    fn new(bytes: &'a [u8], mode: Mode, config: &'a Config) -> Self {
        Self {
            bytes,
            pos: 0,
            mode,
            config,
            lock: false,
            rep: 0,
            has_66: false,
            has_67: false,
            segment: None,
            last_simd: 0,
            seen_simd: 0,
            mp_override: 0,
            encoding: Encoding::Legacy,
            rex: false,
            w: false,
            r: 0,
            x: 0,
            b: 0,
            vvvv: 0,
            l: 0,
            pp: 0,
            evex_aaa: 0,
            evex_z: false,
            evex_b: false,
            evex_p2: 0,
            map: map::LEGACY,
            opcode: 0,
            modrm: None,
            prefix_end: 0,
            opcode_at: 0,
        }
    }

    #[inline]
    fn is64(&self) -> bool {
        self.mode == Mode::Bits64
    }

    #[inline]
    fn peek(&self) -> Result<u8, DecodeError> {
        self.bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| short(self.pos + 1))
    }

    #[inline]
    fn next(&mut self) -> Result<u8, DecodeError> {
        let b = self.peek()?;
        self.pos += 1;
        Ok(b)
    }

    fn address_size(&self) -> u8 {
        match (self.mode, self.has_67) {
            (Mode::Bits64, false) => 8,
            (Mode::Bits64 | Mode::Bits16, true) | (Mode::Bits32, false) => 4,
            _ => 2,
        }
    }

    fn prefixes(&mut self) -> Result<(), DecodeError> {
        loop {
            let b = self.peek()?;
            match b {
                0xF0 => self.lock = true,
                0xF2 | 0xF3 => self.rep = b,
                0x26 => self.segment = Some(0),
                0x2E => self.segment = Some(1),
                0x36 => self.segment = Some(2),
                0x3E => self.segment = Some(3),
                0x64..=0x67 if self.quirks() & quirk::NO_386_PREFIXES != 0 => return Ok(()),
                0x64 => self.segment = Some(4),
                0x65 => self.segment = Some(5),
                0x66 => self.has_66 = true,
                0x67 => self.has_67 = true,
                0xF1 if self.quirks() & quirk::LOCK_F1 != 0 => self.lock = true,
                0x40..=0x4F if self.is64() => {
                    self.pos += 1;
                    match self.peek()? {
                        // A legacy prefix after REX cancels the REX.
                        0xF0 | 0xF2 | 0xF3 | 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65 | 0x66
                        | 0x67 => continue,
                        0x40..=0x4F => continue,
                        _ => {
                            self.rex = true;
                            self.w = b & 8 != 0;
                            self.r = (b >> 2) & 1;
                            self.x = (b >> 1) & 1;
                            self.b = b & 1;
                            return Ok(());
                        }
                    }
                }
                _ => return Ok(()),
            }
            if matches!(b, 0x66 | 0xF2 | 0xF3) {
                let bit = match b {
                    0x66 => 1,
                    0xF2 => 2,
                    _ => 4,
                };
                self.seen_simd |= bit;
                self.last_simd = b;
            }
            self.pos += 1;
            if self.pos >= MAX_LENGTH {
                return Err(DecodeError::Undefined);
            }
        }
    }

    /// Reads the opcode (and any VEX/EVEX/REX2 prefix), setting `map` and `opcode`.
    fn opcode(&mut self) -> Result<(), DecodeError> {
        let b = self.next()?;
        if self.reroutes(0, b) {
            self.map = map::ALT;
            self.opcode = b;
            return Ok(());
        }
        let next_is_reg = |d: &Self| d.bytes.get(d.pos).is_some_and(|&n| n >= 0xC0);
        match b {
            0xD5 if self.is64() => {
                if self.rex {
                    return Err(DecodeError::Undefined);
                }
                if self.quirks() & quirk::NO_REX2 != 0 {
                    return Err(DecodeError::Unsupported);
                }
                let p = self.next()?;
                self.encoding = Encoding::Rex2;
                self.rex = true;
                self.w = p & 0x08 != 0;
                self.r = (p >> 2) & 1 | ((p >> 6) & 1) << 1;
                self.x = (p >> 1) & 1 | ((p >> 5) & 1) << 1;
                self.b = p & 1 | ((p >> 4) & 1) << 1;
                self.map = if p & 0x80 != 0 { map::M0F } else { map::LEGACY };
                self.opcode = self.next()?;
                if rex2_invalid(self.map, self.opcode) {
                    return Err(DecodeError::Undefined);
                }
                // A1 with REX2 is JMPABS, which takes no REX2.W and no
                // 66, 67, F2, or F3.
                if self.map == map::LEGACY
                    && self.opcode == 0xA1
                    && (self.w || self.has_66 || self.has_67 || self.rep != 0)
                {
                    return Err(DecodeError::Undefined);
                }
            }
            0xC5 if self.is64() || next_is_reg(self) => {
                self.vex_prefix_check()?;
                let p = self.next()?;
                self.encoding = Encoding::Vex;
                self.r = !p >> 7 & 1;
                self.vvvv = !p >> 3 & 0xF;
                self.l = p >> 2 & 1;
                self.pp = p & 3;
                self.map = map::VEX0F;
                self.opcode = self.next()?;
            }
            0xC4 if self.is64() || next_is_reg(self) => {
                self.vex_prefix_check()?;
                let p0 = self.next()?;
                let p1 = self.next()?;
                self.encoding = Encoding::Vex;
                self.r = !p0 >> 7 & 1;
                self.x = !p0 >> 6 & 1;
                self.b = !p0 >> 5 & 1;
                self.map = match p0 & 0x1F {
                    1 => map::VEX0F,
                    2 => map::VEX0F38,
                    3 => map::VEX0F3A,
                    5 => map::VEX5,
                    7 => map::VEX7,
                    _ => return Err(DecodeError::Undefined),
                };
                self.w = p1 & 0x80 != 0;
                self.vvvv = !p1 >> 3 & 0xF;
                self.l = p1 >> 2 & 1;
                self.pp = p1 & 3;
                self.opcode = self.next()?;
            }
            0x62 if self.is64() || next_is_reg(self) => {
                self.vex_prefix_check()?;
                let p0 = self.next()?;
                let p1 = self.next()?;
                let p2 = self.next()?;
                self.encoding = Encoding::Evex;
                self.r = (!p0 >> 7 & 1) | (!p0 >> 4 & 1) << 1;
                // APX: B4 is P0 bit 3 (not inverted), X4 the inverse of
                // P1 bit 2 (U, formerly fixed at 1).
                self.x = (!p0 >> 6 & 1) | (!p1 >> 2 & 1) << 1;
                self.b = (!p0 >> 5 & 1) | (p0 >> 3 & 1) << 1;
                if !self.is64() && (p0 & 0x08 != 0 || p1 & 0x04 == 0) {
                    return Err(DecodeError::Undefined);
                }
                self.map = match p0 & 0x07 {
                    1 => map::EVEX0F,
                    2 => map::EVEX0F38,
                    3 => map::EVEX0F3A,
                    4 => map::EVEX4,
                    5 => map::EVEX5,
                    6 => map::EVEX6,
                    7 => map::EVEX7,
                    _ => return Err(DecodeError::Undefined),
                };
                self.w = p1 & 0x80 != 0;
                self.vvvv = (!p1 >> 3 & 0xF) | (!p2 >> 3 & 1) << 4;
                self.pp = p1 & 3;
                self.evex_z = p2 & 0x80 != 0;
                self.l = p2 >> 5 & 3;
                self.evex_b = p2 & 0x10 != 0;
                self.evex_aaa = p2 & 7;
                self.evex_p2 = p2;
                self.opcode = self.next()?;
            }
            // XOP (AMD): 8F with a map of 8 or more in its low five bits; POP
            // r/m (8F /0) has ModRM.reg 0, so its low five bits are below 8.
            0x8F if self.bytes.get(self.pos).is_some_and(|&n| n & 0x1F >= 8) => {
                self.vex_prefix_check()?;
                let p0 = self.next()?;
                let p1 = self.next()?;
                self.encoding = Encoding::Xop;
                self.r = !p0 >> 7 & 1;
                self.x = !p0 >> 6 & 1;
                self.b = !p0 >> 5 & 1;
                self.map = match p0 & 0x1F {
                    8 => map::XOP8,
                    9 => map::XOP9,
                    0x0A => map::XOPA,
                    _ => return Err(DecodeError::Undefined),
                };
                self.w = p1 & 0x80 != 0;
                self.vvvv = !p1 >> 3 & 0xF;
                self.l = p1 >> 2 & 1;
                self.pp = p1 & 3;
                // XOP has no implied prefixes.
                if self.pp != 0 {
                    return Err(DecodeError::Undefined);
                }
                self.opcode = self.next()?;
            }
            0x0F => {
                if self.quirks() & quirk::NO_0F != 0 {
                    return Err(DecodeError::Unsupported);
                }
                let b2 = self.next()?;
                if self.reroutes(1, b2) {
                    self.map = map::ALT0F;
                    self.opcode = b2;
                    return Ok(());
                }
                match b2 {
                    0x38 => {
                        self.map = map::M0F38;
                        self.opcode = self.next()?;
                    }
                    0x3A => {
                        self.map = map::M0F3A;
                        self.opcode = self.next()?;
                    }
                    0x0F => {
                        self.map = map::AMD3DNOW;
                        self.encoding = Encoding::ThreeDNow;
                    }
                    _ => {
                        self.map = map::M0F;
                        self.opcode = b2;
                    }
                }
            }
            _ => {
                self.map = map::LEGACY;
                self.opcode = b;
            }
        }
        if !self.is64()
            && matches!(
                self.encoding,
                Encoding::Vex | Encoding::Evex | Encoding::Xop
            )
        {
            // Outside 64-bit mode the inverted extension bits are ignored.
            self.r &= !1;
            self.x = 0;
            self.b = 0;
            self.vvvv &= 7;
        }
        Ok(())
    }

    /// VEX and EVEX may not follow 66, F2, F3, F0, or REX.
    fn vex_prefix_check(&self) -> Result<(), DecodeError> {
        if self.has_66 || self.rep != 0 || self.lock || self.rex {
            return Err(DecodeError::Undefined);
        }
        Ok(())
    }

    fn read_modrm(&mut self) -> Result<(), DecodeError> {
        let mut r = Reader {
            bytes: self.bytes,
            pos: self.pos,
        };
        let m = read_modrm(&mut r, self.address_size(), self.x, self.b, self.is64());
        self.pos = r.pos;
        self.modrm = Some(m?);
        Ok(())
    }

    /// The mandatory prefix selector: 1 = none, 2 = 66, 3 = F3, 4 = F2.
    fn mandatory_prefix(&self) -> u8 {
        if matches!(
            self.encoding,
            Encoding::Vex | Encoding::Evex | Encoding::Xop
        ) {
            return self.pp + 1;
        }
        if self.mp_override != 0 {
            return self.mp_override;
        }
        match self.last_simd {
            0x66 => 2,
            0xF3 => 3,
            0xF2 => 4,
            _ => 1,
        }
    }

    /// Whether 66 changes the operand size for this entry.
    fn opsize_prefix(&self, e: &Entry) -> bool {
        // (In APX's EVEX forms, EVEX.pp = 66 is the operand-size prefix.)
        let has_66 = self.has_66
            || (self.encoding == Encoding::Evex && self.pp == 1 && e.attrs & attr::APX != 0);
        operand_size_prefix(e, has_66)
    }

    /// The operand size in bytes for this entry.
    fn operand_size(&self, e: &Entry) -> u8 {
        operand_size(self.mode, e, self.opsize_prefix(e), self.w)
    }

    fn matches(&self, e: &Entry) -> bool {
        if e.attrs & attr::REX2 != 0 && self.encoding != Encoding::Rex2 {
            return false;
        }
        if e.attrs & attr::APX != 0 {
            if self.encoding != Encoding::Evex {
                return false;
            }
            let p2 = self.evex_p2;
            if e.nd & (1 << (p2 >> 4 & 1)) == 0 {
                return false;
            }
            if e.attrs & attr::SCC != 0 {
                if p2 & 0x0F != e.scc {
                    return false;
                }
            } else if e.nf & (1 << (p2 >> 2 & 1)) == 0 {
                return false;
            }
        }
        let pfx_ok = match e.pfx {
            0 => true,
            p => p == self.mandatory_prefix(),
        };
        if !pfx_ok {
            return false;
        }
        if let Some(m) = &self.modrm {
            if e.reg != 0xFF && m.reg != e.reg {
                return false;
            }
            if e.rm != 0xFF && m.rm != e.rm {
                return false;
            }
            match e.md {
                1 if m.md == 3 => return false,
                2 if m.md != 3 => return false,
                _ => {}
            }
        }
        if e.w & (1 << u8::from(self.w)) == 0 {
            return false;
        }
        let l = if self.evex_b
            && self.encoding == Encoding::Evex
            && self.modrm.is_some_and(|m| m.md == 3)
        {
            // With EVEX.b in the register form, L'L is the rounding mode
            // (for ER) and the vector length is 512.
            if e.attrs & (attr::ER | attr::SAE) != 0 {
                2
            } else {
                self.l
            }
        } else {
            self.l
        };
        if e.l & (1 << l) == 0 {
            return false;
        }
        match e.mode {
            1 if !self.is64() => return false,
            2 if self.is64() => return false,
            _ => {}
        }
        let os_bit = match self.operand_size(e) {
            2 => 1,
            4 => 2,
            _ => 4,
        };
        if e.os & os_bit == 0 {
            return false;
        }
        let as_bit = match self.address_size() {
            2 => 1,
            4 => 2,
            _ => 4,
        };
        e.asz & as_bit != 0
    }

    fn run(&mut self) -> Result<EncodedInstruction, DecodeError> {
        if self.quirks() & quirk::NO_MODE != 0 {
            return Err(DecodeError::Unsupported);
        }
        self.prefixes()?;
        self.prefix_end = self.pos;
        self.opcode()?;
        self.opcode_at = self.pos - 1;
        // A 66/F2/F3 prefix on an instruction that has no form for it (MMX,
        // mostly) is not a mandatory prefix: F2/F3 are shown as
        // `rep`/`repne` and 66 is ignored. This applies only when the plain
        // form has no XMM operands; SSE instructions are invalid instead.
        if matches!(self.encoding, Encoding::Legacy | Encoding::Rex2) && self.map != map::AMD3DNOW {
            let mp = self.mandatory_prefix();
            if mp >= 2 {
                let (start, count) = INDEX[self.map][usize::from(self.opcode)];
                let entries = &ENTRIES[usize::from(start)..usize::from(start) + usize::from(count)];
                let has_form = |p: u8| entries.iter().any(|e| e.pfx == p);
                let uses_xmm = |e: &Entry| {
                    e.ops
                        .iter()
                        .any(|o| matches!(o.loc, Loc::VecReg | Loc::VecRm | Loc::VecRmReg))
                };
                let plain = || entries.iter().filter(|e| e.pfx == 1);
                let fallback = !entries.iter().any(|e| e.pfx == 0 || e.pfx == mp)
                    && plain().next().is_some()
                    && !plain().any(uses_xmm)
                    && !has_form(3)
                    && !has_form(4)
                    && self.map == map::M0F;
                if fallback {
                    self.mp_override = 1;
                }
            }
        }
        let has_modrm = self.map == map::AMD3DNOW
            || HAS_MODRM[self.map][usize::from(self.opcode)] & (1 << self.mandatory_prefix()) != 0;
        if has_modrm {
            self.read_modrm()?;
            // The XSAVE family is #UD with REX2.
            if let Some(m) = self.modrm {
                let xsave = match self.opcode {
                    0xAE => (4..=6).contains(&m.reg),
                    0xC7 => (3..=5).contains(&m.reg),
                    _ => false,
                };
                if self.encoding == Encoding::Rex2
                    && self.map == map::M0F
                    && xsave
                    && m.md != 3
                    && self.mandatory_prefix() == 1
                {
                    return Err(DecodeError::Undefined);
                }
            }
        }
        if self.map == map::AMD3DNOW {
            self.opcode = self.next()?;
        }

        // The `90` family: with REX.B it is `xchg r8, rax`.
        let mut opcode = self.opcode;
        if self.map == map::LEGACY
            && opcode == 0x90
            && self.b & 1 != 0
            && self.mandatory_prefix() != 3
        {
            opcode = 0x91;
        }

        let (start, count) = INDEX[self.map][usize::from(opcode)];
        let candidates = &ENTRIES[usize::from(start)..usize::from(start) + usize::from(count)];
        let Some(mut found) = candidates.iter().position(|e| self.matches(e)) else {
            // Before the 80386, 64 to 67 aren't prefixes: instructions with
            // them are the 80386's.
            if self.quirks() & quirk::NO_386_PREFIXES != 0
                && self.map == map::LEGACY
                && (0x64..=0x67).contains(&opcode)
            {
                return Err(DecodeError::Unsupported);
            }
            return Err(DecodeError::Undefined);
        };
        // The form's features must be on; if they aren't, a later form
        // (one that is off by default, or a hint's plain `nop`) may be
        // what the CPU makes of the bytes.
        if !self.allowed(&candidates[found]) {
            found = match candidates[found + 1..]
                .iter()
                .position(|e| self.matches(e) && self.allowed(e))
            {
                Some(i) => found + 1 + i,
                None => self.without_mandatory_prefix(candidates)?,
            };
        }
        let entry = &candidates[found];
        let form = start + found as u16;

        // dumpbin treats conflicting mandatory prefixes on SIMD instructions
        // as invalid (it shows the earlier prefix as a lone byte); but 66
        // with the F3 or F2 of an instruction whose operand size it sets
        // (`popcnt`, `lzcnt`, `tzcnt`, `crc32` of 16 bits) is that.
        let operand_size = matches!(entry.pfx, 3 | 4)
            && self.seen_simd == 1 | if entry.pfx == 3 { 4 } else { 2 }
            && self.opsize_prefix(entry)
            && entry
                .ops
                .iter()
                .any(|o| o.size == Size::V || o.msize == Size::V);
        if entry.pfx != 0
            && self.encoding == Encoding::Legacy
            && self.seen_simd.count_ones() > 1
            && !operand_size
        {
            return Err(DecodeError::Undefined);
        }
        // EVEX.U (X4) only extends a memory operand's index: it must be
        // clear in register forms.
        if self.encoding == Encoding::Evex
            && self.x & 2 != 0
            && self.modrm.is_none_or(|m| m.md == 3)
        {
            return Err(DecodeError::Undefined);
        }
        let mut apx = Apx::default();
        if entry.attrs & attr::APX != 0 {
            apx = self.apx(entry)?;
        }
        // EVEX.L'L = 3 is reserved, except as a rounding mode.
        if self.encoding == Encoding::Evex
            && self.l == 3
            && !(self.evex_b
                && self.modrm.is_some_and(|m| m.md == 3)
                && entry.attrs & (attr::ER | attr::SAE) != 0)
            && entry.attrs & attr::LIG == 0
        {
            return Err(DecodeError::Undefined);
        }
        // VEX/EVEX.vvvv (and EVEX.V') must be 1111b when the instruction has
        // no operand there. With VSIB, EVEX.V' extends the index instead.
        // (CCMP/CTEST's vvvv is its default flags value.)
        if matches!(
            self.encoding,
            Encoding::Vex | Encoding::Evex | Encoding::Xop
        ) && entry.attrs & attr::SCC == 0
        {
            let uses = |l: Loc| entry.ops.iter().any(|o| o.loc == l);
            let unused = if uses(Loc::VecVvvv)
                || uses(Loc::GprVvvv)
                || uses(Loc::KVvvv)
                || uses(Loc::TmmVvvv)
            {
                0
            } else if uses(Loc::Vsib) {
                0x0F
            } else {
                0x1F
            };
            if self.vvvv & unused != 0 {
                return Err(DecodeError::Undefined);
            }
        }
        // (The instruction is built in place: returned as it is, not
        // copied out and back to finish it.)
        self.build(entry, form, self.opcode, apx)
    }

    /// Checks an APX EVEX form's payload, which holds ND, NF, and SCC in
    /// place of masking, broadcast, and vector length, and takes those out
    /// of the EVEX state that the operands are built from.
    fn apx(&mut self, e: &Entry) -> Result<Apx, DecodeError> {
        let p2 = self.evex_p2;
        // z and L'L must be 0; so must the opmask bits that aren't NF.
        if p2 & 0xE0 != 0 {
            return Err(DecodeError::Undefined);
        }
        let mut apx = Apx::default();
        if e.attrs & attr::SCC != 0 {
            apx.flags |= crate::instruction::apx::DFV;
            // EVEX.vvvv, not inverted: OF, SF, ZF, CF.
            apx.dfv = !self.vvvv & 0x0F;
        } else {
            if p2 & 0x03 != 0 {
                return Err(DecodeError::Undefined);
            }
            let nf = p2 & 0x04 != 0;
            if nf && e.attrs & attr::NF != 0 {
                apx.flags |= crate::instruction::apx::NF;
            }
        }
        // ND and NF are not broadcast and masking.
        self.evex_b = false;
        self.evex_aaa = 0;
        self.evex_z = false;
        Ok(apx)
    }

    /// A legacy instruction whose F3 or F2 form the CPU doesn't have is
    /// what CPUs before it make of the bytes: the form without the prefix,
    /// which they ignore (`lzcnt` is `bsr`, `wbnoinvd` is `wbinvd`), if
    /// the CPU has that, and it has a ModRM byte just as the other does.
    fn without_mandatory_prefix(&mut self, candidates: &[Entry]) -> Result<usize, DecodeError> {
        let mp = self.mandatory_prefix();
        if !matches!(self.encoding, Encoding::Legacy | Encoding::Rex2)
            || !matches!(mp, 3 | 4)
            || self.mp_override != 0
        {
            return Err(DecodeError::Unsupported);
        }
        let modrm = HAS_MODRM[self.map][usize::from(self.opcode)];
        if (modrm >> mp & 1) != (modrm >> 1 & 1) {
            return Err(DecodeError::Unsupported);
        }
        self.mp_override = 1;
        let found = candidates
            .iter()
            .position(|e| e.pfx != 0 && self.matches(e) && self.allowed(e));
        if found.is_none() {
            self.mp_override = 0;
        }
        found.ok_or(DecodeError::Unsupported)
    }

    /// Whether `e`'s ISA set (for this instruction's variant of it) is
    /// allowed.
    #[inline]
    fn allowed(&self, e: &Entry) -> bool {
        // With every default ISA set on, every form that is on by default
        // is allowed (whichever variant it is).
        if self.quirks() & quirk::NARROW == 0 && e.isa & spec::ISA_OFF == 0 {
            return true;
        }
        let p2 = self.evex_p2;
        let nd_or_nf = e.attrs & attr::APX != 0
            && (p2 & 0x10 != 0 || (e.attrs & attr::SCC == 0 && p2 & 0x04 != 0));
        let set = ISA_ROWS[usize::from(e.isa & spec::ISA_ROW)]
            [isa_variant(e, self.vector_length(e), nd_or_nf)];
        self.config.allows(set)
    }

    fn vector_length(&self, e: &Entry) -> u16 {
        match self.encoding {
            Encoding::Vex | Encoding::Xop => 16 << self.l,
            Encoding::Evex => {
                if self.evex_b
                    && self.modrm.is_some_and(|m| m.md == 3)
                    && e.attrs & (attr::ER | attr::SAE) != 0
                {
                    64
                } else {
                    16 << self.l.min(2)
                }
            }
            _ => 16,
        }
    }

    fn element_size(&self, e: &Entry) -> u16 {
        if e.elem != 0 {
            u16::from(e.elem)
        } else if e.attrs & attr::ELEM_W != 0 {
            if self.w { 8 } else { 4 }
        } else {
            4
        }
    }

    /// What building `e`'s operands needs of the decoder's state.
    fn context(&self, e: &Entry, opcode: u8) -> Context {
        let modrm = self.modrm.unwrap_or_default();
        let is_evex = self.encoding == Encoding::Evex;
        let os = self.operand_size(e);
        Context {
            is64: self.is64(),
            is_evex,
            os,
            asz: self.address_size(),
            vl: self.vector_length(e),
            elem: self.element_size(e),
            w64: self.w && self.is64(),
            rex_byte_regs: self.rex
                || matches!(
                    self.encoding,
                    Encoding::Vex | Encoding::Evex | Encoding::Xop
                ),
            r: self.r,
            x: self.x,
            b: self.b,
            vvvv: self.vvvv,
            segment: self.segment,
            broadcast: is_evex && self.evex_b && self.modrm.is_some_and(|m| m.md != 3),
            modrm,
            opcode,
            vex: self.encoding == Encoding::Vex,
            relative_width: relative_width(self.mode, self.opsize_prefix(e), self.w, os),
        }
    }

    fn build(
        &mut self,
        e: &Entry,
        form: u16,
        opcode: u8,
        apx: Apx,
    ) -> Result<EncodedInstruction, DecodeError> {
        let c = self.context(e, opcode);
        let is_evex = c.is_evex;
        if c.broadcast && e.attrs & attr::BCST == 0 {
            return Err(DecodeError::Undefined);
        }
        let immediates = self.pos;
        let mut ops = [Operand::None; 5];
        let built = operands::<false>(&c, e, self.bytes, &mut self.pos, &mut ops)?;
        let len = self.pos;

        // EVEX: masking, rounding.
        if is_evex {
            if self.evex_b && c.modrm.md == 3 && e.attrs & attr::ER == 0 && e.attrs & attr::SAE == 0
            {
                return Err(DecodeError::Undefined);
            }
            if self.evex_aaa != 0 && e.attrs & attr::MASK == 0 {
                return Err(DecodeError::Undefined);
            }
            if self.evex_z && (e.attrs & attr::ZERO == 0 || self.evex_aaa == 0) {
                return Err(DecodeError::Undefined);
            }
            // A store takes no zero-masking (or broadcast) into memory.
            if e.attrs & attr::STORE != 0 && built.memory.is_some() && (self.evex_z || c.broadcast)
            {
                return Err(DecodeError::Undefined);
            }
            if e.attrs & attr::MASK_REQ != 0 && self.evex_aaa == 0 {
                return Err(DecodeError::Undefined);
            }
        }

        // `{evex}` where another encoding would do: one without NF or ND
        // (and for VEX's twins, without r16-r31, which VEX can't reach).
        let plain = e.attrs & attr::APX == 0 || self.evex_p2 & 0x14 == 0;
        let evex_vex = is_evex && plain && e.attrs & attr::EVEX_VEX != 0;
        let mut apx_flags = apx.flags;
        if e.attrs & attr::NORSP != 0 || evex_vex {
            // (These need the registers.)
            let mut at = immediates;
            let built = operands::<true>(&c, e, self.bytes, &mut at, &mut ops)?;
            let operands = &ops[..built.count];
            if e.attrs & attr::NORSP != 0 {
                let rsp = operands
                    .iter()
                    .any(|o| matches!(o, Operand::Register(r) if r.index() == 4));
                // (POP2 into one register twice is #UD.)
                let same = operands.first() == operands.get(1)
                    && e.mnemonic != Mnemonic::Push2
                    && e.mnemonic != Mnemonic::Push2p;
                if rsp || same {
                    return Err(DecodeError::Undefined);
                }
            }
            if evex_vex && !uses_egpr(operands) {
                apx_flags |= crate::instruction::apx::EVEX;
            }
        }
        if is_evex && plain && e.attrs & attr::EVEX_PROMOTED != 0 {
            apx_flags |= crate::instruction::apx::EVEX;
        }

        let mut bytes = [0; MAX_LENGTH];
        bytes[..len].copy_from_slice(&self.bytes[..len]);
        let mut layout = self.prefix_end as u8;
        if let Some(m) = self.modrm {
            layout |= layout::MODRM;
            if m.sib_index.is_some() {
                layout |= layout::SIB;
            }
            let size = match m.displacement_size {
                0 => 0,
                1 => 1,
                2 => 2,
                _ => 3,
            };
            layout |= size << layout::DISPLACEMENT_SHIFT;
        }
        let mode = match self.mode {
            Mode::Bits16 => 0,
            Mode::Bits32 => 1,
            Mode::Bits64 => 2,
        };
        let mut st = mode | (self.encoding as u8) << state::ENCODING_SHIFT;
        if self.rex {
            st |= state::REX;
        }
        if self.w {
            st |= state::W;
        }
        if self.opsize_prefix(e) {
            st |= state::OPERAND_SIZE;
        }
        let mut lg = self.segment.map_or(0, |s| s + 1);
        if self.lock {
            lg |= legacy::LOCK;
        }
        lg |= match self.rep {
            0xF2 => 1,
            0xF3 => 2,
            _ => 0,
        } << legacy::REP_SHIFT;
        if self.has_66 {
            lg |= legacy::OPERAND_SIZE;
        }
        if self.has_67 {
            lg |= legacy::ADDRESS_SIZE;
        }
        let mut extension = self.r | self.x << 2 | self.b << 4;
        if self.evex_b {
            extension |= extension::EVEX_B;
        }
        if is_evex && self.evex_z {
            extension |= extension::Z;
        }
        let vl = if matches!(
            self.encoding,
            Encoding::Vex | Encoding::Evex | Encoding::Xop
        ) {
            match c.vl {
                16 => 1,
                32 => 2,
                _ => 3,
            }
        } else {
            0
        };
        let aaa = if is_evex { self.evex_aaa } else { 0 };
        Ok(EncodedInstruction {
            bytes,
            len: len as u8,
            mnemonic: e.mnemonic,
            form,
            sizes: c.os | c.asz << 4,
            opcode_at: self.opcode_at as u8,
            layout,
            state: st,
            legacy: lg,
            extension,
            vex: self.vvvv | self.l << 5,
            evex: aaa | apx_flags | vl << crate::instruction::evex::VECTOR_LENGTH_SHIFT,
        })
    }
}

/// The register extensions' bits in `EncodedInstruction::extension`.
pub(crate) mod extension {
    /// R: two bits (REX's, then APX's).
    pub const R_SHIFT: u8 = 0;
    pub const X_SHIFT: u8 = 2;
    pub const B_SHIFT: u8 = 4;
    pub const EVEX_B: u8 = 1 << 6;
    pub const Z: u8 = 1 << 7;
}

/// A cursor over an instruction's bytes.
struct Reader<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Reader<'_> {
    #[inline]
    fn next(&mut self) -> Result<u8, DecodeError> {
        let b = self
            .bytes
            .get(self.pos)
            .copied()
            .ok_or_else(|| short(self.pos + 1))?;
        self.pos += 1;
        Ok(b)
    }

    #[inline]
    fn read_le(&mut self, size: usize) -> Result<u64, DecodeError> {
        let end = self.pos + size;
        let slice = self.bytes.get(self.pos..end).ok_or_else(|| short(end))?;
        self.pos = end;
        Ok(slice
            .iter()
            .rev()
            .fold(0u64, |acc, &b| acc << 8 | u64::from(b)))
    }
}

/// A ModRM byte (and its SIB and displacement), at the reader's place:
/// `x` and `b` extend the index and base.
#[inline(always)]
fn read_modrm(
    r: &mut Reader<'_>,
    address_size: u8,
    x: u8,
    b: u8,
    is64: bool,
) -> Result<ModRm, DecodeError> {
    let byte = r.next()?;
    let mut m = ModRm {
        md: byte >> 6,
        reg: byte >> 3 & 7,
        rm: byte & 7,
        scale: 1,
        ..ModRm::default()
    };
    if m.md == 3 {
        return Ok(m);
    }
    if address_size == 2 {
        const BASES: [(Option<u8>, Option<u8>); 8] = [
            (Some(3), Some(6)),
            (Some(3), Some(7)),
            (Some(5), Some(6)),
            (Some(5), Some(7)),
            (Some(6), None),
            (Some(7), None),
            (Some(5), None),
            (Some(3), None),
        ];
        let (base, index) = BASES[usize::from(m.rm)];
        m.base = base;
        m.index = index;
        match m.md {
            0 if m.rm == 6 => {
                m.base = None;
                m.displacement = i64::from(r.read_le(2)? as u16 as i16);
                m.displacement_size = 2;
            }
            1 => {
                m.displacement = i64::from(r.next()? as i8);
                m.displacement_size = 1;
            }
            2 => {
                m.displacement = i64::from(r.read_le(2)? as u16 as i16);
                m.displacement_size = 2;
            }
            _ => {}
        }
        return Ok(m);
    }
    let mut base = m.rm;
    if m.rm == 4 {
        let sib = r.next()?;
        m.scale = 1 << (sib >> 6);
        let index = sib >> 3 & 7 | x << 3;
        m.sib_index = Some(index);
        m.index = (index != 4).then_some(index);
        base = sib & 7;
        if base == 5 && m.md == 0 {
            m.base = None;
            m.displacement = i64::from(r.read_le(4)? as u32 as i32);
            m.displacement_size = 4;
            return Ok(m);
        }
    } else if m.rm == 5 && m.md == 0 {
        m.displacement = i64::from(r.read_le(4)? as u32 as i32);
        m.displacement_size = 4;
        m.rip = is64;
        return Ok(m);
    }
    m.base = Some(base | b << 3);
    match m.md {
        1 => {
            m.displacement = i64::from(r.next()? as i8);
            m.displacement_size = 1;
        }
        2 => {
            m.displacement = i64::from(r.read_le(4)? as u32 as i32);
            m.displacement_size = 4;
        }
        _ => {}
    }
    Ok(m)
}

/// Whether an operand-size prefix (66, or APX's EVEX.pp of 66: `has_66`)
/// changes form `e`'s operand size.
#[inline]
pub(crate) fn operand_size_prefix(e: &Entry, has_66: bool) -> bool {
    has_66
        && (e.pfx != 2 || e.attrs & attr::OS66 != 0)
        && e.attrs & (attr::NO66 | attr::NO_OS16) == 0
}

/// Form `e`'s operand size in bytes in `mode`, with the operand-size
/// prefix applying (`os16`) or not, and with W or not.
#[inline]
pub(crate) fn operand_size(mode: Mode, e: &Entry, os16: bool, w: bool) -> u8 {
    match mode {
        Mode::Bits64 => {
            if e.attrs & attr::F64 != 0 || w {
                8
            } else if os16 {
                2
            } else if e.attrs & attr::D64 != 0 {
                8
            } else {
                4
            }
        }
        Mode::Bits32 => {
            if os16 {
                2
            } else {
                4
            }
        }
        Mode::Bits16 => {
            if os16 {
                4
            } else {
                2
            }
        }
    }
}

/// The width (in bytes) a relative branch's target is truncated to.
pub(crate) fn relative_width(mode: Mode, opsize_prefix: bool, w: bool, os: u8) -> u8 {
    // In 64-bit mode an operand-size prefix truncates the target to
    // 16 bits (as AMD processors do, and as dumpbin shows it), though
    // rel32 branches still read four bytes.
    match mode {
        Mode::Bits64 if opsize_prefix && !w => 2,
        Mode::Bits64 => 8,
        _ => os.max(2),
    }
}

/// What building an instruction's operands needs: its decoded state.
#[derive(Clone, Copy)]
pub(crate) struct Context {
    pub is64: bool,
    pub is_evex: bool,
    /// The operand size, address size, vector length, and element size,
    /// in bytes.
    pub os: u8,
    pub asz: u8,
    pub vl: u16,
    pub elem: u16,
    /// REX.W in 64-bit mode.
    pub w64: bool,
    /// Byte registers 4 to 7 are `spl` to `dil`.
    pub rex_byte_regs: bool,
    pub r: u8,
    pub x: u8,
    pub b: u8,
    pub vvvv: u8,
    pub segment: Option<u8>,
    /// EVEX.b on a memory operand.
    pub broadcast: bool,
    /// (The default if there is none.)
    pub modrm: ModRm,
    pub opcode: u8,
    /// A VEX encoding (compare pseudo-ops take 32 predicates).
    pub vex: bool,
    pub relative_width: u8,
}

impl Context {
    /// One with these sizes (for the encoder: only its sizes are read).
    pub(crate) fn of_sizes(os: u8, asz: u8, vl: u16, w64: bool) -> Self {
        Context {
            is64: false,
            is_evex: false,
            os,
            asz,
            vl,
            elem: 4,
            w64,
            rex_byte_regs: false,
            r: 0,
            x: 0,
            b: 0,
            vvvv: 0,
            segment: None,
            broadcast: false,
            modrm: ModRm::default(),
            opcode: 0,
            vex: false,
            relative_width: 0,
        }
    }

    /// An instruction's (of form `e`), from what decoding it found: its
    /// context, and where its immediates start.
    #[inline(always)]
    pub(crate) fn of(i: &EncodedInstruction, e: &Entry) -> (Self, usize) {
        let encoding = i.encoding();
        let is64 = i.mode() == Mode::Bits64;
        let ext = i.extension;
        let x = ext >> extension::X_SHIFT & 3;
        let b = ext >> extension::B_SHIFT & 3;
        let asz = i.address_size();
        let os = i.operand_size();
        let w = i.state & state::W != 0;
        let at = usize::from(i.opcode_at) + 1;
        let (modrm, immediates) = if i.layout & layout::MODRM != 0 {
            let mut r = Reader {
                bytes: i.bytes(),
                pos: at,
            };
            let m = read_modrm(&mut r, asz, x, b, is64).unwrap_or_default();
            (m, r.pos)
        } else {
            (ModRm::default(), at)
        };
        let is_evex = encoding == Encoding::Evex;
        let vl = match i.vector_length() {
            0 => 16,
            n => u16::from(n),
        };
        let elem = if e.elem != 0 {
            u16::from(e.elem)
        } else if e.attrs & attr::ELEM_W != 0 && w {
            8
        } else {
            4
        };
        let context = Context {
            is64,
            is_evex,
            os,
            asz,
            vl,
            elem,
            w64: w && is64,
            rex_byte_regs: i.state & state::REX != 0
                || matches!(encoding, Encoding::Vex | Encoding::Evex | Encoding::Xop),
            r: ext >> extension::R_SHIFT & 3,
            x,
            b,
            vvvv: i.vex & 0x1F,
            segment: match i.legacy & legacy::SEGMENT {
                0 => None,
                s => Some(s - 1),
            },
            broadcast: is_evex
                && ext & extension::EVEX_B != 0
                && i.layout & layout::MODRM != 0
                && modrm.md != 3,
            modrm,
            opcode: i.bytes[usize::from(i.opcode_at)],
            vex: encoding == Encoding::Vex,
            relative_width: relative_width(i.mode(), i.state & state::OPERAND_SIZE != 0, w, os),
        };
        (context, immediates)
    }

    /// A general-purpose register's size in bytes, for an operand of `size`.
    #[inline]
    pub(crate) fn gpr_size(&self, size: Size) -> u8 {
        match size {
            Size::B => 1,
            Size::W => 2,
            Size::D => 4,
            Size::Q => 8,
            Size::V => self.os,
            Size::Z4 => self.os.min(4),
            Size::Yw => {
                if self.w64 {
                    8
                } else {
                    4
                }
            }
            Size::A => self.asz,
            _ => self.os,
        }
    }

    /// A vector register's width in bytes, for an operand of `size`.
    #[inline]
    pub(crate) fn vec_width(&self, size: Size) -> u16 {
        let vl = self.vl;
        match size {
            Size::X => 16,
            Size::Y => 32,
            Size::Z => 64,
            Size::Vl => vl,
            Size::VlHalf => (vl / 2).max(16),
            Size::VlQuarter => (vl / 4).max(16),
            Size::VlEighth => (vl / 8).max(16),
            _ => 16,
        }
    }

    /// The memory size of an operand of `size`.
    pub(crate) fn mem_size(&self, size: Size) -> MemorySize {
        let vl = self.vl;
        match size {
            Size::None => MemorySize::None,
            Size::B => MemorySize::Byte,
            Size::W => MemorySize::Word,
            Size::D => MemorySize::Dword,
            Size::Q => MemorySize::Qword,
            Size::Mm => MemorySize::Mmword,
            Size::O => MemorySize::Oword,
            Size::X => MemorySize::Xmmword,
            Size::Y => MemorySize::Ymmword,
            Size::Z => MemorySize::Zmmword,
            Size::T => MemorySize::Tbyte,
            Size::F => MemorySize::Fword,
            Size::V | Size::Z4 | Size::Yw | Size::A => {
                MemorySize::from_bytes(u16::from(self.gpr_size(size)))
            }
            Size::P => match self.os {
                2 => MemorySize::Dword,
                4 => MemorySize::Fword,
                _ => MemorySize::Tbyte,
            },
            Size::Pair => MemorySize::from_bytes(u16::from(self.os) * 2),
            Size::Zw => MemorySize::Zword,
            Size::Tile => MemorySize::Tile,
            Size::Vl => MemorySize::from_bytes(vl),
            Size::VlHalf => vector_part(vl / 2),
            Size::VlQuarter => vector_part(vl / 4),
            Size::VlEighth => vector_part(vl / 8),
        }
    }

    /// The memory operand the ModRM byte encodes (with a vector index of
    /// `vsib` bytes, for VSIB).
    fn memory(&self, size: MemorySize, vsib: Option<u16>) -> Memory {
        let modrm = &self.modrm;
        let asz = self.asz;
        let gpr = |i: u8| Register::gpr(asz, i, true);
        let segment = self
            .segment
            .map(|s| Register::new(RegisterClass::Segment, s));
        let (base, index) = if asz == 2 {
            (
                modrm.base.map(|i| Register::gpr(2, i, true)),
                modrm.index.map(|i| Register::gpr(2, i, true)),
            )
        } else if modrm.rip {
            (
                Some(Register::new(
                    RegisterClass::Ip,
                    if asz == 8 { 0 } else { 1 },
                )),
                None,
            )
        } else if let Some(width) = vsib {
            // A vector index: X3 and (EVEX) V' extend it; X4 doesn't.
            let index = modrm.sib_index.map(|i| {
                i & 0x0F
                    | if self.is_evex {
                        (self.vvvv >> 4) << 4
                    } else {
                        0
                    }
            });
            (
                modrm.base.map(gpr),
                index.map(|i| Register::vector(width, i)),
            )
        } else {
            (modrm.base.map(gpr), modrm.index.map(gpr))
        };
        Memory {
            segment,
            base,
            index,
            scale: if index.is_some() { modrm.scale } else { 1 },
            displacement: modrm.displacement,
            displacement_size: modrm.displacement_size,
            size,
            address_size: asz,
            broadcast: 0,
            moffs: false,
        }
    }
}

/// What building (or checking) an instruction's operands found.
struct Built {
    count: usize,
    /// The memory operand the ModRM byte encodes.
    memory: Option<usize>,
}

/// Reads form `e`'s operands from `bytes` (their immediates from `pos`,
/// which ends past them), checking each; with `BUILD`, writes them to
/// `ops`.
#[allow(clippy::too_many_lines)]
#[inline(always)]
fn operands<const BUILD: bool>(
    c: &Context,
    e: &Entry,
    bytes: &[u8],
    pos: &mut usize,
    ops: &mut [Operand; 5],
) -> Result<Built, DecodeError> {
    let mut r = Reader { bytes, pos: *pos };
    let modrm = c.modrm;
    let reg_index = modrm.reg | c.r << 3;
    // REX2's R4 is for general-purpose registers only (EVEX's R' does
    // extend vector registers).
    let vec_reg_index = if c.is_evex {
        reg_index
    } else {
        modrm.reg | (c.r & 1) << 3
    };
    let rm_index = modrm.rm | c.b << 3;
    let segment = c.segment.map(|s| Register::new(RegisterClass::Segment, s));
    let mut count = 0;
    let mut memory = None;
    let mut is4 = 0u8;
    for spec in e.ops.iter().take_while(|s| s.loc != Loc::None) {
        let op = match spec.loc {
            Loc::None => Operand::None,
            Loc::GprRm | Loc::GprRmReg | Loc::Mem if modrm.md != 3 => {
                if spec.loc == Loc::GprRmReg {
                    return Err(DecodeError::Undefined);
                }
                // A tile in memory needs a SIB byte (XED: RM=100b SIB).
                if spec.msize == Size::Tile && modrm.sib_index.is_none() {
                    return Err(DecodeError::Undefined);
                }
                memory = Some(count);
                if BUILD {
                    Operand::Memory(c.memory(c.mem_size(spec.msize), None))
                } else {
                    Operand::None
                }
            }
            Loc::GprRm | Loc::GprRmReg => Operand::Register(Register::gpr(
                c.gpr_size(spec.size),
                rm_index,
                c.rex_byte_regs,
            )),
            Loc::Mem => return Err(DecodeError::Undefined),
            Loc::GprReg => Operand::Register(Register::gpr(
                c.gpr_size(spec.size),
                reg_index,
                c.rex_byte_regs,
            )),
            Loc::GprVvvv => {
                // (EVEX.V' is APX's V4.)
                let index = if c.is_evex { c.vvvv } else { c.vvvv & 0xF };
                Operand::Register(Register::gpr(c.gpr_size(spec.size), index, true))
            }
            Loc::GprOpcode => Operand::Register(Register::gpr(
                c.gpr_size(spec.size),
                c.opcode & 7 | c.b << 3,
                c.rex_byte_regs,
            )),
            Loc::Imm => {
                let size = c.gpr_size(spec.size);
                let value = r.read_le(usize::from(size))?;
                Operand::Immediate(Immediate { value, size })
            }
            Loc::ImmSx8 => {
                let value = i64::from(r.next()? as i8) as u64;
                Operand::Immediate(Immediate {
                    value: truncate(value, c.os),
                    size: c.os,
                })
            }
            Loc::ImmSx => {
                let size = c.os.min(4);
                let raw = r.read_le(usize::from(size))?;
                let value = if size == 2 {
                    i64::from(raw as u16 as i16) as u64
                } else {
                    i64::from(raw as u32 as i32) as u64
                };
                Operand::Immediate(Immediate {
                    value: truncate(value, c.os),
                    size: c.os,
                })
            }
            Loc::Imm2 => {
                let value = r.next()?;
                Operand::Immediate(Immediate {
                    value: value.into(),
                    size: 1,
                })
            }
            Loc::Abs64 => Operand::Absolute(r.read_le(8)?),
            Loc::Rel => {
                let size = c.gpr_size(spec.size);
                let raw = r.read_le(usize::from(size))?;
                let disp = match size {
                    1 => i64::from(raw as u8 as i8),
                    2 => i64::from(raw as u16 as i16),
                    _ => i64::from(raw as u32 as i32),
                };
                Operand::Relative(Relative {
                    displacement: disp,
                    width: c.relative_width,
                })
            }
            Loc::Moffs => {
                let value = r.read_le(usize::from(c.asz))?;
                Operand::Memory(Memory {
                    segment,
                    base: None,
                    index: None,
                    scale: 1,
                    displacement: value as i64,
                    displacement_size: c.asz,
                    size: c.mem_size(spec.msize),
                    address_size: c.asz,
                    broadcast: 0,
                    moffs: true,
                })
            }
            Loc::FarPtr => {
                let offset_size = c.os.min(4);
                let offset = r.read_le(usize::from(offset_size))? as u32;
                let segment = r.read_le(2)? as u16;
                Operand::Far {
                    segment,
                    offset,
                    offset_size,
                }
            }
            Loc::StrSrc | Loc::StrDst => {
                let src = spec.loc == Loc::StrSrc;
                Operand::Memory(Memory {
                    // Outside 64-bit mode the destination is shown as es:[edi].
                    segment: if src {
                        segment
                    } else if c.is64 {
                        None
                    } else {
                        Some(Register::new(RegisterClass::Segment, 0))
                    },
                    base: Some(Register::gpr(c.asz, if src { 6 } else { 7 }, true)),
                    index: None,
                    scale: 1,
                    displacement: 0,
                    displacement_size: 0,
                    size: c.mem_size(spec.msize),
                    address_size: c.asz,
                    broadcast: 0,
                    moffs: false,
                })
            }
            Loc::Xlat => Operand::Memory(Memory {
                segment,
                base: Some(Register::gpr(c.asz, 3, true)),
                index: None,
                scale: 1,
                displacement: 0,
                displacement_size: 0,
                size: MemorySize::Byte,
                address_size: c.asz,
                broadcast: 0,
                moffs: false,
            }),
            Loc::Fixed => {
                let class = fixed_register_class(spec.fixed >> 8);
                Operand::Register(Register::new(class, (spec.fixed & 0xFF) as u8))
            }
            Loc::FixedGpr => {
                Operand::Register(Register::gpr(c.gpr_size(spec.size), spec.fixed as u8, true))
            }
            Loc::One => Operand::Immediate(Immediate {
                value: u64::from(spec.fixed.max(1)),
                size: 1,
            }),
            Loc::StRm => Operand::Register(Register::new(RegisterClass::St, modrm.rm)),
            Loc::MmxReg => Operand::Register(Register::new(RegisterClass::Mmx, modrm.reg)),
            Loc::MmxRm | Loc::MmxRmReg if modrm.md == 3 => {
                Operand::Register(Register::new(RegisterClass::Mmx, modrm.rm))
            }
            Loc::MmxRm => {
                memory = Some(count);
                if BUILD {
                    Operand::Memory(c.memory(c.mem_size(spec.msize), None))
                } else {
                    Operand::None
                }
            }
            Loc::MmxRmReg => return Err(DecodeError::Undefined),
            Loc::VecReg => {
                Operand::Register(Register::vector(c.vec_width(spec.size), vec_reg_index))
            }
            Loc::VecVvvv => Operand::Register(Register::vector(c.vec_width(spec.size), c.vvvv)),
            Loc::VecRm | Loc::VecRmReg if modrm.md == 3 => {
                // A vector register: B3 and (EVEX) X3 extend it; B4
                // is for general-purpose registers only.
                let index = modrm.rm | (c.b & 1) << 3 | if c.is_evex { (c.x & 1) << 4 } else { 0 };
                Operand::Register(Register::vector(c.vec_width(spec.size), index))
            }
            Loc::VecRm => {
                memory = Some(count);
                if BUILD {
                    let mut m = c.memory(c.mem_size(spec.msize), None);
                    if c.broadcast {
                        m.size = MemorySize::from_bytes(c.elem);
                        m.broadcast = (c.vl / c.elem) as u8;
                    }
                    Operand::Memory(m)
                } else {
                    Operand::None
                }
            }
            Loc::VecRmReg => return Err(DecodeError::Undefined),
            Loc::Is4Low => Operand::Immediate(Immediate {
                value: u64::from(is4 & 3),
                size: 1,
            }),
            Loc::VecIs4 => {
                let imm = r.next()?;
                is4 = imm;
                let index = if c.is64 { imm >> 4 } else { imm >> 4 & 7 };
                Operand::Register(Register::vector(c.vec_width(spec.size), index))
            }
            Loc::SegReg if modrm.reg > 5 => return Err(DecodeError::Undefined),
            Loc::SegReg => Operand::Register(Register::new(RegisterClass::Segment, modrm.reg)),
            // (There are no control or debug registers 16-31.)
            Loc::CrReg | Loc::DrReg if reg_index >= 16 => return Err(DecodeError::Undefined),
            Loc::CrReg => Operand::Register(Register::new(RegisterClass::Control, reg_index)),
            Loc::DrReg => Operand::Register(Register::new(RegisterClass::Debug, reg_index)),
            Loc::TrReg => Operand::Register(Register::new(RegisterClass::Test, modrm.reg)),
            // An opmask register in ModRM.reg takes no REX/VEX/EVEX.R
            // or R' (#UD otherwise: XED's MASK_R).
            Loc::KReg if c.r != 0 => return Err(DecodeError::Undefined),
            Loc::KReg => Operand::Register(Register::new(RegisterClass::Mask, modrm.reg)),
            Loc::KRm | Loc::KRmReg if modrm.md == 3 => {
                Operand::Register(Register::new(RegisterClass::Mask, modrm.rm))
            }
            Loc::KRm => {
                memory = Some(count);
                if BUILD {
                    Operand::Memory(c.memory(c.mem_size(spec.msize), None))
                } else {
                    Operand::None
                }
            }
            Loc::KRmReg => return Err(DecodeError::Undefined),
            // Nor in vvvv, whose fourth bit must be clear (MASK_N).
            Loc::KVvvv if c.vvvv & 0x18 != 0 => return Err(DecodeError::Undefined),
            Loc::KVvvv => Operand::Register(Register::new(RegisterClass::Mask, c.vvvv & 7)),
            // Likewise a tile register in an EVEX form (XED's TMM_R3).
            Loc::TmmReg if c.is_evex && c.r != 0 => return Err(DecodeError::Undefined),
            Loc::TmmReg => Operand::Register(Register::new(RegisterClass::Tmm, modrm.reg)),
            // And in rm, EVEX.B and X must be clear (XED's TMM_B3).
            Loc::TmmRmReg if c.is_evex && (c.b | c.x) & 1 != 0 => {
                return Err(DecodeError::Undefined);
            }
            Loc::TmmRmReg => Operand::Register(Register::new(RegisterClass::Tmm, modrm.rm)),
            Loc::TmmVvvv => Operand::Register(Register::new(RegisterClass::Tmm, c.vvvv & 7)),
            Loc::BndReg if modrm.reg > 3 => return Err(DecodeError::Undefined),
            Loc::BndReg => Operand::Register(Register::new(RegisterClass::Bound, modrm.reg)),
            Loc::BndRm if modrm.md == 3 && modrm.rm > 3 => return Err(DecodeError::Undefined),
            Loc::BndRm if modrm.md == 3 => {
                Operand::Register(Register::new(RegisterClass::Bound, modrm.rm))
            }
            Loc::BndRm => {
                memory = Some(count);
                if BUILD {
                    Operand::Memory(c.memory(c.mem_size(spec.msize), None))
                } else {
                    Operand::None
                }
            }
            Loc::Vsib => {
                if modrm.md == 3 || modrm.sib_index.is_none() {
                    return Err(DecodeError::Undefined);
                }
                memory = Some(count);
                if BUILD {
                    let mut m = c.memory(c.mem_size(spec.msize), Some(c.vec_width(spec.size)));
                    m.scale = modrm.scale;
                    Operand::Memory(m)
                } else {
                    Operand::None
                }
            }
        };
        if BUILD {
            ops[count] = op;
        }
        count += 1;
    }
    *pos = r.pos;
    Ok(Built { count, memory })
}

/// An instruction's operands, from its bytes and what decoding found.
#[inline]
pub(crate) fn operands_of(i: &EncodedInstruction) -> Operands {
    let e = i.entry();
    let (c, mut at) = Context::of(i, e);
    let mut ops = [Operand::None; 5];
    let Ok(built) = operands::<true>(&c, e, i.bytes(), &mut at, &mut ops) else {
        return Operands::new(ops, 0);
    };
    let mut count = built.count;
    // A compare whose immediate selects the mnemonic drops the immediate.
    if e.attrs & attr::CMP_PSEUDO != 0
        && let Some(Operand::Immediate(imm)) = ops[..count].last()
    {
        let limit = if c.vex { 32 } else { 8 };
        if imm.value < limit {
            count -= 1;
            ops[count] = Operand::None;
        }
    }
    // EVEX: compressed displacements.
    if c.is_evex
        && let Some(k) = built.memory
        && let Operand::Memory(m) = &mut ops[k]
        && m.displacement_size == 1
    {
        m.displacement *= i64::from(disp8_scale(e, c.vl, c.elem, c.broadcast));
    }
    Operands::new(ops, count as u8)
}

/// Where each operand's number is in an instruction's bytes, as (offset,
/// size) (size 0: it has none; a far pointer's is its offset, its segment
/// the two bytes after it), and where its `is4` byte is (0: none).
pub(crate) fn number_fields(i: &EncodedInstruction) -> ([(u8, u8); 5], u8) {
    let e = i.entry();
    let (c, mut at) = Context::of(i, e);
    let mut fields = [(0u8, 0u8); 5];
    let mut is4 = 0;
    let modrm_at = usize::from(i.opcode_at) + 1;
    let displacement_at = modrm_at + 1 + usize::from(i.layout & layout::SIB != 0);
    for (k, spec) in e.ops.iter().take_while(|s| s.loc != Loc::None).enumerate() {
        let size = match spec.loc {
            Loc::GprRm | Loc::Mem | Loc::MmxRm | Loc::VecRm | Loc::KRm | Loc::BndRm | Loc::Vsib
                if c.modrm.md != 3 =>
            {
                fields[k] = (displacement_at as u8, c.modrm.displacement_size);
                continue;
            }
            Loc::Imm | Loc::Rel => c.gpr_size(spec.size),
            Loc::ImmSx8 | Loc::Imm2 => 1,
            Loc::ImmSx => c.os.min(4),
            Loc::Abs64 => 8,
            Loc::Moffs => c.asz,
            Loc::FarPtr => {
                let size = c.os.min(4);
                fields[k] = (at as u8, size);
                at += usize::from(size) + 2;
                continue;
            }
            Loc::VecIs4 => {
                is4 = at as u8;
                at += 1;
                continue;
            }
            _ => continue,
        };
        fields[k] = (at as u8, size);
        at += usize::from(size);
    }
    (fields, is4)
}

/// The target of a direct branch or call (at `address`), if any: read
/// from its last bytes (a relative or absolute target is its last field).
pub(crate) fn branch_target(i: &EncodedInstruction, address: u64) -> Option<u64> {
    let e = i.entry();
    let spec = e
        .ops
        .iter()
        .take_while(|s| s.loc != Loc::None)
        .find(|s| matches!(s.loc, Loc::Rel | Loc::Abs64))?;
    let end = usize::from(i.len);
    let read = |size: usize| {
        i.bytes[end - size..end]
            .iter()
            .rev()
            .fold(0u64, |acc, &b| acc << 8 | u64::from(b))
    };
    if spec.loc == Loc::Abs64 {
        return Some(read(8));
    }
    let os = i.operand_size();
    let size = match spec.size {
        Size::B => 1,
        Size::W => 2,
        Size::D => 4,
        Size::Z4 => os.min(4),
        _ => os,
    };
    let disp = match size {
        1 => i64::from(read(1) as u8 as i8),
        2 => i64::from(read(2) as u16 as i16),
        _ => i64::from(read(4) as u32 as i32),
    };
    let width = relative_width(
        i.mode(),
        i.state & state::OPERAND_SIZE != 0,
        i.state & state::W != 0,
        os,
    );
    Some(
        Relative {
            displacement: disp,
            width,
        }
        .target(i.next_address(address)),
    )
}

/// An instruction's prefixes ([`prefix`] bits): what its legacy prefixes
/// mean for its form.
pub(crate) fn prefix_flags(i: &EncodedInstruction) -> u16 {
    let e = i.entry();
    let lock = i.legacy & legacy::LOCK != 0;
    let rep = match (i.legacy & legacy::REP) >> legacy::REP_SHIFT {
        1 => 0xF2,
        2 => 0xF3,
        _ => 0,
    };
    let segment = match i.legacy & legacy::SEGMENT {
        0 => None,
        s => Some(s - 1),
    };
    let map = crate::tables::FORM_OPCODES[usize::from(i.form)].0;
    prefixes_of(e, i.encoding(), usize::from(map), lock, rep, segment)
}

/// What `lock`, the last of F2 and F3 (`rep`, or 0), and the segment
/// override mean on form `e` (of opcode map `map`), encoded so.
pub(crate) fn prefixes_of(
    e: &Entry,
    encoding: Encoding,
    map: usize,
    lock: bool,
    rep: u8,
    segment: Option<u8>,
) -> u16 {
    // Like dumpbin, show `lock` wherever it appears; whether it is valid
    // (a lockable instruction with a memory destination) is separate.
    let mut prefixes = 0u16;
    if lock {
        prefixes |= prefix::LOCK;
    }
    if e.attrs & attr::VEX_PREFIX != 0 {
        prefixes |= prefix::VEX;
    }
    if rep != 0 && e.pfx < 3 && matches!(encoding, Encoding::Legacy | Encoding::Rex2) {
        let f3 = rep == 0xF3;
        prefixes |= if e.attrs & attr::REPE != 0 {
            if f3 { prefix::REPE } else { prefix::REPNE }
        } else if e.attrs & attr::REP != 0 {
            if f3 { prefix::REP } else { prefix::REPNE }
        } else if e.attrs & attr::HLE != 0 && !f3 {
            prefix::XACQUIRE
        } else if e.attrs & attr::HLE != 0 && lock {
            prefix::XRELEASE
        } else if e.attrs & attr::BND != 0 && !f3 {
            prefix::BND
        } else if f3 {
            prefix::REP_OTHER
        } else {
            prefix::REPNE
        };
    }
    let relative = e
        .ops
        .iter()
        .take_while(|s| s.loc != Loc::None)
        .any(|s| s.loc == Loc::Rel);
    if map <= map::M0F && relative && is_jcc(e.mnemonic) {
        match segment {
            Some(1) => prefixes |= prefix::HINT_NOT_TAKEN,
            Some(3) => prefixes |= prefix::HINT_TAKEN,
            _ => {}
        }
    }
    prefixes
}

/// The EVEX disp8*N scale factor.
pub(crate) fn disp8_scale(e: &Entry, vl: u16, elem: u16, broadcast: bool) -> u16 {
    match e.tuple {
        Tuple::None => 1,
        Tuple::Fv => {
            if broadcast {
                elem
            } else {
                vl
            }
        }
        Tuple::Hv => {
            if broadcast {
                elem
            } else {
                vl / 2
            }
        }
        Tuple::Qv => {
            if broadcast {
                elem
            } else {
                vl / 4
            }
        }
        Tuple::Fvm => vl,
        Tuple::Hvm => vl / 2,
        Tuple::Qvm => vl / 4,
        Tuple::Ovm => vl / 8,
        Tuple::T1s | Tuple::T1f => elem,
        Tuple::T2 => elem * 2,
        Tuple::T4 => elem * 4,
        Tuple::T8 => elem * 8,
        Tuple::M128 => 16,
        Tuple::Dup => {
            if vl == 16 {
                8
            } else {
                vl
            }
        }
    }
}

/// Whether an operand is (or addresses through) one of APX's r16-r31.
fn uses_egpr(operands: &[Operand]) -> bool {
    let egpr = |r: &Register| {
        matches!(
            r.class(),
            RegisterClass::Gpr8
                | RegisterClass::Gpr16
                | RegisterClass::Gpr32
                | RegisterClass::Gpr64
        ) && r.index() >= 16
    };
    operands.iter().any(|o| match o {
        Operand::Register(r) => egpr(r),
        Operand::Memory(m) => {
            m.base.as_ref().is_some_and(egpr) || m.index.as_ref().is_some_and(egpr)
        }
        _ => false,
    })
}

/// What an APX form adds to the instruction.
#[derive(Default)]
struct Apx {
    flags: u8,
    dfv: u8,
}

/// Opcodes that are #UD with a REX2 prefix: those whose operand forms
/// can't use it (relative branches, `moffs`, string and port I/O
/// instructions, MSR and XSAVE-family instructions) and the escapes.
pub(crate) fn rex2_invalid(map: usize, opcode: u8) -> bool {
    if map == map::LEGACY {
        // (A1 is JMPABS; its table entry takes only REX2.W = 0.)
        // (And INT1, as LLVM has it.)
        matches!(opcode >> 4, 0x4 | 0x7 | 0xE) || matches!(opcode, 0xA0 | 0xA2..=0xAF | 0x0F | 0xF1)
    } else {
        // (And UD1 and UD0, as LLVM has them.)
        matches!(opcode >> 4, 0x3 | 0x8) || matches!(opcode, 0x0F | 0xB9 | 0xFF)
    }
}

fn vector_part(bytes: u16) -> MemorySize {
    match bytes {
        8 => MemorySize::Mmword,
        b => MemorySize::from_bytes(b),
    }
}

pub(crate) fn truncate(value: u64, size: u8) -> u64 {
    match size {
        1 => value & 0xFF,
        2 => value & 0xFFFF,
        4 => value & 0xFFFF_FFFF,
        _ => value,
    }
}

pub(crate) fn fixed_register_class(class: u16) -> RegisterClass {
    match class {
        0 => RegisterClass::Gpr8,
        1 => RegisterClass::Gpr8High,
        2 => RegisterClass::Gpr16,
        3 => RegisterClass::Gpr32,
        4 => RegisterClass::Gpr64,
        5 => RegisterClass::Segment,
        8 => RegisterClass::St,
        10 => RegisterClass::Xmm,
        _ => RegisterClass::Gpr64,
    }
}

pub(crate) fn is_jcc(m: Mnemonic) -> bool {
    use Mnemonic as M;
    // Branch hints (2E/3E) apply to relative jumps and loops.
    matches!(
        m,
        M::Jo
            | M::Jno
            | M::Jb
            | M::Jae
            | M::Je
            | M::Jne
            | M::Jbe
            | M::Ja
            | M::Js
            | M::Jns
            | M::Jp
            | M::Jnp
            | M::Jl
            | M::Jge
            | M::Jle
            | M::Jg
            | M::Jmp
            | M::Jcxz
            | M::Jecxz
            | M::Jrcxz
            | M::Loop
            | M::Loope
            | M::Loopne
            | M::Xbegin
    )
}

#[allow(dead_code)]
fn unused(_: OpSpec) {}
