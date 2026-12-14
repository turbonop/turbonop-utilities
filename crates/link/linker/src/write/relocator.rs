//! A relocation applied, or why it can't be.

use crate::bad_fixup::{BadFixup, type_name};
use crate::diagnostic::{Code, Diagnostic};
use crate::layout::Target;
use turbonop_coff::relocation::{Types, amd64, arm64, i386};

/// Relocations' arithmetic: what a relocation's field becomes, given its
/// target, with the image's base, its sections (each one's address and
/// size) and its TLS template's range. The image writer's, and a patch's.
pub struct Relocator {
    pub base: u64,
    pub sections: Vec<(u32, u32)>,
    pub tls: Option<(u32, u32)>,
    /// The relocation types the image's objects have (x64's or ARM64's).
    pub types: Types,
    /// Whether the image is always at `base` (`/FIXED`).
    pub fixed: bool,
    /// Whether the image may be past the first 2 GB (a 64-bit one not
    /// `/LARGEADDRESSAWARE:NO`).
    pub large_addresses: bool,
}

/// Why link.exe refuses a relocation ([`Relocator::refused`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// One relative to the image, to an absolute symbol, which doesn't
    /// move with it (LNK2016).
    AbsoluteTarget,
    /// A 32-bit address, in an image that may be past the first 2 GB
    /// (LNK2017).
    LargeAddress,
}

/// Something wrong with a chunk written.
pub(super) struct Problem {
    /// The object's section it is in, (file, section), the last file
    /// first; none for what the linker makes itself.
    pub place: Option<(std::cmp::Reverse<u32>, u32)>,
    pub error: Diagnostic,
}

impl Problem {
    /// One in what the linker makes itself.
    pub fn of_link(message: String) -> Problem {
        Problem {
            place: None,
            error: Diagnostic::error(None, message),
        }
    }
}

/// link.exe's number and text for a relocation it refuses: `kind`'s, to
/// `symbol`, in its object's section `section` (1-based).
pub(super) fn refusal(
    why: Refused,
    types: Types,
    kind: u16,
    symbol: &str,
    section: u32,
) -> (Code, String) {
    let name = type_name(types, kind);
    match why {
        Refused::AbsoluteTarget => (
            Code::FIXUP_TO_ABSOLUTE,
            format!(
                "'{symbol}' has a fixed address, which a {name} relocation can't use, in section {section:#x}"
            ),
        ),
        Refused::LargeAddress => (
            Code::FIXUP_NEEDS_LOW_ADDRESS,
            format!(
                "'{name}' relocation to '{symbol}' needs an image below 2 GB (/LARGEADDRESSAWARE:NO)"
            ),
        ),
    }
}

/// The relocation types `/DEBUGTYPE:FIXUP` gives what the linker makes, as
/// link.exe gives them for the image's machine.
#[derive(Clone, Copy)]
pub(super) struct FixupTypes {
    /// A pointer's: x64's and ARM64's `ADDR64`, x86's `DIR32`.
    pub pointer: u16,
    /// An address relative to the image base's: `ADDR32NB`, x86's
    /// `DIR32NB`.
    pub rva: u16,
}

impl Relocator {
    /// Why link.exe 14.52 refuses a relocation of type `kind` to `target`,
    /// if it does. (At a fixed base, the distance to an absolute symbol is
    /// taken as known, and an address below 2 GB as one that fits.)
    pub fn refused(&self, kind: u16, target: Target) -> Option<Refused> {
        /// Where a 32-bit address, sign-extended, stops being itself.
        const TWO_GB: u64 = 1 << 31;
        match target {
            Target::Rva(r) => (kind == amd64::ADDR32
                && self.types == Types::Amd64
                && self.large_addresses
                && !(self.fixed && self.base + u64::from(r) < TWO_GB))
                .then_some(Refused::LargeAddress),
            Target::Absolute(_) => match self.types {
                Types::Amd64 => match kind {
                    amd64::ADDR32NB | amd64::SECREL | amd64::SECREL7 => true,
                    amd64::REL32..=amd64::REL32_5 => !self.fixed,
                    _ => false,
                },
                Types::I386 => match kind {
                    i386::DIR32NB | i386::SECREL | i386::SECREL7 => true,
                    i386::REL32 => !self.fixed,
                    _ => false,
                },
                Types::Arm64 => matches!(
                    kind,
                    arm64::ADDR32NB
                        | arm64::REL32
                        | arm64::BRANCH26
                        | arm64::BRANCH19
                        | arm64::BRANCH14
                        | arm64::SECREL
                        | arm64::SECREL_LOW12A
                        | arm64::SECREL_HIGH12A
                        | arm64::SECREL_LOW12L
                ),
                Types::Arm => false,
            }
            .then_some(Refused::AbsoluteTarget),
            Target::None => None,
        }
    }

    /// Applies one relocation at `at` in `out` (a chunk at `rva`).
    pub fn relocate(
        &self,
        out: &mut [u8],
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Result<(), BadFixup> {
        if self.types == Types::Arm64 {
            return self.relocate_arm64(out, at, kind, target, rva);
        }
        // x86's are x64's arithmetic, by other numbers (`DIR32` is
        // `ADDR32`'s; no `ADDR64`, no `REL32_1` to `_5`).
        let kind = if self.types == Types::I386 {
            match kind {
                i386::ABSOLUTE => amd64::ABSOLUTE,
                i386::DIR32 => amd64::ADDR32,
                i386::DIR32NB => amd64::ADDR32NB,
                i386::REL32 => amd64::REL32,
                i386::SECTION => amd64::SECTION,
                i386::SECREL => amd64::SECREL,
                i386::SECREL7 => amd64::SECREL7,
                _ => return Err(BadFixup::UnknownType),
            }
        } else {
            kind
        };
        let place = rva.wrapping_add(crate::n32(at));
        let size = match kind {
            // (A span-dependent value: link.exe leaves it as it is.)
            amd64::ABSOLUTE | amd64::SREL32 => return Ok(()),
            amd64::ADDR64 => 8,
            amd64::SECTION => 2,
            amd64::SECREL7 => 1,
            _ => 4,
        };
        let field = out.get_mut(at..at + size).ok_or(BadFixup::PastSection)?;
        let s = match target {
            Target::None => return Err(BadFixup::NoTarget),
            t => t,
        };
        let va = |t: Target| -> u64 {
            match t {
                Target::Rva(r) => self.base + u64::from(r),
                Target::Absolute(v) => v,
                Target::None => 0,
            }
        };
        let rva_of = |t: Target| -> u64 {
            match t {
                Target::Rva(r) => u64::from(r),
                Target::Absolute(v) => v.wrapping_sub(self.base),
                Target::None => 0,
            }
        };
        let add32 = |field: &mut [u8], v: u64| {
            let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
            field.copy_from_slice(&old.wrapping_add(crate::low32(v)).to_le_bytes());
        };
        match kind {
            amd64::ADDR64 => {
                let old = u64::from_le_bytes(field.try_into().expect("8 bytes"));
                field.copy_from_slice(&old.wrapping_add(va(s)).to_le_bytes());
            }
            amd64::ADDR32 => add32(field, va(s)),
            amd64::ADDR32NB => add32(field, rva_of(s)),
            amd64::REL32..=amd64::REL32_5 => {
                let k = u64::from(kind - amd64::REL32);
                let from = u64::from(place) + 4 + k;
                // (An absolute symbol's value is taken as an RVA, as
                // link.exe takes it.)
                let to = match s {
                    Target::Absolute(v) => v,
                    s => rva_of(s),
                };
                add32(field, to.wrapping_sub(from));
            }
            amd64::SECTION => {
                // An absolute symbol's section is the one after the last
                // (as the PDB's section map has it).
                let n = match s {
                    Target::Rva(r) => self.section_number(r),
                    Target::Absolute(_) => crate::n16(self.sections.len() + 1),
                    Target::None => 0,
                };
                field.copy_from_slice(&n.to_le_bytes());
            }
            amd64::SECREL => add32(field, self.section_relative(s)),
            amd64::SECREL7 => {
                // The byte (signed) plus the offset, which must fit in 7
                // bits (as link.exe's LNK2014 says).
                let v = i64::from(field[0].cast_signed())
                    + i64::try_from(self.section_relative(s)).unwrap_or(i64::MAX);
                field[0] = (u8::try_from(v).ok())
                    .filter(|&b| b < 0x80)
                    .ok_or(BadFixup::SectionTooLarge)?;
            }
            _ => return Err(BadFixup::UnknownType),
        }
        Ok(())
    }

    /// [`Relocator::relocate`] for ARM64's relocations, as link.exe applies
    /// them (measured: docs/link-exe/arm64.md). A branch's
    /// displacement is ORed into its instruction (what the field held
    /// stays); an `adrp`'s, `adr`'s, `add`'s or load's immediate is an
    /// addend, replaced by the result.
    fn relocate_arm64(
        &self,
        out: &mut [u8],
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Result<(), BadFixup> {
        let place = rva.wrapping_add(crate::n32(at));
        let size = match kind {
            arm64::ABSOLUTE => return Ok(()),
            arm64::ADDR64 => 8,
            arm64::SECTION => 2,
            _ => 4,
        };
        let field = out.get_mut(at..at + size).ok_or(BadFixup::PastSection)?;
        if target == Target::None {
            return Err(BadFixup::NoTarget);
        }
        let va = match target {
            Target::Rva(r) => self.base + u64::from(r),
            Target::Absolute(v) => v,
            Target::None => 0,
        };
        let s = va.wrapping_sub(self.base);
        let p = u64::from(place);
        let old = field
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .map_or(0, u32::from_le_bytes);
        let mut put = |v: u32| field[..4].copy_from_slice(&v.to_le_bytes());
        // An instruction's 12-bit immediate (bits 10..22) and its 21-bit
        // one (`adr`'s, `adrp`'s: bits 29..31 and 5..24).
        let imm12 = |v: u32| (v >> 10) & 0xFFF;
        let with_imm12 =
            |v: u32, imm: u64| (v & !(0xFFF << 10)) | ((crate::low32(imm) & 0xFFF) << 10);
        let imm21 = |v: u32| {
            let raw = ((v >> 29) & 3) | (((v >> 5) & 0x7_FFFF) << 2);
            // (Signed.)
            u64::from(raw).wrapping_sub(if raw & 0x10_0000 != 0 { 0x20_0000 } else { 0 })
        };
        let with_imm21 = |v: u32, imm: u64| {
            let imm = crate::low32(imm) & 0x1F_FFFF;
            (v & !((3 << 29) | (0x7_FFFF << 5))) | ((imm & 3) << 29) | ((imm >> 2) << 5)
        };
        let invalid = BadFixup::WrongInstruction { instruction: old };
        // A load's or store's scale: its access's size (a 128-bit one's,
        // a vector register's with opc's high bit, 16).
        let scale = |v: u32| -> u64 {
            let size = v >> 30;
            if v & 0x0480_0000 == 0x0480_0000 && size == 0 {
                16
            } else {
                1 << size
            }
        };
        let low12_load = |offset: u64, put: &mut dyn FnMut(u32)| -> Result<(), BadFixup> {
            let scale = scale(old);
            let v = offset.wrapping_add(u64::from(imm12(old)) * scale) & 0xFFF;
            if v % scale != 0 {
                return Err(BadFixup::Misaligned {
                    instruction: old,
                    offset: crate::low32(v),
                    size: crate::low32(scale),
                });
            }
            put(with_imm12(old, v / scale));
            Ok(())
        };
        match kind {
            arm64::ADDR64 => {
                let old = u64::from_le_bytes(field.try_into().expect("8 bytes"));
                field.copy_from_slice(&old.wrapping_add(va).to_le_bytes());
            }
            arm64::ADDR32 => put(old.wrapping_add(crate::low32(va))),
            arm64::ADDR32NB => put(old.wrapping_add(crate::low32(s))),
            arm64::REL32 => put(old.wrapping_add(crate::low32(s.wrapping_sub(p + 4)))),
            arm64::SECREL => put(old.wrapping_add(crate::low32(self.section_relative(target)))),
            arm64::SECTION => {
                let n = match target {
                    Target::Rva(r) => self.section_number(r),
                    Target::Absolute(_) => crate::n16(self.sections.len() + 1),
                    Target::None => 0,
                };
                field.copy_from_slice(&n.to_le_bytes());
            }
            arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14 => {
                let (bits, shift) = match kind {
                    arm64::BRANCH26 => (26, 0),
                    arm64::BRANCH19 => (19, 5),
                    _ => (14, 5),
                };
                let d = s.wrapping_sub(p).cast_signed();
                let reach = 1i64 << (bits + 1);
                if d < -reach || d >= reach {
                    return Err(BadFixup::OutOfReach);
                }
                if d % 4 != 0 {
                    return Err(BadFixup::BranchMisaligned);
                }
                let mask = (1u32 << bits) - 1;
                put(old | ((crate::low32(d.cast_unsigned() >> 2) & mask) << shift));
            }
            arm64::PAGEBASE_REL21 => {
                // (Only an `adrp`.)
                if old & 0x9F00_0000 != 0x9000_0000 {
                    return Err(invalid);
                }
                let pages = (s.wrapping_add(imm21(old)) >> 12).wrapping_sub(p >> 12);
                put(with_imm21(old, pages));
            }
            arm64::REL21 => put(with_imm21(old, s.wrapping_add(imm21(old)).wrapping_sub(p))),
            arm64::PAGEOFFSET_12A | arm64::SECREL_LOW12A => {
                if old & (1 << 22) != 0 {
                    return Err(invalid);
                }
                let base = if kind == arm64::PAGEOFFSET_12A {
                    s
                } else {
                    self.section_relative(target)
                };
                put(with_imm12(old, base.wrapping_add(u64::from(imm12(old)))));
            }
            arm64::SECREL_HIGH12A => {
                if old & (1 << 22) == 0 {
                    return Err(invalid);
                }
                // (The immediate, signed, is an addend.)
                let imm = u64::from(imm12(old));
                let addend = imm.wrapping_sub(if imm & 0x800 != 0 { 0x1000 } else { 0 });
                let v = self.section_relative(target).wrapping_add(addend) >> 12;
                put(with_imm12(old, v));
            }
            arm64::PAGEOFFSET_12L => low12_load(s, &mut put)?,
            arm64::SECREL_LOW12L => low12_load(self.section_relative(target), &mut put)?,
            _ => return Err(BadFixup::UnknownType),
        }
        Ok(())
    }

    /// `SECREL`'s value for target `s`: its offset in its section (a
    /// thread-local variable's, from the TLS template's start, its .tls
    /// groups wherever they were merged).
    pub fn section_relative(&self, s: Target) -> u64 {
        match s {
            Target::Rva(r) if self.tls.is_some_and(|(lo, hi)| r >= lo && r < hi) => {
                u64::from(r - self.tls.map_or(0, |t| t.0))
            }
            Target::Rva(r) => {
                let n = self.section_number(r);
                let start = n
                    .checked_sub(1)
                    .and_then(|i| self.sections.get(i as usize))
                    .map_or(0, |&(start, _)| start);
                u64::from(r - start)
            }
            Target::Absolute(v) => v,
            Target::None => 0,
        }
    }

    /// The number (from 1) of the section `rva` is in, or past whose end it
    /// is (a label after the last of its data); 0 in the headers.
    pub fn section_number(&self, rva: u32) -> u16 {
        // (The sections are in the order of their addresses.)
        self.sections
            .iter()
            .rposition(|&(start, _)| rva >= start)
            .map_or(0, |i| u16::try_from(i + 1).unwrap_or(0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What link.exe 14.52 refuses, as links of each relocation to a datum
    /// and to an absolute symbol showed it.
    #[test]
    fn relocations_are_refused_as_link_exe_refuses_them() {
        let image = |types, base, fixed, large_addresses| Relocator {
            base,
            sections: Vec::new(),
            tls: None,
            types,
            fixed,
            large_addresses,
        };
        let data = Target::Rva(0x3000);
        let absolute = Target::Absolute(0x1234);
        let refused = |r: &Relocator, kinds: &[u16], target, why| {
            for &kind in kinds {
                assert_eq!(r.refused(kind, target), why, "{:?} {kind:#x}", r.types);
            }
        };
        let (no, large) = (None, Some(Refused::LargeAddress));
        let not_absolute = Some(Refused::AbsoluteTarget);

        // x64's ADDR32 to what is in the image: only below 2 GB.
        let x64 = |base, fixed, large| image(Types::Amd64, base, fixed, large);
        for (base, fixed, large_addresses, why) in [
            (0x1_4000_0000, false, true, large),
            (0x1_4000_0000, true, true, large),
            (0x1_0000, false, true, large),
            (0x1_0000, true, true, no),
            (0x7FFF_0000, true, true, no),
            (0x8000_0000, true, true, large),
            (0x40_0000, false, false, no),
        ] {
            let r = x64(base, fixed, large_addresses);
            refused(&r, &[amd64::ADDR32], data, why);
            refused(&r, &[amd64::ADDR32, amd64::ADDR64], absolute, no);
        }
        let others = [
            amd64::ADDR64,
            amd64::ADDR32NB,
            amd64::REL32,
            amd64::REL32_5,
            amd64::SECREL,
            amd64::SECTION,
        ];
        let r = x64(0x1_4000_0000, false, true);
        refused(&r, &others, data, no);
        refused(&r, &others, Target::None, no);

        // To an absolute symbol: none relative to the image, but REL32 at
        // a fixed base.
        let always = [amd64::ADDR32NB, amd64::SECREL, amd64::SECREL7];
        let relative = [amd64::REL32, amd64::REL32_4, amd64::REL32_5];
        refused(&r, &always, absolute, not_absolute);
        refused(&r, &relative, absolute, not_absolute);
        refused(&r, &[amd64::SECTION], absolute, no);
        let r = x64(0x1_4000_0000, true, true);
        refused(&r, &always, absolute, not_absolute);
        refused(&r, &relative, absolute, no);

        let r = image(Types::I386, 0x40_0000, false, false);
        refused(&r, &[i386::DIR32, i386::REL32], data, no);
        refused(&r, &[i386::DIR32, i386::SECTION], absolute, no);
        refused(
            &r,
            &[i386::DIR32NB, i386::REL32, i386::SECREL, i386::SECREL7],
            absolute,
            not_absolute,
        );
        let r = image(Types::I386, 0x40_0000, true, false);
        refused(&r, &[i386::REL32], absolute, no);
        refused(&r, &[i386::DIR32NB], absolute, not_absolute);

        let r = image(Types::Arm64, 0x1_4000_0000, false, true);
        let moving = [
            arm64::ADDR32NB,
            arm64::REL32,
            arm64::BRANCH26,
            arm64::BRANCH19,
            arm64::BRANCH14,
            arm64::SECREL,
            arm64::SECREL_LOW12A,
            arm64::SECREL_LOW12L,
        ];
        refused(&r, &moving, data, no);
        refused(&r, &moving, absolute, not_absolute);
        let kept = [
            arm64::ADDR64,
            arm64::ADDR32,
            arm64::REL21,
            arm64::PAGEOFFSET_12A,
            arm64::SECTION,
        ];
        refused(&r, &kept, data, no);
        refused(&r, &kept, absolute, no);
    }
}
