//! Writing the image: its headers, then every chunk at once (each into
//! its own part of the output, split with `split_at_mut`, relocated in
//! place), the base relocations, and `.pdata` sorted.

#[path = "map.rs"]
mod map;

use crate::diagnostic::{Code, Diagnostic};
use turbonop_hash::Map;

use crate::bad_fixup::{BadFixup, Fixup, type_name};
use crate::config::{Config, Debug, Machine, Subsystem};
use crate::layout::{Chunk, ChunkKind, Layout, align_up};
use crate::object::{SymbolKind, scn};
use crate::resolve::{Def, FileKind, NONE, Resolved, Synthetic};

/// Where a symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    /// At this address (relative to the image base).
    Rva(u32),
    /// An absolute value.
    Absolute(u64),
    /// Nowhere (an undefined symbol under `/FORCE:UNRESOLVED`, a section
    /// not in the image).
    None,
}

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
struct Problem {
    /// The object's section it is in, (file, section), the last file
    /// first; none for what the linker makes itself.
    place: Option<(std::cmp::Reverse<u32>, u32)>,
    error: Diagnostic,
}

impl Problem {
    /// One in what the linker makes itself.
    fn of_link(message: String) -> Problem {
        Problem {
            place: None,
            error: Diagnostic::error(None, message),
        }
    }
}

/// link.exe's number and text for a relocation it refuses: `kind`'s, to
/// `symbol`, in its object's section `section` (1-based).
fn refusal(why: Refused, types: Types, kind: u16, symbol: &str, section: u32) -> (Code, String) {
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

/// An ARM64 branch's offset in its piece of code, relocation type and
/// target's address.
pub type BranchSite = (u32, u16, u32);

/// The relocation types `/DEBUGTYPE:FIXUP` gives what the linker makes, as
/// link.exe gives them for the image's machine.
#[derive(Clone, Copy)]
struct FixupTypes {
    /// A pointer's: x64's and ARM64's `ADDR64`, x86's `DIR32`.
    pointer: u16,
    /// An address relative to the image base's: `ADDR32NB`, x86's
    /// `DIR32NB`.
    rva: u16,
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

/// The global named `name` (as the image's machine decorates it), if it is
/// defined: /FORCE:UNRESOLVED gives an undefined one an address, 0, and
/// link.exe no directory.
fn defined(r: &Resolved, name: &[u8]) -> Option<u32> {
    r.names
        .get(&r.config.symbol(name)[..])
        .filter(|&g| r.globals[g as usize].def != Def::Undefined)
}

/// What the writer needs to find targets.
pub struct Image<'a> {
    r: &'a Resolved,
    l: &'a Layout,
    base: u64,
    /// Each DLL's import address table chunk.
    iat: Vec<u32>,
    /// The TLS template's range (the .tls groups' chunks), if any.
    tls: Option<(u32, u32)>,
    /// The delay-load chunks' addresses, by kind.
    delay: turbonop_hash::Map<ChunkKind, u32>,
    /// The linker's own chunks (not inputs', commons', thunks'), the
    /// first of each kind, by kind: not each found among millions.
    own: turbonop_hash::Map<ChunkKind, u32>,
    /// The incremental layout's stubs' address, if it has them.
    stubs: Option<u32>,
    relocator: Relocator,
    /// The link's time stamp: taken once, for every place that holds it.
    stamp: u32,
    /// Each object's associative sections, if a map asks for them.
    children: std::sync::OnceLock<Vec<Children>>,
}

/// An object's associative sections, once asked for: each with the one it
/// goes with, (parent, child), in order.
type Children = std::sync::OnceLock<Vec<(u32, u32)>>;

/// ARM64's import thunk, before its two relocations: `adrp x16, 0`,
/// `ldr x16, [x16]`, `br x16`.
pub const ARM64_THUNK: [u8; 12] = [
    0x10, 0x00, 0x00, 0x90, 0x10, 0x02, 0x40, 0xF9, 0x00, 0x02, 0x1F, 0xD6,
];

/// A function table (`.pdata`'s bytes, entries of `entry` bytes: 12 on
/// x64, 8 on ARM64) sorted by function, as the loader searches it: its
/// entries by their functions' addresses, the empty ones (zeros) dropped
/// and the room they leave at the end zeros.
fn sort_function_table(bytes: &mut [u8], entry: usize) {
    if entry == 8 {
        sort_entries::<8>(bytes);
    } else {
        sort_entries::<12>(bytes);
    }
}

fn sort_entries<const N: usize>(bytes: &mut [u8]) {
    let mut entries: Vec<[u8; N]> = bytes
        .as_chunks::<N>()
        .0
        .iter()
        .copied()
        .filter(|e| e != &[0u8; N])
        .collect();
    entries.sort_by_key(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
    let n = entries.len() * N;
    for (dst, e) in bytes.as_chunks_mut::<N>().0.iter_mut().zip(&entries) {
        *dst = *e;
    }
    bytes[n..].fill(0);
}

/// Where [`sort_function_table`] puts each entry of the table `bytes`
/// (by its index before; an empty entry, dropped, where it was).
fn function_table_order(bytes: &[u8], entry: usize) -> Vec<u32> {
    if entry == 8 {
        entries_order::<8>(bytes)
    } else {
        entries_order::<12>(bytes)
    }
}

fn entries_order<const N: usize>(bytes: &[u8]) -> Vec<u32> {
    let entries = bytes.as_chunks::<N>().0;
    let mut kept: Vec<u32> = (0..crate::n32(entries.len()))
        .filter(|&e| entries[e as usize] != [0u8; N])
        .collect();
    kept.sort_by_key(|&e| {
        let x = &entries[e as usize];
        u32::from_le_bytes([x[0], x[1], x[2], x[3]])
    });
    let mut to: Vec<u32> = (0..crate::n32(entries.len())).collect();
    for (j, &e) in kept.iter().enumerate() {
        to[e as usize] = crate::n32(j);
    }
    to
}

impl<'a> Image<'a> {
    /// The image to write.
    pub fn new(r: &'a Resolved, l: &'a Layout) -> Image<'a> {
        // (One pass over the chunks for the import address tables and the
        // linker's own chunks; the thread-local template's from its groups,
        // not by every input section's name.)
        let mut iat = vec![u32::MAX; l.dlls.len()];
        let mut delay = turbonop_hash::Map::default();
        let mut own: turbonop_hash::Map<ChunkKind, u32> = turbonop_hash::Map::default();
        let delays = !l.delay_dlls.is_empty();
        for (i, c) in l.chunks.iter().enumerate() {
            match c.kind {
                ChunkKind::Input(..)
                | ChunkKind::Common(_)
                | ChunkKind::Thunk(_)
                | ChunkKind::Empty => {}
                kind => {
                    own.entry(kind).or_insert(crate::n32(i));
                    if let ChunkKind::ImportAddresses(d) = kind {
                        iat[d as usize] = crate::n32(i);
                    }
                    if delays {
                        delay.insert(kind, c.rva);
                    }
                }
            }
        }
        let mut tls: Option<(u32, u32)> = None;
        // (Only an image with a TLS directory has a template: without one,
        // link.exe's SECREL to a .tls variable is from its section's start
        // as any.)
        let templated = defined(r, b"_tls_used").is_some();
        let mut add_tls = |c: &crate::layout::Chunk| {
            if templated
                && let ChunkKind::Input(f, s) = c.kind
                && let FileKind::Object { object, .. } = &r.files[f as usize].kind
                && object.sections[s as usize]
                    .name(object)
                    .starts_with(b".tls")
            {
                let (lo, hi) = tls.unwrap_or((u32::MAX, 0));
                tls = Some((lo.min(c.rva), hi.max(c.rva + c.size.max(1))));
            }
        };
        if l.sections.iter().all(|s| s.groups.is_empty()) {
            l.chunks.iter().for_each(&mut add_tls);
        } else {
            for (_, chunks) in l
                .sections
                .iter()
                .flat_map(|s| &s.groups)
                .filter(|(name, _)| name.starts_with(b".tls"))
            {
                for &c in chunks {
                    add_tls(&l.chunks[c as usize]);
                }
            }
        }
        let stubs = own
            .get(&ChunkKind::Stubs)
            .map(|&c| l.chunks[c as usize].rva);
        let relocator = Relocator {
            base: image_base(&r.config),
            sections: l.sections.iter().map(|s| (s.rva, s.virtual_size)).collect(),
            tls,
            types: r.config.target_machine().relocation_types(),
            fixed: r.config.fixed(),
            large_addresses: r.config.target_machine().is_64()
                && r.config.large_address_aware != Some(false),
        };
        Image {
            r,
            l,
            base: image_base(&r.config),
            iat,
            tls,
            delay,
            own,
            stubs,
            relocator,
            stamp: timestamp(&r.config),
            children: std::sync::OnceLock::new(),
        }
    }

    /// The first of the linker's own chunks of `kind` (not an input's,
    /// a common's, a thunk's: none of those is found).
    fn own_chunk(&self, kind: ChunkKind) -> Option<&crate::layout::Chunk> {
        self.own.get(&kind).map(|&c| &self.l.chunks[c as usize])
    }

    /// Puts `v` in entry `k` of a table of pointers (8 bytes; x86's 4).
    fn put_pointer(&self, out: &mut [u8], k: usize, v: u64) {
        let size = self.l.pointer as usize;
        out[k * size..k * size + size].copy_from_slice(&v.to_le_bytes()[..size]);
    }

    /// An import lookup entry's flag for an import by ordinal (its top
    /// bit: bit 63, x86's 31).
    fn by_ordinal(&self) -> u64 {
        if self.l.pointer == 4 {
            1 << 31
        } else {
            1 << 63
        }
    }

    /// A pointer's base relocation type: `DIR64` (10), x86's `HIGHLOW` (3).
    fn pointer_fixup(&self) -> u16 {
        if self.l.pointer == 4 { 3 } else { 10 }
    }

    /// The address of the (delay-load) chunk of kind `k`.
    fn delay_rva(&self, k: ChunkKind) -> Option<u32> {
        self.delay.get(&k).copied()
    }

    fn import_slot(&self, f: u32) -> Option<u32> {
        if let Some(&(d, k)) = self.l.delay_slots.get(&f) {
            return Some(self.delay_rva(ChunkKind::DelayAddresses(d))? + self.l.pointer * k);
        }
        let &(d, k) = self.l.import_slots.get(&f)?;
        let chunk = self.l.chunks.get(*self.iat.get(d as usize)? as usize)?;
        Some(chunk.rva + self.l.pointer * k)
    }

    fn section_rva(&self, file: u32, section: u32) -> Option<u32> {
        let c = *self
            .l
            .section_chunks
            .get(file as usize)?
            .get(section as usize)?;
        (c != u32::MAX).then(|| self.l.chunks[c as usize].rva)
    }

    /// Where global `g` is.
    fn global(&self, mut g: u32) -> Target {
        for _ in 0..64 {
            let global = &self.r.globals[g as usize];
            return match global.def {
                Def::Alias(t) => {
                    g = t;
                    continue;
                }
                Def::Section {
                    file,
                    section,
                    value,
                } => match self.section_rva(file, section) {
                    Some(s) => Target::Rva(s.wrapping_add(value)),
                    // (In a copy of a COMDAT that isn't the one kept.)
                    None if !self.r.keeps(file, section) => Target::Rva(0),
                    None => Target::None,
                },
                Def::Common { .. } => self.l.common_chunks.get(&g).map_or(Target::None, |&c| {
                    Target::Rva(self.l.chunks[c as usize].rva)
                }),
                Def::Absolute(v) => Target::Absolute(v),
                Def::Synthetic(Synthetic::ImageBase) => Target::Rva(0),
                Def::Synthetic(Synthetic::Zero) => Target::Absolute(0),
                Def::Synthetic(Synthetic::Instrumented) => Target::Absolute(0x100),
                Def::Synthetic(Synthetic::SafeSehTable) => self
                    .own_chunk(ChunkKind::SafeSehTable)
                    .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
                Def::Synthetic(Synthetic::SafeSehCount) => Target::Absolute(
                    self.l
                        .safe_seh
                        .as_ref()
                        .map_or(0, |h| u64::try_from(h.len()).unwrap_or(0)),
                ),
                Def::Synthetic(Synthetic::Guard(s)) => match s {
                    crate::guard::Symbol::Table(i) => self
                        .own_chunk(ChunkKind::GuardTable(i))
                        .filter(|c| c.size > 0)
                        .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
                    crate::guard::Symbol::Count(i) => {
                        Target::Absolute(u64::from(self.l.guard.count(i)))
                    }
                    crate::guard::Symbol::Flags => {
                        Target::Absolute(u64::from(crate::guard::flags(self.r, &self.l.guard)))
                    }
                },
                Def::Synthetic(Synthetic::VolatileMetadata) => self
                    .own_chunk(ChunkKind::VolatileMetadata)
                    .map_or(Target::Absolute(0), |c| Target::Rva(c.rva)),
                Def::ImportAddress(f) => self.import_slot(f).map_or(Target::None, Target::Rva),
                Def::LocalImport(_) => self.l.local_imports.get(&g).map_or(Target::None, |&c| {
                    Target::Rva(self.l.chunks[c as usize].rva)
                }),
                Def::ImportThunk(f) => self.l.thunk_chunks.get(&f).map_or(Target::None, |&c| {
                    Target::Rva(self.l.chunks[c as usize].rva)
                }),
                // (With /FORCE, as link.exe resolves it: the image base.)
                Def::Undefined if self.r.config.force_unresolved => Target::Rva(0),
                Def::Undefined | Def::Dropped => Target::None,
            };
        }
        Target::None
    }

    /// Where global `g` is, and where code and data reach it: its stub's
    /// address, if it has one (for a patch's state).
    pub fn global_place(&self, g: u32) -> (Target, Option<u32>) {
        let mut d = g;
        for _ in 0..64 {
            match self.r.globals[d as usize].def {
                Def::Alias(t) => d = t,
                _ => break,
            }
        }
        let stub = self
            .l
            .stubs
            .get(&d)
            .and_then(|&n| self.stubs.map(|s| s + 5 * n));
        (self.global(g), stub)
    }

    /// The link's time stamp (the headers', the debug directory's, the
    /// PDB's signature).
    pub fn time_stamp(&self) -> u32 {
        self.stamp
    }

    /// The relocations' arithmetic (see [`Relocator`]), and the stubs'
    /// address.
    pub fn relocator(&self) -> (&Relocator, Option<u32>) {
        (&self.relocator, self.stubs)
    }

    /// Where symbol `i` of file `f` is referred to from code and data: its
    /// stub, if it has one (see [`Layout::stubs`]); else where it is.
    fn symbol_through_stub(&self, f: u32, i: u32) -> Target {
        if let FileKind::Object { globals, .. } = &self.r.files[f as usize].kind
            && let Some(&g) = globals.get(i as usize)
            && g != NONE
        {
            // (Through aliases, to the global defined.)
            let mut g = g;
            for _ in 0..64 {
                match self.r.globals[g as usize].def {
                    Def::Alias(t) => g = t,
                    _ => break,
                }
            }
            if let Some(&n) = self.l.stubs.get(&g)
                && let Some(stubs) = self.stubs
            {
                return Target::Rva(stubs + 5 * n);
            }
        }
        self.symbol(f, i)
    }

    /// Where symbol `i` of file `f` is.
    fn symbol(&self, f: u32, i: u32) -> Target {
        let FileKind::Object {
            object, globals, ..
        } = &self.r.files[f as usize].kind
        else {
            return Target::None;
        };
        match globals.get(i as usize) {
            Some(&g) if g != NONE => self.global(g),
            _ => match object.symbols.get(i as usize).map(|s| s.kind) {
                Some(SymbolKind::Local { section, value }) => self
                    .section_rva(f, section)
                    .map_or(Target::None, |s| Target::Rva(s.wrapping_add(value))),
                Some(SymbolKind::Absolute(v)) => Target::Absolute(u64::from(v)),
                _ => Target::None,
            },
        }
    }

    /// `/DEBUGTYPE:FIXUP`'s stream: each relocation of the image's input
    /// sections (discardable ones too) to a place in it, 12 bytes: its type
    /// (u16), flags (u16: 0x8000 if the symbol is a function, 0x4000 if a
    /// label), the address it is at and the address it refers to (u32
    /// each); in the image's order, as link.exe lists them.
    pub fn fixups(&self) -> Vec<u8> {
        // (Which globals are functions: as their definitions' symbols say.)
        let files: Vec<u32> = (0..crate::n32(self.r.files.len())).collect();
        let defined_functions = turbonop_par::map(&files, 16, |&f| {
            let FileKind::Object {
                object, globals, ..
            } = &self.r.files[f as usize].kind
            else {
                return Vec::new();
            };
            globals
                .iter()
                .zip(object.symbols.iter())
                .filter(|&(&g, sym)| {
                    g != NONE
                        && sym.ty & 0x30 == 0x20
                        && matches!(self.r.globals[g as usize].def, Def::Section { file, .. } if file == f)
                })
                .map(|(&g, _)| g)
                .collect::<Vec<u32>>()
        });
        let mut functions = vec![false; self.r.globals.len()];
        for g in defined_functions.into_iter().flatten() {
            functions[g as usize] = true;
        }
        // (An import's thunk is a function too.)
        for (g, global) in self.r.globals.iter().enumerate() {
            if matches!(global.def, Def::ImportThunk(_)) {
                functions[g] = true;
            }
        }
        let types = self.fixup_types();
        let table = self.l.function_table();
        let site = self.function_table_moves();
        // (Each file's, in link.exe's order (see `fixup_file_order`): an
        // object's by its sections' order; an import's for its address
        // table entry, thunk and lookup table entry; a DLL's import
        // descriptor's for its lookup table, name and address table.)
        let walk = self.fixup_file_order();
        let names = self.names_rva();
        let directory = self.own_chunk(ChunkKind::ImportDirectory).map(|c| c.rva);
        let lookup_rva = |d: u32| self.own_chunk(ChunkKind::ImportLookup(d)).map(|c| c.rva);
        let lookups: Vec<Option<u32>> =
            (0..crate::n32(self.l.dlls.len())).map(lookup_rva).collect();
        let thunks: Map<u32, u32> = self
            .l
            .chunks
            .iter()
            .filter_map(|c| match c.kind {
                ChunkKind::Thunk(f) => Some((f, c.rva)),
                _ => None,
            })
            .collect();
        // (Each delay-loaded DLL's first import, as loaded: with it, the
        // DLL's descriptor's and tail merge's.)
        let first_delayed: Vec<u32> = self
            .l
            .delay_dlls
            .iter()
            .map(|dll| dll.imports.iter().copied().min().unwrap_or(u32::MAX))
            .collect();
        let put = |out: &mut Vec<[u8; 12]>, kind: u16, flags: u16, at: u32, to: u32| {
            let mut e = [0u8; 12];
            e[0..2].copy_from_slice(&kind.to_le_bytes());
            e[2..4].copy_from_slice(&flags.to_le_bytes());
            e[4..8].copy_from_slice(&at.to_le_bytes());
            e[8..12].copy_from_slice(&to.to_le_bytes());
            out.push(e);
        };
        let list = turbonop_par::map_chunks(&walk, 64, |run| {
            let mut out = Vec::new();
            for &f in run {
                let file = &self.r.files[f as usize];
                match &file.kind {
                    FileKind::Import { .. } if self.l.delay_slots.contains_key(&f) => {
                        self.delay_fixups(
                            f,
                            &first_delayed,
                            &thunks,
                            &mut |kind, flags, at, to| {
                                put(&mut out, kind, flags, site(at), to);
                            },
                        );
                    }
                    FileKind::Import { .. } => {
                        let Some(&(d, k)) = self.l.import_slots.get(&f) else {
                            continue;
                        };
                        let slot = self.import_slot(f);
                        let name = self.l.name_offsets.get(&f).map(|&o| names + o);
                        if let (Some(at), Some(to)) = (slot, name) {
                            put(&mut out, types.rva, 0, at, to);
                        }
                        if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
                            self.thunk_fixups(t, to, &mut |kind, flags, at, to| {
                                put(&mut out, kind, flags, at, to);
                            });
                        }
                        if let (Some(at), Some(to)) = (lookups[d as usize], name) {
                            put(&mut out, types.rva, 0, at + self.l.pointer * k, to);
                        }
                    }
                    FileKind::Object {
                        object, globals, ..
                    } => {
                        if let Some(crate::resolve::IdataPiece::Descriptor(stem)) = &file.idata {
                            let d = self
                                .l
                                .dlls
                                .iter()
                                .position(|x| crate::resolve::dll_stem(x.name) == &stem[..]);
                            let slot = d.and_then(|d| {
                                self.l.directory_order.iter().position(|&x| x as usize == d)
                            });
                            if let (Some(d), Some(slot), Some(dir)) = (d, slot, directory) {
                                let at = dir + 20 * crate::n32(slot);
                                let iat = self.l.chunks[self.iat[d] as usize].rva;
                                put(
                                    &mut out,
                                    types.rva,
                                    0,
                                    at + 12,
                                    names + self.l.dll_name_offsets[d],
                                );
                                if let Some(lookup) = lookups[d] {
                                    put(&mut out, types.rva, 0, at, lookup);
                                }
                                put(&mut out, types.rva, 0, at + 16, iat);
                            }
                            continue;
                        }
                        for (s, sec) in object.sections.iter().enumerate() {
                            let Some(&c) = self
                                .l
                                .section_chunks
                                .get(f as usize)
                                .and_then(|v| v.get(s))
                                .filter(|&&c| c != u32::MAX)
                            else {
                                continue;
                            };
                            let chunk = &self.l.chunks[c as usize];
                            if chunk.kind != ChunkKind::Input(f, crate::n32(s)) {
                                continue;
                            }
                            for rel in sec.relocations(object) {
                                let kind = rel.kind.get();
                                let i = rel.symbol_table_index.get();
                                let Target::Rva(target) = self.symbol(f, i) else {
                                    continue;
                                };
                                if kind == 0 {
                                    continue;
                                }
                                let function = match globals.get(i as usize) {
                                    Some(&g) if g != NONE => functions[self.unaliased(g) as usize],
                                    _ => object
                                        .symbols
                                        .get(i as usize)
                                        .is_some_and(|sym| sym.ty & 0x30 == 0x20),
                                };
                                let label = object.symbols.get(i as usize).is_some_and(|sym| {
                                    sym.class == turbonop_coff::StorageClass::LABEL
                                });
                                let flags: u16 = if function {
                                    0x8000
                                } else if label {
                                    0x4000
                                } else {
                                    0
                                };
                                put(
                                    &mut out,
                                    kind,
                                    flags,
                                    site(chunk.rva + rel.virtual_address.get()),
                                    target,
                                );
                            }
                        }
                    }
                }
            }
            out
        });
        // (The function table's last, by address; then the debug
        // directory's CodeView entry's.)
        let in_table = |e: &[u8; 12]| {
            let at = u32::from_le_bytes([e[4], e[5], e[6], e[7]]);
            table.is_some_and(|(_, rva, size)| (rva..rva + size).contains(&at))
        };
        let (mut list, mut entries): (Vec<[u8; 12]>, Vec<[u8; 12]>) =
            list.into_iter().partition(|e| !in_table(e));
        entries.sort_by_key(|e| u32::from_le_bytes([e[4], e[5], e[6], e[7]]));
        list.extend(entries);
        // (The locally imported symbols' pointers: `__imp_x`, to `x`.)
        let mut local: Vec<(u32, u32, bool)> = self
            .l
            .local_imports
            .iter()
            .filter_map(|(&g, &c)| {
                let Def::LocalImport(t) = self.r.globals[g as usize].def else {
                    return None;
                };
                let Target::Rva(to) = self.global(t) else {
                    return None;
                };
                Some((
                    self.l.chunks[c as usize].rva,
                    to,
                    functions[self.unaliased(t) as usize],
                ))
            })
            .collect();
        local.sort_unstable();
        for (at, to, function) in local {
            put(
                &mut list,
                types.pointer,
                if function { 0x8000 } else { 0 },
                at,
                to,
            );
        }
        // (The tables the linker makes of functions' and other code's
        // addresses: their entries, each an RVA, as a function's.)
        for (at, to) in self.table_fixups() {
            put(&mut list, types.rva, 0x8000, at, to);
        }
        let chunk = |k: ChunkKind| self.own_chunk(k);
        if let (Some(dir), Some(cv)) =
            (chunk(ChunkKind::DebugDirectory), chunk(ChunkKind::CodeView))
            && let Some(i) = crate::layout::debug_entries(&self.r.config)
                .iter()
                .position(|&ty| ty == 2)
        {
            put(
                &mut list,
                types.rva,
                0,
                dir.rva + 28 * crate::n32(i) + 20,
                cv.rva,
            );
        }
        list.concat()
    }

    /// [`Image::fixups`]' of the tables the linker makes of addresses (each
    /// entry's address and its target), in link.exe's order: x86's SafeSEH
    /// table's, then the guard tables' (the functions', the address-taken
    /// imports', the long jumps', the EH continuations'), each table's by
    /// address. A long-jump table's room after its targets has none.
    fn table_fixups(&self) -> Vec<(u32, u32)> {
        let chunk = |k: ChunkKind| self.own_chunk(k);
        let mut out = Vec::new();
        if let Some(table) = chunk(ChunkKind::SafeSehTable) {
            let mut handlers: Vec<u32> = self
                .l
                .safe_seh
                .iter()
                .flatten()
                .map(|&(c, off)| self.l.chunks[c as usize].rva + off)
                .collect();
            handlers.sort_unstable();
            handlers.dedup();
            out.extend((table.rva..).step_by(4).zip(handlers));
        }
        let g = &self.l.guard;
        let size = crate::guard::entry_size(g) as usize;
        for i in 0..4 {
            let Some(table) = chunk(ChunkKind::GuardTable(i)) else {
                continue;
            };
            let mut targets: Vec<u32> = g
                .table(i)
                .iter()
                .filter_map(|p| match *p {
                    crate::guard::Place::Chunk(c, off) => Some(self.l.chunks[c as usize].rva + off),
                    crate::guard::Place::Slot(f) => self.import_slot(f),
                })
                .collect();
            targets.sort_unstable();
            out.extend((table.rva..).step_by(size).zip(targets));
        }
        out
    }

    /// The files in the order [`Image::fixups`] lists their entries, as
    /// link.exe walks its modules (as for the Rich header, see
    /// [`crate::rich`]): the command line's objects from the last to the
    /// first, then library by library as they are searched, each one's
    /// members from the last in the archive to the first.
    fn fixup_file_order(&self) -> Vec<u32> {
        let mut walk: Vec<u32> = (0..crate::n32(self.r.files.len()))
            .rev()
            .filter(|&f| self.r.files[f as usize].library.is_none())
            .collect();
        let mut by_library: Map<u32, Vec<(Option<u64>, u32)>> = Map::default();
        for (f, file) in self.r.files.iter().enumerate() {
            if let Some(library) = file.library {
                by_library
                    .entry(library)
                    .or_default()
                    .push((file.member, crate::n32(f)));
            }
        }
        for library in &self.r.library_order {
            if let Some(mut members) = by_library.remove(library) {
                members.sort_by_key(|&(member, f)| std::cmp::Reverse((member, f)));
                walk.extend(members.into_iter().map(|(_, f)| f));
            }
        }
        // (Any library not searched in order: after the rest, as loaded.)
        let mut rest: Vec<u32> = by_library.keys().copied().collect();
        rest.sort_unstable();
        for library in rest {
            if let Some(members) = by_library.get(&library) {
                walk.extend(members.iter().map(|&(_, f)| f));
            }
        }
        walk
    }

    /// The relocation types of [`Image::fixups`]' entries for what the
    /// linker makes, as link.exe gives them for the image's machine.
    fn fixup_types(&self) -> FixupTypes {
        if self.x86() {
            FixupTypes {
                pointer: i386::DIR32,
                rva: i386::DIR32NB,
            }
        } else if self.arm64() {
            FixupTypes {
                pointer: arm64::ADDR64,
                rva: arm64::ADDR32NB,
            }
        } else {
            FixupTypes {
                pointer: amd64::ADDR64,
                rva: amd64::ADDR32NB,
            }
        }
    }

    /// [`Image::fixups`]' of the import thunk at `thunk` (each given to
    /// `put`: type, flags, where, to what), which jumps through `slot`:
    /// x64's `jmp [rip + slot]` and x86's `jmp [slot]`, at their
    /// displacement or address; ARM64's `adrp x16, slot` and `ldr x16,
    /// [x16, slot's offset]`.
    fn thunk_fixups(&self, thunk: u32, slot: u32, put: &mut dyn FnMut(u16, u16, u32, u32)) {
        if self.x86() {
            put(i386::DIR32, 0, thunk + 2, slot);
        } else if self.arm64() {
            put(arm64::PAGEBASE_REL21, 0, thunk, slot);
            put(arm64::PAGEOFFSET_12L, 0, thunk + 4, slot);
        } else {
            put(amd64::REL32, 0, thunk + 2, slot);
        }
    }

    /// [`Image::fixups`]' of delay-loaded import `f` (each given to `put`:
    /// type, flags, where, to what), as link.exe lists them for the image's
    /// machine. On x64 and ARM64: its address table entry, its thunk's (if
    /// it has one), and its name table entry; then its `__imp_load_`
    /// thunk's. With its DLL's first import (`first`), the DLL's tail
    /// merge's (after the thunk's) and its descriptor's and the tail
    /// merge's function table entry's (after the name table entry's). On
    /// x86, another order (see below).
    fn delay_fixups(
        &self,
        f: u32,
        first: &[u32],
        thunks: &Map<u32, u32>,
        put: &mut dyn FnMut(u16, u16, u32, u32),
    ) {
        let Some(&(d, k)) = self.l.delay_slots.get(&f) else {
            return;
        };
        let types = self.fixup_types();
        let rva = |kind| self.delay_rva(kind);
        let slot = self.import_slot(f);
        let load = rva(ChunkKind::DelayThunk(f));
        let tail = rva(ChunkKind::TailMerge(d));
        let leads = first.get(d as usize) == Some(&f);
        let helper = || {
            let helper = self
                .r
                .names
                .get(self.r.config.target_machine().delay_load_helper())
                .map(|g| self.global(g));
            match helper {
                Some(Target::Rva(h)) => Some(h),
                _ => None,
            }
        };
        let name = match (
            rva(ChunkKind::DelayNames(d)),
            rva(ChunkKind::DelayHintNames),
            self.l.delay_name_offsets.get(&f),
        ) {
            (Some(table), Some(names), Some(&o)) => Some((table + self.l.pointer * k, names + o)),
            _ => None,
        };
        let descriptor = |put: &mut dyn FnMut(u16, u16, u32, u32)| {
            let Some(dir) = rva(ChunkKind::DelayDirectory) else {
                return;
            };
            let c = &self.r.config;
            let at = dir + 32 * d;
            let fields = [
                (4, rva(ChunkKind::DelayDllName(d))),
                (8, rva(ChunkKind::DelayHandle(d))),
                (12, rva(ChunkKind::DelayAddresses(d))),
                (16, rva(ChunkKind::DelayNames(d))),
                (
                    20,
                    rva(ChunkKind::DelayBound(d)).filter(|_| !c.delay_nobind),
                ),
                (
                    24,
                    rva(ChunkKind::DelayUnload(d)).filter(|_| c.delay_unload),
                ),
            ];
            for (o, to) in fields {
                if let Some(to) = to {
                    put(types.rva, 0, at + o, to);
                }
            }
        };
        if self.x86() {
            use crate::layout::{X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER};
            // The DLL's descriptor's (with its first import); the address
            // table entry's and the name table entry's; the `__imp_load_`
            // thunk's (`mov eax, slot`, `jmp` to the tail merge); the
            // thunk's; then the tail merge's (`push` of the descriptor,
            // `call` of the helper).
            if leads {
                descriptor(put);
            }
            if let (Some(at), Some(to)) = (slot, load) {
                put(types.pointer, 0x8000, at, to);
            }
            if let Some((at, to)) = name {
                put(types.rva, 0, at, to);
            }
            if let (Some(load), Some(slot)) = (load, slot) {
                put(i386::DIR32, 0, load + 1, slot);
                if let Some(tail) = tail {
                    put(i386::REL32, 0, load + 6, tail);
                }
            }
            if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
                self.thunk_fixups(t, to, put);
            }
            if leads && let Some(tail) = tail {
                if let Some(dir) = rva(ChunkKind::DelayDirectory) {
                    put(
                        i386::DIR32,
                        0,
                        tail + crate::n32(X86_TAIL_MERGE_DESCRIPTOR),
                        dir + 32 * d,
                    );
                }
                if let Some(h) = helper() {
                    put(
                        i386::REL32,
                        0x8000,
                        tail + crate::n32(X86_TAIL_MERGE_HELPER),
                        h,
                    );
                }
            }
            return;
        }
        if let (Some(at), Some(to)) = (slot, load) {
            put(types.pointer, 0x8000, at, to);
        }
        if let (Some(&t), Some(to)) = (thunks.get(&f), slot) {
            self.thunk_fixups(t, to, put);
        }
        if leads && let Some(tail) = tail {
            let dir = rva(ChunkKind::DelayDirectory).map(|dir| dir + 32 * d);
            if self.arm64() {
                // (`adrp x0, descriptor`, `add x0, x0, its offset`, `bl`
                // the helper.)
                let at = tail + crate::n32(crate::layout::ARM64_TAIL_MERGE_DESCRIPTOR);
                if let Some(dir) = dir {
                    put(arm64::PAGEBASE_REL21, 0, at, dir);
                    put(arm64::PAGEOFFSET_12A, 0, at + 4, dir);
                }
                if let Some(h) = helper() {
                    put(arm64::BRANCH26, 0x8000, at + 8, h);
                }
            } else {
                use crate::layout::{TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_HELPER};
                if let Some(dir) = dir {
                    put(
                        amd64::REL32,
                        0,
                        tail + crate::n32(TAIL_MERGE_DESCRIPTOR),
                        dir,
                    );
                }
                if let Some(h) = helper() {
                    put(
                        amd64::REL32,
                        0x8000,
                        tail + crate::n32(TAIL_MERGE_HELPER),
                        h,
                    );
                }
            }
        }
        if let Some((at, to)) = name {
            put(types.rva, 0, at, to);
        }
        if leads {
            descriptor(put);
            // (The tail merge's function table entry: its start, and on x64
            // its end (the symbol's address, as the others) and its unwind
            // data; ARM64's packed unwind data has no address.)
            if let (Some(e), Some(tail)) = (rva(ChunkKind::TailMergeFunction(d)), tail) {
                put(types.rva, 0, e, tail);
                if !self.arm64() {
                    put(types.rva, 0, e + 4, tail);
                    if let Some(u) = rva(ChunkKind::TailMergeUnwind(d)) {
                        put(types.rva, 0, e + 8, u);
                    }
                }
            }
        }
        if let (Some(load), Some(slot)) = (load, slot) {
            if self.arm64() {
                // (`adrp x17, slot`, `add x17, x17, its offset`, `b` the
                // tail merge.)
                put(arm64::PAGEBASE_REL21, 0, load, slot);
                put(arm64::PAGEOFFSET_12A, 0, load + 4, slot);
                if let Some(tail) = tail {
                    put(arm64::BRANCH26, 0, load + 8, tail);
                }
            } else {
                put(amd64::REL32, 0, load + 3, slot);
                if let Some(tail) = tail {
                    put(amd64::REL32, 0, load + 8, tail);
                }
            }
        }
    }

    /// Each input section of code's branches (`BRANCH26`, `BRANCH19`,
    /// `BRANCH14`) to places outside it: their offsets, relocation types
    /// and targets, in its relocations' order, by chunk.
    pub fn branches(&self) -> Vec<(u32, Vec<BranchSite>)> {
        let mut out = Vec::new();
        for sec in &self.l.sections {
            if sec.characteristics & scn::CNT_CODE == 0 {
                continue;
            }
            for &c in &sec.chunks {
                let chunk = &self.l.chunks[c as usize];
                let ChunkKind::Input(f, s) = chunk.kind else {
                    continue;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    continue;
                };
                let inside = chunk.rva..chunk.rva + chunk.size;
                let mine: Vec<BranchSite> = object.sections[s as usize]
                    .relocations(object)
                    .iter()
                    .filter(|rel| {
                        matches!(
                            rel.kind.get(),
                            arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14
                        )
                    })
                    .filter_map(|rel| match self.symbol(f, rel.symbol_table_index.get()) {
                        Target::Rva(t) if !inside.contains(&t) => {
                            Some((rel.virtual_address.get(), rel.kind.get(), t))
                        }
                        _ => None,
                    })
                    .collect();
                if !mine.is_empty() {
                    out.push((c, mine));
                }
            }
        }
        out
    }

    /// Where branch `kind` at `place` from chunk `c` to `target` goes: to
    /// its range-extension thunk if it can't reach the target and one is
    /// laid out for it, else to the target.
    fn through_thunk(&self, c: u32, kind: u16, place: u32, target: u32) -> u32 {
        let reach = match kind {
            arm64::BRANCH26 => 0x0800_0000,
            arm64::BRANCH19 => 0x0010_0000,
            arm64::BRANCH14 => 0x8000,
            _ => return target,
        };
        let d = i64::from(target) - i64::from(place);
        if (-reach..reach).contains(&d) {
            return target;
        }
        let Some(&island) = self.l.thunks_of.get(&c) else {
            return target;
        };
        let room = &self.l.chunks[island as usize];
        self.l
            .thunks
            .get(&island)
            .and_then(|t| {
                t.iter()
                    .position(|&(tc, off)| self.l.chunks[tc as usize].rva + off == target)
            })
            .map_or(target, |i| room.rva + room.size + 12 * crate::n32(i))
    }

    /// The range-extension thunks' bytes (`adrp x16`; `add x16`; `br
    /// x16`), each with its address.
    fn range_thunk_words(&self) -> Vec<(u32, [u32; 3])> {
        let mut out = Vec::new();
        for (&island, targets) in &self.l.thunks {
            let room = &self.l.chunks[island as usize];
            for (i, &(tc, off)) in targets.iter().enumerate() {
                let at = room.rva + room.size + 12 * crate::n32(i);
                let to = self.l.chunks[tc as usize].rva + off;
                let pages = i64::from(to >> 12) - i64::from(at >> 12);
                let imm = crate::low32(pages.cast_unsigned()) & 0x1F_FFFF;
                let adrp = 0x9000_0010 | ((imm & 3) << 29) | ((imm >> 2) << 5);
                let add = 0x9100_0210 | ((to & 0xFFF) << 10);
                out.push((at, [adrp, add, 0xD61F_0200]));
            }
        }
        out
    }

    /// The first object (in the image's order) with a `.pdata` section
    /// whose entries' functions aren't in ascending order in the image
    /// (each after the last; the same one twice isn't): link.exe's
    /// LNK1223, on x64 and ARM64. (Each section on its own: one object's
    /// sections needn't be in order among them.)
    pub fn unordered_function_table(&self) -> Option<u32> {
        let entry = self.function_entry();
        // (One list's room, section to section.)
        let mut begins: Vec<(u32, u32)> = Vec::new();
        for sec in &self.l.sections {
            for &c in &sec.chunks {
                let ChunkKind::Input(f, s) = self.l.chunks[c as usize].kind else {
                    continue;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    continue;
                };
                let input = &object.sections[s as usize];
                if input.name(object) != b".pdata" {
                    continue;
                }
                let input_data = input.data(object);
                begins.clear();
                begins.extend(
                    input
                        .relocations(object)
                        .iter()
                        .filter(|rel| rel.virtual_address.get() % entry == 0)
                        .filter_map(|rel| match self.symbol(f, rel.symbol_table_index.get()) {
                            // (With the addend: clang's functions of a named
                            // section are entries against its section symbol.)
                            Target::Rva(t) => {
                                let at = rel.virtual_address.get();
                                let addend = usize::try_from(at)
                                    .ok()
                                    .and_then(|at| turbonop_core::u32_le_at(input_data, at))
                                    .unwrap_or(0);
                                Some((at, t.wrapping_add(addend)))
                            }
                            _ => None,
                        }),
                );
                begins.sort_unstable_by_key(|&(at, _)| at);
                if begins.windows(2).any(|w| w[1].1 <= w[0].1) {
                    return Some(f);
                }
            }
        }
        None
    }

    /// [`crate::layout::Layout::islands`] with `/OPT:NOLBR`: for each input
    /// section of code with branches (`BRANCH26`, `BRANCH19`, `BRANCH14`)
    /// to places outside it, 12 bytes for each symbol they name (two of one
    /// address are two, as link.exe counts them), by chunk.
    pub fn branch_islands(&self) -> Map<u32, u32> {
        let mut islands = Map::default();
        for sec in &self.l.sections {
            if sec.characteristics & scn::CNT_CODE == 0 {
                continue;
            }
            for &c in &sec.chunks {
                let chunk = &self.l.chunks[c as usize];
                let ChunkKind::Input(f, s) = chunk.kind else {
                    continue;
                };
                let FileKind::Object {
                    object, globals, ..
                } = &self.r.files[f as usize].kind
                else {
                    continue;
                };
                // (A global, or else a symbol of the object's own.)
                let identity = |i: u32| match globals.get(i as usize) {
                    Some(&g) if g != NONE => (true, g),
                    _ => (false, i),
                };
                let inside = chunk.rva..chunk.rva + chunk.size;
                let mut targets: Vec<(bool, u32)> = object.sections[s as usize]
                    .relocations(object)
                    .iter()
                    .filter(|rel| {
                        matches!(
                            rel.kind.get(),
                            arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14
                        )
                    })
                    .map(|rel| rel.symbol_table_index.get())
                    .filter(
                        |&i| matches!(self.symbol(f, i), Target::Rva(t) if !inside.contains(&t)),
                    )
                    .map(identity)
                    .collect();
                targets.sort_unstable();
                targets.dedup();
                if !targets.is_empty() {
                    islands.insert(c, 12 * crate::n32(targets.len()));
                }
            }
        }
        islands
    }

    /// Whether the image's code is ARM64's.
    fn arm64(&self) -> bool {
        self.relocator.types == Types::Arm64
    }

    /// Whether the image's code is x86's.
    fn x86(&self) -> bool {
        self.relocator.types == Types::I386
    }

    /// The size of a function table (`.pdata`) entry: 12 bytes on x64
    /// (start, end, unwind data), 8 on ARM64 (start, and the unwind data
    /// or its packed form).
    pub(crate) fn function_entry(&self) -> u32 {
        if self.arm64() { 8 } else { 12 }
    }

    /// Global `g`, through aliases, to the global defined.
    pub(crate) fn unaliased(&self, g: u32) -> u32 {
        let mut g = g;
        for _ in 0..64 {
            match self.r.globals[g as usize].def {
                Def::Alias(t) => g = t,
                _ => break,
            }
        }
        g
    }

    /// The globals that are another's names: that one's, and their own.
    pub(crate) fn aliases(&self) -> Vec<(&'static [u8], &'static [u8])> {
        self.r
            .globals
            .iter()
            .filter_map(|g| match g.def {
                Def::Alias(t) => {
                    let target = self.unaliased(t);
                    Some((self.r.globals[target as usize].name, g.name))
                }
                _ => None,
            })
            .collect()
    }

    /// Where an address in the function table (`.pdata`) ends up once the
    /// table is sorted (its entries are, once relocated): the address in
    /// the same entry, wherever the entry goes. Others are as they are.
    pub(crate) fn function_table_moves(&self) -> impl Fn(u32) -> u32 + Sync + '_ {
        let table = self.l.function_table();
        let entry = self.function_entry();
        let moved: Vec<u32> = table.map_or_else(Vec::new, |(i, rva, size)| {
            let bytes = self.section_bytes(&self.l.sections[i], rva, rva + size);
            function_table_order(&bytes, entry as usize)
        });
        move |at: u32| -> u32 {
            match table {
                Some((_, rva, size)) if (rva..rva + size).contains(&at) => {
                    let (e, within) = ((at - rva) / entry, (at - rva) % entry);
                    moved
                        .get(e as usize)
                        .map_or(at, |&to| rva + entry * to + within)
                }
                _ => at,
            }
        }
    }

    /// The bytes of the image's section `sec` from `from` to `to` (RVAs),
    /// as its chunks fill them (made apart from the image, on every core);
    /// the gaps between them zeros.
    fn section_bytes(&self, sec: &crate::layout::OutputSection, from: u32, to: u32) -> Vec<u8> {
        let mut out = vec![0u8; (to - from) as usize];
        let mut parts: Vec<(u32, &mut [u8])> = Vec::new();
        let mut rest = &mut out[..];
        let mut at = from;
        for &c in &sec.chunks {
            let chunk = &self.l.chunks[c as usize];
            if chunk.uninitialized
                || chunk.size == 0
                || chunk.rva < at
                || chunk.rva + chunk.size > to
            {
                continue;
            }
            let (_, tail) = rest.split_at_mut((chunk.rva - at) as usize);
            let (part, tail) = tail.split_at_mut(chunk.size as usize);
            parts.push((c, part));
            rest = tail;
            at = chunk.rva + chunk.size;
        }
        turbonop_par::for_each_chunk_mut(&mut parts, 64, |part| {
            for (c, bytes) in part.iter_mut() {
                let _ = self.chunk(*c, bytes);
            }
        });
        drop(parts);
        out
    }

    /// A copy of the image's bytes `bytes` at `rva`, with the header
    /// `/DEBUGTYPE:PDATA`'s streams give it: its version (1), the header's
    /// size (32), the bytes' size and address, the image's base.
    fn debug_copy(&self, rva: u32, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(32 + bytes.len());
        out.extend_from_slice(&1u32.to_le_bytes());
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&crate::n32(bytes.len()).to_le_bytes());
        out.extend_from_slice(&rva.to_le_bytes());
        out.extend_from_slice(&self.base.to_le_bytes());
        out.extend_from_slice(&0u64.to_le_bytes());
        out.extend_from_slice(bytes);
        out
    }

    /// `/DEBUGTYPE:PDATA`'s streams: a copy of the function table (the
    /// image's `.pdata`, sorted), and of the unwind information (the
    /// `.xdata` sections' place, up to what comes after them); each a copy
    /// of nothing if the image has none.
    pub fn debug_pdata(&self) -> (Vec<u8>, Vec<u8>) {
        let pdata = self.l.function_table().map(|(i, rva, size)| {
            let mut bytes = self.section_bytes(&self.l.sections[i], rva, rva + size);
            sort_function_table(&mut bytes, self.function_entry() as usize);
            self.debug_copy(rva, &bytes)
        });
        let xdata = self.l.sections.iter().find_map(|sec| {
            let (_, chunks) = sec.groups.iter().find(|(g, _)| g == b".xdata")?;
            let placed = chunks.iter().map(|&c| &self.l.chunks[c as usize]);
            let from = placed.clone().map(|c| c.rva).min()?;
            let last = placed.map(|c| c.rva + c.size).max()?;
            let after = sec.chunks.iter().map(|&c| self.l.chunks[c as usize].rva);
            let to = after.filter(|&rva| rva >= last).min().unwrap_or(last);
            Some(self.debug_copy(from, &self.section_bytes(sec, from, to)))
        });
        let nothing = || self.debug_copy(0, &[]);
        (pdata.unwrap_or_else(nothing), xdata.unwrap_or_else(nothing))
    }

    /// The `.reloc` section's contents (none: no section). With addresses
    /// of absolute symbols alone, which need no base relocation, one block
    /// without any, as link.exe's.
    pub fn base_relocations(&self) -> Vec<u8> {
        if self.r.config.fixed() {
            return Vec::new();
        }
        let sites = self.base_relocation_sites();
        if sites.is_empty() && self.has_absolute_address() {
            return [0u32.to_le_bytes(), 8u32.to_le_bytes()].concat();
        }
        base_relocation_blocks(&sites)
    }

    /// The machine's relocations that are addresses: 64 bits, 32 bits.
    fn address_relocations(&self) -> (u16, u16) {
        match self.relocator.types {
            Types::Arm64 => (arm64::ADDR64, arm64::ADDR32),
            // (x86 has no 64-bit address.)
            Types::I386 => (u16::MAX, i386::DIR32),
            _ => (amd64::ADDR64, amd64::ADDR32),
        }
    }

    /// Whether a section in the image has an absolute symbol's address.
    fn has_absolute_address(&self) -> bool {
        let (addr64, addr32) = self.address_relocations();
        self.l
            .sections
            .iter()
            .flat_map(|sec| &sec.chunks)
            .any(|&c| {
                let ChunkKind::Input(f, s) = self.l.chunks[c as usize].kind else {
                    return false;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    return false;
                };
                object.sections[s as usize]
                    .relocations(object)
                    .iter()
                    .any(|rel| {
                        [addr64, addr32].contains(&rel.kind.get())
                            && matches!(
                                self.symbol(f, rel.symbol_table_index.get()),
                                Target::Absolute(_)
                            )
                    })
            })
    }

    /// Each address in the image that moves with it, and its base
    /// relocation's type, in order.
    fn base_relocation_sites(&self) -> Vec<(u32, u16)> {
        // (The input chunks' sites found on every core, a run of chunks
        // each, the runs in the image's order.)
        let chunks: Vec<u32> = self
            .l
            .sections
            .iter()
            .flat_map(|sec| sec.chunks.iter().copied())
            .collect();
        let (addr64, addr32) = self.address_relocations();
        let sites = turbonop_par::map_chunks(&chunks, 4096, |run| {
            let mut sites = Vec::new();
            for &c in run {
                let chunk = &self.l.chunks[c as usize];
                let ChunkKind::Input(f, s) = chunk.kind else {
                    continue;
                };
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    continue;
                };
                for rel in object.sections[s as usize].relocations(object) {
                    let kind = rel.kind.get();
                    let ty = match kind {
                        k if k == addr64 => 10, // DIR64
                        k if k == addr32 => 3,  // HIGHLOW
                        _ => continue,
                    };
                    if let Target::Rva(_) = self.symbol(f, rel.symbol_table_index.get()) {
                        sites.push((chunk.rva + rel.virtual_address.get(), ty));
                    }
                }
            }
            sites.sort_unstable();
            sites
        });
        // (Each run sorted, and the runs in the image's order: all sorted,
        // unless the sections aren't in address order.)
        let mut sites = sites;
        if !sites.is_sorted() {
            sites.sort_unstable();
        }
        let mut extra = Vec::new();
        // The locally imported symbols' pointers.
        for (&g, &c) in &self.l.local_imports {
            if let Def::LocalImport(t) = self.r.globals[g as usize].def
                && let Target::Rva(_) = self.global(t)
            {
                extra.push((self.l.chunks[c as usize].rva, self.pointer_fixup()));
            }
        }
        // The delay-load address tables (and unload tables): each slot holds
        // its thunk's address.
        for (d, dll) in self.l.delay_dlls.iter().enumerate() {
            let d = crate::n32(d);
            for kind in [ChunkKind::DelayAddresses(d), ChunkKind::DelayUnload(d)] {
                if let Some(rva) = self.delay_rva(kind) {
                    for k in 0..dll.imports.len() {
                        extra.push((rva + self.l.pointer * crate::n32(k), self.pointer_fixup()));
                    }
                }
            }
        }
        // x86's thunks hold addresses: an import's thunk its slot's (`jmp
        // [slot]`), a delay-load thunk its slot's (`mov eax, slot`), a tail
        // merge its descriptor's (`push descriptor`).
        if self.x86() {
            for c in &self.l.chunks {
                let at = match c.kind {
                    ChunkKind::Thunk(_) => 2,
                    ChunkKind::DelayThunk(_) => 1,
                    ChunkKind::TailMerge(_) => crate::n32(crate::layout::X86_TAIL_MERGE_DESCRIPTOR),
                    _ => continue,
                };
                extra.push((c.rva + at, 3));
            }
        }
        // The incremental layout's initializer tables' room: a base
        // relocation of type 0 (skipped) at each pointer, for a patch to
        // make the pointer's when it adds a piece there.
        for (rva, size) in self.l.initializer_rooms() {
            extra.extend((0..size / 8).map(|k| (rva + 8 * k, 0)));
        }
        extra.sort_unstable();
        if extra.is_empty() {
            return sites;
        }
        // (The few others merged in.)
        let mut merged = Vec::with_capacity(sites.len() + extra.len());
        let (mut a, mut b) = (sites.into_iter().peekable(), extra.into_iter().peekable());
        loop {
            let next = match (a.peek(), b.peek()) {
                (Some(x), Some(y)) if x <= y => a.next(),
                (Some(_) | None, Some(_)) => b.next(),
                (Some(_), None) => a.next(),
                (None, None) => break,
            };
            merged.extend(next);
        }
        merged
    }

    /// Writes chunk `c` into `out` (its bytes in the output); returns
    /// what went wrong, if anything.
    fn chunk(&self, c: u32, out: &mut [u8]) -> Vec<Problem> {
        let chunk = &self.l.chunks[c as usize];
        let mut problems: Vec<Problem> = Vec::new();
        match chunk.kind {
            ChunkKind::Input(f, s) => {
                let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
                    return problems;
                };
                let sec = &object.sections[s as usize];
                let data = sec.data(object);
                out[..data.len()].copy_from_slice(data);
                // (A discardable section's reference to what isn't in the
                // image, DWARF's to a discarded COMDAT's: left as it is,
                // as link.exe leaves it.)
                let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
                let through_stubs = !self.l.stubs.is_empty()
                    && crate::incremental::refers_through_stubs(sec.name(object));
                for rel in sec.relocations(object) {
                    let at = rel.virtual_address.get() as usize;
                    let kind = rel.kind.get();
                    let target = if through_stubs && !matches!(kind, amd64::SECREL | amd64::SECTION)
                    {
                        self.symbol_through_stub(f, rel.symbol_table_index.get())
                    } else {
                        self.symbol(f, rel.symbol_table_index.get())
                    };
                    if discardable && target == Target::None {
                        continue;
                    }
                    // (ARM64: a branch out of reach, to its thunk.)
                    let target = match target {
                        Target::Rva(t) if !self.l.thunks_of.is_empty() => {
                            Target::Rva(self.through_thunk(c, kind, chunk.rva + crate::n32(at), t))
                        }
                        t => t,
                    };
                    // (Which symbol, for a message.)
                    let symbol = || {
                        object
                            .symbols
                            .get(rel.symbol_table_index.get() as usize)
                            .map_or_else(String::new, |s| {
                                String::from_utf8_lossy(s.name(object)).into_owned()
                            })
                    };
                    // (`/FORCE` lets through those link.exe has numbers for.)
                    let mut problem = |code: Option<Code>, message: String| {
                        let forced = code.is_some() && self.r.config.force_unresolved;
                        problems.push(Problem {
                            place: Some((std::cmp::Reverse(f), s)),
                            error: Diagnostic::error(code, message)
                                .forced_if(forced)
                                .about_as_given(&self.r.files[f as usize].name),
                        });
                    };
                    let refused = self.relocator.refused(kind, target);
                    if let Some(why) = refused {
                        let (code, message) =
                            refusal(why, self.relocator.types, kind, &symbol(), s + 1);
                        problem(Some(code), message);
                    }
                    // (A branch refused is out of reach too: said once.)
                    if let Err(bad) = self.relocate(out, at, kind, target, chunk.rva)
                        && !(refused.is_some() && self.arm64())
                    {
                        let offset = rel.virtual_address.get();
                        // (Its symbol isn't one of the object's.)
                        let symbols = object.symbols.len();
                        let (code, message) = if rel.symbol_table_index.get() as usize >= symbols {
                            (
                                Some(Code::BAD_SYMBOL_TABLE),
                                "the object's symbol table is damaged".to_owned(),
                            )
                        } else {
                            bad.message(&Fixup {
                                types: self.relocator.types,
                                kind,
                                symbol: &symbol(),
                                target,
                                section: s + 1,
                                offset,
                                rva: chunk.rva + offset,
                            })
                        };
                        problem(code, message);
                    }
                }
            }
            ChunkKind::Common(_) | ChunkKind::NullImportDescriptor => {}
            ChunkKind::Stubs => {
                // jmp rel32, to each function; the room after them int3.
                out.fill(0xCC);
                for (&g, &n) in &self.l.stubs {
                    let at = 5 * n as usize;
                    let Target::Rva(to) = self.global(g) else {
                        continue;
                    };
                    let disp = i64::from(to) - i64::from(chunk.rva) - at as i64 - 5;
                    out[at] = 0xE9;
                    out[at + 1..at + 5]
                        .copy_from_slice(&i32::try_from(disp).unwrap_or(0).to_le_bytes());
                }
            }
            ChunkKind::Thunk(f) if self.arm64() => {
                // adrp x16, slot; ldr x16, [x16, slot's offset]; br x16
                let slot = self.import_slot(f).unwrap_or(0);
                out[..12].copy_from_slice(&ARM64_THUNK);
                let target = Target::Rva(slot);
                for (at, kind) in [(0, arm64::PAGEBASE_REL21), (4, arm64::PAGEOFFSET_12L)] {
                    let _ = self.relocate(out, at, kind, target, chunk.rva);
                }
            }
            ChunkKind::Thunk(f) if self.x86() => {
                // jmp dword ptr [slot]
                out[..2].copy_from_slice(&[0xFF, 0x25]);
                let slot = self.base + u64::from(self.import_slot(f).unwrap_or(0));
                out[2..6].copy_from_slice(&crate::low32(slot).to_le_bytes());
            }
            ChunkKind::Thunk(f) => {
                // jmp qword ptr [rip + disp32]
                out[..2].copy_from_slice(&[0xFF, 0x25]);
                let slot = self.import_slot(f).unwrap_or(0);
                let disp = i64::from(slot) - i64::from(chunk.rva + 6);
                // (An image is under 4 GB and its IAT and code under 2 GB apart.)
                let disp = i32::try_from(disp).unwrap_or(0);
                out[2..6].copy_from_slice(&disp.to_le_bytes());
            }
            ChunkKind::ImportDirectory => {
                for (slot, &d) in self.l.directory_order.iter().enumerate() {
                    let d = d as usize;
                    let dll = &self.l.dlls[d];
                    let lookup = self
                        .own_chunk(ChunkKind::ImportLookup(crate::n32(d)))
                        .map_or(0, |c| c.rva);
                    let iat = self.l.chunks[self.iat[d] as usize].rva;
                    let names = self.names_rva();
                    let e = &mut out[slot * 20..slot * 20 + 20];
                    e[0..4].copy_from_slice(&lookup.to_le_bytes());
                    e[12..16].copy_from_slice(&(names + self.l.dll_name_offsets[d]).to_le_bytes());
                    e[16..20].copy_from_slice(&iat.to_le_bytes());
                    let _ = dll;
                }
            }
            ChunkKind::ImportLookup(d) | ChunkKind::ImportAddresses(d) => {
                let names = self.names_rva();
                for (k, &f) in self.l.dlls[d as usize].imports.iter().enumerate() {
                    let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                        continue;
                    };
                    let v: u64 = match self.l.name_offsets.get(&f) {
                        Some(&o) => u64::from(names + o),
                        // By ordinal.
                        None => self.by_ordinal() | u64::from(import.ordinal_or_hint),
                    };
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::ImportNames => {
                for dll in &self.l.dlls {
                    for &f in &dll.imports {
                        let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&o), Some(n)) =
                            (self.l.name_offsets.get(&f), import.import_name())
                        {
                            let o = o as usize;
                            out[o..o + 2].copy_from_slice(&import.ordinal_or_hint.to_le_bytes());
                            out[o + 2..o + 2 + n.len()].copy_from_slice(n);
                        }
                    }
                }
                for (d, dll) in self.l.dlls.iter().enumerate() {
                    let o = self.l.dll_name_offsets[d] as usize;
                    out[o..o + dll.name.len()].copy_from_slice(dll.name);
                }
            }
            ChunkKind::Exports => {
                if let Some(t) = &self.l.exports {
                    t.directory.write(
                        out,
                        chunk.rva,
                        &t.dll_name,
                        // link.exe's export directory's time stamp.
                        u32::MAX,
                        |i| match t.targets[i] {
                            u32::MAX => 0,
                            g => self.rva_of(g).unwrap_or(0),
                        },
                    );
                }
            }
            ChunkKind::GuardTable(i) => {
                // The targets' RVAs, ascending, each once (each with a
                // metadata byte, if a function has one; the long-jump
                // table's room after them zeros).
                let g = &self.l.guard;
                let mut rvas: Vec<(u32, u8)> = g
                    .table(i)
                    .iter()
                    .filter_map(|p| {
                        let rva = match *p {
                            crate::guard::Place::Chunk(c, off) => {
                                Some(self.l.chunks[c as usize].rva + off)
                            }
                            crate::guard::Place::Slot(f) => self.import_slot(f),
                        }?;
                        Some((rva, g.function_flags.get(p).copied().unwrap_or(0)))
                    })
                    .collect();
                rvas.sort_unstable();
                let size = crate::guard::entry_size(g) as usize;
                for (k, (v, flags)) in rvas.into_iter().enumerate() {
                    out[size * k..size * k + 4].copy_from_slice(&v.to_le_bytes());
                    if size == 5 {
                        out[size * k + 4] = flags;
                    }
                }
            }
            ChunkKind::Empty
            | ChunkKind::DelayNullDescriptor
            | ChunkKind::DelayBound(_)
            | ChunkKind::DelayBoundRoom
            | ChunkKind::DelayHandle(_) => {}
            ChunkKind::DelayDirectory => {
                let c = &self.r.config;
                for d in 0..crate::n32(self.l.delay_dlls.len()) {
                    let rva = |k| self.delay_rva(k).unwrap_or(0);
                    let fields = [
                        1, // the descriptor's addresses are RVAs
                        rva(ChunkKind::DelayDllName(d)),
                        rva(ChunkKind::DelayHandle(d)),
                        rva(ChunkKind::DelayAddresses(d)),
                        rva(ChunkKind::DelayNames(d)),
                        if c.delay_nobind {
                            0
                        } else {
                            rva(ChunkKind::DelayBound(d))
                        },
                        if c.delay_unload {
                            rva(ChunkKind::DelayUnload(d))
                        } else {
                            0
                        },
                        0, // the time stamp (not bound)
                    ];
                    for (i, v) in fields.into_iter().enumerate() {
                        let at = d as usize * 32 + i * 4;
                        out[at..at + 4].copy_from_slice(&v.to_le_bytes());
                    }
                }
            }
            ChunkKind::DelayNames(d) => {
                let names = self.delay_rva(ChunkKind::DelayHintNames).unwrap_or(0);
                for (k, &f) in self.l.delay_tables[d as usize].iter().enumerate() {
                    let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                        continue;
                    };
                    let v: u64 = match self.l.delay_name_offsets.get(&f) {
                        Some(&o) => u64::from(names + o),
                        None => self.by_ordinal() | u64::from(import.ordinal_or_hint),
                    };
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::DelayHintNames => {
                for dll in &self.l.delay_dlls {
                    for &f in &dll.imports {
                        let FileKind::Import { import, .. } = &self.r.files[f as usize].kind else {
                            continue;
                        };
                        if let (Some(&o), Some(n)) =
                            (self.l.delay_name_offsets.get(&f), import.import_name())
                        {
                            let o = o as usize;
                            out[o..o + 2].copy_from_slice(&import.ordinal_or_hint.to_le_bytes());
                            out[o + 2..o + 2 + n.len()].copy_from_slice(n);
                        }
                    }
                }
            }
            ChunkKind::DelayAddresses(d) | ChunkKind::DelayUnload(d) => {
                // Each slot starts at its import's __imp_load_ thunk.
                for (k, &f) in self.l.delay_tables[d as usize].iter().enumerate() {
                    let thunk = self.delay_rva(ChunkKind::DelayThunk(f)).unwrap_or(0);
                    let v = self.base + u64::from(thunk);
                    self.put_pointer(out, k, v);
                }
            }
            ChunkKind::DelayDllName(d) => {
                let name = self.l.delay_dlls[d as usize].name;
                out[..name.len()].copy_from_slice(name);
            }
            ChunkKind::TailMerge(d) if self.x86() => {
                use crate::layout::{
                    X86_TAIL_MERGE, X86_TAIL_MERGE_DESCRIPTOR, X86_TAIL_MERGE_HELPER,
                };
                let descriptor = self.delay_rva(ChunkKind::DelayDirectory).unwrap_or(0) + 32 * d;
                out[..X86_TAIL_MERGE.len()].copy_from_slice(&X86_TAIL_MERGE);
                let at = X86_TAIL_MERGE_DESCRIPTOR;
                let va = crate::low32(self.base + u64::from(descriptor));
                out[at..at + 4].copy_from_slice(&va.to_le_bytes());
                let helper = self
                    .r
                    .names
                    .get(self.r.config.target_machine().delay_load_helper())
                    .map_or(Target::None, |g| self.global(g));
                match helper {
                    Target::Rva(h) => {
                        let at = X86_TAIL_MERGE_HELPER;
                        let rel = i64::from(h) - i64::from(chunk.rva + crate::n32(at) + 4);
                        out[at..at + 4]
                            .copy_from_slice(&i32::try_from(rel).unwrap_or(0).to_le_bytes());
                    }
                    _ => {
                        problems.push(Problem::of_link(
                            "___delayLoadHelper2@8 is not defined (delayimp.lib)".into(),
                        ));
                    }
                }
            }
            ChunkKind::TailMerge(d) => {
                use crate::layout::{TAIL_MERGE, TAIL_MERGE_DESCRIPTOR, TAIL_MERGE_HELPER};
                let descriptor = self.delay_rva(ChunkKind::DelayDirectory).unwrap_or(0) + 32 * d;
                if self.arm64() {
                    use crate::layout::{ARM64_TAIL_MERGE, ARM64_TAIL_MERGE_DESCRIPTOR as AT};
                    for (k, w) in ARM64_TAIL_MERGE.iter().enumerate() {
                        out[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                    }
                    let helper = self
                        .r
                        .names
                        .get(self.r.config.target_machine().delay_load_helper())
                        .map_or(Target::None, |g| self.global(g));
                    if helper == Target::None {
                        problems.push(Problem::of_link(
                            "__delayLoadHelper2 is not defined (delayimp.lib)".into(),
                        ));
                    }
                    let to = Target::Rva(descriptor);
                    for (at, kind, to) in [
                        (AT, arm64::PAGEBASE_REL21, to),
                        (AT + 4, arm64::PAGEOFFSET_12A, to),
                        (AT + 8, arm64::BRANCH26, helper),
                    ] {
                        if let Err(bad) = self.relocate(out, at, kind, to, chunk.rva) {
                            problems.push(self.own_problem(bad, at, kind, to, chunk.rva));
                        }
                    }
                    return problems;
                }
                out[..TAIL_MERGE.len()].copy_from_slice(&TAIL_MERGE);
                let helper = self
                    .r
                    .names
                    .get(self.r.config.target_machine().delay_load_helper())
                    .map(|g| self.global(g));
                let helper = match helper {
                    Some(Target::Rva(h)) => h,
                    _ => {
                        problems.push(Problem::of_link(
                            "__delayLoadHelper2 is not defined (delayimp.lib)".into(),
                        ));
                        0
                    }
                };
                for (at, to) in [
                    (TAIL_MERGE_DESCRIPTOR, descriptor),
                    (TAIL_MERGE_HELPER, helper),
                ] {
                    let from = i64::from(chunk.rva) + i64::from(crate::n32(at)) + 4;
                    let disp = i32::try_from(i64::from(to) - from).unwrap_or(0);
                    out[at..at + 4].copy_from_slice(&disp.to_le_bytes());
                }
            }
            ChunkKind::TailMergeUnwind(_) if self.arm64() => {}
            ChunkKind::TailMergeUnwind(_) => {
                out[..8].copy_from_slice(&crate::layout::TAIL_MERGE_UNWIND);
            }
            ChunkKind::TailMergeFunction(d) if self.arm64() => {
                let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                out[0..4].copy_from_slice(&start.to_le_bytes());
                out[4..8].copy_from_slice(&crate::layout::ARM64_TAIL_MERGE_UNWIND.to_le_bytes());
            }
            ChunkKind::TailMergeFunction(d) => {
                let start = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                let unwind = self.delay_rva(ChunkKind::TailMergeUnwind(d)).unwrap_or(0);
                out[0..4].copy_from_slice(&start.to_le_bytes());
                out[4..8]
                    .copy_from_slice(&(start + crate::layout::TAIL_MERGE_FUNCTION).to_le_bytes());
                out[8..12].copy_from_slice(&unwind.to_le_bytes());
            }
            ChunkKind::DelayThunk(f) if self.arm64() => {
                // adrp x17, slot; add x17, x17, slot's offset; b tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = Target::Rva(self.import_slot(f).unwrap_or(0));
                let tail = Target::Rva(self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0));
                for (k, w) in [0x9000_0011u32, 0x9100_0231, 0x1400_0000]
                    .iter()
                    .enumerate()
                {
                    out[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
                }
                for (at, kind, to) in [
                    (0, arm64::PAGEBASE_REL21, slot),
                    (4, arm64::PAGEOFFSET_12A, slot),
                    (8, arm64::BRANCH26, tail),
                ] {
                    if let Err(bad) = self.relocate(out, at, kind, to, chunk.rva) {
                        problems.push(self.own_problem(bad, at, kind, to, chunk.rva));
                    }
                }
            }
            ChunkKind::DelayThunk(f) if self.x86() => {
                // mov eax, slot; jmp tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = self.base + u64::from(self.import_slot(f).unwrap_or(0));
                let tail = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                out[0] = 0xB8;
                out[1..5].copy_from_slice(&crate::low32(slot).to_le_bytes());
                out[5] = 0xE9;
                let rel = i64::from(tail) - i64::from(chunk.rva + 10);
                out[6..10].copy_from_slice(&i32::try_from(rel).unwrap_or(0).to_le_bytes());
            }
            ChunkKind::DelayThunk(f) => {
                // lea rax, [rip + slot]; jmp tail merge
                let (d, _) = self.l.delay_slots.get(&f).copied().unwrap_or((0, 0));
                let slot = self.import_slot(f).unwrap_or(0);
                let tail = self.delay_rva(ChunkKind::TailMerge(d)).unwrap_or(0);
                let rel = |to: u32, end: u32| {
                    i32::try_from(i64::from(to) - i64::from(chunk.rva + end)).unwrap_or(0)
                };
                out[..3].copy_from_slice(&[0x48, 0x8D, 0x05]);
                out[3..7].copy_from_slice(&rel(slot, 7).to_le_bytes());
                out[7] = 0xE9;
                out[8..12].copy_from_slice(&rel(tail, 12).to_le_bytes());
            }
            ChunkKind::LocalImport(g) => {
                if let Def::LocalImport(t) = self.r.globals[g as usize].def {
                    let va = match self.global(t) {
                        Target::Rva(r) => self.base + u64::from(r),
                        Target::Absolute(v) => v,
                        Target::None => 0,
                    };
                    self.put_pointer(out, 0, va);
                }
            }
            ChunkKind::SafeSehTable => {
                // The handlers' RVAs, ascending.
                let mut rvas: Vec<u32> = self
                    .l
                    .safe_seh
                    .iter()
                    .flatten()
                    .map(|&(c, off)| self.l.chunks[c as usize].rva + off)
                    .collect();
                rvas.sort_unstable();
                rvas.dedup();
                for (k, v) in rvas.into_iter().enumerate() {
                    out[4 * k..4 * k + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            ChunkKind::VolatileMetadata => {
                // Size 0x18, version 0x80008000, no tables.
                out[..8].copy_from_slice(&[0x18, 0, 0, 0, 0, 0x80, 0, 0x80]);
            }
            ChunkKind::DebugDirectory => {
                for (i, ty) in crate::layout::debug_entries(&self.r.config)
                    .into_iter()
                    .enumerate()
                {
                    let Some(d) = self.own_chunk(crate::layout::debug_data(ty)) else {
                        continue;
                    };
                    let e = &mut out[i * 28..i * 28 + 28];
                    e[4..8].copy_from_slice(&self.stamp.to_le_bytes());
                    e[12..16].copy_from_slice(&ty.to_le_bytes());
                    // (The COFF groups' list is shorter than its room.)
                    let size = if ty == 13 {
                        self.coff_groups()
                            .iter()
                            .map(|(_, _, name)| 8 + ((crate::n32(name.len()) + 1 + 3) & !3))
                            .sum::<u32>()
                            + 4
                    } else {
                        d.size
                    };
                    e[16..20].copy_from_slice(&size.to_le_bytes());
                    e[20..24].copy_from_slice(&d.rva.to_le_bytes());
                    e[24..28].copy_from_slice(&self.file_offset(d.rva).to_le_bytes());
                }
            }
            ChunkKind::ExDllCharacteristics => {
                out[..4].copy_from_slice(&self.r.config.ex_dll_characteristics().to_le_bytes());
            }
            ChunkKind::CoffGroups => {
                // Its signature: `LTCG` in an LTCG link (with /LTCG, or /GL
                // objects without it), as link.exe signs it; 0 otherwise.
                if self.r.config.ltcg || self.r.ltcg {
                    out[..4].copy_from_slice(&0x4C54_4347u32.to_le_bytes());
                }
                let mut at = 4usize;
                for (start, size, name) in self.coff_groups() {
                    out[at..at + 4].copy_from_slice(&start.to_le_bytes());
                    out[at + 4..at + 8].copy_from_slice(&size.to_le_bytes());
                    out[at + 8..at + 8 + name.len()].copy_from_slice(name);
                    at += 8 + ((name.len() + 1 + 3) & !3);
                }
            }
            ChunkKind::Repro => {
                // The hash's length; the hash is filled in once the image is.
                out[..4].copy_from_slice(&32u32.to_le_bytes());
            }
            ChunkKind::CodeView => {
                // RSDS, the GUID (filled in once the PDB, or /Brepro's
                // hash, gives it), the age, the PDB's name.
                out[..4].copy_from_slice(b"RSDS");
                out[20..24].copy_from_slice(&1u32.to_le_bytes());
                let n = &self.l.codeview_name;
                out[24..24 + n.len()].copy_from_slice(n);
            }
            ChunkKind::VcFeature => {
                for (i, v) in self.vc_features().iter().enumerate() {
                    out[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
                }
            }
            ChunkKind::Resources | ChunkKind::ResourceData => {
                // The section's bytes, of which this chunk is the directory
                // or the data (the data right after the directory).
                if let Some(r) = &self.l.resources {
                    let data = chunk.kind == ChunkKind::ResourceData;
                    let start = if data {
                        chunk.rva - r.directory_size
                    } else {
                        chunk.rva
                    };
                    let mut all = vec![0u8; r.size as usize];
                    r.write(&mut all, start);
                    let part = if data {
                        &all[r.directory_size as usize..]
                    } else {
                        &all[..r.directory_size as usize]
                    };
                    out[..part.len()].copy_from_slice(part);
                }
            }
            ChunkKind::BaseRelocations => {
                out[..self.l.base_relocations.len()].copy_from_slice(&self.l.base_relocations);
            }
        }
        problems
    }

    /// Where `rva` is in the file.
    fn file_offset(&self, rva: u32) -> u32 {
        self.l
            .sections
            .iter()
            .find(|s| rva >= s.rva && rva < s.rva + s.virtual_size.max(1))
            .map_or(0, |s| s.file_offset + (rva - s.rva))
    }

    /// Every COFF group: its start, size (to the next group's start, or
    /// to its section's end), and name.
    fn coff_groups(&self) -> Vec<(u32, u32, &[u8])> {
        let mut groups = self.coff_groups_and_empty();
        // Only groups with contents (link.exe's list has no empty ones).
        groups.retain(|g| g.1 != 0);
        groups
    }

    /// [`Image::coff_groups`], and those whose sections are all empty, where
    /// the contents before them end (link.exe's PDB has them).
    pub(crate) fn coff_groups_and_empty(&self) -> Vec<(u32, u32, &[u8])> {
        let mut out = Vec::new();
        for s in &self.l.sections {
            if s.name == b".reloc" {
                continue;
            }
            let starts: Vec<Option<u32>> = s
                .groups
                .iter()
                .map(|(_, chunks)| {
                    // (For one that isn't, the padding after its place is
                    // the one's before it.)
                    if !crate::layout::group_is_there(&self.l.chunks, chunks) {
                        return None;
                    }
                    let first = chunks.first().and_then(|c| self.l.group_starts.get(c));
                    first
                        .copied()
                        .or_else(|| chunks.iter().map(|&c| self.l.chunks[c as usize].rva).min())
                })
                .collect();
            let end = s.rva + s.virtual_size;
            let mut contents_end = s.rva;
            for (i, (name, chunks)) in s.groups.iter().enumerate() {
                let next = starts[i + 1..]
                    .iter()
                    .flatten()
                    .next()
                    .copied()
                    .unwrap_or(end);
                let Some(start) = starts[i] else {
                    // (Where its first section's copy would have been, if
                    // it was there to be dropped.)
                    let place = chunks.first().map_or_else(
                        || contents_end.next_multiple_of(4),
                        |&c| self.l.chunks[c as usize].rva,
                    );
                    out.push((place.min(next), 0, name.as_slice()));
                    continue;
                };
                let start = start.min(next);
                out.push((start, next - start, name.as_slice()));
                let ends = chunks.iter().map(|&c| &self.l.chunks[c as usize]);
                contents_end = ends.map(|c| c.rva + c.size).max().unwrap_or(next);
            }
        }
        out
    }

    fn names_rva(&self) -> u32 {
        self.own_chunk(ChunkKind::ImportNames).map_or(0, |c| c.rva)
    }

    fn relocate(
        &self,
        out: &mut [u8],
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Result<(), BadFixup> {
        self.relocator.relocate(out, at, kind, target, rva)
    }

    /// A relocation of the linker's own code that can't be applied.
    fn own_problem(
        &self,
        bad: BadFixup,
        at: usize,
        kind: u16,
        target: Target,
        rva: u32,
    ) -> Problem {
        let (_, message) = bad.message(&Fixup {
            types: self.relocator.types,
            kind,
            symbol: "",
            target,
            section: 0,
            offset: crate::n32(at),
            rva: rva + crate::n32(at),
        });
        Problem::of_link(message)
    }

    fn section_number(&self, rva: u32) -> u16 {
        self.relocator.section_number(rva)
    }

    /// Input section `s` of file `f` with its relocations applied (for
    /// debug information: `SECREL` and `SECTION` give a symbol's place in
    /// the image's sections); a relocation to a symbol not in the image
    /// leaves its field as it was.
    pub fn relocated(&self, f: u32, s: u32) -> Vec<u8> {
        let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
            return Vec::new();
        };
        let sec = &object.sections[s as usize];
        let data = sec.data(object);
        let mut out = data.to_vec();
        // (A SECREL in a thread-local's record, S_LTHREAD32 or S_GTHREAD32,
        // is its offset in the TLS template, as in code; in any other
        // record, as link.exe writes it, its offset in its section: the
        // TLS template's own symbols, `_tls_start`, are data.)
        let thread = if sec.name(object).starts_with(b".debug$S") {
            Self::thread_records(data)
        } else {
            Vec::new()
        };
        let secrel = self.relocator.types.secrel();
        for rel in sec.relocations(object) {
            let at = rel.virtual_address.get() as usize;
            let target = self.symbol(f, rel.symbol_table_index.get());
            if rel.kind.get() == secrel
                && !holds(&thread, at)
                && let Target::Rva(rva) = target
                && let Some(field) = out.get_mut(at..at + 4)
            {
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                let v = old.wrapping_add(self.section_offset(rva).1);
                field.copy_from_slice(&v.to_le_bytes());
                continue;
            }
            let _ = self.relocate(&mut out, at, rel.kind.get(), target, 0);
        }
        out
    }

    /// What [`Image::relocated`] changes in input section `s` of file `f`,
    /// as patches (the section itself not copied): for each relocation,
    /// the bytes of its field it changes. Applied to a copy of any part of
    /// the section ([`Patches::apply`]), that part as `relocated` gives it.
    pub fn relocation_patches(&self, f: u32, s: u32) -> Patches {
        let mut patches = Vec::new();
        self.relocation_patches_into(f, s, &mut patches);
        Patches(patches)
    }

    /// [`Self::relocation_patches`], added to `patches` (a list of many
    /// sections' patches, each section's a run of it).
    pub fn relocation_patches_into(&self, f: u32, s: u32, patches: &mut Vec<Patch>) {
        let FileKind::Object { object, .. } = &self.r.files[f as usize].kind else {
            return;
        };
        let sec = &object.sections[s as usize];
        let data = sec.data(object);
        let relocations = sec.relocations(object);
        // (The thread-local records matter only to a SECREL to the TLS
        // template: elsewhere, its offset in its section either way. Found
        // only then, as they need every record read.)
        let debug_s = sec.name(object).starts_with(b".debug$S");
        let thread = std::cell::OnceCell::new();
        let in_thread_record =
            |at: usize| holds(thread.get_or_init(|| Self::thread_records(data)), at);
        let tls = self.relocator.tls;
        let secrel = self.relocator.types.secrel();
        // (Past the last changed byte. While no field starts before it, as
        // is usual, the bytes changed go straight into the patches.)
        let mut end = 0usize;
        // (Room for one patch per two relocations: a symbols section's come
        // in pairs, SECREL and SECTION, whose 6 bytes make one patch.)
        patches.reserve(relocations.len().div_ceil(2));
        // (This section's patches: those from here on.)
        let start = patches.len();
        // (Byte `b` at `o`, after every patch's bytes: joined to the last
        // patch if it follows it and has room.)
        let put = |patches: &mut Vec<Patch>, o: u32, b: u8| match patches[start..].last_mut() {
            Some((at, n, bytes)) if *at + u32::from(*n) - 1 == o => {
                bytes[usize::from(*n) - 1] = b;
            }
            Some((at, n, bytes)) if *at + u32::from(*n) == o && *n < 8 => {
                bytes[usize::from(*n)] = b;
                *n += 1;
            }
            _ => {
                let mut bytes = [0u8; 8];
                bytes[0] = b;
                patches.push((o, 1, bytes));
            }
        };
        for rel in relocations {
            let at = rel.virtual_address.get() as usize;
            let Some(len) = data.len().checked_sub(at).filter(|&n| n > 0) else {
                continue;
            };
            let w = len.min(8);
            // The field's bytes in the object.
            let mut field = [0u8; 8];
            field[..w].copy_from_slice(&data[at..at + w]);
            if at < end {
                // (Out of order, or a field relocated twice, the second
                // relocation applied to the first's result: the section
                // relocated whole, and what differs.)
                patches.truncate(start);
                let relocated = self.relocated(f, s);
                for (o, (&new, &old)) in relocated.iter().zip(data).enumerate() {
                    if new != old {
                        put(patches, crate::n32(o), new);
                    }
                }
                return;
            }
            let before = field;
            let target = self.symbol(f, rel.symbol_table_index.get());
            if rel.kind.get() == secrel
                && let Target::Rva(rva) = target
                && w >= 4
                && !(debug_s
                    && tls.is_some_and(|(lo, hi)| rva >= lo && rva < hi)
                    && in_thread_record(at))
            {
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                let v = old.wrapping_add(self.section_offset(rva).1);
                field[..4].copy_from_slice(&v.to_le_bytes());
            } else {
                // (At 0 of the field's copy, its place the same: `rva` is
                // the field's offset in the section, where `relocated`
                // gives 0 and `at`.)
                let _ = self.relocate(&mut field[..w], 0, rel.kind.get(), target, crate::n32(at));
            }
            for k in 0..w {
                if field[k] != before[k] {
                    end = at + k + 1;
                    put(patches, crate::n32(at + k), field[k]);
                }
            }
        }
    }

    /// The byte ranges of a `.debug$S` section's thread-local records
    /// (S_LTHREAD32, S_GTHREAD32) in its symbol subsections.
    pub(crate) fn thread_records(data: &[u8]) -> Vec<std::ops::Range<usize>> {
        let mut out = Vec::new();
        let u32_at = |o: usize| {
            data.get(o..o + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        };
        // (A signature, then subsections: kind, length, contents, each on 4.)
        let mut at = 4;
        while let (Some(kind), Some(len)) = (u32_at(at), u32_at(at + 4)) {
            let (start, end) = (at + 8, (at + 8).saturating_add(len).min(data.len()));
            if kind == 0xF1 {
                let mut r = start;
                while r + 4 <= end {
                    let size = usize::from(u16::from_le_bytes([data[r], data[r + 1]]));
                    let rec = u16::from_le_bytes([data[r + 2], data[r + 3]]);
                    if matches!(rec, 0x1112 | 0x1113) {
                        out.push(r..(r + 2 + size).min(end));
                    }
                    r += 2 + size;
                }
            }
            at = (end + 3) & !3;
        }
        out
    }

    /// The section (1-based) and offset of `rva`.
    pub fn section_offset(&self, rva: u32) -> (u16, u32) {
        match self.section_number(rva) {
            0 => (0, rva),
            n => (n, rva - self.l.sections[usize::from(n) - 1].rva),
        }
    }

    /// The VC feature counts (`IMAGE_DEBUG_TYPE_VC_FEATURE`), as link.exe
    /// counts them: of the objects the C or C++ compiler made (by
    /// `@comp.id`'s product: VS2015's and later's, `0x104` to `0x109`),
    /// those from before Visual C++ 11, all of them, and those compiled with
    /// `/GS`, `/sdl`, and `/guard:cf` (`@feat.00`'s bits).
    fn vc_features(&self) -> [u32; 5] {
        let mut v = [0u32; 5];
        for f in &self.r.files {
            let FileKind::Object { object, .. } = &f.kind else {
                continue;
            };
            // (The code generated for /GL objects counts once for each, as
            // link.exe counts it.)
            let times = if f.name == crate::resolve::LTCG_FILE {
                crate::n32(self.r.ltcg_objects.len()).max(1)
            } else {
                1
            };
            for (total, n) in v
                .iter_mut()
                .zip(vc_feature_counts(object.comp_id, object.feat_00))
            {
                *total += n * times;
            }
        }
        v
    }
    /// Where global `g` is, relative to the image base (`None` if
    /// nowhere or absolute).
    pub fn rva_of(&self, g: u32) -> Option<u32> {
        match self.global(g) {
            Target::Rva(r) => Some(r),
            _ => None,
        }
    }

    /// Whether `chunk`, in a code section, is code: an object's, by its
    /// section, or the linker's (thunks and stubs), not data merged there.
    fn is_code(&self, chunk: &Chunk) -> bool {
        match chunk.kind {
            ChunkKind::Input(f, s) => match &self.r.files[f as usize].kind {
                FileKind::Object { object, .. } => {
                    object.sections[s as usize].characteristics & scn::CNT_CODE != 0
                }
                FileKind::Import { .. } => false,
            },
            ChunkKind::Thunk(_)
            | ChunkKind::Stubs
            | ChunkKind::TailMerge(_)
            | ChunkKind::DelayThunk(_) => true,
            _ => false,
        }
    }

    /// Writes the whole image.
    pub fn write(&self, entry: Option<u32>) -> (Vec<u8>, Vec<Diagnostic>) {
        let mut out = vec![0u8; self.l.file_size as usize];
        self.headers(&mut out, entry);

        // Each chunk's bytes, split off in file order.
        let mut parts: Vec<(u32, &mut [u8])> = Vec::new();
        let mut rest: &mut [u8] = &mut out[self.l.headers_size as usize..];
        let mut at = self.l.headers_size;
        for sec in &self.l.sections {
            if sec.raw_size == 0 {
                continue;
            }
            // (A gap before it, in a relink's file: what was there before.)
            let gap = sec.file_offset.saturating_sub(at) as usize;
            rest = std::mem::take(&mut rest).split_at_mut(gap).1;
            at += crate::n32(gap);
            debug_assert_eq!(sec.file_offset, at);
            let (mine, tail) = rest.split_at_mut(sec.raw_size as usize);
            rest = tail;
            at += sec.raw_size;
            let mut mine = mine;
            let mut offset = 0u32;
            // Padding after code in a code section, up to the next chunk
            // with contents, is int3 (0xCC), as link.exe's: part of the
            // code's piece here. After data merged there, after the last
            // such chunk (before an empty group's place at the end), and in
            // ARM64's, zeros. (Up to an empty section an object has, int3
            // too: x86 LIBCMT's llshl.obj's, after a DLL's code.)
            let padded = sec.characteristics & scn::CNT_CODE != 0 && !self.arm64();
            // (The last chunk with contents, its piece split off once what
            // follows it is known: `offset` is where it starts until then.)
            let mut last: Option<(u32, usize)> = None;
            for &c in &sec.chunks {
                let chunk = &self.l.chunks[c as usize];
                if chunk.size == 0 && !matches!(chunk.kind, ChunkKind::Input(..)) {
                    continue;
                }
                let start = chunk.rva - sec.rva;
                if let Some((last, size)) = last.take() {
                    let size = if padded && !chunk.uninitialized {
                        (start - offset) as usize
                    } else {
                        size
                    };
                    let (part, tail) = std::mem::take(&mut mine).split_at_mut(size);
                    parts.push((last, part));
                    mine = tail;
                    offset += crate::n32(size);
                }
                if chunk.uninitialized {
                    // (Uninitialized data among initialized: zeros in the
                    // file, and the padding before it.)
                    let end = (start + chunk.size - offset) as usize;
                    if end > mine.len() {
                        continue;
                    }
                    let (_, tail) = std::mem::take(&mut mine).split_at_mut(end);
                    mine = tail;
                    offset = start + chunk.size;
                    continue;
                }
                let (gap, tail) = std::mem::take(&mut mine).split_at_mut((start - offset) as usize);
                // (Before the first: `/FUNCTIONPADMIN`'s.)
                if padded && offset == 0 {
                    gap.fill(0xCC);
                }
                mine = tail;
                offset = start;
                last = Some((c, chunk.size as usize));
            }
            if let Some((last, size)) = last {
                parts.push((last, mine.split_at_mut(size).0));
            }
        }
        let problems = std::sync::Mutex::new(Vec::new());
        turbonop_par::for_each_chunk_mut(&mut parts, 64, |part| {
            let mut mine = Vec::new();
            for (c, bytes) in part.iter_mut() {
                let chunk = &self.l.chunks[*c as usize];
                let (bytes, padding) = bytes.split_at_mut(chunk.size as usize);
                if !padding.is_empty() && self.is_code(chunk) {
                    padding.fill(0xCC);
                }
                mine.extend(self.chunk(*c, bytes));
            }
            if !mine.is_empty() {
                problems
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(mine);
            }
        });
        let mut problems = problems
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        // (The objects' the last object first, as link.exe says them, each
        // one's in its sections' order; stable: a section's are in order.)
        problems.sort_by(|a, b| {
            let message = |p: &Problem| p.place.is_none().then(|| p.error.message.clone());
            (a.place, message(a)).cmp(&(b.place, message(b)))
        });
        let problems = problems.into_iter().map(|p| p.error).collect();
        drop(parts);
        // ARM64's range-extension thunks, in their rooms.
        for (at, words) in self.range_thunk_words() {
            let o = self.file_offset(at) as usize;
            for (k, w) in words.iter().enumerate() {
                out[o + 4 * k..o + 4 * k + 4].copy_from_slice(&w.to_le_bytes());
            }
        }

        // `.pdata`, sorted by function (the loader searches it).
        if let Some((i, rva, size)) = self.l.function_table() {
            let p = &self.l.sections[i];
            let start = (p.file_offset + rva - p.rva) as usize;
            let entry = self.function_entry() as usize;
            sort_function_table(&mut out[start..start + size as usize], entry);
        }
        // The TLS directory's Characteristics: the TLS data's alignment (its
        // .tls groups' largest), as link.exe fills it in.
        if let Some(g) = defined(self.r, b"_tls_used")
            && let Some(rva) = self.rva_of(g)
        {
            let align = self
                .l
                .chunks
                .iter()
                .filter(|c| self.tls.is_some_and(|(lo, hi)| c.rva >= lo && c.rva < hi))
                .map(|c| c.align)
                .max()
                .unwrap_or(1);
            let is64 = self.r.config.machine.is_none_or(Machine::is_64);
            let field = self.file_offset(rva) as usize + if is64 { 0x24 } else { 0x14 };
            let bits = (align.trailing_zeros() + 1) << 20;
            if let Some(f) = out.get_mut(field..field + 4) {
                let old = u32::from_le_bytes([f[0], f[1], f[2], f[3]]);
                f.copy_from_slice(&((old & !0x00F0_0000) | bits).to_le_bytes());
            }
        }
        // `/DEPENDENTLOADFLAG`: the load configuration's
        // DependentLoadFlags, whatever its Size (its data has them:
        // `load_config`).
        if let Some(flags) = self.r.config.dependent_load_flag
            && let Some(g) = defined(self.r, b"_load_config_used")
            && let Some(rva) = self.rva_of(g)
        {
            let is64 = self.r.config.machine.is_none_or(Machine::is_64);
            let offset = if is64 { 0x4E } else { 0x36 };
            let start = self.file_offset(rva) as usize;
            if let Some(f) = out.get_mut(start + offset..start + offset + 2) {
                f.copy_from_slice(&flags.to_le_bytes());
            }
        }
        // /Brepro, as link.exe's IMAGE::Normalize does it: the SHA-256 of
        // the image with its time stamps (the file header's, each debug
        // directory entry's, the export directory's) and the PDB's GUID and
        // age set to all ones, and the repro entry's length and hash to
        // zeros; then the hash in the repro entry, its last 4 bytes as every
        // time stamp, its first 16 as the PDB's GUID (the age as it was).
        if let Some(c) = self.own_chunk(ChunkKind::Repro) {
            use sha2::Digest;
            let pe = self.l.rich.2 as usize;
            let repro = self.file_offset(c.rva) as usize;
            let mut stamps = vec![pe + 8];
            if let Some(d) = self.own_chunk(ChunkKind::DebugDirectory) {
                let at = self.file_offset(d.rva) as usize;
                for i in 0..crate::layout::debug_entries(&self.r.config).len() {
                    stamps.push(at + i * 28 + 4);
                }
            }
            if let Some(e) = self.own_chunk(ChunkKind::Exports) {
                stamps.push(self.file_offset(e.rva) as usize + 4);
            }
            let guid = self
                .own_chunk(ChunkKind::CodeView)
                .map(|cv| self.file_offset(cv.rva) as usize + 4);
            let mut normal = out.clone();
            for &at in &stamps {
                normal[at..at + 4].fill(0xFF);
            }
            if let Some(at) = guid {
                // The GUID and the age after it.
                normal[at..at + 20].fill(0xFF);
            }
            normal[repro..repro + 36].fill(0);
            let hash: [u8; 32] = sha2::Sha256::digest(&normal).into();
            drop(normal);
            out[repro + 4..repro + 36].copy_from_slice(&hash);
            let ts = [hash[28], hash[29], hash[30], hash[31]];
            for &at in &stamps {
                out[at..at + 4].copy_from_slice(&ts);
            }
            if let Some(at) = guid {
                out[at..at + 16].copy_from_slice(&hash[..16]);
            }
        }
        (out, problems)
    }

    /// Chunk `i`'s size with the padding after it: up to what follows it in
    /// its section (its own if nothing does).
    fn size_with_padding(&self, i: usize) -> u32 {
        let chunk = &self.l.chunks[i];
        let rva = |&c: &u32| self.l.chunks[c as usize].rva;
        let section = self.l.sections.iter().rfind(|s| s.rva <= chunk.rva);
        let next = section.and_then(|s| {
            let after = s.chunks.partition_point(|c| rva(c) <= chunk.rva);
            s.chunks.get(after)
        });
        next.map_or(chunk.size, |n| rva(n) - chunk.rva)
    }

    fn headers(&self, out: &mut [u8], entry: Option<u32>) {
        let c: &Config = &self.r.config;
        let machine = c.machine.unwrap_or(Machine::X64);
        let is64 = machine.is_64();
        // The DOS header and its stub, the Rich header, the PE header.
        let dos = stub(c);
        out[..dos.len()].copy_from_slice(&dos);
        // The Rich header, if there is one, then the PE header.
        let (entries, key, pe) = &self.l.rich;
        if !entries.is_empty() {
            crate::rich::write(&mut out[dos.len()..], entries, *key);
        }
        out[0x3C..0x40].copy_from_slice(&pe.to_le_bytes());
        let mut w = Writer {
            out,
            at: *pe as usize,
        };
        w.bytes(b"PE\0\0");

        // The file header.
        let sections = &self.l.sections;
        w.u16(machine.coff().0);
        w.u16(u16::try_from(sections.len()).unwrap_or(u16::MAX));
        w.u32(self.stamp);
        w.u32(0);
        w.u32(0);
        w.u16(if is64 { 240 } else { 224 });
        let mut chars = 0x0002; // executable
        if c.fixed() {
            chars |= 0x0001; // relocations stripped
        }
        if c.large_address_aware.unwrap_or(is64) {
            chars |= 0x0020;
        }
        if !is64 {
            chars |= 0x0100; // 32-bit machine
        }
        if c.dll {
            chars |= 0x2000;
        }
        if c.driver.is_some_and(|d| d.up_only) {
            chars |= 0x4000; // uniprocessor only
        }
        if c.swap_run_cd {
            chars |= 0x0400;
        }
        if c.swap_run_net {
            chars |= 0x0800;
        }
        w.u16(chars);

        // The optional header.
        let sum = |pred: &dyn Fn(u32) -> bool| -> u32 {
            sections
                .iter()
                .filter(|s| pred(s.characteristics))
                .map(|s| s.raw_size.max(align_up(s.virtual_size, self.l.file_align)))
                .sum()
        };
        let code = sum(&|ch| ch & scn::CNT_CODE != 0);
        let data = sum(&|ch| ch & scn::CNT_INITIALIZED_DATA != 0);
        let bss = sum(&|ch| ch & scn::CNT_UNINITIALIZED_DATA != 0);
        // (The first section's, whatever it holds, as link.exe's.)
        let base_of_code = sections.first().map_or(0x1000, |s| s.rva);
        w.u16(if is64 { 0x20B } else { 0x10B });
        w.bytes(&[14, 52]); // linker version (link.exe 14.52's, whose output this is)
        w.u32(code);
        w.u32(data);
        w.u32(bss);
        w.u32(entry.and_then(|g| self.rva_of(g)).unwrap_or(0));
        w.u32(base_of_code);
        if is64 {
            w.u64(self.base);
        } else {
            let base_of_data = sections
                .iter()
                .find(|s| s.characteristics & scn::CNT_CODE == 0)
                .map_or(0x1000, |s| s.rva); // (link.exe's, with no code)
            w.u32(base_of_data);
            w.u32(field32(self.base));
        }
        w.u32(self.l.section_align);
        w.u32(self.l.file_align);
        // (Windows 8's, 6.2, the first for ARM64; else Vista's, 6.0.)
        let least = if machine.is_arm64() || c.app_container {
            crate::config::WINDOWS_8
        } else {
            (6, 0)
        };
        // (Resolution infers it without /SUBSYSTEM, as link.exe does.)
        let subsystem = c.subsystem.unwrap_or(if c.dll {
            Subsystem::Windows
        } else {
            Subsystem::Console
        });
        // The OS and subsystem versions, as link.exe 14.52 sets them: a WDM
        // driver's Windows 98's, 1.10, unless given; a console, GUI or
        // native image's OS version the subsystem's unless given, both
        // `least` if neither is; the others' OS version 0.0 unless given,
        // their subsystem's 1.0 (POSIX's 19.90).
        let wdm = c.driver.is_some_and(|d| d.wdm);
        let windows = matches!(
            subsystem,
            Subsystem::Console | Subsystem::Windows | Subsystem::Native
        );
        let (os_least, least) = if wdm {
            let least = if is64 { (1, 10) } else { (1, 0) };
            (least, least)
        } else if windows {
            (least, least)
        } else if subsystem == Subsystem::Posix {
            ((0, 0), (19, 90))
        } else {
            ((0, 0), (1, 0))
        };
        let (os_major, os_minor) = if windows || wdm {
            c.os_version.or(c.subsystem_version).unwrap_or(os_least)
        } else {
            c.os_version.unwrap_or(os_least)
        };
        w.u16(os_major);
        w.u16(os_minor);
        w.u16(c.version.0);
        w.u16(c.version.1);
        let (sub_major, sub_minor) = c.subsystem_version.unwrap_or(least);
        w.u16(sub_major);
        w.u16(sub_minor);
        w.u32(0); // Win32VersionValue
        w.u32(self.l.image_size);
        w.u32(self.l.headers_size);
        let checksum_at = w.at;
        w.u32(0); // checksum, below
        w.u16(subsystem.number());
        let mut dll = 0u16;
        if c.dynamic_base() {
            dll |= 0x0040;
        }
        if c.high_entropy_va() {
            dll |= 0x0020;
        }
        if c.integrity_check {
            dll |= 0x0080;
        }
        if c.nx_compat() {
            dll |= 0x0100;
        }
        if !c.allow_isolation {
            dll |= 0x0200;
        }
        if !c.allow_bind {
            dll |= 0x0800;
        }
        if c.app_container {
            dll |= 0x1000;
        }
        // (A SafeSEH image with no handlers: no SEH, as link.exe marks it.)
        if self.l.safe_seh.as_ref().is_some_and(Vec::is_empty) {
            dll |= 0x0400;
        }
        if c.guarded() {
            dll |= 0x4000;
        }
        if c.driver.is_some_and(|d| d.wdm) {
            dll |= 0x2000;
        }
        if c.ts_aware() {
            dll |= 0x8000;
        }
        w.u16(dll);
        // (Without a commit, 0x1000 committed, and at least that reserved:
        // `/STACK:0` reserves 0x1000, as link.exe's.)
        let commit = |s: (u64, Option<u64>)| s.1.unwrap_or(0x1000);
        let reserve = |s: (u64, Option<u64>)| {
            if s.1.is_none() { s.0.max(0x1000) } else { s.0 }
        };
        if is64 {
            w.u64(reserve(c.stack));
            w.u64(commit(c.stack));
            w.u64(reserve(c.heap));
            w.u64(commit(c.heap));
        } else {
            w.u32(field32(reserve(c.stack)));
            w.u32(field32(commit(c.stack)));
            w.u32(field32(reserve(c.heap)));
            w.u32(field32(commit(c.heap)));
        }
        w.u32(0); // loader flags
        w.u32(16);
        let mut dirs = [(0u32, 0u32); 16];
        if let Some(i) = self
            .l
            .chunks
            .iter()
            .position(|c| c.kind == ChunkKind::Exports)
        {
            // Its size up to what follows it in its section, as link.exe
            // gives it; its own if nothing does.
            let e = &self.l.chunks[i];
            dirs[0] = (e.rva, self.size_with_padding(i));
        }
        if let Some(d) = self.own_chunk(ChunkKind::DebugDirectory) {
            dirs[6] = (d.rva, d.size);
        }
        if !self.l.dlls.is_empty() {
            let dir = self.own_chunk(ChunkKind::ImportDirectory);
            if let Some(d) = dir {
                // The DLLs' entries and the null one after them.
                dirs[1] = (d.rva, d.size + 20);
            }
            // (Its size too up to what follows it.)
            let rva = |&c: &u32| self.l.chunks[c as usize].rva;
            if let (Some(first), Some(last)) = (
                self.iat.iter().map(rva).min(),
                self.iat.iter().max_by_key(|&c| rva(c)),
            ) {
                dirs[12] = (
                    first,
                    rva(last) + self.size_with_padding(*last as usize) - first,
                );
            }
        }
        // The delay-load directory: the descriptors and the null one.
        if let Some(rva) = self.delay_rva(ChunkKind::DelayDirectory) {
            dirs[13] = (rva, 32 * (crate::n32(self.l.delay_dlls.len()) + 1));
        }
        if let (Some(r), Some(res)) = (self.own_chunk(ChunkKind::Resources), &self.l.resources) {
            dirs[2] = (r.rva, res.size);
        } else if let Some(r) = sections.iter().find(|s| s.name == b".rsrc") {
            // Resources from objects (cvtres's `.rsrc`$01` and ``).
            dirs[2] = (r.rva, r.virtual_size);
        }
        if let Some((_, rva, size)) = self.l.function_table() {
            dirs[3] = (rva, size);
        }
        if let Some(r) = sections.iter().find(|s| s.name == b".reloc") {
            dirs[5] = (r.rva, r.virtual_size);
        }
        if let Some(g) = defined(self.r, b"_tls_used")
            && let Some(rva) = self.rva_of(g)
        {
            dirs[9] = (rva, if is64 { 0x28 } else { 0x18 });
        }
        if let Some(g) = defined(self.r, b"_load_config_used")
            && let Some(rva) = self.rva_of(g)
        {
            // (x86's, for loaders that know only that much of it, those
            // before Windows 8: 0x40, whatever its own size says, as
            // link.exe gives it.)
            let before_8 = (sub_major, sub_minor) < crate::config::WINDOWS_8;
            let size = if machine.is_x86() && before_8 {
                0x40
            } else {
                self.read_u32(rva)
                    .unwrap_or(if is64 { 0x140 } else { 0xC0 })
            };
            dirs[10] = (rva, size);
        }
        for (rva, size) in dirs {
            w.u32(rva);
            w.u32(size);
        }

        // The section headers.
        for (i, s) in sections.iter().enumerate() {
            let mut name = [0u8; 8];
            let n = s.name.len().min(8);
            name[..n].copy_from_slice(&s.name[..n]);
            w.bytes(&name);
            w.u32(self.l.header_virtual_size(i));
            w.u32(s.rva);
            w.u32(s.raw_size);
            w.u32(s.file_offset);
            w.u32(0);
            w.u32(0);
            w.u16(0);
            w.u16(0);
            w.u32(s.characteristics);
        }
        let _ = (checksum_at, c.release, c.debug == Debug::None);
    }

    /// The `u32` at `rva` in the contents of the input sections (for
    /// `_load_config_used`'s `Size`).
    fn read_u32(&self, rva: u32) -> Option<u32> {
        for (f, chunks) in self.l.section_chunks.iter().enumerate() {
            for (s, &c) in chunks.iter().enumerate() {
                if c == u32::MAX {
                    continue;
                }
                let chunk = &self.l.chunks[c as usize];
                if rva >= chunk.rva && rva + 4 <= chunk.rva + chunk.size {
                    let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                        return None;
                    };
                    let o = (rva - chunk.rva) as usize;
                    let d = object.sections[s].data(object).get(o..o + 4)?;
                    return Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]]));
                }
            }
        }
        None
    }
}

/// Where the image's CheckSum is (its optional header's, at 64).
pub fn checksum_offset(image: &[u8]) -> usize {
    let pe = u32::from_le_bytes([image[0x3C], image[0x3D], image[0x3E], image[0x3F]]);
    pe as usize + 24 + 64
}

/// The image's checksum, as `CheckSumMappedFile` computes it: the
/// one's-complement sum of its 16-bit words (the CheckSum field as zero;
/// an odd last byte as a word), folded to 16 bits, plus its length. Summed
/// a megabyte a thread.
pub fn checksum(image: &[u8]) -> u32 {
    checksum_folded(checksum_sum(image), image.len())
}

/// [`checksum`]'s sum of the image's words, not yet folded (the CheckSum
/// field's taken out): so a word changed later is taken out and its new
/// value added ([`checksum_words`]), the image not summed again.
pub fn checksum_sum(image: &[u8]) -> u64 {
    const BLOCK: usize = 1 << 20;
    let field = checksum_offset(image);
    let sums = turbonop_par::map_range(image.len().div_ceil(BLOCK), 1, |i| {
        let start = i * BLOCK;
        let part = &image[start..(start + BLOCK).min(image.len())];
        let (words, rest) = part.as_chunks::<2>();
        let sum: u64 = words
            .iter()
            .map(|&w| u64::from(u16::from_le_bytes(w)))
            .sum();
        sum + rest.first().map_or(0, |&b| u64::from(b))
    });
    let sum: u64 = sums.iter().sum();
    // (The field's own words, taken out.)
    sum - checksum_words(&image[field..field + 4])
}

/// The sum of `bytes`' 16-bit words (an odd last byte as a word), at an
/// even offset in the image.
pub fn checksum_words(bytes: &[u8]) -> u64 {
    let (words, rest) = bytes.as_chunks::<2>();
    words
        .iter()
        .map(|&w| u64::from(u16::from_le_bytes(w)))
        .sum::<u64>()
        + rest.first().map_or(0, |&b| u64::from(b))
}

/// [`checksum_sum`]'s sum folded to 16 bits, plus the image's length.
pub fn checksum_folded(mut sum: u64, len: usize) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[allow(clippy::cast_possible_truncation)]
    let sum = sum as u32;
    sum.wrapping_add(crate::n32(len))
}

/// The image's DOS header and stub: `/STUB`'s, or link.exe's own
/// ([`dos_header`]).
pub fn stub(c: &Config) -> std::borrow::Cow<'_, [u8]> {
    match &c.stub_image {
        Some(b) => std::borrow::Cow::Borrowed(b),
        None => std::borrow::Cow::Owned(dos_header().to_vec()),
    }
}

/// The DOS header and stub link.exe writes ("This program cannot be run
/// in DOS mode."), with e_lfanew zero (it is set once the Rich header's
/// size is known; the Rich header's checksum covers these bytes so).
pub fn dos_header() -> [u8; 0x80] {
    let mut d = [0u8; 0x80];
    let head: [u16; 14] = [0x5A4D, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40, 0];
    for (i, v) in head.iter().enumerate() {
        d[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    const STUB: [u8; 64] = [
        0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x54,
        0x68, 0x69, 0x73, 0x20, 0x70, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x20, 0x63, 0x61, 0x6E,
        0x6E, 0x6F, 0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6E, 0x20, 0x69, 0x6E, 0x20, 0x44,
        0x4F, 0x53, 0x20, 0x6D, 0x6F, 0x64, 0x65, 0x2E, 0x0D, 0x0D, 0x0A, 0x24, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    d[0x40..].copy_from_slice(&STUB);
    d
}

/// The image's base: `/BASE`, or the default (0x140000000 for a 64-bit
/// EXE, 0x180000000 for a 64-bit DLL; 0x400000 and 0x10000000 for 32-bit;
/// an x64 EXE not large address aware 0x400000, as link.exe's).
pub fn image_base(c: &Config) -> u64 {
    if let Some(b) = c.base {
        return b;
    }
    let is64 = c.machine.is_none_or(Machine::is_64);
    let x64 = c.machine.is_none_or(|m| m == Machine::X64);
    match (is64, c.dll) {
        (true, false) if x64 && c.large_address_aware == Some(false) => 0x40_0000,
        (true, false) => 0x1_4000_0000,
        (true, true) => 0x1_8000_0000,
        (false, false) => 0x40_0000,
        (false, true) => 0x1000_0000,
    }
}

/// The image's time stamp: now, or 0 for `/Brepro`.
pub fn timestamp(c: &Config) -> u32 {
    if c.repro {
        return 0;
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u32::try_from(d.as_secs()).unwrap_or(u32::MAX))
}

/// A PE32 header's 32-bit field for a value given as 64 bits (a base,
/// stack, or heap size, which a 32-bit image can't exceed; the largest if
/// asked for more).
fn field32(v: u64) -> u32 {
    u32::try_from(v).unwrap_or(u32::MAX)
}

struct Writer<'a> {
    out: &'a mut [u8],
    at: usize,
}

impl Writer<'_> {
    fn bytes(&mut self, b: &[u8]) {
        self.out[self.at..self.at + b.len()].copy_from_slice(b);
        self.at += b.len();
    }
    fn u16(&mut self, v: u16) {
        self.bytes(&v.to_le_bytes());
    }
    fn u32(&mut self, v: u32) {
        self.bytes(&v.to_le_bytes());
    }
    fn u64(&mut self, v: u64) {
        self.bytes(&v.to_le_bytes());
    }
}

/// The `.reloc` section's contents for `sites` (sorted): a block per page.
pub fn base_relocation_blocks(sites: &[(u32, u16)]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < sites.len() {
        let page = sites[i].0 & !0xFFF;
        let start = out.len();
        out.extend_from_slice(&page.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        let mut n = 0;
        while i < sites.len() && sites[i].0 & !0xFFF == page {
            let (rva, ty) = sites[i];
            out.extend_from_slice(&((ty << 12) | (rva & 0xFFF) as u16).to_le_bytes());
            n += 1;
            i += 1;
        }
        if n % 2 == 1 {
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        let size = crate::n32(out.len() - start);
        out[start + 4..start + 8].copy_from_slice(&size.to_le_bytes());
    }
    out
}

/// Each name's first definition, for messages.
pub type Names = Map<&'static [u8], u32>;

/// What one object adds to the VC feature counts (pre-VC++ 11, C/C++,
/// `/GS`, `/sdl`, `guardN`), by its `@comp.id` and `@feat.00`.
///
/// With an `@comp.id`, by its product: VS2015's and later's (`0x104` to
/// `0x109`) count as C/C++, with `@feat.00`'s `/GS` (0x100), `/sdl`
/// (0x200), and `/guard:cf` (0x800) bits. Without one (turbonop-lib's
/// precompiled-types member: `@feat.00` and its PCH symbol alone),
/// link.exe 14.52 goes by `@feat.00`, as measured on such an object with
/// each value: none, nothing; without 0x10 (0, 0x80, 0x100, 0x180, 0x200,
/// 0x280, 0x880, 0x10000, 0x80000000, 0x80000100), pre-VC++ 11; with 0x10
/// but not 0x80 (0x10, 0x110), nothing; with both (0x90, 0x190,
/// 0x80010190, a cl object's), C/C++ and its bits.
pub(crate) fn vc_feature_counts(comp_id: Option<u32>, feat_00: Option<u32>) -> [u32; 5] {
    let c_cpp = |feat: u32| {
        [
            0,
            1,
            u32::from(feat & 0x100 != 0),
            u32::from(feat & 0x200 != 0),
            u32::from(feat & 0x800 != 0),
        ]
    };
    match (comp_id, feat_00) {
        (Some(c), feat) if (0x104..=0x109).contains(&(c >> 16)) => c_cpp(feat.unwrap_or(0)),
        (Some(_), _) | (None, None) => [0; 5],
        (None, Some(feat)) if feat & 0x10 == 0 => [1, 0, 0, 0, 0],
        (None, Some(feat)) if feat & 0x80 == 0 => [0; 5],
        (None, Some(feat)) => c_cpp(feat),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `.debug$S` section: the signature, then a symbols subsection of
    /// `records` (kind, payload), each record's length its kind and payload.
    fn debug_s(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut symbols = Vec::new();
        for (kind, payload) in records {
            let len = u16::try_from(2 + payload.len()).unwrap();
            symbols.extend_from_slice(&len.to_le_bytes());
            symbols.extend_from_slice(&kind.to_le_bytes());
            symbols.extend_from_slice(payload);
        }
        let mut out = 4u32.to_le_bytes().to_vec();
        out.extend_from_slice(&0xF1u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(symbols.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&symbols);
        out
    }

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

    #[test]
    fn only_thread_locals_records_take_tls_template_offsets() {
        // S_GDATA32 _tls_start (type, offset, section, name), then
        // S_LTHREAD32 tl_a, then S_GDATA32 again: only the middle record
        // is a thread-local's (its SECREL from the TLS template's start).
        let data: &[u8] = &[0x70, 0, 0, 0, 0, 0, 0, 0, 2, 0, b'x', 0];
        let s = debug_s(&[(0x110D, data), (0x1113, data), (0x110D, data)]);
        let ranges = Image::thread_records(&s);
        let record = 2 + 2 + data.len();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], 12 + record..12 + 2 * record);
        // A field of the S_LTHREAD32 is in it; the S_GDATA32s' aren't.
        assert!(ranges[0].contains(&(12 + record + 8)));
        assert!(!ranges[0].contains(&(12 + 8)));
        assert!(!ranges[0].contains(&(12 + 2 * record + 8)));
        // In another kind of subsection (lines, 0xF2), none.
        let mut lines = s.clone();
        lines[4] = 0xF2;
        assert!(Image::thread_records(&lines).is_empty());
    }

    /// link.exe 14.52's counts for one object besides a cl object, as its
    /// images' VC_FEATURE entries gave them.
    #[test]
    fn vc_feature_counts_as_link_exe_counts_them() {
        // cl's (@comp.id 0x010490A5), /GS and not.
        assert_eq!(
            vc_feature_counts(Some(0x0104_90A5), Some(0x8001_0190)),
            [0, 1, 1, 0, 0]
        );
        assert_eq!(
            vc_feature_counts(Some(0x0104_90A5), Some(0x8001_0090)),
            [0, 1, 0, 0, 0]
        );
        // Another product's (0x103): not counted (as turbonop-link counted
        // before; not measured here).
        assert_eq!(vc_feature_counts(Some(0x0103_90A5), Some(0x10)), [0; 5]);
        // Without @comp.id.
        let measured = [
            (None, [0, 0, 0, 0, 0]),
            (Some(0x8001_0190), [0, 1, 1, 0, 0]),
            (Some(0x190), [0, 1, 1, 0, 0]),
            (Some(0x90), [0, 1, 0, 0, 0]),
            (Some(0x10), [0, 0, 0, 0, 0]),
            (Some(0x110), [0, 0, 0, 0, 0]),
            (Some(0), [1, 0, 0, 0, 0]),
            (Some(0x80), [1, 0, 0, 0, 0]),
            (Some(0x100), [1, 0, 0, 0, 0]),
            (Some(0x180), [1, 0, 0, 0, 0]),
            (Some(0x200), [1, 0, 0, 0, 0]),
            (Some(0x280), [1, 0, 0, 0, 0]),
            (Some(0x880), [1, 0, 0, 0, 0]),
            (Some(0x1_0000), [1, 0, 0, 0, 0]),
            (Some(0x8000_0000), [1, 0, 0, 0, 0]),
            (Some(0x8000_0100), [1, 0, 0, 0, 0]),
            (Some(0x8001_0000), [1, 0, 0, 0, 0]),
            (Some(0x1_0100), [1, 0, 0, 0, 0]),
        ];
        for (feat, counts) in measured {
            assert_eq!(vc_feature_counts(None, feat), counts, "{feat:x?}");
        }
    }

    /// Patches applied to copies taken in order are those applied to each
    /// copy alone (a patch across two copies, in both).
    #[test]
    fn patches_in_order_are_patches() {
        let patches = Patches(
            (0..40u32)
                .map(|k| {
                    (
                        k * 7 + 3,
                        if k % 3 == 0 { 8 } else { 4 },
                        [u8::try_from(k).unwrap() + 1; 8],
                    )
                })
                .collect(),
        );
        let section: Vec<u8> = vec![0; 300];
        let pieces = [
            (0, 5),
            (5, 13),
            (13, 14),
            (30, 70),
            (70, 71),
            (100, 260),
            (260, 300),
        ];
        for start in [0usize, 5, 30] {
            let next = std::cell::Cell::new(patches.view().first_after(start));
            for &(a, b) in pieces.iter().filter(|p| p.0 >= start) {
                let mut alone = section[a..b].to_vec();
                patches.apply(a, &mut alone);
                let mut in_order = section[a..b].to_vec();
                patches.view().apply_in_order(&next, a, &mut in_order);
                assert_eq!(alone, in_order, "{a}..{b} from {start}");
            }
        }
    }
}

/// Whether one of `ranges` (in order, apart) has `at`.
fn holds(ranges: &[std::ops::Range<usize>], at: usize) -> bool {
    let i = ranges.partition_point(|r| r.end <= at);
    ranges.get(i).is_some_and(|r| r.contains(&at))
}

/// An input section's relocations as patches ([`Image::relocation_patches`]):
/// (offset, length, the bytes), by offset, not overlapping.
#[derive(Clone, Debug, Default)]
pub struct Patches(Vec<Patch>);

/// A patch: (offset, length, the bytes).
pub type Patch = (u32, u8, [u8; 8]);

impl Patches {
    /// The patches, as a list of a section's.
    pub fn view(&self) -> PatchList<'_> {
        PatchList(&self.0)
    }

    /// See [`PatchList::apply`].
    pub fn apply(&self, from: usize, dst: &mut [u8]) {
        self.view().apply(from, dst);
    }
}

/// A section's patches ([`Patches`], or its run of a list of many
/// sections').
#[derive(Clone, Copy, Debug)]
pub struct PatchList<'a>(pub &'a [Patch]);

impl PatchList<'_> {
    /// Applies the patches to `dst`, a copy of the section's bytes from
    /// `from`.
    pub fn apply(&self, from: usize, dst: &mut [u8]) {
        self.apply_at(self.first_after(from), from, dst);
    }

    /// The first patch that ends after `from`.
    pub fn first_after(&self, from: usize) -> usize {
        self.0
            .partition_point(|&(o, n, _)| (o as usize + usize::from(n)) <= from)
    }

    /// [`Self::apply`], for copies taken in order (each one's `from` at or
    /// after the last one's): `next`, the first patch that ends after the
    /// last copy's start ([`Self::first_after`] it, at first), moves on
    /// past those that end before this one, and is kept for the next.
    pub fn apply_in_order(&self, next: &std::cell::Cell<usize>, from: usize, dst: &mut [u8]) {
        let mut first = next.get();
        while self
            .0
            .get(first)
            .is_some_and(|&(o, n, _)| (o as usize + usize::from(n)) <= from)
        {
            first += 1;
        }
        next.set(first);
        self.apply_at(first, from, dst);
    }

    /// The patches from the `first` on applied to `dst`, a copy from `from`.
    fn apply_at(&self, first: usize, from: usize, dst: &mut [u8]) {
        let end = from + dst.len();
        for &(o, n, bytes) in &self.0[first..] {
            let o = o as usize;
            if o >= end {
                break;
            }
            for (k, &b) in bytes[..usize::from(n)].iter().enumerate() {
                if let Some(d) = (o + k).checked_sub(from).and_then(|i| dst.get_mut(i)) {
                    *d = b;
                }
            }
        }
    }

    /// Whether any patch is in `range` of the section.
    pub fn any_in(&self, range: std::ops::Range<usize>) -> bool {
        let first = self
            .0
            .partition_point(|&(o, n, _)| (o as usize + usize::from(n)) <= range.start);
        self.0
            .get(first)
            .is_some_and(|&(o, _, _)| (o as usize) < range.end)
    }
}
