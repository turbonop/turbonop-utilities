//! The move check, for images: lower a raised image with bytes inserted
//! before every code piece, so that every piece after the first moves,
//! then check the moved image reference by reference against the
//! original.
//!
//! - The moved image raises again, from a FIXUP stream, contributions,
//!   and symbols moved with their pieces: so its base relocations, its
//!   sites' values, and its PC-relative operands pass raising's own
//!   cross-checks.
//! - Every FIXUP record's field holds its moved target plus the addend
//!   the original's held.
//! - Every contribution's bytes outside its references' fields are the
//!   original's, and its grouped section's name (from the moved POGO
//!   entry) is too.
//! - The entry point and every data directory but the base relocations'
//!   moved with what they point at.
//!
//! (tests/it/rewrite.rs rewrites the PDB for the moved image: 8.6.3.)

use std::borrow::Cow;

use turbonop_core::Rva;
use turbonop_isa::SectionId;
use turbonop_pe_image::ImageFile;
use turbonop_raise::pe::{self, Debug, PieceFormat};
use turbonop_raise::{Contents, Definition, Module, Section, SectionFormat, SectionKind};

/// What a move check moved.
pub struct Moved {
    /// The pieces that moved.
    pub pieces: usize,
    /// The FIXUP records checked.
    pub references: usize,
    /// The moved image.
    pub image: Vec<u8>,
}

/// `module` with `padding` bytes of its code's fill inserted before each
/// code piece (as pieces of their own).
pub fn spread<'data>(module: &Module<'data>, padding: u32) -> Module<'data> {
    let mut out = module.clone();
    // (Code's fill, and a padding that keeps ARM64's instructions on 4
    // bytes.)
    let (fill, padding) = if module.machine() == turbonop_coff::Machine::ARM64 {
        (0, padding.next_multiple_of(4))
    } else {
        (0xCC, padding)
    };
    out.sections.clear();
    let mut index = Vec::with_capacity(module.sections.len());
    for s in &module.sections {
        if s.kind == SectionKind::Code
            && let SectionFormat::Pe(p) = &s.format
        {
            out.sections.push(Section {
                name: Cow::Borrowed(b"padding"),
                kind: SectionKind::Code,
                alignment: 1,
                flags: 0,
                contents: Contents::Data(turbonop_isa_code::Data {
                    bytes: vec![fill; padding as usize],
                    references: Vec::new(),
                    labels: Vec::new(),
                }),
                format: SectionFormat::Pe(PieceFormat {
                    output: p.output,
                    rva: 0,
                    size: 0,
                    module: None,
                    group: None,
                    sort: None,
                    kinds: Vec::new(),
                    pinned: false,
                }),
            });
        }
        index.push(u32::try_from(out.sections.len()).unwrap());
        out.sections.push(s.clone());
    }
    for symbol in &mut out.symbols {
        if let Definition::Label { section, .. } = &mut symbol.definition {
            *section = SectionId(index[section.0 as usize]);
        }
    }
    out
}

/// The move check, on `data` and its PDB's `debug`, with `padding` bytes
/// before each code piece.
pub fn check(data: &[u8], debug: &Debug<'_>, padding: u32) -> Result<Moved, String> {
    let module = pe::raise(data, debug).map_err(|e| format!("raise: {e}"))?;
    let spread = spread(&module, padding);
    let lowered = pe::lower(&spread).map_err(|e| format!("lower: {e}"))?;
    let new = lowered.image;

    // Each original piece: where it was, and where it went.
    let mut moves: Vec<(u32, u32, u32)> = Vec::new(); // (old, size, new)
    for (s, &rva) in spread.sections.iter().zip(&lowered.rvas) {
        if let SectionFormat::Pe(p) = &s.format
            && (p.size != 0 || p.module.is_some())
        {
            moves.push((p.rva, p.size, rva));
        }
    }
    moves.sort_unstable();
    let map = |old: u32| -> Option<u32> {
        if old == 0 {
            return Some(0);
        }
        let k = moves.partition_point(|m| m.0 <= old).checked_sub(1)?;
        let (from, size, to) = moves[k];
        (old - from <= size).then_some(to + (old - from))
    };
    let moved_pieces = moves.iter().filter(|m| m.0 != m.2).count();

    let old_file = ImageFile::parse(data).map_err(|e| e.to_string())?;
    let new_file = ImageFile::parse(&new).map_err(|e| format!("the moved image: {e}"))?;
    let new_sections: Vec<u32> = new_file
        .sections()
        .iter()
        .map(|s| s.virtual_address.get())
        .collect();
    let old_sections: Vec<u32> = old_file
        .sections()
        .iter()
        .map(|s| s.virtual_address.get())
        .collect();
    // An old section and offset, moved: a new section and offset.
    let at = |section: u16, offset: u32| -> Option<(u16, u32)> {
        let start = *old_sections.get(usize::from(section).checked_sub(1)?)?;
        let rva = map(start + offset)?;
        let k = new_sections.partition_point(|&s| s <= rva);
        Some((u16::try_from(k).ok()?, rva - new_sections[k - 1]))
    };

    // ARM64's range-extension thunks, which lowering makes again: the
    // records at an old thunk's instructions dropped, and a branch to one
    // taken as to where the thunk goes (as turbonop-link records it).
    let inside = |old: u32| -> bool {
        let k = moves.partition_point(|m| m.0 <= old);
        k > 0 && old - moves[k - 1].0 < moves[k - 1].1
    };
    let mut original = debug.fixups.clone().ok_or("no FIXUP stream")?;
    original.retain(|f| {
        inside(f.site) || thunk_at(&old_file, thunk_start(&old_file, f.site)).is_none()
    });
    for f in &mut original {
        if is_branch(f.kind)
            && !inside(f.target)
            && let Some(to) = thunk_at(&old_file, f.target)
        {
            f.target = to;
        }
    }
    // What the PDB would say of the moved image.
    let mut moved = debug.clone();
    moved.fixups = Some(original.clone());
    let fixups = moved.fixups.as_mut().ok_or("no FIXUP stream")?;
    for f in fixups.iter_mut() {
        f.site = map(f.site).ok_or_else(|| format!("site {:#x} in no piece", f.site))?;
        f.target = map(f.target).ok_or_else(|| format!("target {:#x} in no piece", f.target))?;
    }
    // The base relocations, which turbonop-link's PDB records as the
    // linker's contribution: the moved image's table.
    let relocations = |file: &ImageFile<'_>| {
        file.data_directory(turbonop_pe_image::directory::BASERELOC)
            .map_or((0, 0), |d| (d.virtual_address.get(), d.size.get()))
    };
    let (old_relocations, new_relocations) = (relocations(&old_file), relocations(&new_file));
    for c in &mut moved.contributions {
        if c.size == 0 {
            continue;
        }
        let start = usize::from(c.section)
            .checked_sub(1)
            .and_then(|k| old_sections.get(k));
        if old_relocations.0 != 0 && start.map(|s| s + c.offset) == Some(old_relocations.0) {
            let k = new_sections.partition_point(|&s| s <= new_relocations.0);
            c.section = u16::try_from(k).map_err(|e| e.to_string())?;
            c.offset = new_relocations.0 - new_sections[k - 1];
            c.size = new_relocations.1;
            continue;
        }
        let (section, offset) =
            at(c.section, c.offset).ok_or_else(|| format!("contribution {c:x?} in no piece"))?;
        c.section = section;
        c.offset = offset;
    }
    for s in &mut moved.symbols {
        if s.section == 0 {
            continue;
        }
        if let Some((section, offset)) = at(s.section, s.offset) {
            s.section = section;
            s.offset = offset;
        }
    }
    let again = pe::raise(&new, &moved).map_err(|e| format!("the moved image raised: {e}"))?;

    // Every FIXUP record: the same addend.
    let machine = turbonop_coff::Machine(old_file.file_header().machine.get());
    let map_rel = turbonop_raise::relocation::coff(machine).unwrap();
    let old_base = old_file.optional_header().image_base().get();
    let new_base = new_file.optional_header().image_base().get();
    let mut fields: Vec<(u32, u32)> = Vec::new(); // (old site, width)
    let original = &original;
    let old_addends = addends(&old_file, original, map_rel, old_base)?;
    let new_addends = addends(&new_file, moved.fixups.as_ref().unwrap(), map_rel, new_base)?;
    for ((f, g), (a, b)) in original
        .iter()
        .zip(moved.fixups.as_ref().unwrap())
        .zip(old_addends.iter().zip(&new_addends))
    {
        let m = map_rel
            .mapping(f.kind)
            .ok_or("a FIXUP type with no mapping")?;
        fields.push((f.site, m.addend.width()));
        if matches!(
            m.relation,
            turbonop_isa::Relation::SectionRelative | turbonop_isa::Relation::SectionIndex
        ) {
            continue; // (Checked by raising again.)
        }
        if let (Some(a), Some(b)) = (a, b)
            && a != b
        {
            return Err(format!(
                "the field at {:#x} (now {:#x}) holds another addend",
                f.site, g.site
            ));
        }
    }
    // The data pieces' references from tables (debug directory, POGO,
    // exports, resources).
    for s in &module.sections {
        if let (Contents::Data(d), SectionFormat::Pe(p)) = (&s.contents, &s.format) {
            for r in &d.references {
                let width = match r.field {
                    turbonop_isa_code::DataField::Width(w)
                    | turbonop_isa_code::DataField::Relative(w) => u32::from(w),
                    turbonop_isa_code::DataField::Instruction(_) => 4,
                };
                fields.push((p.rva + r.offset, width));
            }
        }
    }
    fields.sort_unstable();

    // Every contribution: the same bytes but its fields, the same group.
    let groups = |m: &Module<'_>| -> Vec<(Option<u16>, Option<Vec<u8>>)> {
        m.sections
            .iter()
            .filter_map(|s| match &s.format {
                SectionFormat::Pe(p) if p.module.is_some() => {
                    Some((p.module, p.group.as_ref().map(|g| g.to_vec())))
                }
                _ => None,
            })
            .collect()
    };
    let (before, after) = (groups(&module), groups(&again));
    if before != after {
        let k = before
            .iter()
            .zip(&after)
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        return Err(format!(
            "the contributions' groups differ when raised again: {} against {}, the {k}th {:?} against {:?}",
            before.len(),
            after.len(),
            before.get(k).map(|g| g
                .1
                .as_ref()
                .map(|n| String::from_utf8_lossy(n).into_owned())),
            after.get(k).map(|g| g
                .1
                .as_ref()
                .map(|n| String::from_utf8_lossy(n).into_owned())),
        ));
    }
    for s in &module.sections {
        let SectionFormat::Pe(p) = &s.format else {
            continue;
        };
        if p.module.is_none() || matches!(s.contents, Contents::Uninitialized(_)) {
            continue;
        }
        let to = map(p.rva).ok_or("a piece that didn't move")?;
        let (Ok(a), Ok(b)) = (
            old_file.bytes_at_rva(Rva(p.rva), p.size),
            new_file.bytes_at_rva(Rva(to), p.size),
        ) else {
            continue;
        };
        for (k, (x, y)) in a.iter().zip(b).enumerate() {
            let site = p.rva + u32::try_from(k).unwrap();
            if x == y {
                continue;
            }
            let f = fields.partition_point(|f| f.0 <= site);
            let in_field = f > 0 && site < fields[f - 1].0 + fields[f - 1].1;
            if !in_field {
                return Err(format!(
                    "the byte at {site:#x} (now {:#x}) changed",
                    to + u32::try_from(k).unwrap()
                ));
            }
        }
    }

    // The entry point and the directories.
    let entry = |file: &ImageFile<'_>| file.optional_header().address_of_entry_point();
    if map(entry(&old_file)) != Some(entry(&new_file)) {
        return Err("the entry point didn't move with its code".into());
    }
    for (i, (a, b)) in old_file
        .data_directories()
        .iter()
        .zip(new_file.data_directories())
        .enumerate()
    {
        let (a_at, b_at) = (a.virtual_address.get(), b.virtual_address.get());
        if i == turbonop_pe_image::directory::BASERELOC
            || i == turbonop_pe_image::directory::SECURITY
            || a_at == 0
        {
            continue;
        }
        // (Its end: its last byte in a piece, and the padding after that
        // which its size counts, such as the export directory's to 4
        // bytes.)
        let last = a_at + a.size.get() - 1;
        let moved_end = (0..16)
            .take_while(|&k| k < a.size.get())
            .find_map(|k| map(last - k).map(|e| e + k + 1));
        if map(a_at) != Some(b_at) || moved_end != Some(b_at + b.size.get()) {
            return Err(format!(
                "data directory {i} didn't move with what it holds: {a_at:#x}+{:#x} moved to {:x?}..{moved_end:x?}, but is {b_at:#x}+{:#x}",
                a.size.get(),
                map(a_at),
                b.size.get()
            ));
        }
    }
    Ok(Moved {
        pieces: moved_pieces,
        references: original.len(),
        image: new,
    })
}

/// Each FIXUP record's addend, as `file`'s bytes give it (`None` where
/// the file holds none of the field: zero-fill). A field that holds part
/// of what it points at (ARM64's `ADRP` and its 12-bit offset) gives it
/// with its pair (the low part after it, of the same target, whose base
/// register the `ADRP` sets); a low part alone, its offset in the page.
fn addends(
    file: &ImageFile<'_>,
    fixups: &[turbonop_pdb::fixup::Fixup],
    map: &turbonop_raise::relocation::RelocationMap,
    base: u64,
) -> Result<Vec<Option<i64>>, String> {
    use turbonop_isa::{Part, Relation};
    use turbonop_raise::relocation::Addend;
    let mut order: Vec<usize> = (0..fixups.len()).collect();
    order.sort_by_key(|&k| fixups[k].site);
    let mut out = vec![None; fixups.len()];
    let word = |site: u32| -> Option<u32> {
        let b = file.bytes_at_rva(Rva(site), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    };
    // The low parts first.
    for &k in &order {
        let f = &fixups[k];
        let m = map.mapping(f.kind).ok_or("a FIXUP type with no mapping")?;
        let width = m.addend.width();
        let Some(value) = file
            .bytes_at_rva(Rva(f.site), width)
            .ok()
            .and_then(|b| m.addend.read(b))
        else {
            continue;
        };
        let (target, site) = (i64::from(f.target), i64::from(f.site));
        out[k] = match (m.relation, m.part, m.addend) {
            (Relation::Address, Part::Whole, Addend::Little(w)) => {
                let expected = match m.after {
                    Some(after) => target - (site + i64::from(w) + i64::from(after)),
                    None => base.cast_signed() + target,
                };
                let shift = 64 - 8 * u32::from(w).min(8);
                let d = value.wrapping_sub(expected);
                Some(if shift == 0 { d } else { (d << shift) >> shift })
            }
            // (A branch to a thunk: to where the thunk goes.)
            (Relation::Address, Part::Whole, _) if is_branch(f.kind) => {
                let to = site + value;
                let to = u32::try_from(to)
                    .ok()
                    .and_then(|t| thunk_at(file, t))
                    .map_or(to, i64::from);
                Some(to - target)
            }
            (Relation::Address, Part::Whole, _) => Some(value - (target - site)),
            (Relation::Address, Part::PageOffset, _) => Some((value - target).rem_euclid(0x1000)),
            (Relation::Address, Part::Page, _) => None,
            (_, _, Addend::Little(w)) => {
                let shift = 64 - 8 * u32::from(w).min(8);
                let d = value.wrapping_sub(target);
                Some(if shift == 0 { d } else { (d << shift) >> shift })
            }
            _ => Some(value),
        };
    }
    // Then each page, with its pair.
    for (i, &k) in order.iter().enumerate() {
        let f = &fixups[k];
        let m = map.mapping(f.kind).ok_or("a FIXUP type with no mapping")?;
        if m.part != Part::Page {
            continue;
        }
        let (Some(w), Some(value)) = (
            word(f.site),
            file.bytes_at_rva(Rva(f.site), 4)
                .ok()
                .and_then(|b| m.addend.read(b)),
        ) else {
            continue;
        };
        let register = w & 0x1F;
        let low = order[i + 1..]
            .iter()
            .take(64)
            .find(|&&j| {
                let g = &fixups[j];
                g.target == f.target
                    && map
                        .mapping(g.kind)
                        .is_some_and(|m| m.part == Part::PageOffset)
                    && word(g.site).is_some_and(|w| (w >> 5) & 0x1F == register)
            })
            .and_then(|&j| out[j])
            .unwrap_or(0);
        let page = |x: i64| x.div_euclid(0x1000);
        let (target, site) = (i64::from(f.target), i64::from(f.site));
        let off = value - (page(target + low) - page(site));
        out[k] = Some(low + off * 0x1000);
    }
    Ok(out)
}

/// Whether a FIXUP record's type is an ARM64 branch's (`BRANCH26`,
/// `BRANCH19`, `BRANCH14`).
fn is_branch(kind: u16) -> bool {
    use turbonop_coff::relocation::arm64;
    matches!(kind, arm64::BRANCH26 | arm64::BRANCH19 | arm64::BRANCH14)
}

/// Where the ARM64 range-extension thunk at `at` (`adrp x16`; `add x16,
/// x16, #lo12`; `br x16`) goes, if one is there.
fn thunk_at(file: &ImageFile<'_>, at: u32) -> Option<u32> {
    let b = file.bytes_at_rva(Rva(at), 12).ok()?;
    let w = |k: usize| u32::from_le_bytes(b[k..k + 4].try_into().unwrap());
    let (adrp, add, br) = (w(0), w(4), w(8));
    if adrp & 0x9F00_001F != 0x9000_0010 || add & 0xFFC0_03FF != 0x9100_0210 || br != 0xD61F_0200 {
        return None;
    }
    let immlo = (adrp >> 29) & 3;
    let immhi = (adrp >> 5) & 0x7_FFFF;
    let pages = (i64::from((immhi << 2) | immlo) << 43) >> 43;
    let page = (i64::from(at) & !0xFFF) + pages * 0x1000;
    u32::try_from(page + i64::from((add >> 10) & 0xFFF)).ok()
}

/// The start of the thunk whose instruction is at `site`: its `adrp`, the
/// word before (`add`), or two before (`br`).
fn thunk_start(file: &ImageFile<'_>, site: u32) -> u32 {
    (0..3)
        .map(|k| site.wrapping_sub(4 * k))
        .find(|&at| thunk_at(file, at).is_some())
        .unwrap_or(site)
}
