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
                    bytes: vec![0xCC; padding as usize],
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

    // What the PDB would say of the moved image.
    let mut moved = debug.clone();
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
    let map_rel = turbonop_raise::relocation::coff(turbonop_coff::Machine::AMD64).unwrap();
    let old_base = old_file.optional_header().image_base().get();
    let new_base = new_file.optional_header().image_base().get();
    let mut fields: Vec<(u32, u32)> = Vec::new(); // (old site, width)
    let original = debug.fixups.as_ref().unwrap();
    for (f, g) in original.iter().zip(moved.fixups.as_ref().unwrap()) {
        let m = map_rel
            .mapping(f.kind)
            .ok_or("a FIXUP type with no mapping")?;
        let width = m.addend.width();
        fields.push((f.site, width));
        let read = |file: &ImageFile<'_>, site: u32| -> Option<i64> {
            m.addend.read(file.bytes_at_rva(Rva(site), width).ok()?)
        };
        let (Some(a), Some(b)) = (read(&old_file, f.site), read(&new_file, g.site)) else {
            continue; // (Zero-fill.)
        };
        let addend = |value: i64, site: u32, target: u32, base: u64| -> i64 {
            let target = i64::from(target);
            let expected = match (m.relation, m.after) {
                (turbonop_isa::Relation::Address, Some(after)) => {
                    target - (i64::from(site) + i64::from(width) + i64::from(after))
                }
                (turbonop_isa::Relation::Address, None) => base as i64 + target,
                _ => target,
            };
            let shift = 64 - 8 * width.min(8);
            let d = value.wrapping_sub(expected);
            if shift == 0 { d } else { (d << shift) >> shift }
        };
        if matches!(
            m.relation,
            turbonop_isa::Relation::SectionRelative | turbonop_isa::Relation::SectionIndex
        ) {
            continue; // (Checked by raising again.)
        }
        if addend(a, f.site, f.target, old_base) != addend(b, g.site, g.target, new_base) {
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
        let moved_end = map(a_at + a.size.get() - 1).map(|e| e + 1);
        if map(a_at) != Some(b_at) || moved_end != Some(b_at + b.size.get()) {
            return Err(format!("data directory {i} didn't move with what it holds"));
        }
    }
    Ok(Moved {
        pieces: moved_pieces,
        references: original.len(),
        image: new,
    })
}
