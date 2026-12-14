//! A patch's section contributions: the last PDB's, the changed objects' as
//! they are now.

use super::LastPdb;
use super::modules::FreshModules;
use crate::address::Rva;
use crate::patch::Declined;
use crate::patch::patcher::Patcher;
use turbonop_hash::Set;
use turbonop_pdb_write::dbi::Contrib;

/// What a section of a module gives the image.
#[derive(Clone, Copy)]
pub(super) struct Contributed {
    pub rva: Rva,
    pub size: u32,
    pub characteristics: u32,
    pub module: u16,
    /// Its contents' checksum (see [`crate::pdb::modules::data_crcs`]; an
    /// incremental link folds nothing).
    pub data_crc: u32,
}

/// The section of `rva`, counted from 1, and its offset there: a grown
/// section's tail is its own.
pub(super) fn section_and_offset(patcher: &Patcher<'_>, rva: Rva) -> Option<(u16, u32)> {
    let sections = &patcher.last.sections;
    let i = sections.iter().position(|s| {
        let grown = patcher.grown.iter().find(|g| g.0 == s.rva);
        let size = grown.map_or(s.virtual_size, |g| g.1);
        rva >= s.rva && rva < s.rva + size.max(1)
    })?;
    Some((crate::n16(i + 1), rva - sections[i].rva))
}

/// Where `contrib` is.
fn rva_of(patcher: &Patcher<'_>, contrib: &Contrib) -> Rva {
    let section = usize::from(contrib.section).wrapping_sub(1);
    let section = patcher.last.sections.get(section);
    section.map_or(Rva::ZERO, |s| s.rva) + contrib.offset
}

/// The contributions now, by section and offset: the last PDB's, with what
/// `fresh`'s modules changed, added, and removed.
pub(super) fn now(
    patcher: &Patcher<'_>,
    last: &LastPdb<'_>,
    fresh: &FreshModules,
) -> Result<Vec<Contrib>, Declined> {
    let is_fresh = |c: &Contrib| fresh.modules.contains_key(&usize::from(c.module));
    let was = last.dbi.section_contribs().map_err(|e| e.to_string())?;
    let changed = was.iter().map(|c| {
        let mut c = Contrib::from(c);
        if let Some(now) = fresh.changed.get(&rva_of(patcher, &c))
            && is_fresh(&c)
        {
            if let Some((section, offset)) = section_and_offset(patcher, now.rva) {
                (c.section, c.offset) = (section, offset);
            }
            c.size = now.size;
            c.characteristics = now.characteristics;
            c.data_crc = now.data_crc;
        }
        c
    });
    let mut contribs: Vec<Contrib> = changed.collect();
    add_import_entries(patcher, &fresh.import_modules, &mut contribs)?;
    if !patcher.removed.is_empty() {
        let removed: Set<Rva> = patcher.removed.iter().map(|(_, place)| place.rva).collect();
        contribs.retain(|c| !(is_fresh(c) && removed.contains(&rva_of(patcher, c))));
    }
    for new in &fresh.new {
        let place = section_and_offset(patcher, new.rva);
        let (section, offset) = place.ok_or("an added section outside every section")?;
        contribs.push(Contrib {
            section,
            offset,
            size: new.size,
            characteristics: new.characteristics,
            module: new.module,
            data_crc: new.data_crc,
            reloc_crc: 0,
        });
    }
    contribs.sort_by_key(|c| (c.section, c.offset));
    Ok(contribs)
}

/// Adds the import tables' entries that the patch adds to them: each as its
/// DLL's first entry, but its own module's (`modules`: each added import's),
/// the tables' terminators after them.
fn add_import_entries(
    patcher: &Patcher<'_>,
    modules: &[usize],
    contribs: &mut Vec<Contrib>,
) -> Result<(), Declined> {
    /// An entry's size: patches add imports to 64-bit images alone.
    const ENTRY: u32 = 8;
    let mut added = Vec::new();
    let mut ends = Vec::new();
    for table in &patcher.import_tables {
        let at = |rva: Rva| contribs.iter().position(|c| rva_of(patcher, c) == rva);
        let first = at(table.rva).ok_or("an import table without a contribution")?;
        let end = at(table.rva + ENTRY * table.was).ok_or("an import table without an end")?;
        ends.push((end, ENTRY * (table.now - table.was)));
        let first = contribs[first];
        let imports = patcher.added_imports.iter().zip(modules);
        let its = imports.filter(|(import, _)| import.table == table.addresses);
        added.extend(its.map(|(import, &module)| Contrib {
            offset: first.offset + ENTRY * import.entry,
            module: crate::n16(module),
            ..first
        }));
    }
    for (end, by) in ends {
        contribs[end].offset += by;
    }
    contribs.extend(added);
    Ok(())
}
