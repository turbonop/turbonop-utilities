//! Every byte that a patch writes into the image, worked out before any is.

use super::base_relocations::{BaseRelocations, Written};
use super::changes::Found;
use super::counts::recounted;
use super::function_table::replace_entries;
use super::image::LastImage;
use super::last_link::{LastLink, LastReferences};
use super::objects::{ChangedObject, read_object};
use super::patcher::{Patcher, span_to_next};
use super::place::Placing;
use super::{Declined, Laps, Write};
use crate::address::Rva;
use crate::identity::{ContributionId, NameHash};
use crate::incremental::{Place, SectionState, is_initializer_piece, section_identities};
use crate::index::{List, SectionId, SymbolId};
use crate::layout::Target;
use crate::object::{Section, scn};
use std::borrow::Cow;
use turbonop_coff::relocation::amd64;
use turbonop_pe_image::relocation::base_relocation_type;

/// What a patch writes into the image, and what it moved.
pub(super) struct Plan<'a> {
    pub patcher: Patcher<'a>,
    pub writes: Vec<Write>,
    /// The Rich header's padding, if it's other than it was: the PE header
    /// is moved after it (see [`super::image::ImageWriter::move_pe_header`]).
    pub rich_padding: Option<u32>,
    /// See [`Placing`].
    pub rooms_taken: Vec<(ContributionId, Place)>,
    pub aliases: Vec<(Vec<u8>, Vec<u8>)>,
}

/// Plans it; why it can't be done, if it can't.
pub(super) fn plan<'a>(
    last: &'a LastLink<'a>,
    found: &Found,
    references: &mut LastReferences,
    image: &mut LastImage,
    laps: &mut Laps,
) -> Result<Plan<'a>, Declined> {
    let patcher = Patcher::new(&last.state, &last.symbols);
    laps.lap("patcher");
    let head = image.head()?;
    let mut relocations = BaseRelocations::read(&last.state.sections, image)?;
    // (An import library or export object no longer there: a full link's to
    // write.)
    if head.exports.0 != Rva::ZERO && !export_files_there(last) {
        return Err("the import library or export object isn't there".into());
    }
    let placing = Placing::all(last, found, patcher, &head, image)?;
    let mut sections = Sections {
        placing: &placing,
        relocations: &mut relocations,
        writes: Vec::new(),
        entries: Vec::new(),
    };
    for changed in &found.objects {
        sections.of(changed)?;
    }
    let Sections {
        mut writes,
        entries,
        ..
    } = sections;
    let Placing {
        mut patcher,
        moves,
        reused,
        rooms_taken,
        aliases,
        writes: import_writes,
        ..
    } = placing;

    // (A symbol placed again where it was hasn't moved: left out, so that
    // what follows from a move (the publics made again, other objects
    // relocated) isn't done for nothing. A changed object's sections,
    // patched in their room, are mostly where they were.)
    let added = &patcher.added_symbols;
    patcher.moved_symbols.retain(|name, &mut rva| {
        let was = last.symbols.place(name);
        added.contains_key(name) || was.is_none_or(|p| p.target != Target::Rva(rva))
    });
    for path in dependents(last, found, &patcher, references)? {
        relocate_again(path, &patcher, &mut writes)?;
    }

    // What moved or was removed: its old place filled as a gap. But not in
    // `.pdata`: the table is written again, without gaps.
    let table = last.state.sections.iter().find(|x| x.name == b".pdata");
    let in_table =
        |rva: Rva| table.is_some_and(|x| rva >= x.rva && rva < x.rva.saturating_add(x.raw_size));
    for (_, place) in &patcher.removed {
        if !in_table(place.rva) && !reused.contains(&place.rva) {
            relocations.gone((place.rva, place.rva + place.size));
            writes.extend(gap(&patcher, *place));
        }
    }
    for (was, _) in &moves {
        if !in_table(was.rva) {
            writes.extend(gap(&patcher, *was));
        }
    }
    writes.extend(import_writes);
    if !found.new_imports().is_empty()
        && let Some(references) = references.changed()
    {
        add_imports(references, found);
    }
    let counts = recounted(last, found, image)?;
    writes.extend(counts.writes);
    let (relocation_writes, grown) = relocations.writes(head.base_relocations)?;
    writes.extend(relocation_writes);
    if let Some((rva, size)) = grown {
        patcher.grow(rva, size);
    }
    stubs(last, &patcher, &mut writes)?;
    // (And the grown sections' headers: as far as the next section still, if
    // they were, as the image's sections leave no gap.)
    for &(rva, size) in &patcher.grown {
        if let Some(&(at, _)) = head.section_headers.iter().find(|h| h.1 == rva) {
            let size = size.max(span_to_next(&last.state.sections, rva));
            let at = at + std::mem::offset_of!(turbonop_coff::raw::SectionHeader, virtual_size);
            writes.push((at, size.to_le_bytes().to_vec()));
        }
    }
    if let Some(table) = table {
        let owned = owned_code(last, found, &patcher);
        writes.extend(function_table(
            image,
            table,
            &patcher,
            &entries,
            &owned,
            head.exceptions,
        )?);
    }
    laps.lap("sections patched");
    Ok(Plan {
        patcher,
        writes,
        rich_padding: counts.padding,
        rooms_taken,
        aliases,
    })
}

/// Whether the import library and export object are there, if the link makes
/// them.
fn export_files_there(last: &LastLink<'_>) -> bool {
    let (config, image) = (last.config, last.image);
    let library = config.implib.clone();
    let library = library.unwrap_or_else(|| image.with_extension("lib"));
    (config.no_implib || library.is_file())
        && (config.no_exp || crate::output_paths::export_object_path(config, image).is_file())
}

/// The changed objects' sections, as they're planned.
struct Sections<'p, 'a, 'f> {
    placing: &'p Placing<'a, 'f>,
    relocations: &'p mut BaseRelocations<'a>,
    writes: Vec<Write>,
    /// Their `.pdata` entries.
    entries: Vec<[u8; 12]>,
}

impl Sections<'_, '_, '_> {
    /// Plans `changed`'s.
    fn of(&mut self, changed: &ChangedObject) -> Result<(), Declined> {
        let (path, object) = (&changed.path, &changed.object);
        let placing = self.placing;
        let patcher = &placing.patcher;
        let places = patcher.places(path, object);
        for (s, sec) in object.sections.enumerate() {
            let Some(place) = places[s] else { continue };
            let name = sec.name(object);
            if sec.size > place.size + place.room {
                return Err(format!("{path}: a section grew past its room").into());
            }
            let sites = sites(changed, &places, sec, place, patcher)?;
            let moved_from = placing.moves.iter().find(|m| m.1.rva == place.rva);
            let moved_from = moved_from.map(|(was, _)| (was.rva, was.rva + was.size));
            if !self.relocations.follow(&Written {
                sites: &sites,
                place: (place.rva, place.rva + place.size.max(sec.size)),
                moved_from,
                added: moved_from.is_none() && placing.added.contains(&place.rva),
                initializer: is_initializer_piece(name),
                in_room: placing.in_table_room.contains(&place.rva),
            }) {
                return Err(format!(
                    "{path}: its base relocations moved ({})",
                    String::from_utf8_lossy(name)
                )
                .into());
            }
            let data = sec.data(object);
            if name.starts_with(b".pdata") {
                let mut entries = vec![0; data.len()];
                patcher.section(object, &places, s, &mut entries)?;
                self.entries.extend(entries.as_chunks::<12>().0);
                continue;
            }
            if data.is_empty() {
                continue;
            }
            let mut bytes = vec![patcher.gap_fill(place.rva); place.size.max(sec.size) as usize];
            patcher.section(object, &places, s, &mut bytes[..data.len()])?;
            self.writes.push(at_place(patcher, place, bytes)?);
        }
        Ok(())
    }
}

/// The base relocations that `sec`, of `changed` (its sections at `places`),
/// needs at `place`, sorted; declines if it refers to what isn't in the image.
fn sites(
    changed: &ChangedObject,
    places: &List<SectionId, Option<Place>>,
    sec: &Section,
    place: Place,
    patcher: &Patcher<'_>,
) -> Result<Vec<(Rva, u16)>, Declined> {
    let object = &changed.object;
    let discardable = sec.characteristics & scn::MEM_DISCARDABLE != 0;
    let relocated = !patcher.is_discardable(place.rva);
    let mut sites = Vec::new();
    for relocation in sec.relocations(object) {
        let symbol = SymbolId::of(relocation);
        let target = patcher.target(object, places, symbol, false);
        if !discardable && target == Target::None {
            let symbol = object.symbols.get(symbol);
            let symbol = symbol.map_or(Cow::Borrowed("?"), |x| {
                String::from_utf8_lossy(x.name(object))
            });
            return Err(format!(
                "{}: a reference to what the last image hadn't ({symbol}, from {})",
                changed.path,
                String::from_utf8_lossy(sec.name(object))
            )
            .into());
        }
        let ty = match relocation.kind.get() {
            amd64::ADDR64 => u16::from(base_relocation_type::DIR64),
            amd64::ADDR32 => u16::from(base_relocation_type::HIGHLOW),
            _ => continue,
        };
        if relocated && matches!(target, Target::Rva(_)) {
            let at = place.rva.wrapping_add(relocation.virtual_address.get());
            sites.push((at, ty));
        }
    }
    sites.sort_unstable();
    Ok(sites)
}

/// `bytes`, at `place`.
fn at_place(patcher: &Patcher<'_>, place: Place, bytes: Vec<u8>) -> Result<Write, Declined> {
    let there = patcher.bytes_in_file(place.rva, crate::n32(bytes.len()));
    let there = there.filter(|range| range.len() == bytes.len());
    Ok((
        there.ok_or("a place outside the image's file")?.start,
        bytes,
    ))
}

/// `place`, with nothing in it now: those of its bytes that the file has
/// (uninitialized data has none, or those before the end of its section's
/// last page in the file).
fn gap(patcher: &Patcher<'_>, place: Place) -> Option<Write> {
    let there = patcher.bytes_in_file(place.rva, place.size)?;
    Some((there.start, vec![patcher.gap_fill(place.rva); there.len()]))
}

/// The objects on the command line that reach something that moved directly
/// (a datum, or a function without a stub): their sections that refer to it
/// are relocated again where they are, though they didn't change. A library
/// member's reference declines.
fn dependents<'a>(
    last: &'a LastLink<'_>,
    found: &Found,
    patcher: &Patcher<'_>,
    references: &mut LastReferences,
) -> Result<Vec<&'a str>, Declined> {
    // (Not a DLL's `\x7f..._NULL_THUNK_DATA`, its address table's
    // terminator, moved by the imports added: a public only; the import
    // tables are the link's own, and no section refers to it.)
    let terminator = |name: &[u8]| name.starts_with(b"\x7f") && name.ends_with(b"_NULL_THUNK_DATA");
    let moved = patcher.moved_symbols.keys();
    let directly: Vec<NameHash> = moved
        .filter(|name| !patcher.added_symbols.contains_key(*name) && !terminator(name))
        .filter(|name| last.symbols.place(name).is_some_and(|x| x.stub.is_none()))
        .map(|name| NameHash::of(&[name]))
        .collect();
    if directly.is_empty() {
        return Ok(Vec::new());
    }
    let references = references.get(last);
    let references = references.ok_or("what moved is reached directly, by objects unknown")?;
    let mut paths = Vec::new();
    for object in &references.objects {
        if found.objects.iter().any(|r| r.key == object.key)
            || !directly.iter().any(|id| object.refers_to(id))
        {
            continue;
        }
        let path = last.path_of(object.key);
        paths.push(path.ok_or("what moved is reached directly by a library's member")?);
    }
    Ok(paths)
}

/// Plans the sections of the object at `path`, which didn't change, that
/// refer to what moved.
fn relocate_again(
    path: &str,
    patcher: &Patcher<'_>,
    writes: &mut Vec<Write>,
) -> Result<(), Declined> {
    let object = read_object(path)?;
    let places = patcher.places(path, &object);
    let refers = |sec: &Section| {
        sec.relocations(&object).iter().any(|relocation| {
            let symbol = SymbolId::of(relocation);
            object.symbols.get(symbol).is_some_and(|sym| {
                sym.is_external() && patcher.moved_symbols.contains_key(sym.name(&object))
            })
        })
    };
    for (s, sec) in object.sections.enumerate() {
        let Some(place) = places[s] else { continue };
        let data = sec.data(&object);
        if data.is_empty()
            || sec.name(&object).starts_with(b".pdata")
            || sec.characteristics & scn::MEM_DISCARDABLE != 0
            || !refers(sec)
        {
            continue;
        }
        let mut bytes = vec![0; data.len()];
        patcher.section(&object, &places, s, &mut bytes)?;
        writes.push(at_place(patcher, place, bytes)?);
    }
    Ok(())
}

/// The imports' names that a library's member defines now, put in the
/// references: an object that no longer refers to one is checked as for the
/// image's others.
fn add_imports(references: &mut crate::incremental::References, found: &Found) {
    for import in found.new_imports() {
        let address = [&b"__imp_"[..], &import.name].concat();
        let names = [
            Some(&import.name[..]),
            Some(&address[..]),
            import.thunk.as_deref(),
        ];
        for name in names.into_iter().flatten() {
            let id = NameHash::of(&[name]);
            if let Err(at) = references.members.binary_search(&id) {
                references.members.insert(at, id);
            }
        }
    }
}

/// The moved functions' stubs, pointed at them: each `jmp rel32`.
fn stubs(
    last: &LastLink<'_>,
    patcher: &Patcher<'_>,
    writes: &mut Vec<Write>,
) -> Result<(), Declined> {
    const JUMP: u32 = 5;
    for (name, &rva) in &patcher.moved_symbols {
        let Some(stub) = last.symbols.place(name).and_then(|x| x.stub) else {
            continue;
        };
        let at = patcher.file_offset(stub);
        let at = at.ok_or("a stub outside the image's file")?;
        let mut code = vec![0xE9];
        code.extend_from_slice(&rva.wrapping_sub(stub + JUMP).to_le_bytes());
        writes.push((at, code));
    }
    Ok(())
}

/// The function table (`table`: its section) again, with the changed
/// objects' `entries`, without those of the functions in the places `owned`;
/// and the exception directory's size (`directory`: its place in the file, and
/// what it says), if entries were added or removed.
fn function_table(
    image: &mut LastImage,
    table: &SectionState,
    patcher: &Patcher<'_>,
    entries: &[[u8; 12]],
    owned: &[(Rva, u32)],
    directory: (usize, u32),
) -> Result<Vec<Write>, Declined> {
    let grown = patcher.grown.iter().find(|g| g.0 == table.rva);
    let size = grown.map_or(table.virtual_size, |g| g.1);
    let at = table.file_offset;
    let mut bytes = image.read(u64::from(at), size.min(table.raw_size) as usize)?;
    let now = crate::n32(12 * replace_entries(&mut bytes, entries, owned)?);
    let mut writes = vec![(at as usize, bytes)];
    if now != directory.1 {
        writes.push((directory.0, now.to_le_bytes().to_vec()));
    }
    Ok(writes)
}

/// The places (RVA and size) whose functions' `.pdata` entries are left out:
/// the changed objects' code as it was, and what was removed.
fn owned_code(last: &LastLink<'_>, found: &Found, patcher: &Patcher<'_>) -> Vec<(Rva, u32)> {
    let removed = patcher.removed.iter().map(|(_, p)| (p.rva, p.size));
    let mut owned: Vec<(Rva, u32)> = removed.collect();
    for ChangedObject { path, object, .. } in &found.objects {
        let ids = section_identities(path, object);
        for (sec, id) in object.sections.iter().zip(&ids) {
            if sec.characteristics & scn::MEM_EXECUTE != 0
                && let Some(place) = last.state.places.get(id)
            {
                owned.push((place.rva, place.size));
            }
        }
    }
    owned
}
