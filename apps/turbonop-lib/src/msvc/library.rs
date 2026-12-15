//! Writing the library: each member's name and header fields, its symbols
//! for the index, `lib.exe`'s warnings about names defined twice, and the
//! archive.
//!
//! Measured with `lib.exe` 14.52:
//!
//! - A member copied from an input library keeps its header's date and
//!   mode; under `/Brepro` its date is `-1`. An object read from a file is
//!   dated with the file's time, mode `100666` (`100444` if read-only).
//!   `llvm-lib` writes `0 0 0 644` for every member.
//! - LNK4006 ("is also defined in ...; the first definition is used") is
//!   reported for a name defined again, outside a COMDAT or in a
//!   `NODUPLICATES` COMDAT, by a later member in archive order; not for
//!   other COMDATs or for commons. Each member's names come in sorted
//!   order, and a C++ name is shown undecorated, then decorated in
//!   parentheses.

use super::args::Flavor;
use super::diag::{Diagnostic, Kind};
use std::borrow::Cow;
use turbonop_archive::coff::{Definer, Index, MemberSymbol, MemberSymbols, Tool};

/// The tool whose index to build.
pub fn tool(flavor: Flavor) -> Tool {
    match flavor {
        Flavor::Lib => Tool::LibExe,
        Flavor::LlvmLib => Tool::LlvmLib,
    }
}

/// The symbols a `/GL` object puts in the index: its IL's public
/// definitions and commons, by their decorated names (x86's C names get
/// back the underscore the IL leaves off).
pub fn ltcg_symbols(data: &[u8]) -> Option<MemberSymbols<'_>> {
    use turbonop_coff_object::ltcg::{LtcgObject, Storage};
    let object = LtcgObject::parse(data).ok()?;
    let globals = object.globals().ok()?;
    use turbonop_coff_object::ltcg::{SymbolKind, function};
    let x86 = object.machine == turbonop_coff::Machine::I386;
    // lib.exe lists an inline function only if something listed refers to
    // it, transitively. The roots: functions not inline; inline virtual
    // member functions, which vftables refer to (their initializers aren't
    // read); and data no inline function refers to (a local static of an
    // inline function is listed with its function). Matched on the
    // fixtures' 31 and x86 symbols; likely incomplete for other shapes.
    let inline = |s: &turbonop_coff_object::ltcg::IlSymbol<'_>| matches!(s.kind, SymbolKind::Function { attributes, .. } if attributes & function::INLINE != 0);
    let virtual_member = |s: &turbonop_coff_object::ltcg::IlSymbol<'_>| {
        let name = String::from_utf8_lossy(s.name);
        turbonop_demangle::msvc::demangle(&name, 0).is_some_and(|d| {
            d.starts_with("public: virtual ")
                || d.starts_with("protected: virtual ")
                || d.starts_with("private: virtual ")
        })
    };
    let by_id: std::collections::HashMap<u32, usize> = globals
        .symbols
        .iter()
        .enumerate()
        .map(|(i, s)| (s.id, i))
        .collect();
    let mut from_inline = vec![false; globals.symbols.len()];
    for s in &globals.symbols {
        if inline(s)
            && let Some(il) = &s.il
        {
            for (id, _) in il.refs() {
                if let Some(&j) = by_id.get(&id) {
                    from_inline[j] = true;
                }
            }
        }
    }
    let mut listed = vec![false; globals.symbols.len()];
    let mut work: Vec<usize> = Vec::new();
    for (i, s) in globals.symbols.iter().enumerate() {
        let root = match s.kind {
            SymbolKind::Function { .. } => !inline(s) || virtual_member(s),
            SymbolKind::Data { .. } => !from_inline[i],
        };
        if root {
            listed[i] = true;
            work.push(i);
        }
    }
    while let Some(i) = work.pop() {
        let Some(il) = &globals.symbols[i].il else {
            continue;
        };
        for (id, _) in il.refs() {
            if let Some(&j) = by_id.get(&id)
                && !listed[j]
            {
                listed[j] = true;
                work.push(j);
            }
        }
    }
    let mut symbols = Vec::new();
    for (i, s) in globals.symbols.iter().enumerate() {
        let storage = s.storage();
        let common = storage == Storage::Common;
        if !listed[i] || (!storage.is_public_definition() && !common) {
            continue;
        }
        // x86 C names: `_name`, but `@name@n` for __fastcall, whose
        // attributes' low bits are 4 (seen on one fixture: likely).
        let fastcall = matches!(s.kind, SymbolKind::Function { attributes, .. }
            if attributes & function::CALLING_CONVENTION == function::FASTCALL);
        let name: Cow<'_, [u8]> = if x86 && !s.name.starts_with(b"?") && !s.name.starts_with(b"@") {
            let mut n = if fastcall {
                b"@".to_vec()
            } else {
                b"_".to_vec()
            };
            n.extend_from_slice(s.name);
            Cow::Owned(n)
        } else {
            Cow::Borrowed(s.name)
        };
        symbols.push(MemberSymbol {
            name,
            definer: if common {
                Definer::Common
            } else {
                Definer::Defined
            },
        });
    }
    Some(MemberSymbols {
        symbols,
        ec_symbols: Vec::new(),
    })
}

/// A member's symbols for the index. `symbol_table` is where `data` has
/// the symbol table, if `data` is an object without its larger section
/// data (see `turbonop_coff_object::Skeleton`).
pub fn member_symbols<'d>(
    flavor: Flavor,
    name: &str,
    data: &'d [u8],
    symbol_table: Option<u32>,
    ec: bool,
) -> Result<MemberSymbols<'d>, Diagnostic> {
    use turbonop_archive::coff::symbols::{self, SymbolsError};
    use turbonop_coff_object::import_object::ImportObject;
    // lib.exe archiving import objects again lists more of their names
    // than `lib /DEF` does (see `archived_import_symbols`).
    if flavor == Flavor::Lib
        && symbol_table.is_none()
        && ImportObject::is_import_object(data)
        && let Ok(import) = ImportObject::parse(data)
    {
        return Ok(symbols::archived_import_symbols(&import, ec));
    }
    let listed = match symbol_table {
        // (A skeleton's object, its symbol table at `at`.)
        Some(at) => turbonop_coff_object::ObjectFile::parse_at(data, at)
            .map_err(|_| SymbolsError::NotAnObject)
            .and_then(|file| {
                file.symbols().map_err(SymbolsError::Malformed)?;
                symbols::object_symbols(&file, tool(flavor), ec)
            }),
        None => symbols::member_symbols(data, tool(flavor), ec),
    };
    // In an ARM64EC or ARM64X archive, lib.exe lists an import library's
    // descriptor objects' names (`__IMPORT_DESCRIPTOR_x`, and the rest) in
    // `/<ECSYMBOLS>/` too, when the object is ARM64 (an x64 one's are
    // there already); other ARM64 objects' only in the linker members.
    let listed = listed.map(|mut s| {
        if flavor == Flavor::Lib && ec && !s.symbols.is_empty() {
            let descriptors: Vec<MemberSymbol<'d>> = s
                .symbols
                .iter()
                .filter(|m| symbols::is_import_descriptor(&m.name))
                .cloned()
                .collect();
            s.ec_symbols.extend(descriptors);
        }
        s
    });
    let listed = listed.map(|mut s| {
        own_aliases_as_definitions(&mut s, data, symbol_table);
        s
    });
    match listed {
        Ok(s) => Ok(s),
        Err(SymbolsError::Ltcg) => ltcg_symbols(data).ok_or_else(|| match flavor {
            Flavor::Lib => {
                Diagnostic::fatal(1107, "not a file of a known kind, or a damaged one").on(name)
            }
            Flavor::LlvmLib => Diagnostic::llvm(Kind::Fatal, "unreadable /GL object").on(name),
        }),
        // Resource files and anything else stored whole define nothing.
        Err(_) => Ok(MemberSymbols::default()),
    }
}

/// Indexes turbonop-lib's own aliases (a folded library's moved names: each
/// an alias whose default is `turbonop_fold::coff::rewrite::alias_default`,
/// or the old `__turbonop$alias`) as definitions: never superseded, so each
/// name stays sent to the member the index named before folding, though
/// `lib.exe` lets a later definition take an alias's entry (a deviation
/// from `lib.exe`, for libraries turbonop-lib folded alone: `lib.exe`
/// combining such a library with anything else sends each moved name to
/// its synthesized member, which `--pull=preserve` exists to prevent).
/// No compiler writes such aliases (clang-cl's `??_E` aliases name `??_G`),
/// so every other library's index is `lib.exe`'s. Reads the symbol table
/// only for a member with aliases.
fn own_aliases_as_definitions(s: &mut MemberSymbols<'_>, data: &[u8], symbol_table: Option<u32>) {
    use turbonop_coff_object::ObjectFile;
    use turbonop_object::{ObjectView, WeakSearch};
    let has_alias = |l: &[MemberSymbol<'_>]| l.iter().any(|m| m.definer == Definer::Alias);
    if !has_alias(&s.symbols) && !has_alias(&s.ec_symbols) {
        return;
    }
    let file = match symbol_table {
        Some(at) => ObjectFile::parse_at(data, at),
        None => ObjectFile::parse(data),
    };
    let Ok(file) = file else { return };
    let names: std::collections::HashMap<usize, &[u8]> = ObjectView::symbols(&file)
        .map(|x| (x.index, x.name))
        .collect();
    let machine = file.machine();
    let own: std::collections::HashSet<&[u8]> = file
        .external_symbols()
        .filter(|x| {
            x.weak_external.is_some_and(|w| {
                w.search == WeakSearch::Alias
                    && names.get(&w.default).is_some_and(|d| {
                        *d == turbonop_fold::coff::rewrite::alias_default(machine)
                            || *d == turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT
                    })
            })
        })
        .map(|x| x.name)
        .collect();
    for m in s.symbols.iter_mut().chain(s.ec_symbols.iter_mut()) {
        if m.definer == Definer::Alias && own.contains(&*m.name) {
            m.definer = Definer::Defined;
        }
    }
}

/// The names a COFF object defines strongly: outside COMDATs or in a
/// `NODUPLICATES` COMDAT, the ones LNK4006 is about. Read with the
/// zero-copy reader: a COMDAT's selection is in its section symbol's
/// auxiliary record. `symbol_table` is as for [`member_symbols`].
/// The absolute `__turbonop$alias` of libraries an earlier turbonop-lib folded
/// isn't one (see below).
pub fn strong_definitions(data: &[u8], symbol_table: Option<u32>) -> Vec<&[u8]> {
    use turbonop_coff::raw::SectionAuxiliary;
    use turbonop_coff::section_characteristics::LNK_COMDAT;
    use turbonop_coff::section_number::ABSOLUTE;
    use turbonop_coff::{ComdatSelection, StorageClass};
    use turbonop_coff_object::ObjectFile;
    /// Where a section definition has its COMDAT selection, in a regular
    /// object's auxiliary record as in a bigobj's.
    const SELECTION: usize = std::mem::offset_of!(SectionAuxiliary, selection);
    let file = match symbol_table {
        Some(at) => ObjectFile::parse_at(data, at),
        None => ObjectFile::parse(data),
    };
    let Ok(file) = file else {
        return Vec::new();
    };
    let Ok(Some(table)) = file.symbols() else {
        return Vec::new();
    };
    let sections = file.sections();
    let mut selection = vec![ComdatSelection(0); sections.len() + 1];
    for s in table.iter() {
        if s.storage_class == StorageClass::STATIC
            && let Ok(n) = usize::try_from(s.section)
            && n >= 1
            && n <= sections.len()
            && let Some(aux) = s.aux().next()
            && let Some(&selected) = aux.get(SELECTION)
        {
            selection[n] = ComdatSelection(selected);
        }
    }
    let mut out = Vec::new();
    for s in table.iter() {
        if s.storage_class != StorageClass::EXTERNAL {
            continue;
        }
        let strong = match s.section {
            ABSOLUTE => true,
            n if n >= 1 && (n as usize) <= sections.len() => {
                sections[n as usize - 1].characteristics.get() & LNK_COMDAT == 0
                    || selection[n as usize] == ComdatSelection::NODUPLICATES
            }
            _ => false,
        };
        // (Not the absolute `__turbonop$alias` every synthesized member of
        // a library an earlier turbonop-lib folded defines, LEGACY_ALIAS_DEFAULT:
        // its definitions are all the same, both linkers accept them, and
        // lib.exe's LNK4006 about them makes a library of such libraries
        // warn, or fail under /WX. Folding one again leaves none.)
        if strong
            && let Some(name) = table.name(&s)
            && !(s.section == ABSOLUTE
                && name == turbonop_fold::coff::rewrite::LEGACY_ALIAS_DEFAULT)
        {
            out.push(name);
        }
    }
    out
}

/// The names an import object defines, which LNK4006 is about when another
/// member defines them too (`__imp_X` and `X`, or `__imp_X` for data, as
/// it indexes them outside ARM64EC and ARM64X archives; measured on two
/// x64 import libraries exporting one name). Nothing for other members.
pub fn import_definitions(data: &[u8]) -> Vec<Vec<u8>> {
    use turbonop_coff_object::import_object::ImportObject;
    if !ImportObject::is_import_object(data) {
        return Vec::new();
    }
    let Ok(import) = ImportObject::parse(data) else {
        return Vec::new();
    };
    turbonop_archive::coff::symbols::archived_import_symbols(&import, false)
        .symbols
        .into_iter()
        .map(|s| s.name.into_owned())
        .collect()
}

/// How `lib.exe` shows a name in a message: a C++ name undecorated, with
/// the decorated name after it in parentheses.
pub fn shown(name: &[u8]) -> String {
    let text = String::from_utf8_lossy(name);
    if text.starts_with('?')
        && let Some(u) = turbonop_demangle::msvc::demangle(&text, 0)
    {
        return format!("\"{u}\" ({text})");
    }
    text.into_owned()
}

/// LNK4006 for each strong name defined again by a later member. `places`
/// says how each member is named in messages (`a.obj`, `x.lib(a.obj)`).
pub fn duplicate_warnings(strong: &[Vec<&[u8]>], places: &[String]) -> Vec<Diagnostic> {
    let mut first: std::collections::HashMap<&[u8], usize> = std::collections::HashMap::new();
    let mut out = Vec::new();
    for (m, names) in strong.iter().enumerate() {
        let mut sorted: Vec<&[u8]> = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        for n in sorted {
            match first.get(n) {
                Some(&f) => out.push(
                    Diagnostic::warning(
                        4006,
                        format!(
                            "{} is also defined in {}, whose definition is used",
                            shown(n),
                            places[f]
                        ),
                    )
                    .on(places[m].clone()),
                ),
                None => {
                    first.insert(n, m);
                }
            }
        }
    }
    out
}

/// The index of `symbols` (each member's, in archive order).
pub fn index<'d>(flavor: Flavor, mut symbols: Vec<MemberSymbols<'d>>, ec: bool) -> Index<'d> {
    // lib.exe's index lists each member's symbols sorted by name, which
    // `Index::build` does member by member: sorted here first, on every
    // thread (the same stable sort, so the same order; sorted already, its
    // sort is a pass).
    if tool(flavor) == Tool::LibExe {
        turbonop_par::for_each_chunk_mut(&mut symbols, 1, |part| {
            for s in part {
                s.symbols.sort_by(|a, b| a.name.cmp(&b.name));
            }
        });
    }
    one_of_each(&mut symbols, tool(flavor));
    Index::build(
        // Member numbers fit: the writer refuses more than 65,535 members.
        (0u32..).zip(symbols),
        tool(flavor),
        ec,
    )
}

/// Leaves each name in the members' symbols (not their EC symbols) once,
/// as `Index::build` would keep it: its first definition, or with
/// `lib.exe`, the first not superseded (`Definer::yields_to`: an alias by
/// any later definer, a common symbol by a later definition or common
/// one). The
/// work split across the threads by the names' hashes; `Index::build` then
/// meets each name once. (A library of many objects that each define the
/// same inline functions lists millions of names for an index of some
/// thousands: one thread took 0.13 s for clangSema.lib's.)
#[allow(clippy::cast_possible_truncation)] // positions below 2^32; shards below the threads
fn one_of_each(members: &mut [MemberSymbols<'_>], tool: Tool) {
    let total: usize = members.iter().map(|m| m.symbols.len()).sum();
    let shards = turbonop_par::threads();
    if total < 1 << 16 || shards < 2 {
        return;
    }
    // Each name's shard: from its hash's middle bits (the maps use the
    // low bits for buckets and the top ones for tags).
    let state = turbonop_hash::State::default();
    let hashes: Vec<Vec<u32>> = turbonop_par::map_costed(
        members.len(),
        |i| members[i].symbols.len() as u64,
        |i| {
            members[i]
                .symbols
                .iter()
                .map(|s| {
                    use std::hash::BuildHasher;
                    let middle = (state.hash_one(&*s.name) >> 24) & 0xFFFF_FFFF;
                    // (Below `shards`, which is a thread count.)
                    ((middle * shards as u64) >> 32) as u32
                })
                .collect()
        },
    );
    let winners: Vec<Vec<(u32, u32)>> = {
        let members = &*members;
        let hashes = &hashes;
        turbonop_par::map_range(shards, 1, |shard| {
            let mut first: turbonop_hash::Map<&[u8], (u32, u32, Definer)> =
                turbonop_hash::map_with_capacity(total / shards / 8);
            for (m, (member, hs)) in members.iter().zip(hashes).enumerate() {
                for (k, (s, &h)) in member.symbols.iter().zip(hs).enumerate() {
                    if h as usize != shard {
                        continue;
                    }
                    // (Members and their symbols number below 2^32.)
                    let at = (m as u32, k as u32, s.definer);
                    first
                        .entry(&s.name)
                        .and_modify(|w| {
                            if w.2.yields_to(at.2, tool) {
                                *w = at;
                            }
                        })
                        .or_insert(at);
                }
            }
            first.into_values().map(|(m, k, _)| (m, k)).collect()
        })
    };
    drop(hashes);
    let mut keep: Vec<Vec<bool>> = members
        .iter()
        .map(|m| vec![false; m.symbols.len()])
        .collect();
    for (m, k) in winners.into_iter().flatten() {
        keep[m as usize][k as usize] = true;
    }
    let mut pairs: Vec<(&mut MemberSymbols<'_>, Vec<bool>)> =
        members.iter_mut().zip(keep).collect();
    turbonop_par::for_each_chunk_mut(&mut pairs, 1, |part| {
        for (m, keep) in part {
            let mut flags = keep.iter();
            m.symbols
                .retain(|_| *flags.next().expect("a flag a symbol"));
        }
    });
}

/// Each member's symbols for the index (`list` makes member `i`'s), each
/// name left once as [`index`] would keep it ([`one_of_each`]), made a
/// window of members at a time so that every member's list is never in
/// memory at once: a library of objects that each define the same inline
/// functions lists millions of names for an index of some thousands
/// (clangSema.lib: 83 MiB of lists, held at once before; its peak commit
/// on one thread went from 113 MiB to 82). Each window's members are
/// listed on every thread and sorted (`lib.exe`), then their names checked
/// against the ones kept so far by shards of their hashes, a shard a
/// thread. With `lib.exe`, an alias or a common symbol kept is let go when
/// a later member takes its name (`Definer::yields_to`). The first error, in member order, is
/// returned, as listing the members one by one would.
#[allow(clippy::cast_possible_truncation)] // positions below 2^32; shards below 2^16
pub fn unique_symbol_lists<'d, E: Send>(
    flavor: Flavor,
    count: usize,
    cost: impl Fn(usize) -> u64 + Sync,
    list: impl Fn(usize) -> Result<MemberSymbols<'d>, E> + Sync,
) -> Result<Vec<MemberSymbols<'d>>, E> {
    use std::hash::BuildHasher;
    /// The names one thread checks: each kept so far (its member, its
    /// position in that member's list as made, how it defines the name), and
    /// this window's kept and let go.
    struct Shard {
        number: u16,
        kept: turbonop_hash::Map<Box<[u8]>, (u32, u32, Definer)>,
        taken: Vec<(u32, u32)>,
        dropped: Vec<(u32, u32)>,
    }
    let tool = tool(flavor);
    let lib_exe = tool == Tool::LibExe;
    let threads = turbonop_par::threads();
    let window = (threads * 2).max(1);
    let shards = threads.clamp(1, 1 << 12);
    let state = turbonop_hash::State::default();
    let shard_of = |name: &[u8]| -> u16 {
        if shards < 2 {
            return 0;
        }
        let middle = (state.hash_one(name) >> 24) & 0xFFFF_FFFF;
        ((middle * shards as u64) >> 32) as u16
    };
    let mut seen: Vec<Shard> = (0..shards)
        .map(|n| Shard {
            number: n as u16,
            kept: turbonop_hash::Map::default(),
            taken: Vec::new(),
            dropped: Vec::new(),
        })
        .collect();
    let mut out: Vec<MemberSymbols<'d>> = Vec::with_capacity(count);
    // Each member's kept symbols' positions in its list as made.
    let mut positions: Vec<Vec<u32>> = Vec::with_capacity(count);
    let mut dropped: Vec<(u32, u32)> = Vec::new();
    for start in (0..count).step_by(window) {
        let end = count.min(start + window);
        let made = turbonop_par::map_costed(
            end - start,
            |i| cost(start + i),
            |i| {
                list(start + i).map(|mut s| {
                    if lib_exe {
                        s.symbols.sort_by(|a, b| a.name.cmp(&b.name));
                    }
                    let ids: Vec<u16> = s.symbols.iter().map(|x| shard_of(&x.name)).collect();
                    (s, ids)
                })
            },
        );
        let mut lists = Vec::with_capacity(made.len());
        for m in made {
            lists.push(m?);
        }
        let shown = &lists;
        turbonop_par::for_each_chunk_mut(&mut seen, 1, |part| {
            for shard in part {
                shard.taken.clear();
                shard.dropped.clear();
                for (i, (s, ids)) in shown.iter().enumerate() {
                    let m = (start + i) as u32;
                    for (k, (x, &id)) in s.symbols.iter().zip(ids).enumerate() {
                        if id != shard.number {
                            continue;
                        }
                        let at = (m, k as u32, x.definer);
                        match shard.kept.get_mut(&*x.name) {
                            None => {
                                shard.kept.insert(Box::from(&*x.name), at);
                                shard.taken.push((at.0, at.1));
                            }
                            Some(w) if w.2.yields_to(at.2, tool) => {
                                shard.dropped.push((w.0, w.1));
                                *w = at;
                                shard.taken.push((at.0, at.1));
                            }
                            Some(_) => {}
                        }
                    }
                }
            }
        });
        let mut keep: Vec<Vec<bool>> = lists
            .iter()
            .map(|(s, _)| vec![false; s.symbols.len()])
            .collect();
        for shard in &seen {
            for &(m, k) in &shard.taken {
                keep[m as usize - start][k as usize] = true;
            }
            dropped.extend_from_slice(&shard.dropped);
        }
        for ((mut s, _), keep) in lists.into_iter().zip(keep) {
            positions.push(
                (0..s.symbols.len() as u32)
                    .zip(&keep)
                    .filter_map(|(k, &kept)| kept.then_some(k))
                    .collect(),
            );
            let mut flags = keep.iter();
            s.symbols
                .retain(|_| *flags.next().expect("a flag a symbol"));
            out.push(s);
        }
    }
    // The common symbols a later definition superseded (from the last, so
    // that each member's earlier positions stay where they are).
    dropped.sort_unstable();
    dropped.dedup();
    for (m, k) in dropped.into_iter().rev() {
        let m = m as usize;
        if let Ok(at) = positions[m].binary_search(&k) {
            positions[m].remove(at);
            out[m].symbols.remove(at);
        }
    }
    Ok(out)
}

#[cfg(test)]
#[path = "library_tests.rs"]
mod tests;
