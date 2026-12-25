//! The debug information of a static library's objects, each its own: its
//! DWARF, or its CodeView, read as the PDB a linker would write of it.

use std::path::Path;

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::coff_object;
use turbonop_debuginfo::static_library_backend::StaticLibraryInfo;
use turbonop_hash::Map as HashMap;
use turbonop_image::static_library::Unread;
use turbonop_image::{ImageView, StaticLibrary};
use turbonop_mmap::Mmap;

/// How many bytes of type servers' types the objects compiled with `/Zi`
/// are given copies of, in all: each object's PDB has its own. A library of
/// very many objects over a large one has their symbols and lines, and no
/// types.
const TYPE_SERVER_COPIES: u64 = 512 << 20;

/// The PDB made of each object's CodeView, by its number, of `library`, the
/// file at `path`; none, for one that has none.
pub(crate) fn pdbs(path: &Path, library: &StaticLibrary<'_>) -> Vec<Option<Mmap>> {
    let members = library.members();
    // (Each type server once, and how many objects use it.)
    let named: Vec<Option<_>> =
        turbonop_par::map(members, 16, |m| coff_object::type_server(m.image_data()));
    let mut servers: HashMap<_, (Option<Mmap>, u64)> = HashMap::default();
    for (m, name) in members.iter().zip(&named) {
        let Some(name) = name else { continue };
        let open = || (crate::type_server(path, m.image_data()), 0);
        servers.entry(name).or_insert_with(open).1 += 1;
    }
    let copies = |(map, users): &(Option<Mmap>, u64)| {
        let len = map.as_ref().map_or(0, |m| m.len() as u64);
        users.saturating_mul(len)
    };
    let all = servers.values().map(copies).fold(0, u64::saturating_add);
    let numbers: Vec<usize> = (0..members.len()).collect();
    turbonop_par::map(&numbers, 1, |&i| {
        let server = named[i]
            .as_ref()
            .filter(|_| all <= TYPE_SERVER_COPIES)
            .and_then(|name| servers.get(name)?.0.as_deref());
        coff_object::pdb_of_with(members[i].image_data(), server).map(Mmap::from)
    })
}

/// The debug information of `library`, the file at `path`, whose objects'
/// CodeView is `pdbs`.
pub(crate) fn debug_info<'a>(
    path: &Path,
    library: &StaticLibrary<'a>,
    pdbs: &'a [Option<Mmap>],
) -> DebugInfo<'a> {
    let numbers: Vec<usize> = (0..library.members().len()).collect();
    let debug = turbonop_par::map(&numbers, 1, |&i| {
        match pdbs.get(i).and_then(Option::as_deref) {
            Some(pdb) => DebugInfo::parse(pdb).ok(),
            // (Its own, but not what else its bytes might be read as.)
            None => DebugInfo::parse(library.members()[i].image_data())
                .ok()
                .filter(|d| d.dwarf().is_some()),
        }
    });
    let path = path.display().to_string();
    DebugInfo::StaticLibrary(Box::new(StaticLibraryInfo::new(library, &path, debug)))
}

/// What of `library` isn't read, if anything isn't.
pub(crate) fn unread(library: &StaticLibrary<'_>) -> Option<String> {
    let (others, not_objects): (Vec<_>, Vec<_>) =
        library.unread().iter().partition(|u| u.other.is_some());
    let named = |of: &[&Unread<'_>], one: &str, many: &str| {
        let name = String::from_utf8_lossy(&of.first()?.name);
        Some(match of.len() {
            1 => format!("{name}, {one}"),
            n => format!("{name} and {} more, {many}", n - 1),
        })
    };
    let of = (library.format().name(), library.arch().name());
    let other = format!("for another system than the others' ({} {})", of.0, of.1);
    let what = [
        named(&others, &other, &other),
        named(
            &not_objects,
            "which is no object that is read here",
            "which are no objects that are read here",
        ),
    ];
    let what: Vec<String> = what.into_iter().flatten().collect();
    (!what.is_empty()).then(|| format!("not read: {}", what.join("; ")))
}
