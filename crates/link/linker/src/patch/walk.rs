//! Whether a link would take the files the last one took: the resolver's own
//! walk, run again.

use super::Declined;
use crate::diagnostic::Diagnostic;
use crate::identity::{NameHash, ObjectKey};
use crate::incremental::Stamp;
use turbonop_hash::Set;

/// An import a patch adds to a DLL the image imports from (see
/// [`walk_the_same`]): the DLL's place among the image's import
/// descriptors, its library's path, the name it's imported by, its hint,
/// and its thunk's name (a function's: link.exe keeps a thunk for each one an incremental link
/// loads, called or not).
#[derive(Clone)]
pub(super) struct NewImport {
    pub dll: usize,
    pub library: String,
    pub name: Vec<u8>,
    pub hint: u16,
    pub thunk: Option<Vec<u8>>,
}

/// Whether a full link with `config` would take the files the last link
/// took, in its order, and import what the image imports, from its DLLs in
/// their order: the resolver itself run on the link's inputs, its loaded
/// objects (the command line's and the libraries' members) against the
/// references' (`objects`, the last link's keys in their order), its
/// imports against the image's DLLs (`dlls`: each one's names and their
/// `__imp_` names, sorted, in the image's order, the delay-loaded ones
/// last). Run only where a changed object's references change which
/// members a link might take, or the DLLs' order.
pub(super) fn walk_the_same(
    config: &crate::config::Config,
    objects: &[ObjectKey],
    dlls: &[Vec<NameHash>],
) -> Result<(crate::resolve::Resolved, Vec<NewImport>, Vec<ObjectKey>), Declined> {
    use crate::resolve::FileKind;
    let mut errors = Vec::new();
    let r = crate::resolve::resolve(config.clone(), &mut errors)
        .ok_or("its inputs don't resolve as a link's")?;
    if errors.iter().any(Diagnostic::is_error) {
        return Err("its inputs don't resolve as a link's".into());
    }
    let now: Vec<ObjectKey> = r
        .files
        .iter()
        .filter(|f| matches!(f.kind, FileKind::Object { .. }))
        .map(crate::incremental::object_key)
        .collect();
    if now != objects {
        // (Which: members taken anew only, the others in their order; some
        // no longer taken; or the same in another order.)
        let before: Set<&ObjectKey> = objects.iter().collect();
        let taken: Set<&ObjectKey> = now.iter().collect();
        let gone = objects.iter().any(|o| !taken.contains(o));
        let added = now.iter().any(|o| !before.contains(o));
        let kept_in_order = now
            .iter()
            .filter(|o| before.contains(o))
            .eq(objects.iter().filter(|o| taken.contains(o)));
        if !(gone && !added && kept_in_order) {
            return Err(match (added, gone, kept_in_order) {
                (true, false, true) => "the library walk takes members anew",
                (_, true, _) => "the library walk no longer takes members",
                _ => "the library walk takes members in another order",
            }
            .into());
        }
    }
    // (Those no longer taken, the rest in their order: the caller's to
    // remove.)
    let taken: Set<&ObjectKey> = now.iter().collect();
    let gone_members: Vec<ObjectKey> = objects
        .iter()
        .filter(|o| !taken.contains(o))
        .copied()
        .collect();
    // (Each DLL's imports, in the order the link first takes one of each:
    // the regular ones, then the delay-loaded ones.)
    let mut regular: Vec<(Vec<u8>, Vec<NameHash>)> = Vec::new();
    let mut delayed: Vec<(Vec<u8>, Vec<NameHash>)> = Vec::new();
    // (Each import, its DLL's place among the regular ones, its name, its
    // hint, its thunk's name (a function's), whether it's delay-loaded.)
    let mut imports: Vec<(NewImport, bool)> = Vec::new();
    for f in &r.files {
        let FileKind::Import {
            import,
            delay,
            thunk,
            ..
        } = &f.kind
        else {
            continue;
        };
        let list = if *delay { &mut delayed } else { &mut regular };
        let dll = import.dll.to_ascii_lowercase();
        let at = match list.iter().position(|d| d.0 == dll) {
            Some(at) => at,
            None => {
                list.push((dll, Vec::new()));
                list.len() - 1
            }
        };
        if let Some(n) = import.import_name() {
            list[at].1.push(NameHash::of(&[n]));
            list[at]
                .1
                .push(NameHash::of(&[&[&b"__imp_"[..], n].concat()]));
            imports.push((
                NewImport {
                    dll: at,
                    library: crate::diagnostic::library_and_member(&f.name)
                        .map_or(&f.name[..], |(library, _)| library)
                        .to_owned(),
                    name: n.to_vec(),
                    hint: import.ordinal_or_hint,
                    thunk: thunk.map(|g| r.globals[g].name.to_vec()),
                },
                *delay,
            ));
        }
    }
    let now: Vec<Vec<NameHash>> = regular
        .into_iter()
        .chain(delayed)
        .map(|(_, mut names)| {
            names.sort_unstable();
            names.dedup();
            names
        })
        .collect();
    let mut was: Vec<Vec<NameHash>> = dlls.to_vec();
    for d in &mut was {
        d.dedup();
    }
    // (The same DLLs, in their order, each with every import it had; the
    // regular ones' imports more, by name: added to their tables.)
    let other = || "its imports, or their DLLs' order, other than the image's";
    if now.len() != was.len() {
        return Err(other().into());
    }
    let mut added: Vec<NewImport> = Vec::new();
    for (d, (n, w)) in now.iter().zip(&was).enumerate() {
        if w.iter().any(|x| n.binary_search(x).is_err()) {
            return Err(other().into());
        }
        if n.len() == w.len() {
            continue;
        }
        for (imp, delay) in &imports {
            if imp.dll != d || *delay || w.binary_search(&NameHash::of(&[&imp.name])).is_ok() {
                continue;
            }
            added.push(imp.clone());
        }
    }
    // (Each import added is a regular one, by name.)
    let counted: usize = now
        .iter()
        .zip(&was)
        .map(|(n, w)| (n.len() - w.len()) / 2)
        .sum();
    if counted != added.len() {
        return Err(other().into());
    }
    Ok((r, added, gone_members))
}

/// How many of `libraries` (the state's: path and stamp) list `name` in
/// their symbol tables.
pub(super) fn listed_by(
    libraries: &[(String, Option<Stamp>)],
    name: &[u8],
) -> Result<usize, Declined> {
    let mut n = 0;
    for (p, _) in libraries {
        let data = crate::inputs::read(std::path::Path::new(p)).map_err(|e| format!("{p}: {e}"))?;
        // (A resource file is among them: not an archive, listing nothing.)
        let Ok(archive) = turbonop_archive::Archive::parse(data) else {
            continue;
        };
        if archive.symbols().iter().any(|s| s.name == name) {
            n += 1;
        }
    }
    Ok(n)
}
