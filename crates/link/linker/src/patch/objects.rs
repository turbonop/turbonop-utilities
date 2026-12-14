//! The objects a patch reads: those that changed, and those whose types they
//! need.

use super::Declined;
use super::last_link::LastLink;
use crate::identity::{ContributionId, NameHash, ObjectKey};
use crate::index::{List, SectionId};
use crate::object::Object;
use std::path::Path;

/// An object on the command line, or a library's member, read for a patch.
pub(super) struct ChangedObject {
    /// Its name: its path, or `x.lib(member.obj)`.
    pub path: String,
    /// Its key in the state (see `incremental::object_key`).
    pub key: ObjectKey,
    pub member: Option<Member>,
    pub object: Object,
    pub changes: Changes,
}

/// Which of the libraries' members an object is.
#[derive(Clone, Copy)]
pub(super) struct Member {
    /// Its library, by index.
    pub library: u32,
    /// Its place among the library's members of its name.
    pub ordinal: u32,
}

/// How a changed object's sections changed: nothing here of one whose shape
/// is the same.
#[derive(Default)]
pub(super) struct Changes {
    /// The names it defined before (when its shape changed).
    pub defined_before: Option<Vec<NameHash>>,
    /// Its sections added since the last link (by index), and its kept
    /// bits by its sections now (if they're others than the state's).
    pub added: Vec<SectionId>,
    pub kept: Option<Vec<u8>>,
    /// Its sections removed (by identity), and the names they defined.
    pub removed: Vec<ContributionId>,
    pub removed_names: Vec<NameHash>,
    /// Of those, the pieces of initializer tables.
    pub removed_initializers: Vec<RemovedInitializer>,
    /// Its sections whose symbols moved within them (by identity).
    pub shifted: Vec<ContributionId>,
}

/// A piece of an initializer table that a changed object had.
pub(super) struct RemovedInitializer {
    pub section: ContributionId,
    /// Its section's name's id (see `ObjectReferences::initializers`).
    pub name: NameHash,
}

impl ChangedObject {
    /// Each of its sections' kept bits now.
    pub fn kept(&self, last: &LastLink<'_>) -> List<SectionId, bool> {
        let kept = self.changes.kept.as_deref();
        let kept = kept.or_else(|| last.kept(self.key)).unwrap_or_default();
        kept.iter().map(|&k| k != 0).collect()
    }
}

/// Reads the object at `path` (kept for the process: the patch's objects
/// are read as the link reads them).
pub(super) fn read_object(path: &str) -> Result<Object, Declined> {
    let data: &'static [u8] = Box::leak(
        std::fs::read(path)
            .map_err(|e| format!("{path}: {e}"))?
            .into_boxed_slice(),
    );
    Ok(Object::parse(data).map_err(|e| format!("{path}: {e:?}"))?)
}

/// The member of library `library` named `name` (`library(member)`, as
/// its file is), the `ordinal`th of that name, parsed.
fn read_member(library: &str, name: &str, ordinal: u32) -> Result<Object, Declined> {
    let data = crate::inputs::read(Path::new(library)).map_err(|e| format!("{library}: {e}"))?;
    let archive =
        turbonop_archive::Archive::parse(data).map_err(|e| format!("{library}: {e:?}"))?;
    let ordinals = crate::resolve::member_ordinals(&archive);
    let m = archive
        .files()
        .find(|m| {
            format!("{library}({})", String::from_utf8_lossy(&m.name)) == name
                && ordinals.get(&m.header_offset).copied().unwrap_or(0) == ordinal
        })
        .ok_or_else(|| format!("{name}: not in its library"))?;
    let data = crate::resolve::member_bytes(&archive, library, &m)
        .map_err(|e| format!("{name}: {}", e.message))?;
    Ok(Object::parse(data).map_err(|e| format!("{name}: {e:?}"))?)
}

/// An object on the command line's key in the state (see
/// `incremental::object_key`): its path, no library, no member.
pub(super) fn key_of(path: &str) -> ObjectKey {
    crate::incremental::key_of(path, None, None)
}

/// The objects of the precompiled headers that the `changed` ones' types are
/// made with, but those that changed themselves.
pub(super) fn precompiled_headers(
    last: &LastLink<'_>,
    changed: &[ChangedObject],
) -> Result<Vec<ChangedObject>, Declined> {
    let mut headers: Vec<ChangedObject> = Vec::new();
    for r in changed {
        let Some(signature) = header_used(&r.object) else {
            continue;
        };
        // (A precompiled header compiled again: its object is one of the
        // changed ones, its types theirs.)
        if changed
            .iter()
            .any(|x| crate::incremental::pch_signature(&x.object) == Some(signature))
        {
            continue;
        }
        let known = last.state.pch.iter().find(|x| x.signature == signature);
        let known = known.ok_or("a precompiled header's object isn't known")?;
        let path = &known.path;
        if headers.iter().chain(changed).any(|x| x.path == *path) {
            continue;
        }
        // (A library member read from its library: by its name and its place
        // among the members of that name.)
        let (object, key, member) = match known.member {
            None => (read_object(path)?, key_of(path), None),
            Some((library, ordinal)) => {
                let (library_path, _) = last
                    .state
                    .libraries
                    .get(library as usize)
                    .ok_or("a precompiled header's library isn't known")?;
                (
                    read_member(library_path, path, ordinal)?,
                    crate::incremental::key_of(path, Some(library), Some(ordinal)),
                    Some(Member { library, ordinal }),
                )
            }
        };
        headers.push(ChangedObject {
            path: path.clone(),
            key,
            member,
            object,
            changes: Changes::default(),
        });
    }
    Ok(headers)
}

/// The signature of the precompiled header that `object`'s types are made
/// with: its `LF_PRECOMP`'s, the first type if there is one.
fn header_used(object: &Object) -> Option<u32> {
    let mut sections = object.sections.iter();
    let types = sections.find(|s| s.name(object) == b".debug$T")?;
    // (The section's signature, the record's length and kind; its start,
    // count, signature, and name.)
    let data = types.data(object);
    let kind = data.get(6..8)?;
    let signature = data.get(16..20)?;
    (kind == turbonop_codeview::types::leaf::LF_PRECOMP.to_le_bytes())
        .then(|| u32::from_le_bytes([signature[0], signature[1], signature[2], signature[3]]))
}
