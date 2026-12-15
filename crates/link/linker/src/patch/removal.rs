//! What removing an object from a link means for the rest of it.

use super::Declined;
use crate::identity::{NameHash, ObjectKey};
use crate::incremental::{ObjectReferences, References};

/// What removing an object means (see [`removal`]): its
/// references (taken out of the link's), the names that go with it, and
/// the names whose copies another object's take over (that object's key,
/// the name).
pub(super) struct Removal {
    pub gone: ObjectReferences,
    pub names_gone: Vec<NameHash>,
    pub takeovers: Vec<(ObjectKey, NameHash)>,
}

/// Whether a patch may remove the object `key` (`label` in messages), the
/// command line having `objects` objects: nothing left refers to what only
/// its copy gave the image (another command-line object's COMDAT copy may
/// take over), nothing it alone pulled in from a library loses its reason
/// to be there, and its sections are droppable. Its references are taken
/// out of `refs` (the later objects' orders one less).
pub(super) fn removal(
    refs: &mut References,
    key: ObjectKey,
    label: &str,
    objects: u32,
) -> Result<Removal, Declined> {
    let p = label;
    let i = refs
        .index_of(key)
        .ok_or_else(|| format!("{p}: removed, but not in the references"))?;
    let gone = refs.objects.remove(i);
    // (Each name it defined: its copy the image's if no object before it
    // defines it too (the first copy stands). Then nothing may refer to
    // it; another object's copy, if any, takes over; else the name goes.)
    let mut names_gone: Vec<NameHash> = Vec::new();
    let mut takeovers: Vec<(ObjectKey, NameHash)> = Vec::new();
    for n in &gone.defines {
        let earlier = refs
            .objects
            .iter()
            .any(|o| o.order < gone.order && o.defines.binary_search(n).is_ok());
        if earlier {
            continue;
        }
        // (Another object's copy, which the link discarded: the first of
        // them, in the walk's order, a full link's now.)
        let successor = refs
            .objects
            .iter()
            .filter(|o| o.defines.binary_search(n).is_ok())
            .min_by_key(|o| o.order);
        if let Some(s) = successor {
            if s.order >= objects {
                return Err(format!(
                    "{p}: removed, and a library member's copy of what it defined would take over"
                )
                .into());
            }
            takeovers.push((s.key, *n));
            continue;
        }
        if refs.objects.iter().any(|o| o.refers_to(n)) {
            return Err(
                format!("{p}: removed, but what it defined is referred to elsewhere").into(),
            );
        }
        names_gone.push(*n);
    }
    for n in &gone.names {
        let a_members = refs
            .objects
            .iter()
            .any(|o| o.order >= objects && o.defines.binary_search(n).is_ok());
        if a_members
            && !refs
                .objects
                .iter()
                .any(|o| o.names.binary_search(n).is_ok())
        {
            return Err(
                format!("{p}: removed, and a library member it alone referred to with it").into(),
            );
        }
    }
    if gone
        .kept
        .iter()
        .zip(&gone.plain)
        .any(|(&k, &plain)| k && !plain)
    {
        return Err(format!("{p}: removed, with a section of a table").into());
    }
    for o in &mut refs.objects {
        if o.order > gone.order {
            o.order -= 1;
        }
    }
    // (Each name it gave as a weak external: the image's still if another
    // object defines it, or gives it too; else gone, if nothing refers to
    // it.)
    for n in &gone.weaks {
        if refs
            .objects
            .iter()
            .any(|o| o.defines.binary_search(n).is_ok() || o.weaks.binary_search(n).is_ok())
        {
            continue;
        }
        if refs
            .objects
            .iter()
            .any(|o| o.names.binary_search(n).is_ok())
        {
            return Err(format!(
                "{p}: removed, but a weak external it gave is referred to elsewhere"
            )
            .into());
        }
        names_gone.push(*n);
    }
    Ok(Removal {
        gone,
        names_gone,
        takeovers,
    })
}
