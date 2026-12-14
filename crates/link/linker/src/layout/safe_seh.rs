//! x86's SafeSEH table: the handlers the objects name.

use crate::object::{SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};

/// Whether an object is SafeSEH-compatible, as link.exe judges it: its
/// `@feat.00` has bit 0, or it has no code (a data-only object without
/// `@feat.00` is).
pub fn safe_seh_compatible(object: &crate::object::Object) -> bool {
    object.has_feature(turbonop_coff::object_features::SAFE_SEH)
        || !object
            .sections
            .iter()
            .any(|s| s.characteristics & scn::CNT_CODE != 0)
}

/// x86's SafeSEH handlers, if the image is a SafeSEH image: x86, not
/// `/SAFESEH:NO`, and every object (an import library's pieces aside)
/// compatible ([`safe_seh_compatible`]). The handlers are what the
/// objects' `.sxdata` sections name (each entry a symbol's index in its
/// object), where they are in the image (a chunk and an offset), each
/// once: a handler not in the image (its section dropped) isn't listed.
pub(super) fn safe_seh(r: &Resolved, section_chunks: &[Vec<u32>]) -> Option<Vec<(u32, u32)>> {
    if !r.config.target_machine().is_x86() || r.config.safe_seh == Some(false) {
        return None;
    }
    let objects = || {
        r.files
            .iter()
            .enumerate()
            .filter_map(|(f, file)| match &file.kind {
                FileKind::Object {
                    object, globals, ..
                } if file.idata.is_none() => Some((f, object, globals)),
                _ => None,
            })
    };
    if !objects().all(|(_, object, _)| safe_seh_compatible(object)) {
        return None;
    }
    let chunk_of = |f: usize, s: u32| {
        section_chunks
            .get(f)
            .and_then(|c| c.get(s as usize))
            .copied()
            .filter(|&c| c != u32::MAX)
    };
    let mut handlers: Vec<(u32, u32)> = Vec::new();
    let mut seen: turbonop_hash::Set<(u32, u32)> = turbonop_hash::Set::default();
    for (f, object, globals) in objects() {
        // (Information for the linker: one of ordinary data is only data.)
        for sec in object
            .sections
            .iter()
            .filter(|s| s.name(object) == b".sxdata" && s.characteristics & scn::LNK_INFO != 0)
        {
            for entry in sec.data(object).as_chunks::<4>().0 {
                let i = u32::from_le_bytes(*entry) as usize;
                let at = match object.symbols.get(i).map(|s| s.kind) {
                    Some(
                        SymbolKind::Local { section, value }
                        | SymbolKind::Defined { section, value },
                    ) => chunk_of(f, section).map(|c| (c, value)),
                    Some(SymbolKind::Undefined | SymbolKind::Weak { .. }) => {
                        let g = globals
                            .get(i)
                            .copied()
                            .filter(|&g| g != crate::resolve::NONE);
                        match g.map(|g| r.globals[r.definition(g) as usize].def) {
                            Some(Def::Section {
                                file,
                                section,
                                value,
                            }) => chunk_of(file as usize, section).map(|c| (c, value)),
                            _ => None,
                        }
                    }
                    _ => None,
                };
                if let Some(h) = at
                    && seen.insert(h)
                {
                    handlers.push(h);
                }
            }
        }
    }
    Some(handlers)
}
