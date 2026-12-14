//! What is said of symbols that nothing defines.

use super::Linker;
use super::file::{File, FileKind};
use super::names::shown_symbol;
use crate::diagnostic::{Code, Diagnostic};
use crate::object::SymbolKind;

/// The function of file `file` whose code first refers to global `g`
/// (its name), if a function does.
pub(super) fn referring_function(l: &Linker, file: u32, g: u32) -> Option<String> {
    let FileKind::Object {
        object, globals, ..
    } = &l.files.get(file as usize)?.kind
    else {
        return None;
    };
    for (s, section) in object.sections.iter().enumerate() {
        for rel in section.relocations(object) {
            let i = rel.symbol_table_index.get() as usize;
            if globals.get(i) != Some(&g) {
                continue;
            }
            let at = rel.virtual_address.get();
            let s = crate::n32(s);
            // The function symbol at or before the reference, in its
            // section.
            let f = object
                .symbols
                .iter()
                .filter(|sym| turbonop_coff::symbol_type::is_function(sym.ty))
                .filter_map(|sym| match sym.kind {
                    SymbolKind::Defined { section, value }
                    | SymbolKind::Local { section, value }
                        if section == s && value <= at =>
                    {
                        Some((value, sym.name(object)))
                    }
                    _ => None,
                })
                .max_by_key(|&(v, _)| v);
            // (The first reference decides, in the sections' order: one
            // from data (a table of functions) is LNK2001's, though a
            // function refers to it later.)
            return f.map(|(_, name)| shown_symbol(&String::from_utf8_lossy(name)));
        }
    }
    None
}

/// How the names begin that a precompiled header's object (`/Yc`) defines
/// and those that use it (`/Yu`) want by an `/INCLUDE` directive.
pub(super) const PRECOMPILED_HEADER: &[u8] = b"__@@_PchSym_";

/// link.exe's error for precompiled header symbol `name`, which nothing
/// defines: about the first object that wants it. (With /FORCE, the link
/// goes on.)
pub(super) fn precompiled_not_linked(l: &Linker, name: &[u8]) -> Diagnostic {
    let e = Diagnostic::error(
        Code::PRECOMPILED_HEADER_NOT_LINKED,
        "its precompiled header's object isn't in the link; the image may not work",
    )
    .forced_if(l.config.force_unresolved);
    let wants = |f: &&File| match &f.kind {
        FileKind::Object { object, .. } => object.directives.iter().any(|d| {
            matches!(d, crate::args::Arg::Option { name: option, value: Some(v), .. }
                if *option == crate::options::LinkOption::Include && v.as_bytes() == name)
        }),
        FileKind::Import { .. } => false,
    };
    match l.files.iter().find(wants) {
        Some(f) => e.about(&f.name),
        None => e,
    }
}
