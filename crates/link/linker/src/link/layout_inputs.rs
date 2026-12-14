//! What the layout takes beside the resolved inputs: what is kept whatever
//! refers to it, the exports, the resources, and `/ORDER`'s order.

use super::{Outcome, Stage, Stopped};
use crate::diagnostic::{Code, Diagnostic};
use crate::exports;
use crate::pdb_sources::SourceFile;
use crate::resolve::{self, Resolved};
use std::path::Path;

/// Each ordered function's section (file, section), and its place.
pub(super) type Order = turbonop_hash::Map<(u32, u32), u32>;

/// The symbols whose sections are kept whatever refers to them: the entry
/// point, `/INCLUDE`'s, what Windows reads, and the exports.
pub(super) fn roots(resolved: &Resolved) -> Vec<u32> {
    let mut roots: Vec<u32> = resolved.entry.into_iter().collect();
    let machine = resolved.config.target_machine();
    let own = [
        machine.symbol(b"_load_config_used"),
        machine.symbol(b"_tls_used"),
    ];
    for name in resolved
        .config
        .includes
        .iter()
        .map(String::as_bytes)
        .chain(own.iter().map(Vec::as_slice))
    {
        if let Some(g) = resolved.names.get(name) {
            roots.push(g);
        }
    }
    for e in &resolved.config.exports {
        let name = exports::target(e);
        if let Some(g) = resolved.names.get(name.as_bytes()) {
            roots.push(g);
        }
    }
    roots
}

/// The `.res` files' resources and the manifest's, as one section; the
/// manifest written beside the image, if it isn't in it.
pub(super) fn resources(
    resolved: &Resolved,
    path: &Path,
    out: &mut Outcome,
) -> Stage<Option<crate::resources::Rsrc>> {
    let mut all = Vec::new();
    for (source, (name, data)) in resolved.resources.iter().enumerate() {
        match crate::resources::parse_res(data) {
            Ok(r) => all.extend(r.into_iter().map(|mut r| {
                r.source = crate::n32(source);
                r
            })),
            Err(m) => {
                out.diagnostics.push(Diagnostic::error(
                    Code::CANNOT_CONVERT_TO_OBJECT,
                    format!("can't turn this into an object, as it is damaged: {name}: {m}"),
                ));
                return Err(Stopped);
            }
        }
    }
    // The manifest: written beside the image, or one of its resources.
    let mut res_files = resolved.resources.len();
    let manifest = crate::manifest::make(&resolved.config, path);
    if manifest.is_ok() {
        (out.files).extend(crate::manifest::side_by_side(&resolved.config, path));
    }
    match manifest {
        Ok(Some(embedded)) => {
            res_files += 1;
            all.push(embedded);
        }
        Ok(None) => {}
        Err(e) => {
            out.diagnostics.push(e);
            return Err(Stopped);
        }
    }
    if res_files == 0 {
        return Ok(None);
    }
    match crate::resources::plan(all) {
        Ok(mut r) => {
            r.files_merged = crate::n32(res_files - 1);
            Ok(Some(r))
        }
        Err(m) => {
            out.diagnostics
                .push(Diagnostic::error(Code::CANNOT_CONVERT_TO_OBJECT, m));
            Err(Stopped)
        }
    }
}

/// The `/NATVIS` and `/SOURCELINK` files, for the PDB, if there is one.
pub(super) fn pdb_sources(resolved: &Resolved, out: &mut Outcome) -> Stage<Vec<SourceFile>> {
    if resolved.config.debug == crate::config::Debug::None {
        return Ok(Vec::new());
    }
    crate::pdb_sources::read(&resolved.config.pdb_sources).map_err(|e| {
        out.diagnostics.push(e);
        Stopped
    })
}

/// `/ORDER`'s order: nothing in it, without one.
pub(super) fn order(resolved: &Resolved, out: &mut Outcome) -> Stage<Order> {
    let Some(file) = &resolved.config.order else {
        return Ok(Order::default());
    };
    function_order(resolved, file, &mut out.diagnostics).map_err(|m| {
        out.diagnostics
            .push(Diagnostic::error(Code::CANNOT_OPEN_FILE, m));
        Stopped
    })
}

/// `/ORDER:@file`'s order: each named function's section (file, section)
/// and its place in the file. A line is a name, a `;` starts a comment. A name nothing defines is LNK4037, one
/// whose section isn't a COMDAT LNK4065, as link.exe warns (and ignores
/// them).
fn function_order(
    r: &Resolved,
    file: &Path,
    diagnostics: &mut Vec<Diagnostic>,
) -> Result<Order, String> {
    let text =
        std::fs::read(file).map_err(|e| format!("cannot open file '{}': {e}", file.display()))?;
    let text = crate::args::decode_text(&text);
    let mut order = Order::default();
    // (About the order file, as the command line names it.)
    let mut warn = |code: Code, message| {
        let warning = Diagnostic::warning(code, message);
        diagnostics.push(warning.about_as_given(&file.display().to_string()));
    };
    let is_comdat = |(file, section): (u32, u32)| match &r.files[file as usize].kind {
        resolve::FileKind::Object { object, .. } => {
            object.sections[section as usize].comdat.is_some()
        }
        resolve::FileKind::Import { .. } => false,
    };
    // (A `;` starts a comment, wherever in its line it is.)
    let names = text
        .lines()
        .map(|l| l.split(';').next().unwrap_or(l).trim())
        .filter(|l| !l.is_empty());
    for name in names {
        // (x86's C names without their underscore; C++'s and fastcall's as
        // they are.)
        let name = match r.config.machine {
            Some(crate::config::Machine::X86) if !name.starts_with(['?', '@']) => {
                format!("_{name}")
            }
            _ => name.to_owned(),
        };
        let place = r.names.get(name.as_bytes()).and_then(|g| {
            let mut g = g;
            for _ in 0..64 {
                match r.globals[g as usize].def {
                    resolve::Def::Alias(t) => g = t,
                    resolve::Def::Section { file, section, .. } => return Some((file, section)),
                    _ => return None,
                }
            }
            None
        });
        match place {
            Some(p) if is_comdat(p) => {
                let n = crate::n32(order.len());
                order.entry(p).or_insert(n);
            }
            Some(_) => warn(
                Code::ORDERED_NAME_CANNOT_MOVE,
                format!("'{name}' is listed in the order file, but can't be moved"),
            ),
            None => warn(
                Code::ORDERED_NAME_NOT_FOUND,
                format!("'{name}' is listed in the order file, but isn't in the link"),
            ),
        }
    }
    Ok(order)
}
