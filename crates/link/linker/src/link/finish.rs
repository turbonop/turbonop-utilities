//! A link's end: what was made in memory written to its files, once
//! nothing is known to rule the image out.

use super::make::{Made, MadeImage, MadeState, Making, map_path};
use super::{Laps, Outcome, Stage, Stopped, codeview_guid_at, pdb_file};
use crate::diagnostic::{Code, Diagnostic};
use crate::export_files::{export_object_out_differs, write_export_files};
use crate::ilk::kind;
use crate::write::Image;
use crate::{exports, incremental, output};

/// Writes the PDB, the map, the image, the import library and export object,
/// and the state for the next link, in that order, as link.exe does.
pub(super) fn write(making: &Making<'_>, made: Made, laps: &mut Laps, out: &mut Outcome) -> Stage {
    let &Making {
        resolved,
        path,
        ilk,
        ..
    } = making;
    let config = &resolved.config;
    let Made {
        layout,
        image: mut made_image,
        pdb,
        state,
        map_body,
        map_file,
        unordered,
    } = made;
    laps.lap("write (and PDB)", out);
    // What ends the link without an image: known before the PDB is put in
    // its place, so that the last link's two stay together. (A warning `/WX`
    // makes an error does: nothing is written.)
    let exported_too_many = (layout.exports.as_ref()).is_some_and(exports::are_too_many);
    let stops = |d: &Diagnostic| d.is_error() || config.makes_an_error_of(d);
    let locked = output::cannot_replace(path);
    let no_image = exported_too_many
        || unordered.is_some()
        || locked.is_some()
        || made_image.problems.iter().any(stops)
        || out.diagnostics.iter().any(stops);
    let mut gsi_saving = None;
    match pdb {
        Some(Ok(pdb)) if no_image => out.diagnostics.extend(pdb.warnings),
        Some(Ok(pdb)) => {
            let guid_at = codeview_guid_at(&layout);
            gsi_saving = pdb_file::write(making, pdb, &mut made_image, guid_at, laps, out);
        }
        Some(Err(wrong)) => out.diagnostics.extend(wrong),
        None => {}
    }
    if let Some(map_path) = map_path(config, path)
        && !no_image
    {
        let image = Image::new(resolved, &layout);
        let header = image.map_header(&made_image.bytes, path);
        // (Written already but for its header, if it could be; else whole,
        // here.)
        let placed = map_file.is_some_and(|file| file.finish(&map_path, &header));
        let written = if placed {
            Ok(())
        } else {
            let body = map_body.unwrap_or_else(|| image.map_body(path));
            let mut text = header;
            text.reserve(body.len());
            for part in body.parts() {
                text.extend_from_slice(part);
            }
            output::write_whole(&map_path, &text)
        };
        match written {
            Ok(()) => out.files.push(map_path),
            Err(e) => out.diagnostics.push(cannot_open(&map_path, &e)),
        }
        laps.lap("map", out);
    }
    report_problems(std::mem::take(&mut made_image.problems), out);
    if let Some(f) = unordered {
        out.diagnostics.push(
            Diagnostic::error(
                Code::BAD_FUNCTION_TABLE,
                "the object's function table (.pdata) is damaged or out of order",
            )
            .about_as_given(&resolved.files[f].name),
        );
    }
    if exported_too_many {
        out.diagnostics.push(exports::too_many());
    }
    if out.diagnostics.iter().any(stops) {
        return Err(Stopped);
    }
    let written = match locked {
        Some(e) => Err(e),
        None => write_image(making, made_image),
    };
    if let Err(e) = written {
        out.diagnostics.push(cannot_open(path, &e));
        return Err(Stopped);
    }
    out.files.push(path.to_owned());
    laps.lap("output", out);
    // The import library, for a DLL (or anything exporting), and link.exe's
    // line about it, where its exports pass ended.
    if let Some(t) = &layout.exports {
        match write_export_files(config, t, path, &mut out.files) {
            Ok(note) => {
                let at = resolved.creating_library_at.min(out.diagnostics.len());
                let differs = export_object_out_differs(config, path);
                out.diagnostics.splice(
                    at..at,
                    note.map(Diagnostic::note).into_iter().chain(differs),
                );
                laps.lap("import library and export object", out);
            }
            Err(e) => {
                out.diagnostics.push(e);
                return Err(Stopped);
            }
        }
    }
    if let Some(state) = state {
        write_state(making, state);
        laps.lap("incremental state", out);
    }
    if let Some(h) = gsi_saving {
        if let Ok(Err(m)) = h.join() {
            crate::tell(&m);
        }
        laps.lap("GSI state written", out);
    }
    // (All of the state the `.ilk`'s at once: its new directory, then its
    // superblock. Not if the image wasn't written: it's the last link's. Nor
    // if `/WX` makes an error of a warning: the next link, a full one, says
    // it again.)
    let warned = (out.diagnostics.iter()).any(|d| config.makes_an_error_of(d));
    if let Some(f) = ilk.filter(|_| !warned) {
        if let Err(e) = f.commit() {
            let file = config.ilk_path(path);
            crate::tell(&format!("turbonop-link: {}: {e}", file.display()));
        }
        laps.lap(".ilk committed", out);
    }
    out.written = true;
    Ok(())
}

fn cannot_open(file: &std::path::Path, e: &std::io::Error) -> Diagnostic {
    Diagnostic::error(
        Code::CANNOT_OPEN_FILE,
        format!("cannot open file '{}': {e}", file.display()),
    )
}

/// Says what is wrong with the image's fixups: to the first fatal one, where
/// link.exe stops; LNK1165 after errors that aren't.
fn report_problems(problems: Vec<Diagnostic>, out: &mut Outcome) {
    let refused = problems.iter().any(|p| p.code.is_some() && p.is_error());
    if let Some(fatal) = problems.iter().find(|p| p.is_fatal()) {
        out.diagnostics.push(fatal.clone());
    } else {
        out.diagnostics.extend(problems);
    }
    if refused && out.diagnostics.last().is_none_or(|last| !last.is_fatal()) {
        out.diagnostics.push(Diagnostic::error(
            Code::BAD_FIXUPS,
            "no image made, because of the relocation errors above",
        ));
    }
}

/// Puts the image in its file: one held, in its place; in the incremental
/// layout, the pages that changed alone.
fn write_image(making: &Making<'_>, image: MadeImage) -> std::io::Result<()> {
    let config = &making.resolved.config;
    // (The checksum among what a held image is finished with, updated as its
    // words were.)
    let mut bytes = match (image.held, image.bytes) {
        (Some(held), _) => return held.finish(),
        (None, bytes) => bytes,
    };
    // The checksum, last (link.exe's `CheckSumMappedFile`).
    if config.needs_checksum() {
        let at = crate::checksum::checksum_offset(&bytes);
        let sum = crate::checksum::checksum(&bytes);
        bytes[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    }
    if config.incremental_layout() {
        output::write_changed(making.path, &bytes)
    } else {
        output::write(making.path, &bytes)
    }
}

/// Writes the incremental layout's state, for the next link: last, so that
/// it never describes an image not written.
fn write_state(making: &Making<'_>, state: MadeState) {
    let Some(f) = making.ilk else {
        return;
    };
    let MadeState { mut encoded, saved } = state;
    // (The image's stamp, as written: a patch patches only that image.)
    incremental::set_image_stamp(&mut encoded, incremental::stamp_of(making.path));
    if let Err(e) = f.side(kind::STATE).write(&encoded) {
        crate::tell(&format!("turbonop-link: the incremental state: {e}"));
    }
    // (A state written whole: no overlay.)
    f.side(kind::OVERLAY).remove();
    // (The symbol table and references: written with the PDB.)
    if let Err(m) = saved {
        crate::tell(&m);
    }
}
