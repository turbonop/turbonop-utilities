//! The PDB put in its file once it and the image are made: its GUID and age
//! given to both, and what the next incremental link needs of it kept.

use super::make::{MadeImage, Making};
use super::{Laps, Outcome};
use crate::ilk::{Ilk, kind};
use crate::incremental::{self, PdbKey};
use crate::output;
use crate::pdb::{BuiltPdb, PdbOut};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

/// The GSI state being written, on its own: waited for at the link's end.
pub(super) type GsiSaving = JoinHandle<Result<(), String>>;

/// Writes `pdb`, and its GUID and age into the image, whose CodeView record
/// has them at `guid_at`.
pub(super) fn write(
    making: &Making<'_>,
    pdb: BuiltPdb,
    image: &mut MadeImage,
    guid_at: Option<usize>,
    laps: &mut Laps,
    out: &mut Outcome,
) -> Option<GsiSaving> {
    let config = &making.resolved.config;
    let path = making.pdb_path;
    let BuiltPdb {
        mut written,
        file,
        warnings,
        hashes,
        module_globals,
        last,
        kept_globals,
        gsi,
        gsi_changes: _,
        servers: _,
    } = pdb;
    out.diagnostics.extend(warnings);
    // One GUID for both: with /Brepro the image's hash's (as link.exe's),
    // else the PDB's contents' (known once it is written).
    let (result, guid, age) = match &mut written {
        PdbOut::Whole(written) => {
            if config.repro
                && let Some(at) = guid_at
            {
                written.set_guid(image.guid(at));
            }
            let len = written.len();
            // (Its streams written as they were made: the rest, then the file
            // put in its place. Else by parts, unbuffered; where that can't
            // be, through a mapping.)
            let result = match &file {
                Some(f) if written.written_ahead() => {
                    written.write_rest().and_then(|()| f.finish(len as u64))
                }
                // (One that can't be replaced, a debugger having it open: not
                // written twice to find that out.)
                _ => match output::cannot_replace(path) {
                    Some(e) => Err(e),
                    None => write_by_parts(path, written).or_else(|_| {
                        output::write_by(path, len, &mut |views| written.write_into(views))
                    }),
                },
            };
            (result, written.guid, written.age)
        }
        // (The last PDB updated in place: its GUID kept, its age the next.)
        PdbOut::Updated(u) => {
            // (What the `.ilk` describes is written over.)
            let begun = making.ilk.map_or(Ok(()), |f| f.begin());
            let result = begun.and_then(|()| output::write_updates(path, u.len, &u.writes));
            (result, u.guid, u.age)
        }
    };
    // (With /Brepro, the GUID is the image's own already.)
    if let Some(at) = guid_at {
        image.put(at, &guid);
        image.put(at + 16, &age.to_le_bytes());
    }
    laps.lap("PDB written: the file", out);
    if result.is_err() {
        out.diagnostics.push(output::cannot_write_pdb(path));
    } else {
        match crate::stripped::write(config, path) {
            Ok(stripped) => out.files.extend(stripped),
            Err(e) => out.diagnostics.push(e),
        }
        out.files.push(path.to_owned());
    }
    let mut gsi_saving = None;
    if let Some(ilk) = making.ilk {
        let key = PdbKey { guid, age };
        let saved = incremental::save_hashes(&ilk.side(kind::HASHES), key, &hashes, last);
        laps.lap("PDB written: records' hashes kept", out);
        let saved = saved.and_then(|()| {
            incremental::save_globals(
                &ilk.side(kind::GLOBALS),
                key,
                &module_globals,
                last.map(|(k, _)| k),
                kept_globals,
            )
        });
        gsi_saving = gsi.map(|g| save_gsi(ilk, key, g));
        if let Err(e) = saved {
            crate::tell(&format!("turbonop-link: {}: {e}", path.display()));
        }
    }
    laps.lap("PDB written: hashes and globals kept", out);
    gsi_saving
}

fn save_gsi(ilk: &Arc<Ilk>, key: PdbKey, state: incremental::GsiState) -> GsiSaving {
    let side = ilk.side(kind::GSI);
    std::thread::spawn(move || {
        incremental::save_gsi(&side, key, &state)
            .map_err(|e| format!("turbonop-link: the GSI's state: {e}"))
    })
}

/// Writes the PDB `written` to `path` by parts, unbuffered (see
/// [`crate::output::PartWriter`]): its content's GUID, unless it was given
/// one, from the parts' hashes as they are written, and the parts it is in
/// written again.
fn write_by_parts(path: &Path, written: &mut turbonop_pdb_write::Written) -> std::io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use turbonop_pdb_write::{GUID_UNIT, PART, part_hash};
    let writer = output::PartWriter::create(path, written.len(), PART)?;
    let content = written.guid_from_content();
    let mut written_all = || -> std::io::Result<()> {
        let filler = written.filler();
        let hashes: Vec<AtomicU64> = (0..written.len().div_ceil(GUID_UNIT))
            .map(|_| AtomicU64::new(0))
            .collect();
        writer.write(None, &|i, dst| {
            filler.fill(i, dst);
            if content {
                for (k, unit) in dst.chunks(GUID_UNIT).enumerate() {
                    let u = i * (PART / GUID_UNIT) + k;
                    hashes[u].store(part_hash(u, unit), Ordering::Relaxed);
                }
            }
        })?;
        drop(filler);
        if content {
            let hashes: Vec<u64> = hashes.into_iter().map(AtomicU64::into_inner).collect();
            let again = written.set_content_guid(&hashes);
            let filler = written.filler();
            writer.write(Some(&again), &|i, dst| filler.fill(i, dst))?;
        }
        Ok(())
    };
    match written_all() {
        Ok(()) => writer.finish(),
        Err(e) => {
            writer.abandon();
            Err(e)
        }
    }
}
