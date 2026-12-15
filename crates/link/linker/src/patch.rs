//! A patch relink: the changed objects on the command line linked alone,
//! against the last link's state and symbol table, into the last image and
//! PDB, in place, without this link's resolution or layout. (See the design,
//! "What is left is the front half".)
//!
//! [`relink`] has its steps: what the last link left is read ([`last_link`]);
//! what changed is found ([`changes`]), and where it goes ([`place`]); every
//! byte to write is planned ([`plan`]); only then is anything written
//! ([`image`]), and the state saved for the next ([`save`]). Until that a
//! patch that can't be made is [`Declined`], and the last link's files are as
//! they were.

mod base_relocations;
mod changes;
mod counts;
mod function_table;
mod image;
mod last_link;
mod objects;
mod patcher;
mod pdb;
mod place;
mod plan;
mod removal;
mod reshaped;
mod save;
mod walk;

use crate::config::Config;
use crate::diagnostic::Diagnostic;
use crate::ilk::{Ilk, kind};
use crate::incremental::PdbKey;
use crate::index::List;
use crate::pdb::PdbOut;
use crate::resolve::{File, FileKind};
use last_link::LastLink;
use objects::ChangedObject;
use save::{Moved, ObjectRecords, Saving};
use std::path::Path;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

/// What a patch relink did (see [`relink`]).
pub struct Patched {
    /// How many objects it patched in.
    pub changed: usize,
    /// The PDB's warnings.
    pub warnings: Vec<Diagnostic>,
}

/// Why a patch wasn't made.
#[derive(Debug)]
pub enum NotPatched {
    Declined(Declined),
    Failed(Failed),
}

/// Why a patch can't be made: nothing is written, and the link links as it
/// would.
#[derive(Debug)]
pub struct Declined(String);

/// What went wrong as a patch was written: the image and the PDB are neither
/// the last link's nor this one's.
#[derive(Debug)]
pub struct Failed(String);

impl std::fmt::Display for NotPatched {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (NotPatched::Declined(Declined(why)) | NotPatched::Failed(Failed(why))) = self;
        f.write_str(why)
    }
}

impl From<Declined> for NotPatched {
    fn from(why: Declined) -> NotPatched {
        NotPatched::Declined(why)
    }
}

impl From<Failed> for NotPatched {
    fn from(why: Failed) -> NotPatched {
        NotPatched::Failed(why)
    }
}

impl From<String> for Declined {
    fn from(why: String) -> Declined {
        Declined(why)
    }
}

impl From<&str> for Declined {
    fn from(why: &str) -> Declined {
        Declined(why.to_owned())
    }
}

/// What can't be read can't be patched.
impl From<std::io::Error> for Declined {
    fn from(e: std::io::Error) -> Declined {
        Declined(e.to_string())
    }
}

impl From<&str> for Failed {
    fn from(why: &str) -> Failed {
        Failed(why.to_owned())
    }
}

impl From<std::io::Error> for Failed {
    fn from(e: std::io::Error) -> Failed {
        Failed(e.to_string())
    }
}

/// Bytes to write into the image: where in its file, and what.
type Write = (usize, Vec<u8>);

/// The steps' times, said if they're asked for.
struct Laps {
    said: bool,
    step: Instant,
}

impl Laps {
    /// Ends a step, `what`.
    fn lap(&mut self, what: &str) {
        if self.said {
            let ms = self.step.elapsed().as_secs_f64() * 1e3;
            crate::tell(&format!("turbonop-link:   patch, {what}: {ms:.1} ms"));
        }
        self.step = Instant::now();
    }
}

/// Patches the last link's image (`image`) and PDB (`pdb`) for a link of
/// `config` begun at `started`, if what changed since can be patched in.
pub fn relink(
    config: &Config,
    image: &Path,
    pdb: &Path,
    started: SystemTime,
) -> Result<Patched, NotPatched> {
    let mut laps = Laps {
        said: config.time_detail,
        step: Instant::now(),
    };
    if config.map.is_some() {
        return Err(Declined::from("a map, which a patch doesn't write").into());
    }
    let ilk = Arc::new(Ilk::open(&config.ilk_path(image)));
    // (The GSI's state read meanwhile: the PDB's step needs it.)
    let gsi_ahead = {
        let (pdb, side) = (pdb.to_path_buf(), ilk.side(kind::GSI));
        turbonop_par::aside(move || crate::incremental::load_gsi_beside(&pdb, &side))
    };
    let last = LastLink::read(config, image, pdb, started, ilk)?;
    laps.lap("state read");
    let (mut found, mut references) = changes::find(&last, &mut laps)?;
    let mut file = image::LastImage::open(image)?;
    let plan = plan::plan(&last, &found, &mut references, &mut file, &mut laps)?;
    let headers = objects::precompiled_headers(&last, &found.objects)?;
    laps.lap("precompiled headers' objects read");

    // The PDB: updated in place for the changed objects.
    let changed = found.objects.len();
    let objects = std::mem::take(&mut found.objects);
    let records = ObjectRecords::of(&objects, &last);
    let files: Vec<File> = objects
        .into_iter()
        .chain(headers)
        .map(|object| as_file(object, &last))
        .collect();
    // (With /Brepro, the time too, as link.exe's patch has it: the image's
    // hash would take reading all of it.)
    let stamp = crate::write::time_now();
    let gsi = gsi_ahead.join().ok().flatten();
    laps.lap("the GSI's state waited for");
    let making = pdb::Making {
        last: &last,
        patcher: &plan.patcher,
        files: &files,
        changed,
        path: pdb,
        time_stamp: stamp,
        removed_member: found.removed.as_ref().and_then(|removed| removed.member),
    };
    let mut built = pdb::make(&making, gsi, &mut laps)?;
    let PdbOut::Updated(update) = &built.written else {
        return Err(Declined::from("the PDB isn't an update").into());
    };
    let (guid, age) = (update.guid, update.age);
    let key = PdbKey { guid, age };
    let moved = Moved::of(plan.patcher, plan.rooms_taken, plan.aliases);

    // What the `.ilk` describes is written over from here.
    let mut file = file.begin(&last.ilk)?;
    let servers = Saving::servers(&mut built, last.ilk.side(kind::SERVERS), key);
    file.write_all(&plan.writes)?;
    laps.lap("the image's sections written");
    write_pdb(config, pdb, &built)?;
    laps.lap("the PDB written");
    let gsi = Saving::gsi(&mut built, last.ilk.side(kind::GSI), key);
    if let Some(padding) = plan.rich_padding {
        file.move_pe_header(padding)?;
    }
    // (With /Brepro, the file header's alone, as link.exe's patch: the debug
    // directory's stamps and hash stay the full link's.)
    file.identify(stamp, !config.repro, &guid, age)?;
    drop(file);
    laps.lap("image and PDB written");

    // (What isn't saved of the PDB, the next link makes again.)
    let unsaved =
        |e: std::io::Error| crate::tell(&format!("turbonop-link: {}: {e}", pdb.display()));
    let saved = save::save_pdb_state(&last, &mut built, key).and_then(|()| servers.join());
    saved.unwrap_or_else(unsaved);
    laps.lap("side files written");
    let ilk = last.ilk.clone();
    save::save(last, &records, found, references, moved, &mut laps)?;
    gsi.join().unwrap_or_else(unsaved);
    laps.lap("the GSI's state written");
    // (All of it the `.ilk`'s at once: its new directory, then its
    // superblock.)
    ilk.commit().map_err(Failed::from)?;
    laps.lap("the .ilk committed");
    Ok(Patched {
        changed,
        warnings: (config.repro.then(repro_patched).into_iter())
            .chain(built.warnings)
            .collect(),
    })
}

/// `changed`, as the PDB's maker takes it.
fn as_file(changed: ChangedObject, last: &LastLink<'_>) -> File {
    let kept = changed.kept(last);
    File {
        name: changed.path,
        kind: FileKind::Object {
            object: changed.object,
            globals: List::default(),
            kept,
        },
        idata: None,
        library: changed.member.map(|m| m.library),
        member: None,
        member_ordinal: changed.member.map(|m| m.ordinal),
    }
}

/// Writes the updated PDB, and its stripped copy if the command line asks for
/// one.
fn write_pdb(config: &Config, pdb: &Path, built: &crate::pdb::BuiltPdb) -> Result<(), Failed> {
    if let PdbOut::Updated(update) = &built.written {
        crate::output::write_updates(pdb, update.len, &update.writes)?;
        if config.time_detail {
            let bytes: usize = update.writes.iter().map(|w| w.bytes.len()).sum();
            crate::tell(&format!(
                "turbonop-link:   patch, the PDB's writes: {} of {bytes} bytes",
                update.writes.len()
            ));
        }
    }
    crate::stripped::write(config, pdb).map_err(|e| Failed(e.message))?;
    Ok(())
}

/// What a patch under `/Brepro` says: its image's time stamp is no hash.
fn repro_patched() -> Diagnostic {
    Diagnostic::warning(
        None,
        "/Brepro: the image was patched, so its time stamp is the time of this link and not a hash of its contents; a full link makes it reproducible again",
    )
}
