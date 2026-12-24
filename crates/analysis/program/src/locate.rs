//! Finding a module's image file from what a crash dump recorded of it
//! (its [`ImageKey`]): on this machine where it was loaded from or in the
//! symbol directories, else from the symbol servers. A file is used only
//! if it is the image the key names (its time stamp and size, build ID,
//! or UUID; in a universal file, the slice with the UUID).
//!
//! [`find_images`] finds many at once, as a dump needs: the local
//! candidates checked on every core, then what's left fetched in batches,
//! every module's first server at once, then the next for those still
//! missing.

use std::ops::Range;
use std::path::{Path, PathBuf};

use turbonop_mmap::Mmap;

pub use crate::server::ImageKey;
use crate::server::{self, Location, Servers};

/// An image found.
#[derive(Debug)]
pub struct FoundImage {
    /// Where: a file's path, or a server's URL (kept in memory).
    pub path: PathBuf,
    /// Its file's bytes.
    pub data: Mmap,
    /// The image's bytes within them (all of them, but for a universal
    /// file's slice).
    pub slice: Range<usize>,
}

impl FoundImage {
    /// The image's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.data[self.slice.clone()]
    }
}

/// Where an image wasn't found, and why, for each place tried.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NotFound {
    /// Each place tried, and why it wasn't there ("(not found)", "(not
    /// this image)", "(not there)").
    pub tried: Vec<String>,
}

/// The places on this machine to look for an image: `hints` first (where
/// the dump says it was loaded from, beside the dump), then each symbol
/// directory laid out as a symbol store (`name/<index>/name`) and flat.
pub fn local_candidates(key: &ImageKey, hints: &[PathBuf], dirs: &[PathBuf]) -> Vec<PathBuf> {
    let name = key.name();
    let mut out: Vec<PathBuf> = hints.to_vec();
    if !name.is_empty() && !name.contains("..") {
        let index = key.index();
        for d in dirs {
            out.push(d.join(name).join(&index).join(name));
            let lower = name.to_ascii_lowercase();
            if lower != name {
                out.push(d.join(&lower).join(&index).join(&lower));
            }
            out.push(d.join(name));
        }
    }
    out.dedup();
    out
}

/// The symbol directories, and the servers' cache.
fn symbol_dirs(servers: &Servers) -> Vec<PathBuf> {
    let mut dirs = turbonop_debuginfo::symbol_dirs();
    if let Some(c) = &servers.cache
        && !dirs.contains(c)
    {
        dirs.push(c.clone());
    }
    dirs
}

/// Looks for an image on this machine only.
pub fn find_local(key: &ImageKey, hints: &[PathBuf]) -> Result<FoundImage, NotFound> {
    let servers = server::servers();
    find_local_in(key, hints, &symbol_dirs(&servers))
}

fn find_local_in(
    key: &ImageKey,
    hints: &[PathBuf],
    dirs: &[PathBuf],
) -> Result<FoundImage, NotFound> {
    let mut tried = Vec::new();
    for p in local_candidates(key, hints, dirs) {
        let Ok(data) = Mmap::open_named(&p) else {
            tried.push(format!("{} (not found)", p.display()));
            continue;
        };
        match key.matches(&data) {
            Some(slice) => {
                return Ok(FoundImage {
                    path: p,
                    data,
                    slice,
                });
            }
            None => tried.push(format!("{} (not this image)", p.display())),
        }
    }
    Err(NotFound { tried })
}

/// Finds each image (with its hints: places to look first), on this
/// machine, then from the symbol servers.
pub fn find_images(wanted: &[(ImageKey, Vec<PathBuf>)]) -> Vec<Result<FoundImage, NotFound>> {
    let servers = server::servers();
    let dirs = symbol_dirs(&servers);
    find_images_in(wanted, &dirs, &servers)
}

/// [`find_images`], in the symbol directories `dirs` and from `servers`
/// (not the environment's).
pub fn find_images_in(
    wanted: &[(ImageKey, Vec<PathBuf>)],
    dirs: &[PathBuf],
    servers: &Servers,
) -> Vec<Result<FoundImage, NotFound>> {
    let dirs = dirs.to_vec();
    // On this machine, on every core.
    let mut out: Vec<Result<FoundImage, NotFound>> =
        turbonop_par::map(wanted, 1, |(key, hints)| find_local_in(key, hints, &dirs));
    // Then the servers: round after round, each still missing asking its
    // next location, all of a round at once.
    let locations: Vec<Vec<Location>> = wanted
        .iter()
        .map(|(key, _)| server::image_locations(servers, key))
        .collect();
    let mut round = 0;
    loop {
        let asking: Vec<usize> = (0..wanted.len())
            .filter(|&i| out[i].is_err() && round < locations[i].len())
            .collect();
        if asking.is_empty() {
            break;
        }
        let round_of: Vec<Location> = asking
            .iter()
            .map(|&i| locations[i][round].clone())
            .collect();
        let got = server::fetch_batch(&round_of, |n, data| {
            let slice = wanted[asking[n]].0.matches(data);
            slice.ok_or_else(|| "not this image".to_string())
        });
        for ((k, at), got) in asking.into_iter().zip(round_of).zip(got) {
            let Err(nf) = &mut out[k] else { continue };
            match got {
                Ok((data, slice)) => {
                    let path = at.cached.unwrap_or_else(|| PathBuf::from(at.url));
                    out[k] = Ok(FoundImage { path, data, slice });
                }
                Err(missed) => nf.tried.push(format!("{} ({missed})", at.url)),
            }
        }
        round += 1;
    }
    out
}

/// Whether `path` names a file on this machine (not a server's URL).
pub fn is_local(path: &Path) -> bool {
    !path.to_string_lossy().contains("://")
}
