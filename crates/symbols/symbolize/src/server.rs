//! Downloading PDBs from symbol servers into a symbol cache, many at once.
//!
//! The cache has the layout WinDbg's (and `symstore`'s) has,
//! `name.pdb/<GUID><age>/name.pdb`, so WinDbg and Stackrabbit can share
//! one, and [`crate::SymbolPath`] finds what is downloaded there (when the
//! cache is one of its directories). Servers are asked by the same key
//! (Microsoft's layout, which `msdl.microsoft.com`, `symstore` shares over
//! HTTP and .NET's symbol servers serve).
//!
//! They are fetched as [`turbonop_symbol_server`] fetches files, and kept
//! only if they are the PDB asked for. Many fetches run at once
//! ([`SymbolServers::fetch_all`]), so that a fast connection is kept busy.

use std::path::{Path, PathBuf};

use turbonop_image::DebugId;
pub use turbonop_symbol_server::MICROSOFT;
use turbonop_symbol_server::{Location, Missed, Servers, at_once, fetch, locations};

use crate::{is_pdb, matches};

/// A PDB to find: its file name and identity.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PdbId {
    /// Its file name (`app.pdb`), or the path the image records.
    pub name: String,
    /// Its GUID.
    pub guid: [u8; 16],
    /// Its age.
    pub age: u32,
}

/// What became of a fetch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fetched {
    /// It was in the cache already.
    Cached(PathBuf),
    /// It was downloaded into the cache.
    Downloaded(PathBuf),
    /// No server has it (or what came wasn't it).
    Missing,
    /// It couldn't be asked for, or kept: why. (Whether a server has it isn't
    /// known.)
    Failed(String),
    /// Its name can't be used in a path or URL.
    BadName,
}

impl Fetched {
    /// The PDB's path, if it is in the cache now.
    pub fn path(&self) -> Option<&Path> {
        match self {
            Self::Cached(p) | Self::Downloaded(p) => Some(p),
            Self::Missing | Self::Failed(_) | Self::BadName => None,
        }
    }
}

/// Symbol servers and the cache they download into.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SymbolServers {
    /// The cache.
    pub cache: PathBuf,
    /// The servers, asked in order.
    pub urls: Vec<String>,
}

impl SymbolServers {
    /// The servers and cache of a symbol path's `srv*cache*url...`
    /// entries (the first entry's cache; every entry's URLs); `None` if it
    /// has none with both.
    pub fn from_nt_symbol_path(path: &str) -> Option<Self> {
        let mut cache = None;
        let mut urls = Vec::new();
        for entry in path.split(';') {
            let parts: Vec<&str> = entry.split('*').map(str::trim).collect();
            if parts.len() < 3 || !parts[0].eq_ignore_ascii_case("srv") {
                continue;
            }
            for p in &parts[1..] {
                if p.starts_with("https://") || p.starts_with("http://") {
                    urls.push(p.trim_end_matches('/').to_string());
                } else if cache.is_none() && !p.is_empty() {
                    cache = Some(PathBuf::from(p));
                }
            }
        }
        Some(Self {
            cache: cache?,
            urls: (!urls.is_empty()).then_some(urls)?,
        })
    }

    /// Where each server would have `id`, and the cache keep it (nowhere, if
    /// its name isn't usable).
    fn locations(&self, id: &PdbId) -> Vec<Location> {
        let servers = Servers {
            symbol_servers: self.urls.clone(),
            debuginfod: Vec::new(),
            cache: Some(self.cache.clone()),
        };
        locations(&servers, &id.debug_id())
    }

    /// Where the cache keeps `id`, if its name is usable.
    pub fn cached_path(&self, id: &PdbId) -> Option<PathBuf> {
        let key = turbonop_symbol_server::ssqp_key(&id.debug_id())?;
        Some(key.split('/').fold(self.cache.clone(), |p, n| p.join(n)))
    }

    /// `id` in the cache: there already, or downloaded from the first
    /// server that has it.
    pub fn fetch(&self, id: &PdbId) -> Fetched {
        let Some(path) = self.cached_path(id) else {
            return Fetched::BadName;
        };
        if matches(&path, &id.guid, id.age) {
            return Fetched::Cached(path);
        }
        let mut failed = None;
        for at in self.locations(id) {
            let is_it = |data: &[u8]| {
                let is_it = is_pdb(data, &id.guid, id.age);
                is_it
                    .then_some(())
                    .ok_or_else(|| "does not match".to_string())
            };
            match fetch(&at, is_it) {
                Ok(_) => return Fetched::Downloaded(path),
                Err(Missed::Failed(why)) => failed = failed.or(Some(why)),
                Err(_) => {}
            }
        }
        failed.map_or(Fetched::Missing, Fetched::Failed)
    }

    /// Fetches each of `ids` (see [`SymbolServers::fetch`]), `concurrency`
    /// at a time, in order of `ids` (so the most wanted come first);
    /// `progress` hears of each as it finishes. Returns what became of
    /// each.
    pub fn fetch_all(
        &self,
        ids: &[PdbId],
        concurrency: usize,
        progress: impl Fn(usize, &PdbId, &Fetched) + Sync,
    ) -> Vec<Fetched> {
        at_once(ids, concurrency, |i, id| {
            let fetched = self.fetch(id);
            progress(i, id, &fetched);
            fetched
        })
    }
}

impl PdbId {
    fn debug_id(&self) -> DebugId<'_> {
        DebugId::Pdb {
            guid: self.guid,
            age: self.age,
            path: self.name.as_bytes(),
        }
    }
}
