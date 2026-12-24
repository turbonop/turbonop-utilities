//! The client of symbol servers, for every program of ours: Microsoft's (and
//! anything that serves its layout, SSQP: `msdl.microsoft.com`, `symstore`
//! shares over HTTP, .NET's symbol servers) and debuginfod.
//!
//! [`Servers`] says which there are, and where what they send is kept;
//! [`locations`] and [`image_locations`], where they would have a file; and
//! [`fetch`] and [`fetch_batch`] get it. Which servers a program asks, if
//! any, is its own to say: nothing here asks one by itself. debuginfod's own
//! `DEBUGINFOD_URLS` is not followed: distributions set it for every
//! user, and asking a server tells it which builds are being looked at.
//!
//! Files are fetched with the system's `curl` (on Windows 10 and later,
//! macOS, and Linux), limited in size and time, and kept in memory, or
//! in the symbol cache if one is given (in the servers' layout, where the
//! lookup finds them next time: see `turbonop_debuginfo::candidate_paths_in`;
//! WinDbg's too, so that the two can share one).
//! What a server sends is hostile like any input: the caller checks that it
//! is what was asked for, before it is put in the cache.

use std::path::PathBuf;
use std::sync::RwLock;

use turbonop_image::DebugId;

mod fetch;
mod image;

pub use fetch::{MAX_FILE, Missed, at_once, fetch, fetch_batch};
pub use image::{ImageKey, image_debuginfod_path, image_locations, image_ssqp_key};

/// Microsoft's public symbol server.
pub const MICROSOFT: &str = "https://msdl.microsoft.com/download/symbols";

/// Where to ask for debug information, and where to keep what is found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Servers {
    /// Servers with Microsoft's layout (SSQP), by base URL.
    pub symbol_servers: Vec<String>,
    /// debuginfod servers, by base URL.
    pub debuginfod: Vec<String>,
    /// Where to keep what is fetched (else it is kept in memory only).
    pub cache: Option<PathBuf>,
}

impl Servers {
    /// Whether there is anything to ask.
    pub fn is_empty(&self) -> bool {
        self.symbol_servers.is_empty() && self.debuginfod.is_empty()
    }

    /// The servers the environment names: `TURBONOP_SYMBOL_SERVER`
    /// (separated by `;`), `TURBONOP_DEBUGINFOD` (by spaces, as
    /// `DEBUGINFOD_URLS`), and `TURBONOP_SYMBOL_CACHE`.
    pub fn from_env() -> Self {
        let var = |n: &str| std::env::var(n).ok().filter(|v| !v.trim().is_empty());
        Servers {
            symbol_servers: var("TURBONOP_SYMBOL_SERVER")
                .map(|v| {
                    v.split(';')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(String::from)
                        .collect()
                })
                .unwrap_or_default(),
            debuginfod: var("TURBONOP_DEBUGINFOD")
                .map(|v| v.split_whitespace().map(String::from).collect())
                .unwrap_or_default(),
            cache: var("TURBONOP_SYMBOL_CACHE").map(PathBuf::from),
        }
    }
}

static SERVERS: RwLock<Option<Servers>> = RwLock::new(None);

/// The servers to ask (none: nothing is asked).
pub fn set_servers(servers: Servers) {
    *SERVERS
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(servers);
}

/// The servers set (else the environment's).
pub fn servers() -> Servers {
    SERVERS
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
        .unwrap_or_else(Servers::from_env)
}

/// Where a server would have a file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Location {
    /// What to ask it for.
    pub url: String,
    /// Where the cache keeps it (else it is kept in memory).
    pub cached: Option<PathBuf>,
}

impl Servers {
    /// Where each server would have the file of the key `ssqp`, if it has
    /// one in Microsoft's layout, and at the path `debuginfod`, if it has
    /// one there.
    fn locations(&self, ssqp: Option<String>, debuginfod: Option<String>) -> Vec<Location> {
        let cached = |key: &str| {
            let cache = self.cache.as_ref()?;
            Some(key.split('/').fold(cache.clone(), |p, part| p.join(part)))
        };
        let at = |server: &String, key: &str, kept: &str| Location {
            url: format!("{}/{key}", server.trim_end_matches('/')),
            cached: cached(kept),
        };
        let mut out = Vec::new();
        if let Some(key) = ssqp {
            out.extend(self.symbol_servers.iter().map(|s| at(s, &key, &key)));
        }
        if let Some(path) = debuginfod {
            // (debuginfod's own cache layout: <id>/debuginfo.)
            let kept = path.trim_start_matches("buildid/");
            out.extend(self.debuginfod.iter().map(|s| at(s, &path, kept)));
        }
        out
    }
}

/// The key a server with Microsoft's layout keeps `id`'s file under, if
/// it has one: `app.pdb/<GUID><age>/app.pdb`,
/// `_.debug/elf-buildid-sym-<id>/_.debug`,
/// `_.dwarf/mach-uuid-sym-<uuid>/_.dwarf`.
pub fn ssqp_key(id: &DebugId<'_>) -> Option<String> {
    match *id {
        DebugId::Pdb { guid, age, path } => {
            let path = String::from_utf8_lossy(path);
            let name = path.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
            if !safe_name(&name) {
                return None;
            }
            let key = turbonop_debuginfo::symbol_store_key(&guid, age);
            Some(format!("{name}/{key}/{name}"))
        }
        DebugId::Pdb20 {
            signature,
            age,
            path,
        } => {
            let path = String::from_utf8_lossy(path);
            let name = path.rsplit(['/', '\\']).next()?.to_ascii_lowercase();
            if !safe_name(&name) {
                return None;
            }
            Some(format!("{name}/{signature:08X}{age:x}/{name}"))
        }
        DebugId::BuildId(b) | DebugId::AltLink { build_id: b, .. } if b.len() >= 2 => {
            Some(format!("_.debug/elf-buildid-sym-{}/_.debug", hex(b)))
        }
        DebugId::Uuid(u) => Some(format!("_.dwarf/mach-uuid-sym-{}/_.dwarf", hex(&u))),
        _ => None,
    }
}

/// The path a debuginfod server serves `id`'s debug file at, if it can.
pub fn debuginfod_path(id: &DebugId<'_>) -> Option<String> {
    match *id {
        DebugId::BuildId(b) | DebugId::AltLink { build_id: b, .. } if b.len() >= 2 => {
            Some(format!("buildid/{}/debuginfo", hex(b)))
        }
        _ => None,
    }
}

/// A name from an image that goes into a URL and a path: letters,
/// digits, and `._-+` only (no separators, no `..`).
fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
}

/// Where the servers would have `id`'s file.
pub fn locations(servers: &Servers, id: &DebugId<'_>) -> Vec<Location> {
    servers.locations(ssqp_key(id), debuginfod_path(id))
}

/// `bytes` in hexadecimal.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    #[test]
    fn old_pdbs_keys() {
        let nb10 = DebugId::Pdb20 {
            signature: 0x3A2B_1C0D,
            age: 2,
            path: br"c:\old\App.pdb",
        };
        assert_eq!(
            ssqp_key(&nb10).as_deref(),
            Some("app.pdb/3A2B1C0D2/app.pdb")
        );
    }

    #[test]
    fn keys() {
        let guid = [
            0xFD, 0x0D, 0xB9, 0x1C, 0xB9, 0x4C, 0xA8, 0x4B, 0xBA, 0x9C, 0xAE, 0x62, 0x63, 0x7E,
            0x69, 0x30,
        ];
        let pdb = DebugId::Pdb {
            guid,
            age: 1,
            path: br"D:\a\CoreCLR.pdb",
        };
        assert_eq!(
            ssqp_key(&pdb).as_deref(),
            Some("coreclr.pdb/1CB90DFD4CB94BA8BA9CAE62637E69301/coreclr.pdb")
        );
        let id = DebugId::BuildId(&[0x2e, 0x52, 0x99]);
        assert_eq!(
            ssqp_key(&id).as_deref(),
            Some("_.debug/elf-buildid-sym-2e5299/_.debug")
        );
        assert_eq!(
            debuginfod_path(&id).as_deref(),
            Some("buildid/2e5299/debuginfo")
        );
        let mach = DebugId::Uuid([0xca; 16]);
        assert_eq!(
            ssqp_key(&mach).as_deref(),
            Some("_.dwarf/mach-uuid-sym-cacacacacacacacacacacacacacacaca/_.dwarf")
        );
        assert_eq!(debuginfod_path(&mach), None);
        // Names that would leave the key's directory, or the URL's path.
        for bad in [&b"../x.pdb"[..], b"a?b.pdb", b"a b.pdb", b"..", b""] {
            let id = DebugId::Pdb {
                guid,
                age: 1,
                path: bad,
            };
            let key = ssqp_key(&id);
            assert!(
                key.as_deref().is_none_or(|k| k.split('/').all(safe_name)),
                "{bad:?}: {key:?}"
            );
        }
        assert_eq!(
            ssqp_key(&DebugId::Pdb {
                guid,
                age: 1,
                path: b"x/.."
            }),
            None
        );
    }

    #[test]
    fn locations_and_cache_paths() {
        let servers = Servers {
            symbol_servers: vec!["https://msdl.microsoft.com/download/symbols/".into()],
            debuginfod: vec!["https://debuginfod.example".into()],
            cache: Some(PathBuf::from("/c")),
        };
        let id = DebugId::BuildId(&[0xab, 0xcd]);
        let l = locations(&servers, &id);
        assert_eq!(
            l[0].url,
            "https://msdl.microsoft.com/download/symbols/_.debug/elf-buildid-sym-abcd/_.debug"
        );
        assert_eq!(
            l[0].cached,
            Some(
                Path::new("/c")
                    .join("_.debug")
                    .join("elf-buildid-sym-abcd")
                    .join("_.debug")
            )
        );
        assert_eq!(
            l[1].url,
            "https://debuginfod.example/buildid/abcd/debuginfo"
        );
        assert_eq!(
            l[1].cached,
            Some(Path::new("/c").join("abcd").join("debuginfo"))
        );
        assert!(locations(&Servers::default(), &id).is_empty());
    }
}
