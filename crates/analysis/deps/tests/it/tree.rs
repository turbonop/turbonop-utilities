//! A directory of a test's, made of the fixtures' files.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use turbonop_deps::{Graph, Module, Options, Status};

/// A directory, removed at the end.
pub struct Tree {
    pub root: PathBuf,
    fixtures: PathBuf,
}

impl Tree {
    /// An empty one, for the fixtures of `testdata/deps/<fixtures>`.
    pub fn new(fixtures: &str) -> Self {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let root = std::env::temp_dir().join(format!(
            "turbonop-deps-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&root).unwrap();
        // (As the search shows it, with links followed: macOS's temporary
        // directory is of one. Windows' has none, and would get a `\\?\`.)
        #[cfg(unix)]
        let root = root.canonicalize().unwrap();
        Self {
            root,
            fixtures: Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../testdata/deps")
                .join(fixtures),
        }
    }

    pub fn path(&self, at: &str) -> PathBuf {
        self.root.join(at)
    }

    /// Writes `data` at `at`.
    pub fn write(&self, at: &str, data: &[u8]) -> &Self {
        let path = self.path(at);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, data).unwrap();
        self
    }

    /// The fixture `name`'s bytes.
    pub fn fixture(&self, name: &str) -> Vec<u8> {
        let path = self.fixtures.join(name);
        std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
    }

    /// Puts the fixture `name` at each of `places`.
    pub fn put(&self, name: &str, places: &[&str]) -> &Self {
        let data = self.fixture(name);
        for at in places {
            self.write(at, &data);
        }
        self
    }

    /// Where module `m` was found: its path here, with `/`; or its status.
    pub fn place(&self, m: &Module) -> String {
        match &m.status {
            Status::Found { path, .. } => path
                .strip_prefix(&self.root)
                .unwrap_or(path)
                .to_string_lossy()
                .replace('\\', "/"),
            other => format!("{other:?}")
                .split([' ', '{'])
                .next()
                .unwrap_or("")
                .to_string(),
        }
    }

    pub fn analyze(&self, image: &str, options: &Options) -> Graph {
        turbonop_deps::analyze(&self.path(image), options).unwrap()
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.root).ok();
    }
}

/// The module `from` loads by `name`.
pub fn loads<'g>(g: &'g Graph, from: usize, name: &str) -> &'g Module {
    let d = g.modules[from]
        .deps
        .iter()
        .find(|d| d.name.eq_ignore_ascii_case(name))
        .unwrap_or_else(|| panic!("{name} not loaded: {:#?}", g.modules[from].deps));
    &g.modules[d.module]
}
