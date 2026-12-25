//! The files of a .NET application that are in the file of its host.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use turbonop_clr::bundle::{self, Bundle, FileKind};

/// What a program's configuration is called, after the program's name.
pub(crate) const CONFIGURATION: &str = ".runtimeconfig.json";

/// An application in the file of its host.
#[derive(Debug)]
pub(crate) struct Bundled {
    /// The host's path.
    program: PathBuf,
    bundle: Bundle,
}

impl Bundled {
    /// That in the program `data`, the file at `path`, whose bundle's header
    /// is at `offset`; or why it can't be read.
    pub fn new(path: &Path, data: &[u8], offset: u64) -> Result<Self, String> {
        let bundle = Bundle::parse(data, offset).map_err(|e| e.to_string())?;
        Ok(Self {
            program: path.to_path_buf(),
            bundle,
        })
    }

    /// That of the program whose file `path` is a file in
    /// (`app.exe!/app.dll`); none, if it is in none.
    pub fn around(path: &Path) -> Option<Result<Self, String>> {
        let (program, _) = turbonop_member::split(path)?;
        let data = turbonop_member::open(&program).ok()?;
        match host(&data)? {
            bundle::Host::Alone => None,
            bundle::Host::WithBundle(header) => Some(Self::new(&program, &data, header)),
        }
    }

    /// The file of the program it is in.
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Why its list of files ends before all of them.
    pub fn damage(&self) -> Option<String> {
        self.bundle.damage.as_ref().map(ToString::to_string)
    }

    /// The application's name: that of its configuration, for the program's
    /// file may have been given another.
    pub fn name(&self) -> Option<String> {
        let files = self.bundle.files.iter();
        // (Version 1 of the format has no kind for one.)
        let mut names = files.filter_map(|f| match f.kind {
            FileKind::RuntimeConfiguration | FileKind::Other(_) => {
                f.path.strip_suffix(CONFIGURATION)
            }
            _ => None,
        });
        names.find(|n| !n.contains('/')).map(str::to_string)
    }

    /// The path of the file `name` of the application (`app.exe!/app.dll`),
    /// if it has it.
    pub fn path(&self, name: &str) -> Option<PathBuf> {
        let file = self.bundle.find(&name.replace('\\', "/"))?;
        let mut path = OsString::from(&self.program);
        path.push(turbonop_member::SEPARATOR);
        path.push(&file.path);
        Some(PathBuf::from(path))
    }

    /// The names of its files that are in no directory of its.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        let paths = self.bundle.files.iter().map(|f| f.path.as_str());
        paths.filter(|p| !p.contains('/'))
    }

    /// The directory its files are in, as their paths have it.
    pub fn directory(&self) -> PathBuf {
        let mut path = OsString::from(&self.program);
        path.push("!");
        PathBuf::from(path)
    }
}

/// Whether the program whose data is `bytes` is .NET's host, and where the
/// bundle in it is, if there is one.
pub(crate) fn host(bytes: &[u8]) -> Option<bundle::Host> {
    let everywhere = 0..bytes.len() as u64;
    bundle::host(bytes, Some(everywhere))
}
