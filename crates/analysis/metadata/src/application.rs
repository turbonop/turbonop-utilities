//! What the native host of a .NET application says of the application in its
//! file (`PublishSingleFile`), as fields and as the lines written of them.

use serde::Serialize;
use turbonop_core::text::thousands as num;
use turbonop_image::AnyImage;
use turbonop_program_model::bundle::{self, FileKind};

use crate::summary::count;

/// A .NET application in the file of its host.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Application {
    /// The version of the format that lists its files: 6.0, since .NET 6.
    pub format_version: String,
    /// What tells it from another, or from another build of it.
    pub id: String,
    /// Its files.
    pub files: Vec<ApplicationFile>,
    /// Why the rest of them can't be read, if they can't.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// One of its files.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationFile {
    /// Its path in the application. (`<program>!/<path>` opens it.)
    pub path: String,
    /// `assembly`, `native-library`, `dependencies`, `runtime-configuration`,
    /// `symbols`, or `other`: what the bundler took it for.
    pub kind: &'static str,
    /// Where it is in the program's file.
    pub offset: u64,
    /// Its size.
    pub size: u64,
    /// Its size there, if it is compressed.
    pub compressed_size: Option<u64>,
}

impl Application {
    /// The application in the file `data`, if that is a host with one.
    pub(crate) fn of(data: &[u8]) -> Option<Self> {
        let is_image = [&b"MZ"[..], b"\x7fELF", b"\xcf\xfa\xed\xfe"];
        if !is_image.iter().any(|magic| data.starts_with(magic)) {
            return None;
        }
        let bundle = bundle::of(&AnyImage::parse(data).ok()?, data)?;
        let files = bundle.files.into_iter().map(|f| ApplicationFile {
            path: f.path,
            kind: match f.kind {
                FileKind::Assembly => "assembly",
                FileKind::NativeLibrary => "native-library",
                FileKind::Dependencies => "dependencies",
                FileKind::RuntimeConfiguration => "runtime-configuration",
                FileKind::Symbols => "symbols",
                FileKind::Other(_) => "other",
            },
            offset: f.offset,
            size: f.size,
            compressed_size: f.compressed,
        });
        Some(Self {
            format_version: format!("{}.{}", bundle.version.0, bundle.version.1),
            id: bundle.id,
            files: files.collect(),
            unreadable: bundle.damage.map(|e| e.to_string()),
        })
    }

    pub(crate) fn lines(&self) -> Vec<String> {
        let sum = |size: &dyn Fn(&ApplicationFile) -> u64| {
            let sizes = self.files.iter().map(size);
            sizes.fold(0, u64::saturating_add)
        };
        let whole = sum(&|f| f.size);
        let stored = sum(&|f| f.compressed_size.unwrap_or(f.size));
        let compressed = match self.files.iter().any(|f| f.compressed_size.is_some()) {
            true => format!(", {} compressed", num(stored)),
            false => String::new(),
        };
        let mut out = vec![format!(
            "a .NET application in it (bundle format {}): {}, {} bytes{compressed}",
            self.format_version,
            count(self.files.len(), "file", "files"),
            num(whole),
        )];
        let kinds: Vec<String> = [
            ("assembly", "assembly", "assemblies"),
            ("native-library", "native library", "native libraries"),
            ("symbols", "file of symbols", "files of symbols"),
        ]
        .iter()
        .filter_map(|&(kind, one, several)| {
            let n = self.files.iter().filter(|f| f.kind == kind).count();
            (n > 0).then(|| count(n, one, several))
        })
        .collect();
        if !kinds.is_empty() {
            out.push(format!("of them: {}", kinds.join(", ")));
        }
        if let Some(why) = &self.unreadable {
            out.push(format!("the rest of its files can't be read: {why}"));
        }
        out
    }
}
