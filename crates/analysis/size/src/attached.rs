//! A program's bytes that are no part of its image, but files put after it:
//! the .NET application in the file of its host. (After a Mach-O image, whose
//! code signature must cover them, .NET's bundler says that they are the end
//! of its string table, and so of `__LINKEDIT`.)

use turbonop_program_model::bundle::{self, Bundle};

use crate::sources::Source;

/// What the bytes of an application in its host's file are called that are
/// none of its files': its list of them, and the padding before each.
pub const BUNDLE: &str = "[.NET application bundle]";

/// Files after an image, in its file.
pub(crate) struct Attached {
    files: Vec<(u64, u64, String)>,
    /// All of the bytes that are theirs.
    whole: (u64, u64),
    /// Whether the image says that they are its own.
    pub(crate) in_image: bool,
}

impl Attached {
    /// Those of the image `data`, whose sections of data are at `places`.
    pub(crate) fn find(
        data: &[u8],
        places: impl IntoIterator<Item = std::ops::Range<u64>>,
    ) -> Option<Self> {
        bundle::find(data, places).map(|bundle| Self::of(bundle, data))
    }

    fn of(bundle: Bundle, data: &[u8]) -> Self {
        let whole = bundle.range();
        // The zeros before the first file that put it at an even place.
        // (What of them is the image's was given to it before.)
        let alignment = 1usize << whole.start.trailing_zeros().min(12);
        let before = usize::try_from(whole.start).ok();
        let before = before.and_then(|start| data.get(..start)).unwrap_or(&[]);
        let zeros = before.iter().rev().take(alignment - 1);
        let padding = zeros.take_while(|b| **b == 0).count() as u64;
        let files = bundle.files.into_iter().map(|f| {
            let range = f.range();
            (range.start, range.end, f.path)
        });
        Self {
            files: files.collect(),
            whole: (whole.start - padding, whole.end),
            in_image: false,
        }
    }

    /// The same, of an image that says that they are its own, and has nothing
    /// of its own after `end`.
    pub(crate) fn in_image(mut self, end: u64) -> Self {
        let first = self.files.iter().map(|f| f.0).min();
        self.whole.0 = self.whole.0.max(end).min(first.unwrap_or(self.whole.1));
        self.in_image = true;
        self
    }

    /// Gives `add` each range, as `source` calls it: by file where it tells
    /// what a linker put together apart, and all as one where it goes by what
    /// images have.
    pub(crate) fn parts(&self, source: Option<Source>, add: &mut dyn FnMut(&str, (u64, u64))) {
        match source {
            Some(Source::Symbols | Source::RawSymbols | Source::FullSymbols) => {
                for (start, end, path) in &self.files {
                    add(&format!("[bundled] {path}"), (*start, *end));
                }
            }
            Some(
                Source::CompileUnits | Source::Libraries | Source::Crates | Source::CrateOrigins,
            ) => {
                for (start, end, path) in &self.files {
                    add(path, (*start, *end));
                }
            }
            _ => {}
        }
        add(BUNDLE, self.whole);
    }
}
