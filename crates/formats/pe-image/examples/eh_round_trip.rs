//! Exception-handling tables decoded to values and encoded back, byte for
//! byte, over the files under the directories (or the files) named: every
//! FH3 `FuncInfo`, FH4 `FuncInfo4`, and SEH scope table (and the tables
//! they name) that `.pdata` reaches in PE images, COFF objects, and
//! libraries' members (`.lib`, `.obj`, `.dll`, `.exe`, `.sys`); and their
//! IP-to-state maps and scope tables rebuilt for shuffled code. The files
//! are checked across every core (as the test `eh_round_trip` checks
//! testdata's: `tests/it/eh_corpus.rs`); it prints what the tables came
//! to, and fails if any encoded to other bytes or changed meaning.
//!
//! The MSVC and UCRT libraries, x64 and ARM64, at below-normal priority:
//!
//! ```text
//! cargo build --release -p turbonop-pe-image --example eh_round_trip
//! start "" /BELOWNORMAL /B /WAIT target\release\examples\eh_round_trip.exe
//!     "<MSVC tools>\lib\x64" "<MSVC tools>\lib\arm64"
//!     "<Windows SDK>\Lib\<version>\ucrt\x64" "<Windows SDK>\Lib\<version>\ucrt\arm64"
//! ```

use std::path::{Path, PathBuf};

use turbonop_global_alloc as _;

#[allow(dead_code)]
#[path = "../tests/it/eh_corpus.rs"]
mod eh_corpus;

/// The files under `path` (or `path`, a file) whose extension says
/// image, object, or library.
fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            walk(&entry.path(), out);
        }
    } else if path.extension().is_some_and(|e| {
        ["lib", "obj", "dll", "exe", "sys"]
            .iter()
            .any(|wanted| e.eq_ignore_ascii_case(wanted))
    }) {
        out.push(path.to_path_buf());
    }
}

fn main() {
    let mut files = Vec::new();
    for argument in std::env::args_os().skip(1) {
        walk(Path::new(&argument), &mut files);
    }
    if files.is_empty() {
        eprintln!("usage: eh_round_trip DIRECTORY-OR-FILE...");
        std::process::exit(2);
    }
    println!("{} files", files.len());
    let start = std::time::Instant::now();
    let mut counts = eh_corpus::check(&files);
    let mismatches = std::mem::take(&mut counts.mismatches);
    println!("{counts:#?}");
    println!("{:.1?}", start.elapsed());
    if !mismatches.is_empty() {
        eprintln!(
            "{} differences; the first: {:#?}",
            mismatches.len(),
            &mismatches[..mismatches.len().min(20)]
        );
        std::process::exit(1);
    }
}
