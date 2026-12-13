//! The editable image (`model::Image`) over the images under the
//! directories (or the files) named, across every core: each must write
//! back byte for byte. It also counts the images that `lay_out` leaves
//! unchanged, and those whose header checksum `model::checksum` gives
//! (the test `model` checks testdata's: `tests/it/model.rs`). It fails
//! if any image read by `ImageFile` writes back otherwise.
//!
//! ```text
//! cargo build --release -p turbonop-pe-image --example image_model_round_trip
//! target\release\examples\image_model_round_trip.exe C:\Windows\System32
//! ```

use std::path::{Path, PathBuf};

use turbonop_global_alloc as _;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::model::{Image, checksum};

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for entry in entries.flatten() {
            walk(&entry.path(), out);
        }
    } else if path.extension().is_some_and(|e| {
        [
            "dll", "exe", "sys", "efi", "mui", "cpl", "ocx", "drv", "scr",
        ]
        .iter()
        .any(|wanted| e.eq_ignore_ascii_case(wanted))
    }) {
        out.push(path.to_path_buf());
    }
}

#[derive(Default)]
struct Outcome {
    image: bool,
    written_back: bool,
    laid_out_unchanged: bool,
    checksum: Option<bool>,
    bytes: u64,
}

fn check(path: &Path) -> Outcome {
    let Ok(data) = std::fs::read(path) else {
        return Outcome::default();
    };
    if ImageFile::parse(&data).is_err() {
        return Outcome::default();
    }
    let Ok(image) = Image::parse(&data) else {
        return Outcome {
            image: true,
            ..Outcome::default()
        };
    };
    let written_back = image.write().is_ok_and(|w| w == data);
    let checksum = (image.headers.check_sum != 0)
        .then(|| checksum(&data, image.checksum_offset()) == image.headers.check_sum);
    let mut laid_out = image;
    let laid_out_unchanged =
        laid_out.lay_out().is_ok() && laid_out.write().is_ok_and(|w| w == data);
    Outcome {
        image: true,
        written_back,
        laid_out_unchanged,
        checksum,
        bytes: data.len() as u64,
    }
}

fn main() {
    let mut files = Vec::new();
    for argument in std::env::args_os().skip(1) {
        walk(Path::new(&argument), &mut files);
    }
    if files.is_empty() {
        eprintln!("usage: image_model_round_trip DIRECTORY-OR-FILE...");
        std::process::exit(2);
    }
    let start = std::time::Instant::now();
    let outcomes = turbonop_par::map(&files, 1, |p| check(p));
    let elapsed = start.elapsed();

    let images = outcomes.iter().filter(|o| o.image).count();
    let bytes: u64 = outcomes.iter().map(|o| o.bytes).sum();
    let failed: Vec<_> = files
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| o.image && !o.written_back)
        .map(|(p, _)| p)
        .collect();
    let unchanged = outcomes.iter().filter(|o| o.laid_out_unchanged).count();
    let with_checksum = outcomes.iter().filter(|o| o.checksum.is_some()).count();
    let checksum_holds = outcomes.iter().filter(|o| o.checksum == Some(true)).count();
    println!(
        "{} files, {images} images ({:.1} MB): {} written back byte for byte; \
         {unchanged} unchanged by lay_out; checksum given for {checksum_holds} of {with_checksum}; {elapsed:.1?}",
        files.len(),
        bytes as f64 / 1e6,
        images - failed.len(),
    );
    let disagree: Vec<_> = files
        .iter()
        .zip(&outcomes)
        .filter(|(_, o)| o.checksum == Some(false))
        .map(|(p, _)| p)
        .collect();
    if !disagree.is_empty() {
        println!("checksum not the header's: {disagree:#?}");
    }
    if !failed.is_empty() {
        eprintln!(
            "{} written back otherwise: {:#?}",
            failed.len(),
            &failed[..failed.len().min(20)]
        );
        std::process::exit(1);
    }
}
