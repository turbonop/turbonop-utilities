//! Checks rebuilding functions' debug records for moved code
//! (`turbonop_codeview::rebuild`) on every COFF object (and library member)
//! and PDB under the paths given, on every core: the identity map gives
//! every function's records, line table, and section back byte for byte;
//! inline sites' annotations re-encode to their bytes; and under random
//! permutations of each function's pieces, the rebuilt records answer at
//! each byte's new offset what the original answers at its old one (see
//! `check.rs`).
//!
//! ```text
//! cargo run --release -p turbonop-codeview --example rebuild -- [options] <dir or file>...
//!   --permutations <n>   random moves of each function (default 2; 0 for the identity only)
//!   --seed <n>           the moves' seed (default 1)
//! ```

mod check;

use check::{Stats, check_object, check_pdb, report};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use turbonop_global_alloc as _;

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(rd) = std::fs::read_dir(path) else {
            return;
        };
        let mut entries: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
        entries.sort();
        for e in entries {
            walk(&e, out);
        }
    } else if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext = ext.to_ascii_lowercase();
        if ext == "obj" || ext == "lib" || ext == "pdb" {
            out.push(path.to_path_buf());
        }
    }
}

/// An input: a file's bytes (or a library member's), and its name.
struct Item {
    file: usize,
    start: usize,
    len: usize,
    name: String,
}

fn main() {
    let mut args = std::env::args().skip(1);
    let mut paths = Vec::new();
    let mut permutations = 2usize;
    let mut seed = 1u64;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--permutations" => {
                permutations = args.next().and_then(|s| s.parse().ok()).unwrap_or(2);
            }
            "--seed" => seed = args.next().and_then(|s| s.parse().ok()).unwrap_or(1),
            _ => paths.push(PathBuf::from(a)),
        }
    }
    let mut files = Vec::new();
    for p in &paths {
        walk(p, &mut files);
    }
    let start = std::time::Instant::now();
    let data: Vec<Vec<u8>> = files
        .iter()
        .map(|p| std::fs::read(p).unwrap_or_default())
        .collect();
    // Each object and member its own item, so that every core has work to
    // the end.
    let mut items = Vec::new();
    for (i, (path, bytes)) in files.iter().zip(&data).enumerate() {
        let name = path.display().to_string();
        if turbonop_archive::Archive::is_archive(bytes) {
            let Ok(archive) = turbonop_archive::Archive::parse(bytes) else {
                continue;
            };
            for m in archive.files() {
                let Ok(at) = usize::try_from(m.data_offset) else {
                    continue;
                };
                items.push(Item {
                    file: i,
                    start: at,
                    len: m.data.len(),
                    name: format!("{name}({})", String::from_utf8_lossy(&m.name)),
                });
            }
        } else {
            items.push(Item {
                file: i,
                start: 0,
                len: bytes.len(),
                name,
            });
        }
    }
    items.sort_by_key(|i| std::cmp::Reverse(i.len));
    let next = AtomicUsize::new(0);
    let total = Mutex::new(Stats::default());
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                let mut st = Stats::default();
                while let Some(item) = items.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let Some(bytes) = data[item.file].get(item.start..item.start + item.len) else {
                        continue;
                    };
                    if bytes.starts_with(b"Microsoft C/C++ MSF 7.00") {
                        check_pdb(bytes, &item.name, permutations, seed, &mut st);
                    } else {
                        check_object(bytes, &item.name, permutations, seed, &mut st);
                    }
                }
                if let Ok(mut t) = total.lock() {
                    t.merge(st);
                }
            });
        }
    });
    let st = total.into_inner().unwrap_or_default();
    println!(
        "{} files, {} objects and PDBs, in {:.1} s on {threads} threads",
        files.len(),
        items.len(),
        start.elapsed().as_secs_f64()
    );
    report(&st);
}
