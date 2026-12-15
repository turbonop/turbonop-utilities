//! `survey`: every image under some directories shuffled in memory, in tier
//! C (the image alone), one image per core, and each checked as `check`
//! checks one; nothing is written, and nothing is run. Prints how many
//! images shuffled, how much of their code moved, and how many passed,
//! with the causes of what didn't (by count, without the images' names
//! unless asked).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use turbonop_raise::pe::{PinReason, Trust};

use crate::check;
use crate::image::{self, Tier};

/// Every file under `root`.
fn walk(root: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for e in entries.flatten() {
        let Ok(t) = e.file_type() else { continue };
        let path = e.path();
        if t.is_dir() {
            walk(&path, out);
        } else if t.is_file() {
            out.push(path);
        }
    }
}

/// A failure's cause without its numbers, so that like ones count
/// together.
fn cause(e: &str) -> String {
    let mut out = String::new();
    for word in e.split_whitespace() {
        let word = word.trim_end_matches([':', ',']);
        if word.starts_with("0x")
            || word.chars().all(|c| c.is_ascii_hexdigit())
            || word.chars().all(|c| c.is_ascii_digit() || c == '.')
        {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
    }
    out
}

/// What became of one image.
enum Outcome {
    /// It shuffled: its functions, those moved, its pieces of code and
    /// those pinned (by reason), the moved functions checked, their
    /// instructions, and the check's differences.
    Shuffled {
        functions: u64,
        moved: u64,
        pieces: u64,
        pinned: Vec<(PinReason, usize)>,
        checked: u64,
        instructions: u64,
        differences: u64,
        identical: bool,
    },
    /// It didn't, and why.
    Failed(String),
}

/// `data` shuffled with `seed` in tier C, and checked.
fn one(data: &[u8], seed: u64, trust: Trust) -> Outcome {
    let r = match image::image(data, None, seed, Some(Tier::C), trust) {
        Ok(r) => r,
        Err(e) => return Outcome::Failed(e),
    };
    let mut text = String::new();
    for m in &r.moves {
        text.push_str(&m.line("", ""));
        text.push('\n');
    }
    let s = match check::compare(data, &r.image, None, &text, false) {
        Ok(s) => s,
        Err(e) => return Outcome::Failed(format!("check: {e}")),
    };
    let (pieces, pinned) = r.pinned.unwrap_or_default();
    Outcome::Shuffled {
        functions: r.functions,
        moved: r.moved,
        pieces: pieces as u64,
        pinned,
        checked: s.functions,
        instructions: s.instructions,
        differences: s.failures.len() as u64,
        identical: r.image == data,
    }
}

/// Images over this many bytes are shuffled [`LARGE_AT_ONCE`] at a time (each takes
/// memory in proportion).
const LARGE: usize = 16 << 20;

/// How many large images are shuffled at once.
const LARGE_AT_ONCE: usize = 2;

/// Takes one of the [`LARGE_AT_ONCE`] slots, if one is free.
fn claim(running: &AtomicUsize) -> bool {
    let mut n = running.load(Ordering::Acquire);
    while n < LARGE_AT_ONCE {
        match running.compare_exchange_weak(n, n + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return true,
            Err(now) => n = now,
        }
    }
    false
}

/// A large image's slot, given back when dropped.
struct Slot<'a>(Option<&'a AtomicUsize>);

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Some(n) = self.0 {
            n.fetch_sub(1, Ordering::AcqRel);
        }
    }
}

/// Runs `survey [--seed N] [--trust-likely] [--list] <directory>...`.
#[allow(clippy::too_many_lines)]
pub fn run(args: &[String]) -> Result<i32, String> {
    let mut seed = 1u64;
    let mut trust = Trust::Certain;
    let mut list = false;
    let mut roots = Vec::new();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--seed" => {
                i += 1;
                seed = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .ok_or("--seed needs a number")?;
            }
            "--identity" => seed = 0,
            "--trust-likely" => trust = Trust::Likely,
            "--list" => list = true,
            "-j" => {
                i += 1;
                let n: usize = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .ok_or("-j needs a number")?;
                turbonop_par::set_threads(n);
            }
            a if a.starts_with("--") => return Err(format!("unknown option {a}")),
            a => roots.push(a.to_string()),
        }
        i += 1;
    }
    if roots.is_empty() {
        return Err("survey takes the directories to survey".into());
    }
    let start = Instant::now();
    let mut files = Vec::new();
    for r in &roots {
        walk(Path::new(r), &mut files);
    }
    // Two queues: the large files, the largest first, at most LARGE_AT_ONCE
    // at a time (each takes many times its size in memory, mostly on one
    // core); and the rest, which every thread takes when it can't take a
    // large one. So no thread waits while there is work.
    let size = |p: &PathBuf| std::fs::metadata(p).map_or(0, |m| m.len());
    let file_count = files.len();
    let mut sized: Vec<(u64, PathBuf)> = files.into_iter().map(|p| (size(&p), p)).collect();
    sized.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let split = sized.partition_point(|f| f.0 > LARGE as u64);
    let (large_files, small_files) = sized.split_at(split);
    let next_large = AtomicUsize::new(0);
    let next_small = AtomicUsize::new(0);
    let large_running = AtomicUsize::new(0);
    let take = || -> Option<(&PathBuf, bool)> {
        // (A slot for a large one, if one is free.)
        if next_large.load(Ordering::Relaxed) < large_files.len() && claim(&large_running) {
            let k = next_large.fetch_add(1, Ordering::Relaxed);
            if let Some(f) = large_files.get(k) {
                return Some((&f.1, true));
            }
            large_running.fetch_sub(1, Ordering::AcqRel);
        }
        let k = next_small.fetch_add(1, Ordering::Relaxed);
        if let Some(f) = small_files.get(k) {
            return Some((&f.1, false));
        }
        // (Only large ones left: wait for a slot.)
        loop {
            if next_large.load(Ordering::Relaxed) >= large_files.len() {
                return None;
            }
            if claim(&large_running) {
                let k = next_large.fetch_add(1, Ordering::Relaxed);
                if let Some(f) = large_files.get(k) {
                    return Some((&f.1, true));
                }
                large_running.fetch_sub(1, Ordering::AcqRel);
                return None;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    let images = AtomicU64::new(0);
    let bytes = AtomicU64::new(0);
    let totals: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());
    let pins: Mutex<BTreeMap<PinReason, u64>> = Mutex::new(BTreeMap::new());
    let failures: Mutex<BTreeMap<String, (u64, Vec<String>)>> = Mutex::new(BTreeMap::new());
    let threads = turbonop_par::threads();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some((path, is_large)) = take() {
                    // (The large slot, given back however this one ends.)
                    let _slot = Slot(is_large.then_some(&large_running));
                    let Ok(data) = std::fs::read(path) else {
                        continue;
                    };
                    if data.len() < 64
                        || &data[..2] != b"MZ"
                        || turbonop_pe_image::ImageFile::parse(&data).is_err()
                    {
                        continue;
                    }
                    images.fetch_add(1, Ordering::Relaxed);
                    bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    // (A panic is a bug: counted, with its message, so that
                    // the survey goes on.)
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        one(&data, seed, trust)
                    }))
                    .unwrap_or_else(|p| {
                        let message = p
                            .downcast_ref::<&str>()
                            .map(ToString::to_string)
                            .or_else(|| p.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        Outcome::Failed(format!("panicked: {message}"))
                    });
                    match outcome {
                        Outcome::Shuffled {
                            functions,
                            moved,
                            pieces,
                            pinned,
                            checked,
                            instructions,
                            differences,
                            identical,
                        } => {
                            let mut t = totals
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            for (what, n) in [
                                ("images shuffled", 1),
                                ("bytes shuffled", data.len() as u64),
                                ("functions", functions),
                                ("functions moved", moved),
                                ("images with a function moved", u64::from(moved > 0)),
                                ("pieces of code", pieces),
                                (
                                    "pieces of code pinned",
                                    pinned.iter().map(|p| p.1 as u64).sum(),
                                ),
                                ("moved functions checked", checked),
                                ("instructions checked", instructions),
                                ("differences", differences),
                                ("images with differences", u64::from(differences > 0)),
                                ("images the same bytes", u64::from(identical)),
                            ] {
                                *t.entry(what).or_default() += n;
                            }
                            drop(t);
                            let mut p = pins
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            for (reason, n) in pinned {
                                *p.entry(reason).or_default() += n as u64;
                            }
                            if differences > 0 {
                                let mut f = failures
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                let e = f.entry("check: differences".to_string()).or_default();
                                e.0 += 1;
                                if list {
                                    e.1.push(path.display().to_string());
                                }
                            }
                        }
                        Outcome::Failed(e) => {
                            let mut f = failures
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            let entry = f.entry(cause(&e)).or_default();
                            entry.0 += 1;
                            if list {
                                entry.1.push(format!("{} ({e})", path.display()));
                            }
                        }
                    }
                }
            });
        }
    });
    let elapsed = start.elapsed().as_secs_f64();
    let bytes = bytes.into_inner();
    println!(
        "seed {seed}, tier C: {} files, {} images, {:.1} MB, in {elapsed:.1} s on {threads} threads ({:.2} MB/s)",
        file_count,
        images.into_inner(),
        bytes as f64 / 1e6,
        bytes as f64 / 1e6 / elapsed,
    );
    for (what, n) in totals
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        println!("  {what}: {n}");
    }
    for (reason, n) in pins
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        println!("  pinned: {n}: {reason}");
    }
    let mut by: Vec<_> = failures
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .into_iter()
        .collect();
    by.sort_by_key(|b| std::cmp::Reverse(b.1.0));
    for (cause, (n, examples)) in &by {
        println!("{n:>7}  {cause}");
        for e in examples {
            println!("           {e}");
        }
    }
    Ok(0)
}
