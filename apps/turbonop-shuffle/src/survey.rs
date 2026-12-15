//! `survey`: every image under some directories shuffled in memory, in tier
//! C (the image alone), one image per core, and each checked as `check`
//! checks one; nothing is written, and nothing is run. Prints how many
//! images shuffled, how much of their code moved, and how many passed,
//! with the causes of what didn't (by count, without the images' names
//! unless asked).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use turbonop_raise::pe::{Freedom, PinReason, Trust};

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
        freedom: Freedom,
    },
    /// It didn't, and why.
    Failed(String),
}

/// `data` shuffled with `seed` in tier C, and checked.
fn one(data: &[u8], seed: u64, trust: Trust) -> Outcome {
    let r = match image::image(data, None, seed, Some(Tier::C), trust, false) {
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
        freedom: r.freedom.unwrap_or_default(),
    }
}

/// The most bytes of images shuffled at once, by default: each takes some
/// hundreds of times its size in memory while it is lowered.
const BUDGET_MB: u64 = 64;

/// The largest image shuffled, by default; larger ones are counted and
/// skipped.
const MAX_MB: u64 = 16;

/// The memory to leave available, by default: while less is, no image
/// starts but the first.
const RESERVE_MB: u64 = 6 << 10;

/// The files left, by size (largest last), the bytes of those being
/// shuffled, and the memory available when last read.
struct Queue {
    files: Vec<(u64, PathBuf)>,
    in_flight: u64,
    memory: Memory,
}

/// The machine's available memory, read at most every quarter second.
struct Memory {
    collector: Option<turbonop_process::Collector>,
    read: Option<(Instant, u64)>,
}

impl Memory {
    /// The bytes available now (as of the last quarter second); `None` if
    /// this machine's can't be read.
    fn available(&mut self) -> Option<u64> {
        if let Some((at, bytes)) = self.read
            && at.elapsed() < std::time::Duration::from_millis(250)
        {
            return Some(bytes);
        }
        let bytes = self
            .collector
            .as_mut()?
            .snapshot()
            .ok()?
            .system
            .memory_available;
        self.read = Some((Instant::now(), bytes));
        Some(bytes)
    }
}

/// Takes the largest file left that the budget allows (any, when nothing
/// is in flight), or else the smallest, if it fits; waits while nothing
/// fits, or while less memory than `reserve` is available and something
/// is in flight. `None` when none is left.
fn take(queue: &Mutex<Queue>, budget: u64, reserve: u64) -> Option<(u64, PathBuf)> {
    loop {
        {
            let mut q = queue
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if q.files.is_empty() {
                return None;
            }
            let low = q.in_flight > 0 && q.memory.available().is_some_and(|a| a < reserve);
            let room = budget.saturating_sub(q.in_flight);
            let fits = |size: u64| q.in_flight == 0 || size <= room;
            let pick = if low {
                None
            } else if fits(q.files[q.files.len() - 1].0) {
                Some(q.files.len() - 1)
            } else {
                fits(q.files[0].0).then_some(0)
            };
            if let Some(k) = pick {
                let f = q.files.remove(k);
                q.in_flight += f.0;
                return Some(f);
            }
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// A file's share of the budget, given back when dropped.
struct Share<'a>(&'a Mutex<Queue>, u64);

impl Drop for Share<'_> {
    fn drop(&mut self) {
        let mut q = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.in_flight = q.in_flight.saturating_sub(self.1);
    }
}

/// Runs `survey [--seed N] [--trust-likely] [--list] [--max-mb N]
/// [--budget-mb N] [--reserve-mb N] [--part K/N] <directory>...`.
#[allow(clippy::too_many_lines)]
pub fn run(args: &[String]) -> Result<i32, String> {
    let mut seed = 1u64;
    let mut trust = Trust::Certain;
    let mut list = false;
    let mut max_mb = MAX_MB;
    let mut budget_mb = BUDGET_MB;
    let mut reserve_mb = RESERVE_MB;
    let mut part = (0u64, 1u64);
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
            "--part" => {
                i += 1;
                part = args
                    .get(i)
                    .and_then(|s| s.split_once('/'))
                    .and_then(|(k, n)| Some((k.parse().ok()?, n.parse().ok()?)))
                    .filter(|&(k, n)| k < n)
                    .ok_or("--part needs K/N, K less than N")?;
            }
            "--list" => list = true,
            "--max-mb" | "--budget-mb" | "--reserve-mb" => {
                let which = args[i].clone();
                i += 1;
                let n: u64 = args
                    .get(i)
                    .and_then(|s| s.parse().ok())
                    .ok_or_else(|| format!("{which} needs a number"))?;
                match which.as_str() {
                    "--max-mb" => max_mb = n,
                    "--budget-mb" => budget_mb = n,
                    _ => reserve_mb = n,
                }
            }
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
    // The largest first, as many at once as the budget allows, the
    // smallest filling in: no thread waits while something fits.
    let size = |p: &PathBuf| std::fs::metadata(p).map_or(0, |m| m.len());
    let mut sized: Vec<(u64, PathBuf)> = files.into_iter().map(|p| (size(&p), p)).collect();
    sized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    // (Part K of N: every Nth file by size, so that the parts, run as
    // processes of their own, take alike. A process's page faults are
    // served one at a time, and lowering faults a lot: several processes
    // keep more cores busy than more threads in one.)
    let (k, n) = part;
    let mut sized: Vec<(u64, PathBuf)> = sized
        .into_iter()
        .enumerate()
        .filter(|(i, _)| *i as u64 % n == k)
        .map(|(_, f)| f)
        .collect();
    let file_count = sized.len();
    let too_large = sized.iter().filter(|f| f.0 > max_mb << 20).count() as u64;
    sized.retain(|f| f.0 <= max_mb << 20);
    sized.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
    let queue = Mutex::new(Queue {
        files: sized,
        in_flight: 0,
        memory: Memory {
            collector: turbonop_process::Collector::new().ok(),
            read: None,
        },
    });
    let budget = budget_mb << 20;
    let images = AtomicU64::new(0);
    let bytes = AtomicU64::new(0);
    let totals: Mutex<BTreeMap<&'static str, u64>> = Mutex::new(BTreeMap::new());
    let pins: Mutex<BTreeMap<PinReason, u64>> = Mutex::new(BTreeMap::new());
    let free: Mutex<Freedom> = Mutex::new(Freedom::default());
    let failures: Mutex<BTreeMap<String, (u64, Vec<String>)>> = Mutex::new(BTreeMap::new());
    let threads = turbonop_par::threads();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some((size, path)) = take(&queue, budget, reserve_mb << 20) {
                    // (Its share, given back however this one ends.)
                    let _share = Share(&queue, size);
                    let path = &path;
                    let Ok(data) = std::fs::read(path) else {
                        continue;
                    };
                    if data.len() < 64
                        || &data[..2] != b"MZ"
                        || turbonop_pe_image::ImageFile::parse(&data).is_err()
                    {
                        continue;
                    }
                    let done = images.fetch_add(1, Ordering::Relaxed) + 1;
                    if done.is_multiple_of(100) {
                        eprintln!(
                            "survey: {done} images begun, {:.0} s",
                            start.elapsed().as_secs_f64()
                        );
                    }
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
                            freedom,
                        } => {
                            {
                                let mut f = free
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                *f = *f + freedom;
                            }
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
    if too_large > 0 {
        println!("  skipped, larger than {max_mb} MB: {too_large}");
    }
    for (what, n) in totals
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        println!("  {what}: {n}");
    }
    let free = free
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    for line in crate::freedom_lines(&free) {
        println!("  {line}");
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
