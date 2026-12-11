//! Raises every COFF object under the given paths (`.obj` and `.o` files,
//! and the members of `.lib` and `.rlib` files), lowers each back, and
//! reports how many are the same file, the failures by class, and how much
//! of the code was raised as instructions. On every core.
//!
//!     cargo run --release -p turbonop-raise --example roundtrip -- [--timing] <dir or file>...
//!
//! `--timing` raises everything once more, alone, so that raising's and
//! lowering's throughputs can be told apart (MB of objects a second,
//! every core busy).
//!
//! `--blocks` raises each module on to functions of blocks (layer 3) and
//! lowers it in the original order, which must give the same bytes; it
//! counts functions, blocks, pinned regions and why, and what didn't
//! raise and why. With `--shuffle N`, every Nth object is shuffled too,
//! with three seeds, and checked by decoding (`tests/it/check.rs`). With
//! `--timing`, raising to blocks and lowering from them are timed alone.

// Offsets in a mapped file fit in a usize; counts fit an f64's mantissa.
#![allow(clippy::cast_possible_truncation, clippy::cast_precision_loss)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_isa_code::{AnyCode, Item};
use turbonop_raise::{Contents, Module, RaiseError, SectionKind, coff, function};

#[path = "../tests/it/check.rs"]
mod shuffle_check;

fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        let Ok(entries) = std::fs::read_dir(path) else {
            return;
        };
        for e in entries.flatten() {
            walk(&e.path(), out);
        }
    } else if path.extension().and_then(|e| e.to_str()).is_some_and(|e| {
        ["obj", "lib", "o", "rlib"]
            .iter()
            .any(|x| e.eq_ignore_ascii_case(x))
    }) {
        out.push(path.to_path_buf());
    }
}

/// Counts of outcomes, each with a few examples.
#[derive(Default)]
struct Tally {
    counts: BTreeMap<String, u64>,
    examples: BTreeMap<String, Vec<String>>,
}

impl Tally {
    fn add(&mut self, key: impl Into<String>, example: &str) {
        self.add_n(key, 1, example);
    }

    fn add_n(&mut self, key: impl Into<String>, n: u64, example: &str) {
        let key = key.into();
        *self.counts.entry(key.clone()).or_default() += n;
        let e = self.examples.entry(key).or_default();
        if e.len() < 3 {
            e.push(example.to_string());
        }
    }

    fn merge(&mut self, other: Tally) {
        for (k, c) in other.counts {
            *self.counts.entry(k.clone()).or_default() += c;
            let e = self.examples.entry(k.clone()).or_default();
            for x in other.examples.get(&k).into_iter().flatten() {
                if e.len() < 3 {
                    e.push(x.clone());
                }
            }
        }
    }
}

/// The class of a raising error: what it says, without where.
fn class(e: &RaiseError) -> String {
    match e {
        RaiseError::Relocation {
            kind,
            machine,
            problem,
            ..
        } => format!(
            "relocation {} ({:#06x}): {problem:?}",
            turbonop_coff::relocation::name(*machine, *kind).unwrap_or("?"),
            machine.0
        ),
        RaiseError::Read(e) => format!("read: {}", e.what),
        other => other.to_string(),
    }
}

/// What a module's code became.
fn code_stats(m: &Module<'_>, t: &mut Tally, name: &str) {
    for s in &m.sections {
        match (&s.contents, s.kind) {
            (Contents::Code(code), _) => {
                t.add("code sections: raised as code", name);
                let (mut instructions, mut bytes, mut data, mut size) = (0u64, 0u64, 0u64, 0u64);
                let mut count = |items: &mut dyn Iterator<Item = (bool, Option<usize>, bool)>| {
                    for (i, b, d) in items {
                        if i {
                            instructions += 1;
                        }
                        if let Some(n) = b {
                            if d {
                                data += n as u64;
                            } else {
                                bytes += n as u64;
                            }
                        }
                    }
                };
                macro_rules! scan {
                    ($c:expr) => {
                        count(&mut $c.items.iter().map(|i| match i {
                            Item::Instruction(_) => (true, None, false),
                            Item::Bytes(b) => (false, Some(b.len()), false),
                            Item::Data(d) => (false, Some(d.bytes.len()), true),
                            _ => (false, None, false),
                        }))
                    };
                }
                match code {
                    AnyCode::X86(c) => scan!(c),
                    AnyCode::Arm64(c) => scan!(c),
                    _ => {}
                }
                if let turbonop_raise::SectionFormat::Coff(f) = &s.format {
                    size = f.bytes.len() as u64;
                    if !f.kinds.is_empty() {
                        t.add_n(
                            "relocation types kept as chosen",
                            f.kinds.len() as u64,
                            name,
                        );
                    }
                }
                t.add_n("code: instructions", instructions, name);
                t.add_n("code: bytes kept as bytes", bytes, name);
                t.add_n("code: bytes kept as data with references", data, name);
                t.add_n("code: bytes", size, name);
            }
            (Contents::Data(d), SectionKind::Code) => {
                t.add("CODE SECTIONS KEPT AS DATA", name);
                t.add_n(
                    "code: bytes in sections kept as data",
                    d.bytes.len() as u64,
                    name,
                );
            }
            _ => {}
        }
    }
}

/// Layer 3: raised to functions of blocks, counted, and lowered in order;
/// shuffled and checked if `shuffle`.
fn blocks(module: Module<'_>, data: &[u8], name: &str, shuffle: bool, t: &mut Tally) {
    let fm = match function::raise(module) {
        Ok(fm) => fm,
        Err(e) => {
            let what = e.to_string();
            let class = what.split_once(": ").map_or(&what[..], |(_, w)| w);
            t.add(
                format!("BLOCKS: NOT RAISED: {class}"),
                &format!("{name}: {e}"),
            );
            return;
        }
    };
    t.add("blocks: modules raised", name);
    t.add_n("blocks: functions", fm.functions.len() as u64, name);
    let blocks: usize = fm.functions.iter().map(|f| f.blocks.len()).sum();
    t.add_n("blocks: blocks", blocks as u64, name);
    t.add_n(
        "blocks: functions of one block",
        fm.functions.iter().filter(|f| f.blocks.len() == 1).count() as u64,
        name,
    );
    t.add_n(
        "blocks: displaced references",
        fm.displaced.len() as u64,
        name,
    );
    for f in &fm.functions {
        for r in &f.regions {
            t.add(format!("blocks: pinned regions: {:?}", r.reason), name);
        }
        if f.unwind.is_some() {
            t.add("blocks: functions with .pdata", name);
        }
        if f.unwind.as_ref().is_some_and(|u| u.handler.is_some()) {
            t.add("blocks: functions with a handler", name);
        }
        if !f.debug.procedures.is_empty() {
            t.add("blocks: functions with procedure records", name);
        }
        for b in &f.blocks {
            t.add(format!("blocks: terminators: {:?}", b.terminator), name);
        }
    }
    match fm.lower(&fm.identity()).map(|l| coff::lower(&l.module)) {
        Ok(Ok(out)) if out == data => t.add("blocks: lowered in order: identical", name),
        Ok(Ok(_)) => t.add("BLOCKS: LOWERED IN ORDER DIFFERS", name),
        Ok(Err(e)) | Err(e) => t.add(format!("BLOCKS: LOWER ERROR: {e}"), &format!("{name}: {e}")),
    }
    if shuffle {
        match shuffle_check::check_module(&fm, data, &[1, 2, 3]) {
            Ok(s) => {
                t.add("shuffled: modules checked", name);
                t.add_n("shuffled: functions (x3 seeds)", s.functions, name);
                t.add_n("shuffled: functions moved", s.moved, name);
                t.add_n("shuffled: instructions checked", s.instructions, name);
                t.add_n("shuffled: jumps added", s.jumps, name);
                t.add_n("shuffled: fall-throughs checked", s.fall_throughs, name);
                t.add_n("shuffled: data references checked", s.data, name);
            }
            Err(e) => {
                // "seed S: section N: item K at X (was Y): what: ...":
                // the class is what, and the instruction's opcode.
                let what = e.split(": ").nth(3).unwrap_or(&e);
                let opcode = e
                    .split_once("opcode: \"")
                    .and_then(|(_, rest)| rest.split('"').next())
                    .unwrap_or("");
                let class: String = format!("{what} {opcode}")
                    .chars()
                    .filter(|c| !c.is_ascii_digit())
                    .collect();
                t.add(format!("SHUFFLE FAILED: {class}"), &format!("{name}: {e}"));
            }
        }
    }
}

fn check(data: &[u8], name: &str, t: &mut Tally, options: Options) {
    let module = match coff::raise(data) {
        Ok(m) => m,
        Err(RaiseError::Opaque(kind)) => {
            t.add(format!("opaque, not raised: {kind:?}"), name);
            return;
        }
        Err(e @ RaiseError::Read(_)) => {
            t.add(format!("not an object: {}", class(&e)), name);
            return;
        }
        Err(e) => {
            t.add(format!("RAISE ERROR: {}", class(&e)), name);
            return;
        }
    };
    let machine = match &module.format {
        turbonop_raise::FormatData::Coff(f) => f.object.machine,
    };
    t.add(format!("raised: machine {:#06x}", machine.0), name);
    code_stats(&module, t, name);
    match coff::lower(&module) {
        Ok(out) if out == data => t.add("round trip: identical", name),
        Ok(out) => {
            let at = out.iter().zip(data).position(|(a, b)| a != b);
            t.add(
                format!(
                    "ROUND TRIP DIFFERS ({})",
                    if at.is_some() { "bytes" } else { "length" }
                ),
                &format!("{name} at {at:?}"),
            );
        }
        Err(e) => t.add(format!("LOWER ERROR: {e}"), name),
    }
    if options.blocks {
        blocks(module, data, name, options.shuffle, t);
    }
}

/// What to do besides the object round trip.
#[derive(Clone, Copy)]
struct Options {
    blocks: bool,
    shuffle: bool,
}

fn main() {
    let mut roots: Vec<String> = std::env::args().skip(1).collect();
    let timing = roots.iter().any(|r| r == "--timing");
    let blocks = roots.iter().any(|r| r == "--blocks");
    let every: Option<usize> = roots
        .iter()
        .position(|r| r == "--shuffle")
        .and_then(|k| roots.get(k + 1))
        .and_then(|n| n.parse().ok());
    if let Some(k) = roots.iter().position(|r| r == "--shuffle") {
        roots.drain(k..(k + 2).min(roots.len()));
    }
    roots.retain(|r| r != "--timing" && r != "--blocks");
    if roots.is_empty() {
        eprintln!("usage: roundtrip [--timing] [--blocks [--shuffle N]] <dir or file>...");
        std::process::exit(2);
    }
    let started = Instant::now();
    let mut paths = Vec::new();
    for r in &roots {
        walk(Path::new(r), &mut paths);
    }
    let maps: Vec<(PathBuf, turbonop_mmap::Mmap)> = turbonop_par::map_balanced(&paths, 4, |p| {
        turbonop_mmap::Mmap::open(p).map(|m| (p.clone(), m))
    })
    .into_iter()
    .filter_map(Result::ok)
    .collect();
    // Every object, and every member of every archive, is one item.
    let members: Vec<Option<Vec<(usize, usize, String)>>> =
        turbonop_par::map_balanced(&maps, 1, |(_, m)| {
            let data = m.as_slice();
            if !turbonop_archive::Archive::is_archive(data) {
                return None;
            }
            let archive = turbonop_archive::Archive::parse(data).ok()?;
            Some(
                archive
                    .files()
                    .map(|member| {
                        (
                            member.data_offset as usize,
                            member.data.len(),
                            String::from_utf8_lossy(&member.name).into_owned(),
                        )
                    })
                    .collect(),
            )
        });
    let mut items = Vec::new();
    let (mut objects, mut libraries) = (0, 0);
    for (i, m) in members.into_iter().enumerate() {
        match m {
            Some(m) => {
                libraries += 1;
                items.extend(m.into_iter().map(|(at, len, n)| (i, at, len, n)));
            }
            None => {
                objects += 1;
                items.push((i, 0, maps[i].1.as_slice().len(), String::new()));
            }
        }
    }
    let bytes: u64 = items.iter().map(|i| i.2 as u64).sum();
    eprintln!(
        "{objects} objects and {libraries} archives: {} files, {:.1} MiB, on {} threads",
        items.len(),
        bytes as f64 / f64::from(1u32 << 20),
        turbonop_par::threads()
    );
    let data_of = |&(file, at, len, _): &(usize, usize, usize, String)| {
        &maps[file].1.as_slice()[at..at + len]
    };
    if timing {
        let t = Instant::now();
        let raised: u64 = turbonop_par::map_balanced(&items, 8, |item| {
            u64::from(coff::raise(data_of(item)).is_ok())
        })
        .into_iter()
        .sum();
        let raise = t.elapsed().as_secs_f64();
        let t = Instant::now();
        let mut lowers: Vec<(f64, usize)> = turbonop_par::map_balanced(&items, 8, |item| {
            let Ok(m) = coff::raise(data_of(item)) else {
                return 0.0;
            };
            let t = Instant::now();
            let _ = coff::lower(&m);
            t.elapsed().as_secs_f64()
        })
        .into_iter()
        .zip(0..)
        .collect();
        let both = t.elapsed().as_secs_f64();
        lowers.sort_by(|a, b| b.0.total_cmp(&a.0));
        for &(s, i) in lowers.iter().take(5) {
            let (file, _, len, member) = &items[i];
            eprintln!(
                "  slowest lower: {s:.3} s, {len} bytes: {} {member}",
                maps[*file].0.display()
            );
        }
        let mb = bytes as f64 / 1e6;
        if blocks {
            // (Each module raised to blocks, then lowered from them, each
            // timed alone in its item, summed over the threads' time.)
            let t = Instant::now();
            let times: Vec<(f64, f64, f64)> = turbonop_par::map_balanced(&items, 8, |item| {
                let Ok(m) = coff::raise(data_of(item)) else {
                    return (0.0, 0.0, 0.0);
                };
                let t0 = Instant::now();
                let Ok(fm) = function::raise(m) else {
                    return (0.0, 0.0, 0.0);
                };
                let up = t0.elapsed().as_secs_f64();
                let t1 = Instant::now();
                let _ = fm.lower(&fm.identity());
                let down = t1.elapsed().as_secs_f64();
                let orders: Vec<Vec<usize>> = fm
                    .functions
                    .iter()
                    .enumerate()
                    .map(|(i, f)| function::shuffle(f, i as u64))
                    .collect();
                let t2 = Instant::now();
                let _ = fm.lower(&orders);
                (up, down, t2.elapsed().as_secs_f64())
            });
            let wall = t.elapsed().as_secs_f64();
            let threads = turbonop_par::threads() as f64;
            let (up, down, shuffled) = times
                .iter()
                .fold((0.0, 0.0, 0.0), |a, b| (a.0 + b.0, a.1 + b.1, a.2 + b.2));
            eprintln!(
                "blocks ({wall:.2} s wall, with raising): raise to blocks {:.1} MB/s, lower in order {:.1} MB/s, lower shuffled {:.1} MB/s (per thread-second x {threads} threads)",
                mb / up * threads,
                mb / down * threads,
                mb / shuffled * threads,
            );
        }
        eprintln!(
            "raise: {raised} objects, {raise:.2} s, {:.1} MB/s; lower: {:.2} s, {:.1} MB/s; both: {:.1} MB/s",
            mb / raise,
            (both - raise).max(1e-9),
            mb / (both - raise).max(1e-9),
            mb / both
        );
    }
    let tally = Mutex::new(Tally::default());
    turbonop_par::map_balanced(&items, 8, |item| {
        let (file, at, len, member) = item;
        let (path, map) = &maps[*file];
        let name = if *at == 0 && *len == map.as_slice().len() {
            path.display().to_string()
        } else {
            format!("{} ({member} at {at:#x})", path.display())
        };
        let mut t = Tally::default();
        // (Its index: where it is in the items.)
        let index =
            (std::ptr::from_ref(item).addr() - items.as_ptr().addr()) / size_of_val(item).max(1);
        let options = Options {
            blocks,
            shuffle: blocks && every.is_some_and(|n| n > 0 && index % n == 0),
        };
        check(data_of(item), &name, &mut t, options);
        tally.lock().unwrap().merge(t);
    });
    let tally = tally.into_inner().unwrap();
    for (k, c) in &tally.counts {
        println!("{c:>12}  {k}");
        let notable = k
            .split(' ')
            .next()
            .map(|w| w.trim_end_matches(':'))
            .is_some_and(|w| w.len() > 1 && w.bytes().all(|b| b.is_ascii_uppercase()));
        if notable {
            for e in &tally.examples[k] {
                println!("              e.g. {e}");
            }
        }
    }
    eprintln!("{:.1} s", started.elapsed().as_secs_f64());
}
