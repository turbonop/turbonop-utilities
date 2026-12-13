//! Tiers B and C (docs/raising-images.md): raises each image given without
//! its FIXUP stream, its references inferred, and lowers it back.
//!
//! For each image (with its PDB beside it, or after `=`): tier B (with the
//! PDB) and tier C (without), each lowered and compared with the image
//! byte for byte; where the PDB has a FIXUP stream, each scored against
//! tier A's references (found, missed, wrong, false positives, by kind),
//! with what stayed data (pinned).
//!
//! With `--identity <directory>...`, every PE file under each directory
//! (recursively, read only) is raised in tier C and lowered, on every
//! core: the count, the bytes, the failures by cause, and the throughput.
//! Nothing is run, and nothing is written.
//!
//!     cargo run --release -p turbonop-raise --example infer -- [-v] [--pieces] [--near RVA] [--out FILE] <image>[=<pdb>]...
//!     cargo run --release -p turbonop-raise --example infer -- --identity [--list] <directory>...

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_raise::{Contents, Module, pe};

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |args: &mut Vec<String>, name: &str| match args.iter().position(|a| a == name) {
        Some(k) => {
            args.remove(k);
            true
        }
        None => false,
    };
    let verbose = flag(&mut args, "-v");
    let show_pieces = flag(&mut args, "--pieces");
    // `--near RVA`: the inferred records whose sites or targets are near
    // it, and the pieces there, before raising (to see why one fails).
    let near = args.iter().position(|a| a == "--near").and_then(|k| {
        args.remove(k);
        (k < args.len()).then(|| args.remove(k))
    });
    let near = near.and_then(|n| u32::from_str_radix(n.trim_start_matches("0x"), 16).ok());
    // `--out FILE`: tier C's lowered image, written (to compare).
    let out = args.iter().position(|a| a == "--out").and_then(|k| {
        args.remove(k);
        (k < args.len()).then(|| PathBuf::from(args.remove(k)))
    });
    let identity = flag(&mut args, "--identity");
    let list = flag(&mut args, "--list");
    if args.is_empty() {
        eprintln!(
            "usage: infer [-v] <image>[=<pdb>]...\n       infer --identity [--list] <directory>..."
        );
        return ExitCode::from(2);
    }
    if identity {
        return identity_check(&args, list);
    }
    let mut failed = false;
    for arg in &args {
        let (image, pdb) = match arg.split_once('=') {
            Some((i, p)) => (PathBuf::from(i), PathBuf::from(p)),
            None => (PathBuf::from(arg), Path::new(arg).with_extension("pdb")),
        };
        if let Err(e) = one(&image, &pdb, verbose, show_pieces, near, out.as_deref()) {
            println!("{}: {e}", image.display());
            failed = true;
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// What a module holds: code and data pieces and bytes.
fn pieces(module: &Module<'_>) -> (usize, u64, usize, u64) {
    let (mut code, mut code_bytes, mut data, mut data_bytes) = (0, 0, 0, 0);
    for s in &module.sections {
        let turbonop_raise::SectionFormat::Pe(pe) = &s.format else {
            continue;
        };
        match &s.contents {
            Contents::Code(_) => {
                code += 1;
                code_bytes += u64::from(pe.size);
            }
            _ => {
                data += 1;
                data_bytes += u64::from(pe.size);
            }
        }
    }
    (code, code_bytes, data, data_bytes)
}

fn one(
    image: &Path,
    pdb: &Path,
    verbose: bool,
    show_pieces: bool,
    near: Option<u32>,
    out: Option<&Path>,
) -> Result<(), String> {
    let data = std::fs::read(image).map_err(|e| e.to_string())?;
    let pdb_data = std::fs::read(pdb).ok();
    let parsed = pdb_data
        .as_deref()
        .map(turbonop_pdb::Pdb::parse)
        .transpose()
        .map_err(|e| format!("the PDB: {e}"))?;
    let debug = parsed
        .as_ref()
        .map(pe::Debug::read)
        .transpose()
        .map_err(|e| format!("the PDB: {e}"))?;
    let truth = match &debug {
        Some(d) if d.fixups.is_some() => {
            Some(pe::references(&data, d).map_err(|e| format!("tier A: {e}"))?)
        }
        _ => None,
    };
    let mut failed = false;
    println!("{}:", image.display());
    if let Some(t) = &truth {
        println!("  tier A: {} references", t.len());
    }
    for tier in [pe::Tier::B, pe::Tier::C] {
        let given = match tier {
            pe::Tier::B => match &debug {
                Some(d) => Some(d),
                None => continue,
            },
            pe::Tier::C => None,
        };
        let start = Instant::now();
        let inference = pe::infer(&data, given).map_err(|e| format!("tier {tier:?}: {e}"))?;
        let inferred = start.elapsed();
        if let Some(rva) = near {
            let close = |x: u32| x.abs_diff(rva) <= 32;
            for i in &inference.inferred {
                if close(i.record.site) || close(i.record.target) {
                    println!(
                        "  tier {tier:?}: {:08x} type {:2} -> {:08x} {:?} {}",
                        i.record.site,
                        i.record.kind,
                        i.record.target,
                        i.confidence,
                        i.source.name()
                    );
                }
            }
            match pe::inferred_references(&data, &inference) {
                Ok(found) => {
                    for r in found.iter().filter(|r| r.table) {
                        if close(r.site) || close(r.target) {
                            println!(
                                "  tier {tier:?}: {:08x} table -> {:08x}+{} {:?}",
                                r.site, r.target, r.addend, r.relation
                            );
                        }
                    }
                }
                Err(e) => println!("  tier {tier:?}: the references: {e}"),
            }
            for c in &inference.debug.contributions {
                let start = data_rva(&data, c.section, c.offset);
                if let Some(start) = start
                    && start <= rva.saturating_add(32)
                    && rva <= start.saturating_add(c.size).saturating_add(32)
                {
                    println!("  tier {tier:?}: piece {start:08x} size {:#x}", c.size);
                }
            }
        }
        let module =
            pe::raise_inferred(&data, &inference).map_err(|e| format!("tier {tier:?}: {e}"))?;
        let raised = start.elapsed();
        let lowered = pe::lower(&module).map_err(|e| format!("tier {tier:?}: lowering: {e}"))?;
        let total = start.elapsed();
        let same = lowered.image == data;
        if let Some(out) = out
            && tier == pe::Tier::C
        {
            std::fs::write(out, &lowered.image).map_err(|e| format!("{}: {e}", out.display()))?;
        }
        let (code, code_bytes, data_pieces, data_bytes) = pieces(&module);
        if show_pieces {
            for s in &module.sections {
                if let turbonop_raise::SectionFormat::Pe(p) = &s.format {
                    let what = match &s.contents {
                        Contents::Code(_) => "code",
                        Contents::Data(_) => "data",
                        Contents::Uninitialized(_) => "zero",
                    };
                    println!("    piece {:08x} {:6} {what} {:?}", p.rva, p.size, p.module);
                }
            }
        }
        println!(
            "  tier {tier:?}: {} references inferred ({} dropped, {} short branches out, {} handlers' tables unread); {code} code pieces ({code_bytes} bytes), {data_pieces} data pieces ({data_bytes} bytes, pinned); {}; infer {:.1} ms, raise {:.1} ms, lower {:.1} ms",
            inference.inferred.len(),
            inference.dropped,
            inference.short_branches,
            inference.unread_tables,
            if same {
                "byte-identical".to_string()
            } else {
                let at = lowered
                    .image
                    .iter()
                    .zip(&data)
                    .position(|(a, b)| a != b)
                    .unwrap_or(lowered.image.len().min(data.len()));
                failed = true;
                format!(
                    "DIFFERS at file offset {at:#x} ({})",
                    difference(&data, &lowered.image)
                )
            },
            inferred.as_secs_f64() * 1e3,
            (raised - inferred).as_secs_f64() * 1e3,
            (total - raised).as_secs_f64() * 1e3,
        );
        let mut sources: BTreeMap<&str, (u64, u64, u64)> = BTreeMap::new();
        for i in &inference.inferred {
            let e = sources.entry(i.source.name()).or_default();
            match i.confidence {
                pe::Confidence::Certain => e.0 += 1,
                pe::Confidence::OneOf(_) => e.1 += 1,
                pe::Confidence::Likely => e.2 += 1,
            }
        }
        for (s, (c, o, l)) in &sources {
            println!("    {s}: {c} certain, {o} one of two, {l} likely");
        }
        if let Some(t) = &truth {
            let score = pe::score(&data, t, &inference).map_err(|e| format!("score: {e}"))?;
            println!(
                "    {:<28} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7}",
                "tier A's, by kind", "truth", "same", "place", "other", "label", "missed", "wrong"
            );
            let mut sum = pe::ScoreLine::default();
            for l in &score.lines {
                println!(
                    "    {:<28} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7}",
                    l.kind,
                    l.truth,
                    l.same,
                    l.same_place,
                    l.other_piece,
                    l.label,
                    l.missed,
                    l.wrong
                );
                sum.truth += l.truth;
                sum.same += l.same;
                sum.same_place += l.same_place;
                sum.other_piece += l.other_piece;
                sum.label += l.label;
                sum.missed += l.missed;
                sum.wrong += l.wrong;
            }
            println!(
                "    {:<28} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7} {:>7}",
                "all",
                sum.truth,
                sum.same,
                sum.same_place,
                sum.other_piece,
                sum.label,
                sum.missed,
                sum.wrong
            );
            let fp: u64 = score.false_positives.iter().map(|f| f.1).sum();
            print!("    false positives: {fp}");
            for (s, n) in &score.false_positives {
                print!("; {} {n}", s.name());
            }
            println!("; branches across cuts {}", score.branches_across_cuts);
            for (c, n, right) in &score.by_confidence {
                println!("    {c:?}: {n} inferred, {right} naming tier A's place");
            }
            if verbose {
                let found =
                    pe::inferred_references(&data, &inference).map_err(|e| e.to_string())?;
                let by: BTreeMap<u32, &pe::ImageReference> =
                    found.iter().map(|r| (r.site, r)).collect();
                for r in t {
                    match by.get(&r.site) {
                        Some(f)
                            if f.target == r.target && f.addend == r.addend && f.kind == r.kind => {
                        }
                        Some(f) => println!(
                            "      {:08x} A {:2} {:08x}{:+} | {:?} {:2} {:08x}{:+} {:?}",
                            r.site,
                            r.kind,
                            r.target,
                            r.addend,
                            tier,
                            f.kind,
                            f.target,
                            f.addend,
                            inference
                                .inferred
                                .iter()
                                .find(|i| i.record.site == r.site)
                                .map(|i| (i.confidence, i.source.name()))
                        ),
                        None => println!(
                            "      {:08x} A {:2} {:08x}{:+} | missed{}",
                            r.site,
                            r.kind,
                            r.target,
                            r.addend,
                            if r.table { " (table)" } else { "" }
                        ),
                    }
                }
                let sites: std::collections::BTreeSet<u32> = t.iter().map(|r| r.site).collect();
                for i in &inference.inferred {
                    if !sites.contains(&i.record.site) {
                        println!(
                            "      {:08x} false {:2} {:08x} {:?} {}",
                            i.record.site,
                            i.record.kind,
                            i.record.target,
                            i.confidence,
                            i.source.name()
                        );
                    }
                }
            }
        }
    }
    if failed {
        Err("doesn't lower to itself".into())
    } else {
        Ok(())
    }
}

/// Every PE file under `roots`.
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

/// The cause of a failure, as a short phrase without its RVA.
fn cause(e: &str) -> String {
    let e = e.trim();
    // (Drop an "at 0x..." and numbers, so like failures count together.)
    let mut out = String::new();
    for word in e.split_whitespace() {
        if word.starts_with("0x")
            || word
                .chars()
                .all(|c| c.is_ascii_hexdigit() || c == ':' || c == ',')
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

/// Where a lowered image first differs from the original: a header
/// field, or a section by name (the checksum and the certificate's
/// directory aside, which differ whenever anything does).
fn difference(data: &[u8], lowered: &[u8]) -> String {
    let u32_at = |at: usize| {
        data.get(at..at + 4)
            .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
    };
    let u16_at = |at: usize| u32_at(at) & 0xFFFF;
    let pe = u32_at(0x3c);
    let optional = pe + 24;
    let checksum = optional + 0x40;
    // (PE32+: the certificate's directory, which goes when anything changes.)
    let security = optional + 0x90;
    let sections = optional + u16_at(pe + 20);
    let count = u16_at(pe + 6);
    let Some(at) = lowered
        .iter()
        .zip(data)
        .enumerate()
        .position(|(k, (a, b))| {
            a != b
                && !(checksum..checksum + 4).contains(&k)
                && !(security..security + 8).contains(&k)
        })
    else {
        return format!(
            "lowered to a different size ({} bytes, not {})",
            lowered.len(),
            data.len()
        );
    };
    let size = if lowered.len() == data.len() {
        ""
    } else {
        "a different size, "
    };
    let place = if at < sections + 40 * count {
        let field = if at < optional {
            "the file header".to_string()
        } else if at < sections {
            format!("optional header field +{:#x}", (at - optional) & !3)
        } else {
            format!("section header field +{:#x}", ((at - sections) % 40) & !3)
        };
        format!("the headers, {field}")
    } else {
        (0..count)
            .map(|k| sections + 40 * k)
            .find(|&h| {
                let (raw, size) = (u32_at(h + 20), u32_at(h + 16));
                (raw..raw + size).contains(&at)
            })
            .map_or_else(
                || "past the sections".to_string(),
                |h| {
                    let name = data.get(h..h + 8).unwrap_or_default();
                    let name = String::from_utf8_lossy(name);
                    format!("section {}", name.trim_end_matches('\0'))
                },
            )
    };
    format!("lowered to {size}differences in {place}, first at {at:#x}")
}

fn identity_check(roots: &[String], list: bool) -> ExitCode {
    let start = Instant::now();
    let mut files = Vec::new();
    for r in roots {
        walk(Path::new(r), &mut files);
    }
    files.sort();
    let next = AtomicUsize::new(0);
    let images = AtomicU64::new(0);
    let bytes = AtomicU64::new(0);
    let identical = AtomicU64::new(0);
    let identical_bytes = AtomicU64::new(0);
    let failures: Mutex<BTreeMap<String, (u64, Vec<String>)>> = Mutex::new(BTreeMap::new());
    let inferred = AtomicU64::new(0);
    let code_pieces = AtomicU64::new(0);
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    let read_time = Mutex::new(std::time::Duration::ZERO);
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                loop {
                    let k = next.fetch_add(1, Ordering::Relaxed);
                    let Some(path) = files.get(k) else { break };
                    let t = Instant::now();
                    let Ok(data) = std::fs::read(path) else {
                        continue;
                    };
                    *read_time.lock().unwrap() += t.elapsed();
                    if data.len() < 64 || &data[..2] != b"MZ" {
                        continue;
                    }
                    if turbonop_pe_image::ImageFile::parse(&data).is_err() {
                        continue;
                    }
                    images.fetch_add(1, Ordering::Relaxed);
                    bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
                        || -> Result<(), String> {
                            let inference = pe::infer(&data, None).map_err(|e| e.to_string())?;
                            inferred.fetch_add(inference.inferred.len() as u64, Ordering::Relaxed);
                            let module =
                                pe::raise_inferred(&data, &inference).map_err(|e| e.to_string())?;
                            code_pieces.fetch_add(pieces(&module).0 as u64, Ordering::Relaxed);
                            let lowered =
                                pe::lower(&module).map_err(|e| format!("lowering: {e}"))?;
                            if lowered.image != data {
                                return Err(difference(&data, &lowered.image));
                            }
                            Ok(())
                        },
                    ))
                    .unwrap_or_else(|p| {
                        let message = p
                            .downcast_ref::<&str>()
                            .map(ToString::to_string)
                            .or_else(|| p.downcast_ref::<String>().cloned())
                            .unwrap_or_default();
                        Err(format!("panicked: {message}"))
                    });
                    match result {
                        Ok(()) => {
                            identical.fetch_add(1, Ordering::Relaxed);
                            identical_bytes.fetch_add(data.len() as u64, Ordering::Relaxed);
                        }
                        Err(e) => {
                            let mut f = failures.lock().unwrap();
                            let entry = f.entry(cause(&e)).or_default();
                            entry.0 += 1;
                            if entry.1.len() < 5 || list {
                                entry.1.push(format!("{} ({e})", path.display()));
                            }
                        }
                    }
                }
            });
        }
    });
    let elapsed = start.elapsed().as_secs_f64();
    let images = images.into_inner();
    let bytes = bytes.into_inner();
    println!(
        "{} files, {images} images, {:.1} MB, in {elapsed:.1} s on {threads} threads ({:.1} MB/s; reading {:.1} s of thread time)",
        files.len(),
        bytes as f64 / 1e6,
        bytes as f64 / 1e6 / elapsed,
        read_time.into_inner().unwrap().as_secs_f64(),
    );
    println!(
        "byte-identical: {} images, {:.1} MB; {} references inferred, {} code pieces",
        identical.load(Ordering::Relaxed),
        identical_bytes.load(Ordering::Relaxed) as f64 / 1e6,
        inferred.load(Ordering::Relaxed),
        code_pieces.load(Ordering::Relaxed),
    );
    let failures = failures.into_inner().unwrap();
    let mut by: Vec<_> = failures.into_iter().collect();
    by.sort_by_key(|b| std::cmp::Reverse(b.1.0));
    for (cause, (n, examples)) in &by {
        println!("{n:>6}  {cause}");
        for e in examples.iter().take(if list { usize::MAX } else { 3 }) {
            println!("          {e}");
        }
    }
    ExitCode::SUCCESS
}

/// The RVA of `offset` in section `section` (1-based) of the image `data`.
fn data_rva(data: &[u8], section: u16, offset: u32) -> Option<u32> {
    let image = turbonop_pe_image::model::Image::parse(data).ok()?;
    let s = image.sections.get(usize::from(section).checked_sub(1)?)?;
    s.virtual_address.checked_add(offset)
}
