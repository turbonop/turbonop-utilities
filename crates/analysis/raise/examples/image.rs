//! Raises each x64 or ARM64 image given (with its PDB beside it, or after `=`:
//! `app.exe=app.pdb`) and lowers it back: says whether the bytes are the
//! same, where they first differ if not, what the module holds, and how
//! fast raising and lowering went. With `--spread N`, also the move check
//! (`tests/it/spread.rs`): lowered with N bytes before every code piece,
//! and the moved image checked reference by reference.
//!
//! With `--pdb`, the PDB is rewritten too (`tests/it/rewrite.rs`): with
//! nothing moved, it must read as the original but for its identity; with
//! `--spread N`, for the moved image, which `compare-images` must find
//! equivalent to the original, whose PDB must have every public,
//! procedure, and line at its moved address, and whose new FIXUP stream
//! must raise it again; and how fast the rewrite went. `--out DIR` writes
//! each moved image and its PDB into DIR, under the image's name, so they
//! can be run and symbolized. `--time` prints the rewrite's phases' times.
//!
//! `--fixups` prints the PDB's FIXUP records first.
//!
//!     cargo run --release -p turbonop-raise --example image -- [--repeat N] [--spread N] [--pdb] [--time] [--out DIR] [--fixups] <image>...

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_raise::{Contents, pe};

#[path = "../tests/it/rewrite.rs"]
mod rewrite;
#[path = "../tests/it/spread.rs"]
mod spread;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut repeat = 1usize;
    if let Some(k) = args.iter().position(|a| a == "--repeat") {
        repeat = args.get(k + 1).and_then(|n| n.parse().ok()).unwrap_or(1);
        args.drain(k..(k + 2).min(args.len()));
    }
    let mut padding = None;
    if let Some(k) = args.iter().position(|a| a == "--spread") {
        padding = args.get(k + 1).and_then(|n| n.parse::<u32>().ok());
        args.drain(k..(k + 2).min(args.len()));
    }
    let with_pdb = match args.iter().position(|a| a == "--pdb") {
        Some(k) => {
            args.remove(k);
            true
        }
        None => false,
    };
    if let Some(k) = args.iter().position(|a| a == "--time") {
        args.remove(k);
        turbonop_pdb_write::set_timing(true);
    }
    let fixups = match args.iter().position(|a| a == "--fixups") {
        Some(k) => {
            args.remove(k);
            true
        }
        None => false,
    };
    let mut out = None;
    if let Some(k) = args.iter().position(|a| a == "--out") {
        out = args.get(k + 1).map(PathBuf::from);
        args.drain(k..(k + 2).min(args.len()));
    }
    if args.is_empty() {
        eprintln!("usage: image [--repeat N] [--spread N] [--pdb] [--out DIR] <image>[=<pdb>]...");
        return ExitCode::from(2);
    }
    let mut failed = false;
    for arg in &args {
        let (image, pdb) = match arg.split_once('=') {
            Some((i, p)) => (PathBuf::from(i), PathBuf::from(p)),
            None => (PathBuf::from(arg), Path::new(arg).with_extension("pdb")),
        };
        if fixups && let Err(e) = print_fixups(&image, &pdb) {
            println!("{}: {e}", image.display());
            failed = true;
        }
        if let Err(e) = run(&image, &pdb, repeat) {
            println!("{}: {e}", image.display());
            failed = true;
        }
        if with_pdb && let Err(e) = pdb_checks(&image, &pdb, padding, repeat, out.as_deref()) {
            println!("  PDB: {e}");
            failed = true;
        }
        if let Some(padding) = padding {
            match spread_check(&image, &pdb, padding) {
                Ok(m) => println!(
                    "  moved: {} pieces, {} FIXUP records checked, {} bytes",
                    m.pieces,
                    m.references,
                    m.image.len()
                ),
                Err(e) => {
                    println!("  move check: {e}");
                    failed = true;
                }
            }
        }
    }
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

/// Prints the PDB's FIXUP records, in the stream's order: each one's
/// site, type, target, and flags.
fn print_fixups(image: &Path, pdb: &Path) -> Result<(), String> {
    let data = std::fs::read(image).map_err(|e| e.to_string())?;
    let file = turbonop_pe_image::ImageFile::parse(&data).map_err(|e| e.to_string())?;
    let machine = turbonop_coff::Machine(file.file_header().machine.get());
    let pdb_data = std::fs::read(pdb).map_err(|e| format!("{}: {e}", pdb.display()))?;
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).map_err(|e| e.to_string())?;
    let debug = pe::Debug::read(&pdb).map_err(|e| e.to_string())?;
    for f in debug.fixups.as_deref().unwrap_or(&[]) {
        let name = turbonop_coff::relocation::name(machine, f.kind).unwrap_or("?");
        println!(
            "  {:08x} {name:16} -> {:08x} flags {:04x}",
            f.site, f.target, f.flags
        );
    }
    Ok(())
}

fn run(image: &Path, pdb: &Path, repeat: usize) -> Result<(), String> {
    let data = std::fs::read(image).map_err(|e| e.to_string())?;
    let pdb_data = std::fs::read(pdb).map_err(|e| format!("{}: {e}", pdb.display()))?;
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).map_err(|e| e.to_string())?;
    let (mut read, mut raised, mut lowered) = (0.0, 0.0, 0.0);
    let mut out = None;
    for _ in 0..repeat {
        let t = Instant::now();
        let debug = pe::Debug::read(&pdb).map_err(|e| e.to_string())?;
        read += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let module = pe::raise(&data, &debug).map_err(|e| format!("raise: {e}"))?;
        raised += t.elapsed().as_secs_f64();
        let t = Instant::now();
        let l = pe::lower(&module).map_err(|e| format!("lower: {e}"))?;
        lowered += t.elapsed().as_secs_f64();
        out = Some((module_summary(&module), l));
    }
    let (summary, l) = out.ok_or("nothing ran")?;
    let n = repeat as f64;
    let mb = data.len() as f64 / 1e6;
    println!(
        "{}: {summary}; read the PDB in {:.1} ms; raised in {:.1} ms ({:.0} MB/s), lowered in {:.1} ms ({:.0} MB/s)",
        image.display(),
        1e3 * read / n,
        1e3 * raised / n,
        mb * n / raised,
        1e3 * lowered / n,
        mb * n / lowered,
    );
    if l.image == data {
        println!("  identical");
        Ok(())
    } else {
        let at = l
            .image
            .iter()
            .zip(&data)
            .position(|(a, b)| a != b)
            .unwrap_or(l.image.len().min(data.len()));
        explain(&data, &l.image);
        Err(format!(
            "DIFFERENT: {} bytes against {}, first at file offset {at:#x}",
            l.image.len(),
            data.len()
        ))
    }
}

fn spread_check(image: &Path, pdb: &Path, padding: u32) -> Result<spread::Moved, String> {
    let data = std::fs::read(image).map_err(|e| e.to_string())?;
    let pdb_data = std::fs::read(pdb).map_err(|e| e.to_string())?;
    let pdb = turbonop_pdb::Pdb::parse(&pdb_data).map_err(|e| e.to_string())?;
    let debug = pe::Debug::read(&pdb).map_err(|e| e.to_string())?;
    spread::check(&data, &debug, padding)
}

/// The PDB rewritten: with nothing moved, and moved by `padding` bytes
/// before every code piece; the moved image and PDB written into `out`.
fn pdb_checks(
    image: &Path,
    pdb: &Path,
    padding: Option<u32>,
    repeat: usize,
    out: Option<&Path>,
) -> Result<(), String> {
    let data = std::fs::read(image).map_err(|e| e.to_string())?;
    let pdb_data = std::fs::read(pdb).map_err(|e| e.to_string())?;
    let parsed = turbonop_pdb::Pdb::parse(&pdb_data).map_err(|e| e.to_string())?;
    let debug = pe::Debug::read(&parsed).map_err(|e| e.to_string())?;
    let identity = rewrite::identity(&data, &pdb_data, &debug)?;
    println!(
        "  PDB, nothing moved: {} of {} streams differ ({:?}: the PDB's identity); {} bytes, was {}; the file {}",
        identity.differing.len(),
        identity.streams,
        identity.differing,
        identity.sizes.1,
        identity.sizes.0,
        match &identity.file {
            None => "the same bytes but the identity".to_string(),
            Some(why) => format!("differs beyond the identity: {why}"),
        }
    );
    let Some(padding) = padding else {
        return Ok(());
    };
    // The rewrite alone, timed.
    let (module, original) = rewrite::lowered(&data, &debug)?;
    let moved_module = spread::spread(&module, padding);
    let lowered = pe::lower(&moved_module).map_err(|e| e.to_string())?;
    let fixups = debug.fixups.as_deref().ok_or("no FIXUP stream")?;
    let (mut map_time, mut fixup_time, mut total) = (0.0, 0.0, 0.0);
    let mut with = None;
    for _ in 0..repeat {
        let t = Instant::now();
        let map = pe::address_map(&original, &lowered).map_err(|e| e.to_string())?;
        map_time += t.elapsed().as_secs_f64();
        let t = Instant::now();
        pe::fixups(fixups, &map, &original, &lowered).map_err(|e| e.to_string())?;
        fixup_time += t.elapsed().as_secs_f64();
        let t = Instant::now();
        with =
            Some(pe::with_pdb(&original, &lowered, &pdb_data, fixups).map_err(|e| e.to_string())?);
        total += t.elapsed().as_secs_f64();
    }
    let with = with.ok_or("nothing ran")?;
    let n = repeat as f64;
    let mb = pdb_data.len() as f64 / 1e6;
    println!(
        "  PDB rewritten ({:.0} MB): {:.1} ms ({:.0} MB/s): the address map ({} stretches) {:.1} ms, FIXUP ({} records) {:.1} ms; {} streams written, {} kept; {} addresses moved; {} bytes, from {}",
        mb,
        1e3 * total / n,
        mb * n / total,
        with.map.stretches().len(),
        1e3 * map_time / n,
        with.fixups.kept,
        1e3 * fixup_time / n,
        with.rewritten.streams_written,
        with.rewritten.streams_kept,
        with.rewritten.addresses,
        with.pdb.len(),
        pdb_data.len(),
    );
    // The checks.
    let t = Instant::now();
    let moved = rewrite::moved(&data, &pdb_data, &debug, padding)?;
    match &moved.equivalent {
        Ok(()) => println!("  PDB, moved: equivalent by compare-images"),
        Err(report) => println!("  PDB, moved: NOT equivalent by compare-images:\n{report}"),
    }
    println!(
        "  PDB, moved: {} publics, {} procedures, {} lines, {} frame records at their moved addresses; {} addresses symbolized alike; raised again from {} FIXUP records, lowered identical ({:.1} s)",
        moved.publics,
        moved.procedures,
        moved.lines,
        moved.frames,
        moved.symbolized,
        moved.fixups,
        t.elapsed().as_secs_f64()
    );
    if let Some(dir) = out {
        std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        let name = image.file_name().ok_or("no file name")?;
        let to = dir.join(name);
        std::fs::write(&to, &moved.with.image).map_err(|e| e.to_string())?;
        std::fs::write(to.with_extension("pdb"), &moved.with.pdb).map_err(|e| e.to_string())?;
        println!("  wrote {}", to.display());
    }
    Ok(())
}

fn module_summary(module: &turbonop_raise::Module<'_>) -> String {
    let (mut code, mut data, mut zero) = (0, 0, 0);
    let mut kept_as_data = 0;
    let mut instructions = 0;
    for s in &module.sections {
        match &s.contents {
            Contents::Code(c) => {
                code += 1;
                instructions += match c {
                    turbonop_isa_code::AnyCode::X86(c) => c
                        .items
                        .iter()
                        .filter(|i| matches!(i, turbonop_isa_code::Item::Instruction(_)))
                        .count(),
                    turbonop_isa_code::AnyCode::Arm64(c) => c
                        .items
                        .iter()
                        .filter(|i| matches!(i, turbonop_isa_code::Item::Instruction(_)))
                        .count(),
                    _ => 0,
                };
            }
            Contents::Data(_) => {
                data += 1;
                if s.kind == turbonop_raise::SectionKind::Code {
                    kept_as_data += 1;
                }
            }
            Contents::Uninitialized(_) => zero += 1,
        }
    }
    let references: usize = module
        .sections
        .iter()
        .map(|s| match &s.contents {
            Contents::Data(d) => d.references.len(),
            _ => 0,
        })
        .sum();
    format!(
        "{} pieces ({code} code, {kept_as_data} code kept as data, {data} data, {zero} zero-fill), {instructions} instructions, {references} data references, {} symbols",
        module.sections.len(),
        module.symbols.len()
    )
}

/// Where two images differ: headers, directories, and each section.
fn explain(old: &[u8], new: &[u8]) {
    use turbonop_pe_image::model::Image;
    let (Ok(a), Ok(b)) = (Image::parse(old), Image::parse(new)) else {
        println!("  (the lowered image doesn't parse)");
        return;
    };
    if a.headers != b.headers {
        println!("  headers: {:x?}\n       vs {:x?}", a.headers, b.headers);
    }
    for (i, (x, y)) in a.directories.iter().zip(&b.directories).enumerate() {
        if x != y {
            println!("  directory {i}: {x:x?} vs {y:x?}");
        }
    }
    for (x, y) in a.sections.iter().zip(&b.sections) {
        let name = String::from_utf8_lossy(&x.name);
        if (
            x.virtual_address,
            x.virtual_size,
            x.size_of_raw_data,
            x.pointer_to_raw_data,
        ) != (
            y.virtual_address,
            y.virtual_size,
            y.size_of_raw_data,
            y.pointer_to_raw_data,
        ) {
            println!(
                "  {name}: rva {:#x} size {:#x} raw {:#x} at {:#x} vs rva {:#x} size {:#x} raw {:#x} at {:#x}",
                x.virtual_address,
                x.virtual_size,
                x.size_of_raw_data,
                x.pointer_to_raw_data,
                y.virtual_address,
                y.virtual_size,
                y.size_of_raw_data,
                y.pointer_to_raw_data
            );
        }
        let diffs: Vec<usize> = x
            .data
            .iter()
            .zip(y.data.iter())
            .enumerate()
            .filter(|(_, (p, q))| p != q)
            .map(|(k, _)| k)
            .collect();
        if let Some(&first) = diffs.first() {
            let at = first.saturating_sub(8);
            let end = (first + 24).min(x.data.len()).min(y.data.len());
            println!(
                "  {name}: {} bytes differ, first at RVA {:#x}\n    {:02x?}\n vs {:02x?}",
                diffs.len(),
                x.virtual_address as usize + first,
                &x.data[at..end],
                &y.data[at..end]
            );
        }
    }
}
