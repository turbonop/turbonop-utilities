//! Raises each x64 image given (with its PDB beside it, or after `=`:
//! `app.exe=app.pdb`) and lowers it back: says whether the bytes are the
//! same, where they first differ if not, what the module holds, and how
//! fast raising and lowering went. With `--spread N`, also the move check
//! (`tests/it/spread.rs`): lowered with N bytes before every code piece,
//! and the moved image checked reference by reference.
//!
//!     cargo run --release -p turbonop-raise --example image -- [--repeat N] [--spread N] <image>...

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Instant;

use turbonop_global_alloc as _;
use turbonop_raise::{Contents, pe};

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
    if args.is_empty() {
        eprintln!("usage: image [--repeat N] [--spread N] <image>[=<pdb>]...");
        return ExitCode::from(2);
    }
    let mut failed = false;
    for arg in &args {
        let (image, pdb) = match arg.split_once('=') {
            Some((i, p)) => (PathBuf::from(i), PathBuf::from(p)),
            None => (PathBuf::from(arg), Path::new(arg).with_extension("pdb")),
        };
        if let Err(e) = run(&image, &pdb, repeat) {
            println!("{}: {e}", image.display());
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

fn module_summary(module: &turbonop_raise::Module<'_>) -> String {
    let (mut code, mut data, mut zero) = (0, 0, 0);
    let mut kept_as_data = 0;
    let mut instructions = 0;
    for s in &module.sections {
        match &s.contents {
            Contents::Code(c) => {
                code += 1;
                if let turbonop_isa_code::AnyCode::X86(c) = c {
                    instructions += c
                        .items
                        .iter()
                        .filter(|i| matches!(i, turbonop_isa_code::Item::Instruction(_)))
                        .count();
                }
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
