//! What tiers B and C pin of an image's code, and where they disagree
//! (docs/raising-images.md, *Free to move*): for each tier, the bytes of
//! code pinned by reason; then the code tier B pins that tier C leaves
//! free, by tier B's reason, with examples (the piece, its name, and what
//! pinned it), and the converse.
//!
//!     cargo run --release -p turbonop-raise --example pins -- [--examples N] <image> [<pdb>]

use std::collections::BTreeMap;
use std::process::ExitCode;

use turbonop_global_alloc as _;
use turbonop_raise::pe::{self, PinReason, Pinning, Trust};
use turbonop_raise::{Contents, FormatData, Module, SectionFormat, SymbolFormat};

/// A tier's pieces of code: (RVA, size, reason if pinned, cause, name).
type Pieces = Vec<(u32, u32, Option<PinReason>, u32, String)>;

fn main() -> ExitCode {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut examples = 12usize;
    if let Some(k) = args.iter().position(|a| a == "--examples") {
        args.remove(k);
        if k < args.len() {
            examples = args.remove(k).parse().unwrap_or(examples);
        }
    }
    // `--causes REASON`: every piece pinned for a reason whose text holds
    // REASON, with what pinned it (the module and symbol there).
    let mut causes = None;
    if let Some(k) = args.iter().position(|a| a == "--causes") {
        args.remove(k);
        if k < args.len() {
            causes = Some(args.remove(k));
        }
    }
    let Some(image) = args.first() else {
        eprintln!("usage: pins [--examples N] <image> [<pdb>]");
        return ExitCode::from(2);
    };
    let data = match std::fs::read(image) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("{image}: {e}");
            return ExitCode::FAILURE;
        }
    };
    let pdb_data = args.get(1).map(std::fs::read).transpose();
    let pdb_data = match pdb_data {
        Ok(p) => p,
        Err(e) => {
            eprintln!("the PDB: {e}");
            return ExitCode::FAILURE;
        }
    };
    let parsed = pdb_data
        .as_deref()
        .map(turbonop_pdb::Pdb::parse)
        .transpose();
    let Ok(parsed) = parsed else {
        eprintln!("the PDB doesn't read");
        return ExitCode::FAILURE;
    };
    let debug = parsed.as_ref().map(pe::Debug::read).transpose();
    let Ok(debug) = debug else {
        eprintln!("the PDB doesn't read");
        return ExitCode::FAILURE;
    };
    let modules = parsed
        .as_ref()
        .map(pe::read_modules)
        .transpose()
        .ok()
        .flatten()
        .unwrap_or_default();
    let mut tiers: Vec<(&str, Pieces)> = Vec::new();
    for (name, debug, modules) in [("B", debug.as_ref(), &modules[..]), ("C", None, &[][..])] {
        if name == "B" && debug.is_none() {
            continue;
        }
        let t = std::time::Instant::now();
        let mut inference = match pe::infer(&data, debug) {
            Ok(i) => i,
            Err(e) => {
                eprintln!("tier {name}: doesn't infer: {e}");
                return ExitCode::FAILURE;
            }
        };
        let (functions, pinning) =
            match pe::raise_for_moving(&data, &mut inference, modules, Trust::Certain) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("tier {name}: {e}");
                    return ExitCode::FAILURE;
                }
            };
        let tables = inference.jump_tables.len();
        let pieces = code_pieces(&functions.functions.module, &pinning);
        if let Some(reason) = &causes {
            list_causes(&functions.functions.module, &pinning, reason, examples);
        }
        println!(
            "tier {name} ({:.1} s): {} pieces of code, {} bytes; {tables} jump tables found",
            t.elapsed().as_secs_f64(),
            pieces.len(),
            pieces.iter().map(|p| u64::from(p.1)).sum::<u64>()
        );
        let mut by: BTreeMap<Option<PinReason>, (u64, u64)> = BTreeMap::new();
        for p in &pieces {
            let e = by.entry(p.2).or_default();
            e.0 += 1;
            e.1 += u64::from(p.1);
        }
        for (r, (n, bytes)) in &by {
            let what = r.map_or("free".to_string(), |r| r.to_string());
            println!("  {n:>7} pieces, {bytes:>9} bytes: {what}");
        }
        tiers.push((name, pieces));
    }
    if let [(_, b), (_, c)] = &tiers[..] {
        compare("B", b, "C", c, examples);
        compare("C", c, "B", b, examples);
    }
    ExitCode::SUCCESS
}

/// Every piece of code of `module` (in a code section), with its pinning.
fn code_pieces(module: &Module<'_>, pinning: &Pinning) -> Pieces {
    let FormatData::Pe(format) = &module.format else {
        return Vec::new();
    };
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    for s in &module.symbols {
        if let SymbolFormat::Pe(f) = &s.format
            && !s.name.is_empty()
        {
            names
                .entry(f.rva)
                .or_insert_with(|| String::from_utf8_lossy(&s.name).into_owned());
        }
    }
    let mut out = Vec::new();
    for (k, s) in module.sections.iter().enumerate() {
        let SectionFormat::Pe(p) = &s.format else {
            continue;
        };
        let code = format
            .image
            .sections
            .get(usize::from(p.output))
            .is_some_and(|o| o.characteristics & 0x2000_0020 != 0);
        if !code || matches!(s.contents, Contents::Uninitialized(_)) {
            continue;
        }
        let name = names.get(&p.rva).cloned().unwrap_or_default();
        out.push((
            p.rva,
            p.size,
            pinning.reasons.get(k).copied().flatten(),
            pinning.causes.get(k).copied().unwrap_or(0),
            name,
        ));
    }
    out.sort_by_key(|p| p.0);
    out
}

/// The code `a` pins that `b` leaves free, by `a`'s reason: bytes, and
/// examples.
fn compare(an: &str, a: &Pieces, bn: &str, b: &Pieces, examples: usize) {
    // `b`'s free bytes, as ranges.
    let free: Vec<(u32, u32)> = b
        .iter()
        .filter(|p| p.2.is_none())
        .map(|p| (p.0, p.0 + p.1))
        .collect();
    let free_in = |from: u32, to: u32| -> u64 {
        let i = free.partition_point(|f| f.1 <= from);
        free[i..]
            .iter()
            .take_while(|f| f.0 < to)
            .map(|f| u64::from(f.1.min(to) - f.0.max(from)))
            .sum()
    };
    let mut by: BTreeMap<PinReason, (u64, u64, Vec<String>)> = BTreeMap::new();
    for p in a {
        let Some(r) = p.2 else { continue };
        let bytes = free_in(p.0, p.0 + p.1);
        if bytes == 0 {
            continue;
        }
        let e = by.entry(r).or_default();
        e.0 += 1;
        e.1 += bytes;
        if e.2.len() < examples {
            e.2.push(format!("{:08x}+{:x} {} (cause {:08x})", p.0, p.1, p.4, p.3));
        }
    }
    println!("code tier {an} pins that tier {bn} leaves free:");
    for (r, (n, bytes, list)) in &by {
        println!("  {n:>7} pieces, {bytes:>9} bytes: {r}");
        for e in list {
            println!("           {e}");
        }
    }
}

/// Lists the pieces of `module` pinned for a reason whose text holds
/// `reason`: by what pinned them, the module and the symbol before it, and
/// the piece's name; at most `examples` (the counts by module are whole).
fn list_causes(module: &Module<'_>, pinning: &Pinning, reason: &str, examples: usize) {
    let FormatData::Pe(format) = &module.format else {
        return;
    };
    let mut names: BTreeMap<u32, String> = BTreeMap::new();
    for s in &module.symbols {
        if let SymbolFormat::Pe(f) = &s.format
            && !s.name.is_empty()
        {
            names
                .entry(f.rva)
                .or_insert_with(|| String::from_utf8_lossy(&s.name).into_owned());
        }
    }
    let mut places: Vec<(u32, u32, Option<u16>)> = module
        .sections
        .iter()
        .filter_map(|s| match &s.format {
            SectionFormat::Pe(p) => Some((p.rva, p.size, p.module)),
            _ => None,
        })
        .collect();
    places.sort_unstable();
    let module_of = |rva: u32| -> String {
        let i = places.partition_point(|p| p.0 <= rva);
        i.checked_sub(1)
            .map(|i| places[i])
            .filter(|p| rva < p.0 + p.1)
            .and_then(|p| p.2)
            .and_then(|m| format.modules.get(usize::from(m)))
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_default()
    };
    let before = |rva: u32| -> String {
        names
            .range(..=rva)
            .next_back()
            .map(|(&at, n)| format!("{n}+{:x}", rva - at))
            .unwrap_or_default()
    };
    let mut by_module: BTreeMap<String, (u64, u64)> = BTreeMap::new();
    let mut shown = 0;
    for (k, s) in module.sections.iter().enumerate() {
        let (SectionFormat::Pe(p), Some(r)) =
            (&s.format, pinning.reasons.get(k).copied().flatten())
        else {
            continue;
        };
        if !r.to_string().contains(reason) || !pinning.code[k] {
            continue;
        }
        let cause = pinning.causes[k];
        let e = by_module.entry(module_of(cause)).or_default();
        e.0 += 1;
        e.1 += u64::from(p.size);
        if shown < examples {
            shown += 1;
            println!(
                "  {:08x}+{:x} {}: cause {cause:08x} {} [{}]",
                p.rva,
                p.size,
                names.get(&p.rva).map_or("", |n| n.as_ref()),
                before(cause),
                module_of(cause)
            );
        }
    }
    let mut list: Vec<_> = by_module.into_iter().collect();
    list.sort_by_key(|e| core::cmp::Reverse(e.1.1));
    println!("  by the module holding the cause:");
    for (m, (n, bytes)) in list.iter().take(40) {
        println!("    {n:>6} pieces {bytes:>9} bytes: {m}");
    }
}
