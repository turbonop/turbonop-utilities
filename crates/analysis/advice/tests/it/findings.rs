//! Findings against SizeBench's analyses (`testdata/sizebench/findings`,
//! from `tools/sizebench-oracle --findings`).

use turbonop_advice::findings;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::{AnyImage, ImageView};
use turbonop_program_model::{model, symbols};

fn root() -> String {
    format!("{}/../../../testdata/sizebench", env!("CARGO_MANIFEST_DIR"))
}

#[test]
fn duplicate_data_matches_sizebench() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(format!("{}/findings", root())).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bin = format!("{}/bin", root());
        let Some(image_path) = ["dll", "exe"]
            .iter()
            .map(|e| format!("{bin}/{name}.{e}"))
            .find(|p| std::path::Path::new(p).exists())
        else {
            continue;
        };
        let image_data = std::fs::read(&image_path).unwrap();
        let pdb_data = std::fs::read(format!("{bin}/{name}.pdb")).unwrap();
        let image = AnyImage::parse(&image_data).unwrap();
        let debug = DebugInfo::parse(&pdb_data).unwrap();
        let model = model::model(&image, &debug).unwrap();
        let syms = symbols::build(&image, &debug, &model).unwrap();
        // (Symbols name the debug information's modules.)
        let modules = debug.compilands().unwrap();
        // SizeBench counts only copies in compilands with section
        // contributions; the object that built a precompiled header has
        // none, but its copies are as real as the others. (A classified
        // divergence: ours, without those copies, must be SizeBench's.)
        let contributing: std::collections::HashSet<u32> = debug
            .contributions()
            .unwrap()
            .iter()
            .map(|c| c.compiland)
            .collect();
        let mut ours: Vec<String> = findings::duplicate_data(&image, &debug, &syms)
            .into_iter()
            .filter_map(|mut d| {
                d.copies
                    .retain(|c| c.1.is_some_and(|m| contributing.contains(&m)));
                (d.copies.len() > 1).then_some(d)
            })
            .map(|d| {
                let mut compilands: Vec<&str> = d
                    .copies
                    .iter()
                    .map(|c| modules[c.1.unwrap() as usize].name.as_str())
                    .collect();
                compilands.sort_unstable();
                format!(
                    "DUPDATA {} size={} vsize={} copies={} wasted={} | {}",
                    d.name,
                    d.size.file,
                    d.size.vm,
                    d.copies.len(),
                    d.wasted().file,
                    compilands.join(" | ")
                )
            })
            .collect();
        ours.sort();
        // SizeBench counts writable variables too, each compiland's own
        // state (Just My Code's flags, a header's `static int`): another
        // classified divergence. (Constant: `const`, or read-only.)
        let writable: Vec<(u64, u64)> = image
            .sections()
            .iter()
            .filter(|s| s.flags.contains(turbonop_image::SectionFlags::WRITE))
            .filter_map(|s| Some((s.address, s.end()?)))
            .collect();
        let wanted: turbonop_hash::Set<(u64, u32)> = syms
            .iter()
            .filter_map(|s| Some((s.addr, s.compiland?)))
            .collect();
        let defs = debug.variable_definitions(&wanted).unwrap();
        let state: std::collections::HashSet<&str> = syms
            .iter()
            .filter(|s| s.file_static)
            .filter(|s| {
                let constant = s
                    .compiland
                    .and_then(|c| defs.get(&(s.addr, c)))
                    .is_some_and(|d| d.constant);
                !constant && writable.iter().any(|&(a, e)| s.addr >= a && s.addr < e)
            })
            .map(|s| s.name.as_str())
            .collect();
        let theirs: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("DUPDATA "))
            .filter(|l| {
                let name = l["DUPDATA ".len()..].split(" size=").next().unwrap_or("");
                !state.contains(name)
            })
            .map(str::to_string)
            .collect();
        checked += theirs.len();
        for l in theirs.iter().filter(|l| !ours.contains(l)) {
            failures.push(format!("{name}: missing {l}"));
        }
        for l in ours.iter().filter(|l| !theirs.contains(l)) {
            failures.push(format!("{name}: extra {l}"));
        }
    }
    // (Most of what SizeBench lists is writable: Just My Code's flags.)
    assert!(checked >= 10, "{checked}");
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// `f(int) const` as `f`.
fn without_arguments(function: &str) -> String {
    turbonop_program_model::templates::strip_parameters(function).to_string()
}

#[test]
fn wasteful_virtuals_match_sizebench() {
    let mut checked = 0;
    let mut failures = Vec::new();
    for entry in std::fs::read_dir(format!("{}/findings", root())).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_stem().unwrap().to_str().unwrap().to_string();
        let bin = format!("{}/bin", root());
        let Some(image_path) = ["dll", "exe"]
            .iter()
            .map(|e| format!("{bin}/{name}.{e}"))
            .find(|p| std::path::Path::new(p).exists())
        else {
            continue;
        };
        let image_data = std::fs::read(&image_path).unwrap();
        let pdb_data = std::fs::read(format!("{bin}/{name}.pdb")).unwrap();
        let image = AnyImage::parse(&image_data).unwrap();
        let debug = DebugInfo::parse(&pdb_data).unwrap();
        let word = u64::from(image.arch().pointer_size().unwrap_or(8));
        let classes = debug.classes().unwrap();
        let mut namer = turbonop_program_model::names::Namer::new(&debug);
        let mut ours: Vec<String> = findings::wasteful_virtuals(&classes, &mut namer, word)
            .iter()
            .map(|w| {
                let functions: Vec<String> = w
                    .pure_with_one_override
                    .iter()
                    .map(|f| format!("pure:{f}"))
                    .chain(w.unoverridden.iter().map(|f| format!("unoverridden:{f}")))
                    .collect();
                // (Without their arguments, whose types SizeBench spells in
                // its own way.)
                let functions = functions.iter().map(|f| without_arguments(f));
                let functions: Vec<String> = functions.collect();
                format!(
                    "WASTEFUL {} wasted={} perslot={} | {}",
                    w.class,
                    w.wasted(),
                    w.per_slot,
                    functions.join(" | ")
                )
            })
            .collect();
        ours.sort();
        let theirs: Vec<String> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("WASTEFUL "))
            .map(|l| {
                let fields: Vec<String> = l.split(" | ").map(without_arguments).collect();
                fields.join(" | ")
            })
            .collect();
        checked += theirs.len();
        for l in theirs.iter().filter(|l| !ours.contains(l)) {
            failures.push(format!("{name}: missing {l}"));
        }
        for l in ours.iter().filter(|l| !theirs.contains(l)) {
            failures.push(format!("{name}: extra {l}"));
        }
    }
    assert!(checked > 30, "{checked}");
    assert!(
        failures.is_empty(),
        "{} differences:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// A .NET assembly's field data that is the same, byte for byte, is found
/// whatever its fields' names; nothing else is looked for.
#[test]
fn duplicate_field_data() {
    let clr = format!(
        "{}/../../../testdata/clr/Sample.dll",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut data = std::fs::read(clr).unwrap();
    let find = |data: &[u8], size: Option<u64>| {
        let image = AnyImage::parse(data).unwrap();
        let debug = DebugInfo::parse(data).unwrap();
        let model = model::model(&image, &debug).unwrap();
        let mut syms = symbols::build(&image, &debug, &model).unwrap();
        syms.retain(|s| s.kind == symbols::SymbolKind::Data);
        syms.sort_by_key(|s| s.addr);
        assert_eq!(syms.len(), 2);
        if let Some(size) = size {
            for s in &mut syms {
                s.size.file = size;
                s.size.vm = size;
            }
        }
        let places: Vec<u64> = syms.iter().map(|s| s.addr).collect();
        (findings::find(&image, &debug, &syms), places)
    };
    let (none, places) = find(&data, None);
    assert!(none.duplicates.is_empty() && none.known.duplicates);
    assert!(!none.known.families && !none.known.virtuals);
    // (The section's bytes are 0x1E00 before their addresses, in the file.)
    let at = |a: u64| usize::try_from(a - 0x1E00).unwrap();
    data.copy_within(at(places[0])..at(places[0]) + 16, at(places[1]));
    let (one, _) = find(&data, Some(16));
    assert_eq!(one.duplicates.len(), 1);
    assert_eq!(one.duplicates[0].copies.len(), 2);
    assert_eq!(one.duplicates[0].wasted().file, 16);
}
