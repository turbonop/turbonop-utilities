//! ReadyToRun images' native code: the fixture's (testdata/clr/ReadyToRun.dll,
//! written by tools/clr/readytorun.py), as that script made it; the
//! machine's framework assemblies', whose tables must agree with each other;
//! and damaged ones, which must not panic.

#![allow(clippy::cast_possible_truncation)]

use std::path::{Path, PathBuf};

use turbonop_clr::CliImage;
use turbonop_clr::r2r::debug::{self, Bound, Source};
use turbonop_clr::r2r::names::Namer;
use turbonop_clr::r2r::{NativeKind, ReadyToRun, section};

use crate::hostile::Rng;
use crate::walk;

fn fixture() -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read(root.join("../../../testdata/clr/ReadyToRun.dll")).unwrap()
}

#[test]
fn methods() {
    let data = fixture();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let image = cli.native_image().unwrap().unwrap();
    assert_eq!(image.problems(), []);
    assert!(!image.is_composite());
    let namer = Namer::new(&image, Some(cli.metadata()));
    let found: Vec<(String, NativeKind, usize, u32)> = image
        .methods()
        .iter()
        .map(|m| {
            let sizes = image.functions_of(m).map(|f| f.end.unwrap() - f.start);
            (
                namer.native_method(m),
                m.kind,
                m.functions.len(),
                sizes.sum(),
            )
        })
        .collect();
    let own = |name: &str| format!("Compiled.Program::{name}");
    use NativeKind::{Instance, Method};
    assert_eq!(
        found,
        [
            (own("Add(int32, int32)"), Method, 1, 4),
            (own("Twice(int32)"), Method, 1, 18),
            // (Its finally is a function of its own.)
            (own("Guarded(int32)"), Method, 2, 29 + 26),
            (own("Same<int32>(!!0)"), Instance, 1, 3),
            (own("Same<class System.__Canon>(!!0)"), Instance, 1, 4),
        ]
    );
}

#[test]
fn cells_and_fixups() {
    let data = fixture();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let image = cli.native_image().unwrap().unwrap();
    let namer = Namer::new(&image, Some(cli.metadata()));
    let cells: Vec<(u32, String)> = image
        .cells()
        .iter()
        .map(|c| (c.section, namer.fixup(c.fixup.as_ref().unwrap())))
        .collect();
    let cells: Vec<(u32, &str)> = cells.iter().map(|(s, n)| (*s, n.as_str())).collect();
    assert_eq!(
        cells,
        [
            (0, "type [System.Console]System.Console"),
            (1, "call Compiled.Program::Add(int32, int32)"),
            (1, "call Compiled.Program::Twice(int32)"),
            (1, "call [System.Console]System.Console::WriteLine(string)"),
            (2, "string \"done\""),
        ]
    );
    let fixups: Vec<_> = image
        .methods()
        .iter()
        .map(|m| image.fixups(m).unwrap())
        .collect();
    // Guarded's: the console, and its string.
    assert_eq!(
        fixups,
        [vec![], vec![], vec![(0, 0), (2, 0)], vec![], vec![]]
    );
}

#[test]
fn bounds() {
    let data = fixture();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let image = cli.native_image().unwrap().unwrap();
    let bound = |native, source, call| Bound {
        native,
        source,
        call,
    };
    assert_eq!(
        debug::bounds(&image, 1).unwrap(),
        [
            bound(0, Source::Prolog, false),
            bound(4, Source::Il(0), false),
            bound(12, Source::Il(0), true),
            bound(13, Source::Epilog, false),
        ]
    );
    // The instantiations have none.
    assert_eq!(debug::bounds(&image, 4).unwrap(), []);
}

/// The framework's assemblies of every version of .NET beside the one the
/// machine's `dotnet` runs.
fn framework() -> Vec<PathBuf> {
    let listed = |dir: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(dir).into_iter().flatten().flatten();
        entries.map(|e| e.path()).collect()
    };
    let own = walk::framework_dir();
    let versions = own.as_deref().and_then(Path::parent).map(listed);
    let mut files: Vec<PathBuf> = versions
        .unwrap_or_default()
        .iter()
        .flat_map(|dir| listed(dir))
        .filter(|p| p.extension().is_some_and(|e| e == "dll"))
        .collect();
    files.sort();
    files
}

/// What is wrong with `image`'s tables, as they are of each other.
fn disagreements(image: &ReadyToRun<'_>, namer: &Namer<'_, '_>) -> Vec<String> {
    let mut wrong: Vec<String> = image.problems().iter().map(ToString::to_string).collect();
    let mut owners = vec![0u32; image.functions().len()];
    for m in image.methods() {
        for f in m.functions.clone().chain(m.cold.clone()) {
            owners[f as usize] += 1;
        }
        let name = namer.native_method(m);
        if name.contains("::0x") || name.contains("[?]") {
            wrong.push(format!("{name}: no name"));
        }
        if let Err(e) = image.fixups(m) {
            wrong.push(format!("{name}: {e}"));
        }
        let size: u64 = image
            .functions_of(m)
            .map(|f| f.end.map_or(0, |end| u64::from(end - f.start)))
            .sum();
        match debug::bounds(image, m.functions.start) {
            Ok(bounds) if bounds.iter().any(|b| u64::from(b.native) > size) => {
                wrong.push(format!("{name}: a bound past its code"));
            }
            Ok(_) => {}
            Err(e) => wrong.push(format!("{name}: {e}")),
        }
    }
    // Every function is one method's.
    for (f, n) in image.functions().iter().zip(owners) {
        if n != 1 || f.end.is_none() {
            wrong.push(format!("function {:#x}: of {n} methods", f.start));
        }
    }
    let unread = image.cells().iter().filter(|c| c.fixup.is_none()).count();
    if unread > 0 {
        wrong.push(format!("{unread} cells' signatures can't be read"));
    }
    wrong
}

#[test]
fn the_frameworks_tables_agree() {
    let files = framework();
    let methods = turbonop_par::map(&files, 1, |p| {
        let data = std::fs::read(p).unwrap();
        let cli = CliImage::parse_bytes(&data).ok()??;
        let image = cli.native_image().unwrap()?;
        let namer = Namer::new(&image, Some(cli.metadata()));
        let wrong = disagreements(&image, &namer);
        assert!(
            wrong.is_empty(),
            "{}: {} wrong: {:#?}",
            p.display(),
            wrong.len(),
            &wrong[..wrong.len().min(10)]
        );
        Some(image.methods().len())
    });
    if files.is_empty() {
        eprintln!("no .NET runtime: skipped");
        return;
    }
    assert!(methods.into_iter().flatten().sum::<usize>() > 50_000);
}

/// Everything of the native image `data` may be, read.
fn read_all(data: &[u8]) {
    let Ok(Some(cli)) = CliImage::parse_bytes(data) else {
        return;
    };
    let Ok(Some(image)) = cli.native_image() else {
        return;
    };
    let namer = Namer::new(&image, Some(cli.metadata()));
    let _ = disagreements(&image, &namer);
    for m in image.methods() {
        let _ = turbonop_clr::r2r::variables::locations(&image, m.functions.start);
    }
    for c in image.cells() {
        let _ = c.fixup.map(|f| namer.fixup(&f));
    }
    let _ = image.owner();
}

/// The fixture with bytes of its native tables changed, and cut short.
#[test]
fn damaged_ones_never_panic() {
    let data = fixture();
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let pe = cli.pe();
    let tables = pe.sections().iter().find(|s| s.name.starts_with(b".rdata"));
    let tables = tables.unwrap();
    let start = tables.pointer_to_raw_data.get() as usize;
    let size = tables.virtual_size.get() as usize;
    let seeds: Vec<u64> = (0..20_000).collect();
    turbonop_par::map(&seeds, 64, |&seed| {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut d = data.clone();
        for _ in 0..1 + rng.below(4) {
            let at = start + rng.below(size);
            d[at] = match rng.below(4) {
                0 => 0,
                1 => 0xFF,
                2 => d[at] ^ (1 << rng.below(8)),
                _ => rng.next() as u8,
            };
        }
        let read = std::panic::catch_unwind(|| read_all(&d));
        assert!(read.is_ok(), "seed {seed}");
    });
    for n in start..start + size {
        read_all(&data[..n]);
    }
    // One that .NET's compiler compiled, and is composite.
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let composite = root.join("../../../testdata/clr/crossgen/composite/composite.r2r.dll");
    let composite = std::fs::read(composite).unwrap();
    turbonop_par::map(&seeds, 64, |&seed| {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut d = composite.clone();
        let at = 0x200 + rng.below(d.len() - 0x200);
        d[at] ^= rng.next() as u8;
        read_all(&d);
        read_all(&composite[..at]);
    });
    // One whose methods have variables.
    let trim = root.join("../../../testdata/clr/crossgen/Trim.dll");
    let trim = std::fs::read(trim).unwrap();
    turbonop_par::map(&seeds, 64, |&seed| {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut d = trim.clone();
        let at = 0x200 + rng.below(d.len() - 0x200);
        d[at] ^= rng.next() as u8;
        read_all(&d);
    });
    // A version whose bounds are packed otherwise, and one that is composite.
    let header = cli.native_image().unwrap().unwrap().header().clone();
    assert!(header.section(section::DEBUG_INFO).is_some());
    let at = data.windows(4).position(|w| w == b"RTR\0").unwrap();
    for version in [2, 6, 14, 16, 17, 26] {
        let mut d = data.clone();
        d[at + 4] = version;
        read_all(&d);
        d[at + 8] = 0xFF;
        read_all(&d);
    }
}
