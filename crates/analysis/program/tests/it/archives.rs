//! The libraries of an image's objects, found by comparing it with archives,
//! against what its linker's map says (testdata/archives, built by
//! tools/archives/build.py).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use turbonop_linkmap::unix;
use turbonop_macho::SliceChoice;
use turbonop_program::{Error, Opened};
use turbonop_program_model::libraries::Known;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/archives")
        .join(name)
}

fn open(program: &str, archives: &[&str]) -> Result<Opened, Error> {
    let directory = testdata(program);
    let archives: Vec<PathBuf> = archives.iter().map(|a| directory.join(a)).collect();
    Opened::open_or_infer(&directory.join("program"), None, SliceChoice::Host)?
        .with_archives(&archives)
}

/// An object with a library: its library's file name, its name, how that is
/// known, and its ranges.
type Found = (String, String, Known, Vec<(u64, u64)>);

/// Every object with a library.
fn found(program: &str, archives: &[&str]) -> Vec<Found> {
    let opened = open(program, archives).unwrap();
    let program = opened.program().unwrap();
    let model = program.model().unwrap();
    let mut out = Vec::new();
    for (i, c) in (0u32..).zip(&model.compilands) {
        if c.library_known == Known::No {
            continue;
        }
        let names = model.libraries[c.library as usize].name.split(" or ");
        let names: Vec<&str> = names
            .map(|n| n.rsplit(['/', '\\']).next().unwrap())
            .collect();
        let mine = model.pieces.iter().filter(|p| p.compiland == i);
        let ranges = mine.map(|p| (p.range.addr, p.range.end())).collect();
        out.push((names.join(" or "), c.name.clone(), c.library_known, ranges));
    }
    out.sort();
    out
}

/// What the linker's map says of `program`: each address's archive and
/// member, by address, with where it ends.
fn mapped(program: &str) -> BTreeMap<u64, (u64, String, String)> {
    let text = std::fs::read_to_string(testdata(&format!("{program}/program.map.txt")));
    let map = unix::parse(&text.unwrap()).unwrap();
    // (Of a WebAssembly module, only its functions: from the first, which is
    // after how many there are.)
    let functions = map.pieces.iter().filter(|p| p.section == "CODE");
    let code = functions.filter_map(|p| p.offset).min();
    let mut out = BTreeMap::new();
    for p in map.pieces.iter().filter(|p| p.size > 0) {
        let (archive, member) = unix::split_member(&map.files[p.file]);
        let start = match (code, p.address, p.offset) {
            (Some(code), _, Some(offset)) if p.section == "CODE" => offset - code + 1,
            (Some(_), ..) => continue,
            (None, address, _) => address,
        };
        let archive = archive.unwrap_or_default().to_string();
        out.insert(start, (start + p.size, archive, member.to_string()));
    }
    out
}

/// Nothing is said of what is another's, and most of what is an archive's is
/// found.
#[test]
fn as_the_linkers_maps_say() {
    for (program, objects, least) in [
        // (But a function that is weak, which main.c defines too.)
        ("elf-x64", 3, 97),
        ("elf-x64-debug", 3, 97),
        ("elf-x64-stripped", 2, 20),
        ("elf-arm64", 3, 97),
        // (Its linker shortens a function only its object names.)
        ("elf-riscv64", 3, 85),
        ("macho-arm64", 3, 97),
        ("wasm32", 3, 97),
    ] {
        let map = mapped(program);
        let found = found(program, &["libshapes.a", "libwords.a"]);
        assert_eq!(found.len(), objects, "{program}: {found:?}");
        let mut attributed = 0;
        for (library, member, known, ranges) in &found {
            assert_eq!(*known, Known::Contents, "{program}: {member}");
            for &(start, end) in ranges {
                for (at, (stop, archive, object)) in map.range(..end) {
                    let shared = end.min(*stop).saturating_sub(start.max(*at));
                    // (A WebAssembly function's range is without its size.)
                    if shared == 0 {
                        continue;
                    }
                    assert_eq!(
                        (library, member),
                        (archive, object),
                        "{program}: {start:#x}-{end:#x}, {at:#x}"
                    );
                    attributed += shared;
                }
            }
        }
        let archived: u64 = map
            .iter()
            .filter(|(_, m)| !m.1.is_empty())
            .map(|(at, m)| m.0 - at)
            .sum();
        assert!(
            attributed * 100 >= archived * least,
            "{program}: {attributed} of {archived}"
        );
    }
}

/// Another version of a library defines the same names, but isn't the same;
/// and beside the right one, says nothing.
#[test]
fn another_version_is_only_possible() {
    for program in ["elf-x64", "elf-arm64", "macho-arm64", "wasm32"] {
        let later = found(program, &["libwords-later.a"]);
        assert_eq!(later.len(), 1, "{program}: {later:?}");
        let (library, member, known, _) = &later[0];
        assert_eq!((&**library, &**member), ("libwords-later.a", "words.o"));
        assert_eq!(*known, Known::Names, "{program}");
        let both = found(program, &["libwords-later.a", "libwords.a"]);
        assert_eq!(both.len(), 1, "{program}: {both:?}");
        assert_eq!((&*both[0].0, both[0].2), ("libwords.a", Known::Contents));
    }
}

/// Of two archives with the same member, either may be its library.
#[test]
fn one_of_several() {
    let copy = std::env::temp_dir().join(format!("turbonop-archives-{}.a", std::process::id()));
    std::fs::copy(testdata("elf-x64/libwords.a"), &copy).unwrap();
    let all = found("elf-x64", &["libwords.a", copy.to_str().unwrap()]);
    let _ = std::fs::remove_file(&copy);
    assert_eq!(all.len(), 1, "{all:?}");
    assert!(all[0].0.starts_with("libwords.a or "), "{all:?}");
    assert_eq!(all[0].2, Known::Several);
}

/// What can't be an archive of the image's is refused, and why.
#[test]
fn others_are_refused() {
    let why = |program, archive| open(program, &[archive]).err().unwrap().to_string();
    assert!(why("elf-x64", "../elf-arm64/libwords.a").contains("for arm64"));
    assert!(why("elf-x64", "program").contains("not a static library"));
    assert!(why("elf-x64", "none.a").contains("none.a"));
    let object = testdata("../thread-local/elf-x64.o");
    let object = Opened::open_or_infer(&object, None, SliceChoice::Host).unwrap();
    let archives = [testdata("elf-x64/libwords.a")];
    let error = object.with_archives(&archives).err().unwrap().to_string();
    assert!(error.contains("isn't linked"), "{error}");
}
