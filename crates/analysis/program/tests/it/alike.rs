//! One program, built for every instruction set (tools/alike/alike.c), of
//! which the same is found: what each of its functions refers to, and,
//! with its symbols gone, where its functions are.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use turbonop_image::ImageView as _;
use turbonop_program::Opened;
use turbonop_references::xref::Xref;

/// Every build, but those of the program changed.
fn builds() -> Vec<PathBuf> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/alike");
    let mut out: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|x| x == "elf"))
        .filter(|p| !p.to_string_lossy().ends_with("-v2.elf"))
        .collect();
    out.sort();
    assert_eq!(out.len(), 24);
    out
}

/// What each of the program's functions, and its table of functions, refers
/// to, of what it names.
const REFERENCES: [(&str, &[&str]); 14] = [
    ("_start", &["chooses", "counter", "switches"]),
    ("actions", &["doubled", "leaf", "tripled"]),
    ("acts", &["doubled", "leaf", "tripled"]),
    ("chooses", &["chosen", "tail"]),
    ("counted", &["counter"]),
    ("doubled", &["leaf"]),
    ("element", &["array"]),
    ("greets", &["greeting"]),
    ("leaf", &[]),
    ("leaves", &["counted", "farewell"]),
    ("recorded", &["record"]),
    (
        "switches",
        &[
            "acts", "counted", "doubled", "element", "greets", "leaves", "recorded", "tail",
        ],
    ),
    ("tail", &["tripled"]),
    ("tripled", &["leaf"]),
];

fn open(path: &Path) -> Opened {
    Opened::open_or_infer(path, None, turbonop_macho::SliceChoice::Host).unwrap()
}

fn named(x: &Xref, name: &str) -> u32 {
    x.ids()
        .find(|&n| x.names[n as usize] == name || plain(&x.names[n as usize]) == name)
        .unwrap_or_else(|| panic!("no {name}"))
}

/// Whether `n` is a name of the program's own: not a stub's, a GOT's
/// entry's, or a jump table's, which not every build has.
fn own(n: &str) -> bool {
    REFERENCES.iter().any(|r| r.0 == n)
        || [
            "counter", "array", "record", "greeting", "farewell", "chosen",
        ]
        .contains(&n)
}

/// A name without the `_` that C's names have in 32-bit x86's COFF files.
fn plain(name: &str) -> &str {
    name.strip_prefix('_').unwrap_or(name)
}

/// What `from` refers to, of what `wanted` names, by name.
fn referred<'x>(x: &'x Xref, from: &str, wanted: impl Fn(&str) -> bool) -> Vec<&'x str> {
    let got: BTreeSet<&str> = x
        .graph
        .references(named(x, from))
        .iter()
        .map(|&(to, _)| plain(&x.names[to as usize]))
        .filter(|n| wanted(n))
        .collect();
    got.into_iter().collect()
}

/// The program's object, before it is linked, of each format: its
/// relocations say what a linked program's code and data do, and which
/// symbols of others it refers to.
#[test]
fn references_of_objects() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/alike/objects");
    let mut count = 0;
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|x| x != "o") {
            continue;
        }
        count += 1;
        let opened = open(&path);
        let program = opened.program().unwrap();
        let x = program.references().unwrap();
        let undefined = ["elsewhere", "outside"];
        for (from, want) in REFERENCES {
            let mut want = want.to_vec();
            match from {
                "greets" => want.push("outside"),
                "leaves" => want.extend(undefined),
                _ => {}
            }
            want.sort_unstable();
            let got = referred(x, from, |n| own(n) || undefined.contains(&n));
            assert_eq!(got, want, "{}: {from}", path.display());
        }
        // Those, and nothing else, are others'.
        let mut others: Vec<&str> = x
            .undefined
            .iter()
            .map(|&n| plain(&x.names[n as usize]))
            .collect();
        // (32-bit ARM's unwind tables name how they are read.)
        others.retain(|&n| n != "_aeabi_unwind_cpp_pr0");
        others.sort_unstable();
        assert_eq!(others, undefined, "{}", path.display());
        assert!(x.undefined.iter().all(|&n| x.size(n) == 0));
        assert_eq!(x.unknown, Some(turbonop_references::xref::Unknown::Object));
        assert!(x.unreached().is_empty());
    }
    assert_eq!(count, 33);
}

#[test]
fn references() {
    for path in builds() {
        let opened = open(&path);
        let program = opened.program().unwrap();
        let x = program.references().unwrap();
        for (from, want) in REFERENCES {
            assert_eq!(referred(x, from, own), want, "{}: {from}", path.display());
        }
    }
}

#[test]
fn functions_without_symbols() {
    let dir = std::env::temp_dir().join(format!("turbonop-alike-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for path in builds() {
        // Its symbol table's section, no more one.
        let mut data = std::fs::read(&path).unwrap();
        let opened = open(&path);
        let (at, big) = {
            let program = opened.program().unwrap();
            let elf = program.image.elf().unwrap();
            let mut sections = elf.sections().iter();
            let symtab = sections
                .find(|s| s.kind == turbonop_elf::SectionType::SYMTAB)
                .unwrap();
            let h = elf.header();
            (
                usize::try_from(h.shoff).unwrap() + symtab.index * usize::from(h.shentsize) + 4,
                program.image.endian() == turbonop_core::Endian::Big,
            )
        };
        let kind: u32 = 0x6000_1234; // (Of no meaning.)
        data[at..at + 4].copy_from_slice(&if big {
            kind.to_be_bytes()
        } else {
            kind.to_le_bytes()
        });
        let stripped = dir.join(path.file_name().unwrap());
        std::fs::write(&stripped, &data).unwrap();

        let program = opened.program().unwrap();
        let want: Vec<u64> = {
            let x = program.references().unwrap();
            let functions = REFERENCES.iter().filter(|r| r.0 != "actions");
            let mut all: Vec<u64> = functions
                .map(|r| x.graph.nodes()[named(x, r.0) as usize].start)
                .collect();
            all.sort_unstable();
            all
        };
        let without = open(&stripped);
        let without = without.program().unwrap();
        // (Not what the linker made: its stubs.)
        let last = *want.last().unwrap();
        let mut got: Vec<u64> = without
            .symbols()
            .unwrap()
            .iter()
            .filter(|s| s.name.starts_with("sub_"))
            .map(|s| s.addr)
            .filter(|&a| (want[0]..=last).contains(&a))
            .collect();
        got.sort_unstable();
        assert_eq!(got, want, "{}", path.display());
    }
    std::fs::remove_dir_all(&dir).ok();
}
