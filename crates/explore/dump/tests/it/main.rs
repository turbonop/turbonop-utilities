//! What can't be dumped, and what is said of it: each error names its file.

use turbonop_global_alloc as _;

mod dotnet;

use std::path::{Path, PathBuf};

use turbonop_dump::{Error, dwarf, image, ltcg, pdb};
use turbonop_macho::SliceChoice;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

fn dwarf_error(file: &Path) -> Error {
    let options = dwarf::Options {
        summary: true,
        file: Some(file.display().to_string()),
        ..dwarf::Options::default()
    };
    dwarf::dump(&mut Vec::new(), &options, SliceChoice::Host)
        .unwrap()
        .unwrap_err()
}

fn pdb_error(file: &Path, options: &pdb::Options) -> Error {
    pdb::dump(&mut Vec::new(), file, None, options, SliceChoice::Host)
        .unwrap()
        .unwrap_err()
}

fn says(e: &Error, file: &Path, what: &str) {
    let text = e.to_string();
    assert_eq!(text.matches("four-formats").count(), 1, "{text}");
    assert!(
        text.starts_with(&file.display().to_string()) && text.contains(what),
        "{text}"
    );
}

#[test]
fn dwarf_that_is_not_there() {
    let none = testdata("four-formats/none.elf");
    let e = dwarf_error(&none);
    assert!(matches!(
        e,
        Error::Program(turbonop_program::Error::Io { .. })
    ));
    says(&e, &none, ": ");
    // (An image's PDB is no DWARF: the PDB is named.)
    let e = dwarf_error(&testdata("four-formats/shop.exe"));
    assert!(matches!(&e, Error::IsPdb { file } if file.ends_with("shop.pdb")));
    let text = testdata("four-formats/shop.elf.map.txt");
    let e = dwarf_error(&text);
    assert!(matches!(e, Error::Damaged { .. }));
    says(&e, &text, ": ");
}

#[test]
fn a_pdb_that_is_not_there() {
    let elf = testdata("four-formats/shop.elf");
    let e = pdb_error(&elf, &pdb::Options::default());
    assert!(matches!(&e, Error::DebugNotAPdb { file, .. } if file.ends_with("shop.elf")));
    let file = testdata("four-formats/shop.pdb");
    let options = pdb::Options {
        lookup: vec![0xFFFF_0000],
        ..pdb::Options::default()
    };
    let e = pdb_error(&file, &options);
    assert!(matches!(
        e,
        Error::NoSection {
            address: 0xFFFF_0000,
            ..
        }
    ));
    says(&e, &file, "0xffff0000 is in none of the image's sections");
}

/// Offsets no file has: past the end, and as low as there are. They name
/// nothing, and what follows is dumped.
#[test]
fn a_pdb_of_impossible_offsets() {
    let file = testdata("four-formats/shop.pdb");
    let mut data = std::fs::read(&file).unwrap();
    let (global, lines) = {
        let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
        let globals = pdb.globals().unwrap();
        // (A record of its hash: its offset, and how many refer to it.)
        let first = globals.records().first().unwrap();
        let mut global = first.offset.get().to_le_bytes().to_vec();
        global.extend(1u32.to_le_bytes());
        // (A module's lines: where they are, and in which section.)
        let dbi = pdb.dbi().unwrap();
        let lines = dbi.modules().iter().find_map(|m| {
            let stream = pdb.module_stream(m).unwrap()?;
            let blocks = stream.line_blocks();
            let block = blocks
                .iter()
                .find(|b| b.lines.iter().any(|l| l.offset.get() > 0))?;
            let mut at = block.offset.to_le_bytes().to_vec();
            at.extend(block.segment.to_le_bytes());
            at.extend(0u16.to_le_bytes());
            at.extend(block.code_size.to_le_bytes());
            Some(at)
        });
        (global, lines.unwrap())
    };
    let mut put = |what: &[u8], offset: [u8; 4]| {
        let places: Vec<usize> = (0..data.len() - what.len())
            .filter(|&i| data[i..].starts_with(what))
            .collect();
        assert!(!places.is_empty());
        for at in places {
            data[at..at + 4].copy_from_slice(&offset);
        }
    };
    put(&global, i32::MIN.to_le_bytes());
    put(&lines, u32::MAX.to_le_bytes());
    let path = std::env::temp_dir().join(format!("turbonop-dump-{}.pdb", std::process::id()));
    std::fs::write(&path, &data).unwrap();
    let dia = pdb::Options {
        dia: true,
        ..pdb::Options::default()
    };
    let dumped = [pdb::Options::all(), dia].map(|options| {
        let mut out = Vec::new();
        let done = pdb::dump(&mut out, &path, None, &options, SliceChoice::Host);
        done.unwrap().map(|()| out.len())
    });
    let _ = std::fs::remove_file(&path);
    for size in dumped {
        assert!(size.unwrap() > 0);
    }
}

#[test]
fn an_object_that_is_not_ltcg() {
    let file = testdata("four-formats/shop.exe");
    let data = std::fs::read(&file).unwrap();
    let options = ltcg::Options::usual();
    let e = ltcg::dump(
        &mut Vec::new(),
        &options,
        &file.display().to_string(),
        &data,
    )
    .unwrap()
    .unwrap_err();
    assert!(matches!(e, Error::NotLtcg { .. }));
    says(&e, &file, "not an LTCG object");
}

/// A library's damaged member is named, and once: by itself and its
/// library.
#[test]
fn a_damaged_member_of_a_library() {
    let member = b"\x7fELF\x02\x01\x01";
    let mut library = b"!<arch>\n".to_vec();
    library.extend(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "bad.o/",
            0,
            0,
            0,
            644,
            member.len()
        )
        .bytes(),
    );
    library.extend(member);
    library.push(b'\n');
    let path = std::env::temp_dir().join(format!("turbonop-dump-{}.a", std::process::id()));
    std::fs::write(&path, &library).unwrap();
    let file = path.display().to_string();
    let mut notes = Vec::new();
    let mut note = |n: &str| notes.push(n.to_string());
    let whole = image::dump(
        &mut Vec::new(),
        &image::Options::default(),
        &[&file],
        &mut note,
    );
    let _ = std::fs::remove_file(&path);
    assert!(!whole.unwrap());
    assert_eq!(notes.len(), 1, "{notes:?}");
    assert!(
        notes[0].starts_with(&format!("{file}(bad.o): ")),
        "{notes:?}"
    );
    assert_eq!(notes[0].matches(&file).count(), 1, "{notes:?}");
}
