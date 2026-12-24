//! `hexcavator export`, and commands' `--xlsx`, end to end: every format's
//! tables, whole, and what is written if they can't be.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FORMATS: [&str; 4] = ["exe", "elf", "macho", "wasm"];

fn ran(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap()
}

fn succeeded(args: &[&str]) -> String {
    let out = ran(args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

fn shop(format: &str) -> String {
    let root = env!("CARGO_MANIFEST_DIR");
    format!("{root}/../../testdata/four-formats/shop.{format}")
}

/// An empty directory of a test's own.
fn directory(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("export-{name}"));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).unwrap();
    path
}

/// The rows `sql` puts in `table`, a line each.
fn rows<'s>(sql: &'s str, table: &str) -> Vec<&'s str> {
    let insert = format!("INSERT INTO \"{table}\" VALUES\n");
    sql.split(&insert)
        .skip(1)
        .flat_map(|after| after.split(";\n").next().unwrap().lines())
        .collect()
}

/// A workbook's file `name`, as text.
fn part_of(book: &[u8], name: &str) -> String {
    let zip = turbonop_zip::Archive::parse(book).unwrap();
    let entry = zip.entries().iter().find(|e| e.name() == name);
    let bytes = zip.read(entry.unwrap_or_else(|| panic!("{name}"))).unwrap();
    String::from_utf8(bytes.to_vec()).unwrap()
}

#[test]
fn every_format_as_sql_has_every_symbol_and_copy() {
    for format in FORMATS {
        let image = shop(format);
        let sql = succeeded(&["export", &image]);
        assert!(sql.ends_with(";\nCOMMIT;\n"), "{format}");
        let symbols = succeeded(&["symbols", &image, "--json", "-n", "0"]);
        let symbols: serde_json::Value = serde_json::from_str(&symbols).unwrap();
        let all = symbols["rows"].as_array().unwrap().len();
        assert_eq!(rows(&sql, "symbols").len(), all, "{format}");
        let inlines = succeeded(&["inlines", &image, "--json"]);
        let inlines: serde_json::Value = serde_json::from_str(&inlines).unwrap();
        let copies = usize::try_from(inlines["siteCount"].as_u64().unwrap()).unwrap();
        assert!(copies > 0, "{format}");
        assert_eq!(rows(&sql, "inline_sites").len(), copies, "{format}");
        assert!(
            rows(&sql, "objects").iter().any(|r| r.contains("shapes")),
            "{format}"
        );
        // (COFF groups are PE images' alone.)
        assert_eq!(sql.contains("coff_groups\""), format == "exe", "{format}");
    }
}

#[test]
fn an_address_is_the_same_as_text_and_as_a_number() {
    for format in FORMATS {
        let sql = succeeded(&["export", &shop(format)]);
        let all = rows(&sql, "symbols");
        assert!(!all.is_empty(), "{format}");
        for row in all {
            let hexadecimal = row.strip_prefix("('0x").unwrap().split('\'').next();
            let number = u64::from_str_radix(hexadecimal.unwrap(), 16).unwrap();
            assert!(row.contains(&format!(",{number},")), "{format}: {row}");
        }
    }
}

#[test]
fn a_workbook_has_a_sheet_for_each_table() {
    let out = directory("workbook");
    for format in FORMATS {
        let path = out.join(format!("{format}.xlsx"));
        let said = succeeded(&["export", &shop(format), "-o", path.to_str().unwrap()]);
        assert!(said.contains("  symbols "), "{said}");
        let book = part_of(&std::fs::read(&path).unwrap(), "xl/workbook.xml");
        for sheet in ["image", "sections", "objects", "symbols", "inline_sites"] {
            let named = format!("<sheet name=\"{sheet}\"");
            assert!(book.contains(&named), "{format}: {book}");
        }
    }
}

#[test]
fn an_answer_as_a_workbook_is_whole_unless_limited() {
    let out = directory("answers");
    let path = out.join("part.xlsx");
    let path = path.to_str().unwrap();
    let image = shop("exe");
    let count = |more: &[&str]| {
        succeeded(&[&["part", &image, ".text", "--xlsx", path], more].concat());
        let book = std::fs::read(path).unwrap();
        let names = part_of(&book, "xl/workbook.xml");
        let at = names
            .split("<sheet ")
            .position(|s| s.contains("\"symbols\""));
        let sheet = part_of(&book, &format!("xl/worksheets/sheet{}.xml", at.unwrap()));
        sheet.matches("<row>").count() - 1
    };
    let json = succeeded(&["part", &image, ".text", "--json", "--limit", "0"]);
    let json: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(count(&[]), json["symbols"].as_array().unwrap().len());
    // (Over the last, whose place it takes.)
    assert_eq!(count(&["--limit", "2"]), 2);
}

#[test]
fn what_cannot_be_written_leaves_what_was_there() {
    let out = directory("failures");
    let path = out.join("kept.xlsx");
    std::fs::write(&path, "kept").unwrap();
    let there = path.to_str().unwrap();
    let image = shop("elf");
    for (args, code) in [
        (&["export", "nonesuch.exe", "-o", there][..], 3),
        (&["part", &image, "nonesuch", "--xlsx", there], 3),
        (&["part", &image, "--xlsx", there], 2),
        (&["export", &image, "--format", "csv", "-o", there], 2),
        (&["export", &image, "--format", "xlsx"], 2),
        (&["export", &image, "-o", "kept.db"], 2),
    ] {
        let ran = ran(args);
        assert_eq!(ran.status.code(), Some(code), "{args:?}");
        assert!(!ran.stderr.is_empty(), "{args:?}");
    }
    let nowhere = out.join("nonesuch").join("x.sql");
    let ran = ran(&["export", &image, "-o", nowhere.to_str().unwrap()]);
    assert_eq!(ran.status.code(), Some(3));
    assert_eq!(std::fs::read(&path).unwrap(), b"kept");
    // Nor anything half written.
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1);
}

/// Of debug information that describes no functions (a stripped PDB).
#[test]
fn what_is_not_recorded_is_not_said_to_be_none() {
    let root = env!("CARGO_MANIFEST_DIR");
    let image = format!("{root}/../../testdata/lines/stripped.exe");
    let sql = succeeded(&["export", &image]);
    assert!(!rows(&sql, "symbols").is_empty());
    assert!(!sql.contains("inline_sites"));
    let copies = ran(&["inlines", "--of", "nonesuch", &image]);
    assert_eq!(copies.status.code(), Some(3));
    let said = String::from_utf8(copies.stderr).unwrap();
    assert!(said.contains("records no inlined functions"), "{said}");
    let about = succeeded(&["about", &image, "nonesuch", "--json"]);
    assert!(about.contains("describes no functions"), "{about}");
}
