//! What the commands have in common means the same in each: a base, a limit,
//! what is said of a file that is no image, and where notes go.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

const NEW: &str = "four-formats/shop-v2.exe";
const OLD: &str = "four-formats/shop.exe";

/// The exit status, and what is on standard output and standard error.
fn hexcavator(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata"))
        .args(args)
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        out.status.code().unwrap(),
        text(out.stdout),
        text(out.stderr),
    )
}

fn help(command: &str) -> String {
    let mut args = vec!["help"];
    args.extend(command.split(' '));
    hexcavator(&args).1
}

/// A base is what follows `--`, or `--base`'s, in every command that
/// compares.
#[test]
fn a_base_is_given_either_way() {
    for args in [
        &["size", NEW][..],
        &["findings", NEW],
        &["types", NEW],
        &["types", "--layout", "shop::Circle", NEW],
        &["about", NEW, "run(int)"],
        &["part", NEW, ".text"],
        &["linkerlog", "linkerlog/verbose.txt"],
    ] {
        let base = if args[0] == "linkerlog" {
            "linkmap/elf.log"
        } else {
            OLD
        };
        let after = hexcavator(&[args, &["--", base]].concat());
        let option = hexcavator(&[&args[..1], &["--base", base], &args[1..]].concat());
        assert_eq!(after, option, "{args:?}");
        assert_eq!(after.0, 0, "{args:?}: {}", after.2);
        assert_ne!(after.1, hexcavator(args).1, "{args:?}");
        assert!(help(args[0]).contains("  --base <path>"), "{args:?}");
    }
    // `diff`'s two are the old one and the new one; or the new one, and its
    // base.
    let compared = hexcavator(&["diff", OLD, NEW]);
    assert_eq!(compared.0, 1, "{}", compared.2);
    assert_eq!(compared.1, hexcavator(&["diff", NEW, "--", OLD]).1);
}

/// `--limit n` gives as many of a list, and `--limit 0` all of it, wherever
/// there is one.
#[test]
fn a_limit_is_a_limit() {
    for (args, list, count) in [
        (&["symbols", OLD][..], "rows", "matchCount"),
        (&["types", OLD], "types", "matchCount"),
        (&["vtables", OLD], "tables", "tableCount"),
        (&["inlines", OLD], "inlinees", "inlineeCount"),
        (
            &["refs", "--unreachable", OLD],
            "unreachable",
            "unreachableCount",
        ),
    ] {
        let with = |limit: &str| -> Value {
            let (code, out, err) = hexcavator(&[args, &["--json", "--limit", limit]].concat());
            assert_eq!(code, 0, "{args:?}: {err}");
            serde_json::from_str(&out).unwrap()
        };
        let length = |v: &Value| v[list].as_array().unwrap().len();
        let (one, all) = (with("1"), with("0"));
        assert_eq!(length(&one), 1, "{args:?}");
        assert!(length(&all) > 1, "{args:?}");
        assert_eq!(all[count], length(&all), "{args:?}");
        assert_eq!(
            one[count], all[count],
            "{args:?}: all there are, whatever is listed"
        );
    }
    // A query's own is the same.
    let rows = |query: &str| hexcavator(&["symbols", OLD, query]).1.lines().count();
    assert!(rows("limit 0") > rows("limit 1") + 10);
}

/// One option has one meaning, in the words of its help.
#[test]
fn an_option_is_described_alike() {
    for (option, says) in [
        ("--debug <path>", "debug information"),
        ("--limit, -n <n>", "0:"),
        ("--json", "as JSON"),
        ("--filter <", "only"),
    ] {
        let mut having = 0;
        for name in hexcavator::command_names() {
            let help = help(name);
            // (Its description: from its line to the next option's.)
            let Some(at) = help.find(&format!("\n  {option}")) else {
                continue;
            };
            let described = &help[at + 1..];
            let end = described[1..]
                .find("\n  -")
                .map_or(described.len(), |n| n + 1);
            let words: Vec<&str> = described[..end].split_whitespace().collect();
            let described = words.join(" ");
            assert!(described.contains(says), "{name}: {described}");
            having += 1;
        }
        assert!(having > 1, "{option}");
    }
}

/// A file that isn't an image is said to be what it is.
#[test]
fn what_is_no_image_is_named() {
    let library = "coff/ltcg.lib";
    let pdb = "xref/xref-x64.pdb";
    let neither = "sizebench/README.md";
    for command in ["symbols", "findings", "refs", "security", "types"] {
        for (file, says) in [
            (
                library,
                "a static library with no object in it that is read",
            ),
            (pdb, "a PDB, not an image"),
            (neither, "not an image or object of a format that is read"),
        ] {
            // (`types` reads a PDB.)
            if (command, file) == ("types", pdb) {
                continue;
            }
            let (code, out, err) = hexcavator(&[command, file]);
            assert_eq!((code, out.as_str()), (3, ""), "{command} {file}");
            assert!(err.contains(&format!("{file}: {says}")), "{command}: {err}");
        }
    }
}

/// `batch` gives a section no more bytes than the file has, though a damaged
/// header says so.
#[test]
fn a_damaged_section_is_no_larger_than_the_file() {
    let file = "fuzz/pe/pe-30634ef61bf9c96b.bin";
    let (code, out, err) = hexcavator(&["batch", file]);
    assert_eq!(code, 0, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    let whole = v["file"].as_u64().unwrap();
    let sections = v["sections"].as_array().unwrap();
    assert!(!sections.is_empty());
    assert!(
        sections
            .iter()
            .all(|s| s["file"].as_u64().unwrap() <= whole),
        "{out}"
    );
}

/// Notes on an answer are on standard error; and in its JSON, in `notes`.
#[test]
fn notes_are_apart_from_the_answer() {
    let bare = "llvm-bitcode/embed-coff.obj";
    let said = "no debug information";
    let (code, out, err) = hexcavator(&["symbols", bare]);
    assert_eq!(code, 0, "{err}");
    assert!(err.contains(said) && !out.contains(said), "{out}{err}");
    let (_, out, _) = hexcavator(&["symbols", "--json", bare]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(v["notes"][0].as_str().unwrap().contains(said), "{out}");
}

/// What there is none of is said to be none, not in zeros.
#[test]
fn none_is_said_so() {
    let elf = "elf/dwarf5-x86_64-linux-gnu";
    let (code, out, _) = hexcavator(&["findings", elf]);
    assert_eq!(code, 0);
    assert_eq!(
        out.lines().filter(|l| !l.is_empty()).collect::<Vec<_>>(),
        [
            "Duplicate data: none.",
            "Template families: none.",
            "Wasteful virtuals: none."
        ]
    );
    let (code, out, _) = hexcavator(&["types", elf]);
    assert_eq!((code, out.trim_end()), (0, "No types."));
}
