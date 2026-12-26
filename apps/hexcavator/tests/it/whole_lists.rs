//! No list is cut short without saying so: text says how many more there
//! are and which option lists them all, and JSON has them all, or their
//! count.

use std::path::Path;
use std::process::Command;

use serde_json::Value;

fn hexcavator(args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .current_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata"))
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn json(args: &[&str]) -> Value {
    serde_json::from_str(&hexcavator(args)).unwrap()
}

fn length(v: &Value) -> usize {
    v.as_array().unwrap().len()
}

const SHOP: &str = "four-formats/shop.exe";

#[test]
fn text_says_how_many_more() {
    for (args, more) in [
        (
            &["recommend", "--limit", "2", "four-formats/shop.elf"][..],
            "(6 more; --limit 0 lists all)",
        ),
        (
            &["linkerlog", "--limit", "1", "linkerlog/verbose.txt"],
            "(4 more; --limit 0 lists all)",
        ),
        (
            &["linkerlog", "--limit", "1", "linkmap/elf.log"],
            "(1 more; --limit 0 lists all)",
        ),
        (
            &["types", "--limit", "1", "types/types.exe", "--", SHOP],
            "(5 more; --limit 0 lists all)",
        ),
        (
            &["data", "--limit", "2", SHOP, "shop::scratch"],
            "… 4094 more (--limit 0 shows all)",
        ),
        (
            &[
                "resources",
                "--max",
                "1",
                "--show",
                "DATA/CUSTOM/1033",
                "resources/resources.exe",
            ],
            "bytes more; --limit 0 shows all)",
        ),
        (
            &[
                "about",
                "--limit",
                "2",
                "sizebench/bin/CppTestCases_BasicDiffObjectsBefore.dll",
                "xit",
            ],
            "(16 more; --limit 0 lists all)",
        ),
    ] {
        let out = hexcavator(args);
        assert!(out.contains(more), "{args:?}: {out}");
        // Asked for all of it, nothing is left out.
        let whole: Vec<&str> = match args.iter().position(|a| *a == "--limit") {
            Some(at) => [&args[..=at], &["0"], &args[at + 2..]].concat(),
            None => continue,
        };
        let out = hexcavator(&whole);
        assert!(!out.contains(" 0 lists all"), "{whole:?}: {out}");
        assert!(!out.contains("--limit 0 shows all"), "{whole:?}: {out}");
    }
}

#[test]
fn json_is_whole_or_counts() {
    // Every example, if asked for all.
    let whole = json(&[
        "recommend",
        "--json",
        "--limit",
        "0",
        "four-formats/shop.elf",
    ]);
    let some = json(&[
        "recommend",
        "--json",
        "--limit",
        "2",
        "four-formats/shop.elf",
    ]);
    let example = |v: &Value| {
        let r = v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .max_by_key(|r| length(&r["examples"]))
            .unwrap();
        (length(&r["examples"]), r["exampleCount"].as_u64().unwrap())
    };
    assert_eq!(example(&whole), (8, 8));
    assert_eq!(example(&some).0, 2);

    // A datum's elements.
    let elements = |args: &[&str]| {
        let v = json(&[&["data", "--json"], args, &[SHOP, "shop::scratch"]].concat());
        let elided = v["decoded"]["elided"].as_u64().unwrap_or(0);
        (length(&v["decoded"]["children"]), elided)
    };
    assert_eq!(elements(&[]), (256, 3840));
    assert_eq!(elements(&["--limit", "0"]), (4096, 0));

    // A resource's bytes.
    let custom = |n: &str| {
        json(&[
            "resources",
            "--json",
            "--max",
            n,
            "--show",
            "DATA/CUSTOM/1033",
            "resources/resources.exe",
        ])
    };
    assert_eq!(custom("1")["truncated"], true);
    assert_eq!(custom("0")["truncated"], false);

    let v = json(&["batch", "--limit", "1", SHOP]);
    assert_eq!(
        (length(&v["libraries"]), &v["libraryCount"]),
        (1, &3.into())
    );
    assert_eq!(
        (length(&v["compilands"]), &v["compilandCount"]),
        (1, &3.into())
    );

    let v = json(&["relocations", "--json", "--limit", "1", "xref/xref-x64.exe"]);
    for (list, count) in [
        ("types", "typeCount"),
        ("sections", "sectionCount"),
        ("symbols", "symbolCount"),
        ("targets", "targetCount"),
        ("pointerTables", "pointerTableCount"),
    ] {
        assert_eq!(length(&v[list]), 1, "{list}");
        assert!(v[count].as_u64().unwrap() >= 1, "{count}");
    }
    assert_eq!(v["symbolCount"], 37);

    let v = json(&[
        "sourcefiles",
        "--json",
        "--limit",
        "1",
        "--of",
        "R:\\shop.cpp",
        SHOP,
    ]);
    assert_eq!((length(&v["lines"]), &v["lineCount"]), (1, &29.into()));
    let v = json(&[
        "inlines",
        "--json",
        "--limit",
        "1",
        "--of",
        "__get_entropy",
        "types/types.exe",
    ]);
    assert_eq!(
        (length(&v["functions"]), &v["functionCount"]),
        (1, &1.into())
    );
}
