//! `hexcavator inlines` and `hexcavator sourcefiles` end to end, over the source lines
//! test program (tools/lines: a header's code, and inline sites, one
//! nested in another).

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/lines/lines.exe")
}

fn hexcavator(command: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg(command)
        .args(args)
        .arg(fixture())
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn ok(command: &str, args: &[&str]) -> String {
    let (code, out, err) = hexcavator(command, args);
    assert_eq!(code, 0, "{command} {args:?}: {err}");
    out
}

/// square is inlined into first, and into third through sum_of_squares
/// (twice): three copies in two functions; square's two copies in
/// sum_of_squares are all of its code (DIA's bytes: 395 of inline sites).
#[test]
fn inlines() {
    let out = ok("inlines", &["-n", "0"]);
    assert!(
        out.starts_with("17 inline sites of 15 functions: 395 bytes of code, most first:\n"),
        "{out}"
    );
    assert!(
        out.contains("\n           14          3          2  square\n"),
        "{out}"
    );
    assert!(
        out.contains("\n            0          1          1  sum_of_squares\n"),
        "{out}"
    );
    assert_eq!(
        ok("inlines", &["-of", "sum_of_squares"]),
        "sum_of_squares: 1 copy, 0 bytes, inlined into 1 function, most first:\n\
         \x20       bytes     copies  function\n\
         \x20           0          1  third(int, int)\n\
         \n\
         Each copy: its own bytes, and with what is inlined into it:\n\
         \x20       bytes        whole  address             function\n\
         \x20           0           11  0x140001040         third(int, int)\n"
    );
    let out = ok("inlines", &["-of", "^square$"]);
    assert!(
        out.starts_with("square: 3 copies, 14 bytes, inlined into 2 functions, most first:\n"),
        "{out}"
    );
    assert!(out.contains("       2  third(int, int)\n"), "{out}");
    assert!(out.contains("       1  first(int)\n"), "{out}");
    let v: serde_json::Value = serde_json::from_str(&ok("inlines", &["-json", "-n", "3"])).unwrap();
    assert_eq!(v["siteCount"], 17);
    assert_eq!(v["size"], 395);
    assert_eq!(v["inlinees"].as_array().unwrap().len(), 3);
    let v: serde_json::Value =
        serde_json::from_str(&ok("inlines", &["-json", "-of", "square"])).unwrap();
    assert_eq!(v["size"], 14);
    assert_eq!(v["functions"][0]["function"], "third(int, int)");
    assert_eq!(v["functions"][0]["copyCount"], 2);
    // (Two of them in the copy of sum_of_squares in third.)
    let sites = v["sites"].as_array().unwrap();
    let through: Vec<_> = sites
        .iter()
        .map(|s| (&s["function"], &s["through"], &s["size"]))
        .collect();
    let (third, sum) = ("third(int, int)".into(), "sum_of_squares".into());
    assert_eq!(
        through,
        [
            (&third, &sum, &8.into()),
            (&"first(int)".into(), &serde_json::Value::Null, &3.into()),
            (&third, &sum, &3.into())
        ]
    );
}

/// The header's code is its non-inlined template's (9 bytes), and the inlined
/// copies' of `square` (14).
#[test]
fn sourcefiles() {
    let out = ok("sourcefiles", &["-n", "0"]);
    assert!(
        out.starts_with("27 source files: 2,822 bytes of code, most first:\n"),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.ends_with(r"tools\lines\lines.cpp") && l.trim_start().starts_with("141")),
        "{out}"
    );
    assert!(
        out.lines()
            .any(|l| l.ends_with(r"tools\lines\lines.h") && l.trim_start().starts_with("23 ")),
        "{out}"
    );
    assert_eq!(
        ok("sourcefiles", &["-of", r"lines\.h$"])
            .lines()
            .skip(1)
            .collect::<Vec<_>>(),
        [
            "        bytes  line",
            "           14  5",
            "            7  13",
            "            2  14"
        ]
    );
    let out = ok("sourcefiles", &["-of", r"lines\.cpp$"]);
    assert!(
        out.contains(": 141 bytes of code from 6 lines, most first:\n"),
        "{out}"
    );
    assert!(out.contains("\n           92  14\n"), "{out}");
    let v: serde_json::Value =
        serde_json::from_str(&ok("sourcefiles", &["-json", "-of", r"lines\.h$"])).unwrap();
    assert_eq!(v["size"], 23);
    assert_eq!(v["lines"][0]["line"], 5);
    let v: serde_json::Value =
        serde_json::from_str(&ok("sourcefiles", &["-json", "-n", "0"])).unwrap();
    let sum: u64 = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["size"].as_u64().unwrap())
        .sum();
    assert_eq!(v["size"].as_u64().unwrap(), sum);
}

#[test]
fn errors() {
    let (code, _, err) = hexcavator("inlines", &["-of", "nope"]);
    assert_eq!(code, 3);
    assert!(err.contains("no inlined function 'nope'"), "{err}");
    let (code, _, err) = hexcavator("sourcefiles", &["-of", r"\.(h|cpp)$"]);
    assert_eq!(code, 3);
    assert!(
        err.contains("source files") && err.contains("give one exactly"),
        "{err}"
    );
    let (code, _, err) = hexcavator("sourcefiles", &["-bogus"]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown option '-bogus'"), "{err}");
    // A stripped image with no debug file to be found.
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/elf/program-stripped");
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("inlines")
        .arg(elf)
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("no matching debug information found"), "{err}");
}
