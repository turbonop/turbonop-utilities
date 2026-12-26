//! C++ functions as GCC splits, names, and copies them, and as Clang's line
//! tables alone name them (testdata/elf/pieces-*.so, tools/elf/pieces).

use std::path::Path;
use std::process::Command;

fn hexcavator(image: &str, args: &[&str]) -> String {
    let image = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/elf")
        .join(image);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .arg(image)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Each symbol's name and kind.
fn symbols(image: &str) -> Vec<(String, String)> {
    let out = hexcavator(image, &["symbols", "--limit", "0"]);
    let of = |line: &str| {
        let mut columns = line.split("  ").map(str::trim).filter(|c| !c.is_empty());
        Some((columns.next()?.to_string(), columns.next()?.to_string()))
    };
    out.lines().skip(1).filter_map(of).collect()
}

/// A function's main part has its name, and its cold part says whose it is; a
/// lambda is in the function it is in; and `...` is that.
#[test]
fn names_of_functions_in_pieces() {
    let found = symbols("pieces-gcc.so");
    let run = "pieces::run(pieces::Table<int>&, int, bool)";
    for (name, kind) in [
        (run, "primary-block"),
        (&format!("Block of code in {run}"), "separated-block"),
        (
            &format!("{run}::'lambda'(bool)::operator()(bool) const"),
            "function",
        ),
        ("pieces::report(int, const char*, ...)", "function"),
    ] {
        let is = |s: &&(String, String)| s.0 == name && s.1 == kind;
        assert!(found.iter().any(|s| is(&s)), "{name}: {found:?}");
    }
}

/// Clang's line tables have a function's name without its scopes and its
/// parameters: its symbol has them.
#[test]
fn names_with_line_tables_only() {
    let found = symbols("pieces-lines.so");
    let run = "pieces::run(pieces::Table<int>&, int, bool)";
    let is = |s: &(String, String)| s.0 == run && s.1 == "function";
    assert!(found.iter().any(is), "{found:?}");
    assert!(!found.iter().any(|s| s.0 == "run()"), "{found:?}");
}

/// A name's return type, and what it is a table of, aren't its namespace.
#[test]
fn namespaces() {
    for image in ["pieces-gcc.so", "pieces-lines.so"] {
        let args = ["size", "-d", "namespaces,symbols", "-n", "0"];
        let out = hexcavator(image, &args);
        let mut namespace = "";
        for line in out.lines() {
            let label = line.get(36..).unwrap_or_default();
            match label.strip_prefix("  ") {
                None => namespace = label.trim(),
                Some(symbol) if namespace == "[global]" => {
                    assert!(!symbol.contains("pieces::"), "{image}: {out}");
                }
                Some(_) => {}
            }
        }
        assert!(
            out.contains("    [global]\n") && out.contains("    pieces\n"),
            "{out}"
        );
    }
}

/// What only the exception table refers to, and what the linker makes for the
/// loader, is reached; and GNU ld folded nothing.
#[test]
fn what_the_loader_and_unwinder_use_is_reached() {
    for image in ["pieces-gcc.so", "pieces-lines.so"] {
        let out = hexcavator(image, &["refs", "--json"]);
        assert!(out.contains("\"unreachableCount\": 0"), "{image}: {out}");
        let out = hexcavator(image, &["recommend"]);
        assert!(out.contains("didn't fold identical ones"), "{image}: {out}");
    }
}

/// A function inlined into two units, each of which describes it, is one.
#[test]
fn inlined_into_two_units() {
    let out = hexcavator("pieces-gcc.so", &["inlines"]);
    assert!(out.starts_with("2 inline sites of 1 function"), "{out}");
    // (With its name alone, which another's can be too, it has its file.)
    let out = hexcavator("pieces-lines.so", &["inlines"]);
    assert!(out.contains("  sum (/build/pieces.cpp)"), "{out}");
}
