//! C++ functions as GCC splits, names, and copies them, and as Clang's line
//! tables alone name them (testdata/elf/pieces-*.so, tools/elf/pieces).

use std::path::Path;
use std::process::{Command, Output};

/// What `hexcavator command image args` does.
fn run(command: &str, image: &str, args: &[&str]) -> Output {
    let image = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/elf")
        .join(image);
    Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg(command)
        .arg(image)
        .args(args)
        .output()
        .unwrap()
}

/// What it writes: `args` are the command and its options.
fn hexcavator(image: &str, args: &[&str]) -> String {
    let out = run(args[0], image, &args[1..]);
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
    let sum = out
        .lines()
        .find(|l| l.ends_with("  pieces::Table<int>::sum"));
    let counts: Vec<&str> = sum.unwrap().split_whitespace().collect();
    assert_eq!(counts[1..3], ["2", "2"], "{out}");
    // (With its name alone, which another's can be too, it has its file.)
    let out = hexcavator("pieces-lines.so", &["inlines"]);
    assert!(out.contains("  sum (/build/pieces.cpp)"), "{out}");
}

/// What makes a header's variable, of which each unit has a copy, is the unit's
/// whose copy was kept, and starts where the header says.
#[test]
fn a_headers_variable() {
    let out = hexcavator("pieces-lines.so", &["init"]);
    let made = "__cxx_global_var_init  /build/pieces.cpp:46\n";
    assert!(out.contains(made), "{out}");
    assert!(!out.contains("pieces.cpp:0"), "{out}");
    let args = ["symbols", "--csv", "-n", "0", "--filter", "global_var_init"];
    let out = hexcavator("pieces-lines.so", &args);
    let row = out.lines().find(|l| l.starts_with("__cxx")).unwrap();
    assert!(row.ends_with("/build/pieces.cpp,46"), "{out}");
}

/// Clang's line tables only don't describe a function with nothing inlined
/// into it: its code's lines are found all the same.
#[test]
fn lines_of_functions_not_described() {
    let out = hexcavator("pieces-lines.so", &["symbols", "--csv", "-n", "0"]);
    let row = out
        .lines()
        .find(|l| l.starts_with("pieces::first("))
        .unwrap();
    let address = row.split(',').find(|c| c.starts_with("0x")).unwrap();
    let out = hexcavator("pieces-lines.so", &["symbolize", address]);
    assert!(out.contains("  pieces::first"), "{out}");
    assert!(out.contains("  /build/pieces.cpp:"), "{out}");
}

/// The parts of functions aren't names like another.
#[test]
fn names_like_it() {
    let out = run("about", "pieces-gcc.so", &["pieces::ru"]);
    let out = String::from_utf8(out.stdout).unwrap();
    assert!(out.contains("pieces::run("), "{out}");
    assert!(!out.contains("Block of code"), "{out}");
}

/// DWARF 5 has no later version of C++ than 14 to say: the compiler's name does.
#[test]
fn language_of_a_unit() {
    let out = hexcavator("pieces-gcc.so", &["security", "--audit", "--json"]);
    assert!(out.contains("\"language\": \"C++17\""), "{out}");
    let out = hexcavator("pieces-lines.so", &["security", "--audit", "--json"]);
    assert!(out.contains("\"language\": \"C++14 or later\""), "{out}");
}
