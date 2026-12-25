//! One small program, built as a PE, ELF, Mach-O, and WebAssembly image
//! (`tools/four-formats`): every command that explores an image finds what
//! was planted in it, whatever the format.

use std::process::Command;

/// The program's extension in each format.
const FORMATS: [&str; 4] = ["exe", "elf", "macho", "wasm"];

fn fixture(build: &str, format: &str) -> String {
    format!(
        "{}/../../testdata/four-formats/{build}.{format}",
        env!("CARGO_MANIFEST_DIR")
    )
}

/// What a command writes for `shop.<format>` (`@` in `args`; `@2`:
/// `shop-v2`), which exits with one of `codes`.
fn run(args: &[&str], format: &str, codes: &[i32]) -> String {
    let args: Vec<String> = args
        .iter()
        .map(|&a| match a {
            "@" => fixture("shop", format),
            "@2" => fixture("shop-v2", format),
            _ => a.to_string(),
        })
        .collect();
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(&args)
        // (Nothing found on this machine changes what is said.)
        .env_remove("_NT_SYMBOL_PATH")
        .env_remove("TURBONOP_SYMBOL_PATH")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.code().is_some_and(|c| codes.contains(&c)),
        "{format}: {args:?}: {:?}: {stderr}",
        out.status
    );
    assert!(!stderr.contains("panicked"), "{format}: {args:?}: {stderr}");
    String::from_utf8(out.stdout).unwrap().replace('\r', "")
}

fn ok(args: &[&str], format: &str) -> String {
    run(args, format, &[0])
}

/// In every format, `args`' output holds each of `expected`.
#[track_caller]
fn each(args: &[&str], expected: &[&str]) {
    for format in FORMATS {
        let out = ok(args, format);
        for e in expected {
            assert!(out.contains(e), "{format}: {args:?} lacks {e:?}:\n{out}");
        }
    }
}

#[test]
fn sizes_by_symbol_and_compile_unit() {
    each(
        &["size", "-d", "symbols", "-n", "0", "@"],
        &["shop::total(", "shop::largest<", "shop::price_table"],
    );
    each(&["size", "-d", "compileunits", "@"], &["shop", "shapes"]);
    // (`size` counts data as bloaty does, which leaves some string literals
    // with their sections. Every symbol is in `symbols`.)
    each(
        &["symbols", "@", "name~price_table"],
        &["shop::price_table ", "shop::price_table_again", " 1,024 "],
    );
    each(
        &["symbols", "@", "name~welcome"],
        &["`string': \"welcome to the shop\"", " 20 "],
    );
    each(
        &["symbols", "@", "name~scratch"],
        &["shop::scratch", " 4,096 "],
    );
}

/// Types are spelled as C++ spells them, and a listing names what is called
/// with its parameters (`largest<>()` could be either one).
#[test]
fn names_are_cpps() {
    // (The module has neither function.)
    for (format, size) in [
        ("exe", "unsigned __int64"),
        ("elf", "unsigned long"),
        ("macho", "unsigned long"),
    ] {
        let names = ["symbols", "@", "name~'^(atexit|memset)' select name"];
        let out = ok(&names, format);
        assert!(out.contains("atexit(void (*)())"), "{format}: {out}");
        let memset = format!("memset(void*, int, {size})");
        assert!(out.contains(&memset), "{format}: {out}");
    }
    let calls = |format, name| {
        let listing = ok(&["disasm", "@", "run"], format);
        assert!(listing.contains(name), "{format}: {listing}");
    };
    calls("exe", "shop::largest<int>(const int*, int)");
    for format in ["elf", "macho"] {
        calls(format, "shop::largest<int>(int const*, int)");
    }
}

/// Every symbol of a compiland's is placed in it, data that a PDB lists
/// apart from any module too.
#[test]
fn data_has_its_compiland() {
    for format in FORMATS {
        let args = ["symbols", "@", "name~price_table$ select compiland"];
        let out = ok(&args, format);
        assert!(out.contains("shop"), "{format}: {out}");
    }
}

/// Inlined code is its own file's in every format: a PDB's line tables have
/// the line of the call, and what was inlined apart from them.
#[test]
fn inlined_code_is_where_it_was_written() {
    for format in FORMATS {
        // (`shop::clamp`, which is only ever inlined.)
        let out = ok(&["sourcefiles", "@", "--of", r"shop\.h$"], format);
        assert!(out.lines().any(|l| l.ends_with("  62")), "{format}: {out}");
    }
    let bytes = |format| {
        let out = ok(&["sourcefiles", "@", "--of", r"shop\.h$"], format);
        out.split(": ")
            .nth(1)
            .unwrap()
            .split(" from")
            .next()
            .map(str::to_string)
    };
    assert_eq!(bytes("exe"), bytes("elf"));
    // (And in the sizes.)
    let lines = ok(&["size", "@", "-d", "inlines", "--limit", "0"], "exe");
    assert!(lines.contains("shop.h:62"), "{lines}");
}

/// `info` says what each is; the startup of one with no C library doesn't
/// call for one.
#[test]
fn what_each_is() {
    for (format, kind) in [
        ("exe", "program, "),
        ("elf", "position-independent executable, entry "),
        ("macho", "executable, entry "),
        ("wasm", "WebAssembly module"),
    ] {
        let out = ok(&["info", "@"], format);
        assert!(out.contains(kind), "{format}: {out}");
    }
    assert!(ok(&["info", "@"], "macho").contains("for macOS 13.0 and later"));
    let init = ok(&["init", "@"], "elf");
    assert!(
        init.contains("the system starts the program at it"),
        "{init}"
    );
    assert!(!init.contains("__libc_start_main"), "{init}");
}

/// A type's name after the image is its layout's.
#[test]
fn a_types_name_alone() {
    for format in FORMATS {
        let named = ok(&["types", "@", "shop::Order"], format);
        let layout = ok(&["types", "--layout", "shop::Order", "@"], format);
        assert_eq!(named, layout, "{format}");
        assert!(named.contains("shop::Order"), "{format}: {named}");
    }
}

/// The names as the linker has them, where the file or its debug information
/// says (a WebAssembly module's `name` section has functions' demangled).
#[test]
fn sizes_by_the_linkers_names() {
    for (format, add, table) in [
        ("exe", "?add@shop@@YAHHH@Z", "?price_table@shop@@3QBHB"),
        ("elf", "_ZN4shop3addEii", "_ZN4shop11price_tableE"),
        ("macho", "__ZN4shop3addEii", "__ZN4shop11price_tableE"),
        ("wasm", "shop::add(int, int)", "_ZN4shop11price_tableE"),
    ] {
        let out = ok(&["size", "-d", "rawsymbols", "-n", "0", "@"], format);
        for name in [add, table] {
            assert!(out.contains(&format!("    {name}\n")), "{format}: {out}");
        }
        assert!(
            format == "wasm" || !out.contains("shop::add"),
            "{format}: {out}"
        );
        // (Each shown name with the linker's, for a viewer.)
        let names = ok(&["size", "--mangled", "@"], format);
        let shown = if format == "exe" {
            "shop::add(int, int)"
        } else {
            "shop::add()"
        };
        let pair = format!("{{\"name\":\"{shown}\",\"mangled\":\"{add}\"}}");
        assert!(
            format == "wasm" || names.contains(&pair),
            "{format}: {names}"
        );
    }
}

#[test]
fn sizes_by_line() {
    each(
        &["size", "-d", "inlines", "-n", "0", "@"],
        &["shop.cpp:46\n", "shop.cpp:47\n", "shapes.cpp:", "shop.h:"],
    );
}

#[test]
fn what_was_inlined() {
    each(&["inlines", "@"], &["shop::clamp"]);
    each(&["sourcefiles", "@"], &["shop.cpp", "shapes.cpp", "shop.h"]);
}

#[test]
fn a_function_and_a_datum() {
    each(
        &["about", "@", "shop::total"],
        &[
            "shop::total(const shop::Order&)\n",
            "function at 0x",
            "shop.cpp:2",
            "shop::clamp",
        ],
    );
    each(
        &["about", "@", "shop::price_table"],
        &["data at 0x", "1,024 bytes in the file, 1,024 in memory"],
    );
    // Its address is the one `data` gives, as the format's tools show it.
    for format in FORMATS {
        let about = ok(&["about", "@", "shop::price_table"], format);
        let address = about.split_once("data at ").unwrap().1;
        let address = address.split_once(':').unwrap().0;
        let data = ok(&["data", "@", "shop::price_table"], format);
        assert!(
            data.contains(&format!("at {address},")),
            "{format}: {about}\n{data}"
        );
    }
}

#[test]
fn a_datum_is_read_as_its_type() {
    each(
        &["data", "@", "shop::stock"],
        &[
            "(256 bytes at 0x",
            "int[64]",
            "[0] = 10 ",
            "[3] = 40 ",
            "[63] = 0 ",
        ],
    );
    // A table of pointers to functions, each named: whatever the loader
    // has to patch, and by index in WebAssembly's function table.
    each(
        &["data", "@", "shop::operations"],
        &["shop::add(int, int)", "shop::subtract(int, int)"],
    );
}

/// The same short name finds the same thing in every command.
#[test]
fn names_without_their_scope() {
    each(
        &["about", "@", "total"],
        &["shop::total(const shop::Order&)"],
    );
    each(&["data", "@", "stock"], &["shop::stock"]);
    each(
        &["refs", "@", "total"],
        &["shop::total(const shop::Order&)"],
    );
    // Two of them: neither is guessed.
    for format in FORMATS {
        let args = ["refs", "@", "largest"].map(|a| match a {
            "@" => fixture("shop", format),
            a => a.to_string(),
        });
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(args)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());
        assert!(
            stderr.contains("'largest' could be any of 2"),
            "{format}: {stderr}"
        );
        assert!(
            stderr.contains("shop::largest<double>"),
            "{format}: {stderr}"
        );
    }
}

#[test]
fn what_refers_to_what() {
    each(
        &["refs", "@", "total"],
        &["run(int) calls it", "shop::price_table"],
    );
    // Called through a table, and through virtual function tables.
    for name in ["shop::add", "shop::Square::area"] {
        for format in FORMATS {
            let out = ok(&["why", "@", name], format);
            assert!(!out.contains("no root reaches it"), "{format}: {out}");
        }
    }
    for name in ["shop::describe", "shop::forgotten"] {
        each(&["why", "@", name], &["no root reaches it"]);
    }
}

#[test]
fn a_type_and_its_padding() {
    each(
        &["types", "-layout", "Order", "@"],
        &["gift", "count", "price", "rush", "number"],
    );
    for format in FORMATS {
        let out = ok(&["types", "-layout", "Order", "@"], format);
        assert!(out.contains("32") && out.contains("10"), "{format}: {out}");
    }
}

#[test]
fn virtual_functions() {
    each(
        &["vtables", "@"],
        &[
            "shop::Square::area() const",
            "shop::Square::sides() const",
            "shop::Circle::area() const",
            "shop::Shape::sides() const",
            "shop::Priced::price() const",
            "shop::Circle::discount() const",
        ],
    );
    for format in FORMATS {
        // Circle has a table for each of its bases.
        let out = ok(&["vtables", "@"], format);
        let tables = out
            .lines()
            .filter(|l| l.contains("slots)") && l.contains("shop::Circle"));
        assert_eq!(tables.count(), 2, "{format}: {out}");
    }
}

/// Which virtual functions override a base's: DWARF doesn't say, but the
/// bases it describes do.
#[test]
fn virtual_functions_that_override() {
    for (function, how) in [
        ("shop::Circle::area", "virtual, overriding a base's"),
        ("shop::Circle::discount", "virtual, overriding a base's"),
        ("shop::Priced::price", "virtual, introduced here"),
        ("shop::Shape::sides", "virtual, introduced here"),
        ("shop::Shape::area", "pure virtual, introduced here"),
    ] {
        for format in FORMATS {
            let out = run(&["about", "@", function], format, &[0, 1]);
            assert!(out.contains(&format!(": {how}.")), "{format}: {out}");
        }
    }
}

#[test]
fn what_runs_first() {
    each(
        &["init", "@"],
        &[
            "_GLOBAL__sub_I_shop.cpp",
            "shop::Register::Register(int)",
            "shop.cpp:19",
        ],
    );
}

#[test]
fn what_would_make_it_smaller() {
    each(
        &["recommend", "@"],
        &["shop::describe(int, int)", "shop::forgotten(int)"],
    );
}

#[test]
fn two_builds() {
    for format in FORMATS {
        let out = run(&["diff", "@", "@2"], format, &[1]);
        for e in [
            "shop::refund(int): only in b",
            "shop::scratch: size 0x1000 | 0x2000",
            "run(int): size 0x",
        ] {
            assert!(out.contains(e), "{format} lacks {e:?}:\n{out}");
        }
        // What only calls or refers to what moved, or was renumbered, is
        // the same.
        for name in ["start()", "shop::charge", "shop::Circle"] {
            let changed = |l: &str| l.contains(name) && l.contains("changed");
            assert!(!out.lines().any(changed), "{format}, {name}:\n{out}");
        }
        let same = run(&["diff", "@", "@"], format, &[0]);
        assert!(same.contains("images: the same"), "{format}: {same}");
        // By size: what grew, and what is new.
        let sizes = ok(
            &["size", "-d", "symbols", "-n", "0", "@2", "--", "@"],
            format,
        );
        assert!(sizes.contains("shop::refund("), "{format}: {sizes}");
        assert!(sizes.contains("[NEW]"), "{format}: {sizes}");
    }
}

/// What the findings of `waste` are, worked out from its source (waste.h,
/// count.cpp, and print.cpp in tools/four-formats), as JSON.
fn waste(command: &str, format: &str) -> serde_json::Value {
    let file = fixture("waste", format);
    serde_json::from_str(&ok(&[command, "-json", &file], format)).unwrap()
}

/// Of data: `primes` is each file's own copy, and constant; `visits` is
/// too, but written, so each copy is needed.
#[test]
fn duplicate_data_from_the_source() {
    for format in FORMATS {
        let found = &waste("findings", format)["duplicateData"];
        assert_eq!(found["known"], true, "{format}");
        assert_eq!(found["count"], 1, "{format}: {found}");
        assert_eq!(found["wastedFile"], 128, "{format}");
        let primes = &found["items"][0];
        assert_eq!(primes["name"], "waste::primes", "{format}");
        assert_eq!(primes["copyCount"], 2, "{format}");
        assert_eq!(primes["file"], 32 * 4, "{format}");
        let mut units: Vec<&str> = primes["compilands"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["compiland"].as_str().unwrap())
            .collect();
        units.sort_unstable();
        for (unit, source) in units.iter().zip(["count", "print"]) {
            assert!(unit.contains(source), "{format}: {units:?}");
        }
    }
}

/// Of classes: `skip` is overridden by none, and `put`, which is pure, by
/// one. That `enter` and `leave` are each overridden only the two files
/// together show; and both have a class `Quiet` in an unnamed namespace,
/// which are two. A slot is a pointer in the class's table and in each of
/// those of the classes derived from it.
#[test]
fn wasteful_virtuals_from_the_source() {
    for format in FORMATS {
        let pointer = if format == "wasm" { 4 } else { 8 };
        let found = &waste("findings", format)["wastefulVirtuals"];
        assert_eq!(found["known"], true, "{format}");
        assert_eq!(found["count"], 2, "{format}: {found}");
        let visitor = &found["items"][0];
        assert_eq!(visitor["class"], "waste::Visitor", "{format}");
        // (Counter, Printer, and two Quiets.)
        assert_eq!(visitor["perSlot"], (1 + 4) * pointer, "{format}");
        assert_eq!(visitor["neverOverridden"][0], "skip(int) const");
        assert_eq!(visitor["wasted"], 5 * pointer, "{format}: {visitor}");
        let sink = &found["items"][1];
        assert_eq!(sink["class"], "waste::Sink", "{format}");
        assert_eq!(sink["perSlot"], (1 + 1) * pointer, "{format}");
        assert_eq!(sink["pureWithOneOverride"][0], "put(int)");
        assert_eq!(sink["wasted"], 2 * pointer, "{format}: {sink}");
    }
    // In `shop`, one file has Priced whole and the other only declares it.
    // Of its functions, Circle (the one class derived from it) overrides
    // the pure one, and none the other.
    for format in FORMATS {
        let pointer = if format == "wasm" { 4 } else { 8 };
        let json = ok(&["findings", "-json", "@"], format);
        let json: serde_json::Value = serde_json::from_str(&json).unwrap();
        let found = &json["wastefulVirtuals"];
        assert_eq!(found["count"], 1, "{format}: {found}");
        let priced = &found["items"][0];
        assert_eq!(priced["class"], "shop::Priced", "{format}");
        assert_eq!(priced["pureWithOneOverride"][0], "discount() const");
        assert_eq!(priced["neverOverridden"][0], "price() const");
        assert_eq!(priced["wasted"], 2 * 2 * pointer, "{format}: {priced}");
    }
}

/// Of templates: `matches` of int, unsigned, and an enumeration, whose code
/// is the same.
#[test]
fn template_families_from_the_source() {
    for format in FORMATS {
        let found = &waste("findings", format)["templateFamilies"];
        assert_eq!(found["count"], 1, "{format}: {found}");
        let matches = &found["items"][0];
        assert_eq!(matches["family"], "waste::matches<>", "{format}");
        assert_eq!(matches["instanceCount"], 3, "{format}");
        assert_eq!(matches["similarity"], 1.0, "{format}");
        assert_eq!(
            matches["file"].as_u64().unwrap(),
            matches["largestSize"].as_u64().unwrap() * 3,
            "{format}"
        );
    }
}

/// What could be folded, but isn't: the three `matches`; `Counter::enter`
/// and `Console::put`, which add to the member after their tables; and
/// `ints` and `unsigneds`, of the same bytes (24 of 4 each).
#[test]
fn what_could_be_folded_from_the_source() {
    for format in FORMATS {
        let file = fixture("waste", format);
        let out = ok(&["recommend", &file], format);
        for expected in [
            "2 groups of identical functions aren't folded",
            "waste::matches<int>(const int*, int) (3 copies)",
            "waste::Counter::enter(int) (2 copies)",
            "ints (in int waste::count(int n)) = unsigneds (in int waste::count(int n))",
            "waste::primes (2 copies)",
        ] {
            assert!(out.contains(expected), "{format} lacks {expected}:\n{out}");
        }
        let line = out.lines().find(|l| l.contains("ints (in")).unwrap();
        assert!(line.trim_start().starts_with("96 "), "{format}: {line}");
    }
}

/// Commands that have less to say of some formats still say it.
#[test]
fn every_command_reads_every_format() {
    let commands: [&[&str]; 9] = [
        &["info", "@"],
        &["size", "@"],
        &["symbols", "@", "kind=function"],
        &["dump", "-headers", "@"],
        &["deps", "@"],
        &["relocations", "@"],
        &["security", "@"],
        &["resources", "@"],
        &["annotations", "@"],
    ];
    for args in commands {
        for format in FORMATS {
            assert!(!ok(args, format).trim().is_empty(), "{format}: {args:?}");
        }
    }
    // (Signed or not.)
    for format in FORMATS {
        run(&["signature", "@"], format, &[0, 1, 3]);
    }
}

/// `symbols` puts `total` where the source does.
#[test]
fn functions_have_lines() {
    for format in FORMATS {
        let out = ok(&["symbols", "@", "name~^shop::total"], format);
        assert!(out.contains("shop.cpp"), "{format}: {out}");
        let line = out.lines().nth(1).unwrap().split_whitespace().next_back();
        assert!(matches!(line, Some("25" | "26")), "{format}: {out}");
    }
}

/// A function's code has the name that the other commands give it, though
/// the symbol tables have others for it (`run`, `_run`).
#[test]
fn code_is_named_as_elsewhere() {
    for format in FORMATS {
        let out = ok(&["disasm", "--json", "@", "run(int)"], format);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(json["name"], "run(int)", "{format}");
    }
}

/// A function's instructions, in blocks, with the source lines and
/// variables its debug information gives them; and at the address that the
/// other commands say.
#[test]
fn code_has_blocks_lines_and_variables() {
    for format in FORMATS {
        let out = ok(&["disasm", "--json", "@", "shop::total"], format);
        let json: serde_json::Value = serde_json::from_str(&out).unwrap();
        let list = |key: &str| {
            json[key]
                .as_array()
                .unwrap_or_else(|| panic!("{format}: {out}"))
        };
        let count: u64 = list("blocks")
            .iter()
            .map(|b| b["instructionCount"].as_u64().unwrap())
            .sum();
        assert_eq!(count, list("lines").len() as u64, "{format}");
        assert!(list("blocks").len() > 2, "{format}: {out}");
        // The loop: a branch to a block that comes before.
        let back = |(k, b): (usize, &serde_json::Value)| {
            let successors = b["successors"].as_array().unwrap();
            successors
                .iter()
                .any(|s| s["block"].as_u64().unwrap() <= k as u64)
        };
        assert!(
            list("blocks").iter().enumerate().any(back),
            "{format}: {out}"
        );
        // Its own lines, and those of `clamp`, inlined (another file's).
        let file = list("sources")
            .iter()
            .position(|f| f.as_str().unwrap().ends_with("shop.cpp"))
            .unwrap() as u64;
        let own: Vec<u64> = list("lines")
            .iter()
            .filter(|l| l["sourceIndex"].as_u64() == Some(file))
            .map(|l| l["line"].as_u64().unwrap())
            .collect();
        assert!(own.len() > 10, "{format}: {own:?}");
        assert!(
            own.iter().all(|n| (25..=31).contains(n)),
            "{format}: {own:?}"
        );
        let order = list("variables")
            .iter()
            .find(|v| v["name"] == "order")
            .unwrap_or_else(|| panic!("{format}: {out}"));
        assert_eq!(order["param"], true, "{format}");
        assert!(
            order["ranges"][0]["register"].is_string(),
            "{format}: {order}"
        );
        // (Its address, as `at` takes it.)
        let at = ok(&["at", "@", json["address"].as_str().unwrap()], format);
        assert!(at.contains("shop::total"), "{format}: {at}");
    }
}
