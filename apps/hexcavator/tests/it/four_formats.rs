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
        &["shop::price_table ", "shop::price_table_again", " 1024 "],
    );
    each(
        &["symbols", "@", "name~welcome"],
        &["`string': \"welcome to the shop\"", " 20 "],
    );
    each(
        &["symbols", "@", "name~scratch"],
        &["shop::scratch", " 4096 "],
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
        &["data at 0x", "1024 bytes in the file, 1024 in memory"],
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
            .map(|b| b["count"].as_u64().unwrap())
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
        let file = list("files")
            .iter()
            .position(|f| f.as_str().unwrap().ends_with("shop.cpp"))
            .unwrap() as u64;
        let own: Vec<u64> = list("lines")
            .iter()
            .filter(|l| l["source"][0].as_u64() == Some(file))
            .map(|l| l["source"][1].as_u64().unwrap())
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
