//! `hexcavator symbols` end to end, over the cross-reference test program
//! (testdata/xref).

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/xref/xref-x64.exe")
}

fn hexcavator(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("symbols")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// An address, as every answer has it (`0x1a2b`).
fn hexadecimal(v: &serde_json::Value) -> u64 {
    let digits = v.as_str().and_then(|s| s.strip_prefix("0x"));
    u64::from_str_radix(digits.unwrap(), 16).unwrap()
}

fn query(q: &str, extra: &[&str]) -> String {
    let image = fixture();
    let mut args = extra.to_vec();
    args.push(image.to_str().unwrap());
    args.push(q);
    let (code, out, err) = hexcavator(&args);
    assert_eq!(code, 0, "{q}: {err}");
    out
}

#[test]
fn filters_and_selects() {
    assert_eq!(
        query(
            "name~'^(inner|outer)\\(' select name, kind, section sort by name",
            &[]
        ),
        "name        kind      section\n\
         inner(int)  function  .text\n\
         outer(int)  function  .text\n\
         (2 symbols match)\n"
    );
    // The CSV and JSON forms.
    let csv = query("name='op_add(int)' select name, compiland", &["-csv"]);
    assert!(
        csv.starts_with("name,compiland\nop_add(int),") && csv.ends_with("main.obj\n"),
        "{csv}"
    );
    assert_eq!(csv.lines().count(), 2);
    let v: serde_json::Value = serde_json::from_str(&query(
        "kind=function not folded name~'^Ghost::' sort by name",
        &["-json"],
    ))
    .unwrap();
    assert_eq!(v["matchCount"], 4);
    let names: Vec<&str> = v["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "Ghost::Ghost()",
            "Ghost::`scalar deleting destructor'(unsigned int)",
            "Ghost::area() const",
            "Ghost::name() const"
        ]
    );
    assert_eq!(v["rows"][0]["folded"], false);
    assert!(v["rows"][0]["file"].as_u64().unwrap() > 0);
}

#[test]
fn grouping() {
    let v: serde_json::Value = serde_json::from_str(&query(
        "kind=function not folded compiland~'\\\\(main|dead)\\.obj$' group by compiland sort by count desc",
        &["-json"],
    ))
    .unwrap();
    let rows = v["rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(
        rows[0]["compiland"].as_str().unwrap().ends_with("main.obj"),
        "{v}"
    );
    assert!(
        rows[1]["compiland"].as_str().unwrap().ends_with("dead.obj"),
        "{v}"
    );
    // dead.obj: dead_entry, dead_helper, live_in_dead_object, and Ghost's
    // constructor, scalar deleting destructor, and two virtual functions.
    assert_eq!(rows[1]["count"], 7, "{v}");
    let sum: u64 = rows.iter().map(|r| r["count"].as_u64().unwrap()).sum();
    assert_eq!(v["matchCount"].as_u64().unwrap(), sum);
    for r in rows {
        assert!(r["file"].as_u64().unwrap() > 0 && r["vm"].as_u64().is_some());
    }
    let out = query("section=.text group by section", &[]);
    let lines: Vec<&str> = out.lines().collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert_eq!(
        lines[0].split_whitespace().collect::<Vec<_>>(),
        ["section", "count", "file", "vm"]
    );
    assert!(lines[1].starts_with(".text "), "{out}");
}

/// A query's rows in part, searched, and in a column's order: what a viewer
/// that shows them as they are looked at asks.
#[test]
fn rows_in_part_searched_and_ordered() {
    let json = |q: &str, options: &[&str]| -> serde_json::Value {
        let options = [&["--json"], options].concat();
        serde_json::from_str(&query(q, &options)).unwrap()
    };
    let rows = |v: &serde_json::Value| v["rows"].as_array().unwrap().clone();
    let q = "kind=function sort by file desc";
    let all = json(q, &["--limit", "0"]);
    let count = rows(&all).len();
    assert!(count > 20, "{count}");
    // In parts: the whole, and nothing past its end.
    let mut parts = Vec::new();
    for from in (0..=count).step_by(7) {
        let part = json(q, &["--from", &from.to_string(), "--limit", "7"]);
        assert_eq!(part["from"], from);
        assert_eq!(part["rowCount"], count);
        assert_eq!(part["matchCount"], count);
        parts.extend(rows(&part));
    }
    assert_eq!(parts, rows(&all));
    let past = json(q, &["--from", "18446744073709551615", "--limit", "0"]);
    assert!(rows(&past).is_empty());
    // By each column: numbers from the largest, the rest from the least; and
    // the other way round. What isn't known is last either way.
    let columns = all["rows"][0].as_object().unwrap();
    for column in columns.keys() {
        for reverse in [false, true] {
            let mut options = vec!["--limit", "0", "--sort", column];
            options.extend(reverse.then_some("--reverse"));
            let sorted = rows(&json(q, &options));
            assert_eq!(sorted.len(), count, "{column}");
            let known = sorted.iter().take_while(|r| !r[column].is_null());
            let known: Vec<_> = known.map(|r| &r[column]).collect();
            assert!(sorted[known.len()..].iter().all(|r| r[column].is_null()));
            let numbers = |up: bool, key: &dyn Fn(&serde_json::Value) -> u64| {
                known.is_sorted_by(|a, b| match up {
                    true => key(a) <= key(b),
                    false => key(a) >= key(b),
                })
            };
            match column.as_str() {
                "file" | "vm" | "line" => {
                    assert!(numbers(reverse, &|v| v.as_u64().unwrap()), "{column}");
                }
                "address" | "rva" => assert!(numbers(!reverse, &hexadecimal), "{column}"),
                _ => {}
            }
        }
    }
    let by_name = rows(&json(q, &["--sort", "NAME", "--limit", "0"]));
    let names: Vec<String> = by_name
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_lowercase())
        .collect();
    let at = |name: &str| names.iter().position(|n| n == name).unwrap();
    assert!(at("ghost::area() const") < at("inner(int)"));
    assert!(at("inner(int)") < at("outer(int)"));
    // Searched, in any case and any column; of the query's rows alone.
    let found = json(q, &["--filter", "GHOST::", "--limit", "2"]);
    assert_eq!(rows(&found).len(), 2);
    let ghosts = names.iter().filter(|n| n.contains("ghost::")).count();
    assert!(found["rowCount"].as_u64().unwrap() >= ghosts as u64);
    let only = json(&format!("{q} limit 5"), &["--filter", "", "--limit", "0"]);
    assert_eq!(only["rowCount"], 5);
    // A grouped query's, too: a count is a number.
    let groups = json("group by kind", &["--sort", "count", "--limit", "0"]);
    let counts: Vec<u64> = rows(&groups)
        .iter()
        .map(|r| r["count"].as_u64().unwrap())
        .collect();
    assert!(counts.is_sorted_by(|a, b| a >= b) && counts.len() > 2);
    let image = fixture();
    let (code, _, err) = hexcavator(&[image.to_str().unwrap(), q, "--sort", "nope"]);
    assert_eq!(code, 2);
    assert!(err.contains("no column 'nope'"), "{err}");
}

#[test]
fn errors_and_help() {
    let image = fixture();
    let image = image.to_str().unwrap();
    let (code, _, err) = hexcavator(&[image, "size>1k"]);
    assert_eq!(code, 2);
    assert!(err.contains("no column 'size'"), "{err}");
    assert!(err.contains("\n  size>1k\n  ^\n"), "{err}");
    let (code, _, err) = hexcavator(&[image, "file>big"]);
    assert_eq!(code, 2);
    assert!(err.contains("\n  file>big\n       ^\n"), "{err}");
    // Without a query: every symbol, the largest first.
    let (code, out, _) = hexcavator(&[image]);
    assert_eq!(code, 0);
    assert_eq!(out, query("sort by file desc", &[]));
    let (code, _, err) = hexcavator(&[image, "kind=function", "extra"]);
    assert_eq!(code, 2);
    assert!(err.contains("unexpected argument 'extra'"), "{err}");
    let (code, _, err) = hexcavator(&[image, "sort by nope"]);
    assert_eq!(code, 2);
    assert!(err.contains("can't sort by 'nope'"), "{err}");
    // A stripped image with no debug file to be found: its functions are
    // what it shows, which is said.
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/elf/program-stripped");
    let (code, out, err) = hexcavator(&[elf.to_str().unwrap(), "kind=inferred"]);
    assert_eq!(code, 0);
    assert!(err.contains("no debug information found"), "{err}");
    assert!(out.contains("sub_"), "{out}");
    let (code, out, _) = hexcavator(&["-columns"]);
    assert_eq!(code, 0);
    assert!(
        out.contains("  name       the symbol's name, demangled\n"),
        "{out}"
    );
    assert_eq!(out.lines().count(), 14);
}

/// ELF and Mach-O images, with DWARF: in the image, or given.
#[test]
fn elf_and_macho_with_dwarf() {
    let data = |p: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata")
            .join(p)
            .to_str()
            .unwrap()
            .to_string()
    };
    let elf = data("elf/dwarf5-x86_64-linux-gnu");
    let (code, out, err) = hexcavator(&[&elf, "kind=function sort by name", "-csv"]);
    assert_eq!(code, 0, "{err}");
    let names: Vec<&str> = out
        .lines()
        .skip(1)
        .map(|l| l.split(',').next().unwrap())
        .collect();
    assert_eq!(
        names,
        [
            "_start()",
            "compute(int)",
            "optional_hook()",
            "second_len()",
            "second_sum(int)"
        ]
    );
    // Each in its compile unit and source file.
    assert!(
        out.lines()
            .any(|l| l.starts_with("compute(int),") && l.contains("program.c"))
    );
    assert!(
        out.lines()
            .any(|l| l.starts_with("second_sum(int),") && l.contains("second.c"))
    );
    // A dSYM's DWARF, given.
    let image = data("macho/program-arm64");
    let dwarf = data("macho/program-arm64.dwarf");
    let (code, out, err) = hexcavator(&[&image, "kind=function", "-pdb", &dwarf, "-csv"]);
    assert_eq!(code, 0, "{err}");
    assert!(out.lines().any(|l| l.starts_with("compute(int),")), "{out}");
    // Not another image's.
    let other = data("macho/program-x86_64.dwarf");
    let (code, _, err) = hexcavator(&[&image, "kind=function", "-pdb", &other]);
    assert_eq!(code, 3);
    assert!(err.contains("does not match"), "{err}");
}

/// With DWARF, the image's own symbols name what the DWARF doesn't
/// describe, as publics (as a PDB's publics do): an ELF image's typeinfo
/// (which the compiler emits without DWARF), and a WebAssembly module's
/// function wasm-ld made.
#[test]
fn image_symbols_beside_dwarf() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    for (image, name) in [
        ("types/types-x86_64-linux-gnu", "typeinfo for Derived"),
        ("wasm/startup.wasm", "__wasm_call_ctors"),
    ] {
        let path = testdata.join(image);
        let (code, out, err) = hexcavator(&[
            "-json",
            path.to_str().unwrap(),
            "kind=public select name, compiland, file",
        ]);
        assert_eq!(code, 0, "{image}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let row = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{image}: {v}"));
        assert!(row["file"].as_u64().unwrap() > 0, "{image}: {row}");
    }
}

/// A WebAssembly module's data: each variable in its segment, with its
/// compile unit; and `hexcavator data` reading one at its address in linear
/// memory, and `hexcavator recommend` finding everything reached (code's
/// constant addresses and offsets are references to data).
#[test]
fn wasm_data() {
    let image = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/data.wasm");
    // (Each command: its options, the image, what follows it.)
    let run = |args: &[&str], after: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(args)
            .arg(&image)
            .args(after)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let rows: serde_json::Value =
        serde_json::from_str(&run(&["symbols", "-json"], &["kind=data"])).unwrap();
    let row = |name: &str| {
        rows["rows"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {rows}"))
            .clone()
    };
    for (name, section) in [
        ("primes", ".rodata"),
        ("twice_b", ".rodata"),
        ("counter", ".data"),
    ] {
        let r = row(name);
        assert_eq!(r["section"], section, "{r}");
        assert!(r["compiland"].as_str().unwrap().ends_with("data.c"), "{r}");
    }
    let text = run(&["data"], &["counter"]);
    assert!(
        text.starts_with("counter  (4 bytes at 0x100bc, .data)"),
        "{text}"
    );
    assert!(text.contains("int = 42"), "{text}");
    let text = run(&["recommend"], &[]);
    assert!(
        text.contains("the link did collect unreferenced functions"),
        "{text}"
    );
    assert!(!text.contains("--no-gc-sections"), "{text}");
}

/// A WebAssembly module's data where code puts it: with shared memory,
/// its passive segments where `__wasm_init_memory` copies them, and the
/// `.bss` it zeroes; as a position-independent module, its segment and
/// `.bss` from its `__memory_base` (as 0), and its variables' addresses,
/// DWARF's, from the same base. Each variable reads as it is.
#[test]
fn wasm_data_placed_by_code() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm");
    let data = |module: &str, name: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("data")
            .arg(dir.join(module))
            .arg(name)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{module} {name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    // (As wasm-ld's map for the shared module says.)
    for (module, name, head, value) in [
        (
            "data-shared.wasm",
            "primes",
            "primes  (32 bytes at 0x10000, .rodata)",
            "[7] = 19",
        ),
        (
            "data-shared.wasm",
            "counter",
            "counter  (4 bytes at 0x100bc, .data)",
            "int = 42",
        ),
        (
            "data-shared.wasm",
            "scratch",
            "scratch  (64 bytes, 0 in the file at 0x100c0, .bss)",
            "[15] = 0",
        ),
        (
            "data-pic.wasm",
            "primes",
            "primes  (32 bytes at 0x0, .data)",
            "[7] = 19",
        ),
        (
            "data-pic.wasm",
            "counter",
            "counter  (4 bytes at 0xbc, .data)",
            "int = 42",
        ),
        (
            "data-pic.wasm",
            "scratch",
            "scratch  (64 bytes, 0 in the file at 0xc0, .bss)",
            "[15] = 0",
        ),
    ] {
        let text = data(module, name);
        assert!(text.starts_with(head), "{module} {name}: {text}");
        assert!(text.contains(value), "{module} {name}: {text}");
    }
}

/// An ELF object's functions and data where a linker would lay its
/// sections out (an object's addresses are all its sections' offsets):
/// each at its own address, in its section, with its source line; and a
/// datum read there.
#[test]
fn object_symbols_laid_out() {
    let object =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/elf/program-x86_64-linux-gnu.o");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(&args[..1])
            .arg(&object)
            .args(&args[1..])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let rows: serde_json::Value =
        serde_json::from_str(&run(&["symbols", "-json", "kind=function or kind=data"])).unwrap();
    let rows = rows["rows"].as_array().unwrap();
    let row = |name: &str| {
        rows.iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {rows:?}"))
    };
    for (name, section) in [
        ("compute(int)", ".text"),
        ("_start()", ".text"),
        ("counter", ".data"),
        ("buffer", ".bss"),
    ] {
        assert_eq!(row(name)["section"], section, "{name}");
    }
    assert_eq!(row("compute(int)")["line"], 15);
    // (No two at one address.)
    let mut at: Vec<u64> = rows.iter().filter_map(|r| r["rva"].as_u64()).collect();
    let n = at.len();
    at.sort_unstable();
    at.dedup();
    assert_eq!(at.len(), n, "{rows:?}");
    let text = run(&["data", "counter"]);
    assert!(
        text.contains(".data)") && text.contains("int = 3"),
        "{text}"
    );
}

/// Runs `hexcavator <command> <testdata/path> <args>`, which must succeed.
fn run_on(command: &str, path: &str, args: &[&str]) -> String {
    let file = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(path);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg(command)
        .arg(&file)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{command} {path}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// `hexcavator symbols -json <path> <q>`'s rows.
fn rows_of(path: &str, q: &str) -> Vec<serde_json::Value> {
    let rows: serde_json::Value =
        serde_json::from_str(&run_on("symbols", path, &["-json", q])).unwrap();
    rows["rows"].as_array().unwrap().clone()
}

/// A COFF object's CodeView is its debug information (read as the PDB a
/// linker would write of it): its functions with their source lines, a
/// function's static, vtables as large as their publics say, the
/// functions inlined at an address, and data read as its type.
#[test]
fn coff_object_codeview() {
    let rows = rows_of("coff/objects.obj", "kind!=public");
    let row = |name: &str| {
        rows.iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {rows:?}"))
    };
    for (name, line) in [
        ("exported(int)", 26),
        // (Where it opens: no code is of that line.)
        ("use_statics(int)", 20),
        ("Square::area() const", 17),
        ("twice<int>(int)", 8),
    ] {
        assert_eq!(row(name)["line"], line, "{name}");
        assert_eq!(row(name)["source"], r"R:\tools\coff\objects.cpp", "{name}");
        assert!(
            row(name)["section"]
                .as_str()
                .unwrap()
                .starts_with(".text$mn"),
            "{name}"
        );
    }
    assert_eq!(
        row("calls (in int use_statics(int n))")["section"],
        ".bss (2)"
    );
    assert_eq!(row("Square::`vftable'")["vm"], 16);
    assert_eq!(row("counter")["section"], ".bss");
    // (Its publics name what CodeView doesn't: RTTI.)
    let publics = rows_of("coff/objects.obj", "kind=public");
    assert!(
        publics
            .iter()
            .any(|r| r["name"] == "Square::`RTTI Base Class Array'"),
        "{publics:?}"
    );
    // exported's code at 0x28 is use_statics', inlined.
    let at = hexadecimal(&row("exported(int)")["rva"]) + 0x28;
    let text = run_on("symbolize", "coff/objects.obj", &[&format!("{at:#x}")]);
    assert!(
        text.contains(r"use_statics    R:\tools\coff\objects.cpp:23  (inlined)")
            && text.contains(r"exported+0x28  R:\tools\coff\objects.cpp:29"),
        "{text}"
    );
    let text = run_on("data", "coff/objects.obj", &["table"]);
    assert!(text.contains("[2] = 3  (int)"), "{text}");
    let text = run_on("types", "coff/objects.obj", &[]);
    assert!(text.contains("Square") && text.contains("Shape"), "{text}");
    // /Zi's (its types in objects-zi.pdb, its type server, found beside
    // it: where it says it is, R:, isn't), the same functions, by type.
    let names = |path: &str| -> Vec<(String, String)> {
        let mut v: Vec<(String, String)> = rows_of(path, "kind=function")
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().to_string(),
                    r["line"].to_string(),
                )
            })
            .collect();
        v.sort();
        v
    };
    assert_eq!(names("coff/objects-zi.obj"), names("coff/objects.obj"));
    let text = run_on("types", "coff/objects-zi.obj", &[]);
    assert!(text.contains("Square") && text.contains("Shape"), "{text}");
    // clang's, too.
    let rows = rows_of("mingw/weak.obj", "kind=function");
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["line"], 12);
}

/// A MinGW object's DWARF, relocated as a linker would: each function in
/// its section with its source line, and data read where it is.
#[test]
fn mingw_object_dwarf() {
    for object in ["mingw/program.o", "mingw/program-arm64.o"] {
        let rows = rows_of(object, "kind=function or kind=data");
        let row = |name: &str| {
            rows.iter()
                .find(|r| r["name"] == name)
                .unwrap_or_else(|| panic!("{object} {name}: {rows:?}"))
        };
        for (name, section) in [
            ("used(int)", ".text$used"),
            ("unused(int)", ".text$unused"),
            ("start()", ".text$start"),
            ("table", ".data$table"),
            ("message", ".rdata$message"),
        ] {
            assert_eq!(row(name)["section"], section, "{object} {name}");
        }
        assert_eq!(row("start()")["line"], 15, "{object}");
        assert_eq!(row("unused(int)")["source"], r"R:\tools\mingw\program.c");
        let text = run_on("data", object, &["table"]);
        assert!(text.contains("[3] = 4"), "{object}: {text}");
        let at = hexadecimal(&row("unused(int)")["rva"]);
        let text = run_on("symbolize", object, &[&format!("{at:#x}")]);
        assert!(
            text.contains(r"unused  R:\tools\mingw\program.c:9"),
            "{object}: {text}"
        );
    }
}

/// A WebAssembly object's data segments, each where the object's own
/// layout puts it (named as its `linking` section names them), and its
/// data read there.
#[test]
fn wasm_object_data_placed() {
    let rows = rows_of("wasm/data.o", "kind=function or kind=data");
    let row = |name: &str| {
        rows.iter()
            .find(|r| r["name"] == name)
            .unwrap_or_else(|| panic!("{name}: {rows:?}"))
    };
    for (name, section) in [
        ("primes", ".rodata.primes"),
        ("counter", ".data.counter"),
        ("scratch", ".bss.scratch"),
        ("lookup(int)", "Code"),
    ] {
        assert_eq!(row(name)["section"], section, "{name}");
    }
    let text = run_on("data", "wasm/data.o", &["counter"]);
    assert!(text.contains("int = 42"), "{text}");
    let text = run_on("data", "wasm/data.o", &["primes"]);
    assert!(text.contains("[7] = 19"), "{text}");
    let text = run_on("symbolize", "wasm/data.o", &["0x10"]);
    assert!(
        text.contains(r"lookup+0xe  R:\tools\wasm\data.c:20"),
        "{text}"
    );
}

/// A WebAssembly module's `.bss` without shared memory (in no segment):
/// where its DWARF's variables past the segments are, as wasm-ld's map
/// says (`.bss` at 0x100c0, 0x40 bytes), zeroed.
#[test]
fn wasm_bss_from_debug_information() {
    let rows = rows_of("wasm/data.wasm", "kind=data");
    let scratch = rows.iter().find(|r| r["name"] == "scratch").unwrap();
    assert_eq!(scratch["section"], ".bss");
    let text = run_on("data", "wasm/data.wasm", &["scratch"]);
    assert!(
        text.starts_with("scratch  (64 bytes, 0 in the file at 0x100c0, .bss)"),
        "{text}"
    );
    assert!(text.contains("[15] = 0  (int)"), "{text}");
    let text = run_on("size", "wasm/data.wasm", &[]);
    assert!(
        text.lines()
            // (Its sizes: after them, what the section holds.)
            .any(|l| l.split_whitespace().take(4).collect::<Vec<_>>() == [".bss", "0", "64", "0"]),
        "{text}"
    );
}
