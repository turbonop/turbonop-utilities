//! `hexcavator vtables` end to end: the xref program's classes (tools/xref),
//! for x64 and ARM64.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/xref")
        .join(name)
}

fn hexcavator(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("vtables")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn tables(image: &str, filter: &str) -> Vec<Value> {
    let exe = fixture(image);
    let (code, out, err) =
        hexcavator(&["-json", "-n", "0", "-filter", filter, exe.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    serde_json::from_str::<Value>(&out).unwrap()["tables"]
        .as_array()
        .unwrap()
        .clone()
}

/// The names of a table's slots, in order.
fn slots(t: &Value) -> Vec<String> {
    t["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap_or("?").to_string())
        .collect()
}

#[test]
fn each_slot_by_the_function_it_points_to() {
    for image in ["xref-x64.exe", "xref-arm64.exe"] {
        let t = tables(image, "Square::");
        assert_eq!(t.len(), 1, "{image}");
        let sq = &t[0];
        assert_eq!(sq["class"], "Square");
        assert_eq!(sq["section"], ".rdata");
        assert_eq!(sq["sized"], true);
        assert_eq!(
            slots(sq),
            [
                "Square::`scalar deleting destructor'(unsigned int)",
                "Square::area() const",
                "Square::name() const",
            ],
            "{image}"
        );
        assert_eq!(sq["slots"][2]["offset"], 16);
    }
}

#[test]
fn inherited_and_pure_slots() {
    let t = tables("xref-x64.exe", "Circle::");
    // Circle doesn't override name(): its slot is Shape's.
    assert_eq!(
        slots(&t[0]),
        [
            "Circle::`scalar deleting destructor'(unsigned int)",
            "Circle::area() const",
            "Shape::name() const",
        ]
    );
    assert_eq!(t[0]["slots"][2]["ownNames"], serde_json::json!([]));
    let shape = tables("xref-x64.exe", "Shape::");
    assert_eq!(slots(&shape[0])[1], "_purecall");
}

#[test]
fn every_table_listed() {
    let exe = fixture("xref-x64.exe");
    let (code, out, err) = hexcavator(&[exe.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    for class in [
        "Tag",
        "Shape",
        "Square",
        "Circle",
        "Ghost",
        "std::exception",
    ] {
        assert!(
            out.lines()
                .any(|l| l.starts_with(&format!("{class}::`vftable'"))),
            "{class}: {out}"
        );
    }
    assert!(out.trim_end().ends_with("(9 tables)"), "{out}");
}

#[test]
fn usage_errors() {
    let (code, _, err) = hexcavator(&[]);
    assert_eq!(code, 2);
    assert!(err.contains("usage: hexcavator vtables"), "{err}");
}

/// The vtables program's tables (tools/vtables), with its full PDB or its
/// stripped one (public symbols only).
fn vtables_program(arch: &str, stripped: bool) -> Vec<Value> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/vtables");
    let exe = dir.join(format!("vtables-{arch}.exe"));
    let pdb = dir.join(if stripped {
        format!("vtables-{arch}-stripped.pdb")
    } else {
        format!("vtables-{arch}.pdb")
    });
    let (code, out, err) = hexcavator(&[
        "-json",
        "-limit",
        "0",
        "-debug",
        pdb.to_str().unwrap(),
        exe.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    serde_json::from_str::<Value>(&out).unwrap()["tables"]
        .as_array()
        .unwrap()
        .clone()
}

/// With RTTI, a table no symbol names (a lambda's std::function's, which
/// a stripped PDB leaves out) is found by its locator and named for its
/// class; and every table, with its full PDB or its stripped one, has the
/// same slots (the tables before a lambda's end at its locator).
#[test]
fn tables_found_and_bounded_by_their_rtti() {
    for arch in ["x64", "arm64"] {
        let full = vtables_program(arch, false);
        let stripped = vtables_program(arch, true);
        let at = |t: &[Value]| -> Vec<(String, usize)> {
            t.iter()
                .map(|v| {
                    (
                        v["rva"].as_str().unwrap().to_string(),
                        v["slots"].as_array().unwrap().len(),
                    )
                })
                .collect()
        };
        assert_eq!(at(&full), at(&stripped), "{arch}");
        assert!(full.iter().all(|t| t["byRtti"] == false), "{arch}");
        let lambdas: Vec<&Value> = stripped
            .iter()
            .filter(|t| t["name"].as_str().unwrap().contains("<lambda_"))
            .collect();
        assert_eq!(lambdas.len(), 3, "{arch}");
        for t in &lambdas {
            assert_eq!(t["byRtti"], true, "{arch}");
            assert_eq!(t["sized"], false, "{arch}");
            assert!(
                t["class"]
                    .as_str()
                    .unwrap()
                    .starts_with("std::_Func_impl_no_alloc<"),
                "{arch}: {}",
                t["class"]
            );
            // _Copy, _Move, _Do_call, _Target_type, _Delete_this, and the
            // destructor's.
            let slots = t["slots"].as_array().unwrap();
            assert_eq!(slots.len(), 6, "{arch}");
            // Each named as its own class's, though identical functions of
            // the others are folded with it: only _Copy and _Move, alike,
            // are one of two.
            let own = |s: &Value| s["ownNames"].as_array().unwrap().len();
            let named: Vec<usize> = slots.iter().map(own).collect();
            assert_eq!(named, [2, 2, 1, 1, 1, 1], "{arch}: {t}");
        }
        // A second base's table: named for that base.
        assert!(
            stripped
                .iter()
                .any(|t| t["name"] == "const Badge::`vftable'{for `Named'}"),
            "{arch}"
        );
    }
}

/// Rust's trait objects' (tools/rust/traits.rs), alike in every format: a
/// table's type, its trait, what it says of the object, and each slot's
/// function. A program with no debug information names no trait.
#[test]
fn tables_of_rust_trait_objects() {
    // (Each function's name without its parameters, its impl, and its
    // generic arguments: formats, and symbols, differ in those.)
    let method = |s: &Value| {
        let name = s["name"].as_str().unwrap_or("?");
        let mut out = String::new();
        let mut depth = 0;
        for c in name.replace("->", "").chars() {
            match c {
                '<' | '(' => depth += 1,
                '>' | ')' => depth -= 1,
                _ if depth == 0 => out.push(c),
                _ => {}
            }
        }
        let parts: Vec<&str> = out.split("::").filter(|p| !p.is_empty()).collect();
        let last = parts.last().map_or("?", |p| p);
        (last.to_string(), s["offset"].as_u64().unwrap())
    };
    for (image, width, debug) in [
        ("traits-x86_64-windows.exe", 8, true),
        ("traits-x86_64-linux", 8, true),
        ("traits-wasm.wasm", 4, true),
        ("traits-bare-x86_64-linux", 8, false),
        ("traits-bare-arm64-macos", 8, false),
    ] {
        let tables = tables(&format!("../rust/{image}"), "");
        assert_eq!(tables.len(), 4, "{image}");
        let shown: Vec<_> = tables
            .iter()
            .map(|t| {
                let o = &t["instance"];
                let object = (
                    o["size"].as_u64(),
                    o["align"].as_u64(),
                    o["drops"].as_bool(),
                );
                let slots: Vec<_> = t["slots"].as_array().unwrap().iter().map(method).collect();
                assert_eq!(t["sized"], debug, "{image}");
                (
                    t["class"].as_str().unwrap(),
                    t["for"].as_str(),
                    object,
                    slots,
                )
            })
            .collect();
        let slots = |names: &[(&str, u64)]| -> Vec<(String, u64)> {
            names
                .iter()
                .map(|(n, i)| ((*n).to_string(), i * width))
                .collect()
        };
        let of = |name: &'static str| debug.then_some(name);
        let plain = (Some(4), Some(4), Some(false));
        assert_eq!(
            shown[0],
            (
                "traits::Square",
                of("traits::Named"),
                plain,
                slots(&[("name", 3)])
            ),
            "{image}"
        );
        assert_eq!(
            shown[1],
            (
                "traits::Square",
                of("traits::Shape"),
                plain,
                slots(&[("name", 3), ("area", 4), ("sides", 5)])
            ),
            "{image}"
        );
        let (class, trait_, object, closure) = &shown[2];
        assert!(class.starts_with("traits::start::{closure"), "{class}");
        assert_eq!(
            *trait_,
            of("core::ops::function::Fn<(u32)>"),
            "{image}: a closure's"
        );
        assert_eq!((*object, closure.len()), (plain, 3), "{image}");
        assert_eq!(
            shown[3],
            (
                "traits::Ring<u64>",
                of("traits::Shape"),
                (Some(16), Some(8), Some(true)),
                slots(&[("drop_glue", 0), ("name", 3), ("area", 4), ("sides", 5)])
            ),
            "{image}"
        );
    }
}

/// A folded function's names are given once, however many slots hold it.
#[test]
fn a_folded_functions_names_are_given_once() {
    let exe = fixture("xref-x64.exe");
    let exe = exe.to_str().unwrap();
    let (code, out, err) = hexcavator(&["--json", "-n", "0", exe]);
    assert_eq!(code, 0, "{err}");
    let found: Value = serde_json::from_str(&out).unwrap();
    let functions = found["functions"].as_array().unwrap();
    let folded = functions
        .iter()
        .find(|f| f["names"].as_array().unwrap().len() == 3)
        .unwrap();
    let holding: Vec<&Value> = found["tables"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|t| t["slots"].as_array().unwrap())
        .filter(|s| s["target"] == folded["address"])
        .collect();
    assert_eq!(holding.len(), 3);
    for s in holding {
        assert_eq!(s["nameCount"], 3);
        assert_eq!(s["ownNames"].as_array().unwrap().len(), 1);
        assert_eq!(s["name"], s["ownNames"][0]);
    }
    // As text: only where a slot leaves it open, or with `--all`.
    let list = "Functions of several names";
    let (_, out, _) = hexcavator(&["-n", "0", exe]);
    assert!(!out.contains(list), "{out}");
    let (_, out, _) = hexcavator(&["-n", "0", "--all", exe]);
    assert!(out.contains(list), "{out}");
}
