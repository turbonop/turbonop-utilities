//! `hexcavator about` end to end: where a function is and what is known of
//! it (PGO's facts, folding, inlining, its class), and why a function the
//! image doesn't have isn't there.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn testdata(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(rel)
}

fn about(image: &Path, name: &str) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["about", "-json"])
        .arg(image)
        .arg(name)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{name}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn text(image: &Path, name: &str) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("about")
        .arg(image)
        .arg(name)
        .output()
        .unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

#[test]
fn pgo_facts() {
    let pgo = testdata("pgo/pgo.exe");
    // Run 2000 times in training: optimized, among the hottest code.
    let hot = about(&pgo, "hot(int)");
    assert_eq!(hot["found"], true);
    assert_eq!(hot["placement"]["section"], ".text");
    assert_eq!(hot["placement"]["group"], ".text$lp00pgo");
    assert_eq!(hot["pgo"]["optimized"], true);
    assert_eq!(hot["pgo"]["invocations"], 2000);
    assert!(hot["pgo"]["dynamicInstructions"].as_u64().unwrap() > 2000);
    assert!(text(&pgo, "hot(int)").contains("Optimized by PGO, for speed: called 2,000 times"));
    // Run once: counted, but not optimized with the profile.
    let cold = about(&pgo, "cold(int)");
    assert_eq!(cold["pgo"]["optimized"], false);
    assert_eq!(cold["pgo"]["countsValid"], true);
    // Never run: optimized, with no counts, among whole functions
    // training never ran. (By its name without parameters, too.)
    let never = about(&pgo, "never");
    assert_eq!(never["name"], "never(int)");
    assert_eq!(never["placement"]["group"], ".text$zz");
    assert_eq!(
        never["placement"]["groupDescription"],
        "whole functions PGO's training never ran"
    );
    assert_eq!(never["pgo"]["optimized"], true);
    assert!(never["pgo"]["invocations"].is_null());
    assert!(text(&pgo, "never(int)").contains("never run in training"));
}

#[test]
fn folding_both_ways() {
    let image = testdata("sizebench/bin/CppTestCases_BasicDiffObjectsAfter.dll");
    let folded = about(&image, "__scrt_stub_for_acrt_thread_attach()");
    assert_eq!(folded["file"], 0);
    let canonical = folded["foldedInto"].as_str().unwrap().to_string();
    let it = about(&image, &canonical);
    assert!(it["file"].as_u64().unwrap() > 0);
    let names: Vec<&str> = it["foldedNames"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert!(
        names.contains(&"__scrt_stub_for_acrt_thread_attach()"),
        "{names:?}"
    );
}

#[test]
fn inlined_into_and_inlined_everywhere() {
    let image = testdata("sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.InlineSites.dll");
    // Inlined into DllMain, with no copy of its own.
    let gone = about(&image, "forceInlinedFunction");
    assert_eq!(gone["found"], false);
    assert_eq!(gone["why"], "inlined");
    assert_eq!(gone["inlinedCopies"]["copyCount"], 1);
    let into = gone["inlinedCopies"]["functions"][0]["function"].as_str();
    let into = into.unwrap();
    assert!(into.starts_with("DllMain("), "{into}");
    // And DllMain says so.
    let host = about(&image, into);
    let inlined: Vec<&str> = host["inlinedFunctions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|i| i["name"].as_str())
        .collect();
    assert!(inlined.contains(&"forceInlinedFunction"), "{inlined:?}");
    assert!(
        inlined.contains(&"anotherForceInlinedFunction"),
        "{inlined:?}"
    );
}

#[test]
fn a_class_s_view_and_what_it_lacks() {
    let image = testdata("sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll");
    let what = about(&image, "std::exception::what() const");
    assert_eq!(what["memberOf"], "std::exception");
    assert_eq!(what["declared"][0], "virtual, introduced here");
    assert!(
        what["placement"]["compiland"]
            .as_str()
            .unwrap()
            .ends_with("throw_bad_alloc.obj")
    );
    assert!(what["line"].as_u64().unwrap() > 0);
    // Declared, but with no code in the image.
    let assign = about(&image, "std::exception::operator=");
    assert_eq!(assign["found"], false);
    assert_eq!(assign["memberOf"], "std::exception");
    assert!(assign["reason"].as_str().unwrap().starts_with("declared"));
    // Neither: names like it, offered.
    let typo = about(&image, "std::exception::wha");
    assert_eq!(typo["found"], false);
    assert!(
        typo["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["name"] == "std::exception::what() const"),
        "{typo}"
    );
    assert_eq!(typo["why"], "unrecorded");
}

/// Why a name typed isn't a symbol's, in every format: only what is known
/// is said, and what isn't is said not to be.
#[test]
fn why_a_name_is_not_there() {
    for format in FORMATS {
        let image = testdata(&format!("four-formats/shop.{format}"));
        let found = |name: &str| about(&image, name);
        let names = |v: &Value| -> Vec<(String, String)> {
            let text = |m: &Value| m.as_str().unwrap().to_string();
            let all = v["matches"].as_array().unwrap();
            all.iter()
                .map(|m| (text(&m["what"]), text(&m["name"])))
                .collect()
        };

        // Several: none is guessed, and all are named.
        let several = found("largest");
        assert_eq!(several["found"], false);
        assert_eq!(several["why"], "ambiguous", "{format}");
        assert_eq!(several["matchCount"], 2);
        let of = |ty: &str| {
            let name = format!("shop::largest<{ty}>(const {ty}*, int)");
            ("function".to_string(), name)
        };
        assert_eq!(names(&several), [of("double"), of("int")], "{format}");
        assert!(
            text(&image, "largest")
                .starts_with("largest\nNot one symbol's name: the name could be any of several")
        );

        // Only inlined copies: where each is, and its bytes.
        let clamp = found("clamp");
        assert_eq!(clamp["why"], "inlined", "{format}");
        let copies = &clamp["inlinedCopies"];
        assert_eq!(copies["inlinee"], "shop::clamp");
        assert_eq!(
            (&copies["copyCount"], &copies["functionCount"]),
            (&4.into(), &3.into())
        );
        let sum = |list: &str| -> u64 {
            let all = copies[list].as_array().unwrap();
            all.iter().map(|c| c["size"].as_u64().unwrap()).sum()
        };
        assert_eq!(copies["sites"].as_array().unwrap().len(), 4);
        assert_eq!(Some(sum("sites")), copies["size"].as_u64());
        assert_eq!(sum("sites"), sum("functions"));

        // A type; a function a class declares, which needs no code.
        let order = found("Order");
        assert_eq!(
            (&order["why"], &order["typeName"]),
            (&"type".into(), &"shop::Order".into())
        );
        let area = found("Shape::area");
        assert_eq!(area["why"], "declared", "{format}");
        assert_eq!(area["memberOf"], "shop::Shape");
        assert_eq!(
            area["declared"][0], "pure virtual, introduced here",
            "{format}"
        );
        assert_eq!(area["notRecorded"].as_array().unwrap().len(), 0);

        // Nothing: the names like it, and what can't be known.
        let part = found("scrat");
        assert_eq!(part["why"], "unrecorded");
        assert_eq!(
            names(&part),
            [("data".into(), "shop::scratch".into())],
            "{format}"
        );
        assert!(!part["notRecorded"].as_array().unwrap().is_empty());

        // The function itself, not the thunk made for it; and by its
        // mangled name.
        assert_eq!(found("discount")["name"], "shop::Circle::discount() const");
        let mangled = match format {
            "exe" => "?total@shop@@YAHAEBUOrder@1@@Z",
            "macho" => "__ZN4shop5totalERKNS_5OrderE",
            _ => "_ZN4shop5totalERKNS_5OrderE",
        };
        let total = found(mangled);
        assert_eq!(total["found"], true, "{format}: {total}");
        assert_eq!(total["name"], "shop::total(const shop::Order&)");
    }
    // What wasm-ld dropped, its DWARF still describes.
    let module = testdata("four-formats/shop.wasm");
    let dropped = about(&module, "atexit");
    assert_eq!(dropped["why"], "discarded");
    assert!(
        dropped["notRecorded"][0]
            .as_str()
            .unwrap()
            .contains("--gc-sections")
    );
}

/// What another library has: a name the image imports.
#[test]
fn a_name_another_library_has() {
    let image = testdata("sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll");
    let elsewhere = about(&image, "GetCurrentProcessId");
    println!("{elsewhere}");
    assert_eq!(elsewhere["why"], "elsewhere", "{elsewhere}");
    let reason = elsewhere["reason"].as_str().unwrap();
    assert!(reason.starts_with("imported from KERNEL32.dll"), "{reason}");
}

/// A name in the two builds of testdata/four-formats, as text and as JSON.
fn compared(options: &[&str], format: &str, name: &str) -> (i32, String, String) {
    let image = |build: &str| testdata(&format!("four-formats/{build}.{format}"));
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("about")
        .args(options)
        .args([image("shop-v2").as_os_str(), name.as_ref(), "--".as_ref()])
        .arg(image("shop"))
        .output()
        .unwrap();
    let text = |b: Vec<u8>| String::from_utf8(b).unwrap();
    (
        out.status.code().unwrap(),
        text(out.stdout),
        text(out.stderr),
    )
}

const FORMATS: [&str; 4] = ["exe", "elf", "macho", "wasm"];

/// A symbol before and after, in every format: `run` calls `refund`, which
/// is new; `scratch` grew; the rest only moved.
#[test]
fn before_and_after() {
    for format in FORMATS {
        let json = |name: &str| -> Value {
            let (code, out, err) = compared(&["--json"], format, name);
            assert_eq!(code, 0, "{format} {name}: {err}");
            serde_json::from_str(&out).unwrap()
        };
        let has = |v: &Value, what: &str| {
            let all = v["differences"].as_array().unwrap();
            all.iter().any(|d| d == what)
        };
        let run = json("run");
        assert_eq!(run["schemaVersion"], 1);
        assert_eq!(
            (&run["name"], &run["state"]),
            (&"run(int)".into(), &"changed".into())
        );
        assert!(has(&run, "size") && has(&run, "code"), "{format}: {run}");
        assert_eq!(run["code"]["sameInstructions"], false);
        let lines = run["code"]["listing"]["lines"].as_array().unwrap();
        let of = |mark: &str| -> Vec<&str> {
            let marked = lines.iter().filter(|l| l["in"] == mark);
            marked.filter_map(|l| l["text"].as_str()).collect()
        };
        assert!(of("new").iter().any(|l| l.contains("refund")), "{format}");
        assert!(!of("old").iter().any(|l| l.contains("refund")), "{format}");
        // (Nothing is a difference only by its address, or its index.)
        for name in ["measure", "charge", "largest"] {
            let calls = |mark| of(mark).iter().filter(|l| l.contains(name)).count();
            assert_eq!((calls("old"), calls("new")), (0, 0), "{format}: {name}");
        }

        let refund = json("refund");
        assert_eq!(refund["state"], "added");
        assert!(refund["before"].is_null() && refund["absence"].is_string());
        assert!(refund["after"]["file"].as_u64().unwrap() > 0);

        let scratch = json("scratch");
        assert_eq!(scratch["state"], "changed");
        assert!(has(&scratch, "size") && !has(&scratch, "data"), "{format}");
        assert_eq!(
            (&scratch["before"]["vm"], &scratch["after"]["vm"]),
            (&4096.into(), &8192.into())
        );

        // Code that refers to what moved is the same.
        for name in ["describe", "forgotten", "total", "measure"] {
            let v = json(name);
            assert!(!has(&v, "code") && !has(&v, "references"), "{format}: {v}");
            assert_eq!(
                (&v["state"], &v["code"]["sameInstructions"]),
                (&"same".into(), &true.into())
            );
            assert!(v["code"]["listing"].is_null());
        }
        let operations = json("operations");
        assert!(!has(&operations, "data"), "{format}: {operations}");
    }
}

/// The text, of a function and of what neither has.
#[test]
fn before_and_after_as_text() {
    let (code, out, _) = compared(&[], "macho", "run");
    assert_eq!(code, 0);
    assert!(
        out.starts_with(
            "\
run(int)
Changed: its address, size, code.

  kind        function
~ address     0x100000680 -> 0x1000006c0
~ size        408 bytes -> 420 bytes (+12)
  section     __TEXT,__text
  compiland   shop.cpp
  source      ./shop.cpp:62

Its code, addresses left out: 102 -> 105 lines, "
        ),
        "{out}"
    );
    // (The page of `scratch` starts with `stock`.)
    assert!(
        out.contains("-     adrp        x9,shop::scratch+0x5\n"),
        "{out}"
    );
    assert!(
        out.contains("+     bl          shop::refund(int)\n"),
        "{out}"
    );
    let (_, out, _) = compared(&[], "elf", "price_table");
    assert!(out.contains("The same in both.\n"), "{out}");
    let (_, out, _) = compared(&[], "elf", "scratch");
    assert!(
        out.ends_with("The 4096 bytes that both have are the same.\n"),
        "{out}"
    );
    // None is guessed, nor made up.
    let (code, _, err) = compared(&[], "elf", "largest");
    assert_eq!(code, 3);
    assert!(err.contains("could be any of 2"), "{err}");
    let (code, _, err) = compared(&[], "elf", "nope");
    assert_eq!(code, 3);
    assert!(err.contains("in either build"), "{err}");
}

/// A datum's bytes, and where its pointers point: two of one image's
/// tables, as if they were two builds' (the image is its own base).
#[test]
fn the_same_image() {
    for format in FORMATS {
        let image = testdata(&format!("four-formats/shop.{format}"));
        for name in ["run", "operations", "greeting", "start"] {
            let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
                .arg("about")
                .args([image.as_os_str(), name.as_ref(), "--".as_ref()])
                .arg(&image)
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            assert!(
                text.contains("The same in both."),
                "{format} {name}: {text}"
            );
        }
    }
}

/// `disasm` takes a name as the other commands give it, which an ELF or
/// Mach-O symbol table, or a name section, spells otherwise.
#[test]
fn disasm_by_the_debug_information_s_name() {
    for format in FORMATS {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("disasm")
            .arg(testdata(&format!("four-formats/shop.{format}")))
            .arg("shop::total(const shop::Order&)")
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.starts_with("shop::total("), "{format}: {text}");
        assert!(text.lines().count() > 10, "{format}");
    }
}

/// Several functions of one name, each its object's own: one is not said to
/// have the bytes of all, and the others are listed, in every format.
#[test]
fn namesakes() {
    for (format, name) in [
        ("elf", "waste::(anonymous namespace)::Quiet::finish"),
        ("macho", "waste::(anonymous namespace)::Quiet::finish"),
        ("wasm", "waste::(anonymous namespace)::Quiet::finish"),
        ("exe", "waste::`anonymous namespace'::Quiet::finish"),
    ] {
        let image = testdata(&format!("four-formats/waste.{format}"));
        let one = about(&image, name);
        let others = one["namesakes"].as_array().unwrap();
        assert_eq!(others.len(), 1, "{format}");
        let other = &others[0];
        // (The other, asked for by its address, has the first as its other.)
        let there = about(&image, other["address"].as_str().unwrap());
        assert_eq!(there["name"], one["name"], "{format}");
        for of in ["vm", "source", "line"] {
            assert_eq!(there[of], other[of], "{format}: {of}");
            assert_eq!(there["namesakes"][0][of], one[of], "{format}: {of}");
        }
        assert_ne!(one["placement"]["compiland"], other["compiland"]);
        assert!(text(&image, name).contains("Others of its name, 1 "));
    }
}

/// A function that starts with what was inlined into it is defined where it
/// is, not where that is: its line table says only the latter.
#[test]
fn defined_at_its_own_line() {
    let opens = include_str!("../../../../tools/elf/pieces/pieces.cpp")
        .lines()
        .position(|l| l.contains("int opens("))
        .unwrap();
    for image in ["elf/pieces-gcc.so", "elf/pieces-lines.so"] {
        let it = about(&testdata(image), "pieces::opens");
        assert_eq!(it["line"], opens + 1, "{image}");
        assert_eq!(it["inlinedFunctions"].as_array().unwrap().len(), 1);
    }
}
