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
    assert!(hot["pgo"]["dynamic_instructions"].as_u64().unwrap() > 2000);
    assert!(text(&pgo, "hot(int)").contains("Optimized by PGO, for speed: called 2000 times"));
    // Run once: counted, but not optimized with the profile.
    let cold = about(&pgo, "cold(int)");
    assert_eq!(cold["pgo"]["optimized"], false);
    assert_eq!(cold["pgo"]["counts_valid"], true);
    // Never run: optimized, with no counts, among whole functions
    // training never ran. (By its name without parameters, too.)
    let never = about(&pgo, "never");
    assert_eq!(never["name"], "never(int)");
    assert_eq!(never["placement"]["group"], ".text$zz");
    assert_eq!(
        never["placement"]["group_description"],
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
    let canonical = folded["folded_into"].as_str().unwrap().to_string();
    let it = about(&image, &canonical);
    assert!(it["file"].as_u64().unwrap() > 0);
    let names: Vec<&str> = it["folded"]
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
    assert_eq!(gone["inlined_copies"]["copies"], 1);
    let into = gone["inlined_copies"]["into"][0].as_str().unwrap();
    assert!(into.starts_with("DllMain("), "{into}");
    // And DllMain says so.
    let host = about(&image, into);
    let inlined: Vec<&str> = host["inlined"]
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
    assert_eq!(what["member_of"], "std::exception");
    assert_eq!(what["declared"][0], "virtual, introduced here");
    assert!(
        what["placement"]["compiland"]
            .as_str()
            .unwrap()
            .ends_with("throw_bad_alloc.obj")
    );
    assert!(what["source"]["line"].as_u64().unwrap() > 0);
    // Declared, but with no code in the image.
    let assign = about(&image, "std::exception::operator=");
    assert_eq!(assign["found"], false);
    assert_eq!(assign["member_of"], "std::exception");
    assert!(assign["reason"].as_str().unwrap().starts_with("declared"));
    // Neither: names like it, offered.
    let typo = about(&image, "std::exception::wha");
    assert_eq!(typo["found"], false);
    assert!(
        typo["similar"]
            .as_array()
            .unwrap()
            .iter()
            .any(|s| s == "std::exception::what() const"),
        "{typo}"
    );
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
            let marked = lines.iter().filter(|l| l[0] == mark);
            marked.filter_map(|l| l[1].as_str()).collect()
        };
        assert!(of("+").iter().any(|l| l.contains("refund")), "{format}");
        assert!(!of("-").iter().any(|l| l.contains("refund")), "{format}");
        // (Nothing is a difference only by its address, or its index.)
        for name in ["measure", "charge", "largest"] {
            let calls = |mark| of(mark).iter().filter(|l| l.contains(name)).count();
            assert_eq!((calls("-"), calls("+")), (0, 0), "{format}: {name}");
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
