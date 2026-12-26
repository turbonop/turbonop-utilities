//! `hexcavator security`: each mitigation on or off as the fixtures were built
//! (the hardened ELF images of tools/elf/hardened.c against the plain
//! program; the xref PE image, built without /guard:cf but with CRT code
//! that has it; a Mach-O image signed ad hoc), and `-audit` naming the
//! objects built differently.

use std::path::{Path, PathBuf};
use std::process::Command;

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn checks(file: &str) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security", "-json"])
        .arg(root().join(file))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    first(&out.stdout)
}

/// What is said of the one file asked about.
fn first(stdout: &[u8]) -> serde_json::Value {
    let mut v: serde_json::Value = serde_json::from_slice(stdout).unwrap();
    v["files"][0].take()
}

/// The first value `v`'s audit has of the link's `name`.
fn recorded<'a>(v: &'a serde_json::Value, name: &str) -> &'a str {
    let all = v["audit"]["linkerOptions"].as_array().unwrap();
    let one = all.iter().find(|o| o["name"] == name);
    one.unwrap_or_else(|| panic!("no {name}: {v}"))["value"]
        .as_str()
        .unwrap()
}

/// The state of check `name`.
fn state(v: &serde_json::Value, name: &str) -> String {
    v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("no check {name}: {v}"))["state"]
        .as_str()
        .unwrap()
        .to_string()
}

#[test]
fn elf_on_and_off() {
    let h = checks("testdata/elf/hardened-x86_64-linux-gnu");
    for name in [
        "PIE",
        "RELRO",
        "NX stack",
        "Stack canaries",
        "CET IBT",
        "CET shadow stack",
        "No text relocations",
    ] {
        assert_eq!(state(&h, name), "on", "{name}");
    }
    let a = checks("testdata/elf/hardened-aarch64-linux-gnu");
    for name in ["PIE", "RELRO", "BTI", "PAC"] {
        assert_eq!(state(&a, name), "on", "{name}");
    }
    // (Its canary routine is its own; who calls it isn't recorded.)
    assert_eq!(state(&a, "Stack canaries"), "not-known");
    let p = checks("testdata/elf/program-x86_64-linux-gnu");
    for name in ["PIE", "Stack canaries", "CET IBT", "CET shadow stack"] {
        assert_eq!(state(&p, name), "off", "{name}");
    }
    // Static: RELRO with nothing bound at run time.
    assert_eq!(state(&p, "RELRO"), "on");
    // A shared library is position-independent, whatever its flags.
    assert_eq!(
        state(&checks("testdata/elf/program.so"), "PIE"),
        "not-applicable"
    );
    // Lazily bound: partial RELRO; not if there is nothing to bind lazily.
    assert_eq!(
        state(&checks("testdata/elf/program.so"), "RELRO"),
        "partial"
    );
    assert_eq!(state(&checks("testdata/elf/relr.so"), "RELRO"), "on");
}

#[test]
fn pe_and_macho() {
    let pe = checks("testdata/xref/xref-x64.exe");
    for name in [
        "ASLR",
        "High-entropy ASLR",
        "DEP (NX)",
        "Stack cookies (/GS)",
        "No W+X sections",
    ] {
        assert_eq!(state(&pe, name), "on", "{name}");
    }
    for name in [
        "Control Flow Guard",
        "CET shadow stack",
        "EH continuation",
        "Authenticode",
    ] {
        assert_eq!(state(&pe, name), "off", "{name}");
    }
    assert_eq!(state(&pe, "SafeSEH"), "not-applicable");
    let m = checks("testdata/macho/program-arm64");
    assert_eq!(state(&m, "PIE"), "on");
    assert_eq!(state(&m, "Code signature"), "partial");
    assert_eq!(state(&m, "Pointer authentication"), "off");
}

#[test]
fn audit_names_the_objects_built_differently() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security", "-audit", "-json"])
        .arg(root().join("testdata/xref/xref-x64.exe"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v = first(&out.stdout);
    let options = v["audit"]["compilerOptions"].as_array().unwrap();
    let option = |name: &str| {
        options
            .iter()
            .find(|o| o["option"] == name)
            .unwrap_or_else(|| panic!("{name}: {v}"))
    };
    // The fixture's own objects were built without /guard:cf, the CRT's
    // with it.
    let cf = option("/guard:cf");
    assert_eq!(cf["severity"], "weakens");
    let off = cf["values"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["value"] == "off")
        .unwrap();
    let objs: Vec<&str> = off["objects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|o| o.as_str().unwrap())
        .collect();
    assert!(objs.iter().any(|o| o.ends_with("main.obj")), "{objs:?}");
    // Every compiled object has /GS and the same runtime library.
    for (name, value) in [("/GS", "on"), ("runtime library", "/MD")] {
        let o = option(name);
        let values = o["values"].as_array().unwrap();
        assert_eq!(values.len(), 1, "{name}: {o}");
        assert_eq!(values[0]["value"], value);
    }
    // Each object: its command line, tool, directory, source, and library
    // (none for the linker's own inputs); and the linker's command line.
    let builds = v["audit"]["builds"].as_array().unwrap();
    let main = builds
        .iter()
        .find(|b| b["object"].as_str().unwrap().ends_with("main.obj"))
        .unwrap();
    assert_eq!(main["library"], serde_json::Value::Null);
    assert!(main["tool"].as_str().unwrap().ends_with("cl.exe"), "{main}");
    assert!(main["source"].as_str().unwrap().ends_with(".cpp"), "{main}");
    assert!(main["command"].as_str().unwrap().contains("-c"), "{main}");
    assert!(!main["directory"].as_str().unwrap().is_empty(), "{main}");
    assert!(builds.iter().any(|b| {
        b["library"]
            .as_str()
            .is_some_and(|l| l.to_ascii_lowercase().ends_with(".lib"))
    }));
    let linker = &v["audit"]["linkerOptions"];
    assert!(recorded(&v, "exe").ends_with("link.exe"), "{linker}");
    assert!(recorded(&v, "cmd").contains("/OUT:"), "{linker}");
    // Text: the same, readable.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security", "-audit"])
        .arg(root().join("testdata/xref/xref-x64.exe"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("/guard:cf (weakens):") && text.contains("main.obj"),
        "{text}"
    );
}

#[test]
fn not_an_image() {
    // (A PDB: debug information, no image.)
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security"])
        .arg(root().join("testdata/types/types.pdb"))
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn audit_of_a_debug_map_names_archives_members() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security", "-audit", "-json"])
        .arg(root().join("testdata/macho/oso/oso-arm64"))
        .output()
        .unwrap();
    let v = first(&out.stdout);
    let builds = v["audit"]["builds"].as_array().unwrap();
    let member = builds
        .iter()
        .find(|b| b["object"] == "second-arm64.o")
        .unwrap_or_else(|| panic!("{v}"));
    assert!(
        member["library"]
            .as_str()
            .unwrap()
            .ends_with("libsecond-arm64.a"),
        "{member}"
    );
    assert!(member["source"].as_str().unwrap().ends_with("second.c"));
    let program = builds
        .iter()
        .find(|b| b["object"].as_str().unwrap().ends_with("program-arm64.o"))
        .unwrap();
    assert_eq!(program["library"], serde_json::Value::Null);
    assert_eq!(program["source"], "program.c");
}

/// A WebAssembly module's: what a native image's mitigations guard is its
/// runtime's (not applicable); its stack canaries (its stack is in its
/// memory), its exported memory, and the features it was built for.
#[test]
fn wasm() {
    let v = checks("testdata/wasm/startup.wasm");
    assert_eq!(v["format"], "wasm");
    assert_eq!(state(&v, "Isolated code"), "not-applicable");
    assert_eq!(state(&v, "Stack canaries"), "off");
    let features = v["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == "Features")
        .unwrap();
    assert!(
        features["detail"]
            .as_str()
            .unwrap()
            .contains("+bulk-memory"),
        "{features}"
    );
}

/// What an image doesn't show is not known, with why, in each format; what
/// one built with it or without does show isn't.
#[test]
fn not_known_is_not_off() {
    let of = |file: &str, name: &str| state(&checks(file), name);
    let canaries = "Stack canaries";
    let cookies = "Stack cookies (/GS)";
    for (file, name, expected) in [
        ("testdata/elf/program-stripped", canaries, "not-known"),
        ("testdata/hardening/guarded-static", canaries, "on"),
        ("testdata/hardening/plain.so", canaries, "off"),
        (
            "testdata/macho/libsecond-arm64.dylib",
            canaries,
            "not-known",
        ),
        ("testdata/hardening/guarded.dylib", canaries, "on"),
        ("testdata/hardening/plain.dylib", canaries, "off"),
        ("testdata/hardening/unnamed.wasm", canaries, "not-known"),
        ("testdata/hardening/guarded.wasm", canaries, "on"),
        ("testdata/hardening/plain.wasm", canaries, "off"),
        ("testdata/four-formats/shop.exe", cookies, "not-known"),
        ("testdata/hardening/guarded.dll", cookies, "on"),
        ("testdata/mingw/program.exe", cookies, "off"),
    ] {
        assert_eq!(of(file, name), expected, "{file}");
    }
    // As text: its word, and why.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("security")
        .arg(root().join("testdata/elf/program-stripped"))
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().find(|l| l.contains(canaries)).unwrap();
    assert!(
        line.contains("  unknown  ") && line.contains("imports nothing"),
        "{line}"
    );
}

fn audit(file: &str) -> serde_json::Value {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["security", "-audit", "-json"])
        .arg(root().join(file))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    first(&out.stdout)
}

/// Split DWARF's units are audited as the same program's are without it
/// (each split unit's name and language, over its skeleton's).
#[test]
fn audit_of_split_dwarf() {
    let builds = |file: &str| -> Vec<(String, String)> {
        let v = audit(file);
        v["audit"]["builds"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: {v}"))
            .iter()
            .map(|b| {
                (
                    b["object"].as_str().unwrap().to_string(),
                    b["language"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    };
    let split = builds("testdata/elf/split-dwarf5");
    assert_eq!(split, builds("testdata/elf/split-dwarf5-plain"));
    assert_eq!(
        split,
        [
            ("program.c".to_string(), "C11 or later".to_string()),
            ("second.c".to_string(), "C11 or later".to_string())
        ]
    );
}

/// Every format's record of the tools that linked it: an ELF image's
/// `.comment`, a Mach-O image's `LC_BUILD_VERSION`, a WebAssembly module's
/// `producers` (with its debug information found or not).
#[test]
fn audit_names_the_linker_of_every_format() {
    let v = audit("testdata/linkmap/program-elf-g");
    let comment = recorded(&v, "comment");
    assert!(comment.starts_with("Linker: LLD "), "{v}");
    // (No dSYM: the record still.)
    let v = audit("testdata/linkmap/program-macho");
    assert!(v["auditError"].is_string(), "{v}");
    assert_eq!(recorded(&v, "platform"), "macos 13.0 (SDK 13.0)");
    assert!(!recorded(&v, "lld").is_empty(), "{v}");
    let v = audit("testdata/wasm/sample-dwarf.wasm");
    assert_eq!(recorded(&v, "language"), "Rust", "{v}");
    assert!(recorded(&v, "processed-by").starts_with("rustc "), "{v}");
    // A PE image's linker version, with its PDB's record.
    let v = audit("testdata/xref/xref-x64.exe");
    assert!(!recorded(&v, "linker version").is_empty(), "{v}");
    assert!(!recorded(&v, "exe").is_empty(), "{v}");
}

/// Several images are answered as an array, however many of them can be
/// read: what one that can't is, is said, and the status is a failure's.
#[test]
fn several_images_are_an_array() {
    let of = |files: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["security", "--json"])
            .args(files.iter().map(|f| root().join(f)))
            .output()
            .unwrap();
        (out.status.code(), out.stdout, out.stderr)
    };
    let (code, stdout, stderr) = of(&["testdata/xref/xref-x64.exe", "testdata/nonesuch"]);
    assert_eq!(code, Some(3));
    assert!(String::from_utf8_lossy(&stderr).contains("nonesuch"));
    let v: serde_json::Value = serde_json::from_slice(&stdout).unwrap();
    assert_eq!(v["files"].as_array().map(Vec::len), Some(2), "{v}");
    assert_eq!(v["files"][0]["format"], "pe", "{v}");
    let failed = &v["files"][1];
    assert!(
        failed["path"].as_str().unwrap().contains("nonesuch") && failed["error"].is_string(),
        "{v}"
    );
    // One, which can't be read: only why.
    let (code, stdout, stderr) = of(&["testdata/nonesuch"]);
    assert_eq!((code, stdout.is_empty()), (Some(3), true));
    assert!(!stderr.is_empty());
}

/// An image that nothing has to relocate is moved all the same: only one
/// whose relocations were stripped isn't (seen on Windows 11).
#[test]
fn an_image_without_relocations_is_moved() {
    let v = checks("testdata/deps/search/pe/who.dll");
    assert_eq!(state(&v, "ASLR"), "on");
    let v = checks("testdata/deps/process/pe/plain.dll");
    assert_eq!(state(&v, "ASLR"), "off");
}

/// Without a PT_GNU_STACK, the stack is as the machine has it, and as glibc
/// takes a library to want it (seen on Linux).
#[test]
fn no_gnu_stack() {
    let library = "testdata/deps/process/elf/lib/libold.so";
    assert_eq!(state(&checks(library), "NX stack"), "off");
    // (The same image, as one for ARM64: its default isn't known here.)
    let mut data = std::fs::read(root().join(library)).unwrap();
    data[18..20].copy_from_slice(&183u16.to_le_bytes());
    let path = std::env::temp_dir().join(format!("hexcavator-nx-{}.so", std::process::id()));
    std::fs::write(&path, data).unwrap();
    let v = checks(path.to_str().unwrap());
    std::fs::remove_file(&path).ok();
    assert_eq!(state(&v, "NX stack"), "info");
}
