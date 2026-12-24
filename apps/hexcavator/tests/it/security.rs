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
    serde_json::from_slice(&out.stdout).unwrap()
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
    for name in ["PIE", "RELRO", "BTI", "PAC", "Stack canaries"] {
        assert_eq!(state(&a, name), "on", "{name}");
    }
    let p = checks("testdata/elf/program-x86_64-linux-gnu");
    for name in ["PIE", "Stack canaries", "CET IBT", "CET shadow stack"] {
        assert_eq!(state(&p, name), "off", "{name}");
    }
    // Static: RELRO with nothing bound at run time.
    assert_eq!(state(&p, "RELRO"), "on");
    // A shared library is position-independent, whatever its flags.
    assert_eq!(state(&checks("testdata/elf/program.so"), "PIE"), "n/a");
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
    assert_eq!(state(&pe, "SafeSEH"), "n/a");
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
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let options = v["audit"]["options"].as_array().unwrap();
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
    assert_eq!(main["library"], "");
    assert!(main["tool"].as_str().unwrap().ends_with("cl.exe"), "{main}");
    assert!(main["source"].as_str().unwrap().ends_with(".cpp"), "{main}");
    assert!(main["command"].as_str().unwrap().contains("-c"), "{main}");
    assert!(!main["cwd"].as_str().unwrap().is_empty(), "{main}");
    assert!(builds.iter().any(|b| {
        b["library"]
            .as_str()
            .unwrap()
            .to_ascii_lowercase()
            .ends_with(".lib")
    }));
    let linker = &v["audit"]["linker"];
    assert!(
        linker["exe"].as_str().unwrap().ends_with("link.exe"),
        "{linker}"
    );
    assert!(
        linker["cmd"].as_str().unwrap().contains("/OUT:"),
        "{linker}"
    );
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
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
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
    assert_eq!(program["library"], "");
    assert_eq!(program["source"], "program.c");
}

/// A WebAssembly module's: what a native image's mitigations guard is its
/// runtime's (not applicable); its stack canaries (its stack is in its
/// memory), its exported memory, and the features it was built for.
#[test]
fn wasm() {
    let v = checks("testdata/wasm/startup.wasm");
    assert_eq!(v["format"], "wasm");
    assert_eq!(state(&v, "Isolated code"), "n/a");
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
    serde_json::from_slice(&out.stdout).unwrap()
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
            ("program.c".to_string(), "C11".to_string()),
            ("second.c".to_string(), "C11".to_string())
        ]
    );
}

/// Every format's record of the tools that linked it: an ELF image's
/// `.comment`, a Mach-O image's `LC_BUILD_VERSION`, a WebAssembly module's
/// `producers` (with its debug information found or not).
#[test]
fn audit_names_the_linker_of_every_format() {
    let v = audit("testdata/linkmap/program-elf-g");
    let comment = v["audit"]["linker"]["comment"].as_str().unwrap();
    assert!(comment.starts_with("Linker: LLD "), "{v}");
    // (No dSYM: the record still.)
    let v = audit("testdata/linkmap/program-macho");
    assert!(v["auditError"].is_string(), "{v}");
    assert_eq!(v["audit"]["linker"]["platform"], "macos 13.0 (SDK 13.0)");
    assert!(v["audit"]["linker"]["lld"].is_string(), "{v}");
    let v = audit("testdata/wasm/sample-dwarf.wasm");
    assert_eq!(v["audit"]["linker"]["language"], "Rust", "{v}");
    assert!(
        v["audit"]["linker"]["processed-by"]
            .as_str()
            .unwrap()
            .starts_with("rustc "),
        "{v}"
    );
    // A PE image's linker version, with its PDB's record.
    let v = audit("testdata/xref/xref-x64.exe");
    assert!(v["audit"]["linker"]["linker version"].is_string(), "{v}");
    assert!(v["audit"]["linker"]["exe"].is_string(), "{v}");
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
    assert_eq!(v.as_array().map(Vec::len), Some(1), "{v}");
    assert_eq!(v[0]["format"], "pe", "{v}");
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
