//! What Visual C++ calls what it compiles, as every command says it: a class
//! as its functions are named, and a folded function with its own source.

use std::path::Path;
use std::process::Command;

/// Each of an image's symbols: its name, whether it is folded into another,
/// and its source file.
fn symbols(image: &str) -> Vec<(String, bool, String)> {
    let image = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(image);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["symbols", "--json", "-n", "0"])
        .arg(image)
        .output()
        .unwrap();
    assert!(out.status.success());
    let found: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
    let rows = found["rows"].as_array().expect("rows").iter();
    rows.map(|r| (text(&r["name"]), r["folded"] == true, text(&r["source"])))
        .collect()
}

/// A class of an unnamed namespace, and one local to a function, are named
/// in one way, and once.
#[test]
fn classes_as_their_functions_are_named() {
    let mut unnamed = 0;
    let mut local = 0;
    for image in [
        "vtables/vtables-x64.exe",
        "init/init.exe",
        "sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppWinRT.exe",
        "sizebench/bin/SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll",
        "sizebench/bin/PEParser.Tests.DllCxxFrameHandler4.dll",
    ] {
        for (name, ..) in symbols(image) {
            assert!(!name.contains("anonymous-namespace"), "{image}: {name}");
            assert!(!name.contains("::__l"), "{image}: {name}");
            let function = name.split('(').next().unwrap_or_default();
            let twice = function.matches("`anonymous namespace'::").count() > 1;
            assert!(!twice, "{image}: {name}");
            if let Some((_, at)) = function.split_once("::<lambda_") {
                let own = at.split('>').next().unwrap_or_default();
                let again = format!("::<lambda_{own}>::<lambda_{own}>");
                assert!(!function.contains(&again), "{image}: {name}");
            }
            unnamed += usize::from(name.starts_with("`anonymous namespace'::"));
            local += usize::from(name.starts_with('`') && name.contains("'::`2'::"));
        }
    }
    assert!(unnamed > 0 && local > 0, "{unnamed} {local}");
}

/// The C runtime's stubs are alike, and folded: each is of its own file,
/// whosever code was kept; or, of two of one file, of none known.
#[test]
fn sources_of_folded_functions() {
    let mut folded = 0;
    for image in ["init/init.exe", "vtables/vtables-x64.exe"] {
        for (name, is_folded, source) in symbols(image) {
            // (Lines 18 to 20 and 23 to 25, of the same three bytes.)
            if name.starts_with("__scrt_stub_for_acrt_") {
                assert_eq!(source, "", "{image}: {name}");
                folded += usize::from(is_folded);
                continue;
            }
            let file = match name.split('(').next().unwrap_or_default() {
                "_get_startup_argv_mode" => "argv_mode.cpp",
                "_get_startup_file_mode" => "file_mode.cpp",
                "_get_startup_new_mode" => "new_mode.cpp",
                "__scrt_initialize_mta" => "utility_desktop.cpp",
                _ => continue,
            };
            assert!(source.ends_with(file), "{image}: {name}: {source}");
            folded += usize::from(is_folded);
        }
    }
    assert!(folded > 0);
}
