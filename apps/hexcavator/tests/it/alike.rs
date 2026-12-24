//! One program, built for every native instruction set and changed
//! (`tools/alike`): a comparison finds the change, and no other code whose
//! operands alone moved.

use std::process::Command;

#[test]
fn only_the_change_is_found() {
    let dir = format!("{}/../../testdata/alike", env!("CARGO_MANIFEST_DIR"));
    let mut builds: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().into_string().ok())
        .filter_map(|n| Some(n.strip_suffix("-v2.elf")?.to_string()))
        .collect();
    builds.sort();
    assert_eq!(builds.len(), 24);
    for build in builds {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["diff", "--functions", "--json"])
            .arg(format!("{dir}/{build}.elf"))
            .arg(format!("{dir}/{build}-v2.elf"))
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        // (Not the linker's own: its stubs, which reach the global offset
        // table from a register only their callers know, and the code they
        // fall back on, that nothing names.)
        let names = |list: &str, name: &str| -> Vec<String> {
            let all = v[list].as_array().unwrap().iter();
            all.map(|f| f[name].as_str().unwrap().to_string())
                .filter(|n| !n.contains("plt") && !n.starts_with("sub_"))
                .collect()
        };
        assert_eq!(names("added", "name"), ["inserted"], "{build}");
        assert!(names("removed", "name").is_empty(), "{build}");
        let changed = names("changed", "new");
        let expected: &[&str] = match build.as_str() {
            // (Really: what it calls is aligned or reached another way.)
            "loongarch64" | "loongarch64-fixed" | "ppc64le" | "ppc64le-p10" => &["_start"],
            // (Its jump table holds distances from the global offset table,
            // which moved.)
            "mips" | "mips64el" | "x86" => &["switches"],
            _ => &[],
        };
        assert_eq!(changed, expected, "{build}");
    }
}
