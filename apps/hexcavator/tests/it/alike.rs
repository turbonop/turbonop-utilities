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
            _ => &[],
        };
        assert_eq!(changed, expected, "{build}");
    }
}

/// A function that refers to something else is said to, and where, whatever
/// the instruction set: here `tail`, whose call of `tripled` is made one of
/// `leaf`.
#[test]
fn why_a_function_differs() {
    let dir = format!("{}/../../testdata/alike", env!("CARGO_MANIFEST_DIR"));
    let temporary = std::env::temp_dir().join(format!("hexc-why-{}", std::process::id()));
    std::fs::create_dir_all(&temporary).unwrap();
    let builds: [(&str, usize, [u8; 4]); 2] = [
        ("ppc-fixed", 0x38C, 0x4BFF_FEC5u32.to_be_bytes()),
        ("a32", 0x414, 0xEAFF_FFC0u32.to_le_bytes()),
    ];
    for (build, at, instruction) in &builds {
        let old = format!("{dir}/{build}.elf");
        let mut image = std::fs::read(&old).unwrap();
        image[*at..at + 4].copy_from_slice(instruction);
        let new = temporary.join(build);
        std::fs::write(&new, image).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["diff", "--only", "functions", &old])
            .arg(&new)
            .output()
            .unwrap();
        let out = String::from_utf8(out.stdout).unwrap();
        assert!(out.contains("refers to tripled | leaf"), "{build}: {out}");
    }
    std::fs::remove_dir_all(&temporary).unwrap();
}
