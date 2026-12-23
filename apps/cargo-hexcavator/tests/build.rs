//! `cargo hexcavator` end to end: a small package built, and asked about.

use std::path::Path;
use std::process::Command;

use turbonop_global_alloc as _;

#[test]
fn builds_and_answers() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("cargo-hexcavator");
    std::fs::create_dir_all(dir.join("src")).unwrap();
    // (A workspace of its own: it is in this one's target directory.)
    std::fs::write(
        dir.join("Cargo.toml"),
        "[package]\nname = \"sample\"\nversion = \"0.1.0\"\nedition = \"2024\"\n\n[workspace]\n",
    )
    .unwrap();
    std::fs::write(
        dir.join("src/main.rs"),
        "#[inline(never)]\nfn asked_about(x: usize) -> usize { std::hint::black_box(x) + 1 }\n\
         fn main() { std::process::exit(i32::try_from(asked_about(1)).unwrap_or(0)) }\n",
    )
    .unwrap();
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_cargo-hexcavator"))
            .arg("hexcavator")
            .args(args)
            .current_dir(&dir)
            .env("CARGO", env!("CARGO"))
            // (Its own, whatever this test is built for.)
            .env("CARGO_TARGET_DIR", dir.join("target"))
            .env_remove("CARGO_BUILD_TARGET")
            .env_remove("RUSTFLAGS")
            .output()
            .unwrap();
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).into_owned(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    let (code, out, err) = run(&["symbols", "--offline", "name~'asked_about'"]);
    assert_eq!(code, Some(0), "{err}");
    assert!(out.contains("sample::asked_about"), "{out}\n{err}");
    // What cargo can't build is an error, as cargo says it.
    let (code, _, err) = run(&["size", "--offline", "--bin", "missing"]);
    assert_eq!(code, Some(3), "{err}");
    assert!(err.contains("cargo build failed"), "{err}");
    let (code, _, err) = run(&["sizes"]);
    assert_eq!(code, Some(2), "{err}");
}
