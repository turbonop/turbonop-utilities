//! The promise: turbonop-link writes what link.exe writes, byte for byte.
//!
//! testdata/turbonop-link/like holds small programs' inputs for x64, x86,
//! and ARM64 (built from tools/turbonop-link/like), the links made of them
//! (`links.txt`), and what link.exe 14.52 wrote in each. The test runs every
//! link and compares the files. On a CI runner with a link.exe,
//! `tools/turbonop-link/like/links.py check` runs both linkers.

use std::path::{Path, PathBuf};
use std::process::Command;

/// What `{program}` is in `links.txt`.
const PROGRAM: &str =
    "main.obj more.obj support.obj library.lib host.lib /ENTRY:entry /SUBSYSTEM:CONSOLE";

/// One link of `links.txt`: the image, its machines, and the words.
struct Link {
    image: String,
    machines: Vec<String>,
    words: Vec<String>,
}

fn links(data: &Path) -> Vec<Link> {
    let words = |s: &str| s.split_whitespace().map(str::to_owned).collect();
    let text = std::fs::read_to_string(data.join("links.txt")).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|line| {
            let parts: Vec<&str> = line.split('|').map(str::trim).collect();
            let [image, machines, options] = parts[..] else {
                panic!("links.txt: {line}: not <image> | <machines> | <words>");
            };
            Link {
                image: image.to_owned(),
                machines: words(if machines == "all" {
                    "x64 x86 arm64"
                } else {
                    machines
                }),
                words: words(&options.replace("{program}", PROGRAM)),
            }
        })
        .collect()
}

/// The names of `dir`'s files.
fn files(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// `/MACHINE:X64`, if nothing in `link` says a machine: link.exe's is its
/// own then, as turbonop-link's is, and an x64 one wrote these images.
fn machine(link: &Link) -> Option<&'static str> {
    let says = |word: &String| word.ends_with(".obj") || word.starts_with("/MACHINE");
    (!link.words.iter().any(says)).then_some("/MACHINE:X64")
}

/// Runs `link` in `dir`, whose files are its inputs: what it wrote that
/// the test keeps (no PDBs or export objects), taken away again.
fn run(link: &Link, dir: &Path) -> Vec<(String, Vec<u8>)> {
    let before = files(dir);
    let out = Command::new(env!("CARGO_BIN_EXE_turbonop-link"))
        .current_dir(dir)
        .env_remove("LINK")
        .env_remove("_LINK_")
        .env_remove("LINK_REPRO")
        .args(["/NOLOGO", "/Brepro", "/NODEFAULTLIB"])
        .arg(format!("/OUT:{}", link.image))
        .args(&link.words)
        .args(machine(link))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}: {}",
        link.image,
        String::from_utf8_lossy(&out.stdout)
    );
    let mut written = Vec::new();
    for name in files(dir) {
        if before.contains(&name) {
            continue;
        }
        let data = std::fs::read(dir.join(&name)).unwrap();
        std::fs::remove_file(dir.join(&name)).unwrap();
        let extension = Path::new(&name).extension().and_then(|e| e.to_str());
        if !matches!(extension, Some("pdb" | "exp")) {
            written.push((name, data));
        }
    }
    written
}

/// Every link of `links.txt` for `machine` writes what link.exe wrote.
fn same_as_link_exe(machine: &str) {
    let data = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/turbonop-link/like");
    let top: PathBuf = std::env::temp_dir().join(format!(
        "turbonop-link-like-{machine}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&top);
    let dir = top.join(machine);
    std::fs::create_dir_all(&dir).unwrap();
    let copy = |from: &Path, to: &Path| {
        for name in files(from) {
            if from.join(&name).is_file() {
                std::fs::copy(from.join(&name), to.join(&name)).unwrap();
            }
        }
    };
    // (The inputs, apart from what link.exe made of them.)
    copy(&data.join(machine).join("in"), &dir);
    copy(&data, &top);
    let mut expected = files(&data.join(machine));
    expected.retain(|n| n != "in");
    let mut written = Vec::new();
    let mut wrong = Vec::new();
    for link in links(&data) {
        if !link.machines.iter().any(|m| m == machine) {
            continue;
        }
        for (name, ours) in run(&link, &dir) {
            let file = data.join(machine).join(&name);
            match std::fs::read(&file) {
                Ok(theirs) if theirs == ours => {}
                Ok(theirs) => {
                    let first = ours.iter().zip(&theirs).position(|(a, b)| a != b);
                    wrong.push(format!(
                        "{name}: {} bytes, link.exe's {}; the first difference is at {:#x}",
                        ours.len(),
                        theirs.len(),
                        first.unwrap_or(ours.len().min(theirs.len()))
                    ));
                }
                Err(_) => wrong.push(format!("{name}: link.exe writes none")),
            }
            written.push(name);
        }
    }
    written.sort();
    wrong.extend(
        (expected.iter())
            .filter(|n| !written.contains(n))
            .map(|n| format!("{n}: link.exe writes it")),
    );
    assert!(wrong.is_empty(), "{machine}:\n{}", wrong.join("\n"));
    assert!(written.len() > 30, "{machine}: only {}", written.len());
    let _ = std::fs::remove_dir_all(&top);
}

#[test]
fn x64() {
    same_as_link_exe("x64");
}

#[test]
fn x86() {
    same_as_link_exe("x86");
}

#[test]
fn arm64() {
    same_as_link_exe("arm64");
}
