//! What `hexcavator deps` says a process gets and needs, by the marks of
//! every module it starts with: over tools/deps/build.py's images
//! (testdata/deps/process), and the same images with a mark changed. What
//! each loader does with the marks was seen by running it (see
//! `turbonop_deps::process`); these tests keep the answers so.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::deps::{hexcavator, testdata};

const X64_LIBC: &str = "sysroot/lib/x86_64-linux-gnu/libc.so.6";

/// The graph of `image` (a path in `directory`), with the system root
/// `sysroot` there.
fn graph_in(directory: &Path, image: &str, sysroot: &str, more: &[&str]) -> Value {
    let (image, sysroot) = (directory.join(image), directory.join(sysroot));
    let mut args = vec!["--json", "--sysroot", sysroot.to_str().unwrap()];
    args.extend(more);
    args.push(image.to_str().unwrap());
    let (_, out, err) = hexcavator(&args);
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"))
}

fn elf(image: &str) -> Value {
    graph_in(&testdata("process/elf"), image, "sysroot", &[])
}

/// The protection or requirement `key`.
fn of<'g>(g: &'g Value, key: &str) -> &'g Value {
    let process = &g["process"];
    ["protections", "requirements"]
        .iter()
        .flat_map(|k| process[k].as_array().unwrap())
        .find(|p| p["key"] == key)
        .unwrap_or_else(|| panic!("no {key} in {process}"))
}

fn verdict(g: &Value, key: &str) -> String {
    of(g, key)["verdict"].as_str().unwrap().to_string()
}

fn name(g: &Value, module: &Value) -> String {
    let m = usize::try_from(module.as_u64().unwrap()).unwrap();
    g["modules"][m]["name"].as_str().unwrap().to_string()
}

/// The modules an answer names (`without`, or `by`), each with whether it
/// alone prevents it.
fn modules(g: &Value, key: &str, list: &str) -> Vec<(String, bool)> {
    of(g, key)[list]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (name(g, &r["module"]), r["prevents"].as_bool().unwrap()))
        .collect()
}

/// A copy of the fixture directory `from`, to change; removed at the end.
struct Copy(PathBuf);

impl Copy {
    fn of(from: &str, tag: &str) -> Self {
        fn copy(from: &Path, to: &Path) {
            std::fs::create_dir_all(to).unwrap();
            for e in std::fs::read_dir(from).unwrap().flatten() {
                let to = to.join(e.file_name());
                if e.path().is_dir() {
                    copy(&e.path(), &to);
                } else {
                    std::fs::copy(e.path(), &to).unwrap();
                }
            }
        }
        let to = std::env::temp_dir().join(format!(
            "hexcavator-deps-process-{tag}-{}",
            std::process::id()
        ));
        copy(&testdata(from), &to);
        Copy(to)
    }

    /// Changes the file `name`'s bytes.
    fn change(&self, name: &str, change: impl FnOnce(&mut Vec<u8>)) {
        let path = self.0.join(name);
        let mut data = std::fs::read(&path).unwrap();
        change(&mut data);
        std::fs::write(&path, data).unwrap();
    }

    fn elf(&self, image: &str) -> Value {
        graph_in(&self.0, image, "sysroot", &[])
    }
}

impl Drop for Copy {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

/// Changes a 64-bit little-endian ELF image's `PT_GNU_STACK`: its flags, or
/// (`None`) the header, to one no loader knows.
fn stack(data: &mut [u8], flags: Option<u32>) {
    let word = |d: &[u8], at: usize| u32::from_le_bytes(d[at..at + 4].try_into().unwrap());
    let table = usize::try_from(word(data, 0x20)).unwrap();
    let count = usize::from(u16::from_le_bytes([data[0x38], data[0x39]]));
    let at = (0..count)
        .map(|i| table + i * 56)
        .find(|&at| word(data, at) == 0x6474_E551)
        .expect("PT_GNU_STACK");
    match flags {
        Some(f) => data[at + 4..at + 8].copy_from_slice(&f.to_le_bytes()),
        None => data[at..at + 4].copy_from_slice(&0x6FFF_FF00u32.to_le_bytes()),
    }
}

/// Every module marked, and none asking for an executable stack.
#[test]
fn elf_all_marked() {
    let g = elf("clean");
    assert_eq!(g["outcome"], "loads", "{}", g["problems"]);
    assert_eq!(verdict(&g, "no-execute-stack"), "yes");
    // (The stand-in libc and loader have no marks; the loader's don't
    // count.)
    assert_eq!(verdict(&g, "shadow-stacks"), "no");
    assert_eq!(
        modules(&g, "shadow-stacks", "without"),
        [("libc.so.6".to_string(), true)]
    );
    assert_eq!(verdict(&g, "address-randomization"), "yes");
    assert_eq!(of(&g, "c-library")["needs"], "GLIBC_2.34");
    assert!(
        g["process"]["requirements"]
            .as_array()
            .unwrap()
            .iter()
            .all(|r| r["key"] != "instruction-set")
    );
}

/// One old library, two loaders away: an executable stack for all, no
/// shadow stacks, a processor of level 3.
#[test]
fn elf_one_unmarked() {
    let g = elf("mixed");
    assert_eq!(verdict(&g, "no-execute-stack"), "no");
    assert_eq!(
        modules(&g, "no-execute-stack", "without"),
        [("libold.so".to_string(), true)]
    );
    let way: Vec<String> = of(&g, "no-execute-stack")["without"][0]["way"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| name(&g, m))
        .collect();
    assert_eq!(way, ["mixed", "libmiddle.so", "libold.so"]);
    assert_eq!(verdict(&g, "shadow-stacks"), "no");
    // Linux gives branch tracking to no program.
    assert_eq!(verdict(&g, "branch-tracking"), "no");
    assert_eq!(of(&g, "instruction-set")["needs"], "x86-64-v3");
    assert_eq!(
        modules(&g, "instruction-set", "by"),
        [("libold.so".to_string(), false)]
    );
    assert_eq!(of(&g, "static-tls")["needs"], "100 bytes");
    // Loaded later: this glibc (2.41) refuses such a library.
    let later = of(&g, "no-execute-stack")["later"].as_str().unwrap();
    assert!(later.starts_with("glibc (2.41 on) refuses"), "{later}");
}

/// musl looks at no library's marks.
#[test]
fn elf_musl() {
    let g = elf("musl");
    assert_eq!(verdict(&g, "no-execute-stack"), "yes");
    assert_eq!(verdict(&g, "shadow-stacks"), "no");
    assert!(
        of(&g, "instruction-set")["why"]
            .as_str()
            .unwrap()
            .starts_with("musl doesn't check it")
    );
}

/// The library itself: what it does to a program that loads it.
#[test]
fn elf_library() {
    let g = elf("lib/libgood.so");
    assert_eq!(g["process"]["program"], false);
    assert_eq!(verdict(&g, "no-execute-stack"), "allowed");
    let g = elf("lib/libold.so");
    assert_eq!(verdict(&g, "address-randomization"), "allowed");
}

/// The program's own `PT_GNU_STACK`, and a library's flag, changed.
#[test]
fn elf_stacks() {
    let copy = Copy::of("process/elf", "stacks");
    copy.change("lib/libgood.so", |d| stack(d, Some(7)));
    let g = copy.elf("clean");
    assert_eq!(verdict(&g, "no-execute-stack"), "no");
    assert_eq!(
        modules(&g, "no-execute-stack", "without"),
        [("libgood.so".to_string(), true)]
    );
    // An x86-64 program without one: not executable, whatever its
    // libraries ask for.
    copy.change("clean", |d| stack(d, None));
    let g = copy.elf("clean");
    assert_eq!(verdict(&g, "no-execute-stack"), "yes");
    // One that asks for it.
    copy.change("mixed", |d| stack(d, Some(7)));
    let g = copy.elf("mixed");
    let without = modules(&g, "no-execute-stack", "without");
    assert_eq!(without[0], ("mixed".to_string(), true));
    assert_eq!(verdict(&g, "no-execute-stack"), "no");
    // A library missing: what it would ask for isn't known, and the
    // program doesn't load.
    std::fs::remove_file(copy.0.join("lib/libgood.so")).unwrap();
    std::fs::copy(testdata("process/elf/clean"), copy.0.join("clean")).unwrap();
    let g = copy.elf("clean");
    assert_eq!(g["outcome"], "fails");
    assert_eq!(verdict(&g, "no-execute-stack"), "unknown");
}

/// With every module marked, shadow stacks are there for the asking; not
/// with a glibc before them.
#[test]
fn elf_shadow_stacks_when_asked() {
    let copy = Copy::of("process/elf", "shadow");
    // A libc with the marks: the marked library, by another name, has no
    // versions, which glibc only warns of.
    std::fs::copy(
        testdata("process/elf/lib/libgood.so"),
        copy.0.join(X64_LIBC),
    )
    .unwrap();
    let g = copy.elf("clean");
    let p = of(&g, "shadow-stacks");
    assert_eq!(p["verdict"], "when-asked", "{p}");
    assert!(p["without"].as_array().unwrap().is_empty());
    let copy = Copy::of("process/elf", "older");
    copy.change(X64_LIBC, |d| {
        let at = d
            .windows(10)
            .position(|w| w == b"GLIBC_2.41")
            .expect("its newest version");
        d[at..at + 10].copy_from_slice(b"GLIBC_2.36");
    });
    let g = copy.elf("clean");
    let p = of(&g, "shadow-stacks");
    assert_eq!(p["verdict"], "no");
    assert!(p["why"].as_str().unwrap().contains("2.39"), "{p}");
}

/// Without the system's files: what they'd say isn't known, and they
/// aren't called missing.
#[test]
fn elf_no_system() {
    if cfg!(target_os = "linux") {
        return;
    }
    let image = testdata("process/elf/clean");
    let (code, out, _) = hexcavator(&["--json", image.to_str().unwrap()]);
    let g: Value = serde_json::from_str(&out).unwrap();
    assert_eq!((code, g["outcome"].as_str()), (0, Some("unknown")));
    assert_eq!(verdict(&g, "no-execute-stack"), "unknown");
    assert_eq!(verdict(&g, "shadow-stacks"), "unknown");
}

#[test]
fn elf_arm64() {
    let g = elf("arm64/main");
    assert_eq!(verdict(&g, "guarded-control-stacks"), "no");
    assert_eq!(
        modules(&g, "guarded-control-stacks", "without"),
        [("libplain.so".to_string(), true)]
    );
    assert_eq!(verdict(&g, "branch-targets"), "in-part");
    assert_eq!(
        modules(&g, "branch-targets", "without"),
        [("libplain.so".to_string(), false)]
    );
    assert_eq!(verdict(&g, "signed-returns"), "in-part");
    assert_eq!(verdict(&g, "no-execute-stack"), "yes");
}

/// Windows: the program's marks decide, and an unmarked DLL is without them
/// for itself.
#[test]
fn pe() {
    let directory = testdata("process/pe");
    let g = graph_in(&directory, "main.exe", "../../pe/windows", &[]);
    assert_eq!(g["outcome"], "loads", "{}", g["problems"]);
    for key in [
        "shadow-stacks",
        "control-flow-guard",
        "address-randomization",
    ] {
        assert_eq!(verdict(&g, key), "in-part", "{key}");
        assert_eq!(
            modules(&g, key, "without"),
            [("plain.dll".to_string(), false)],
            "{key}"
        );
    }
    assert_eq!(verdict(&g, "no-execute-data"), "yes");
    let g = graph_in(&directory, "unmarked.exe", "../../pe/windows", &[]);
    for key in ["shadow-stacks", "control-flow-guard"] {
        assert_eq!(verdict(&g, key), "no", "{key}");
        assert_eq!(
            modules(&g, key, "without"),
            [("unmarked.exe".to_string(), true)],
            "{key}"
        );
    }
    let why = of(&g, "address-randomization")["why"].as_str().unwrap();
    assert!(why.contains("not marked /HIGHENTROPYVA"), "{why}");
    // A DLL by itself: its program decides.
    let g = graph_in(&directory, "marked.dll", "../../pe/windows", &[]);
    assert_eq!(verdict(&g, "shadow-stacks"), "allowed");
}

/// macOS: library validation refuses what another team signed, what is
/// signed ad hoc, and what isn't signed.
#[test]
fn macho() {
    let directory = testdata("process/macho");
    let g = graph_in(&directory, "main", "../../macho/sysroot", &[]);
    let p = of(&g, "library-validation");
    assert_eq!(p["verdict"], "yes", "{p}");
    assert_eq!(
        modules(&g, "library-validation", "without")
            .into_iter()
            .map(|(n, _)| n)
            .collect::<Vec<_>>(),
        ["libother.dylib", "libadhoc.dylib", "libunsigned.dylib"]
    );
    assert_eq!(g["outcome"], "fails");
    assert_eq!(
        g["problems"].as_array().unwrap().len(),
        3,
        "{}",
        g["problems"]
    );
    assert_eq!(of(&g, "system-version")["needs"], "macOS 14.0");
    // The same program, with the entitlement that turns it off.
    let g = graph_in(&directory, "open", "../../macho/sysroot", &[]);
    assert_eq!(verdict(&g, "library-validation"), "no");
    assert_eq!(g["outcome"], "loads", "{}", g["problems"]);
}

/// The text: the conclusion first, and with --protections who is without
/// each, and what loads them.
#[test]
fn text() {
    let root = testdata("process/elf/sysroot");
    let image = testdata("process/elf/mixed");
    let args = ["--sysroot", root.to_str().unwrap(), image.to_str().unwrap()];
    let (code, out, _) = hexcavator(&args);
    assert_eq!(code, 0, "{out}");
    assert!(
        out.starts_with(
            "The program loads: everything it starts with was found.\nIts process:\n  \
             Stack not executable: no; "
        ),
        "{out}"
    );
    let (_, out, _) = hexcavator(&[&["--protections"][..], &args].concat());
    assert!(
        out.contains(
            "      libold.so: has no PT_GNU_STACK, which the loader takes for asking for an \
             executable stack  (loaded by mixed > libmiddle.so)\n"
        ),
        "{out}"
    );
    assert!(
        out.contains("      A library loaded later: glibc (2.41 on)"),
        "{out}"
    );
}

/// Shadow stacks are an x64 processor's: no ARM64 program has them, nor an
/// x64 one on ARM64 Windows, where it is emulated.
#[test]
fn pe_shadow_stacks_by_processor() {
    let g = graph_in(&testdata("run/windows-arm64"), "run.exe", ".", &[]);
    assert_eq!(verdict(&g, "shadow-stacks"), "no");
    let why = of(&g, "shadow-stacks")["why"].as_str().unwrap();
    assert!(why.contains("x64 processors'"), "{why}");

    let windows = Copy::of("pe/windows", "arm64-system");
    // (Its `ntdll.dll` says which the system's processor is.)
    std::fs::copy(
        testdata("run/windows-arm64").join("plugin.dll"),
        windows.0.join("System32/ntdll.dll"),
    )
    .unwrap();
    let system = windows.0.to_str().unwrap();
    let g = graph_in(&testdata("process/pe"), "main.exe", system, &[]);
    assert_eq!(verdict(&g, "shadow-stacks"), "no");
    let why = of(&g, "shadow-stacks")["why"].as_str().unwrap();
    assert!(why.contains("runs x64 programs without them"), "{why}");
}
