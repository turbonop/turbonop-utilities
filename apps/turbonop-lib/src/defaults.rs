//! The promise: with no options, turbonop-lib writes exactly what the tool it
//! stands in for writes (`lib.exe` and `llvm-lib` with `/Brepro`, GNU `ar`
//! and `ranlib` in deterministic mode, `llvm-ar`, `llvm-ranlib`, and
//! `llvm-libtool-darwin`), byte for byte. Compaction is opt-in, always
//! (`compact`; see `settings`).
//!
//! testdata/turbonop-lib/defaults holds objects built from our own sources
//! (tools/turbonop-lib/defaults: C++ with inline functions, templates,
//! vtables, an inline variable, and function-local statics, which folding
//! would change) for COFF, ELF, and Mach-O, and the archives the real
//! tools made of them, with the commands that made each (`archives.txt`).
//! Each test runs those commands through turbonop-lib's personality for the
//! tool, with no options, and compares the bytes. On a CI runner with the
//! real tools, `tools/turbonop-lib/defaults/archives.py check` runs them too.

use std::path::{Path, PathBuf};

fn data() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/turbonop-lib/defaults")
}

/// One archive of `archives.txt`: its path under testdata/turbonop-lib/defaults,
/// and the commands that made it (each a tool and its arguments).
struct Entry {
    archive: String,
    commands: Vec<Vec<String>>,
}

fn entries() -> Vec<Entry> {
    let text = std::fs::read_to_string(data().join("archives.txt")).unwrap();
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let parts: Vec<&str> = line.split('|').map(str::trim).collect();
        let [archive, live, commands] = parts[..] else {
            panic!("archives.txt: {line}: not <archive> | <live> | <commands>");
        };
        assert!(matches!(live, "live" | "golden"), "archives.txt: {line}");
        let name = archive.rsplit('/').next().unwrap();
        let commands = commands
            .split(';')
            .map(|c| {
                c.split_whitespace()
                    .map(|w| w.replace("{out}", name))
                    .collect()
            })
            .collect();
        out.push(Entry {
            archive: archive.to_string(),
            commands,
        });
    }
    out
}

/// `args` with turbonop-lib's options (`--name[=value]` words) put first,
/// as `tool`'s personality spells them: `/TURBONOP:name[=value]` for `lib`
/// and `llvm-lib`, `--name[=value]` for the others.
fn with_options(tool: &str, args: &[String], options: Option<&str>) -> Vec<String> {
    let lib = matches!(tool, "lib" | "llvm-lib");
    options
        .unwrap_or("")
        .split_whitespace()
        .map(|w| {
            let o = w.strip_prefix("--").unwrap_or(w);
            if lib {
                format!("/TURBONOP:{o}")
            } else {
                format!("--{o}")
            }
        })
        .chain(args.iter().cloned())
        .collect()
}

/// Runs `args` as turbonop-lib's personality for `tool` in `dir`: the exit
/// code, and what it printed.
fn run(tool: &str, args: &[String], dir: &Path) -> (i32, String) {
    match tool {
        "lib" | "llvm-lib" => {
            let flavor = if tool == "lib" {
                crate::msvc::Flavor::Lib
            } else {
                crate::msvc::Flavor::LlvmLib
            };
            let env = crate::msvc::Env {
                cwd: dir.to_path_buf(),
                ..Default::default()
            };
            let o = crate::msvc::run(flavor, args, &env);
            (o.exit, o.stdout + &o.stderr)
        }
        _ => {
            let env = crate::unix::Env {
                cwd: dir.to_path_buf(),
                ..Default::default()
            };
            let o = if tool == "llvm-libtool-darwin" {
                crate::unix::libtool::run(tool, args, &env)
            } else {
                let flavor = crate::unix::flavor(tool).expect("a tool archives.txt names");
                crate::unix::run(flavor, tool, args, &env)
            };
            (
                o.exit,
                String::from_utf8_lossy(&o.stdout).into_owned() + &o.stderr,
            )
        }
    }
}

/// Runs `e`'s commands with turbonop-lib in a fresh directory holding its
/// objects: the archive written.
fn make(e: &Entry, tag: &str, options: Option<&str>) -> Vec<u8> {
    let src = data().join(e.archive.rsplit_once('/').unwrap().0);
    let dir = std::env::temp_dir().join(format!(
        "turbonop-lib-defaults-{tag}-{}-{}",
        e.archive.replace(['/', '.'], "-"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for f in std::fs::read_dir(&src).unwrap() {
        let p = f.unwrap().path();
        if matches!(p.extension().and_then(|x| x.to_str()), Some("obj" | "o")) {
            std::fs::copy(&p, dir.join(p.file_name().unwrap())).unwrap();
        }
    }
    for c in &e.commands {
        let (exit, printed) = run(&c[0], &with_options(&c[0], &c[1..], options), &dir);
        assert_eq!(
            exit,
            0,
            "{}: turbonop-lib {}: {printed}",
            e.archive,
            c.join(" ")
        );
    }
    let name = e.archive.rsplit('/').next().unwrap();
    let out = std::fs::read(dir.join(name)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    out
}

/// Where `a` and `b` first differ, and which member of `golden` holds
/// that byte, for the message.
fn difference(ours: &[u8], golden: &[u8]) -> String {
    let at = ours
        .iter()
        .zip(golden)
        .position(|(x, y)| x != y)
        .unwrap_or(ours.len().min(golden.len()));
    let member = turbonop_archive::Archive::parse(golden)
        .ok()
        .and_then(|a| {
            a.members()
                .take_while(|m| m.header_offset <= at as u64)
                .last()
                .map(|m| String::from_utf8_lossy(&m.name).into_owned())
        })
        .unwrap_or_else(|| "?".into());
    format!(
        "turbonop-lib wrote {} bytes, the tool {}; the first difference is at byte {at:#x} \
         (in the tool's member `{member}`, or its header)",
        ours.len(),
        golden.len()
    )
}

/// Every archive of `archives.txt` whose name starts with `prefix`, made
/// by turbonop-lib without options, is the real tool's, byte for byte.
fn check(prefix: &str) {
    let mut failures = Vec::new();
    let mut n = 0;
    for e in entries().iter().filter(|e| e.archive.starts_with(prefix)) {
        n += 1;
        let golden = std::fs::read(data().join(&e.archive)).unwrap();
        let ours = make(e, "none", None);
        if ours != golden {
            failures.push(format!("{}: {}", e.archive, difference(&ours, &golden)));
        }
    }
    assert!(n > 0, "no {prefix} archives in archives.txt");
    assert!(
        failures.is_empty(),
        "turbonop-lib's defaults must write what the tool it replaces writes \
         (testdata/turbonop-lib/defaults/archives.txt); a default changed bytes:\n{}",
        failures.join("\n")
    );
}

#[test]
fn coff_is_lib_exes_and_llvm_libs() {
    check("coff/");
}

#[test]
fn elf_is_gnu_ars_and_llvm_ars() {
    check("elf/");
}

#[test]
fn macho_is_llvm_ars_and_llvm_libtool_darwins() {
    check("macho/");
}

/// The archives whose folded form would be larger, so that `compact`'s
/// size guard writes the tool's archive: clang's ELF members and x86-64
/// Mach-O ones (whose units with FDEs don't fold) are too small to gain,
/// and so are clang-cl's d, e, and f with cl's a.
const GUARDED: &[&str] = &[
    "elf/ar-clang.a",
    "elf/llvm-ar-clang.a",
    "macho/libtool.a",
    "coff/lib-aliases.lib",
    "coff/lib-aliases-again.lib",
    "coff/llvm-lib-aliases.lib",
];

/// The fixtures are ones folding changes: `compact` writes other bytes
/// for every archive but [`GUARDED`]'s. So the tests above would see a
/// default that folded. And `compact fold=none` is no compaction: the
/// tool's archive again.
#[test]
fn compact_changes_the_fixtures_and_fold_none_undoes_it() {
    for e in entries() {
        let golden = std::fs::read(data().join(&e.archive)).unwrap();
        let compact = make(&e, "compact", Some("--compact"));
        if GUARDED.contains(&e.archive.as_str()) {
            assert!(
                compact == golden,
                "{}: the size guard: {}",
                e.archive,
                difference(&compact, &golden)
            );
        } else {
            assert!(compact != golden, "{}: compact changed nothing", e.archive);
        }
        let off = make(&e, "off", Some("--fold=none --compact"));
        assert!(
            off == golden,
            "{}: compact fold=none: {}",
            e.archive,
            difference(&off, &golden)
        );
    }
}

/// On the command line too, a named option wins over `compact` from the
/// environment: `/TURBONOP:precomp=none` under `--compact` folds as
/// `fold=identical max-members=auto` does, and `/TURBONOP:fold=none` writes
/// `lib.exe`'s library.
#[test]
fn the_command_line_tunes_compact() {
    let archive = "coff/lib.lib";
    let with = |line: &[&str], options: Option<&str>| {
        let words = "lib /nologo /Brepro /out:lib.lib a.obj b.obj c.obj d.obj";
        let e = Entry {
            archive: archive.into(),
            commands: vec![
                words
                    .split(' ')
                    .chain(line.iter().copied())
                    .map(String::from)
                    .collect(),
            ],
        };
        make(&e, &format!("line{}", line.len()), options)
    };
    let golden = std::fs::read(data().join(archive)).unwrap();
    assert!(with(&["/TURBONOP:fold=identical"], None) != golden);
    // (`compact` folds to `max-members=auto`'s budget: on these small
    // objects no member saves its 256 KiB, so nothing folds.)
    let identical = with(
        &["/TURBONOP:fold=identical", "/TURBONOP:max-members=auto"],
        None,
    );
    assert!(with(&["/TURBONOP:precomp=none"], Some("--compact")) == identical);
    assert!(with(&["/TURBONOP:compact", "/TURBONOP:precomp=none"], None) == identical);
    assert!(with(&["/TURBONOP:fold=none"], Some("--compact")) == golden);
    let compact = with(&["/TURBONOP:compact"], None);
    assert!(compact != identical);
    assert!(with(&[], Some("--compact")) == compact);
    let all = [
        "/TURBONOP:fold=identical",
        "/TURBONOP:precomp=library",
        "/TURBONOP:max-members=auto",
        "/TURBONOP:types-index",
    ];
    assert!(
        with(&all, None) == compact,
        "compact is fold=identical precomp=library max-members=auto types-index"
    );
    // (And without the type hashes' member, only that: its own bytes.)
    let plain = with(&all[..3], None);
    assert!(plain != compact && plain.len() < compact.len());
}
