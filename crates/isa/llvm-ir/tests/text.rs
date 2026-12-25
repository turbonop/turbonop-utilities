//! Modules' text, against llvm-dis's of the same files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use turbonop_llvm_ir::text::{ModuleText, Style, join};
use turbonop_llvm_module::Bitcode;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(path(name)).unwrap()
}

fn path(name: &str) -> PathBuf {
    let root = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/llvm-bitcode/"
    );
    PathBuf::from(root).join(name)
}

fn text(data: &[u8], name: &str, style: Style) -> String {
    let bitcode = Bitcode::parse(data).unwrap();
    let mut out = String::new();
    let text = ModuleText::new(&bitcode, 0, style).unwrap();
    text.write(name, &mut |s| out.push_str(s));
    out
}

/// The lines that differ, and the first few of them.
fn differences(ours: &str, theirs: &str) -> (usize, String) {
    let (a, b): (Vec<&str>, Vec<&str>) = (ours.lines().collect(), theirs.lines().collect());
    let mut count = 0;
    let mut shown = String::new();
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i), b.get(i));
        if x != y {
            count += 1;
            if count <= 12 {
                shown += &format!("{}:\n  ours   {:?}\n  theirs {:?}\n", i + 1, x, y);
            }
        }
    }
    (count, shown)
}

/// `text` with each attribute group written where it's used. LLVM's reader
/// gives intrinsics' declarations its own version's attributes, whatever the
/// file says of them, so theirs are left out: that renumbers the groups.
fn with_attributes_in_place(text: &str) -> String {
    let groups: HashMap<&str, &str> = text
        .lines()
        .filter_map(|l| l.strip_prefix("attributes #")?.split_once(" = "))
        .collect();
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        let intrinsic = |l: &str| l.starts_with("declare") && l.contains("@llvm.");
        if line.starts_with("attributes #")
            || line.starts_with("; Function Attrs") && lines.peek().is_some_and(|l| intrinsic(l))
        {
            continue;
        }
        let mut words = line.split(' ');
        out += words.next().unwrap_or("");
        for word in words {
            let (number, rest) = match word.strip_prefix('#') {
                Some(n) => n.split_at(n.find(|c: char| !c.is_ascii_digit()).unwrap_or(n.len())),
                None => ("", ""),
            };
            match groups.get(number) {
                Some(_) if intrinsic(line) => {}
                Some(group) => out += &format!(" {group}{rest}"),
                None => out += &format!(" {word}"),
            }
        }
        out.push('\n');
    }
    out
}

#[test]
fn a_modules_text_is_llvm_diss() {
    let mut failures = String::new();
    for name in [
        "kinds.bc",
        "every.bc",
        "rare.bc",
        "linked.bc",
        "constructors.bc",
        "shapes-linux.bc",
        "shapes-windows.bc",
        "kinds-thin.bc",
        "embed-darwin.bc",
    ] {
        let theirs = String::from_utf8(fixture(&format!("{name}.ll"))).unwrap();
        // (A ThinLTO summary isn't written.)
        let end = theirs.find("\n^0 = ").unwrap_or(theirs.len());
        let theirs = theirs[..end].trim_end();
        let ours = text(&fixture(name), name, Style::Assembly);
        let (count, shown) = differences(
            &with_attributes_in_place(&ours),
            &with_attributes_in_place(theirs),
        );
        if count != 0 {
            // (For a diff.)
            let out = concat!(env!("CARGO_TARGET_TMPDIR"), "/");
            std::fs::write(format!("{out}{name}.ll"), &ours).unwrap();
            failures += &format!("{name}: {count} lines differ\n{shown}");
        }
    }
    assert!(failures.is_empty(), "{failures}");
}

/// The text of every `.ll` and `.bc` file under `$TURBONOP_LLVM_BITCODE`
/// (LLVM's own test inputs, which can't be committed here) against that of
/// `$TURBONOP_LLVM_BIN`'s llvm-dis. LLVM's reader rewrites old bitcode as it
/// reads it, which ours doesn't: so what's compared is the bitcode llvm-as
/// makes of llvm-dis's text of a file, which has nothing left to rewrite.
/// Run by hand:
///
/// ```text
/// TURBONOP_LLVM_BITCODE=<llvm-project>/llvm/test/Assembler
///     TURBONOP_LLVM_BIN=<build>/bin
///     cargo test -p turbonop-llvm-ir --test text -- --ignored --nocapture
/// ```
#[test]
#[ignore = "needs LLVM's test inputs and tools"]
fn llvm_test_inputs() {
    let variable = |name| PathBuf::from(std::env::var_os(name).expect(name));
    let bin = variable("TURBONOP_LLVM_BIN");
    let mut files = Vec::new();
    let mut directories = vec![variable("TURBONOP_LLVM_BITCODE")];
    while let Some(d) = directories.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                directories.push(p);
            } else if p.extension().is_some_and(|x| x == "ll" || x == "bc") {
                files.push(p);
            }
        }
    }
    files.sort();
    let run = |tool: &str, input: &Path| {
        let mut command = std::process::Command::new(bin.join(tool));
        let out = command.arg(input).args(["-o", "-"]).output().unwrap();
        out.status.success().then_some(out.stdout)
    };
    // (Every file's a process or two: as many at once as there are cores.)
    let next = AtomicUsize::new(0);
    let (compared, alike) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    let compare = |thread: usize| {
        let name = format!("{}/input{thread}.bc", env!("CARGO_TARGET_TMPDIR"));
        let temporary = PathBuf::from(name);
        let source = temporary.with_extension("ll");
        while let Some(p) = files.get(next.fetch_add(1, Ordering::Relaxed)) {
            let data = if p.extension().is_some_and(|x| x == "ll") {
                run("llvm-as", p)
            } else {
                std::fs::read(p).ok()
            };
            let Some(data) = data else { continue };
            std::fs::write(&temporary, &data).unwrap();
            // (Read whatever it is, old or damaged, without a panic.)
            let _ = std::hint::black_box(written(&data));
            let Some(theirs) = run("llvm-dis", &temporary) else {
                continue;
            };
            std::fs::write(&source, &theirs).unwrap();
            let Some(data) = run("llvm-as", &source) else {
                continue;
            };
            std::fs::write(&temporary, &data).unwrap();
            let Some(theirs) = run("llvm-dis", &temporary) else {
                continue;
            };
            compared.fetch_add(1, Ordering::Relaxed);
            match first_difference(&data, &theirs) {
                None => _ = alike.fetch_add(1, Ordering::Relaxed),
                Some(said) => println!("{}: {said}", p.display()),
            }
        }
        let _ = std::fs::remove_file(&temporary);
        let _ = std::fs::remove_file(&source);
    };
    std::thread::scope(|s| {
        let compare = &compare;
        for thread in 0..threads {
            s.spawn(move || compare(thread));
        }
    });
    let (alike, compared) = (alike.into_inner(), compared.into_inner());
    println!("{alike} of {compared} the same");
}

/// The text of `data`'s first module, or what's wrong with it.
fn written(data: &[u8]) -> String {
    let bitcode = match Bitcode::parse(data) {
        Ok(b) => b,
        Err(e) => return e.to_string(),
    };
    let mut out = String::new();
    if let Some(text) = ModuleText::new(&bitcode, 0, Style::Assembly) {
        text.write("input.bc", &mut |s| out.push_str(s));
    }
    out
}

/// llvm-dis's `text` without the comments it adds of what it knows of
/// intrinsics (see [`turbonop_llvm_ir::text`]).
fn without_comments(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines().filter(|l| *l != "; Unknown intrinsic") {
        let mut rest = match line.find("@llvm.experimental.gc.relocate") {
            Some(_) => line.split(" ; (").next().unwrap_or(line),
            None => line,
        };
        while line.contains("@llvm.")
            && let Some((before, after)) = rest.split_once("/* ")
            && let Some((_, after)) = after.split_once(" */ ")
        {
            out += before;
            rest = after;
        }
        out += rest;
        out.push('\n');
    }
    out
}

/// How the text of bitcode `data` differs from llvm-dis's, `theirs`, but for
/// the comments LLVM adds.
fn first_difference(data: &[u8], theirs: &[u8]) -> Option<String> {
    let theirs = String::from_utf8_lossy(theirs).replace("\r\n", "\n");
    let end = theirs.find("\n^0 = ").unwrap_or(theirs.len());
    let theirs = without_comments(theirs[..end].trim_end());
    let theirs = with_attributes_in_place(&theirs);
    // (Its name is the path's, whatever that is.)
    let mut theirs = theirs.split_once('\n').map_or("", |(_, rest)| rest);
    let ours = written(data);
    let ours = with_attributes_in_place(&ours);
    let ours = ours.split_once('\n').map_or("", |(_, rest)| rest);
    // (llvm-dis gives a module that names no source file its own input's.)
    if !ours.starts_with("source_filename") && theirs.starts_with("source_filename") {
        theirs = theirs.split_once('\n').map_or("", |(_, rest)| rest);
    }
    let (count, _) = differences(ours, theirs);
    if count == 0 {
        return None;
    }
    let mut said = format!("{count} lines differ");
    let mut pairs = ours.lines().zip(theirs.lines());
    if let Some((x, y)) = pairs.find(|(x, y)| x != y) {
        said += &format!("\n  ours   {x}\n  theirs {y}");
    }
    Some(said)
}

/// A function's text by what it names doesn't depend on what else its module
/// has, or how its values and metadata are numbered.
#[test]
fn a_functions_text_by_name() {
    let function = |file: &str, name: &str, style| {
        let data = fixture(file);
        let bitcode = Bitcode::parse(&data).unwrap();
        let text = ModuleText::new(&bitcode, 0, style).unwrap();
        let functions = &bitcode.modules[0].functions;
        let f = functions.iter().position(|f| f.name == name.as_bytes());
        join(&text.function(f.unwrap()))
    };
    for style in [Style::Names, Style::Shapes] {
        let linux = function("kinds.bc", "dispatch", style);
        assert!(!linux.contains(['!', '#']), "{linux}");
        assert_eq!(linux, function("kinds-thin.bc", "dispatch", style));
    }
    let names = function("kinds.bc", "kinds_main", Style::Names);
    assert!(names.contains("@operations"), "{names}");
    let shapes = function("kinds.bc", "kinds_main", Style::Shapes);
    assert!(shapes.contains("%_ = getelementptr"), "{shapes}");
    assert!(shapes.contains("@operations"), "{shapes}");
}

/// Damaged files' texts are written, or not, but always end.
#[test]
fn damaged_files() {
    for name in ["kinds.bc", "every.bc", "shapes-windows.bc"] {
        let data = fixture(name);
        for i in (0..data.len()).step_by(data.len() / 40 + 1) {
            for damage in [1u8, 0x40, 0xFF] {
                let mut data = data.clone();
                data[i] ^= damage;
                let Ok(bitcode) = Bitcode::parse(&data) else {
                    continue;
                };
                for style in [Style::Assembly, Style::Names, Style::Shapes] {
                    if let Some(text) = ModuleText::new(&bitcode, 0, style) {
                        let mut size = 0;
                        text.write(name, &mut |s| size += s.len());
                        assert!(size < 64 << 20, "{name} at {i}: {size}");
                    }
                }
            }
        }
    }
}
