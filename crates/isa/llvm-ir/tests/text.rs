//! Modules' text, against llvm-dis's of the same files.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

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
/// (LLVM's own test inputs, which can't be committed here), as bitcode that
/// `$TURBONOP_LLVM_BIN`'s llvm-as makes, against its llvm-dis's. Run by hand:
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
    let temporary = PathBuf::from(concat!(env!("CARGO_TARGET_TMPDIR"), "/input.bc"));
    let (mut compared, mut alike) = (0, 0);
    for p in &files {
        let data = if p.extension().is_some_and(|x| x == "ll") {
            run("llvm-as", p)
        } else {
            std::fs::read(p).ok()
        };
        let Some(data) = data else { continue };
        std::fs::write(&temporary, &data).unwrap();
        let Some(theirs) = run("llvm-dis", &temporary) else {
            continue;
        };
        let theirs = String::from_utf8_lossy(&theirs).replace("\r\n", "\n");
        let end = theirs.find("\n^0 = ").unwrap_or(theirs.len());
        let theirs = with_attributes_in_place(theirs[..end].trim_end());
        // (Its name is the path's, whatever that is.)
        let theirs = theirs.split_once('\n').map_or("", |(_, rest)| rest);
        compared += 1;
        let ours = match Bitcode::parse(&data) {
            Ok(_) => text(&data, "input.bc", Style::Assembly),
            Err(e) => e.to_string(),
        };
        let ours = with_attributes_in_place(&ours);
        let ours = ours.split_once('\n').map_or("", |(_, rest)| rest);
        let (count, _) = differences(ours, theirs);
        if count == 0 {
            alike += 1;
            continue;
        }
        println!("{}: {count} lines differ", p.display());
        let pairs = ours.lines().zip(theirs.lines());
        if let Some((x, y)) = pairs.into_iter().find(|(x, y)| x != y) {
            println!("  ours   {x}\n  theirs {y}");
        }
    }
    println!("{alike} of {compared} the same");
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
        join(&text.function(f.unwrap())).replacen(", !guid !{i64 -7762558725055652451} {", " {", 1)
    };
    for style in [Style::Names, Style::Shapes] {
        let linux = function("kinds.bc", "dispatch", style);
        assert!(!linux.contains(['!', '#']), "{linux}");
        assert_eq!(linux, function("kinds-thin.bc", "dispatch", style));
    }
    let names = function("kinds.bc", "dispatch", Style::Names);
    assert!(names.contains("@operations"), "{names}");
    let shapes = function("kinds.bc", "dispatch", Style::Shapes);
    assert!(!shapes.contains("@operations"), "{shapes}");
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
