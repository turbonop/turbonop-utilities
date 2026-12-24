//! Java class files, JARs, and Android DEX files, asked what native images
//! are: what they say of themselves answers, or the answer says why it
//! can't.

use std::process::Command;

use serde_json::Value;

macro_rules! testdata {
    ($name:literal) => {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/", $name)
    };
}

const DEX: &str = testdata!("dex/Sample-035.dex");
const NEWER_DEX: &str = testdata!("dex/Sample-037.dex");
const CONTAINER: &str = testdata!("dex/Sample-041.dex");
const CLASS: &str = testdata!("java/main/fixture/Everything.class");
const JAR: &str = testdata!("java/fixtures.jar");
const MULTI_RELEASE: &str = testdata!("java/mr.jar");

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace('\r', "");
    (out.status.success(), text(&out.stdout), text(&out.stderr))
}

fn json(command: &str, args: &[&str]) -> Value {
    let (ok, out, err) = run(&[&[command, "--json"], args].concat());
    assert!(ok, "{command} {args:?}: {err}");
    serde_json::from_str(&out).unwrap()
}

/// The answer's notes, as one text.
fn notes(v: &Value) -> String {
    let all = v["notes"].as_array().map(Vec::as_slice).unwrap_or_default();
    let all: Vec<&str> = all.iter().filter_map(Value::as_str).collect();
    all.join("\n")
}

#[test]
fn every_command_answers_of_every_file_of_bytecode() {
    for image in [DEX, CONTAINER, CLASS, JAR, MULTI_RELEASE] {
        for command in [
            "info",
            "size",
            "symbols",
            "findings",
            "recommend",
            "types",
            "vtables",
            "refs",
            "annotations",
            "init",
            "relocations",
            "inlines",
            "sourcefiles",
            "generics",
            "panics",
            "futures",
            "batch",
            "security",
        ] {
            let (ok, _, err) = run(&[command, image]);
            assert!(ok, "{command} {image}: {err}");
        }
        let (ok, out, _) = run(&["diff", image, image]);
        assert!(ok && out.contains("Bytes: the same"), "{image}: {out}");
    }
    // (No: they differ.)
    for (old, new) in [(DEX, CONTAINER), (JAR, MULTI_RELEASE)] {
        let (ok, out, _) = run(&["diff", old, new]);
        assert!(!ok && out.contains("Functions, by name: "), "{new}: {out}");
    }
    let (ok, _, err) = run(&["diff", CLASS, DEX]);
    assert!(
        !ok && err.contains("one is Java class and the other DEX"),
        "{err}"
    );
}

/// What a question of native code comes to is said, and why.
#[test]
fn what_does_not_apply_says_why() {
    for (command, why) in [
        ("vtables", "the virtual machine makes them as it loads"),
        ("init", "<clinit>"),
        ("relocations", "bytecode has no relocations"),
        ("types", "where an object's fields are"),
        ("recommend", "nothing is recommended for bytecode"),
    ] {
        for image in [DEX, CLASS, JAR] {
            let said = notes(&json(command, &[image]));
            assert!(said.contains(why), "{command} {image}: {said}");
        }
    }
    for command in ["deps", "resources", "signature"] {
        let (ok, _, err) = run(&[command, DEX]);
        assert!(!ok && err.contains("image"), "{command}: {err}");
    }
}

#[test]
fn a_method_is_a_function() {
    let name = "dex.sample.Sample.exceptions(java.lang.String)";
    let about = json("about", &[DEX, name]);
    assert_eq!(about["name"], name);
    assert_eq!(about["address"], "0x1a88");
    let at = json("at", &[DEX, "0x1a99"]);
    assert!(at.to_string().contains(name), "{at}");
    let refs = json("refs", &[DEX, name]);
    let text = refs.to_string();
    assert!(text.contains("dex.sample.Sample.main(java.lang.String[])"));
    assert!(text.contains("dex.sample.Sample.counter"));
}

/// The sizes of a class's parts are the file's, whichever source has them.
#[test]
fn every_byte_is_a_class_s_or_a_table_s() {
    for image in [DEX, CONTAINER, CLASS, JAR, MULTI_RELEASE] {
        let size = std::fs::metadata(image).unwrap().len();
        for source in ["symbols", "compileunits", "libraries", "crates", "sections"] {
            let (ok, out, err) = run(&["size", image, "-d", source, "-n", "0", "--csv"]);
            assert!(ok, "{image} {source}: {err}");
            let sizes = out.lines().skip(1).filter_map(|l| {
                let mut from_end = l.rsplit(',');
                from_end.next()?;
                from_end.next()?.parse::<u64>().ok()
            });
            let total: u64 = sizes.sum();
            assert_eq!(total, size, "{image} {source}:\n{out}");
            // (All of it is something's.)
            if source != "sections" {
                assert!(!out.contains("[section "), "{image} {source}:\n{out}");
            }
        }
    }
}

/// The shares of a compressed class aren't passed off as measured.
#[test]
fn a_jar_s_shares_are_said_to_be_shares() {
    let said = "shared out by their sizes uncompressed, not measured";
    let of = |image: &str, source: &str| run(&["size", image, "-d", source]).2;
    assert!(of(JAR, "symbols").contains(said));
    assert!(of(JAR, "compileunits,symbols").contains(said));
    // (A class's own size is what it takes.)
    assert!(!of(JAR, "compileunits").contains(said));
    assert!(!of(DEX, "symbols").contains(said));
    assert!(notes(&json("symbols", &[JAR])).contains(said));
}

/// A listing's branches are to its labels, its handlers are blocks, and its
/// lines are the source's.
#[test]
fn a_listing_has_blocks_handlers_and_lines() {
    let name = "dex.sample.Sample.exceptions(java.lang.String)";
    let listing = json("disasm", &["--blocks", DEX, name]);
    assert_eq!(listing["isa"], "dalvik");
    let text = listing.to_string();
    assert!(text.contains("catch java.lang.NumberFormatException: L"));
    assert!(text.contains("dex/sample/Sample.java"), "{text}");
    let (ok, text, _) = run(&["disasm", DEX, name]);
    assert!(ok);
    assert!(text.contains("  001d: if-gt v1, v0, 0021\n"), "{text}");
    let (ok, text, _) = run(&["disasm", CLASS, "fixture.Everything.<init>()"]);
    assert!(ok && text.contains("     0: aload_0\n"), "{text}");
    // (One in a JAR is the same, wherever the JAR has it.)
    let (_, in_jar, _) = run(&["disasm", JAR, "fixture.Everything.<init>()"]);
    assert_eq!(in_jar, text);
}

/// Another compiler's file has the same methods where they do the same,
/// whatever their numbers.
#[test]
fn methods_are_compared_by_what_they_name() {
    let (_, out, _) = run(&["diff", DEX, NEWER_DEX, "--functions"]);
    let first = "Functions: 53 unchanged, 8 changed, 6 renamed, 0 added, 3 removed";
    assert!(out.starts_with(first), "{out}");
    // (Byte by byte, each method's is elsewhere, and numbers others.)
    let (_, out, _) = run(&["diff", DEX, NEWER_DEX, "--only", "functions,data"]);
    assert!(out.contains("differ only where they refer to what moved"));
    assert!(!out.contains("dex.sample.Color.values()"), "{out}");
    assert!(!out.contains("dex.sample.Color.$VALUES"), "{out}");
    let (ok, out, _) = run(&["diff", JAR, JAR, "--functions"]);
    assert!(ok, "{out}");
}

/// A ZIP archive's first bytes read as a COFF object's header of 1,027
/// sections, which a file of 41 KB or more has room for.
#[test]
fn a_large_jar_is_not_a_coff_object() {
    let mut data = std::fs::read(JAR).unwrap();
    // (The end record's last field is its comment's length.)
    let comment = 0x4000_u16;
    let at = data.len() - 2;
    data[at..].copy_from_slice(&comment.to_le_bytes());
    data.resize(data.len() + usize::from(comment), b' ');
    let path = std::env::temp_dir().join(format!("hexc-large-{}.jar", std::process::id()));
    std::fs::write(&path, &data).unwrap();
    let image = path.to_str().unwrap();
    let size = run(&["size", "-d", "compileunits", "--csv", "-n", "0", image]);
    let info = run(&["info", image]);
    std::fs::remove_file(&path).unwrap();
    let (ok, out, err) = size;
    assert!(ok && out.contains("fixture.Everything"), "{out}{err}");
    let in_memory: u64 = out
        .lines()
        .skip(1)
        .map(|l| l.rsplit(',').nth(1).unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(in_memory, data.len() as u64, "{out}");
    assert!(info.0 && !info.1.contains("1,027 sections"), "{}", info.1);
}
