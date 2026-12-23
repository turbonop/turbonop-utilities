//! Images with no debug information or symbols: their functions are found
//! from what is left, and every command that explores an image works, and
//! says what it had to go by. The images are the test data's, stripped
//! here, so what is found can be held to what is so.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(name)
}

/// A directory of stripped images, removed when dropped.
struct Stripped(PathBuf);

impl Stripped {
    fn new(test: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hexcavator-stripped-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Stripped(dir)
    }

    /// `name`, of the test data, without its symbols and debug information.
    fn image(&self, name: &str) -> PathBuf {
        let data = std::fs::read(testdata(name)).unwrap();
        let out = match data[..4] {
            [0x7F, b'E', b'L', b'F'] => strip_elf(data),
            [0, b'a', b's', b'm'] => strip_wasm(&data),
            [0xCF, 0xFA, 0xED, 0xFE] => strip_macho(data),
            // (A PE image's are in its PDB, left behind.)
            _ => data,
        };
        let path = self.0.join(Path::new(name).file_name().unwrap());
        std::fs::write(&path, out).unwrap();
        path
    }
}

impl Drop for Stripped {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The unsigned number of `N` bytes at `at`.
fn number<const N: usize>(data: &[u8], at: usize, big: bool) -> usize {
    let bytes = &data[at..at + N];
    let fold = |v: usize, &b: &u8| v << 8 | usize::from(b);
    if big {
        bytes.iter().fold(0, fold)
    } else {
        bytes.iter().rev().fold(0, fold)
    }
}

/// Its symbol table's and debug sections' headers become null sections'.
fn strip_elf(mut data: Vec<u8>) -> Vec<u8> {
    let (wide, big) = (data[4] == 2, data[5] == 2);
    let (table, at) = if wide {
        (number::<8>(&data, 0x28, big), 0x3A)
    } else {
        (number::<4>(&data, 0x20, big), 0x2E)
    };
    let size = number::<2>(&data, at, big);
    let count = number::<2>(&data, at + 2, big);
    let strings = table + size * number::<2>(&data, at + 4, big);
    let strings = if wide {
        number::<8>(&data, strings + 0x18, big)
    } else {
        number::<4>(&data, strings + 0x10, big)
    };
    for header in (0..count).map(|i| table + i * size) {
        const SHT_SYMTAB: usize = 2;
        let name = strings + number::<4>(&data, header, big);
        let debug = [".debug", ".zdebug", ".gnu_debug"]
            .iter()
            .any(|p| data[name..].starts_with(p.as_bytes()));
        if debug || number::<4>(&data, header + 4, big) == SHT_SYMTAB {
            data[header..header + size].fill(0);
        }
    }
    data
}

/// Its symbol table holds none.
fn strip_macho(mut data: Vec<u8>) -> Vec<u8> {
    const LC_SYMTAB: usize = 2;
    let mut at = 32;
    for _ in 0..number::<4>(&data, 16, false) {
        if number::<4>(&data, at, false) == LC_SYMTAB {
            data[at + 12..at + 16].fill(0);
        }
        at += number::<4>(&data, at + 4, false);
    }
    data
}

/// It has no custom sections (its names' and debug information's).
fn strip_wasm(data: &[u8]) -> Vec<u8> {
    let mut out = data[..8].to_vec();
    let mut at = 8;
    while at < data.len() {
        let start = at;
        let (mut size, mut shift) = (0usize, 0);
        loop {
            at += 1;
            size |= usize::from(data[at] & 0x7F) << shift;
            shift += 7;
            if data[at] & 0x80 == 0 {
                break;
            }
        }
        at += 1 + size;
        if data[start] != 0 {
            out.extend_from_slice(&data[start..at]);
        }
    }
    out
}

/// What a command writes: its standard output and error.
fn run(args: &[&str]) -> (String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        // (Nothing found on this machine changes what is said.)
        .env_remove("_NT_SYMBOL_PATH")
        .env_remove("TURBONOP_SYMBOL_PATH")
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{args:?}: {stderr}");
    let stdout = String::from_utf8(out.stdout).unwrap().replace('\r', "");
    (stdout, stderr)
}

/// A function: its kind, name, and size.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Function {
    kind: String,
    name: String,
    size: u64,
}

/// The functions of an image, by address (those of no size aside).
fn functions(image: &Path, debug: Option<&Path>) -> BTreeMap<String, Function> {
    let mut args = vec!["symbols", "--json"];
    if let Some(d) = debug {
        args.extend(["--debug", d.to_str().unwrap()]);
    }
    args.push(image.to_str().unwrap());
    args.push("select kind, name, rva, vm, section");
    let rows: Value = serde_json::from_str(&run(&args).0).unwrap();
    let rows = rows.get("rows").unwrap_or(&rows).as_array().unwrap();
    let text = |row: &Value, column: &str| row[column].as_str().unwrap().to_string();
    rows.iter()
        .filter(|r| {
            matches!(
                r["kind"].as_str().unwrap(),
                "function" | "thunk" | "public" | "inferred"
            ) && matches!(
                r["section"].as_str(),
                Some(".text" | "__TEXT,__text" | "Code")
            ) && r["vm"].as_u64().unwrap() > 0
        })
        .map(|r| {
            let f = Function {
                kind: text(r, "kind"),
                name: text(r, "name"),
                size: r["vm"].as_u64().unwrap(),
            };
            (r["rva"].to_string(), f)
        })
        .collect()
}

/// The functions of `name` and of its stripped copy.
fn both(
    dir: &Stripped,
    name: &str,
    debug: Option<&str>,
) -> (BTreeMap<String, Function>, BTreeMap<String, Function>) {
    let debug = debug.map(testdata);
    let all = functions(&testdata(name), debug.as_deref());
    assert!(!all.is_empty(), "{name}");
    (all, functions(&dir.image(name), None))
}

/// What each image's symbols say its functions are, they are without them:
/// where each starts, and how long it is. (But for one right after another
/// with no padding between, that nothing refers to: it is taken to be the
/// other's end.)
#[test]
fn every_function_is_found() {
    let dir = Stripped::new("functions");
    for (name, debug) in [
        ("four-formats/shop.exe", None),
        ("four-formats/shop.elf", None),
        (
            "four-formats/shop.macho",
            Some("four-formats/shop.macho.dwarf"),
        ),
        ("four-formats/shop.wasm", None),
        ("elf/program-x86_64-linux-gnu", None),
        ("elf/program-i386-linux-gnu", None),
        ("elf/program-aarch64-linux-gnu", None),
        ("elf/program-arm-linux-gnueabihf", None),
        ("elf/program-armeb-linux-gnueabi", None),
        ("elf/program-riscv64-linux-gnu", None),
        ("elf/program-mips-linux-gnu", None),
        ("elf/program-powerpc-linux-gnu", None),
        ("elf/program-loongarch64-linux-gnu", None),
    ] {
        let (all, found) = both(&dir, name, debug);
        let extents = |of: &BTreeMap<String, Function>| -> Vec<(u64, u64)> {
            of.iter()
                .map(|(at, f)| (at.parse().unwrap(), f.size))
                .collect()
        };
        let (mut all, mut found) = (extents(&all), extents(&found));
        all.sort_unstable();
        found.sort_unstable();
        let mut apart: Vec<(u64, u64)> = Vec::new();
        for f in all {
            match apart.last_mut() {
                Some(last) if last.0 + last.1 == f.0 && !found.iter().any(|g| g.0 == f.0) => {
                    last.1 += f.1;
                }
                _ => apart.push(f),
            }
        }
        assert_eq!(found, apart, "{name}");
    }
}

/// No function claims a name the image doesn't give it: an export has its
/// own, and any other is called by where it is, and is `inferred`.
#[test]
fn names_say_what_is_known() {
    let dir = Stripped::new("names");
    for (name, named) in [
        ("four-formats/shop.exe", None),
        ("four-formats/shop.elf", None),
        ("four-formats/shop.macho", None),
        ("four-formats/shop.wasm", Some("start")),
        ("elf/consumer.so", Some("use")),
    ] {
        let found = functions(&dir.image(name), None);
        for f in found.values() {
            let by_place = f.name.starts_with("sub_") || f.name.starts_with("func[");
            assert_eq!(f.kind == "inferred", by_place, "{name}: {f:?}");
        }
        if let Some(named) = named {
            assert!(
                found
                    .values()
                    .any(|f| f.kind == "public" && f.name.starts_with(named)),
                "{name}: {found:?}"
            );
        }
    }
}

/// Every command that explores an image does a stripped one, in every
/// format, and says once that it had no debug information.
#[test]
fn every_command_explores_it() {
    let dir = Stripped::new("commands");
    for format in ["exe", "elf", "macho", "wasm"] {
        let path = dir.image(&format!("four-formats/shop.{format}"));
        let image = path.to_str().unwrap();
        // (The longest: not an import's stub, nor a thunk.)
        let found = functions(&path, None);
        let name = found
            .values()
            .filter(|f| f.kind == "inferred")
            .max_by_key(|f| f.size)
            .unwrap()
            .name
            .as_str();
        let filter = format!("name={name}");
        for (args, holds) in [
            (vec!["size", "-d", "symbols", "-n", "0", image], name),
            (vec!["disasm", image, name], name),
            (vec!["symbols", image, &filter], name),
            (vec!["about", image, name], name),
            (vec!["refs", image], "unreachable"),
            (vec!["why", image, name], name),
            (vec!["refs", image, name], name),
            (vec!["vtables", image], "tables)"),
            (vec!["init", image], ""),
        ] {
            let (out, err) = run(&args);
            assert!(out.contains(holds), "{args:?}: {out}");
            let said = err.matches("no debug information").count()
                + out.matches("no debug information").count();
            assert_eq!(said, 1, "{args:?}: {err}\n{out}");
        }
    }
}

/// What nothing reaches in a stripped image is what nothing reaches in it
/// with its debug information: not the handlers and cleanups only exception
/// tables name, the copy constructors throws do, or code whose unwind data
/// is in pieces.
#[test]
fn only_what_nothing_reaches_is_unreachable() {
    let dir = Stripped::new("refs");
    let unreachable = |path: &Path| -> Vec<(String, u64)> {
        let args = ["refs", "--json", "--limit", "0", path.to_str().unwrap()];
        let v: Value = serde_json::from_str(&run(&args).0).unwrap();
        let mut all: Vec<(String, u64)> = v["unreachable"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|n| n["code"] == true)
            .map(|n| {
                let rva = n["rva"].as_str().unwrap().to_string();
                (rva, n["size"].as_u64().unwrap())
            })
            .collect();
        all.sort();
        all
    };
    for (name, dead) in [
        ("sizebench/bin/sizebenchv2_analysisengine_tests_rust.dll", 0),
        ("vtables/vtables-x64.exe", 0),
        ("xref/xref-x64.exe", 3),
        ("xref/xref-arm64.exe", 3),
    ] {
        let found = unreachable(&dir.image(name));
        let known = unreachable(&testdata(name));
        assert_eq!(found.len(), dead, "{name}: {found:?}");
        for f in &found {
            assert!(known.contains(f), "{name}: {f:?} not in {known:?}");
        }
    }
}

/// A class's tables are found by its type information, in the images whose
/// symbols are gone: the same tables, of the same functions.
#[test]
fn vtables_by_their_type_information() {
    let dir = Stripped::new("vtables");
    // (The tables of the runtime's stand-ins, built without any, aren't.)
    let tables = |path: &Path| -> Vec<Value> {
        let (out, _) = run(&["vtables", "--json", path.to_str().unwrap(), "demo::"]);
        let v: Value = serde_json::from_str(&out).unwrap();
        v["tables"].as_array().unwrap().clone()
    };
    let what = |t: &Value| {
        let slots = t["slots"].as_array().unwrap();
        let targets: Vec<Value> = slots.iter().map(|s| s["target"].clone()).collect();
        (t["name"].clone(), t["address"].clone(), targets)
    };
    for format in ["elf", "fixed.elf", "macho", "wasm"] {
        let name = match format {
            "fixed.elf" => "vtables/itanium-fixed.elf".to_string(),
            _ => format!("vtables/itanium.{format}"),
        };
        let all = tables(&testdata(&name));
        let found = tables(&dir.image(&name));
        assert_eq!(
            all.iter().map(what).collect::<Vec<_>>(),
            found.iter().map(what).collect::<Vec<_>>(),
            "{name}"
        );
        let names: Vec<(&Value, usize)> = found
            .iter()
            .map(|t| (&t["class"], t["slots"].as_array().unwrap().len()))
            .collect();
        assert_eq!(
            names,
            [
                (&Value::from("demo::Square"), 2),
                (&Value::from("demo::Badge"), 3),
                (&Value::from("demo::Badge"), 2),
                (&Value::from("demo::Named"), 2),
            ],
            "{name}"
        );
        let second = &found[2];
        assert_eq!(second["byRtti"], true, "{name}");
        assert!(
            second.to_string().contains("demo::Named"),
            "{name}: {second}"
        );
        for t in &found {
            for s in t["slots"].as_array().unwrap() {
                let slot = s["name"].as_str().unwrap();
                assert!(
                    slot.starts_with("sub_") || slot.starts_with("func["),
                    "{name}: {slot}"
                );
            }
        }
    }
}

/// What a stripped Rust program doesn't show isn't denied: with no names,
/// nothing says that there is no Rust in it.
#[test]
fn rust_is_not_denied() {
    let dir = Stripped::new("rust");
    let image = dir.image("rust/shop-x86_64-linux");
    for command in ["generics", "panics"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg(command)
            .arg(&image)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success(), "{command}: {out:?}");
        assert!(!text.contains("no Rust in it"), "{command}: {text}");
        assert!(!out.stderr.is_empty(), "{command}: no note");
    }
}

/// A name that isn't found may be one a stripped image doesn't say: the
/// error says it has no debug information.
#[test]
fn a_name_not_found_says_there_is_no_debug_information() {
    let dir = Stripped::new("name");
    let image = dir.image("rust/shop-x86_64-linux");
    for command in ["refs", "why"] {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg(command)
            .arg(&image)
            .arg("nonesuch")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(3), "{command}: {out:?}");
        assert!(text.contains("named 'nonesuch'"), "{command}: {text}");
        assert!(
            text.contains("no debug information found"),
            "{command}: {text}"
        );
    }
}
