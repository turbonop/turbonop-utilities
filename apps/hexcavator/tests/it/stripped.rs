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
pub(crate) struct Stripped(pub(crate) PathBuf);

impl Stripped {
    pub(crate) fn new(test: &str) -> Self {
        let dir =
            std::env::temp_dir().join(format!("hexcavator-stripped-{}-{test}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        Stripped(dir)
    }

    /// `name`, of the test data, without its symbols and debug information.
    pub(crate) fn image(&self, name: &str) -> PathBuf {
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
    let (out, err, status) = answer(args);
    assert_eq!(status, Some(0), "{args:?}: {err}");
    (out, err)
}

/// What a command writes, and its exit status.
fn answer(args: &[&str]) -> (String, String, Option<i32>) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        // (Nothing found on this machine changes what is said.)
        .env_remove("_NT_SYMBOL_PATH")
        .env_remove("TURBONOP_SYMBOL_PATH")
        .output()
        .unwrap();
    let stderr = String::from_utf8(out.stderr).unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap().replace('\r', "");
    (stdout, stderr, out.status.code())
}

/// A function: its kind, name, and size.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Function {
    kind: String,
    name: String,
    size: u64,
}

/// An address, as every answer has it (`0x1a2b`).
fn hexadecimal(address: &str) -> u64 {
    u64::from_str_radix(address.strip_prefix("0x").unwrap(), 16).unwrap()
}

/// The functions of an image, by address (those of no size aside).
fn functions(image: &Path, debug: Option<&Path>) -> BTreeMap<String, Function> {
    let mut args = vec!["symbols", "--json", "-n", "0"];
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
            (r["rva"].as_str().unwrap().to_string(), f)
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
        ("arm32/mixed-fixed", None),
        ("arm32/mixed-pic", None),
    ] {
        let (all, found) = both(&dir, name, debug);
        let extents = |of: &BTreeMap<String, Function>| -> Vec<(u64, u64)> {
            of.iter().map(|(at, f)| (hexadecimal(at), f.size)).collect()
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
            .filter(|n| n["isCode"] == true)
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
        let (out, _) = run(&[
            "vtables",
            "--json",
            "--filter",
            "demo::",
            path.to_str().unwrap(),
        ]);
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

/// ARM64's unwind data covers a function's frame alone, which may start after
/// a test and end before the return that the test goes to: the function is
/// all of it (`Circle`'s deleting destructor, and what its PDB says of it).
#[test]
fn functions_with_a_frame_in_the_middle() {
    let name = "raise-image/fixup-arm64-tnl.exe";
    let dir = Stripped::new("shrink-wrapped");
    let near = |path: &Path| -> Vec<(u64, u64)> {
        let (out, _) = run(&["symbols", "--json", "--limit", "0", path.to_str().unwrap()]);
        let v: Value = serde_json::from_str(&out).unwrap();
        let mut found: Vec<(u64, u64)> = v["rows"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                let at = r["rva"].as_str().unwrap().trim_start_matches("0x");
                (
                    u64::from_str_radix(at, 16).unwrap(),
                    r["vm"].as_u64().unwrap(),
                )
            })
            .filter(|(at, size)| *size > 0 && (0x1330..0x1358).contains(at))
            .collect();
        found.sort();
        found
    };
    let all = near(&testdata(name));
    assert_eq!(all, [(0x1330, 40)]);
    assert_eq!(near(&dir.image(name)), all);
}

/// Without type information, a class's table is found where code stores its
/// address, and said to be likely one: as long as it is, and no other (the
/// C++ runtime's classes' here, which no code makes an object of).
#[test]
fn virtual_function_tables_without_rtti() {
    let dir = Stripped::new("nortti");
    let tables = |path: &Path| -> Vec<Value> {
        let (out, _) = run(&["vtables", "--json", "--limit", "0", path.to_str().unwrap()]);
        let v: Value = serde_json::from_str(&out).unwrap();
        v["tables"].as_array().unwrap().clone()
    };
    let what = |t: &Value| {
        let slots = t["slots"].as_array().unwrap();
        let targets: Vec<Value> = slots.iter().map(|s| s["target"].clone()).collect();
        (t["address"].clone(), targets)
    };
    for file in ["-x64.elf", "-arm64.elf", "-arm.elf", ".macho"] {
        let name = format!("vtables/itanium-nortti{file}");
        let all = tables(&testdata(&name));
        assert!(all.iter().all(|t| t["byUse"].is_null()), "{name}");
        let made = all
            .iter()
            .filter(|t| t["class"].as_str().unwrap().starts_with("demo::"));
        let found = tables(&dir.image(&name));
        assert_eq!(found.len(), 4, "{name}");
        assert_eq!(
            made.map(what).collect::<Vec<_>>(),
            found.iter().map(what).collect::<Vec<_>>(),
            "{name}"
        );
        for t in &found {
            assert_eq!(t["byUse"], true, "{name}");
            assert_eq!(t["class"], "", "{name}");
            assert!(t["name"].as_str().unwrap().starts_with("vtable_"));
        }
    }
    // MSVC's (/GR-): Square's, Badge's two, and three lambdas'.
    for arch in ["x64", "arm64", "x86"] {
        let name = format!("vtables/vtables-nortti-{arch}.exe");
        let found = tables(&dir.image(&name));
        let lengths: Vec<usize> = found
            .iter()
            .map(|t| t["slots"].as_array().unwrap().len())
            .collect();
        assert_eq!(lengths, [3, 3, 2, 6, 6, 6], "{name}");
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

/// An ELF image without its section headers (and so with no symbols or
/// debug information).
fn without_section_headers(name: &str) -> Vec<u8> {
    let mut data = std::fs::read(testdata(name)).unwrap();
    assert_eq!(data[4], 2, "{name}: a 64-bit one");
    data[0x28..0x30].fill(0);
    data[0x3C..0x40].fill(0);
    data
}

/// An ELF image whose section headers are gone is read by its program
/// headers and dynamic section: its functions are where they were, and what
/// the loader patches is still said.
#[test]
fn an_image_without_section_headers() {
    let dir = Stripped::new("headers");
    for name in ["four-formats/shop.elf", "rust/shop-x86_64-linux"] {
        let path = dir.0.join("bare.elf");
        std::fs::write(&path, without_section_headers(name)).unwrap();
        let image = path.to_str().unwrap();
        let args = [
            "symbols",
            "--json",
            "-n",
            "0",
            image,
            "select kind, rva, vm",
        ];
        let rows: Value = serde_json::from_str(&run(&args).0).unwrap();
        let rows = rows.get("rows").unwrap_or(&rows).as_array().unwrap();
        let found: Vec<(String, u64)> = rows
            .iter()
            .filter(|r| r["kind"] == "inferred")
            .map(|r| {
                (
                    r["rva"].as_str().unwrap().to_string(),
                    r["vm"].as_u64().unwrap(),
                )
            })
            .collect();
        assert!(!found.is_empty(), "{name}");
        let known = functions(&dir.image(name), None);
        for (at, size) in &known.iter().map(|(a, f)| (a, f.size)).collect::<Vec<_>>() {
            let same = |f: &&(String, u64)| f.0 == **at && f.1 == *size;
            assert!(found.iter().any(|f| same(&f)), "{name}: {at} {size}");
        }
        let (relocations, _) = run(&["relocations", image]);
        // (The Rust one is linked at a fixed address.)
        let none = relocations.contains("patches nothing");
        assert_eq!(none, name.starts_with("rust"), "{relocations}");
    }
}

/// What findings can't be told without debug information is said not to be
/// known: it isn't none. With a symbol table, templates' families are.
#[test]
fn findings_not_known_are_said_to_be() {
    let dir = Stripped::new("findings");
    for format in ["exe", "elf", "wasm"] {
        let path = dir.image(&format!("four-formats/shop.{format}"));
        let args = ["findings", "--json", path.to_str().unwrap()];
        let (out, _) = run(&args);
        let v: Value = serde_json::from_str(&out).unwrap();
        for kind in ["duplicateData", "templateFamilies", "wastefulVirtuals"] {
            assert_eq!(v[kind]["known"], false, "{format}: {kind}");
        }
        assert!(v["notes"][0].is_string(), "{format}");
        let (text, _) = run(&["findings", path.to_str().unwrap()]);
        assert_eq!(text.matches("not known").count(), 3, "{format}: {text}");
        // The same of two builds: not compared, rather than the same.
        let image = path.to_str().unwrap();
        let (text, _) = run(&["findings", image, "--", image]);
        assert_eq!(text.matches("not compared").count(), 3, "{format}: {text}");
    }
    let path = dir.0.join("symbols.elf");
    std::fs::write(&path, without_debug_sections("four-formats/shop.elf")).unwrap();
    let args = ["findings", "--json", path.to_str().unwrap()];
    let v: Value = serde_json::from_str(&run(&args).0).unwrap();
    let families = &v["templateFamilies"];
    assert_eq!(families["known"], true, "{families}");
    let names: Vec<&str> = families["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["family"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"shop::largest<>"), "{names:?}");
}

/// An ELF image with its symbol table, but no debug information.
fn without_debug_sections(name: &str) -> Vec<u8> {
    let data = std::fs::read(testdata(name)).unwrap();
    let mut out = strip_elf(data.clone());
    // (The symbol table's header, back.)
    let table = number::<8>(&data, 0x28, false);
    for header in (0..number::<2>(&data, 0x3C, false)).map(|i| table + i * 0x40) {
        if number::<4>(&data, header + 4, false) == 2 {
            out[header..header + 0x40].copy_from_slice(&data[header..header + 0x40]);
        }
    }
    out
}

/// An address of a stripped image is in the function found there, said to
/// be inferred.
#[test]
fn addresses_are_in_inferred_functions() {
    let dir = Stripped::new("symbolize");
    for format in ["exe", "elf", "macho", "wasm"] {
        let path = dir.image(&format!("four-formats/shop.{format}"));
        let image = path.to_str().unwrap();
        let args = [
            "symbols",
            "--json",
            "-n",
            "0",
            image,
            "select kind, name, rva, vm",
        ];
        let rows: Value = serde_json::from_str(&run(&args).0).unwrap();
        let rows = rows.get("rows").unwrap_or(&rows).as_array().unwrap();
        let f = rows
            .iter()
            .filter(|r| r["kind"] == "inferred")
            .max_by_key(|r| r["vm"].as_u64())
            .unwrap();
        // (As the image's tools have it: at its preferred base.)
        let base = match format {
            "exe" => 0x1_4000_0000,
            _ => 0,
        };
        let at = format!("{:#x}", base + hexadecimal(f["rva"].as_str().unwrap()) + 3);
        let name = f["name"].as_str().unwrap();
        let (text, _) = run(&["symbolize", image, &at]);
        assert!(text.contains(&format!("{name}+0x3")), "{format}: {text}");
        assert!(text.contains("inferred"), "{format}: {text}");
        let (json, _) = run(&["symbolize", "--json", image, &at]);
        let v: Value = serde_json::from_str(&json).unwrap();
        assert_eq!(
            v["addresses"][0]["frames"][0]["inferred"], true,
            "{format}: {v}"
        );
    }
    // (One a Mach-O image exports: its name is in its trie only.)
    let image = dir.0.join("shop.macho");
    let (text, _) = run(&["symbolize", image.to_str().unwrap(), "0x100000685"]);
    assert!(text.contains("run+0x5"), "{text}");
    assert!(!text.contains("inferred"), "{text}");
}

/// Two builds with no names: functions are paired by their code, and none
/// is said to be changed or renamed for the address it is called by.
#[test]
fn nameless_functions_are_paired_by_their_code() {
    let dir = Stripped::new("diff");
    for format in ["exe", "elf", "wasm"] {
        let new = dir.image(&format!("four-formats/shop-v2.{format}"));
        let old = dir.image(&format!("four-formats/shop.{format}"));
        let (new, old) = (new.to_str().unwrap(), old.to_str().unwrap());
        let args = ["diff", "--functions", "--json", new, "--", old];
        let (out, err, _) = answer(&args);
        let v: Value = serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {err}"));
        assert!(v["unchangedCount"].as_u64().unwrap() > 0, "{format}: {v}");
        for kind in ["changed", "renamed"] {
            let sub = |f: &Value| f["new"].as_str().is_some_and(|n| n.starts_with("sub_"));
            let list = v[kind].as_array().unwrap();
            assert!(!list.iter().any(sub), "{format}: {kind}: {list:?}");
        }
        let args = ["diff", "--functions", "--json", old, "--", old];
        let v: Value = serde_json::from_str(&run(&args).0).unwrap();
        for kind in ["changed", "renamed", "added", "removed"] {
            let list = v[kind].as_array().unwrap();
            assert!(list.is_empty(), "{format}: {kind}: {list:?}");
        }
    }
}

/// What isn't known without names is said: a class's table with no type
/// information, a module's constructors, a program's main.
#[test]
fn what_is_not_known_is_said() {
    let dir = Stripped::new("unknown");
    for format in ["exe", "elf", "macho", "wasm"] {
        let path = dir.image(&format!("four-formats/shop.{format}"));
        let (_, text) = run(&["vtables", path.to_str().unwrap()]);
        assert!(text.contains("there may be others"), "{format}: {text}");
        let whole = testdata(&format!("four-formats/shop.{format}"));
        if format != "macho" {
            let (_, text) = run(&["vtables", whole.to_str().unwrap()]);
            assert!(!text.contains("may be others"), "{format}: {text}");
            let (text, _) = run(&["init", whole.to_str().unwrap()]);
            assert!(!text.contains("Not known"), "{format}: {text}");
            let (text, _) = run(&["init", path.to_str().unwrap()]);
            assert!(text.contains("Not known"), "{format}: {text}");
            assert!(!text.contains("Nothing: no"), "{format}: {text}");
        }
    }
}

/// A Rust program with no names is known by its source files' paths, and
/// what isn't known of it is said.
#[test]
fn rust_is_shown_by_its_paths() {
    let dir = Stripped::new("paths");
    for name in ["rust/shop-x86_64-linux", "rust/shop-wasm.wasm"] {
        let image = dir.image(name);
        for command in ["generics", "panics"] {
            let (text, _) = run(&[command, image.to_str().unwrap()]);
            assert!(text.contains("there is Rust in it"), "{command}: {text}");
            assert!(text.contains("isn't known"), "{command}: {text}");
        }
    }
    let image = dir.image("four-formats/shop.elf");
    let (text, _) = run(&["generics", image.to_str().unwrap()]);
    assert!(text.contains("nothing in it shows"), "{text}");
}

/// What only a dead function refers to in the data beside a vtable leaves
/// the table whole: nothing it holds is taken to be unreachable that isn't
/// with the image's names.
#[test]
fn a_vtable_is_one_object() {
    let dir = Stripped::new("tables");
    let unreachable = |path: &Path| -> std::collections::BTreeSet<String> {
        let args = ["refs", "--json", "--limit", "0", path.to_str().unwrap()];
        let v: Value = serde_json::from_str(&run(&args).0).unwrap();
        v["unreachable"]
            .as_array()
            .unwrap_or(&Vec::new())
            .iter()
            .filter(|n| n["isCode"] == true)
            .map(|n| n["rva"].as_str().unwrap().to_string())
            .collect()
    };
    for name in ["four-formats/shop.elf", "four-formats/shop.wasm"] {
        let found = unreachable(&dir.image(name));
        let known = unreachable(&testdata(name));
        assert!(found.is_subset(&known), "{name}: {found:?} {known:?}");
    }
}

/// A 32-bit ARM image with no symbols is disassembled in the instruction
/// set it starts in: Thumb's as with its symbols.
#[test]
fn thumb_is_disassembled_as_thumb() {
    let dir = Stripped::new("thumb");
    for name in [
        "elf/program-thumb-linux-gnueabihf",
        "elf/program-arm-linux-gnueabihf",
        // (Some of its functions A32, some T32.)
        "arm32/mixed-fixed",
        "arm32/mixed-pic",
    ] {
        let (all, found) = both(&dir, name, None);
        let image = dir.image(name);
        // (Each instruction, without its operands: names differ.)
        let mnemonics = |path: &Path, function: &str| -> Vec<String> {
            let (text, _) = run(&["disasm", path.to_str().unwrap(), function]);
            let line = |l: &str| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" ");
            let code = text.lines().skip(1).map(line);
            code.filter_map(|l| {
                let l = l.split_once(":  ").map_or(l.as_str(), |x| x.1).to_string();
                l.split_whitespace().next().map(str::to_string)
            })
            .take(8)
            .collect()
        };
        for (at, f) in &found {
            // (As far as a jump table among them: only symbols say it's data.)
            let mut known = mnemonics(&testdata(name), &all[at].name);
            known.truncate(known.iter().position(|m| m == "(not").unwrap_or(8));
            let mut found = mnemonics(&image, &f.name);
            found.truncate(known.len());
            assert_eq!(found, known, "{name}: {f:?}");
            assert!(!known.is_empty(), "{name}: {f:?}");
        }
    }
}

/// What the loader patches, and what is at an address, are named by the
/// functions the image shows.
#[test]
fn inferred_functions_name_addresses() {
    let stripped = Stripped::new("named");
    for name in ["four-formats/shop.elf", "four-formats/shop.macho"] {
        let path = stripped.image(name);
        let path = path.to_str().unwrap();
        let (text, _) = run(&["relocations", "-json", path]);
        let json: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["symbolsFrom"], "image", "{name}");
        // (The vtables' functions; a Mach-O image exports most of them, but
        // for `sides` and `price`, which are inline.)
        let functions: Vec<&str> = json["targets"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|t| t["name"].as_str())
            .filter(|n| n.starts_with("sub_"))
            .collect();
        assert!(functions.len() >= 2, "{name}: {text}");
        let address = functions[0].trim_start_matches("sub_");
        let (text, _) = run(&["at", "-json", path, &format!("0x{address}")]);
        let json: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(json["symbols"][0]["name"], functions[0], "{name}: {text}");
        assert!(json["notes"][0].is_string(), "{name}: {text}");
    }
}

/// A function of two stripped builds, by its address: what differs of its
/// code is disassembled as the image's is, in its byte order and its
/// instruction set.
#[test]
fn a_nameless_function_before_and_after() {
    use turbonop_image::{AnyImage, ImageView as _};
    let dir = Stripped::new("two");
    for name in [
        "elf/program-arm-linux-gnueabihf",
        "elf/program-thumb-linux-gnueabihf",
        "elf/program-mips-linux-gnu",
        "elf/program-powerpc64-linux-gnu",
        "elf/program-riscv64-linux-gnu",
    ] {
        let (_, found) = both(&dir, name, None);
        let (at, largest) = found.iter().max_by_key(|(_, f)| f.size).unwrap();
        let old = dir.image(name);
        let mut data = std::fs::read(&old).unwrap();
        let address = hexadecimal(at);
        let offset = AnyImage::parse(&data)
            .unwrap()
            .address_to_offset(address)
            .unwrap();
        // Its first two words, exchanged.
        let at = usize::try_from(offset).unwrap();
        let (first, second) = data[at..at + 8].split_at_mut(4);
        first.swap_with_slice(second);
        let new = dir.0.join("changed");
        std::fs::write(&new, &data).unwrap();
        let (old, new) = (old.to_str().unwrap(), new.to_str().unwrap());
        let (text, err) = run(&["about", "-json", new, &largest.name, "--", old]);
        let json: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{e}: {err}"));
        assert_eq!(json["state"], "changed", "{name}: {text}");
        assert_eq!(json["notes"].as_array().unwrap().len(), 2, "{name}");
        // Each instruction of the old build that isn't in the new is one
        // of those it is disassembled to.
        let (listing, _) = run(&["disasm", old, &largest.name]);
        let lines = json["code"]["listing"]["lines"].as_array().unwrap();
        let mut removed = 0;
        for line in lines.iter().filter(|l| l["in"] == "old") {
            let text = line["text"].as_str().unwrap();
            let mnemonic = text.split_whitespace().next().unwrap();
            assert!(
                listing.contains(mnemonic),
                "{name}: {text}:
{listing}"
            );
            removed += 1;
        }
        assert!(removed > 0, "{name}: {text}");
    }
}

/// Functions of the same code are told without a name: `waste` has three
/// copies of a template's, and two of another (waste.h).
#[test]
fn identical_functions_are_told_by_their_code() {
    let dir = Stripped::new("fold");
    for format in ["exe", "elf", "macho", "wasm"] {
        let path = dir.image(&format!("four-formats/waste.{format}"));
        let (text, err) = run(&["recommend", path.to_str().unwrap()]);
        assert!(
            text.contains("2 groups of identical functions aren't folded"),
            "{format}: {text}{err}"
        );
        for copies in ["(3 copies)", "(2 copies)"] {
            assert!(text.contains(copies), "{format}: {text}");
        }
        assert!(text.contains("No debug information: only"), "{format}");
    }
}

/// A stripped image's data is read by address: its bytes, the text and the
/// addresses in them, and what refers to it; and its code, by an address
/// anywhere in a function.
#[test]
fn data_and_code_by_address() {
    let dir = Stripped::new("addresses");
    for format in ["exe", "elf", "macho", "wasm"] {
        let name = format!("four-formats/shop.{format}");
        let (whole, bare) = (testdata(&name), dir.image(&name));
        let data = |image: &Path, what: &str| -> Value {
            let args = ["data", "--json", image.to_str().unwrap(), what];
            serde_json::from_str(&run(&args).0).unwrap()
        };
        let address = |v: &Value| v["address"].as_str().unwrap().to_string();
        // A pointer to text: the image's relocations say it is one; a
        // module has none.
        let greeting = data(&whole, "shop::greeting");
        let found = data(&bare, &address(&greeting));
        assert_eq!(found["kind"], "unnamed", "{format}: {found}");
        assert_eq!(address(&found), address(&greeting));
        assert!(found["decoded"].is_null());
        let bytes = greeting["bytes"].as_str().unwrap();
        assert!(found["bytes"].as_str().unwrap().starts_with(bytes));
        let pointer = &found["pointers"][0];
        assert_eq!(pointer["offset"], 0, "{format}: {found}");
        // (A Mach-O image's section of literals names it.)
        let there = match format {
            "macho" => pointer["name"].as_str().unwrap(),
            _ => pointer["text"].as_str().unwrap(),
        };
        assert!(there.contains("welcome to the shop"), "{format}");
        assert_eq!(pointer["likely"] == true, format == "wasm", "{format}");
        // The text: all of it, and no more; and what points to it.
        let text = data(&bare, pointer["target"].as_str().unwrap());
        assert_eq!(text["vm"], 20, "{format}: {text}");
        assert_eq!(text["strings"][0]["text"], "welcome to the shop");
        let referrers = text["referrers"].as_array().unwrap();
        assert_eq!(referrers.len(), 1, "{format}: {text}");
        assert_eq!(referrers[0]["edge"], "points-to");
        // Data that code refers to; not what refers to what is beside it.
        let table = address(&data(&whole, "shop::stock"));
        let users = |image: &Path, at: &str| {
            let found = data(image, at);
            let all = found["referrers"].as_array().unwrap().clone();
            all.into_iter().filter(|r| r["edge"] == "refers-to").count()
        };
        // (With its symbol, what refers to any of it; without, to its start.)
        let (known, found) = (users(&whole, &table), users(&bare, &table));
        assert!(found > 0 && found <= known, "{format}: {found} of {known}");
        let inside = u64::from_str_radix(&table[2..], 16).unwrap() + 0x80;
        assert_eq!(users(&bare, &format!("{inside:#x}")), 0, "{format}");
        // With symbols, an address inside a datum is the datum's.
        let around = data(&whole, &format!("{inside:#x}"));
        assert_eq!(around["name"], "shop::stock");
        assert_eq!(around["offset"], 0x80);
        assert!(!around["decoded"].is_null());
        // Code, by an address within it.
        let (about, _) = run(&["about", whole.to_str().unwrap(), "shop::total"]);
        let start = about.split_once("function at 0x").unwrap().1;
        let start = u64::from_str_radix(start.split_once(':').unwrap().0, 16).unwrap();
        let listing = |image: &Path, at: &str| {
            let (out, _) = run(&["disasm", "--json", image.to_str().unwrap(), at]);
            serde_json::from_str::<Value>(&out).unwrap()
        };
        let within = format!("{:#x}", start + 8);
        let (named, found) = (listing(&whole, "shop::total"), listing(&bare, &within));
        assert_eq!(named["address"], found["address"], "{format}");
        assert_eq!(named["size"], found["size"], "{format}");
        assert_eq!(listing(&whole, &within)["name"], named["name"], "{format}");
        // Where nothing is, that is said.
        for command in ["data", "disasm"] {
            let (_, err, status) = answer(&[command, bare.to_str().unwrap(), "0x7ffffff0"]);
            assert_eq!(status, Some(3), "{format}: {err}");
            assert!(err.contains("0x7ffffff0"), "{format}: {err}");
        }
    }
}
