//! `hexcavator part` end to end: an object, a library, a section, and a
//! COFF group, in every format that has them.

use std::process::{Command, Output};

use serde_json::Value;

const FORMATS: [&str; 4] = ["exe", "elf", "macho", "wasm"];

fn ran(image: &str, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("part")
        .arg(format!(
            "{}/../../testdata/{image}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .args(args)
        .output()
        .unwrap()
}

fn text(image: &str, args: &[&str]) -> String {
    let out = ran(image, args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{image} {args:?}: {err}");
    String::from_utf8(out.stdout).unwrap()
}

fn part(image: &str, args: &[&str]) -> Value {
    let args = [args, &["--json", "--limit", "0"]].concat();
    serde_json::from_str(&text(image, &args)).unwrap()
}

fn list<'v>(v: &'v Value, name: &str) -> &'v [Value] {
    v[name].as_array().unwrap()
}

/// Its size in the file, and in memory.
fn sizes(v: &Value) -> [u64; 2] {
    ["file", "vm"].map(|size| v[size].as_u64().unwrap())
}

fn sum(all: &[Value], size: &str) -> u64 {
    all.iter().map(|x| x[size].as_u64().unwrap()).sum()
}

/// `shapes.cpp`'s object, by its file's name, in every format.
#[test]
fn an_object() {
    for format in FORMATS {
        let image = format!("four-formats/shop.{format}");
        // (As the PDB, or DWARF, names it.)
        let name = match format {
            "exe" => "shop-shapes.obj",
            _ => "shapes.cpp",
        };
        let object = part(&image, &[name]);
        assert_eq!(object["kind"], "object", "{format}");
        assert_eq!(object["also"], Value::from(Vec::<Value>::new()), "{format}");
        assert!(object["name"].as_str().unwrap().ends_with(name));
        // All of it is in some section, and nearly all has a symbol.
        for size in ["file", "vm"] {
            assert_eq!(
                Some(sum(list(&object, "sections"), size)),
                object[size].as_u64(),
                "{format}: {object}"
            );
        }
        let vm = object["vm"].as_u64().unwrap();
        let named = object["namedSize"].as_u64().unwrap();
        assert!(
            named <= vm && named * 100 > vm * 85,
            "{format}: {named} of {vm}"
        );
        let symbols = list(&object, "symbols");
        assert_eq!(object["symbolCount"], symbols.len());
        assert_eq!(symbols[0]["name"], "shop::price_table_again", "{format}");
        assert_eq!(
            (&symbols[0]["file"], &symbols[0]["vm"]),
            (&1024.into(), &1024.into())
        );
        let has = |name: &str| symbols.iter().any(|s| s["name"] == name);
        assert!(has("shop::describe(int, int)"), "{format}");
        assert!(!has("run(int)"), "{format}: it is shop.cpp's");
        // Its addresses are those `about` gives: the image's own.
        assert!(symbols[0]["address"].as_str().unwrap().starts_with("0x"));
        let builds = list(&object, "builds");
        assert_eq!(builds.len(), 1, "{format}");
        assert!(builds[0]["language"].as_str().unwrap().contains('C'));
        assert_eq!(object["objects"], Value::from(Vec::<Value>::new()));
    }
}

/// The section of code in every format, and the objects it is made of.
#[test]
fn a_section() {
    for (format, code, zeroed) in [
        ("exe", ".text", ".data"),
        ("elf", ".text", ".bss"),
        ("macho", "__TEXT,__text", "__DATA,__common"),
        ("wasm", "Code", ".bss"),
    ] {
        let image = format!("four-formats/shop.{format}");
        let section = part(&image, &[code]);
        assert_eq!(section["kind"], "section");
        assert!(
            section["description"].as_str().unwrap().starts_with("code"),
            "{format}"
        );
        let objects = list(&section, "objects");
        assert_eq!(objects.len(), 2, "{format}");
        let each: u64 = objects.iter().map(|o| o["vm"].as_u64().unwrap()).sum();
        let attributed = section["attributed"]["vm"].as_u64().unwrap();
        // (wasm-ld keeps one of two copies of an inline function, and both
        // objects' DWARF describes it: Shape::sides and Priced::price.)
        let shared = if format == "wasm" { 8 } else { 0 };
        assert_eq!(each, attributed + shared, "{format}");
        assert!(section["attributed"]["vm"].as_u64() <= section["vm"].as_u64());
        let largest = &list(&section, "symbols")[0];
        assert_eq!(largest["name"], "run(int)", "{format}");
        assert!(largest["compiland"].as_str().unwrap().contains("shop"));

        // Zeroed data takes no bytes in the file.
        let zeroed = part(&image, &[zeroed]);
        let symbols = list(&zeroed, "symbols");
        let scratch = symbols
            .iter()
            .find(|s| s["name"] == "shop::scratch")
            .unwrap();
        assert_eq!(
            (&scratch["file"], &scratch["vm"]),
            (&0.into(), &4096.into()),
            "{format}"
        );
    }
}

const OLD: &str = "sizebench/bin/CppTestCases_BasicDiffObjectsBefore.dll";

/// A library, and one of its objects, of a PE image.
#[test]
fn a_library() {
    let library = part(OLD, &["msvcrtd.LIB"]);
    assert_eq!(library["kind"], "library");
    let objects = list(&library, "objects");
    assert_eq!(library["objectCount"], objects.len());
    let of_objects: u64 = objects.iter().map(|o| o["vm"].as_u64().unwrap()).sum();
    assert_eq!(Some(of_objects), library["vm"].as_u64());
    assert_eq!(sum(list(&library, "groups"), "vm"), of_objects);

    let object = part(OLD, &["gs_report.obj"]);
    let size = objects
        .iter()
        .find(|o| o["name"] == object["name"])
        .unwrap();
    assert_eq!(sizes(size), sizes(&object));
    assert_eq!(list(&object, "libraries")[0]["name"], library["name"]);
    // Its own build: a PDB lists more objects than are left in the image.
    let build = &list(&object, "builds")[0];
    let compiler = build["compiler"].as_str().unwrap();
    assert!(
        compiler.starts_with("Microsoft (R) Optimizing Compiler"),
        "{compiler}"
    );
    assert!(build["source"].as_str().unwrap().ends_with("gs_report.c"));
    let arguments = list(build, "arguments");
    assert!(arguments.iter().any(|a| a == "-GS"));
}

/// Which part is meant: one of another kind with the same name, if asked;
/// never a guess among several.
#[test]
fn which_part() {
    let image = "four-formats/shop.exe";
    let section = part(image, &[".text"]);
    assert_eq!(section["also"][0], "group");
    let group = part(image, &[".text", "--kind", "group"]);
    assert_eq!(group["kind"], "group");
    assert_eq!(sizes(&group), sizes(&section["groups"][0]));

    let fails = |image: &str, args: &[&str], code: i32, why: &str| {
        let out = ran(image, args);
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        assert!(err.contains(why), "{args:?}: {err}");
    };
    fails(image, &["shop-"], 3, "'shop-' could be any of 2");
    fails(
        image,
        &["nothing"],
        3,
        "no section, group, object, or library 'nothing'",
    );
    // (An object linked by itself isn't a library.)
    fails(
        image,
        &["shop-shop.obj", "--kind", "library"],
        3,
        "no library",
    );
    fails(
        image,
        &[".text", "--kind", "file"],
        2,
        "--kind file: not section",
    );
    fails(
        OLD,
        &["delete_scalar.obj"],
        3,
        "none of the image's bytes are from it",
    );
}

#[test]
fn as_text() {
    let out = text("four-formats/shop.elf", &["shop.cpp", "--limit", "2"]);
    for expected in [
        "shop.cpp\nAn object\n",
        "Sections it is in:",
        "zero-initialized data",
        "Built with:",
        "arguments: not recorded",
        "more; --limit 0 lists all)",
    ] {
        assert!(out.contains(expected), "lacks {expected:?}:\n{out}");
    }
}

/// An object's share of a section: of all the object's symbols, those there.
#[test]
fn a_share() {
    for (format, code) in [
        ("exe", ".text"),
        ("elf", ".text"),
        ("macho", "__TEXT,__text"),
        ("wasm", "Code"),
    ] {
        let image = format!("four-formats/shop.{format}");
        let name = match format {
            "exe" => "shop-shop.obj",
            _ => "shop.cpp",
        };
        let object = part(&image, &[name]);
        let section = part(&image, &[code]);
        let share = part(&image, &[name, "--in", code]);
        assert_eq!(share["within"]["name"], code, "{format}");
        assert_eq!(share["within"]["kind"], "section");
        assert_eq!(sizes(&share["within"]), sizes(&section));
        assert_eq!(sizes(&share["within"]["partTotal"]), sizes(&object));
        let there = list(&object, "sections");
        let there = there.iter().find(|s| s["name"] == code).unwrap();
        for size in ["file", "vm"] {
            assert_eq!(share[size], there[size], "{format}");
        }
        let of_section = list(&section, "objects");
        assert!(
            of_section.iter().any(|o| sizes(o) == sizes(&share)),
            "{format}"
        );
        let symbols = list(&share, "symbols");
        assert!(symbols.iter().any(|s| s["name"] == "run(int)"), "{format}");
        assert!(symbols.iter().all(|s| s["name"] != "shop::scratch"));
        assert!(symbols.len() < list(&object, "symbols").len());
        // Of all of them, each is in one section's share.
        let shares: usize = list(&object, "sections")
            .iter()
            .map(|s| {
                let name_there = s["name"].as_str().unwrap();
                let share = part(&image, &[name, "--in", name_there, "--in-kind", "section"]);
                list(&share, "symbols").len()
            })
            .sum();
        assert_eq!(shares, list(&object, "symbols").len(), "{format}");
    }
    let image = "four-formats/shop.exe";
    let group = part(
        image,
        &["shop-shop.obj", "--in", ".text", "--in-kind", "group"],
    );
    assert_eq!(group["within"]["kind"], "group");
    for (args, code, why) in [
        (&[".text", "--in", ".text"][..], 3, "no object or library"),
        (
            &[".text", "--kind", "section", "--in", ".text"],
            2,
            "has no share",
        ),
        (
            &["shop-shop.obj", "--in", "nothing"],
            3,
            "no section or group 'nothing'",
        ),
        (&["shop-shop.obj", "--in-kind", "group"], 2, "--in"),
        (
            &["shop-shop.obj", "--in", ".text", "--in-kind", "object"],
            2,
            "not section or group",
        ),
    ] {
        let out = ran(image, args);
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(), Some(code), "{args:?}: {err}");
        assert!(err.contains(why), "{args:?}: {err}");
    }
}

fn testdata(name: &str) -> String {
    format!("{}/../../testdata/{name}", env!("CARGO_MANIFEST_DIR"))
}

/// The part `name` of the four formats' second version, against the first's.
fn compared(new: &str, name: &str, old: &str, more: &[&str]) -> Value {
    let old = testdata(old);
    let args = [&[name, "--json", "--limit", "0"], more, &["--", &old]].concat();
    serde_json::from_str(&text(new, &args)).unwrap()
}

/// An object (and what of it is code) of two builds: `refund` is new, `run`
/// calls it, and `scratch` has grown.
#[test]
fn before_and_after() {
    for (format, code) in [
        ("elf", ".text"),
        ("macho", "__TEXT,__text"),
        ("wasm", "Code"),
        ("exe", ".text"),
    ] {
        let [new, old] = ["shop-v2", "shop"].map(|n| format!("four-formats/{n}.{format}"));
        // (The PE image's object files have other names.)
        let name = if format == "exe" { code } else { "shop.cpp" };
        let diff = compared(&new, name, &old, &[]);
        assert_eq!(diff["state"], "changed", "{format}: {diff}");
        assert_eq!(sizes(&diff["before"]), sizes(&part(&old, &[name])));
        assert_eq!(sizes(&diff["after"]), sizes(&part(&new, &[name])));
        let state = |diff: &Value, name: &str| {
            let all = list(&diff["symbolChanges"], "changed");
            let one = all.iter().find(|s| s["name"] == name);
            one.map(|s| s["state"].as_str().unwrap().to_string())
        };
        assert_eq!(state(&diff, "shop::refund(int)").unwrap(), "added");
        assert_eq!(state(&diff, "run(int)").unwrap(), "changed", "{format}");
        assert_eq!(state(&diff, "shop::price_table"), None);
        let symbols = &diff["symbolChanges"];
        assert_eq!(symbols["changedCount"], list(symbols, "changed").len());
        assert!(symbols["sameCount"].as_u64().unwrap() > 10);
        if format != "exe" {
            assert_eq!(state(&diff, "shop::scratch").unwrap(), "changed");
            let share = compared(&new, name, &old, &["--in", code]);
            assert_eq!(share["after"]["within"]["name"], code);
            assert_eq!(state(&share, "shop::scratch"), None);
            assert_eq!(state(&share, "run(int)").unwrap(), "changed");
        }

        let back = compared(&old, name, &new, &[]);
        assert_eq!(state(&back, "shop::refund(int)").unwrap(), "removed");
        let same = compared(&new, name, &new, &[]);
        assert_eq!(same["state"], "same-sizes");
        assert_eq!(same["symbolChanges"]["changedCount"], 0);
    }
}

/// What only one build has; what neither has; a file that is elsewhere now;
/// and lists cut short, which say so.
#[test]
fn one_build_only_and_elsewhere() {
    let [new, old] = ["shop-v2", "shop"].map(|n| format!("four-formats/{n}.exe"));
    let added = compared(&new, "shop-v2-shop.obj", &old, &[]);
    assert_eq!(added["state"], "added");
    assert!(added["absence"].as_str().unwrap().starts_with("no object"));
    assert!(added.get("before").is_none());
    let removed = compared(&new, "shop-shapes.obj", &old, &[]);
    assert_eq!(removed["state"], "removed");
    assert!(
        removed["name"]
            .as_str()
            .unwrap()
            .ends_with("shop-shapes.obj")
    );
    let base = testdata(&old);
    let neither = ran(&new, &["nothing", "--", &base]);
    assert_eq!(neither.status.code(), Some(3));

    let after = OLD.replace("Before", "After");
    let moved = compared(&after, "dllmain.obj", OLD, &[]);
    assert_eq!(moved["state"], "changed");
    let name = |side: &str| moved[side]["name"].as_str().unwrap().to_string();
    assert!(name("before").contains("BasicDiffObjectsBefore"));
    assert!(name("after").contains("BasicDiffObjectsAfter"));

    let out = text(
        &after,
        &["dllmain.obj", "--limit", "1", "--", &testdata(OLD)],
    );
    for expected in [
        "Changed: an object.
",
        "
In the old build: ",
        "--limit 0 lists all)",
    ] {
        assert!(
            out.contains(expected),
            "lacks {expected:?}:
{out}"
        );
    }
}

/// An object's sections of one name (a COMDAT each) are one part; one of
/// them by the number that it has in the lists.
#[test]
fn an_objects_sections_of_one_name() {
    let image = "coff/objects.lib";
    let all = part(image, &[".text$mn"]);
    let one = part(image, &[".text$mn (2)"]);
    assert_eq!(all["name"], ".text$mn");
    assert_eq!(one["name"], ".text$mn (2)");
    // (Every function's code, and one's.)
    assert_eq!(sizes(&all), [544, 544]);
    assert_eq!(sizes(&one), [5, 5]);
}
