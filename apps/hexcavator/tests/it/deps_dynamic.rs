//! `hexcavator deps --dynamic`: what programs load by name as they run, over
//! one program built for every platform (tools/deps/dynamic.c).

use serde_json::Value;

use crate::deps::{hexcavator, id, testdata};

const PROGRAMS: [(&str, &str, &str); 16] = [
    ("x64.exe", "", ".dll"),
    ("x64-debug.exe", "", ".dll"),
    ("arm64.exe", "", ".dll"),
    ("arm.exe", "", ".dll"),
    ("arm.elf", "lib", ".so"),
    ("thumb.elf", "lib", ".so"),
    ("x64.elf", "lib", ".so"),
    ("riscv64.elf", "lib", ".so"),
    ("loongarch64.elf", "lib", ".so"),
    ("mips.elf", "lib", ".so"),
    ("mips64el.elf", "lib", ".so"),
    ("ppc.elf", "lib", ".so"),
    ("ppc64.elf", "lib", ".so"),
    ("ppc64le.elf", "lib", ".so"),
    ("arm64.macho", "@rpath/lib", ".dylib"),
    ("wasm32.wasm", "lib", ".wasm"),
];

/// Arguments for the program `file`: no system but the test's own, and the
/// libraries beside it.
fn arguments(file: &str, more: &[&str]) -> Vec<String> {
    let here = testdata("dynamic");
    let root = testdata("dynamic/no-system");
    let image = here.join(file);
    let mut out: Vec<String> = more.iter().map(ToString::to_string).collect();
    for part in [
        "--sysroot",
        root.to_str().unwrap(),
        "-L",
        here.to_str().unwrap(),
    ] {
        out.push(part.into());
    }
    out.push(image.to_str().unwrap().into());
    out
}

fn run(args: &[String]) -> (i32, String, String) {
    hexcavator(&args.iter().map(String::as_str).collect::<Vec<_>>())
}

fn json(file: &str, more: &[&str]) -> Value {
    let (_, out, err) = run(&arguments(file, &[&["--json"], more].concat()));
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"))
}

fn calls(g: &Value) -> &Vec<Value> {
    g["modules"][0]["runTime"]["calls"].as_array().unwrap()
}

#[test]
fn every_platform() {
    for (file, prefix, ending) in PROGRAMS {
        let g = json(file, &["--dynamic"]);
        let library = |name: &str| format!("{prefix}{name}{ending}");
        let named = |name: &str| {
            let of = calls(&g).iter().filter(|c| c["name"] == library(name));
            let of: Vec<&Value> = of.collect();
            assert_eq!(of.len(), 1, "{file}: {name}: {of:?}");
            of[0]
        };
        // A constant: certain, and found beside the program.
        let plugin = named("plugin");
        assert_eq!(
            (&plugin["certainty"], &plugin["does"]),
            (&"certain".into(), &"loads".into())
        );
        let deps = &g["modules"][0]["deps"];
        let d = &deps[id(&plugin["dep"])];
        assert_eq!(
            (&d["kind"], &d["certainty"]),
            (&"run-time".into(), &"certain".into())
        );
        let m = &g["modules"][id(&d["module"])];
        // (The libraries of PE and ELF are x64's; there is no WebAssembly.)
        let found = match file {
            "x64.exe" | "x64-debug.exe" | "x64.elf" | "arm64.macho" => "found",
            "wasm32.wasm" => "missing",
            _ => "wrong-architecture",
        };
        assert_eq!(
            (&m["status"], &m["need"]),
            (&found.into(), &"later".into()),
            "{file}"
        );
        assert_eq!(m["followed"], false);
        // The symbol looked up in it: checked, and no import it must have.
        let symbol = &d["imports"][0];
        assert!(symbol["name"].as_str().unwrap().ends_with("plugin_start"));
        assert_eq!(symbol["weak"], true);
        if found == "found" {
            assert_eq!(symbol["status"], "found", "{file}");
        }
        // Through a function of the program's own.
        assert!(named("passed")["through"].is_string());
        assert_eq!(named("passed_too")["unknownFlags"], true);
        // One of two, and a table's: possible, no call is said to pass it.
        for name in ["first", "second", "table1", "table3"] {
            let c = named(name);
            assert_eq!(c["certainty"], "possible", "{file}: {name}");
            assert_eq!(c["routine"], Value::Null);
            assert_eq!(deps[id(&c["dep"])]["certainty"], "possible");
        }
        // What is computed isn't known, and is said.
        let unknown = calls(&g).iter().filter(|c| c["certainty"] == "unknown");
        let unknown: Vec<_> = unknown.collect();
        assert_eq!(unknown.len(), 4, "{file}");
        assert!(
            unknown
                .iter()
                .all(|c| c["name"].is_null() && c["dep"].is_null())
        );
        let text = calls(&g).iter().filter_map(|c| c["name"].as_str());
        assert!(!text.into_iter().any(|n| n.contains("computed")));
    }
}

/// They aren't the program's dependencies: it starts as well without them.
#[test]
fn no_dependencies() {
    for (file, ..) in PROGRAMS {
        let without = json(file, &[]);
        assert!(without["modules"][0]["runTime"].is_null());
        let with = json(file, &["--dynamic"]);
        for member in [
            "problems",
            "outcome",
            "conclusion",
            "process",
            "cycles",
            "searched",
        ] {
            assert_eq!(without[member], with[member], "{file}: {member}");
        }
        let (a, ..) = run(&arguments(file, &[]));
        let (b, ..) = run(&arguments(file, &["--dynamic"]));
        assert_eq!(a, b);
    }
}

/// A graph saved has them, and what is damaged in one is refused.
#[test]
fn saved() {
    let path = std::env::temp_dir().join(format!("hexcavator-dynamic-{}.json", std::process::id()));
    let path_text = path.to_str().unwrap();
    for (file, ..) in PROGRAMS {
        let (_, _, err) = run(&arguments(file, &["--follow-dynamic", "--save", path_text]));
        assert!(err.contains("wrote the graph"), "{err}");
        let before = json(file, &["--follow-dynamic", "--modules"]);
        let (_, out, _) = hexcavator(&["--json", path_text]);
        let after: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(before["modules"], after["modules"], "{file}");
        let text = |args: &[&str]| hexcavator(args).1;
        assert!(text(&[path_text]).contains(" by name, as it runs:"));
    }
    let whole: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    for (member, wrong, why) in [
        ("dep", Value::from(1000), "a call is of dependency 1000"),
        ("does", "sings".into(), "no thing a call does"),
        ("certainty", "surely".into(), "no way to know a name"),
        ("lookedUpIn", "x".into(), "nothing to look a symbol up in"),
        ("flags", "0x100000000".into(), "no flags"),
    ] {
        let mut damaged = whole.clone();
        damaged["modules"][0]["runTime"]["calls"][0][member] = wrong;
        std::fs::write(&path, damaged.to_string()).unwrap();
        let (code, _, err) = hexcavator(&[path_text]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains(why), "{why}: {err}");
    }
    std::fs::remove_file(&path).ok();
}

/// As text: each call, how its name is known, and what it comes to.
#[test]
fn text() {
    let (_, out, _) = run(&arguments("x64.exe", &["--dynamic"]));
    for line in [
        "[by name, as it runs]",
        "[possibly, by name as it runs]",
        "LoadLibraryA(plugin.dll); found",
        "GetProcAddress(plugin_start) of plugin.dll; found",
        "LoadLibraryExA(flagged.dll, 0x800); not found",
        "LoadLibraryA(?); the name isn't known",
        "GetProcAddress(#7) of the program",
        "GetModuleHandleA(there.dll); nothing read here loads it",
        "first.dll; possible:",
    ] {
        assert!(out.contains(line), "{line}: {out}");
    }
    // One with none says nothing; one without them asked for neither.
    let (_, out, _) = run(&arguments("plugin.dll", &["--dynamic"]));
    assert!(!out.contains("as it runs"), "{out}");
    let (_, out, _) = run(&arguments("x64.exe", &[]));
    assert!(!out.contains("as it runs"), "{out}");
    // As CSV, the symbols looked up are imports of that kind.
    let (_, out, _) = run(&arguments("x64.exe", &["--dynamic", "--csv", "--imports"]));
    assert!(
        out.contains("x64.exe,plugin.dll,run-time,plugin_start,found,,weak"),
        "{out}"
    );
}

/// dyld's variables: given by name, and no others.
#[test]
fn environment() {
    let main = testdata("macho/app/main");
    let root = testdata("macho/sysroot");
    let ask = |variable: &str| {
        hexcavator(&[
            "--sysroot",
            root.to_str().unwrap(),
            "--environment",
            variable,
            main.to_str().unwrap(),
        ])
    };
    let (_, out, _) = ask("DYLD_INSERT_LIBRARIES=/not/there.dylib");
    assert!(
        out.contains("/not/there.dylib  NOT FOUND  [preloaded]"),
        "{out}"
    );
    for wrong in ["DYLD_LIBRARY_PATH", "PATH=/x"] {
        let (code, _, err) = ask(wrong);
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("not <name>=<value>"), "{err}");
    }
}
