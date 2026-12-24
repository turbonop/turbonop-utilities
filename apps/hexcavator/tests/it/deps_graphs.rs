//! `hexcavator deps`' graphs, apart from the files they are of: saved and
//! read again, compared, and as CSV; and searches in an order given.

use std::path::{Path, PathBuf};

use serde_json::Value;

use crate::deps::{dep, graph, hexcavator, id, place, testdata};

/// A directory of a test's own, removed at the end.
struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("hexcavator-graphs-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn path(&self, name: &str) -> String {
        self.0.join(name).to_str().unwrap().to_string()
    }

    fn write(&self, name: &str, data: &[u8]) -> String {
        std::fs::write(self.0.join(name), data).unwrap();
        self.path(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn copy(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let to = to.join(e.file_name());
        if e.path().is_dir() {
            copy(&e.path(), &to);
        } else {
            std::fs::copy(e.path(), to).unwrap();
        }
    }
}

fn json(args: &[&str]) -> Value {
    let (_, out, err) = hexcavator(&[&["--json"], args].concat());
    serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"))
}

fn text(path: PathBuf) -> String {
    path.to_str().unwrap().to_string()
}

/// Each format's program, and its system root.
fn programs() -> [(String, String); 4] {
    let of = |image: &str, root: &str| (text(testdata(image)), text(testdata(root)));
    [
        of("pe/app/app.exe", "pe/windows"),
        of("elf/app/app", "elf/sysroot"),
        of("macho/app/main", "macho/sysroot"),
        of("../four-formats/shop.wasm", "elf/sysroot"),
    ]
}

/// A graph saved says, without its files, all that it did.
#[test]
fn saved_and_read_again() {
    let s = Scratch::new("saved");
    for (image, root) in programs() {
        let saved = s.path("graph.json");
        let (code, _, err) = hexcavator(&["--sysroot", &root, "--save", &saved, &image]);
        assert!(err.contains("wrote the graph"), "{err}");
        let mut before = json(&["--sysroot", &root, "--modules", &image]);
        assert_eq!(before["saved"], false);
        assert_eq!(before["graphVersion"], 2);
        let mut after = json(&[&saved]);
        assert_eq!(after["saved"], true);
        let note = after["notes"].as_array_mut().unwrap().remove(0);
        assert!(note.as_str().unwrap().starts_with("this is a saved graph"));
        // (A list of nothing else is left out.)
        if after["notes"].as_array().unwrap().is_empty() {
            after.as_object_mut().unwrap().remove("notes");
        }
        after["saved"] = false.into();
        // (The system a copy was made of isn't this one's own.)
        before["system"]["own"] = false.into();
        assert_eq!(before, after, "{image}");
        // As text, and with the same exit status.
        let lines = |t: &str| -> Vec<String> {
            t.lines()
                .filter(|l| !l.starts_with("note: this is a saved graph"))
                .map(str::to_string)
                .collect()
        };
        for view in [
            &["--imports"][..],
            &["--modules"],
            &["--protections"],
            &["--csv"],
        ] {
            let of_file = hexcavator(&[view, &["--sysroot", &root, &image]].concat());
            let of_graph = hexcavator(&[view, &[&saved]].concat());
            assert_eq!(lines(&of_file.1), lines(&of_graph.1), "{image} {view:?}");
            assert_eq!((of_file.0, of_graph.0), (code, code));
        }
        // Saved from what was itself saved: no different.
        let again = s.path("again.json");
        hexcavator(&["--save", &again, &saved]);
        assert_eq!(json(&[&again]), json(&[&saved]));
        // --json's answer is one too.
        let plain = json(&["--sysroot", &root, &image]).to_string();
        let plain = s.write("plain.json", plain.as_bytes());
        assert_eq!(
            json(&[&plain])["modules"],
            json(&["--sysroot", &root, &image])["modules"]
        );
    }
    // What can't be asked of one, or doesn't count, is said.
    let saved = s.path("graph.json");
    let (code, _, err) = hexcavator(&["--exports", "x", &saved]);
    assert_eq!(code, 3, "{err}");
    assert!(err.contains("a saved graph"), "{err}");
    let (_, out, _) = hexcavator(&["-L", "x", "--sysroot", "y", &saved]);
    assert!(out.contains("doesn't count (--sysroot, -L)"), "{out}");
}

/// A saved graph is from anywhere: what is wrong with one is said.
#[test]
fn damaged_graphs() {
    let s = Scratch::new("damaged");
    let (image, root) = &programs()[0];
    let whole = json(&["--sysroot", root, "--modules", image]);
    let refused = |v: &Value, why: &str| {
        let path = s.write("graph.json", v.to_string().as_bytes());
        let (code, _, err) = hexcavator(&[&path]);
        assert_eq!(code, 3, "{why}: {err}");
        assert!(
            err.contains(why) && !err.contains("panicked"),
            "{why}: {err}"
        );
    };
    let with = |change: &dyn Fn(&mut Value)| {
        let mut v = whole.clone();
        change(&mut v);
        v
    };
    let none: Value = serde_json::json!({});
    refused(&none, "not a saved dependency graph");
    refused(&with(&|v| v["graphVersion"] = 3.into()), "of version 3");
    refused(&with(&|v| v["graphVersion"] = "x".into()), "not a saved");
    refused(
        &with(&|v| v["modules"] = Value::Array(vec![])),
        "no modules",
    );
    refused(
        &with(&|v| v["modules"][1]["id"] = 7.into()),
        "says that it is 7",
    );
    refused(
        &with(&|v| v["modules"][0]["deps"][0]["module"] = 99.into()),
        "no module 99",
    );
    refused(
        &with(&|v| v["modules"][0]["deps"][0]["kind"] = "x".into()),
        "kind of dependency",
    );
    refused(
        &with(&|v| v["modules"][0]["path"] = Value::Null),
        "has no path",
    );
    refused(
        &with(&|v| v["modules"][0]["how"] = "x".into()),
        "way to find a file",
    );
    refused(
        &with(&|v| v["modules"][0]["status"] = "x".into()),
        "module's status",
    );
    refused(
        &with(&|v| v["modules"][0]["facts"]["sha256"] = "00".into()),
        "SHA-256",
    );
    refused(
        &with(&|v| v["problems"][0]["module"] = 99.into()),
        "no module 99",
    );
    refused(
        &with(&|v| v["process"]["startup"] = vec![99].into()),
        "no module 99",
    );
    refused(
        &with(&|v| v["process"]["protections"][0]["verdict"] = "x".into()),
        "no verdict",
    );
    refused(
        &with(&|v| v["process"]["protections"][0]["without"][0]["module"] = 99.into()),
        "no module 99",
    );
    // Cut short, anywhere: an error, and no panic.
    let bytes = whole.to_string().into_bytes();
    for at in (1..bytes.len()).step_by(bytes.len() / 40) {
        let path = s.write("cut.json", &bytes[..at]);
        let (code, _, err) = hexcavator(&[&path]);
        assert_eq!(code, 3, "{at}: {err}");
        assert!(!err.contains("panicked"), "{err}");
    }
}

/// A long chain of modules is walked without recursion; more of them than a
/// search reads, or ways longer than it finds, are refused.
#[test]
fn deep_graphs() {
    let s = Scratch::new("deep");
    let chain = |n: usize, reasons: usize| {
        let mut out = String::from(
            "{\"graphVersion\":1,\"sysroot\":null,\"problems\":[],\"notes\":[],\"modules\":[",
        );
        for i in 0..n {
            let deps = if i + 1 < n {
                format!(
                    "{{\"name\":\"m{}\",\"kind\":\"import\",\"module\":{},\"imports\":[]}}",
                    i + 1,
                    i + 1
                )
            } else {
                String::new()
            };
            out.push_str(&format!(
                "{}{{\"id\":{i},\"name\":\"m{i}\",\"status\":\"unsearched\",\"path\":null,\"how\":null,\
                 \"detail\":null,\"format\":\"PE\",\"arch\":null,\"depth\":{i},\"system\":false,\
                 \"followed\":true,\"exports\":0,\"byProcessor\":[],\"deps\":[{deps}],\"unresolved\":[]}}",
                if i > 0 { "," } else { "" }
            ));
        }
        let last = n - 1;
        let reason = format!("{{\"module\":{last},\"why\":\"\",\"prevents\":true}}");
        let reasons = vec![reason; reasons].join(",");
        out.push_str(&format!(
            "],\"process\":{{\"program\":true,\"startup\":[0],\"unread\":[],\"unfollowed\":[],\
             \"requirements\":[],\"protections\":[{{\"key\":\"k\",\"name\":\"n\",\"verdict\":\"no\",\
             \"why\":\"w\",\"later\":null,\"without\":[{reasons}]}}]}}}}"
        ));
        s.write("graph.json", out.as_bytes())
    };
    let (code, out, err) = hexcavator(&[&chain(4096, 1)]);
    assert_eq!(code, 0, "{err}");
    assert!(out.contains("m4095"));
    let (code, _, err) = hexcavator(&[&chain(4098, 1)]);
    assert_eq!(code, 3);
    assert!(err.contains("the most a search reads"), "{err}");
    let (code, _, err) = hexcavator(&[&chain(4096, 2000)]);
    assert_eq!(code, 3);
    assert!(err.contains("ways"), "{err}");
}

/// Two builds, or two machines: what differs, and nothing else.
#[test]
fn compared() {
    let s = Scratch::new("compared");
    let (image, root) = &programs()[0];
    let saved = s.path("before.json");
    hexcavator(&["--sysroot", root, "--save", &saved, image]);
    // The same, though elsewhere on this machine: nothing.
    copy(&testdata("pe"), &s.0.join("pe"));
    let (image, root) = (s.path("pe/app/app.exe"), s.path("pe/windows"));
    let compare =
        |more: &[&str]| hexcavator(&[more, &["--sysroot", &root, &image, "--", &saved]].concat());
    let (code, out, err) = compare(&[]);
    assert_eq!(code, 0, "{out}{err}");
    assert!(out.contains("Nothing differs."), "{out}");
    // The library that was missing is there (whatever it is); the helper is
    // another file; the API set's host is gone.
    std::fs::copy(s.path("pe/app/kernel32.dll"), s.path("pe/app/gone.dll")).unwrap();
    let mut helper = std::fs::read(s.path("pe/app/helper.dll")).unwrap();
    helper.push(0);
    s.write("pe/app/helper.dll", &helper);
    std::fs::remove_file(s.path("pe/windows/System32/apihost.dll")).unwrap();
    let (code, out, err) = compare(&["--json"]);
    assert_eq!(code, 1, "{err}");
    let v: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["differs"], true);
    assert_eq!(v["before"]["saved"], true);
    let changed = |name: &str, what: &str| {
        let of = v["changed"].as_array().unwrap().iter();
        let of = of.filter(|c| c["name"] == name);
        of.flat_map(|c| c["differences"].as_array().unwrap())
            .find(|d| d["what"] == what)
            .map(|d| (d["old"].clone(), d["new"].clone()))
    };
    assert_eq!(
        changed("gone.dll", "place"),
        Some(("not found".into(), "{program}/gone.dll".into())),
        "{v:#}"
    );
    assert_eq!(changed("helper.dll", "place"), None, "{v:#}");
    let (before, after) = changed("helper.dll", "size").unwrap();
    assert_ne!(before, after);
    assert!(changed("helper.dll", "contents").is_some());
    let only = |list: &str| -> Vec<&str> {
        let list = v[list].as_array().unwrap().iter();
        list.map(|m| m["name"].as_str().unwrap()).collect()
    };
    // (kernel32 forwards to the host too: that names it still.)
    assert_eq!(only("removed"), Vec::<&str>::new());
    assert!(changed("apihost.dll", "place").is_some());
    assert_eq!(only("added"), ["api-ms-win-test-l1-1-0.dll"]);
    assert_eq!(v["added"][0]["loadedBy"][0], "app.exe");
    let missing = |list: &str| -> Vec<String> {
        let list = v[list].as_array().unwrap().iter();
        list.map(|s| {
            format!(
                "{} {}",
                s["importer"].as_str().unwrap(),
                s["name"].as_str().unwrap()
            )
        })
        .collect()
    };
    assert!(
        missing("newlyMissing").contains(&"helper.dll FwdTarget".to_string()),
        "{v:#}"
    );
    // As text and CSV, the same.
    let (_, out, _) = compare(&[]);
    for says in [
        "Only after:",
        "Not the same:",
        "Imports newly missing:",
        "FwdTarget",
    ] {
        assert!(out.contains(says), "{says}: {out}");
    }
    let (code, out, _) = compare(&["--csv"]);
    assert_eq!(code, 1);
    assert!(out.starts_with("Of,Name,What,Before,After\n"), "{out}");
    assert!(
        out.contains("module,gone.dll,place,not found,{program}/gone.dll\n"),
        "{out}"
    );
    // The other way round: no longer missing.
    let (_, out, _) = hexcavator(&["--sysroot", &root, "--json", &saved, "--", &image]);
    let v: Value = serde_json::from_str(&out).unwrap();
    assert!(
        v["noLongerMissing"].to_string().contains("FwdTarget"),
        "{v:#}"
    );
    // Not checked in one: that isn't "no longer missing".
    let (_, out, _) = compare(&["--json", "--no-symbols"]);
    let v: Value = serde_json::from_str(&out).unwrap();
    let resolved = v["noLongerMissing"].to_string();
    assert!(!resolved.contains("NoSuchFunction"), "{resolved}");
    assert!(v["notes"].to_string().contains("weren't checked"), "{v:#}");
}

/// A protection a changed library takes away.
#[test]
fn compared_protections() {
    let s = Scratch::new("protections");
    let of = |name: &str| text(testdata(&format!("process/pe/{name}")));
    let args = |image: &str| {
        let v = json(&[image, "--", &of("main.exe")]);
        let list = v["protections"].as_array().unwrap().iter();
        list.map(|p| p["key"].as_str().unwrap().to_string())
            .collect::<Vec<_>>()
    };
    assert!(args(&of("unmarked.exe")).contains(&"control-flow-guard".to_string()));
    assert!(args(&of("main.exe")).is_empty());
    drop(s);
}

#[test]
fn csv() {
    let (image, root) = &programs()[1];
    let (_, out, _) = hexcavator(&["--sysroot", root, "--csv", image]);
    let modules = json(&["--sysroot", root, image]);
    assert_eq!(
        out.lines().count(),
        modules["modules"].as_array().unwrap().len() + 1
    );
    assert!(out.starts_with("Module,Need,Status,"), "{out}");
    let (image, root) = &programs()[0];
    let (_, out, _) = hexcavator(&["--sysroot", root, "--csv", "--imports", image]);
    assert!(
        out.contains("helper.dll,kernel32.dll,import,NoSuchFunction,missing,,\n"),
        "{out}"
    );
}

/// A search order: from a file, from the command line, and written.
#[test]
fn orders() {
    let s = Scratch::new("orders");
    let (image, root) = &programs()[0];
    copy(&testdata("pe/app"), &s.0.join("private"));
    // (Relative to its own directory.)
    let order = s.write(
        "order.txt",
        b"version 1\nknown-dlls\ndirectory private\ndefault\n",
    );
    let g = graph("pe/app/app.exe", "pe/windows", &["--order", &order]);
    let (_, helper) = dep(&g, 0, "helper.dll");
    assert_eq!(helper["how"], "the search order's directory");
    assert_eq!(place(helper), "private/helper.dll");
    let (_, kernel) = dep(&g, 0, "kernel32.dll");
    assert_eq!(place(kernel), "System32/kernel32.dll");
    let steps: Vec<&Value> = g["searched"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| &s["step"])
        .collect();
    assert_eq!(
        steps[..3],
        [&"known-dlls".into(), &Value::Null, &"assemblies".into()]
    );
    // What if it came before everything?
    let first = format!("directory {}", s.path("private"));
    let g = graph(
        "pe/app/app.exe",
        "pe/windows",
        &["--search", &first, "--search", "default"],
    );
    let (_, kernel) = dep(&g, 0, "kernel32.dll");
    assert_eq!(place(kernel), "private/kernel32.dll");
    // The one in effect, written, finds the same.
    let written = s.path("written.txt");
    let more = [
        "--search",
        &first,
        "--search",
        "default",
        "--save-order",
        &written,
    ];
    graph("pe/app/app.exe", "pe/windows", &more);
    let again = graph("pe/app/app.exe", "pe/windows", &["--order", &written]);
    assert_eq!(g["modules"], again["modules"]);
    assert_eq!(id(&again["modules"][0]["id"]), 0);
    // What is no order, or not this format's.
    for (args, code, why) in [
        (&["--search", "nowhere"][..], 2, "no step"),
        (&["--search", "rpath"], 2, "no step of a search for PE"),
        (&["--search", "default", "--order", &order], 2, "not both"),
        (&["--order", image], 3, "app.exe"),
        (&["--order", "nonesuch.txt"], 3, "nonesuch.txt"),
    ] {
        let (got, _, err) = hexcavator(&[args, &["--sysroot", root, image]].concat());
        assert_eq!(got, code, "{args:?}: {err}");
        assert!(err.contains(why), "{args:?}: {err}");
    }
}

/// The first version, whose members had other names, is read still. (Made of testdata/deps/pe, its paths shortened.)
#[test]
fn version_1_is_read() {
    let saved = text(testdata("saved-graph.json"));
    let (code, out, err) = hexcavator(&["--problems", &saved]);
    assert_eq!(code, 1, "{err}");
    assert!(
        out.contains("gone.dll (loaded by helper.dll): not found"),
        "{out}"
    );
    // By its own names, and this version's for the same.
    let v1: Value = serde_json::from_slice(&std::fs::read(&saved).unwrap()).unwrap();
    let v2 = json(&[&saved]);
    assert_eq!(
        (&v1["graphVersion"], &v2["graphVersion"]),
        (&1.into(), &2.into())
    );
    let modules = |v: &Value| v["modules"].as_array().unwrap().clone();
    let (old, new) = (modules(&v1), modules(&v2));
    assert_eq!(old.len(), new.len());
    for (old, new) in old.iter().zip(&new) {
        for (was, is) in [("exports", "exportCount"), ("detail", "statusDetail")] {
            if was == "exports" || old[was]["known"].is_null() {
                assert_eq!(old[was], new[is], "{new}");
            } else {
                assert_eq!(old[was]["known"], new[is]["schemaFound"], "{new}");
            }
        }
        if !old["facts"].is_null() {
            for (was, is) in [
                ("fileSize", "file"),
                ("imageSize", "vm"),
                ("linked", "linkTime"),
                ("symbols", "symbolFiles"),
                ("sha256", "sha256"),
            ] {
                assert_eq!(old["facts"][was], new["facts"][is], "{new}");
            }
        }
        let status = new["status"].as_str().unwrap();
        let was = old["status"].as_str().unwrap();
        assert_eq!(status.replace('-', ""), was.to_lowercase());
    }
    // Its words of more than one are read, and written as they are now.
    let s = Scratch::new("first-version");
    for (was, is) in [
        ("wrongArch", "wrong-architecture"),
        ("apiSet", "api-set"),
        ("apiSetHostMissing", "api-set-host-missing"),
        ("sharedCache", "shared-cache"),
    ] {
        let mut v = v1.clone();
        v["modules"][3]["status"] = was.into();
        let path = s.write("graph.json", v.to_string().as_bytes());
        let read = json(&[&path]);
        assert_eq!(read["modules"][3]["status"], is);
        assert_eq!(
            read["modules"][3]["deps"][0]["imports"][0]["status"],
            "broken-forwarder"
        );
    }
}
