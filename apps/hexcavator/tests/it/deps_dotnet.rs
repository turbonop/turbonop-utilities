//! `hexcavator deps` of .NET programs: the library's tests (turbonop-deps')
//! have the rules; these, what the command says of them.

use std::path::PathBuf;

use serde_json::Value;

use crate::deps::{dep, hexcavator, place, testdata};

/// A .NET 8 program and .NET 8, laid out in a directory of the test's own.
struct Program(PathBuf);

impl Program {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("hexcavator-dotnet-{}-{name}", std::process::id()));
        let program = Self(root);
        let shared = "net/shared/Microsoft.NETCore.App/8.0.1";
        for (from, to) in [
            ("nat.dll", "windows/System32/ntdll.dll"),
            ("nat.dll", "net/host/fxr/8.0.1/hostfxr.dll"),
            ("nat.dll", &format!("{shared}/hostpolicy.dll")),
            ("nat.dll", &format!("{shared}/coreclr.dll")),
            ("nat.dll", &format!("{shared}/clrjit.dll")),
            (
                "System.Private.CoreLib.dll",
                &format!("{shared}/System.Private.CoreLib.dll"),
            ),
            (
                "System.Runtime.dll",
                &format!("{shared}/System.Runtime.dll"),
            ),
            ("app.dll", "app/app.dll"),
            ("Lib-1.dll", "app/Lib.dll"),
            ("nat.dll", "app/nat.dll"),
        ] {
            program.put(from, to);
        }
        let framework = br#"{"runtimeOptions": {"framework": {"name": "Microsoft.NETCore.App", "version": "8.0.0"}}}"#;
        std::fs::write(program.0.join("app/app.runtimeconfig.json"), framework).unwrap();
        program
    }

    fn put(&self, fixture: &str, to: &str) {
        let to = self.0.join(to);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(testdata("dotnet").join(fixture), to).unwrap();
    }

    fn path(&self, at: &str) -> String {
        self.0.join(at).to_str().unwrap().to_string()
    }

    fn run(&self, more: &[&str]) -> (i32, String, String) {
        let (windows, net) = (self.path("windows"), self.path("net"));
        let image = self.path("app/app.dll");
        let args = ["--sysroot", &windows, "--dotnet-root", &net];
        hexcavator(&[&args, more, &[&image]].concat())
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

#[test]
fn text() {
    let program = Program::new("text");
    let (code, out, err) = program.run(&["--imports"]);
    assert_eq!(code, 0, "{out}{err}");
    for part in [
        "The program loads: everything it starts with was found.",
        "  [framework]",
        "coreclr.dll  (shared framework)  [the runtime]",
        "System.Runtime.dll  (shared framework)  [.NET assembly]",
        "  [P/Invoke]",
        "nothing  MISSING",
        // An assembly older than was asked for: by the program's first use of it.
        "WRONG VERSION",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
}

/// The same in JSON, saved, and read again; and compared.
#[test]
fn json_and_saved() {
    let program = Program::new("json");
    let read = |(_, out, err): (i32, String, String)| -> Value {
        serde_json::from_str(&out).unwrap_or_else(|e| panic!("{e}: {out}{err}"))
    };
    let g = read(program.run(&["--json"]));
    let (d, framework) = dep(&g, 0, "Microsoft.NETCore.App 8.0.1");
    assert_eq!(
        (&d["kind"], &framework["status"]),
        (&"framework".into(), &"framework".into())
    );
    let (d, lib) = dep(&g, 0, "Lib 2.0.0.0");
    assert_eq!(d["kind"], "assembly-reference");
    assert_eq!(lib["status"], "wrong-version");
    assert_eq!(lib["statusDetail"]["version"], "1.0.0.0");
    assert_eq!(lib["statusDetail"]["wantedVersion"], "2.0.0.0");
    let (d, native) = dep(&g, 0, "nat");
    assert_eq!(
        (&d["kind"], place(native)),
        (&"platform-invoke".into(), "app/nat.dll".into())
    );

    let saved = program.path("graph.json");
    let (_, _, err) = program.run(&["--save", &saved]);
    assert!(std::path::Path::new(&saved).is_file(), "{err}");
    let again = read(hexcavator(&["--json", &saved]));
    for (a, b) in [
        ("modules", "status"),
        ("modules", "statusDetail"),
        ("modules", "how"),
    ] {
        let of = |g: &Value| -> Vec<Value> {
            g[a].as_array()
                .unwrap()
                .iter()
                .map(|m| m[b].clone())
                .collect()
        };
        assert_eq!(of(&again), of(&g), "{b}");
    }
    let kinds = |g: &Value| -> Vec<Value> {
        let deps = g["modules"][0]["deps"].as_array().unwrap();
        deps.iter().map(|d| d["kind"].clone()).collect()
    };
    assert_eq!(kinds(&again), kinds(&g));
    // The library it asks for, put there: that is what differs.
    program.put("Lib-2.dll", "app/Lib.dll");
    let after = program.path("after.json");
    program.run(&["--save", &after]);
    let (_, out, err) = hexcavator(&[&after, "--", &saved]);
    assert!(out.contains("Lib"), "{out}{err}");
    let (_, out, _) = program.run(&["--csv"]);
    assert!(out.contains("Lib.dll"), "{out}");
}

/// What uses each export: types, and functions by P/Invoke.
#[test]
fn exports() {
    let program = Program::new("exports");
    program.put("Lib-2.dll", "app/Lib.dll");
    let (code, out, err) = program.run(&["--exports", "nat.dll"]);
    assert_eq!(code, 0, "{err}");
    let (used, rest) = out.split_once("Not used").unwrap_or((&out, ""));
    assert!(used.contains("ansiA") && used.contains("Lib.dll"), "{out}");
    assert!(!rest.contains("wideW"), "{out}");
    let (_, out, _) = program.run(&["--exports", "Lib.dll"]);
    let (used, rest) = out.split_once("Not used").unwrap_or((&out, ""));
    assert!(used.contains("Lib") && rest.contains("Newer"), "{out}");
}
