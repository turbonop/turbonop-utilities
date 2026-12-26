//! How .NET's runtimes find assemblies and native libraries. Each layout was
//! run (.NET 8, and .NET Framework 4.8), with programs that print where what
//! they loaded came from; here, the same files are laid out with stand-ins
//! of the runtimes (tools/deps/dotnet/build.py), which nothing runs.

use turbonop_deps::{
    DepKind, Found, Graph, ImportStatus, Module, Options, Severity, Status, analyze,
};

use crate::tree::{Tree, loads};

const CONFIGURATION: &str = r#"{"runtimeOptions": {"framework":
    {"name": "Microsoft.NETCore.App", "version": "8.0.0"}}}"#;
/// Where a package's native library for one runtime identifier is.
const NATIVE: &str = "runtimes/win-x64/native";

/// A tree with an x64 Windows, `win`.
fn windows() -> Tree {
    let t = Tree::new("dotnet");
    t.put("nat.dll", &["win/System32/ntdll.dll"]);
    t
}

/// Installs a framework, `version` of .NET's own.
fn install(t: &Tree, version: &str) {
    let place = format!("net/shared/Microsoft.NETCore.App/{version}");
    for name in ["System.Private.CoreLib.dll", "System.Runtime.dll"] {
        t.put(name, &[&format!("{place}/{name}")]);
    }
    for name in ["hostpolicy", "coreclr", "clrjit"] {
        t.put("nat.dll", &[&format!("{place}/{name}.dll")]);
    }
}

/// A program for .NET 8, `app/app.dll`, and .NET 8, in `net`.
fn core() -> Tree {
    let t = windows();
    install(&t, "8.0.1");
    t.put("nat.dll", &["net/host/fxr/9.0.0/hostfxr.dll"])
        .put("app.dll", &["app/app.dll"])
        .write("app/app.runtimeconfig.json", CONFIGURATION.as_bytes());
    t
}

/// A program for .NET Framework, `app/app.exe`, made of the fixture `name`.
fn framework(name: &str) -> Tree {
    let t = windows();
    for (runtime, native) in [("Framework64", "nat.dll"), ("Framework", "nat32.dll")] {
        let place = format!("win/Microsoft.NET/{runtime}/v4.0.30319");
        t.put("mscorlib.dll", &[&format!("{place}/mscorlib.dll")]);
        for part in ["mscoreei", "clr", "clrjit"] {
            t.put(native, &[&format!("{place}/{part}.dll")]);
        }
    }
    t.put("nat.dll", &["win/System32/mscoree.dll"])
        .put("nat32.dll", &["win/SysWOW64/mscoree.dll"])
        .put(name, &["app/app.exe"]);
    t
}

fn options(t: &Tree) -> Options {
    Options {
        sysroot: Some(t.path("win")),
        dirs: vec![t.path("path")],
        dotnet: Some(t.path("net")),
        ..Options::default()
    }
}

/// A `.deps.json` that names a package with `assets` in it.
fn manifest(t: &Tree, assets: &str) {
    let text = format!(
        r#"{{"runtimeTarget": {{"name": "T"}},
  "targets": {{"T": {{"app/1.0.0": {{"runtime": {{"app.dll": {{}}}}}}, "Lib/1.0.0": {{{assets}}}}}}},
  "libraries": {{"Lib/1.0.0": {{"type": "package", "path": "lib/1.0.0"}}}}}}"#
    );
    t.write("app/app.deps.json", text.as_bytes());
}

/// The dependency of module `from` whose name begins with `name`.
fn module<'g>(g: &'g Graph, from: usize, name: &str) -> &'g Module {
    let mut deps = g.modules[from].deps.iter();
    let dep = deps.find(|d| d.name.starts_with(name));
    let dep = dep.unwrap_or_else(|| panic!("no {name}: {:#?}", g.modules[from].deps));
    &g.modules[dep.module]
}

fn app(t: &Tree) -> Graph {
    let name = if t.path("app/app.exe").is_file() {
        "app/app.exe"
    } else {
        "app/app.dll"
    };
    t.analyze(name, &options(t))
}

/// Where the program finds `Lib`.
fn lib(t: &Tree) -> String {
    t.place(module(&app(t), 0, "Lib "))
}

/// Where the program's own methods find the native library `name`.
fn native(t: &Tree, name: &str) -> String {
    t.place(loads(&app(t), 0, name))
}

fn how(m: &Module) -> Found {
    match &m.status {
        Status::Found { how, .. } => *how,
        other => panic!("{other:?}"),
    }
}

fn errors(g: &Graph) -> Vec<&str> {
    let errors = g.problems.iter().filter(|p| p.severity == Severity::Error);
    errors.map(|p| p.message.as_str()).collect()
}

/// The program, its framework, the runtime's own files, and what they refer
/// to: each by its kind.
#[test]
fn a_program() {
    let t = core();
    t.put("Lib-2.dll", &["app/Lib.dll"])
        .put("nat.dll", &["app/nat.dll"]);
    let g = app(&t);
    let kinds: Vec<(&str, DepKind)> = g.modules[0]
        .deps
        .iter()
        .map(|d| (d.name.as_str(), d.kind))
        .collect();
    assert_eq!(
        kinds,
        [
            ("hostfxr.dll", DepKind::Runtime),
            ("Microsoft.NETCore.App 8.0.1", DepKind::Framework),
            ("System.Runtime 8.0.0.0", DepKind::Reference),
            ("Lib 2.0.0.0", DepKind::Reference),
            ("nat", DepKind::PlatformInvoke),
            ("nat.x", DepKind::PlatformInvoke),
            ("onlysystem", DepKind::PlatformInvoke),
        ]
    );
    let shared = "net/shared/Microsoft.NETCore.App/8.0.1";
    let framework = module(&g, 0, "Microsoft.NETCore.App");
    assert_eq!(
        framework.status,
        Status::Framework {
            dir: t
                .path("net")
                .join("shared")
                .join("Microsoft.NETCore.App")
                .join("8.0.1")
        }
    );
    let parts: Vec<String> = framework
        .deps
        .iter()
        .map(|d| t.place(&g.modules[d.module]))
        .collect();
    let expected = ["hostpolicy", "coreclr", "clrjit", "System.Private.CoreLib"];
    assert_eq!(parts, expected.map(|p| format!("{shared}/{p}.dll")));
    assert_eq!(
        t.place(module(&g, 0, "hostfxr")),
        "net/host/fxr/9.0.0/hostfxr.dll"
    );
    let runtime = module(&g, 0, "System.Runtime");
    assert_eq!(how(runtime), Found::SharedFramework);
    assert!(runtime.system);
    assert_eq!(how(module(&g, 0, "Lib")), Found::AppDir);
    // Windows doesn't load an assembly of IL: its import of mscoree.dll
    // isn't one of the process.
    assert!(!g.modules.iter().any(|m| m.name == "mscoree.dll"));
    // The library's own P/Invoke is the same file.
    let own = g.modules.iter().position(|m| m.name == "Lib.dll").unwrap();
    assert_eq!(t.place(loads(&g, own, "nat")), "app/nat.dll");
    assert_eq!(errors(&g), [""; 0]);
}

/// Without a `.deps.json`, every assembly in the program's directory is its;
/// with one, those it names.
#[test]
fn assemblies_of_a_program() {
    let t = core();
    assert_eq!(lib(&t), "Missing");
    assert_eq!(errors(&app(&t)), [""; 0], "it fails when it is first used");
    t.put("Lib-2.dll", &["app/sub/Lib.dll", "app/Lib/Lib.dll"]);
    assert_eq!(lib(&t), "Missing");
    t.put("Lib-2.dll", &["app/Lib.exe"]);
    assert_eq!(lib(&t), "app/Lib.exe");
    t.put("Lib-2.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "app/Lib.dll");

    manifest(&t, "");
    assert_eq!(lib(&t), "Missing");
    let g = app(&t);
    let note = |g: &Graph| g.notes.iter().any(|n| n.contains("doesn't name it"));
    assert!(note(&g), "{:?}", g.notes);
    // By its file's name, not where it is in the package.
    manifest(&t, r#""runtime": {"lib/net8.0/Lib.dll": {}}"#);
    assert_eq!(lib(&t), "app/Lib.dll");
    let t = core();
    manifest(&t, r#""runtime": {"lib/net8.0/Lib.dll": {}}"#);
    t.put(
        "Lib-2.dll",
        &["app/lib/net8.0/Lib.dll", "app/lib/1.0.0/lib/net8.0/Lib.dll"],
    );
    assert_eq!(lib(&t), "Missing");
    // One for a runtime identifier: by its path.
    manifest(
        &t,
        r#""runtimeTargets": {"runtimes/win/lib/Lib.dll": {"rid": "win", "assetType": "runtime"},
           "runtimes/unix/lib/Lib.dll": {"rid": "unix", "assetType": "runtime"}}"#,
    );
    t.put(
        "Lib-2.dll",
        &["app/Lib.dll", "app/runtimes/unix/lib/Lib.dll"],
    );
    assert_eq!(lib(&t), "Missing");
    t.put("Lib-2.dll", &["app/runtimes/win/lib/Lib.dll"]);
    assert_eq!(lib(&t), "app/runtimes/win/lib/Lib.dll");
}

/// `additionalProbingPaths`: the packages there.
#[test]
fn packages() {
    let t = core();
    manifest(&t, r#""runtime": {"lib/net8.0/Lib.dll": {}}"#);
    t.put("Lib-2.dll", &["packages/lib/1.0.0/lib/net8.0/Lib.dll"]);
    let at = serde_json::to_string(&t.path("packages").to_string_lossy()).unwrap();
    let configuration = CONFIGURATION.replace(
        r#"{"runtimeOptions": {"#,
        &format!(r#"{{"runtimeOptions": {{"additionalProbingPaths": [{at}], "#),
    );
    t.write("app/app.runtimeconfig.json", configuration.as_bytes());
    let g = app(&t);
    let m = module(&g, 0, "Lib ");
    assert_eq!(t.place(m), "packages/lib/1.0.0/lib/net8.0/Lib.dll");
    assert_eq!(how(m), Found::PackageDir);
}

/// An older version than was asked for isn't taken, a newer one is.
#[test]
fn versions() {
    let t = core();
    t.put("Lib-1.dll", &["app/Lib.dll"]);
    let g = app(&t);
    let Status::WrongVersion {
        version, wanted, ..
    } = &module(&g, 0, "Lib ").status
    else {
        panic!("{:?}", g.modules);
    };
    assert_eq!((&**version, &**wanted), ("1.0.0.0", "2.0.0.0"));
    let told = |p: &turbonop_deps::Problem| p.message.contains("1.0.0.0");
    assert!(g.problems.iter().any(told), "{:?}", g.problems);
    t.put("Lib-3.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "app/Lib.dll");
    // Another file of that name.
    t.put("User.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "WrongVersion");
    t.put("nat.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "Unreadable");
}

/// Of an assembly that the framework has too, the higher version is taken:
/// by what the `.deps.json` files say.
#[test]
fn a_framework_has_it_too() {
    let of = |t: &Tree| t.place(module(&app(t), 0, "System.Runtime "));
    let t = core();
    let shared = "net/shared/Microsoft.NETCore.App/8.0.1/System.Runtime.dll";
    t.put("System.Runtime.dll", &["app/System.Runtime.dll"]);
    let framework = |version: &str| {
        let text = format!(
            r#"{{"targets": {{"T": {{"F/8.0.1": {{"runtime":
               {{"System.Runtime.dll": {{"assemblyVersion": "8.0.0.0", "fileVersion": "{version}"}},
                 "System.Private.CoreLib.dll": {{}}}}}}}}}}}}"#
        );
        t.write(
            "net/shared/Microsoft.NETCore.App/8.0.1/Microsoft.NETCore.App.deps.json",
            text.as_bytes(),
        );
    };
    framework("8.0.1.0");
    assert_eq!(of(&t), shared, "the program doesn't say which it has");
    let own = |file: &str| {
        manifest(
            &t,
            &format!(
                r#""runtime": {{"System.Runtime.dll":
                   {{"assemblyVersion": "8.0.0.0", "fileVersion": "{file}"}}}}"#
            ),
        );
    };
    own("8.0.0.0");
    assert_eq!(of(&t), shared);
    own("8.0.1.0");
    assert_eq!(of(&t), "app/System.Runtime.dll");
    own("8.0.2.0");
    assert_eq!(of(&t), "app/System.Runtime.dll");
}

/// Which version of a shared framework a program gets, and that without one
/// it doesn't start.
#[test]
fn frameworks() {
    let t = core();
    let framework = |t: &Tree| {
        let g = app(t);
        let mut deps = g.modules[0].deps.iter();
        deps.find(|d| d.kind == DepKind::Framework)
            .unwrap()
            .name
            .clone()
    };
    install(&t, "8.0.10");
    install(&t, "8.1.0");
    install(&t, "9.0.0");
    assert_eq!(framework(&t), "Microsoft.NETCore.App 8.0.10");
    let ask = |version: &str, more: &str| {
        let text = CONFIGURATION.replace("\"8.0.0\"", &format!("\"{version}\"{more}"));
        t.write("app/app.runtimeconfig.json", text.as_bytes());
    };
    ask("7.0.0", r#", "rollForward": "LatestMajor""#);
    assert_eq!(framework(&t), "Microsoft.NETCore.App 9.0.0");
    ask("7.0.0", "");
    let g = app(&t);
    assert_eq!(
        module(&g, 0, "Microsoft.NETCore.App 7.0.0").status.path(),
        None
    );
    let errors = errors(&g);
    assert!(
        errors
            .iter()
            .any(|e| e.contains("Microsoft.NETCore.App 7.0.0")),
        "{errors:?}"
    );
    // No configuration: as it was made for, which is said.
    std::fs::remove_file(t.path("app/app.runtimeconfig.json")).unwrap();
    assert_eq!(framework(&t), "Microsoft.NETCore.App 8.0.10");
    assert!(
        app(&t)
            .notes
            .iter()
            .any(|n| n.contains("runtimeconfig.json"))
    );
}

/// A program that brings its own runtime.
#[test]
fn self_contained() {
    let t = core();
    t.write(
        "app/app.runtimeconfig.json",
        br#"{"runtimeOptions": {"includedFrameworks": [{"name": "Microsoft.NETCore.App", "version": "8.0.1"}]}}"#,
    );
    for name in ["System.Private.CoreLib.dll", "System.Runtime.dll"] {
        t.put(name, &[&format!("app/{name}")]);
    }
    for name in ["hostfxr", "hostpolicy", "coreclr", "clrjit"] {
        t.put("nat.dll", &[&format!("app/{name}.dll")]);
    }
    let g = app(&t);
    assert!(
        !g.modules[0]
            .deps
            .iter()
            .any(|d| d.kind == DepKind::Framework)
    );
    for name in ["hostfxr.dll", "coreclr.dll", "System.Private.CoreLib.dll"] {
        assert_eq!(t.place(loads(&g, 0, name)), format!("app/{name}"));
    }
    assert_eq!(
        t.place(module(&g, 0, "System.Runtime ")),
        "app/System.Runtime.dll"
    );
}

/// The names and directories a native library is looked for by.
#[test]
fn native_libraries() {
    let t = core();
    t.put("Lib-2.dll", &["app/Lib.dll"]);
    assert_eq!(native(&t, "nat"), "Missing");
    // As it is, then with .dll.
    t.put("nat.dll", &["app/nat.x.dll"]);
    assert_eq!(native(&t, "nat.x"), "app/nat.x.dll");
    t.put("nat.dll", &["app/nat.x"]);
    assert_eq!(native(&t, "nat.x"), "app/nat.x");
    // As LoadLibrary does, last; what can't be loaded is passed over.
    t.put("nat.dll", &["path/nat.dll"]);
    assert_eq!(native(&t, "nat"), "path/nat.dll");
    t.put("nat32.dll", &["app/nat.dll"]);
    assert_eq!(native(&t, "nat"), "path/nat.dll");
    t.write("app/nat.dll", b"text");
    assert_eq!(native(&t, "nat"), "path/nat.dll");
    t.put("nat.dll", &["app/nat.dll"]);
    assert_eq!(native(&t, "nat"), "app/nat.dll");
    let t = core();
    t.put("nat32.dll", &["app/nat.dll"]);
    assert_eq!(native(&t, "nat"), "WrongArch");
}

/// The directories of the native libraries that a `.deps.json` names are
/// searched before any other; the program's own only as the assembly's.
#[test]
fn native_libraries_of_packages() {
    let t = core();
    manifest(
        &t,
        r#""runtimeTargets": {
             "runtimes/win-x64/native/other.dll": {"rid": "win-x64", "assetType": "native"},
             "runtimes/win/native/nat.dll": {"rid": "win", "assetType": "native"}}"#,
    );
    t.put(
        "nat.dll",
        &[
            "app/nat.dll",
            "app/runtimes/win/native/nat.dll",
            "app/onlysystem.dll",
        ],
    );
    let g = app(&t);
    assert_eq!(how(loads(&g, 0, "nat")), Found::AssemblyDir);
    // Declared to be the system's: not the assembly's directory.
    assert_eq!(native(&t, "onlysystem"), "Missing");
    t.put("nat.dll", &["path/onlysystem.dll"]);
    assert_eq!(native(&t, "onlysystem"), "Missing");
    t.put("nat.dll", &["win/System32/onlysystem.dll"]);
    assert_eq!(native(&t, "onlysystem"), "win/System32/onlysystem.dll");
    // The nearest identifier's, and whatever else is in its directory.
    t.put(
        "nat.dll",
        &[
            &format!("app/{NATIVE}/other.dll"),
            &format!("app/{NATIVE}/nat.dll"),
        ],
    );
    assert_eq!(native(&t, "nat"), format!("app/{NATIVE}/nat.dll"));
}

/// What a native library that the runtime loaded by its path imports is
/// looked for beside it, not beside the program.
#[test]
fn beside_a_native_library() {
    let t = core();
    manifest(
        &t,
        r#""runtimeTargets": {"runtimes/win-x64/native/nat.dll": {"rid": "win-x64", "assetType": "native"}}"#,
    );
    t.put("needs.dll", &[&format!("app/{NATIVE}/nat.dll")])
        .put("inner.dll", &["app/inner.dll"]);
    let inner = |t: &Tree| {
        let g = app(t);
        let from = g.modules.iter().position(|m| m.name == "nat.dll").unwrap();
        t.place(loads(&g, from, "inner.dll"))
    };
    assert_eq!(inner(&t), "Missing");
    t.put("inner.dll", &["path/inner.dll"]);
    assert_eq!(inner(&t), "path/inner.dll");
    t.put("inner.dll", &[&format!("app/{NATIVE}/inner.dll")]);
    assert_eq!(inner(&t), format!("app/{NATIVE}/inner.dll"));
}

/// A function's names by its characters, and one that isn't there.
#[test]
fn functions() {
    let t = core();
    t.put("nat.dll", &["app/nat.dll"]);
    let g = app(&t);
    let dep = g.modules[0].deps.iter().find(|d| d.name == "nat").unwrap();
    let status = |name: &str| -> Vec<&ImportStatus> {
        let these = dep.imports.iter().filter(|i| i.symbol() == name);
        these.map(|i| &i.status).collect()
    };
    assert_eq!(status("ansi"), [&ImportStatus::Found]);
    // (Once by either spelling, once as written.)
    assert_eq!(
        status("wide"),
        [&ImportStatus::Found, &ImportStatus::Missing]
    );
    assert_eq!(status("#1"), [&ImportStatus::Found]);
    assert_eq!(status("nothing"), [&ImportStatus::Missing]);
    let told = g
        .problems
        .iter()
        .find(|p| p.symbols.iter().any(|s| s.contains("nothing")))
        .unwrap();
    assert_eq!(told.severity, Severity::Warning, "{told:?}");
}

/// A type that the version found hasn't, and one it forwards.
#[test]
fn types() {
    let t = core();
    t.put("User.dll", &["app/User.dll"])
        .put("Lib-3.dll", &["app/Lib.dll"]);
    let user = |t: &Tree| {
        let options = Options {
            program: Some(t.path("app/app.dll")),
            ..options(t)
        };
        t.analyze("app/User.dll", &options)
    };
    let import = |g: &Graph, of: &str, name: &str| {
        let dep = g.modules[0]
            .deps
            .iter()
            .find(|d| d.name.starts_with(of))
            .unwrap();
        dep.imports
            .iter()
            .find(|i| i.symbol() == name)
            .unwrap()
            .status
            .clone()
    };
    let g = user(&t);
    assert_eq!(import(&g, "Lib ", "Newer"), ImportStatus::Found);
    assert_eq!(
        import(&g, "System.Runtime ", "System.Object"),
        ImportStatus::Forwarded("System.Private.CoreLib.System.Object".into())
    );
    // The first version, that says it is the second: its bytes that say so.
    let old = t.fixture("Lib-1.dll");
    let row = [4, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0];
    let at = old.windows(12).position(|w| w == row);
    let at = at.expect("the Assembly table's row");
    let mut old = old;
    old[at + 4] = 2;
    t.write("app/Lib.dll", &old);
    let g = user(&t);
    assert_eq!(import(&g, "Lib ", "Newer"), ImportStatus::Missing);
    assert!(
        g.problems.iter().any(|p| p.symbols == ["Newer"]),
        "{:?}",
        g.problems
    );
}

/// A library alone: which runtime it has is its program's to say.
#[test]
fn a_library() {
    let t = core();
    t.put("standard.dll", &["else/standard.dll"]);
    let g = t.analyze("else/standard.dll", &options(&t));
    assert!(matches!(
        module(&g, 0, "netstandard ").status,
        Status::Unknown { .. }
    ));
    let g = t.analyze(
        "else/standard.dll",
        &Options {
            program: Some(t.path("app/app.dll")),
            ..options(&t)
        },
    );
    assert!(!matches!(
        module(&g, 0, "netstandard ").status,
        Status::Unknown { .. }
    ));
}

/// The native host of a program, and one with its program in it.
#[test]
fn a_host() {
    let t = core();
    t.put("host.exe", &["app/app.exe"])
        .put("Lib-2.dll", &["app/Lib.dll"]);
    let g = app(&t);
    let own = g.modules[0]
        .deps
        .iter()
        .find(|d| d.kind == DepKind::Application)
        .unwrap();
    assert_eq!(t.place(&g.modules[own.module]), "app/app.dll");
    assert_eq!(t.place(module(&g, own.module, "Lib ")), "app/Lib.dll");
}

/// An application in the file of its host: what is in it is taken before
/// what is beside it (as .NET 11's host does, by its trace).
#[test]
fn an_application_in_one_file() {
    for name in ["app.exe", "compressed.exe", "net5.exe", "core3.exe"] {
        let t = windows();
        install(&t, "8.0.1");
        let bundle = t.fixture(&format!("../../clr/bundle/{name}"));
        // (Whatever its file is called.)
        t.put("nat.dll", &["net/host/fxr/9.0.0/hostfxr.dll"])
            .put("Lib-1.dll", &["app/Lib.dll"])
            .write("app/renamed.exe", &bundle);
        let g = t.analyze("app/renamed.exe", &options(&t));
        let own = g.modules[0]
            .deps
            .iter()
            .find(|d| d.kind == DepKind::Application)
            .unwrap();
        let own = own.module;
        let place = |m: usize| t.place(&g.modules[m]).replace('\\', "/");
        assert_eq!(place(own), "app/renamed.exe!/app.dll", "{name}");
        let library = module(&g, own, "Lib ");
        assert_eq!(
            t.place(library).replace('\\', "/"),
            "app/renamed.exe!/Lib.dll"
        );
        assert_eq!(how(library), Found::Bundle);
        assert_eq!(how(module(&g, own, "nat")), Found::Bundle, "{name}");
        let framework = &g.modules[0].deps;
        assert!(framework.iter().any(|d| d.kind == DepKind::Framework));
        assert!(
            !g.notes.iter().any(|n| n.contains("deps.json")),
            "{:?}",
            g.notes
        );
    }
}

/// By its own path: the program is still its host, with what is in it.
#[test]
fn an_assembly_in_the_file_of_a_host() {
    for name in ["app.exe", "compressed.exe", "app-linux", "app-macos"] {
        let t = windows();
        install(&t, "8.0.1");
        let bundle = t.fixture(&format!("../../clr/bundle/{name}"));
        t.put("nat.dll", &["net/host/fxr/9.0.0/hostfxr.dll"])
            .put("Lib-1.dll", &["app/Lib.dll"])
            .write("app/program", &bundle);
        let g = t.analyze("app/program!/app.dll", &options(&t));
        for (dependency, file) in [("Lib ", "Lib.dll"), ("nat", "nat.dll")] {
            let found = module(&g, 0, dependency);
            let place = t.place(found).replace('\\', "/");
            assert_eq!(place, format!("app/program!/{file}"), "{name}");
            assert_eq!(how(found), Found::Bundle, "{name}");
        }
        assert!(
            !g.notes
                .iter()
                .any(|n| n.contains("app.runtimeconfig.json") || n.contains("app.deps.json")),
            "{:?}",
            g.notes
        );
    }
}

/// A host for another system says that its application isn't followed, and
/// what to ask instead.
#[test]
fn a_host_for_another_system() {
    for name in ["app-linux", "app-macos"] {
        let t = Tree::new("dotnet");
        t.write("app/app", &t.fixture(&format!("../../clr/bundle/{name}")));
        let asked = Options {
            symbols: true,
            ..options(&t)
        };
        let g = t.analyze("app/app", &asked);
        let own = module(&g, 0, "app.dll");
        let Status::Unknown { why } = &own.status else {
            panic!("{:?}", own.status);
        };
        assert!(why.replace('\\', "/").contains("app/app!/app.dll"), "{why}");
        // (It is no library of the system's loader, whose symbols are missed.)
        assert!(
            !g.notes.iter().any(|n| n.contains("symbols")),
            "{:?}",
            g.notes
        );
        // (So whether the program has all it needs isn't known either.)
        assert!(g.process.unread.contains(&g.modules[0].deps[0].module));
    }
}

/// One whose list of files is damaged says so.
#[test]
fn a_damaged_application_in_one_file() {
    let t = core();
    let mut bundle = t.fixture("host.exe");
    let marker = [0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38];
    let at = bundle.windows(8).position(|w| w == marker).unwrap();
    bundle[at - 8] = 1;
    t.write("app/app.exe", &bundle);
    let g = app(&t);
    assert!(
        g.notes.iter().any(|n| n.contains("can't be read")),
        "{:?}",
        g.notes
    );
    let is_application = |d: &turbonop_deps::Dep| d.kind == DepKind::Application;
    assert!(!g.modules[0].deps.iter().any(is_application));
}

fn binding(inner: &str) -> String {
    format!(
        r#"<configuration><runtime><assemblyBinding xmlns="urn:schemas-microsoft-com:asm.v1">{inner}</assemblyBinding></runtime></configuration>"#
    )
}

/// A key's token, as names have it: the sample key's.
const TOKEN: &str = "3c2bcf978d667749";

fn dependent(inner: &str) -> String {
    binding(&format!(
        r#"<dependentAssembly><assemblyIdentity name="Lib" publicKeyToken="{TOKEN}" culture="neutral"/>{inner}</dependentAssembly>"#
    ))
}

/// .NET Framework: below the program's directory, by its rules.
#[test]
fn framework_probing() {
    let t = framework("framework.exe");
    let g = app(&t);
    assert_eq!(
        t.place(module(&g, 0, "mscorlib ")),
        "win/Microsoft.NET/Framework64/v4.0.30319/mscorlib.dll"
    );
    assert_eq!(
        t.place(loads(&g, 0, "mscoree.dll")),
        "win/System32/mscoree.dll"
    );
    assert!(matches!(
        module(&g, 0, ".NET Framework 4").status,
        Status::Framework { .. }
    ));
    let config = binding(r#"<probing privatePath="bin;x\y;..\out"/>"#);
    t.put("Lib-net-2.dll", &["app/bin/Lib.dll"]);
    assert_eq!(lib(&t), "Missing");
    t.write("app/app.exe.config", config.as_bytes());
    assert_eq!(lib(&t), "app/bin/Lib.dll");
    t.put("Lib-net-2.dll", &["app/Lib.exe"]);
    assert_eq!(lib(&t), "app/bin/Lib.dll", "a .dll anywhere before an .exe");
    t.put("Lib-net-2.dll", &["app/Lib/Lib.dll"]);
    assert_eq!(lib(&t), "app/Lib/Lib.dll");
    t.put("Lib-net-2.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "app/Lib.dll");
    let t = framework("framework.exe");
    t.write("app/app.exe.config", config.as_bytes())
        .put("Lib-net-2.dll", &["app/x/y/Lib/Lib.dll"]);
    assert_eq!(lib(&t), "app/x/y/Lib/Lib.dll");
    let t = framework("framework.exe");
    t.write("app/app.exe.config", config.as_bytes())
        .put("Lib-net-2.dll", &["out/Lib.dll"]);
    assert_eq!(lib(&t), "Missing", "not below the program's directory");
    // Its native libraries: no name but the one given.
    t.put("nat.dll", &["app/nat.x.dll", "app/nat.dll"]);
    assert_eq!(native(&t, "nat.x"), "Missing");
    assert_eq!(native(&t, "nat"), "app/nat.dll");
}

/// An assembly with a public key: its version exactly, as redirected, from
/// the global assembly cache before the program's directory.
#[test]
fn framework_versions() {
    let t = framework("signed.exe");
    t.put("Lib-signed-1.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "WrongVersion");
    // (The first file found ends the search.)
    t.put("Lib-signed-2.dll", &["app/Lib/Lib.dll"]);
    assert_eq!(lib(&t), "WrongVersion");
    let to_first = r#"<bindingRedirect oldVersion="0.0.0.0-3.0.0.0" newVersion="1.0.0.0"/>"#;
    t.write("app/app.exe.config", dependent(to_first).as_bytes());
    assert_eq!(lib(&t), "app/Lib.dll");
    std::fs::remove_file(t.path("app/app.exe.config")).unwrap();
    t.put("Lib-net-2.dll", &["app/Lib.dll"]);
    assert_eq!(lib(&t), "WrongVersion", "it has no key");
    t.put("Lib-signed-2.dll", &["app/Lib.dll", "app/v2/Lib.dll"]);
    assert_eq!(lib(&t), "app/Lib.dll");
    let base = r#"<codeBase version="2.0.0.0" href="v2/Lib.dll"/>"#;
    t.write("app/app.exe.config", dependent(base).as_bytes());
    assert_eq!(lib(&t), "app/v2/Lib.dll");
    t.write(
        "app/app.exe.config",
        dependent(&base.replace("v2", "v3")).as_bytes(),
    );
    assert_eq!(lib(&t), "Missing", "nor anywhere else");
    let cached = format!("win/Microsoft.NET/assembly/GAC_MSIL/Lib/v4.0_2.0.0.0__{TOKEN}/Lib.dll");
    t.put("Lib-signed-2.dll", &[&cached]);
    let g = app(&t);
    assert_eq!(t.place(module(&g, 0, "Lib ")), cached);
    assert_eq!(how(module(&g, 0, "Lib ")), Found::GlobalAssemblyCache);
}

/// The publisher's policy, in the cache; and a program that says not to
/// heed it.
#[test]
fn framework_policy() {
    let t = framework("signed.exe");
    let cache = "win/Microsoft.NET/assembly/GAC_MSIL";
    t.put("Lib-signed-2.dll", &["app/Lib.dll"]);
    let policy = dependent(r#"<bindingRedirect oldVersion="2.0.0.0" newVersion="1.0.0.0"/>"#);
    t.write(
        &format!("{cache}/policy.2.0.Lib/v4.0_2.0.0.0__{TOKEN}/lib.config"),
        policy.as_bytes(),
    );
    assert_eq!(lib(&t), "WrongVersion");
    let first = format!("{cache}/Lib/v4.0_1.0.0.0__{TOKEN}/Lib.dll");
    t.put("Lib-signed-1.dll", &[&first]);
    assert_eq!(lib(&t), first);
    let without = binding(r#"<publisherPolicy apply="no"/>"#);
    t.write("app/app.exe.config", without.as_bytes());
    assert_eq!(lib(&t), "app/Lib.dll");
}

/// An x86 program's runtime and native libraries are x86's.
#[test]
fn framework_x86() {
    let t = framework("framework-x86.exe");
    t.put("Lib-net-2.dll", &["app/Lib.dll"])
        .put("nat.dll", &["app/nat.dll"]);
    let g = app(&t);
    assert_eq!(
        t.place(module(&g, 0, "mscorlib ")),
        "win/Microsoft.NET/Framework/v4.0.30319/mscorlib.dll"
    );
    assert_eq!(
        t.place(loads(&g, 0, "mscoree.dll")),
        "win/SysWOW64/mscoree.dll"
    );
    assert_eq!(native(&t, "nat"), "WrongArch");
    t.put("nat32.dll", &["app/nat.dll"]);
    assert_eq!(native(&t, "nat"), "app/nat.dll");
}

/// Where there is no Windows, and no .NET Framework, what a program takes of
/// it isn't known to be missing.
#[test]
#[cfg(not(windows))]
fn no_framework_to_look_in() {
    let t = framework("framework.exe");
    let g = analyze(&t.path("app/app.exe"), &Options::default()).unwrap();
    assert_eq!(module(&g, 0, "mscorlib ").status, Status::Unsearched);
}

/// The .NET of another system: its images say its machine with a number of
/// the system's in it, and a program for any processor runs as it.
#[test]
#[cfg(not(windows))]
fn another_system_s() {
    let t = core();
    t.put("Lib-2.dll", &["app/Lib.dll"])
        .write("net/dotnet", b"");
    let core_library = "net/shared/Microsoft.NETCore.App/8.0.1/System.Private.CoreLib.dll";
    let mut image = std::fs::read(t.path(core_library)).unwrap();
    let header = u32::from_le_bytes(image[0x3C..0x40].try_into().unwrap()) as usize;
    let machine = (0x8664u16 ^ 0x7B79).to_le_bytes();
    image[header + 4..header + 6].copy_from_slice(&machine);
    t.write(core_library, &image);
    let options = Options {
        sysroot: None,
        ..options(&t)
    };
    let g = analyze(&t.path("app/app.dll"), &options).unwrap();
    assert_eq!(errors(&g), Vec::<&str>::new());
    let framework = g
        .modules
        .iter()
        .position(|m| matches!(m.status, Status::Framework { .. }));
    let its = module(&g, framework.unwrap(), "System.Private.CoreLib.dll");
    assert_eq!(t.place(its), core_library);
}

/// Nothing is claimed of a system that isn't there, and damaged files are
/// no more than files that say nothing.
#[test]
fn nothing_to_go_by() {
    let t = core();
    let g = analyze(
        &t.path("app/app.dll"),
        &Options {
            sysroot: None,
            ..options(&t)
        },
    )
    .unwrap();
    assert!(!g.modules.is_empty());
    for text in ["", "{", "[]", r#"{"targets": 3, "libraries": []}"#, "// x"] {
        t.write("app/app.deps.json", text.as_bytes())
            .write("app/app.runtimeconfig.json", text.as_bytes());
        app(&t);
    }
}
