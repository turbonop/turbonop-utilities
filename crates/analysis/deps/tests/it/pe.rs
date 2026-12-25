//! Windows' loader's rules. Each was seen on Windows 11, with programs and
//! DLLs laid out as here.

use turbonop_deps::process::Place;
use turbonop_deps::{Built, DepKind, Found, Graph, ImportStatus, Options, Severity, Status};

use crate::tree::{Tree, loads};

/// A DLL for x86, from the other tests' images.
const X86: &str = "../../pe/windows/SysWOW64/kernel32.dll";
const SCHEMA: &str = "../../pe/windows/System32/apisetschema.dll";

/// A tree with a Windows directory, `win`, that has an API set schema.
fn tree() -> Tree {
    let t = Tree::new("search/pe");
    t.put(SCHEMA, &["win/System32/apisetschema.dll"]);
    t
}

fn options(t: &Tree) -> Options {
    Options {
        sysroot: Some(t.path("win")),
        dirs: vec![t.path("path")],
        ..Options::default()
    }
}

fn analyze(t: &Tree, image: &str) -> Graph {
    t.analyze(image, &options(t))
}

/// Where `app/main.exe` finds `who.dll`.
fn who(t: &Tree) -> String {
    let g = analyze(t, "app/main.exe");
    t.place(loads(&g, 0, "who.dll"))
}

/// Where module `from` (a DLL's name) of `app/main.exe` finds `who.dll`.
fn who_of(t: &Tree, from: &str) -> String {
    let g = analyze(t, "app/main.exe");
    let m = g.modules.iter().position(|m| m.name == from).unwrap();
    t.place(loads(&g, m, "who.dll"))
}

fn errors(g: &Graph) -> Vec<&str> {
    g.problems
        .iter()
        .filter(|p| p.severity == Severity::Error)
        .map(|p| p.message.as_str())
        .collect()
}

/// The fixture `name`, with `who.dll` in it another name.
fn renamed(t: &Tree, name: &str, to: &str) -> Vec<u8> {
    let mut data = t.fixture(name);
    let from = b"who.dll\0";
    let at = data.windows(8).position(|w| w == from).unwrap();
    data[at..at + 8].fill(0);
    data[at..at + to.len()].copy_from_slice(to.as_bytes());
    data
}

/// A manifest of `inside`.
fn assembly(inside: &str) -> String {
    format!(
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">{inside}</assembly>"
    )
}

fn identity(name: &str, version: &str) -> String {
    format!(
        "<assemblyIdentity type=\"win32\" name=\"{name}\" version=\"{version}\" processorArchitecture=\"amd64\"/>"
    )
}

fn depends(more: &str, name: &str, version: &str) -> String {
    format!(
        "<dependency{more}><dependentAssembly>{}</dependentAssembly></dependency>",
        identity(name, version)
    )
}

/// The assembly `Asm` 1.0.0.0, with who.dll.
fn asm() -> String {
    assembly(&(identity("Asm", "1.0.0.0") + "<file name=\"who.dll\"/>"))
}

#[test]
fn directories_in_order() {
    let t = tree();
    let places = [
        "app/who.dll",
        "win/System32/who.dll",
        "win/System/who.dll",
        "win/who.dll",
        "path/who.dll",
    ];
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &places);
    for place in places {
        assert_eq!(who(&t), place);
        std::fs::remove_file(t.path(place)).unwrap();
    }
    let g = analyze(&t, "app/main.exe");
    let Status::Missing { tried } = &loads(&g, 0, "who.dll").status else {
        panic!("found");
    };
    assert_eq!(tried.len(), places.len());
    assert_eq!(errors(&g), ["who.dll (loaded by main.exe): not found"]);
}

/// Another machine's DLL is passed over; what is no image is not.
#[test]
fn what_ends_the_search() {
    let t = tree();
    t.put("plain.exe", &["app/main.exe"])
        .put(X86, &["app/who.dll"])
        .put("who.dll", &["win/System32/who.dll"]);
    assert_eq!(who(&t), "win/System32/who.dll");
    std::fs::remove_file(t.path("win/System32/who.dll")).unwrap();
    assert_eq!(who(&t), "WrongArch");
    t.put("who.dll", &["win/System32/who.dll"]);
    t.write("app/who.dll", b"not an image");
    assert_eq!(who(&t), "Unreadable");
    std::fs::remove_file(t.path("app/who.dll")).unwrap();
    std::fs::create_dir(t.path("app/who.dll")).unwrap();
    assert_eq!(who(&t), "Unreadable");
}

#[test]
fn names() {
    let t = tree();
    t.put("who.dll", &["app/who.dll", "app/who", "app/x/w.dll"]);
    for (name, place) in [
        ("who", "app/who.dll"),
        ("WHO", "app/who.dll"),
        ("who.", "app/who"),
        ("x\\w.dll", "app/x/w.dll"),
        ("x\\w", "app/x/w.dll"),
    ] {
        t.write("app/main.exe", &renamed(&t, "plain.exe", name));
        let g = analyze(&t, "app/main.exe");
        // (As the file system has it.)
        let found = t.place(loads(&g, 0, name)).to_lowercase();
        assert_eq!(found, place, "{name}");
    }
    // One with a period in it has its extension; a path isn't looked for.
    t.write("app/main.exe", &renamed(&t, "plain.exe", "a.b"));
    let g = analyze(&t, "app/main.exe");
    let Status::Missing { tried } = &loads(&g, 0, "a.b").status else {
        panic!("found");
    };
    assert!(tried[0].ends_with("a.b"), "{tried:?}");
    for path in ["..\\w", "\\w.dll", "C:w.dll", "\\\\a\\b"] {
        t.write("app/main.exe", &renamed(&t, "plain.exe", path));
        let g = analyze(&t, "app/main.exe");
        assert_eq!(
            errors(&g),
            [format!(
                "{path} (loaded by main.exe): not looked for: a path, where a name should be"
            )]
        );
    }
}

/// `<program>.local`: before the program's directory, for what is imported,
/// unless there is a manifest.
#[test]
fn local_directory() {
    let t = tree();
    t.put("who.dll", &["app/who.dll", "app/main.exe.local/who.dll"]);
    t.put("delay.exe", &["app/main.exe"]);
    assert_eq!(who(&t), "app/who.dll");
    t.put("plain.exe", &["app/main.exe"]);
    assert_eq!(who(&t), "app/main.exe.local/who.dll");
    t.write("app/main.exe.manifest", assembly("").as_bytes());
    assert_eq!(who(&t), "app/who.dll");
}

/// `/DEPENDENTLOADFLAG`: the module's own imports only, by its flags'
/// directories only.
#[test]
fn dependent_load_flags() {
    let t = tree();
    t.put("flags-800.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll", "path/who.dll"]);
    assert_eq!(who(&t), "Missing");
    t.put("who.dll", &["win/System32/who.dll"]);
    assert_eq!(who(&t), "win/System32/who.dll");

    t.put("mid.exe", &["app/main.exe"]);
    for (middle, places) in [
        // Its own directory, and no other.
        ("mid-100.dll", &["path/who.dll", "Missing"][..]),
        ("mid-200.dll", &["app/who.dll", "Missing"]),
        ("mid-800.dll", &["win/System32/who.dll", "Missing"]),
        (
            "mid-1000.dll",
            &["app/who.dll", "win/System32/who.dll", "Missing"],
        ),
        // (None: the program's, not its own first.)
        (
            "mid.dll",
            &["app/who.dll", "win/System32/who.dll", "path/who.dll"],
        ),
    ] {
        t.put(middle, &["path/mid.dll"]).put(
            "who.dll",
            &["app/who.dll", "win/System32/who.dll", "path/who.dll"],
        );
        for place in places {
            assert_eq!(who_of(&t, "mid.dll"), *place, "{middle}");
            std::fs::remove_file(t.path(place)).ok();
        }
    }
}

/// A DLL of the name loaded already is the one, wherever a module's flags
/// say to look; but one that loads later isn't there yet.
#[test]
fn loaded_already() {
    let t = tree();
    t.put("mid-800.dll", &["app/mid.dll"])
        .put("who.dll", &["app/who.dll"])
        .put("who-mid.exe", &["app/main.exe"]);
    assert_eq!(who_of(&t, "mid.dll"), "app/who.dll");
    t.put("mid-who.exe", &["app/main.exe"]);
    assert_eq!(who_of(&t, "mid.dll"), "Missing");
}

/// An API set's host is the system directory's; a set without one is an
/// error, unless delay-loaded; a name that is no set's is a DLL's.
#[test]
fn api_sets() {
    let t = tree();
    let name = API_SET;
    t.put("api.exe", &["app/main.exe"])
        .put("who.dll", &["app/apihost.dll", &format!("app/{name}")]);
    let g = analyze(&t, "app/main.exe");
    assert!(matches!(
        &loads(&g, 0, name).status,
        Status::ApiSetHostMissing { host, .. } if host == "apihost.dll"
    ));
    t.put("who.dll", &["win/System32/apihost.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert_eq!(t.place(loads(&g, 0, name)), "win/System32/apihost.dll");

    // (A set, of no host.)
    let without = "ext-ms-win-test-l1-1-0.dll";
    for (fixture, severity) in [
        ("api.exe", Severity::Error),
        ("api-delay.exe", Severity::Warning),
    ] {
        t.write("app/main.exe", &patched(&t, fixture, without));
        t.put("who.dll", &[&format!("app/{without}")]);
        let g = analyze(&t, "app/main.exe");
        assert_eq!(
            loads(&g, 0, without).status,
            Status::ApiSet {
                host: None,
                known: true
            }
        );
        assert_eq!(g.problems[0].severity, severity, "{fixture}");
    }
    // (A part of Windows installed since gives the set a host.)
    let host = "apihost.dll";
    let mut extension = t.fixture(SCHEMA);
    let at = turbonop_pe_image::ImageFile::parse(&extension)
        .unwrap()
        .sections()
        .iter()
        .find(|s| s.raw_name() == b".apiset")
        .unwrap()
        .pointer_to_raw_data
        .get();
    let at = usize::try_from(at).unwrap();
    let set = without.strip_suffix(".dll").unwrap();
    let words = [
        0x2_0007,
        0,
        0,
        20,
        1 << 16,
        56,
        40,
        1 << 16 | set.len(),
        0,
        0x1000,
        56 + set.len(),
        0,
        host.len(),
        0,
    ];
    let mut data: Vec<u8> = words
        .iter()
        .flat_map(|w| u32::try_from(*w).unwrap().to_le_bytes())
        .collect();
    data.extend(set.as_bytes());
    data.extend(host.encode_utf16().flat_map(u16::to_le_bytes));
    extension[at..at + data.len()].copy_from_slice(&data);
    t.write(
        "win/System32/01234567-89ab-cdef-0123-456789abcdef_Test.dll",
        &extension,
    );
    t.write("app/main.exe", &patched(&t, "api.exe", without));
    let g = analyze(&t, "app/main.exe");
    assert_eq!(
        t.place(loads(&g, 0, without)),
        format!("win/System32/{host}")
    );
    // (None the schema has.)
    let other = "api-ms-win-none-l1-1-0.dll";
    t.write("app/main.exe", &patched(&t, "api.exe", other));
    t.put("who.dll", &[&format!("app/{other}")]);
    let g = analyze(&t, "app/main.exe");
    assert_eq!(t.place(loads(&g, 0, other)), format!("app/{other}"));
}

/// The API set some fixtures import.
const API_SET: &str = "api-ms-win-test-l1-1-0.dll";

/// A fixture that imports an API set, importing `to` in its place.
fn patched(t: &Tree, fixture: &str, to: &str) -> Vec<u8> {
    let mut data = t.fixture(fixture);
    let at = data
        .windows(API_SET.len())
        .position(|w| w == API_SET.as_bytes())
        .unwrap();
    let mut name = to.as_bytes().to_vec();
    name.resize(API_SET.len(), 0);
    data[at..at + name.len()].copy_from_slice(&name);
    data
}

/// A known DLL is the system's, though there is one beside the program:
/// those the registry's list names, and those that come with them.
#[test]
fn known_dlls() {
    let t = tree();
    for (name, known) in [
        ("ole32.dll", true),
        ("wintrust.dll", true),
        ("crypt32.dll", true),
        ("ucrtbase.dll", true),
        ("version.dll", false),
    ] {
        t.write("app/main.exe", &patched(&t, "api.exe", name));
        let places = [format!("app/{name}"), format!("win/System32/{name}")];
        t.put("who.dll", &[&places[0], &places[1]]);
        let g = analyze(&t, "app/main.exe");
        assert_eq!(t.place(loads(&g, 0, name)), places[usize::from(known)]);
    }
}

/// Which of an image's manifests counts. (As Windows 11 24H2 has it, tried
/// with programs of our own: a program's is its first alone.)
#[test]
fn manifests() {
    let t = tree();
    t.put("who.dll", &["app/who.dll", "app/Asm/who.dll"])
        .write("app/Asm/Asm.manifest", asm().as_bytes());
    for (fixture, place) in [
        ("manifest1.exe", "app/Asm/who.dll"),
        ("manifest2.exe", "app/who.dll"),
        ("manifest3.exe", "app/who.dll"),
        ("plain.exe", "app/who.dll"),
    ] {
        t.put(fixture, &["app/main.exe"]);
        assert_eq!(who(&t), place, "{fixture}");
    }
    // One beside it, but only without one embedded.
    t.write(
        "app/main.exe.manifest",
        assembly(&depends("", "Asm", "1.0.0.0")).as_bytes(),
    );
    assert_eq!(who(&t), "app/Asm/who.dll");
    t.put("manifest1.exe", &["app/main.exe"]).write(
        "app/main.exe.manifest",
        assembly(&depends("", "None", "1.0.0.0")).as_bytes(),
    );
    assert_eq!(who(&t), "app/Asm/who.dll");
    std::fs::remove_file(t.path("app/main.exe.manifest")).unwrap();

    // A DLL's: its second only, its assemblies beside it; before the
    // program's.
    t.put("mid.exe", &["app/main.exe"])
        .put("mid-manifest1.dll", &["app/mid.dll"]);
    assert_eq!(who_of(&t, "mid.dll"), "app/who.dll");
    t.put("mid-manifest2.dll", &["app/mid.dll"]);
    assert_eq!(who_of(&t, "mid.dll"), "app/Asm/who.dll");
    std::fs::remove_file(t.path("app/mid.dll")).unwrap();
    t.put("mid-manifest2.dll", &["path/mid.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert_eq!(
        errors(&g),
        ["Asm 1.0.0.0 (loaded by mid.dll): not found"],
        "(not the program's directory)"
    );
    t.put("who.dll", &["path/Asm/who.dll"])
        .write("path/Asm/Asm.manifest", asm().as_bytes());
    assert_eq!(who_of(&t, "mid.dll"), "path/Asm/who.dll");
    // The program's counts for its DLLs too.
    t.put("mid.dll", &["app/mid.dll"]).write(
        "app/main.exe.manifest",
        assembly(&depends("", "Asm", "1.0.0.0")).as_bytes(),
    );
    assert_eq!(who_of(&t, "mid.dll"), "app/Asm/who.dll");
}

/// Assemblies beside the program: the exact version, the files the manifest
/// names (there or not at all), those of the assemblies it depends on.
#[test]
fn private_assemblies() {
    let t = tree();
    let needs = |list: &str| {
        t.write("app/main.exe.manifest", assembly(list).as_bytes());
    };
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll", "app/Asm/who.dll"])
        .write("app/Asm/Asm.manifest", asm().as_bytes());
    needs(&depends("", "Asm", "1.0.0.1"));
    let g = analyze(&t, "app/main.exe");
    assert_eq!(errors(&g), ["Asm 1.0.0.1 (loaded by main.exe): not found"]);
    needs(&depends(" optional=\"yes\"", "Asm", "1.0.0.1"));
    let g = analyze(&t, "app/main.exe");
    assert!(errors(&g).is_empty(), "{:?}", g.problems);
    assert_eq!(
        g.modules[0].deps[0].kind,
        DepKind::OptionalAssembly,
        "{:?}",
        g.modules[0].deps
    );
    assert_eq!(who(&t), "app/who.dll");
    // (Its name in any case, wherever the files are.)
    needs(&depends("", "ASM", "1.0.0.0"));
    assert_eq!(who(&t).to_lowercase(), "app/asm/who.dll");
    // In its DLL, by any ID, before one beside it.
    t.put("asm-manifest3.dll", &["app/Asm/Asm.dll"]).write(
        "app/Asm/Asm.manifest",
        assembly(&identity("Asm", "1.0.0.0")).as_bytes(),
    );
    assert_eq!(who(&t).to_lowercase(), "app/asm/who.dll");
    std::fs::remove_file(t.path("app/Asm/Asm.dll")).unwrap();
    assert_eq!(who(&t), "app/who.dll", "(its manifest has no files)");
    // Of the type that is asked for: none is one of its own.
    let untyped = |s: String| s.replace(" type=\"win32\"", "");
    let missing = ["Asm 1.0.0.0 (loaded by main.exe): not found"];
    t.write("app/Asm/Asm.manifest", untyped(asm()).as_bytes());
    needs(&depends("", "Asm", "1.0.0.0"));
    assert_eq!(errors(&analyze(&t, "app/main.exe")), missing);
    needs(&untyped(depends("", "Asm", "1.0.0.0")));
    assert_eq!(who(&t), "app/Asm/who.dll");
    t.write("app/Asm/Asm.manifest", asm().as_bytes());
    assert_eq!(errors(&analyze(&t, "app/main.exe")), missing);
    // Through another.
    needs(&depends("", "Outer", "1.0.0.0"));
    t.write(
        "app/Outer.manifest",
        assembly(&(identity("Outer", "1.0.0.0") + &depends("", "Asm", "1.0.0.0"))).as_bytes(),
    );
    assert_eq!(who(&t), "app/Asm/who.dll");
    // Two with a file of one name.
    t.write(
        "app/Outer.manifest",
        assembly(
            &(identity("Outer", "1.0.0.0")
                + "<file name=\"WHO.dll\"/>"
                + &depends("", "Asm", "1.0.0.0")),
        )
        .as_bytes(),
    );
    let g = analyze(&t, "app/main.exe");
    assert_eq!(errors(&g).len(), 1, "{:?}", errors(&g));
    assert!(errors(&g)[0].contains("another assembly has a file named who.dll too"));
    // The program's directory before the assembly's own; and a file its
    // manifest names, but that isn't there.
    needs(&depends("", "Asm", "1.0.0.0"));
    t.write("app/Asm.manifest", asm().as_bytes());
    assert_eq!(who(&t), "app/who.dll");
    std::fs::remove_file(t.path("app/Asm.manifest")).unwrap();
    std::fs::remove_file(t.path("app/Asm/who.dll")).unwrap();
    assert_eq!(who(&t), "Missing");
    // Its configuration's version instead.
    t.put("who.dll", &["app/Asm/who.dll"]).write(
        "app/main.exe.config",
        b"<configuration><windows><assemblyBinding><dependentAssembly>\
          <assemblyIdentity name=\"Asm\"/><bindingRedirect oldVersion=\"0.1.0.0-0.9.0.0\" newVersion=\"1.0.0.0\"/>\
          </dependentAssembly></assemblyBinding></windows></configuration>",
    );
    needs(&depends("", "Asm", "0.5.0.0"));
    assert_eq!(who(&t), "app/Asm/who.dll");
}

/// Installed assemblies: the highest of the same major and minor version,
/// or as the publisher's policy says.
#[test]
fn installed_assemblies() {
    let t = tree();
    let token = "0123456789abcdef";
    let install = |version: &str| {
        let name = format!("win/WinSxS/amd64_asm_{token}_{version}_none_0011223344556677");
        t.put("who.dll", &[&format!("{name}/who.dll")]);
        name
    };
    let needs = |version: &str| {
        let list = depends("", "Asm", version).replace(
            " processorArchitecture",
            &format!(" publicKeyToken=\"{token}\" processorArchitecture"),
        );
        t.write("app/main.exe.manifest", assembly(&list).as_bytes());
        who(&t)
    };
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll"]);
    install("6.0.5.1");
    let highest = install("6.0.12.0");
    install("6.1.0.0");
    assert_eq!(needs("6.0.0.0"), format!("{highest}/who.dll"));
    // (Later than any installed: the program doesn't start.)
    needs("6.0.13.0");
    let g = analyze(&t, "app/main.exe");
    assert_eq!(errors(&g), ["Asm 6.0.13.0 (loaded by main.exe): not found"]);
    // Part of Windows, not an assembly a program can ask for.
    let part = format!(
        "win/WinSxS/Manifests/{}.manifest",
        &highest["win/WinSxS/".len()..]
    );
    let typed = assembly(&(identity("Asm", "6.0.12.0") + "<file name=\"who.dll\"/>"));
    t.write(&part, typed.replace(" type=\"win32\"", "").as_bytes());
    needs("6.0.0.0");
    let g = analyze(&t, "app/main.exe");
    assert_eq!(errors(&g), ["Asm 6.0.0.0 (loaded by main.exe): not found"]);
    t.write(&part, typed.as_bytes());
    assert_eq!(needs("6.0.0.0"), format!("{highest}/who.dll"));
    std::fs::remove_file(t.path(&part)).unwrap();
    // A policy: exact, but for the versions it redirects.
    let nine = install("9.0.2.0");
    install("9.0.3.0");
    let policy = format!(
        "win/WinSxS/Manifests/amd64_policy.9.0.asm_{token}_9.0.3.0_none_8899aabbccddeeff.manifest"
    );
    t.write(
        &policy,
        assembly(&format!(
            "{}<dependency><dependentAssembly><assemblyIdentity name=\"Asm\" publicKeyToken=\"{token}\"/>\
             <bindingRedirect oldVersion=\"9.0.0.0-9.0.1.0\" newVersion=\"9.0.2.0\"/>\
             </dependentAssembly></dependency>",
            identity("policy.9.0.Asm", "9.0.3.0")
        ))
        .as_bytes(),
    );
    assert_eq!(needs("9.0.0.5"), format!("{nine}/who.dll"));
    assert_eq!(needs("9.0.2.0"), format!("{nine}/who.dll"));
    needs("9.0.1.5");
    assert_eq!(errors(&analyze(&t, "app/main.exe")).len(), 1);
    // The same policy, compressed: which version isn't known without the
    // servicing stack, which has what it is a delta from.
    t.put("policy.dcm", &[&policy]);
    needs("9.0.0.5");
    let g = analyze(&t, "app/main.exe");
    assert!(matches!(
        &g.modules[g.modules[0].deps[0].module].status,
        Status::Unknown { why } if why.contains("can't be read")
    ));
    let stack = "amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.1.0_none_00";
    t.put("wcp.dll", &[&format!("win/WinSxS/{stack}/wcp.dll")]);
    assert_eq!(needs("9.0.0.5"), format!("{nine}/who.dll"));
    // One that is damaged.
    t.write(&policy, b"DCM\x01compressed");
    let g = analyze(&t, "app/main.exe");
    assert!(matches!(
        &g.modules[g.modules[0].deps[0].module].status,
        Status::Unknown { .. }
    ));
}

/// An assembly private to a program is of the processor and the language it
/// is asked for by: as Windows 11 25H2 has it, tried with programs of our own.
#[test]
fn private_assemblies_by_processor_and_language() {
    let t = tree();
    t.put("plain.exe", &["app/main.exe"]).put(
        "who.dll",
        &["app/who.dll", "app/en-US/who.dll", "app/Asm/who.dll"],
    );
    let with = |s: String, arch: &str, language: &str| {
        let arch = match arch {
            "" => String::new(),
            a => format!(" processorArchitecture=\"{a}\""),
        };
        let language = match language {
            "" => String::new(),
            l => format!(" language=\"{l}\""),
        };
        s.replace(
            " processorArchitecture=\"amd64\"",
            &format!("{arch}{language}"),
        )
    };
    let needs = |arch: &str, language: &str| {
        let list = with(depends("", "Asm", "1.0.0.0"), arch, language);
        t.write("app/main.exe.manifest", assembly(&list).as_bytes());
        analyze(&t, "app/main.exe")
    };
    let found = |g: &Graph| errors(g).is_empty();
    // By processor: `*` is the process's, and none is none.
    for (wanted, has, finds) in [
        ("amd64", "amd64", true),
        ("*", "amd64", true),
        ("", "", true),
        ("", "amd64", false),
        ("amd64", "", false),
        ("*", "", false),
        ("*", "x86", false),
        ("*", "*", false),
        ("arm64", "amd64", false),
    ] {
        t.write("app/Asm/Asm.manifest", with(asm(), has, "").as_bytes());
        assert_eq!(found(&needs(wanted, "")), finds, "{wanted} {has}");
    }
    // By language: one's is in its own directory, and no other will do.
    let place = |at: &str, language: &str| {
        t.write(at, with(asm(), "amd64", language).as_bytes());
    };
    place("app/Asm/Asm.manifest", "neutral");
    for (wanted, finds) in [("", true), ("neutral", true), ("*", true), ("en-us", false)] {
        assert_eq!(found(&needs("amd64", wanted)), finds, "{wanted}");
    }
    place("app/Asm/Asm.manifest", "en-us");
    for wanted in ["", "*", "en-us"] {
        assert!(!found(&needs("amd64", wanted)), "{wanted}");
    }
    place("app/en-US/Asm.manifest", "en-us");
    assert!(found(&needs("amd64", "en-US")));
    assert_eq!(who(&t).to_lowercase(), "app/en-us/who.dll");
    assert!(!found(&needs("amd64", "")));
    // (Whose, isn't known of another's system.)
    let g = needs("amd64", "*");
    assert!(
        matches!(
            &g.modules[g.modules[0].deps[0].module].status,
            Status::Unknown { why } if why.contains("one language, en-US")
        ),
        "{:?}",
        g.modules
    );
}

/// An installed assembly by the language and the processor it is asked for
/// by: an ARM64 system has one for x64 programs too.
#[test]
fn installed_assemblies_by_processor_and_language() {
    let t = tree();
    let token = "0123456789abcdef";
    let install = |arch: &str, language: &str| {
        let name = format!("win/WinSxS/{arch}_asm_{token}_1.0.0.0_{language}_0011223344556677");
        t.put("who.dll", &[&format!("{name}/who.dll")]);
        format!("{name}/who.dll")
    };
    let needs = |arch: &str, language: &str| {
        let list = depends("", "Asm", "1.0.0.0").replace(
            " processorArchitecture=\"amd64\"",
            &format!(
                " publicKeyToken=\"{token}\" processorArchitecture=\"{arch}\" language=\"{language}\""
            ),
        );
        t.write("app/main.exe.manifest", assembly(&list).as_bytes());
        analyze(&t, "app/main.exe")
    };
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll"]);
    let khmer = install("amd64", "km-kh");
    assert!(!errors(&needs("amd64", "neutral")).is_empty());
    assert!(!errors(&needs("amd64", "en-us")).is_empty());
    assert!(errors(&needs("amd64", "km-KH")).is_empty());
    assert_eq!(who(&t), khmer);
    let g = needs("amd64", "*");
    assert!(matches!(
        &g.modules[g.modules[0].deps[0].module].status,
        Status::Unknown { why } if why.contains("the user's decides")
    ));

    let arm64 = install("arm64", "none");
    assert!(!errors(&needs("amd64", "neutral")).is_empty());
    t.put(
        "../../run/windows-arm64/plugin.dll",
        &["win/System32/ntdll.dll"],
    );
    for asked in ["amd64", "*", "arm64"] {
        needs(asked, "neutral");
        assert_eq!(who(&t), arm64, "{asked}");
    }
}

/// A driver finds the kernel's modules in the drivers' directory and the
/// system's, and no other; it starts without an optional API set's host. (By
/// the 229 drivers running on a Windows 11 system: all are said to load.)
#[test]
fn drivers() {
    let t = tree();
    t.put("driver.sys", &["app/driver.sys"])
        .put("ntoskrnl.exe", &["win/System32/ntoskrnl.exe"])
        .put("hal.dll", &["win/System32/hal.dll", "app/hal.dll"])
        .put("library.sys", &["win/System32/drivers/library.sys"]);
    let g = analyze(&t, "app/driver.sys");
    assert!(errors(&g).is_empty(), "{:?}", g.problems);
    assert_eq!(g.process.place, Place::Kernel);
    assert!(g.process.protections.is_empty());
    let place = |g: &Graph, name: &str| t.place(loads(g, 0, name));
    assert_eq!(place(&g, "ntoskrnl.exe"), "win/System32/ntoskrnl.exe");
    assert_eq!(place(&g, "hal.dll"), "win/System32/hal.dll");
    assert_eq!(place(&g, "library.sys"), "win/System32/drivers/library.sys");
    // Beside it only: not known.
    std::fs::remove_file(t.path("win/System32/drivers/library.sys")).unwrap();
    let g = analyze(&t, "app/driver.sys");
    assert_eq!(
        errors(&g),
        ["library.sys (loaded by driver.sys): not found"]
    );
    t.put("library.sys", &["app/library.sys"]);
    let g = analyze(&t, "app/driver.sys");
    assert!(errors(&g).is_empty(), "{:?}", g.problems);
    assert_eq!(place(&g, "library.sys"), "Unknown");
    // Another processor's kernel.
    t.put(
        "../../run/windows-arm64/plugin.dll",
        &["win/System32/ntdll.dll"],
    );
    let g = analyze(&t, "app/driver.sys");
    assert!(errors(&g)[0].starts_with("driver.sys is for x64, which this system, for arm64"));
}

/// A control panel item has a manifest, 123, for the program that opens it.
#[test]
fn control_panel_items() {
    let t = tree();
    t.put("item.cpl", &["app/item.cpl", "app/item.dll"])
        .put("who.dll", &["app/who.dll", "app/Asm/who.dll"])
        .write("app/Asm/Asm.manifest", asm().as_bytes());
    let who = |image: &str| t.place(loads(&analyze(&t, image), 0, "who.dll"));
    assert_eq!(who("app/item.cpl"), "app/Asm/who.dll");
    assert_eq!(who("app/item.dll"), "app/who.dll");
}

/// The manifest Windows installs an assembly by names its files, where it
/// can be read; and a long name is shortened in the middle.
#[test]
fn installed_names() {
    let t = tree();
    let long = "Some.Company.With.A.Name.Longer.Than.Forty.Characters";
    let folder =
        "win/WinSxS/amd64_some.company.with.a..r.than.forty.characters_none_1.0.0.0_none_00";
    let short = {
        let l = long.to_lowercase();
        format!("{}..{}", &l[..19], &l[l.len() - 19..])
    };
    let folder = folder.replace("some.company.with.a..r.than.forty.characters", &short);
    let list = depends("", long, "1.0.0.0").replace(
        " processorArchitecture",
        " publicKeyToken=\"none\" processorArchitecture",
    );
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll", &format!("{folder}/who.dll")])
        .write("app/main.exe.manifest", assembly(&list).as_bytes());
    assert_eq!(who(&t), format!("{folder}/who.dll"));
}

/// Forwarders: followed; one that comes to nothing is as an import that
/// isn't there.
#[test]
fn forwarders() {
    let t = tree();
    t.put("forward.dll", &["app/forward.dll"])
        .put("who.dll", &["app/who.dll"]);
    let import = |name: &str| {
        t.put(&format!("forward-{name}.exe"), &["app/main.exe"]);
        let g = analyze(&t, "app/main.exe");
        let d = &g.modules[0].deps[0];
        (
            d.imports[0].status.clone(),
            g.problems
                .iter()
                .filter(|p| p.severity == Severity::Error)
                .map(|p| format!("{}: {}", p.message, p.symbols.join(", ")))
                .collect::<Vec<_>>(),
        )
    };
    assert_eq!(
        import("go"),
        (ImportStatus::Forwarded("who.who".into()), Vec::new())
    );
    let (status, problems) = import("nogo");
    assert_eq!(status, ImportStatus::Broken("who.nothere".into()));
    assert_eq!(problems.len(), 2, "{problems:?}");
    let (status, problems) = import("lost");
    assert_eq!(status, ImportStatus::Broken("nodll.f".into()));
    assert!(
        problems.contains(&"nodll.dll (loaded by forward.dll): not found: ".to_string()),
        "{problems:?}"
    );
    let (status, problems) = import("round");
    assert_eq!(status, ImportStatus::Circular("forward.back".into()));
    assert!(
        problems
            .iter()
            .any(|p| p.contains("round (forwarded to forward.back, and so back to itself)")),
        "{problems:?}"
    );
}

/// A DLL opened by itself: its program's directory and manifest count, and
/// without one it is said that they may.
#[test]
fn the_program_of_a_library() {
    let t = tree();
    t.put("mid.dll", &["plug/mid.dll"])
        .put("mid.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll"]);
    let g = analyze(&t, "plug/mid.dll");
    assert_eq!(t.place(loads(&g, 0, "who.dll")), "Missing");
    assert!(g.notes[0].contains("--program"), "{:?}", g.notes);
    let with = |options: Options| {
        t.analyze(
            "plug/mid.dll",
            &Options {
                program: Some(t.path("app/main.exe")),
                ..options
            },
        )
    };
    let g = with(options(&t));
    let found = loads(&g, 0, "who.dll");
    assert_eq!(t.place(found), "app/who.dll");
    assert!(matches!(
        found.status,
        Status::Found {
            how: Found::AppDir,
            ..
        }
    ));
    assert!(g.notes.is_empty(), "{:?}", g.notes);
}

/// Without a Windows directory, what isn't beside the program isn't said to
/// be missing.
#[test]
#[cfg(not(windows))]
fn no_system_root() {
    let t = tree();
    t.put("plain.exe", &["app/main.exe"]);
    let g = t.analyze("app/main.exe", &Options::default());
    assert_eq!(loads(&g, 0, "who.dll").status, Status::Unsearched);
    assert!(g.problems.is_empty());
}

/// What only a delay-loaded DLL needs, or a forwarder it comes to, doesn't
/// stop the program.
#[test]
fn delay_loaded() {
    let t = tree();
    t.put("delay-mid.exe", &["app/main.exe"])
        .put("mid.dll", &["app/mid.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert!(errors(&g).is_empty(), "{:?}", g.problems);
    assert_eq!(g.problems.len(), 1);
    assert_eq!(g.process.startup, [0]);
    t.put("forward-delay.exe", &["app/main.exe"])
        .put("forward.dll", &["app/forward.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert!(errors(&g).is_empty(), "{:?}", g.problems);
    let forward = g.modules[0].deps[0].module;
    let d = &g.modules[forward].deps[0];
    assert_eq!(
        (d.name.as_str(), d.kind),
        ("nodll.dll", DepKind::DelayForwarder)
    );
    assert_eq!(g.process.startup, [0]);
}

/// The assembly the system records for every program redirects a program's
/// imports without its asking (Common Controls 5, GDI+), but after its own.
#[test]
fn the_systems_own_assemblies() {
    let t = tree();
    let token = "6595b64144ccf1df";
    let installed = "win/WinSxS/amd64_asm_none_1.0.7.0_none_00";
    let list = depends(" optional=\"yes\"", "Asm", "1.0.0.0").replace(
        " processorArchitecture",
        " publicKeyToken=\"none\" processorArchitecture",
    );
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll", &format!("{installed}/who.dll")])
        .write(
            "win/WinSxS/Manifests/amd64_asm_none_1.0.7.0_none_00.manifest",
            asm().as_bytes(),
        );
    assert_eq!(who(&t), "app/who.dll");
    t.write(
        &format!("win/WinSxS/Manifests/amd64_microsoft.windows.systemcompatible_{token}_6.0.9.1_none_00.manifest"),
        assembly(&list).as_bytes(),
    );
    assert_eq!(who(&t), format!("{installed}/who.dll"));
    t.write(
        "app/Mine/Mine.manifest",
        asm().replace("Asm", "Mine").as_bytes(),
    )
    .put("who.dll", &["app/Mine/who.dll"])
    .write(
        "app/main.exe.manifest",
        assembly(&depends("", "Mine", "1.0.0.0")).as_bytes(),
    );
    assert_eq!(who(&t), "app/Mine/who.dll");
}

/// A .NET program for any processor has a process of the system's, though
/// its header says x86; and Windows loads its runtime, imported or not.
#[test]
fn a_dotnet_program() {
    let t = tree();
    let mut data = t.fixture("../../../clr/oracle/ClrDump.dll");
    // (A library, made a program: IMAGE_FILE_DLL cleared.)
    let header = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    assert_eq!(data[header + 4..header + 6], [0x4C, 0x01], "for x86");
    data[header + 23] &= !0x20;
    t.write("app/main.exe", &data)
        .put("who.dll", &["win/System32/mscoree.dll"])
        .put(X86, &["win/SysWOW64/mscoree.dll"]);
    let place = |g: &Graph| t.place(loads(g, 0, "mscoree.dll"));
    // (Which system it is isn't known: x86, as it says.)
    assert_eq!(
        place(&analyze(&t, "app/main.exe")),
        "win/SysWOW64/mscoree.dll"
    );
    t.put("who.dll", &["win/System32/ntdll.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert_eq!(place(&g), "win/System32/mscoree.dll");
    let mut deps = g.modules[0].deps.iter();
    let framework = deps.find(|d| d.kind == DepKind::Framework);
    assert_eq!(framework.unwrap().name, ".NET Framework 4");
    // An x64 one without imports: the same.
    let protection = g
        .process
        .protections
        .iter()
        .find(|p| p.key == "no-execute-data");
    assert!(protection.unwrap().why.contains("64-bit"));
}

/// An image for a machine the system isn't for.
#[test]
fn another_system() {
    let t = tree();
    t.put("plain.exe", &["app/main.exe"])
        .put("who.dll", &["app/who.dll", "win/System32/ntdll.dll"]);
    assert!(errors(&analyze(&t, "app/main.exe")).is_empty());
    t.put(X86, &["win/System32/ntdll.dll"]);
    let g = analyze(&t, "app/main.exe");
    assert!(
        errors(&g)[0].starts_with("main.exe is for x64, which this system, for x86, doesn't run"),
        "{:?}",
        errors(&g)
    );
}

/// What is said of a module, and who uses its exports.
#[test]
fn facts_and_exports() {
    let t = tree();
    t.put("mid-who.exe", &["app/main.exe"])
        .put("mid.dll", &["app/mid.dll"])
        .put("who.dll", &["app/who.dll"]);
    let g = t.analyze(
        "app/main.exe",
        &Options {
            facts: true,
            exports_of: Some("WHO.dll".into()),
            ..options(&t)
        },
    );
    let who = loads(&g, 0, "who.dll");
    let f = who.facts.as_ref().unwrap();
    assert_eq!(f.own_name.as_deref(), Some("who.dll"));
    assert_eq!(f.preferred_base, Some(0x1_8000_0000));
    assert!(matches!(f.built, Some(Built::Reproducible(_))), "{f:?}");
    assert_eq!(f.checksum.unwrap().recorded, 0);
    assert_eq!(f.version, None);
    assert_eq!(f.file_size, t.fixture("who.dll").len() as u64);
    let e = g.exports.as_ref().unwrap();
    assert_eq!(g.modules[e.module].name, "who.dll");
    assert_eq!(e.list.len(), 1);
    assert_eq!(e.list[0].name.as_deref(), Some("who"));
    let users: Vec<&str> = e.list[0]
        .used_by
        .iter()
        .map(|&m| g.modules[m].name.as_str())
        .collect();
    assert_eq!(users, ["main.exe", "mid.dll"]);
    // One nothing names: none; and one nothing uses.
    t.put("plain.exe", &["app/main.exe"])
        .put("forward.dll", &["app/who.dll"]);
    let list = |name: &str| {
        let options = Options {
            exports_of: Some(name.into()),
            ..options(&t)
        };
        t.analyze("app/main.exe", &options).exports
    };
    assert_eq!(list("none.dll"), None);
    let all = list("who.dll").unwrap().list;
    assert!(all.iter().all(|e| e.used_by.is_empty()));
    let go = all.iter().find(|e| e.name.as_deref() == Some("go"));
    assert_eq!(go.unwrap().forward.as_deref(), Some("who.who"));
}
