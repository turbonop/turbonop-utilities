//! dyld's rules, as docs/loader-questions.md has them (nothing here was
//! seen on macOS): where a name leads, which of a universal file's images is
//! taken, and what can't be told.

use turbonop_deps::{DepKind, Graph, Options, Severity, Status};

use crate::tree::{Tree, loads};

/// What the program links first.
const NAME: &str = "@rpath/liba.dylib";

fn tree() -> Tree {
    Tree::new("macho")
}

/// `image` with a system's root, `root`.
fn analyze(t: &Tree, image: &str, program: Option<&str>) -> Graph {
    std::fs::create_dir_all(t.path("root")).unwrap();
    let options = Options {
        sysroot: Some(t.path("root")),
        program: program.map(|p| t.path(p)),
        ..Options::default()
    };
    t.analyze(image, &options)
}

/// `fixture` with `to` in place of `from`, in its load commands (as long, or
/// shorter).
fn renamed(t: &Tree, fixture: &str, from: &str, to: &str) -> Vec<u8> {
    let mut data = t.fixture(fixture);
    let at = data
        .windows(from.len())
        .position(|w| w == from.as_bytes())
        .unwrap();
    let mut name = to.as_bytes().to_vec();
    assert!(name.len() <= from.len());
    name.resize(from.len(), 0);
    data[at..at + name.len()].copy_from_slice(&name);
    data
}

/// `image` with a command of `kind` instead of its first of `old`, which is
/// at least as long: what follows the command's size is `data`.
fn with_command(image: &[u8], old: u32, kind: u32, data: &[u8]) -> Vec<u8> {
    let mut out = image.to_vec();
    let word = |at: usize| u32::from_le_bytes(image[at..at + 4].try_into().unwrap());
    let mut at = 32;
    while word(at) != old {
        at += word(at + 4) as usize;
    }
    let body = &mut out[at + 8..at + word(at + 4) as usize];
    body.fill(0);
    body[..data.len()].copy_from_slice(data);
    out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
    out
}

const LC_DYSYMTAB: u32 = 0xb;
const LC_DYLD_ENVIRONMENT: u32 = 0x27;
const LC_BUILD_VERSION: u32 = 0x32;

/// `image` built for `platform` with `sdk` (macOS 11.0's, as it was).
fn built(image: &[u8], platform: u32, sdk: u32) -> Vec<u8> {
    let words = [platform, 0xb_0000, sdk, 0];
    let data: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    with_command(image, LC_BUILD_VERSION, LC_BUILD_VERSION, &data)
}

/// `image`, a program, with these variables for dyld in it.
fn with_environment(image: &[u8], variable: &str) -> Vec<u8> {
    let mut data = 12u32.to_le_bytes().to_vec();
    data.extend(variable.as_bytes());
    with_command(image, LC_DYSYMTAB, LC_DYLD_ENVIRONMENT, &data)
}

/// `image`, a library that names itself `name`, of this version.
fn of_version(mut image: Vec<u8>, name: &str, version: u32) -> Vec<u8> {
    let at = image
        .windows(name.len())
        .position(|w| w == name.as_bytes())
        .unwrap();
    image[at - 8..at - 4].copy_from_slice(&version.to_le_bytes());
    image
}

/// A system's root, `root`, and these variables.
fn options(t: &Tree, variables: &[(&str, &str)]) -> Options {
    std::fs::create_dir_all(t.path("root")).unwrap();
    Options {
        sysroot: Some(t.path("root")),
        environment: variables
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
        ..Options::default()
    }
}

/// A universal file of these images, in this order.
fn universal(images: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0xca, 0xfe, 0xba, 0xbe];
    out.extend(u32::try_from(images.len()).unwrap().to_be_bytes());
    let mut at = 0x4000;
    for image in images {
        // (The image's own are little-endian.)
        for field in [&image[4..8], &image[8..12]] {
            out.extend(field.iter().rev());
        }
        let size = image.len();
        for value in [at, size, 14] {
            out.extend(u32::try_from(value).unwrap().to_be_bytes());
        }
        at += size.next_multiple_of(0x4000);
    }
    for image in images {
        out.resize(out.len().next_multiple_of(0x4000), 0);
        out.extend_from_slice(image);
    }
    out
}

/// Of a universal file, the arm64e image is taken if it has one, wherever it
/// is in the file, by a program of plain arm64 too; and that one alone by an
/// arm64e program.
#[test]
fn universal_files() {
    let t = tree();
    let arm64 = t.fixture("app/lib/liba.dylib");
    let mut arm64e = arm64.clone();
    // (CPU_SUBTYPE_ARM64E, with its ABI version's flag.)
    arm64e[8..12].copy_from_slice(&[2, 0, 0, 0x80]);
    let main = t.fixture("app/main");
    let mut main_e = main.clone();
    main_e[8..12].copy_from_slice(&[2, 0, 0, 0x80]);
    t.write("app/plain", &main).write("app/e", &main_e);
    let both: [&[u8]; 2] = [&arm64, &arm64e];
    let reversed: [&[u8]; 2] = [&arm64e, &arm64];
    let one: [&[u8]; 1] = [&arm64e];
    for (images, of_plain, of_e) in [
        (&both[..], "arm64e", "arm64e"),
        (&reversed[..], "arm64e", "arm64e"),
        (&one[..], "arm64e", "arm64e"),
    ] {
        t.write("app/lib/liba.dylib", &universal(images));
        for (program, expected) in [("app/plain", of_plain), ("app/e", of_e)] {
            let g = analyze(&t, program, None);
            let library = loads(&g, 0, NAME);
            assert_eq!(library.arch.as_deref(), Some(expected), "{program}");
        }
    }
    t.write("app/lib/liba.dylib", &arm64);
    let g = analyze(&t, "app/e", None);
    assert!(
        matches!(&loads(&g, 0, NAME).status, Status::WrongArch { arch, .. } if arch == "arm64"),
        "{:?}",
        loads(&g, 0, NAME).status
    );
}

/// `@executable_path` is the program's directory: a library's program must
/// be given for it to be known.
#[test]
fn the_program_of_a_library() {
    let t = tree();
    let from = "@loader_path/libre.dylib";
    t.put("app/main", &["app/main"])
        .put("app/lib/libb.dylib", &["app/lib/libb.dylib"])
        .write(
            "plug/liba.dylib",
            &renamed(&t, "app/lib/liba.dylib", from, "@executable_path/x"),
        );
    let g = analyze(&t, "plug/liba.dylib", None);
    let wanted = |g: &Graph| loads(g, 0, "@executable_path/x").status.clone();
    assert!(
        matches!(wanted(&g), Status::Unknown { why } if why.contains("--program")),
        "{:?}",
        wanted(&g)
    );
    // The program's directory; and its run paths, for what the library
    // names by @rpath.
    t.put("app/lib/libre.dylib", &["app/x"]);
    let g = analyze(&t, "plug/liba.dylib", Some("app/main"));
    assert_eq!(t.place(loads(&g, 0, "@executable_path/x")), "app/x");
    assert_eq!(
        t.place(loads(&g, 0, "@rpath/libb.dylib")),
        "app/lib/libb.dylib"
    );
    // What isn't a program is said not to be one.
    let g = analyze(&t, "plug/liba.dylib", Some("app/x"));
    assert!(
        g.notes.iter().any(|n| n.contains("isn't a Mach-O program")),
        "{:?}",
        g.notes
    );
}

/// The directories dyld falls back to, for what was built with an SDK
/// before macOS 14's.
#[test]
fn fallbacks() {
    let t = tree();
    for (name, place) in [
        ("/opt/liba.dylib", "root/usr/local/lib/liba.dylib"),
        ("/o/A.framework/A", "root/Library/Frameworks/A.framework/A"),
    ] {
        let old = renamed(&t, "app/main", NAME, name);
        let place_of = |program: &[u8]| {
            t.write("app/main", program);
            let g = analyze(&t, "app/main", None);
            (t.place(loads(&g, 0, name)), g.notes.join("\n"))
        };
        assert_eq!(place_of(&old).0, "Missing");
        t.put("app/lib/liba.dylib", &[place]);
        let (found, notes) = place_of(&old);
        assert_eq!(found, place);
        assert!(notes.contains("an SDK before 14.0"), "{notes}");
        assert_eq!(place_of(&built(&old, 1, 0xd_0300)).0, place);
        assert_eq!(place_of(&built(&old, 1, 0xe_0000)).0, "Missing");
        // Where it is named, there it is.
        t.put("app/lib/liba.dylib", &[&format!("root{name}")]);
        assert_eq!(place_of(&old).0, format!("root{name}"));
    }
}

/// dyld's variables: a directory before the install name, one after it, and
/// libraries inserted. A framework's name has its own, and so has another.
#[test]
fn environment() {
    let t = tree();
    let variables = [
        ("DYLD_LIBRARY_PATH", "/none:/first"),
        ("DYLD_FRAMEWORK_PATH", "/first"),
        ("DYLD_FALLBACK_LIBRARY_PATH", "/last"),
        ("DYLD_FALLBACK_FRAMEWORK_PATH", "/last"),
    ];
    for (name, places, others) in [
        (
            "/o/A.framework/A",
            [
                "first/A.framework/A",
                "o/A.framework/A",
                "last/A.framework/A",
            ],
            ["first/A", "last/A"],
        ),
        (
            "/o/A.framework/B",
            ["first/B", "o/A.framework/B", "last/B"],
            ["first/A.framework/B", "last/A.framework/B"],
        ),
    ] {
        t.write("app/main", &renamed(&t, "app/main", NAME, name));
        for at in places.iter().chain(&others) {
            t.put("app/lib/liba.dylib", &[&format!("root/{at}")]);
        }
        for place in places {
            let g = t.analyze("app/main", &options(&t, &variables));
            let place = format!("root/{place}");
            assert_eq!(t.place(loads(&g, 0, name)), place);
            std::fs::remove_file(t.path(&place)).unwrap();
        }
        let g = t.analyze("app/main", &options(&t, &variables));
        assert_eq!(t.place(loads(&g, 0, name)), "Missing");
        assert_eq!(g.searched[0].step.unwrap().name(), "environment");
    }
    // Inserted: loaded first, and what it stands before is as it was.
    t.put("app/lib/libb.dylib", &["root/in.dylib"]);
    let g = t.analyze(
        "app/main",
        &options(&t, &[("DYLD_INSERT_LIBRARIES", "/in.dylib")]),
    );
    let first = &g.modules[0].deps[0];
    assert_eq!(
        (first.name.as_str(), first.kind),
        ("/in.dylib", DepKind::Preload)
    );
    assert!(
        g.notes
            .iter()
            .any(|n| n.contains("System Integrity Protection"))
    );
}

/// The variables that a program carries for dyld, whose directories may be
/// from its own; what the environment lists is before that.
#[test]
fn environment_of_the_program() {
    let t = tree();
    let program = t.fixture("app/main");
    let own = "DYLD_LIBRARY_PATH=@executable_path/own";
    t.write("app/main", &with_environment(&program, own)).put(
        "app/lib/liba.dylib",
        &[
            "app/lib/liba.dylib",
            "app/own/liba.dylib",
            "root/given/liba.dylib",
        ],
    );
    let g = analyze(&t, "app/main", None);
    assert_eq!(t.place(loads(&g, 0, NAME)), "app/own/liba.dylib");
    assert!(
        g.notes.iter().any(|n| n.contains("LC_DYLD_ENVIRONMENT")),
        "{:?}",
        g.notes
    );
    let given = options(&t, &[("DYLD_LIBRARY_PATH", "/given")]);
    let g = t.analyze("app/main", &given);
    assert_eq!(t.place(loads(&g, 0, NAME)), "root/given/liba.dylib");
}

/// `DYLD_VERSIONED_LIBRARY_PATH`: a library there takes the place of the one
/// at its own install name, if it is newer or there is none; its file may
/// have any name.
#[test]
fn newer_libraries() {
    let t = tree();
    let name = "/opt/liba.dylib";
    let library =
        |version| of_version(renamed(&t, "app/lib/liba.dylib", NAME, name), name, version);
    let newer = options(&t, &[("DYLD_VERSIONED_LIBRARY_PATH", "/new")]);
    let place = || {
        let g = t.analyze("app/main", &newer);
        t.place(loads(&g, 0, name))
    };
    t.write("app/main", &renamed(&t, "app/main", NAME, name))
        .write("root/opt/liba.dylib", &library(2))
        .write("root/new/some.dylib", &library(2));
    assert_eq!(place(), "root/opt/liba.dylib");
    t.write("root/new/some.dylib", &library(3));
    assert_eq!(place(), "root/new/some.dylib");
    // The newest of several.
    t.write("root/new/then.dylib", &library(4));
    assert_eq!(place(), "root/new/then.dylib");
    // (One of another name isn't for this.)
    let other = renamed(&t, "app/lib/liba.dylib", NAME, "/opp/liba.dylib");
    std::fs::remove_file(t.path("root/new/then.dylib")).unwrap();
    t.write("root/new/some.dylib", &other);
    assert_eq!(place(), "root/opt/liba.dylib");
    // No library at the name: whatever its version, the first.
    std::fs::remove_file(t.path("root/opt/liba.dylib")).unwrap();
    t.write("root/new/some.dylib", &library(1))
        .write("root/new/then.dylib", &library(4));
    assert_eq!(place(), "root/new/some.dylib");
}

/// `DYLD_IMAGE_SUFFIX`: in each place, the name with the suffix first; of
/// run paths, in all of them first.
#[test]
fn image_suffix() {
    let t = tree();
    let suffix = ("DYLD_IMAGE_SUFFIX", "_debug");
    let both = options(&t, &[suffix, ("DYLD_LIBRARY_PATH", "/a:/b")]);
    t.put("app/main", &["app/main"]).put(
        "app/lib/liba.dylib",
        &[
            "root/a/liba.dylib",
            "root/b/liba_debug.dylib",
            "app/lib/liba.dylib",
            "app/lib/liba_debug.dylib",
        ],
    );
    let place = |options: &Options| {
        let g = t.analyze("app/main", options);
        t.place(loads(&g, 0, NAME))
    };
    assert_eq!(place(&both), "root/a/liba.dylib");
    std::fs::remove_file(t.path("root/a/liba.dylib")).unwrap();
    assert_eq!(place(&both), "root/b/liba_debug.dylib");
    let alone = options(&t, &[suffix]);
    assert_eq!(place(&alone), "app/lib/liba_debug.dylib");
    std::fs::remove_file(t.path("app/lib/liba_debug.dylib")).unwrap();
    assert_eq!(place(&alone), "app/lib/liba.dylib");
}

/// A library for another system isn't loaded.
#[test]
fn another_system() {
    let t = tree();
    let library = t.fixture("app/lib/liba.dylib");
    t.put("app/main", &["app/main"])
        .write("app/lib/liba.dylib", &built(&library, 2, 0xb_0000));
    let g = analyze(&t, "app/main", None);
    assert!(
        matches!(&loads(&g, 0, NAME).status, Status::Unreadable { why, .. } if why.contains("ios")),
        "{:?}",
        loads(&g, 0, NAME).status
    );
}

/// A framework of before macOS 13's SDK finds what it names by
/// `@loader_path` from its top directory too.
#[test]
fn old_frameworks() {
    let t = tree();
    let name = "@loader_path/libre.dylib";
    let library = renamed(&t, "app/lib/liba.dylib", NAME, "/A.framework/A");
    let at = "A.framework/Versions/A/A";
    t.put("app/lib/libre.dylib", &["A.framework/libre.dylib"]);
    for (sdk, place) in [(0xc_0300, "A.framework/libre.dylib"), (0xd_0000, "Missing")] {
        t.write(at, &built(&library, 1, sdk));
        let g = analyze(&t, at, None);
        assert_eq!(t.place(loads(&g, 0, name)), place);
    }
}

/// `@loader_path` is where the file is, not where a link to it is.
#[test]
fn links_to_libraries() {
    let t = tree();
    t.put("app/main", &["app/main"])
        .put("app/lib/liba.dylib", &["real/liba.dylib"])
        .put("app/lib/libre.dylib", &["real/libre.dylib"]);
    std::fs::create_dir_all(t.path("app/lib")).unwrap();
    let (file, link) = (t.path("real/liba.dylib"), t.path("app/lib/liba.dylib"));
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(file, link);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(file, link);
    // (Windows lets only some users make one.)
    if made.is_err() {
        return;
    }
    let g = analyze(&t, "app/main", None);
    let a = g.modules[0].deps.iter().find(|d| d.name == NAME).unwrap();
    let re = loads(&g, a.module, "@loader_path/libre.dylib");
    assert_eq!(t.place(re), "real/libre.dylib");
}

/// A program doesn't start if a library that it links weakly is there but
/// lacks one of its own.
#[test]
fn a_weak_library_that_lacks_another() {
    let t = tree();
    let weak = "@rpath/libweak.dylib";
    for name in ["app/main", "app/lib/liba.dylib", "app/lib/libb.dylib"] {
        t.put(name, &[name]);
    }
    t.put("app/lib/libre.dylib", &["app/lib/libre.dylib"]);
    let errors = |g: &Graph| {
        let all = g.problems.iter();
        all.filter(|p| p.severity == Severity::Error && p.message.contains("no.dylib"))
            .count()
    };
    let g = analyze(&t, "app/main", None);
    assert_eq!(t.place(loads(&g, 0, weak)), "Missing");
    assert_eq!(errors(&g), 0, "{:?}", g.problems);
    let library = renamed(
        &t,
        "app/lib/liba.dylib",
        "@rpath/libb.dylib",
        "@rpath/no.dylib",
    );
    t.write("app/lib/libweak.dylib", &library);
    let g = analyze(&t, "app/main", None);
    assert_eq!(errors(&g), 1, "{:?}", g.problems);
}

/// A library older than the one a program was linked with is loaded: dyld
/// doesn't compare compatibility versions.
#[test]
fn compatibility_versions() {
    let t = tree();
    let mut program = t.fixture("app/main");
    let at = program
        .windows(NAME.len())
        .position(|w| w == NAME.as_bytes())
        .unwrap();
    // (A dylib command: its name is after its versions.)
    program[at - 4..at].copy_from_slice(&0x2_0103u32.to_le_bytes());
    t.write("app/main", &program);
    for name in ["liba", "libb", "libre"] {
        let name = format!("app/lib/{name}.dylib");
        t.put(&name, &[&name]);
    }
    let g = analyze(&t, "app/main", None);
    assert!(
        g.problems.iter().all(|p| !p.message.contains("2.1.3")),
        "{:?}",
        g.problems
    );
}
