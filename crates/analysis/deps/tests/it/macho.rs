//! dyld's rules, as its documentation has them (nothing here was seen on
//! macOS): where a name leads, which of a universal file's images is taken,
//! and what can't be told.

use turbonop_deps::{Graph, Options, Status};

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

/// Of a universal file, the image of the program's own architecture is
/// taken, wherever it is in the file; else one of its processor.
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
        (&both[..], "arm64", "arm64e"),
        (&reversed[..], "arm64", "arm64e"),
        (&one[..], "arm64e", "arm64e"),
    ] {
        t.write("app/lib/liba.dylib", &universal(images));
        for (program, expected) in [("app/plain", of_plain), ("app/e", of_e)] {
            let g = analyze(&t, program, None);
            let library = loads(&g, 0, NAME);
            assert_eq!(library.arch.as_deref(), Some(expected), "{program}");
        }
    }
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

/// The directories dyld falls back to for some programs: which, isn't
/// known, so neither is whether this one loads.
#[test]
fn fallbacks() {
    let t = tree();
    for (name, place) in [
        ("/opt/liba.dylib", "root/usr/local/lib/liba.dylib"),
        ("/o/A.framework/A", "root/Library/Frameworks/A.framework/A"),
    ] {
        t.write("app/main", &renamed(&t, "app/main", NAME, name));
        let g = analyze(&t, "app/main", None);
        assert_eq!(t.place(loads(&g, 0, name)), "Missing");
        t.put("app/lib/liba.dylib", &[place]);
        let g = analyze(&t, "app/main", None);
        assert_eq!(t.place(loads(&g, 0, name)), "Unknown");
        // Where it is named, there it is.
        t.put("app/lib/liba.dylib", &[&format!("root{name}")]);
        let g = analyze(&t, "app/main", None);
        assert_eq!(t.place(loads(&g, 0, name)), format!("root{name}"));
    }
}
