//! Which library each object of an image came from, as far as the image and
//! its debug information say it (without a linker's map), in every format.

use std::path::{Path, PathBuf};

use turbonop_macho::SliceChoice;
use turbonop_program::Opened;
use turbonop_program::maps::{Counting, Files, libraries_note, maps_of};
use turbonop_program_model::libraries::Known;
use turbonop_size::sources::Source;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

/// Each object with bytes in the image: its library's label, and how that is
/// known; sorted.
fn libraries(image: &Path, debug: Option<&Path>) -> Vec<(String, Known)> {
    let opened = Opened::open_or_infer(image, debug, SliceChoice::Host).unwrap();
    let program = opened.program().unwrap();
    let model = program.model().unwrap();
    let mut out: Vec<(String, Known)> = (0u32..)
        .zip(&model.compilands)
        .filter(|(i, _)| model.pieces.iter().any(|p| p.compiland == *i))
        .map(|(i, c)| (model.library_label(i).to_string(), c.library_known))
        .collect();
    out.sort();
    out
}

fn note(image: &Path) -> Option<String> {
    libraries_note(&Files::of(image), SliceChoice::Host)
}

/// The labels of the `libraries` source, in the file.
fn labels(image: &Path) -> Vec<String> {
    let sources = [Source::Libraries];
    let maps = maps_of(
        &Files::of(image),
        &sources,
        Counting::default(),
        SliceChoice::Host,
    )
    .unwrap();
    let mut out: Vec<String> = maps.sources[0]
        .1
        .file
        .iter()
        .map(|e| maps.labels.name(e.label).to_string())
        .collect();
    out.sort();
    out.dedup();
    out
}

/// A Rust program's are its crates, which its units name.
#[test]
fn rust_units_name_their_crates() {
    for image in ["rust/shop-x86_64-linux", "rust/shop-wasm.wasm"] {
        let image = testdata(image);
        let expected = ["money 0.1.4", "money 0.2.0", "pricing", "shop"];
        let known = expected.map(|n| (n.to_string(), Known::Crate));
        assert_eq!(libraries(&image, None), known, "{image:?}");
        let labels = labels(&image);
        for name in expected {
            assert!(labels.iter().any(|l| l == name), "{image:?}: {labels:?}");
        }
        let note = note(&image).unwrap();
        assert!(
            note.contains("crate") && !note.contains("isn't known"),
            "{note}"
        );
    }
}

/// An incremental build's units don't name their crates: they are the ones
/// whose sources' roots they have, by the names of the code from there.
#[test]
fn incremental_rust_units_are_their_crates() {
    let image = testdata("rust/paths-x86_64-linux");
    let known = ["paths", "shelf"].map(|n| (n.to_string(), Known::Crate));
    let mut found = libraries(&image, None);
    found.dedup();
    assert_eq!(found, known);
    assert!(!note(&image).unwrap().contains("isn't known"));
}

/// C++ units say nothing of the libraries their objects are in: that isn't
/// "no library".
#[test]
fn what_nothing_says_is_not_known() {
    for image in ["four-formats/shop.elf", "four-formats/shop.wasm"] {
        let image = testdata(image);
        let found = libraries(&image, None);
        assert_eq!(found.len(), 2, "{image:?}");
        assert!(found.iter().all(|l| l.1 == Known::No), "{found:?}");
        let labels = labels(&image);
        assert!(
            labels.contains(&"[library not known]".to_string()),
            "{labels:?}"
        );
        assert!(!labels.contains(&"[no library]".to_string()), "{labels:?}");
        assert!(note(&image).unwrap().contains("--map"));
    }
    // (Its PDB says.)
    assert_eq!(note(&testdata("four-formats/shop.exe")), None);
}

/// A Mach-O image's debug map says, whether its debug information is read
/// from its objects, a dSYM, or nowhere at all.
#[test]
fn a_debug_map_says_whatever_the_debug_information() {
    for arch in ["arm64", "x86_64"] {
        let image = testdata(&format!("macho/oso/oso-{arch}"));
        let dsym = testdata(&format!("macho/oso/oso-{arch}.dsymutil"));
        let alone =
            std::env::temp_dir().join(format!("turbonop-libraries-{}-{arch}", std::process::id()));
        std::fs::copy(&image, &alone).unwrap();
        let expected = [
            ("[no library]".to_string(), Known::Linker),
            (format!("libsecond-{arch}.a"), Known::Linker),
        ];
        let found = [
            libraries(&image, None),
            libraries(&image, Some(&dsym)),
            libraries(&alone, None),
        ];
        let _ = std::fs::remove_file(&alone);
        for found in found {
            assert_eq!(found, expected, "{arch}");
        }
        assert_eq!(note(&image), None);
        assert!(labels(&image).contains(&expected[1].0));
    }
}

/// An archive's bytes are its own; an object's, in no library.
#[test]
fn archives_and_objects() {
    let archive = testdata("macho/libprogram-arm64.a");
    assert_eq!(labels(&archive), [archive.display().to_string()]);
    assert_eq!(labels(&testdata("macho/program-arm64.o")), ["[no library]"]);
}
