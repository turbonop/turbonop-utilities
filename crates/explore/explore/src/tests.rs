use std::path::{Path, PathBuf};

use super::*;

fn testdata(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata")
        .join(name)
}

#[test]
fn an_answer_has_its_version_and_the_response() {
    let session = Session::default();
    let image = testdata("lines/lines.exe");
    let request = at::Request {
        image: &image,
        debug: None,
        address: 0x1062,
        in_file: false,
    };
    let answer = Answer::new(at::compute(&session, &request).unwrap());
    let v = serde_json::to_value(answer).unwrap();
    assert_eq!(v["schemaVersion"], SCHEMA_VERSION);
    assert_eq!(v["address"], "0x1062");
    assert_eq!(v["sources"]["sections"]["label"], ".text");
    assert!(
        v["sources"]["symbols"]["start"]
            .as_str()
            .unwrap()
            .starts_with("0x")
    );
}

/// Every question, cancelled before it is asked, says so.
#[test]
fn cancelled() {
    let session = Session::default();
    session.canceller().cancel();
    let image = testdata("lines/lines.exe");
    let cancelled = |e: Error| matches!(e, Error::Cancelled);
    assert!(symbols::compute(&session, &symbols::Request::of(&image)).is_err_and(cancelled));
    let request = vtables::Request {
        image: &image,
        debug: None,
        text: None,
    };
    assert!(vtables::compute(&session, &request).is_err_and(cancelled));
    let request = types::Request {
        image: &image,
        debug: None,
        question: types::Question::List { limit: 1 },
    };
    assert!(types::compute(&session, &request).is_err_and(cancelled));
    let request = symbol_diff::Request {
        image: &image,
        debug: None,
        name: "main",
        base: types::Base {
            image: &image,
            debug: None,
        },
    };
    assert!(symbol_diff::compute(&session, &request).is_err_and(cancelled));
}

#[test]
fn errors_say_whose_they_are() {
    let session = Session::default();
    let image = testdata("lines/lines.exe");
    let request = symbols::Request {
        query: Some("nonesuch=1"),
        ..symbols::Request::of(&image)
    };
    let e = symbols::compute(&session, &request).unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
    let request = symbols::Request::of("nonesuch.exe".as_ref());
    let e = symbols::compute(&session, &request).unwrap_err();
    assert!(matches!(e, Error::Program(_)), "{e:?}");
}

/// A question of a program's types, answered of the image and of its PDB
/// alone; one no type answers to; and one that isn't one.
#[test]
fn types_by_name() {
    let session = Session::default();
    let ask = |file: &str, name: &str| {
        let request = types::Request {
            image: &testdata(file),
            debug: None,
            question: types::Question::Layout {
                of: types::Which::Name(name),
                owned: true,
            },
        };
        types::compute(&session, &request)
    };
    for (file, owns) in [("types/types.exe", true), ("types/types.pdb", false)] {
        let types::Response::Layout(l) = ask(file, "^Padd").unwrap() else {
            panic!("another answer");
        };
        assert_eq!(
            (l.name.as_str(), l.size, l.waste, l.owns.is_some()),
            ("Padded", 12, 6, owns)
        );
    }
    let e = ask("types/types.exe", "Nope").unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    let e = ask("types/types.exe", "(").unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
}
