use std::collections::HashSet;
use std::path::{Path, PathBuf};

use turbonop_program::maps::{Counting, Files};
use turbonop_size::rollup::Options;
use turbonop_size::sources::Source;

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
    assert_eq!(v["rva"], "0x1062");
    assert_eq!(v["address"], "0x140001062");
    let sections = &v["ranges"][0];
    assert_eq!(sections["dataSource"], "sections");
    assert_eq!(sections["name"], ".text");
    assert!(sections["start"].as_str().unwrap().starts_with("0x"));
}

/// Every question, cancelled before it is asked, says so.
#[test]
fn cancelled() {
    let session = Session::default();
    session.canceller().cancel();
    let image = testdata("lines/lines.exe");
    let cancelled = |e: Error| matches!(e, Error::Cancelled);
    assert!(symbols::compute(&session, &symbols::Request::of(&image)).is_err_and(cancelled));
    let files = Files::of(&image);
    let images = size::Images {
        image: files,
        base: None,
        more: &[],
        more_bases: &[],
        source_maps: &[],
        counting: Counting::default(),
    };
    let request = batch::Request {
        paths: std::slice::from_ref(&image),
        recurse: false,
        limit: 1,
        findings: false,
    };
    assert!(batch::compute(&session, &request).is_err_and(cancelled));
    assert!(size::overview(&session, &files).is_err_and(cancelled));
    assert!(size::sizebench(&session, &files).is_err_and(cancelled));
    assert!(size::table(&session, &images, &[], None).is_err_and(cancelled));
    assert!(size::mangled_names(&session, &images).is_err_and(cancelled));
    let sources = [Source::Sections.into()];
    assert!(size::maps(&session, &images, &sources).is_err_and(cancelled));
    let request = size::ReportRequest {
        images,
        sources: &sources,
        filter: None,
        rows: Options::default(),
    };
    assert!(size::report(&session, &request).is_err_and(cancelled));
    let request = vtables::Request {
        image: &image,
        debug: None,
        filter: None,
        limit: usize::MAX,
    };
    assert!(vtables::compute(&session, &request).is_err_and(cancelled));
    let request = generics::Request {
        image: &image,
        debug: None,
        filter: None,
        limit: usize::MAX,
    };
    assert!(generics::compute(&session, &request).is_err_and(cancelled));
    let request = panics::Request {
        image: &image,
        debug: None,
        limit: usize::MAX,
    };
    assert!(panics::compute(&session, &request).is_err_and(cancelled));
    let request = futures::Request {
        image: &image,
        debug: None,
        filter: None,
        limit: usize::MAX,
    };
    assert!(futures::compute(&session, &request).is_err_and(cancelled));
    let request = about::Request {
        image: &image,
        debug: None,
        name: "main",
        limit: 0,
    };
    assert!(about::compute(&session, &request).is_err_and(cancelled));
    let request = references::Request {
        image: &image,
        debug: None,
        question: references::Question::Why("main"),
    };
    assert!(references::compute(&session, &request).is_err_and(cancelled));
    let request = disasm::Request {
        image: &image,
        debug: None,
        function: "main",
        question: disasm::Question::Definition,
    };
    assert!(disasm::compute(&session, &request).is_err_and(cancelled));
    let request = deps::Request::of(&image);
    assert!(deps::compute(&session, &request).is_err_and(cancelled));
    let request = linkerlog::Request {
        log: &image,
        question: linkerlog::Question::Summary,
        limit: usize::MAX,
    };
    assert!(linkerlog::compute(&session, &request).is_err_and(cancelled));
    let request = types::Request {
        image: &image,
        debug: None,
        question: types::Question::List(types::ListRequest::default()),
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
    let request = recommend::Request::of(&image);
    assert!(recommend::compute(&session, &request).is_err_and(cancelled));
    let request = security::Request {
        image: &image,
        debug: None,
        audit: false,
    };
    assert!(security::compute(&session, &request).is_err_and(cancelled));
    let request = signature::Request {
        image: &image,
        roots: &[],
    };
    assert!(signature::compute(&session, &request).is_err_and(cancelled));
    let request = resources::Request {
        image: &image,
        question: resources::Question::List,
    };
    assert!(resources::compute(&session, &request).is_err_and(cancelled));
    let request = findings::Request::of(&image);
    assert!(findings::compute(&session, &request).is_err_and(cancelled));
    let request = budget::Request {
        budget: "budget.json".as_ref(),
        image: turbonop_program::maps::Files::of(&image),
        base: None,
        source_maps: &[],
        stripped: false,
    };
    assert!(budget::compute(&session, &request).is_err_and(cancelled));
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

/// Each question whose answer is a list, of an image whose debug
/// information doesn't record what it lists: it says so, and
/// otherwise nothing.
#[test]
fn an_empty_answer_says_when_nothing_records_one() {
    let session = Session::default();
    // (The image; whether its debug information records functions, lines,
    // types, annotations.)
    let cases = [
        ("four-formats/shop.exe", [true, true, true, true]),
        ("four-formats/shop.elf", [true, true, true, false]),
        ("four-formats/shop.macho", [true, true, true, false]),
        ("four-formats/shop.wasm", [true, true, true, false]),
        ("four-formats/shop-lines.elf", [true, true, false, false]),
        ("lines/lines.exe", [true; 4]),
        ("lines/stripped.exe", [false; 4]),
    ];
    for (name, [functions, lines, kinds, annotated]) in cases {
        let image = testdata(name);
        let what = |question: &str| format!("{question} of {name}");
        let says = |notes: &[String], word: &str| notes.iter().any(|n| n.contains(word));

        let request = inlines::Request {
            image: &image,
            debug: None,
            limit: usize::MAX,
        };
        let found = inlines::compute(&session, &request).unwrap();
        assert_eq!(found.inlinee_count > 0, functions, "{}", what("inlines"));
        assert_eq!(
            says(&found.notes, "no inlined functions"),
            !functions,
            "{}",
            what("inlines")
        );

        let request = sourcefiles::Request {
            image: &image,
            debug: None,
            limit: usize::MAX,
        };
        let found = sourcefiles::compute(&session, &request).unwrap();
        assert_eq!(found.file_count > 0, lines, "{}", what("sourcefiles"));
        assert_eq!(
            says(&found.notes, "no source lines"),
            !lines,
            "{}",
            what("sourcefiles")
        );

        let request = annotations::Request {
            image: &image,
            debug: None,
        };
        let found = annotations::compute(&session, &request).unwrap();
        assert!(found.annotations.is_empty(), "{}", what("annotations"));
        assert_eq!(
            says(&found.notes, "no annotations"),
            !annotated,
            "{}",
            what("annotations")
        );

        let request = types::Request {
            image: &image,
            debug: None,
            question: types::Question::List(types::ListRequest {
                limit: usize::MAX,
                ..Default::default()
            }),
        };
        let types::Response::List(found) = types::compute(&session, &request).unwrap() else {
            panic!("not a list");
        };
        assert_eq!(found.type_count > 0, kinds, "{}", what("types"));
        assert_eq!(says(&found.notes, "no types"), !kinds, "{}", what("types"));
    }
}

/// A file that is no linker's log is an error, not a link of nothing; an
/// empty log (a Unix linker's that discarded nothing) isn't.
#[test]
fn a_file_that_is_no_linker_log() {
    let session = Session::default();
    let of = |log: &Path| {
        linkerlog::compute(
            &session,
            &linkerlog::Request {
                log,
                question: linkerlog::Question::Summary,
                limit: usize::MAX,
            },
        )
    };
    let e = of(&testdata("four-formats/shop.exe")).unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    let empty = std::env::temp_dir().join(format!("hexc-empty-log-{}.txt", std::process::id()));
    std::fs::write(&empty, "\r\n").unwrap();
    let found = of(&empty);
    std::fs::remove_file(&empty).unwrap();
    assert!(found.is_ok(), "{found:?}");
}

/// The Rust program of tools/rust/build-shop.cmd, in each format (the last
/// without debug information).
const SHOPS: [&str; 4] = [
    "rust/shop-x86_64-windows.exe",
    "rust/shop-x86_64-linux",
    "rust/shop-wasm.wasm",
    "rust/shop-arm64-macos",
];

fn generics_of(name: &str, filter: Option<&str>) -> generics::Response {
    let image = testdata(name);
    let request = generics::Request {
        image: &image,
        debug: None,
        filter,
        limit: usize::MAX,
    };
    generics::compute(&Session::default(), &request).unwrap()
}

/// Each generic function once, its versions apart, with who instantiated
/// it.
#[test]
fn generic_functions_and_who_used_them() {
    for shop in SHOPS {
        let found = generics_of(shop, None);
        assert!(found.rust);
        let of = |name: &str| -> Vec<&generics::Function> {
            found.functions.iter().filter(|f| f.name == name).collect()
        };
        let sorts = of("sorting::sort<_>");
        let [sort] = sorts[..] else {
            panic!("{shop}: {found:?}");
        };
        assert_eq!(
            (sort.instantiation_count, sort.copy_count),
            (2, 2),
            "{shop}"
        );
        assert_eq!(sort.of_crate, "sorting 1.4.2", "{shop}");
        assert!(sort.certain && sort.size > sort.largest_size, "{shop}");
        let by: Vec<_> = sort
            .instantiators
            .iter()
            .map(|b| (b.name.as_str(), b.copy_count))
            .collect();
        assert_eq!(by, [("pricing", 1), ("shop", 1)], "{shop}");
        // (Two of the newer version's, one of the older's.)
        let mut money: Vec<usize> = of("money::largest<_>")
            .iter()
            .map(|f| f.copy_count)
            .collect();
        money.sort_unstable();
        assert_eq!(money, [1, 2], "{shop}");
        assert_eq!(of("shop::run<_>").len(), 1, "{shop}");
        // Not generic.
        assert!(of("money::round").is_empty() && of("pricing::total").is_empty());
        let size: u64 = found.functions.iter().map(|f| f.size).sum();
        assert_eq!(size, found.size);
        assert_eq!(found.crates.iter().map(|c| c.size).sum::<u64>(), size);
        assert!(size < found.code_size, "{shop}");
    }
    let found = generics_of(SHOPS[1], Some("sort"));
    assert_eq!(found.functions.len(), 1);
    // C++.
    let found = generics_of("xref/xref-x64.exe", None);
    assert!(!found.rust && found.functions.is_empty());
}

fn panics_of(name: &str) -> panics::Response {
    let image = testdata(name);
    let request = panics::Request {
        image: &image,
        debug: None,
        limit: usize::MAX,
    };
    panics::compute(&Session::default(), &request).unwrap()
}

/// What can panic, whose it is, and what is there for that alone.
#[test]
fn what_panics_cost() {
    for shop in SHOPS {
        let found = panics_of(shop);
        assert!(found.rust);
        // Every way the program panics: a division, an index, an `expect`,
        // a `panic!`, an async function resumed.
        for (kind, calls) in [
            ("core::panicking::panic_const::panic_const_div_by_zero", 2),
            ("core::option::expect_failed", 1),
            ("core::panicking::panic_fmt", 1),
        ] {
            let k = found.kinds.iter().find(|k| k.name == kind);
            assert_eq!(
                k.map(|k| k.call_count),
                Some(calls),
                "{shop}: {kind}: {found:?}"
            );
        }
        assert_eq!(
            found.kinds.iter().map(|k| k.call_count).sum::<usize>(),
            found.call_count
        );
        assert_eq!(
            found.crates.iter().map(|c| c.call_count).sum::<usize>(),
            found.call_count
        );
        assert_eq!(
            found.callers.iter().map(|c| c.code_size).sum::<u64>(),
            found.code.size
        );
        // The two versions of one crate, each with its division; and none
        // of a function that only formats.
        let rounds = found.callers.iter().filter(|c| c.name == "money::round");
        let crates: HashSet<&str> = rounds.map(|c| c.of_crate.as_str()).collect();
        assert_eq!(crates.len(), 2, "{shop}: {crates:?}");
        for c in &found.callers {
            assert!(c.code_size < c.size, "{shop}: {c:?}");
        }
        let only = |name: &str| found.only.iter().any(|o| o.name == name);
        assert!(only("core::panicking::panic_fmt") && only("core::option::expect_failed"));
        assert!(!only("money::round") && !only("sorting::sort::<u32>"));
        // Where from: each file of the program's, and its name.
        assert!(found.locations.count >= 9, "{shop}: {:?}", found.locations);
        assert!(
            found.location_files.count >= 5,
            "{shop}: {:?}",
            found.location_files
        );
        let sorting = found.crates.iter().find(|c| c.name == "sorting 1.4.2");
        assert!(
            sorting.is_some_and(|c| c.locations.count > 0),
            "{shop}: {found:?}"
        );
        let known = found.reached_data.unwrap_or_default().size;
        assert_eq!(
            found.size,
            found.panic_functions.size + found.code.size + found.reached_functions.size + known
        );
    }
    let found = panics_of("xref/xref-x64.exe");
    assert!(!found.rust && found.size == 0);
}

/// Each future, and what it holds over each wait: the same of a PDB and of
/// DWARF.
#[test]
fn futures_and_what_they_hold() {
    for (shop, sizes) in SHOPS
        .iter()
        .zip([[304, 264, 2], [304, 264, 2], [288, 264, 2]])
    {
        let image = testdata(shop);
        let mut request = futures::Request {
            image: &image,
            debug: None,
            filter: None,
            limit: usize::MAX,
        };
        let session = Session::default();
        let found = futures::compute(&session, &request).unwrap();
        let of: Vec<(&str, u64)> = found
            .futures
            .iter()
            .map(|f| (f.name.as_str(), f.size))
            .collect();
        let names = [
            "shop::checkout::{async_fn_env#0}",
            "shop::fetch::{async_fn_env#0}",
            "shop::checkout::{async_fn#0}::{async_block_env#0}",
        ];
        let expected: Vec<(&str, u64)> = names.into_iter().zip(sizes).collect();
        assert_eq!(of, expected, "{shop}");
        let fetch = &found.futures[1];
        assert_eq!(fetch.of_crate.as_deref(), Some("shop"), "{shop}");
        let waits: Vec<&futures::State> = fetch
            .states
            .iter()
            .filter(|s| matches!(s.at, futures::At::Wait(_)))
            .collect();
        assert_eq!(waits.len(), 2, "{shop}: {fetch:?}");
        for w in waits {
            let page = &w.holds[0];
            assert_eq!((page.name.as_str(), page.size), ("page", 256), "{shop}");
            assert!(w.size <= fetch.size, "{shop}: {w:?}");
        }
        request.filter = Some("block");
        let blocks = futures::compute(&session, &request).unwrap().futures;
        assert_eq!(blocks.len(), 1, "{shop}");
    }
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
            ("Padded", Some(12), 6, owns)
        );
    }
    let e = ask("types/types.exe", "Nope").unwrap_err();
    assert!(matches!(e, Error::NotFound(_)), "{e:?}");
    let e = ask("types/types.exe", "(").unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
}

/// An importer that can't be read is an error: what it imports would
/// otherwise be said to be imported by nothing.
#[test]
fn an_importer_that_is_missing() {
    let session = Session::default();
    let image = testdata("linkopts/libexp.so");
    let of = |importer: &str| {
        let importers = [testdata(importer)];
        let request = recommend::Request {
            importers: &importers,
            ..recommend::Request::of(&image)
        };
        recommend::compute(&session, &request)
    };
    let found = of("linkopts/exp-main").unwrap();
    assert_eq!(
        (found.importer_count, found.importers_cut),
        (Some(1), false)
    );
    let e = of("linkopts/nonesuch").unwrap_err();
    assert!(matches!(e, Error::Program(_)), "{e:?}");
}

/// The limit is of each recommendation's examples: how many there are is
/// still said, and what they save.
#[test]
fn a_recommendation_with_some_of_its_examples() {
    let session = Session::default();
    let image = testdata("linkopts/libexp.so");
    let all = recommend::compute(&session, &recommend::Request::of(&image)).unwrap();
    let request = recommend::Request {
        limit: 1,
        ..recommend::Request::of(&image)
    };
    let some = recommend::compute(&session, &request).unwrap();
    assert_eq!(all.saving, some.saving);
    assert!(all.recommendations.iter().any(|r| r.example_count > 1));
    for (all, some) in all.recommendations.iter().zip(&some.recommendations) {
        assert_eq!(all.examples.len(), all.example_count);
        assert_eq!(some.example_count, all.example_count);
        assert_eq!(some.examples.len(), some.example_count.min(1));
    }
}

/// Budgets met, exceeded, and that aren't one: what is wrong with those is
/// the request's fault, not the program's.
#[test]
fn budgets() {
    use turbonop_program::maps::Files;

    let directory = std::env::temp_dir().join(format!("explore-budget-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let path = directory.join("budget.json");
    let image = testdata("xref/xref-x64.exe");
    let check = |rules: &str, base: bool| {
        std::fs::write(&path, format!(r#"{{"rules": [{rules}]}}"#)).unwrap();
        let request = budget::Request {
            budget: &path,
            image: Files::of(&image),
            base: base.then(|| Files::of(&image)),
            source_maps: &[],
            stripped: false,
        };
        budget::compute(&Session::default(), &request)
    };
    let found = check(r#"{"maxFile": "1 GiB"}"#, false).unwrap();
    assert!(found.met && found.rule_count == 1 && found.violations.is_empty());
    let text = r#"{"source": "sections", "match": "^\\.text$", "maxVm": 1}"#;
    let found = check(text, false).unwrap();
    assert!(!found.met);
    let [text] = &found.violations[..] else {
        panic!("{found:?}");
    };
    assert_eq!((text.label.as_deref(), text.measure), (Some(".text"), "vm"));
    let growth = r#"{"source": "symbols", "maxFileGrowth": 0}"#;
    assert!(check(growth, true).unwrap().met);
    for wrong in [
        growth,
        r#"{"maxFile": "lots"}"#,
        r#"{"source": "nonesuch", "maxFile": 1}"#,
    ] {
        let e = check(wrong, false).unwrap_err();
        assert!(matches!(e, Error::Request(_)), "{wrong}: {e:?}");
    }
    std::fs::remove_dir_all(&directory).unwrap();
    let e = check_missing(&path, &image);
    assert!(matches!(e, Error::Program(_)), "{e:?}");
}

/// Why no image can be held to a budget that isn't there.
fn check_missing(budget: &Path, image: &Path) -> Error {
    let request = budget::Request {
        budget,
        image: turbonop_program::maps::Files::of(image),
        base: None,
        source_maps: &[],
        stripped: false,
    };
    budget::compute(&Session::default(), &request).unwrap_err()
}

/// An audit of an image without debug information has no objects, but all
/// its members, with the record of the link, and why.
#[test]
fn an_audit_without_debug_information() {
    let image = testdata("elf/relr.so");
    let mut request = security::Request {
        image: &image,
        debug: None,
        audit: true,
    };
    let session = Session::default();
    let found = security::compute(&session, &request).unwrap();
    assert!(found.audit_error.is_some());
    let v = serde_json::to_value(&found).unwrap();
    assert_eq!(v["audit"]["objectCount"], 0);
    assert!(v["audit"]["compilerOptions"].is_array() && v["audit"]["builds"].is_array());
    assert!(v["auditError"].is_string());
    request.audit = false;
    let found = security::compute(&session, &request).unwrap();
    assert!(found.audit.is_none() && found.audit_error.is_none());
}

/// A root is trusted for the answer it is given for, and no other: it was
/// trusted from then on, by every later question of a server's.
#[test]
fn a_root_is_trusted_for_one_answer() {
    let session = Session::default();
    let image = testdata("signature/signed-ecdsa.exe");
    let root = [testdata("signature/test-root.cer")];
    let trusted = |roots: &[PathBuf]| {
        let request = signature::Request {
            image: &image,
            roots,
        };
        let found = signature::compute(&session, &request).unwrap();
        let signer = found.report.authenticode[0].signer.as_ref();
        let chain = signer.and_then(|s| s.chain.as_ref());
        chain.is_some_and(|c| c.trusted.is_some())
    };
    assert!(trusted(&root));
    assert!(!trusted(&[]));
    // What isn't a certificate is the request's fault.
    let request = signature::Request {
        image: &image,
        roots: std::slice::from_ref(&image),
    };
    let e = signature::compute(&session, &request).unwrap_err();
    assert!(matches!(e, Error::Request(_)), "{e:?}");
}

/// An overview's parts sum to its sections; a table's rows to its total.
#[test]
fn sizes_add_up() {
    let session = Session::default();
    let image = testdata("lines/lines.exe");
    let files = Files::of(&image);
    let found = size::overview(&session, &files).unwrap().unwrap();
    assert!(matches!(found.debug, size::DebugSource::Pdb(_)));
    let sections = found.sections.iter().map(|s| s.size.file).sum::<u64>();
    assert_eq!(found.total.file, sections);
    assert!(found.attributed.of_groups && found.attributed.size.file <= found.attributed.of.file);
    for all in [&found.libraries, &found.compilands] {
        assert!(!all.is_empty());
        assert!(all.is_sorted_by(|a, b| a.size.file >= b.size.file));
    }
    // An object has none: only its data sources.
    let object = testdata("llvm-bitcode/embed-coff.obj");
    assert!(
        size::overview(&session, &Files::of(&object))
            .unwrap()
            .is_none()
    );

    let images = size::Images {
        image: files,
        base: Some(files),
        more: &[],
        more_bases: &[],
        source_maps: &[],
        counting: Counting::default(),
    };
    // A custom source's labels and name are the table's too.
    let config = "custom_data_source: { name: \"kind\" base_data_source: \"sections\" \
                  rewrite: { pattern: \"^\\\\.text\" replacement: \"code\" } }";
    let mut config = turbonop_size::custom::parse_config(config).unwrap();
    let custom = config.custom_sources.remove(0);
    let sources = [size::DataSource {
        name: custom.name.clone(),
        source: custom.base,
        custom: Some(custom),
    }];
    let table = size::table(&session, &images, &sources, None)
        .unwrap()
        .answer;
    assert_eq!(table.columns, ["kind"]);
    assert!(table.strings.iter().any(|s| s == "code"));
    assert!(!table.strings.iter().any(|s| s == ".text"));
    // Compared with itself, nothing changed, and all of it is listed.
    assert_eq!((table.total.file, table.total.vm), (0, 0));
    let len = std::fs::metadata(&image).unwrap().len();
    assert_eq!(u64::try_from(table.total.old_file), Ok(len));
    let v = serde_json::to_value(&table).unwrap();
    assert_eq!(v["oldFile"], len);
    assert_eq!(v["rows"][0].as_array().unwrap().len(), 5);
}

/// A table of several images, filtered: what a report of them is, summed.
#[test]
fn a_table_is_filtered_and_summed_as_a_report_is() {
    let session = Session::default();
    let sources: Vec<size::DataSource> = [Source::InputFiles, Source::Sections, Source::Symbols]
        .map(size::DataSource::from)
        .into();
    let filter = regex::Regex::new("price|[.]data").unwrap();
    for (one, two) in [
        ("shop.exe", "shop-v2.exe"),
        ("shop.elf", "shop-v2.elf"),
        ("shop.macho", "shop-v2.macho"),
        ("shop.wasm", "shop-v2.wasm"),
    ] {
        let [one, two] = [one, two].map(|n| testdata(&format!("four-formats/{n}")));
        let more = [two];
        for base in [None, Some(Files::of(&one))] {
            let images = size::Images {
                image: Files::of(&one),
                base,
                more: &more,
                more_bases: &[],
                source_maps: &[],
                counting: Counting::default(),
            };
            let request = size::ReportRequest {
                images,
                sources: &sources,
                filter: Some(&filter),
                rows: turbonop_size::rollup::Options::default(),
            };
            let report = size::report(&session, &request).unwrap().answer;
            let table = size::table(&session, &images, &sources, Some(&filter));
            let table = table.unwrap().answer;
            let left = table.filtered.unwrap();
            assert_eq!((left.file, left.vm), report.filtered, "{one:?}");
            assert!(left.file > 0 && table.total.file + table.total.old_file > 0);
            let total = (table.total.file, table.total.vm);
            assert_eq!(total, (report.total.file, report.total.vm), "{one:?}");
            let v = serde_json::to_value(&table).unwrap();
            assert_eq!(v["filtered"]["file"], left.file);
            for name in [&one, &more[0]] {
                let name = name.to_str().unwrap();
                let mentioned = table.strings.iter().any(|s| s == name);
                assert!(mentioned, "{name}: {:?}", &table.strings[..3]);
            }
        }
    }
}

/// Each symbol a report names is where `symbols` has it, and only there.
#[test]
fn a_report_s_symbols_are_where_the_image_has_them() {
    let session = Session::default();
    for (name, total) in [
        ("shop.exe", "shop::total(const shop::Order&)"),
        ("shop.elf", "shop::total()"),
        ("shop.macho", "shop::total()"),
        ("shop.wasm", "shop::total(shop::Order const&)"),
    ] {
        let image = testdata(&format!("four-formats/{name}"));
        let images = size::Images {
            image: Files::of(&image),
            base: None,
            more: &[],
            more_bases: &[],
            source_maps: &[],
            counting: Counting {
                stripped: true,
                ..Counting::default()
            },
        };
        let found = size::addresses(&session, &images, &[]).unwrap().answer;
        let opened = session.open(&image, None).unwrap();
        let program = opened.program().unwrap();
        let shown = |a| Address(turbonop_image::ImageView::shown_address(&program.image, a));
        let symbols = program.symbols().unwrap();
        let real = symbols
            .iter()
            .filter(|s| s.name.starts_with("shop::total("));
        let at = found.names.iter().find(|n| n.name == total);
        let at = at.unwrap_or_else(|| panic!("{name}: {:?}", found.names));
        let want: Vec<Address> = real.map(|s| shown(s.addr)).collect();
        assert_eq!(at.addresses, want, "{name}");
        assert!(found.names.is_sorted_by_key(|n| n.addresses[0]));
        let all: HashSet<Address> = symbols.iter().map(|s| shown(s.addr)).collect();
        let listed = found.names.iter().flat_map(|n| &n.addresses);
        assert!(listed.clone().all(|a| all.contains(a)), "{name}");
        // (Nearly all of them: some bytes are labeled by what holds them.)
        assert!(2 * listed.count() > all.len(), "{name}: {}", all.len());
        // By another source's names.
        let raw = [Source::Sections.into(), Source::RawSymbols.into()];
        let raw = size::addresses(&session, &images, &raw).unwrap().answer;
        let mangled = raw.names.iter().find(|n| n.addresses == want).unwrap();
        assert!(mangled.name.contains("total"), "{name}: {}", mangled.name);
    }
}

/// A configuration file's sources and those given as text, together.
#[test]
fn configurations_add_up() {
    let dir = std::env::temp_dir().join(format!("explore-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("rules.bloaty");
    let define = |name: &str| {
        format!(
            "custom_data_source {{ name: \"{name}\" base_data_source: \"symbols\" \
             rewrite {{ pattern: \"^std::(.)\" replacement: \"std \\\\1\" }} }}"
        )
    };
    let text = format!(
        "{} data_source: \"one\" source_filter: \"x\"",
        define("one")
    );
    std::fs::write(&file, text).unwrap();
    let with = |texts: &[&str]| size::configuration(Some(&file), texts.iter().copied());
    let both = with(&[
        &define("two"),
        "data_source: \"two\" data_source: \"compilands\"",
    ])
    .unwrap();
    let v = serde_json::to_value(size::sources(&both, None)).unwrap();
    assert_eq!(v["sources"][0]["name"], "sections");
    assert_eq!(v["custom"][0]["name"], "one");
    assert_eq!(v["custom"][1]["base"], "symbols");
    assert_eq!(v["custom"][1]["rewrites"][0]["pattern"], "^std::(.)");
    assert_eq!(v["custom"][1]["rewrites"][0]["replacement"], "std \\1");
    assert_eq!(v["dataSources"], serde_json::json!(["two", "compileunits"]));
    assert_eq!(v["sourceFilter"], "x");
    for (wrong, why) in [
        (define("one"), "defined twice"),
        (define("a,b"), "without commas"),
        (define(""), "needs one"),
        ("custom_data_source {".to_string(), "missing }"),
    ] {
        let e = with(&[&wrong]).unwrap_err().to_string();
        assert!(e.contains(why), "{wrong}: {e}");
    }
    let _ = std::fs::remove_file(&file);
    let gone = with(&[]).unwrap_err().to_string();
    assert!(gone.contains("rules.bloaty"), "{gone}");
    let _ = std::fs::remove_dir(&dir);
}
