//! The size model from an image and its linker map
//! (`testdata/linkerlog`, built by `tools/linkerlog/build.cmd`).

use turbonop_image::{AnyImage, ImageView};
use turbonop_program_model::map;
use turbonop_size::rollup::Rollup;
use turbonop_size::sources::{self, Inputs, Source};

fn testdata(name: &str) -> Vec<u8> {
    let p = format!(
        "{}/../../../testdata/linkerlog/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&p).unwrap_or_else(|e| panic!("{p}: {e}"))
}

#[test]
fn model_from_a_map() {
    let image_data = testdata("main.exe");
    let image = AnyImage::parse(&image_data).unwrap();
    let text = String::from_utf8(testdata("main.map")).unwrap();
    let linkmap = turbonop_linkmap::parse(&text);
    let (model, symbols) = map::model(&image, &linkmap).unwrap();
    // Sections are the image's; groups are the map's (those with bytes).
    assert_eq!(model.sections.len(), image.sections().len());
    let named: Vec<&str> = model.groups.iter().map(|g| g.name.as_str()).collect();
    for g in linkmap.groups.iter().filter(|g| g.length > 0) {
        assert!(named.contains(&g.name.as_str()), "{}", g.name);
    }
    // Every piece lies in its group.
    for p in &model.pieces {
        if p.group != turbonop_program_model::NO_GROUP {
            let g = &model.groups[p.group as usize];
            assert!(
                p.range.addr >= g.addr && p.range.end() <= g.addr + g.extent(),
                "{p:?} {g:?}"
            );
        }
    }
    // Libraries and compilands as the map names them.
    let libs: Vec<&str> = model.libraries.iter().map(|l| l.name.as_str()).collect();
    assert!(libs.contains(&"libucrt.lib"), "{libs:?}");
    assert!(libs.contains(&"main.obj"), "{libs:?}");
    assert!(model.compilands.iter().any(|c| c.name == "main.obj"));
    // Symbols: functions and data, sized to the next, within their groups.
    let main = symbols.iter().find(|s| s.name == "main").unwrap();
    assert_eq!(
        main.kind,
        turbonop_program_model::symbols::SymbolKind::Function
    );
    assert!(main.size.file > 0);
    assert!(symbols.windows(2).all(|w| w[0].addr < w[1].addr));
    assert!(
        symbols.iter().any(|s| s.name.contains("operator new")),
        "undecorated"
    );
    // Every data source labels every file byte.
    let inputs = Inputs {
        model: Some(&model),
        symbols: Some(&symbols),
        file_name: "main.exe",
        lines: None,
        crates: None,
        linkage: None,
    };
    let maps = sources::maps(&image, inputs, Source::ALL);
    let rollup = Rollup::new(&maps);
    assert_eq!(rollup.file, image_data.len() as i64);
    // The compilands' bytes are most of the code and data.
    let attributed: u64 = model
        .totals(|p| Some(p.compiland))
        .values()
        .map(|t| t.size.file)
        .sum();
    let in_groups: u64 = model.groups.iter().map(|g| g.size.file).sum();
    assert!(
        attributed * 10 > in_groups * 9,
        "{attributed} of {in_groups}"
    );
}

/// What a PE image itself describes has the same symbols with a map as with
/// a PDB, and the map's own names go around them.
#[test]
fn what_the_image_describes_is_named_with_a_map_too() {
    use turbonop_debuginfo::DebugInfo;
    use turbonop_program_model::symbols::{Symbol, SymbolKind};
    let read = |extension: &str| {
        testdata(&format!(
            "../sizebench/bin/PEParser.Tests.Dllx64.{extension}"
        ))
    };
    let (data, pdb) = (read("dll"), read("pdb"));
    let image = AnyImage::parse(&data).unwrap();
    let text = String::from_utf8_lossy(&read("map")).into_owned();
    let (_, with_map) = map::model(&image, &turbonop_linkmap::parse(&text)).unwrap();
    let debug = DebugInfo::parse(&pdb).unwrap();
    let model = turbonop_program_model::model::model(&image, &debug).unwrap();
    let with_pdb = turbonop_program_model::symbols::build(&image, &debug, &model).unwrap();
    let described = |symbols: &[Symbol]| -> Vec<(u64, SymbolKind, u64)> {
        let named = |k: SymbolKind| {
            matches!(
                k,
                SymbolKind::Function
                    | SymbolKind::PrimaryBlock
                    | SymbolKind::SeparatedBlock
                    | SymbolKind::Thunk
                    | SymbolKind::Data
                    | SymbolKind::Public
                    | SymbolKind::String
            )
        };
        symbols
            .iter()
            .filter(|s| !named(s.kind))
            .map(|s| (s.addr, s.kind, s.size.file))
            .collect()
    };
    let (a, b) = (described(&with_map), described(&with_pdb));
    assert!(a.len() > 100, "{}", a.len());
    assert_eq!(a, b);
    // And nothing is named twice.
    let ends = with_map.windows(2).filter(|w| {
        matches!(w[0].kind, SymbolKind::Function | SymbolKind::Data)
            && w[0].addr + w[0].size.vm > w[1].addr
    });
    assert_eq!(ends.count(), 0);
}

#[test]
fn damaged_maps_do_not_panic() {
    let image_data = testdata("main.exe");
    let image = AnyImage::parse(&image_data).unwrap();
    let text = String::from_utf8(testdata("main.map")).unwrap();
    // Truncations, and section numbers past the image's.
    for len in (0..text.len()).step_by(text.len() / 50) {
        let cut = &text[..text.floor_char_boundary(len)];
        let _ = map::model(&image, &turbonop_linkmap::parse(cut));
    }
    let shifted = text.replace(" 0001:", " 0099:");
    let (model, _) = map::model(&image, &turbonop_linkmap::parse(&shifted)).unwrap();
    assert!(model.groups.iter().all(|g| !g.name.starts_with(".text")));
}

/// The crate (or C++'s top-level namespace) a symbol's name is in.
#[test]
fn crates_of_names() {
    use turbonop_size::sources::crate_of;
    let c = |n: &str| crate_of(n);
    assert_eq!(c("core::fmt::write"), Some("core".into()));
    assert_eq!(
        c("std::rt::lang_start_internal::h0123456789abcdef"),
        Some("std".into())
    );
    // An impl: its type's crate; a generic's or a primitive's: its trait's.
    assert_eq!(
        c("<alloc::vec::Vec<T> as core::ops::drop::Drop>::drop"),
        Some("alloc".into())
    );
    assert_eq!(c("<&T as core::fmt::Debug>::fmt"), Some("core".into()));
    assert_eq!(
        c("<corpus::Square<u8> as corpus::Shape>::area"),
        Some("corpus".into())
    );
    assert_eq!(c("<[u8]>::len"), Some("[global]".into()));
    // C++: the top-level namespace, the anonymous one, or none.
    assert_eq!(
        c("std::vector<int, std::allocator<int> >::push_back(int const&)"),
        Some("std".into())
    );
    assert_eq!(
        c("llvm::DenseMap<int, int>::grow(unsigned int)"),
        Some("llvm".into())
    );
    assert_eq!(
        c("(anonymous namespace)::Helper::run()"),
        Some("(anonymous namespace)".into())
    );
    assert_eq!(c("main"), Some("[global]".into()));
    assert_eq!(c("take(std::string)"), Some("[global]".into()));
    // Not a symbol's name.
    assert_eq!(c("[section .rodata]"), None);
    assert_eq!(c(""), None);
}
