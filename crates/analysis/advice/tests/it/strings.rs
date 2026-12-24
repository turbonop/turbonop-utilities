//! The strings of an image's read-only data, in every format: found where
//! each keeps it.

use turbonop_advice::strings::{build_paths, duplicate_strings};
use turbonop_image::AnyImage;

/// `shop` (tools/four-formats), with `text` in place of its table of
/// prices: 256 integers, which count by 7 for each 8 of them.
fn shop(format: &str, text: &[u8]) -> Vec<u8> {
    let path = format!(
        "{}/../../../testdata/four-formats/shop.{format}",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut data = std::fs::read(path).unwrap();
    let start: Vec<u8> = (1..=8i32).chain([8]).flat_map(i32::to_le_bytes).collect();
    let at = data
        .windows(start.len())
        .position(|w| w == start)
        .unwrap_or_else(|| panic!("{format}: no table"));
    assert!(text.len() < 1024);
    data[at..at + 1024].fill(0);
    data[at..at + text.len()].copy_from_slice(text);
    data
}

#[test]
fn build_paths_in_every_format() {
    let text = b"/builds/shop/src/a.cpp\0/builds/shop/src/b.cpp\0";
    for format in ["exe", "elf", "macho", "wasm"] {
        let data = shop(format, text);
        let image = AnyImage::parse(&data).unwrap();
        let found = build_paths(&image);
        assert_eq!(found.len(), 1, "{format}: {found:?}");
        assert_eq!(found[0].root, "/builds/shop/src", "{format}");
        assert_eq!(found[0].paths.len(), 2, "{format}");
    }
}

#[test]
fn duplicate_strings_in_every_format() {
    let text = b"the same words\0others\0the same words\0";
    for format in ["exe", "elf", "macho", "wasm"] {
        let data = shop(format, text);
        let image = AnyImage::parse(&data).unwrap();
        let found = duplicate_strings(&image, &|_| false);
        let same = found.iter().find(|d| d.text == "the same words");
        let same = same.unwrap_or_else(|| panic!("{format}: {found:?}"));
        assert_eq!(same.copies.len(), 2, "{format}");
        assert_eq!(same.size, 15, "{format}");
    }
}
