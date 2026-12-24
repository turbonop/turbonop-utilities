//! An image whose section headers are gone: the sections its program
//! headers and dynamic section show are those its headers gave.

use turbonop_global_alloc as _;

use turbonop_elf::{FileType, SectionType};
use turbonop_elf_image::ImageFile;

fn testdata() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata")
}

/// Every linked image of the test data: its name, and its bytes.
fn images() -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    for dir in ["elf", "four-formats", "rust"] {
        for entry in std::fs::read_dir(testdata().join(dir)).unwrap() {
            let path = entry.unwrap().path();
            if !path.is_file() {
                continue;
            }
            let data = std::fs::read(&path).unwrap();
            let linked = ImageFile::parse(&data).is_ok_and(|i| {
                matches!(
                    i.header().kind,
                    FileType::Executable | FileType::SharedObject
                ) && !i.segments().is_empty()
            });
            if linked {
                out.push((path.file_name().unwrap().to_string_lossy().into(), data));
            }
        }
    }
    out.sort();
    out
}

/// `data` without its section headers: its header says it has none.
fn without_headers(mut data: Vec<u8>) -> Vec<u8> {
    let (at, wide, counts) = if data[4] == 2 {
        (0x28, 8, 0x3C)
    } else {
        (0x20, 4, 0x30)
    };
    data[at..at + wide].fill(0);
    data[counts..counts + 4].fill(0);
    data
}

#[test]
fn the_tables_are_where_the_headers_had_them() {
    let mut found = std::collections::BTreeMap::new();
    let images = images();
    assert!(images.len() > 30, "{}", images.len());
    for (name, data) in images {
        let whole = ImageFile::parse(&data).unwrap().with_sections_inferred();
        assert!(!whole.sections_inferred(), "{name}");
        let bare = without_headers(data.clone());
        let bare = ImageFile::parse(&bare).unwrap();
        assert!(bare.sections().len() <= 1, "{name}");
        let bare = bare.with_sections_inferred();
        assert!(bare.sections_inferred(), "{name}");
        let mut past = 0;
        for s in &bare.sections()[1..] {
            assert!(s.addr >= past && s.size > 0, "{name}: {s:?}");
            past = s.addr + s.size;
            let text = String::from_utf8_lossy(s.name);
            if text.starts_with('[') || text == ".note" {
                continue;
            }
            // (Named for what it is in every image: `.rel.plt` may be in
            // `.rela.dyn`'s range, and `.got`'s linkers differ.)
            let was = whole
                .sections()
                .iter()
                .find(|w| w.addr == s.addr && w.size > 0 && w.kind != SectionType::NOBITS)
                .unwrap_or_else(|| panic!("{name}: nothing is where {s:?} is"));
            assert_eq!(was.offset, s.offset, "{name}: {text}");
            assert_eq!(was.kind, s.kind, "{name}: {text}");
            // (One whose size nothing says runs to the next, padding and all.)
            let padding = s.size.checked_sub(was.size);
            assert!(
                padding.is_some_and(|n| n < 16),
                "{name}: {text}: {s:?} {was:?}"
            );
            *found.entry(text.into_owned()).or_insert(0) += 1;
        }
        // (All the code there was is in code here.)
        for w in whole.sections() {
            use turbonop_elf::section_flags::{ALLOC, EXECINSTR};
            if w.flags & (ALLOC | EXECINSTR) == ALLOC | EXECINSTR && w.size > 0 {
                let holds = |s: &&turbonop_elf::Section<'_>| {
                    s.flags & EXECINSTR != 0
                        && s.addr <= w.addr
                        && w.addr + w.size <= s.addr + s.size
                };
                assert!(bare.sections().iter().any(|s| holds(&s)), "{name}: {w:?}");
            }
        }
    }
    for name in [
        ".dynsym",
        ".dynstr",
        ".dynamic",
        ".eh_frame",
        ".eh_frame_hdr",
        ".rela.dyn",
        ".relr.dyn",
        ".gnu.hash",
        ".ARM.exidx",
    ] {
        assert!(found.contains_key(name), "{name}: {found:?}");
    }
}

/// However an image is cut short or altered, its sections are inferred or
/// not: nothing panics, and none is out of order.
#[test]
fn damage_is_survived() {
    let check = |data: &[u8]| {
        let Ok(image) = ImageFile::parse(data) else {
            return;
        };
        let image = image.with_sections_inferred();
        let mut past = 0;
        for s in image.sections().iter().skip(1) {
            assert!(!image.sections_inferred() || s.addr >= past);
            past = s.addr.saturating_add(s.size);
        }
    };
    for name in ["elf/program.so", "elf/program-arm-linux-gnueabihf"] {
        let data = without_headers(std::fs::read(testdata().join(name)).unwrap());
        for end in (0..data.len()).step_by(37) {
            check(&data[..end]);
        }
        let image = ImageFile::parse(&data).unwrap();
        let whole = |n: u64| usize::try_from(n).unwrap();
        let headers = 0..whole(image.elf().header_range().1) + 56 * image.segments().len();
        let dynamic = image
            .segments()
            .iter()
            .find(|p| p.kind == turbonop_elf::SegmentType::DYNAMIC)
            .map_or(0..0, |p| whole(p.offset)..whole(p.offset + p.filesz));
        for at in headers.chain(dynamic) {
            for value in [0, 1, 0x7F, 0x80, 0xFF] {
                let mut data = data.clone();
                data[at] = value;
                check(&data);
            }
        }
    }
}
