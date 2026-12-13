//! The editable image (`model::Image`) over testdata's images: written
//! back byte for byte; laid out afresh, the same where link.exe or
//! lld-link laid it out; edited, laid out, and read back.

use std::path::{Path, PathBuf};

use turbonop_pe_image::ImageFile;
use turbonop_pe_image::model::{Image, checksum};

/// The images under `path`, by extension, not the fuzzer's damaged ones.
fn walk(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        if path.file_name().is_some_and(|n| n == "fuzz") {
            return;
        }
        for entry in std::fs::read_dir(path).unwrap().flatten() {
            walk(&entry.path(), out);
        }
    } else if path.extension().is_some_and(|e| {
        ["dll", "exe", "sys", "efi"]
            .iter()
            .any(|wanted| e.eq_ignore_ascii_case(wanted))
    }) {
        out.push(path.to_path_buf());
    }
}

fn testdata_images() -> Vec<(PathBuf, Vec<u8>)> {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    let mut paths = Vec::new();
    walk(&root, &mut paths);
    paths.sort();
    paths
        .into_iter()
        .map(|p| {
            let data = std::fs::read(&p).unwrap();
            (p, data)
        })
        .filter(|(_, data)| ImageFile::parse(data).is_ok())
        .collect()
}

#[test]
fn testdata_images_write_back_byte_for_byte() {
    let images = testdata_images();
    for (path, data) in &images {
        let image = Image::parse(data).unwrap();
        let written = image.write().unwrap();
        assert!(written == *data, "{}", path.display());
    }
    assert!(images.len() >= 80, "{}", images.len());
}

/// Whether link.exe or lld-link wrote it: the linkers whose layout
/// `lay_out` follows. (MinGW's ld pads and places otherwise.)
fn from_link_or_lld(path: &Path) -> bool {
    let p = path.to_string_lossy().replace('\\', "/");
    !["/mingw/", "/clr/", "/deps/", "/signature/", "/PEParser"]
        .iter()
        .any(|other| p.contains(other))
}

#[test]
fn laying_out_link_exes_images_changes_nothing() {
    let mut same = 0;
    let mut differ = Vec::new();
    for (path, data) in testdata_images() {
        if !from_link_or_lld(&path) {
            continue;
        }
        let mut image = Image::parse(&data).unwrap();
        image.lay_out().unwrap();
        if image.write().unwrap() == data {
            same += 1;
        } else {
            differ.push(path);
        }
    }
    assert!(
        differ.is_empty(),
        "{same} the same; laid out otherwise: {differ:#?}"
    );
    assert!(same >= 60, "{same}");
}

#[test]
fn checksums_match_the_headers() {
    let mut checked = 0;
    for (path, data) in testdata_images() {
        let image = Image::parse(&data).unwrap();
        if image.headers.check_sum == 0 {
            continue;
        }
        checked += 1;
        assert_eq!(
            checksum(&data, image.checksum_offset()),
            image.headers.check_sum,
            "{}",
            path.display()
        );
    }
    assert!(checked >= 3, "{checked}");
}

#[test]
fn a_grown_section_moves_the_ones_after_it() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/diff/diff-v1.exe");
    let data = std::fs::read(path).unwrap();
    let original = ImageFile::parse(&data).unwrap();
    let mut image = Image::parse(&data).unwrap();
    let text = image
        .sections
        .iter()
        .position(|s| s.name.starts_with(b".text"))
        .unwrap();
    // Grow .text by more than a page, in memory and in the file.
    let grown: u32 = 0x1234;
    let s = &mut image.sections[text];
    let used = s.virtual_size as usize;
    let data_mut = s.data.to_mut();
    data_mut.truncate(used);
    data_mut.resize(used + grown as usize, 0xCC);
    s.virtual_size += grown;
    image.lay_out().unwrap();

    let written = image.write().unwrap();
    let after = ImageFile::parse(&written).unwrap();
    let alignment = after.optional_header().section_alignment();
    let file_alignment = after.optional_header().file_alignment();
    assert_eq!(after.sections().len(), original.sections().len());
    for (index, (old, new)) in original.sections().iter().zip(after.sections()).enumerate() {
        let new_address = new.virtual_address.get();
        assert_eq!(new_address % alignment, 0);
        assert_eq!(new.pointer_to_raw_data.get() % file_alignment, 0);
        if index < text {
            assert_eq!(new_address, old.virtual_address.get());
        } else if index > text {
            assert!(new_address > old.virtual_address.get());
            // Its bytes moved with it.
            assert_eq!(after.section_data(new), original.section_data(old));
        }
    }
    let new_text = &after.sections()[text];
    let bytes = after.section_data(new_text);
    assert_eq!(
        &bytes[..used],
        &original.section_data(&original.sections()[text])[..used]
    );
    assert!(
        bytes[used..used + grown as usize]
            .iter()
            .all(|&b| b == 0xCC)
    );
    let last = after.sections().last().unwrap();
    assert!(
        after.optional_header().size_of_image()
            >= last.virtual_address.get() + last.virtual_size.get()
    );
    // And it writes back as it is.
    assert_eq!(Image::parse(&written).unwrap().write().unwrap(), written);
}

#[test]
fn every_laid_out_image_reads_back_and_lays_out_the_same_again() {
    for (path, data) in testdata_images() {
        let mut image = Image::parse(&data).unwrap();
        image.lay_out().unwrap();
        let written = image.write().unwrap();
        let again = Image::parse(&written).unwrap();
        assert!(again.write().unwrap() == written, "{}", path.display());
        let mut twice = again;
        twice.lay_out().unwrap();
        assert!(twice.write().unwrap() == written, "{}", path.display());
    }
}
