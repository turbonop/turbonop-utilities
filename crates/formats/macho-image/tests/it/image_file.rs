//! `ImageFile`: which files it reads, and its mapping of preferred
//! addresses to the file, checked against the segments and sections
//! testdata/macho's images have.

use turbonop_macho::{FileType, MachO};
use turbonop_macho_image::ImageFile;

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/macho")
            .join(name),
    )
    .unwrap()
}

#[test]
fn images_are_read_and_objects_refused() {
    for name in ["program-arm64", "program-x86_64", "libsecond-arm64.dylib"] {
        let data = testdata(name);
        let image = ImageFile::parse(&data).unwrap();
        assert_ne!(image.header().filetype, FileType::OBJECT, "{name}");
        // (What it shares, it reads as MachO does.)
        let m = MachO::parse(&data).unwrap();
        assert_eq!(image.load_commands(), m.load_commands(), "{name}");
        assert_eq!(image.sections(), m.sections(), "{name}");
    }
    for name in ["program-arm64.o", "program-x86_64.o"] {
        assert!(ImageFile::parse(&testdata(name)).is_err(), "{name}");
        assert!(ImageFile::new(MachO::parse(&testdata(name)).unwrap()).is_err());
    }
}

#[test]
fn preferred_addresses_map_to_the_file() {
    for name in ["program-arm64", "program-x86_64", "unwind-arm64.dylib"] {
        let data = testdata(name);
        let image = ImageFile::parse(&data).unwrap();
        // The base: the segment that maps the file's start (`__TEXT`).
        let text = image
            .segments()
            .iter()
            .find(|s| s.name == b"__TEXT")
            .unwrap();
        assert_eq!(image.image_base(), text.vmaddr, "{name}");
        assert_eq!(image.address_to_offset(text.vmaddr), Some(0), "{name}");
        // Every section with bytes in the file: at its offset.
        for s in image
            .sections()
            .iter()
            .filter(|s| !s.is_zerofill() && s.size > 0)
        {
            assert_eq!(
                image.address_to_offset(s.addr),
                Some(u64::from(s.offset)),
                "{name}"
            );
            let at = s.offset as usize;
            assert_eq!(
                image.bytes_at_address(s.addr, s.size),
                Some(&data[at..at + usize::try_from(s.size).unwrap()]),
                "{name}"
            );
        }
        // `__PAGEZERO` (an executable's, at 0) maps nothing; past the end
        // neither.
        if image.segments().iter().any(|s| s.name == b"__PAGEZERO") {
            assert_eq!(image.address_to_offset(0), None, "{name}");
        }
        let end = image
            .segments()
            .iter()
            .map(|s| s.vmaddr + s.vmsize)
            .max()
            .unwrap();
        assert_eq!(image.address_to_offset(end), None, "{name}");
        assert_eq!(
            image.bytes_at_address(text.vmaddr, text.filesize + 1),
            None,
            "{name}"
        );
    }
}

/// The entitlements a signature holds, and none where it holds none.
#[test]
fn entitlements() {
    let read = |name: &str| {
        let data = testdata(&format!("../deps/process/macho/{name}"));
        ImageFile::parse(&data)
            .unwrap()
            .entitlements()
            .map(|e| String::from_utf8(e.to_vec()).unwrap())
    };
    let open = read("open").unwrap();
    assert!(
        open.contains("<key>com.apple.security.cs.disable-library-validation</key><true/>"),
        "{open}"
    );
    assert_eq!(read("libunsigned.dylib"), None);
    assert_eq!(read("libadhoc.dylib"), None);
}
