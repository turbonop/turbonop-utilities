//! `ObjectFile`: objects read in place, images refused; what it reads is
//! what `MachO` reads, and what the model reads.

use turbonop_global_alloc as _;

use turbonop_macho::{FileType, MachO};
use turbonop_macho_object::{Object, ObjectFile};

fn testdata(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../testdata/macho")
            .join(name),
    )
    .unwrap()
}

#[test]
fn objects_are_read_and_images_refused() {
    for name in ["program-arm64.o", "program-x86_64.o"] {
        let data = testdata(name);
        let o = ObjectFile::parse(&data).unwrap();
        assert_eq!(o.header().filetype, FileType::OBJECT, "{name}");
        let m = MachO::parse(&data).unwrap();
        assert_eq!(o.load_commands(), m.load_commands(), "{name}");
        assert_eq!(o.segments().len(), 1, "{name}");
        // The model's sections and symbols are the same ones.
        let model = Object::parse(&data).unwrap();
        assert_eq!(o.sections().len(), model.section_count(), "{name}");
        for (s, t) in o.sections().iter().zip(model.sections()) {
            assert_eq!(s.sectname, t.name(), "{name}");
            assert_eq!(s.addr, t.addr, "{name}");
            assert_eq!(s.kind(), t.kind(), "{name}");
            assert_eq!(o.relocations(s).len(), t.relocations.len(), "{name}");
        }
        assert_eq!(o.symbols().len(), model.symbols.len(), "{name}");
    }
    for name in [
        "program-arm64",
        "libsecond-arm64.dylib",
        "program-arm64.dwarf",
    ] {
        assert!(ObjectFile::parse(&testdata(name)).is_err(), "{name}");
    }
}
