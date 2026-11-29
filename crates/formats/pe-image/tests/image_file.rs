//! Reading images' headers, from a synthetic image.

use turbonop_global_alloc as _;

use turbonop_coff::Machine;
use turbonop_core::{ErrorKind, Rva, Va};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::consts::{debug_type, directory, magic};

/// A little-endian byte buffer that grows as fields are written.
#[derive(Default)]
struct Buf(Vec<u8>);

impl Buf {
    fn bytes(&mut self, offset: usize, bytes: &[u8]) -> &mut Self {
        if self.0.len() < offset + bytes.len() {
            self.0.resize(offset + bytes.len(), 0);
        }
        self.0[offset..offset + bytes.len()].copy_from_slice(bytes);
        self
    }
    fn u16(&mut self, offset: usize, v: u16) -> &mut Self {
        self.bytes(offset, &v.to_le_bytes())
    }
    fn u32(&mut self, offset: usize, v: u32) -> &mut Self {
        self.bytes(offset, &v.to_le_bytes())
    }
    fn u64(&mut self, offset: usize, v: u64) -> &mut Self {
        self.bytes(offset, &v.to_le_bytes())
    }
    #[allow(clippy::too_many_arguments)]
    fn section(
        &mut self,
        offset: usize,
        name: &[u8],
        vsize: u32,
        va: u32,
        raw: u32,
        ptr: u32,
        flags: u32,
    ) {
        self.bytes(offset, name)
            .u32(offset + 8, vsize)
            .u32(offset + 12, va)
            .u32(offset + 16, raw)
            .u32(offset + 20, ptr)
            .u32(offset + 36, flags);
    }
}

/// A minimal PE32+ DLL: two sections, with a debug directory in `.rdata`
/// holding a single REPRO entry.
fn image64() -> Vec<u8> {
    let mut b = Buf::default();
    b.bytes(0, b"MZ").u32(0x3C, 0x80).bytes(0x80, b"PE\0\0");
    // File header.
    b.u16(0x84, Machine::AMD64.0)
        .u16(0x86, 2)
        .u32(0x88, 0x1234_5678)
        .u16(0x94, 0xF0)
        .u16(0x96, 0x2022);
    // Optional header.
    let o = 0x98;
    b.u16(o, magic::PE32_PLUS)
        .bytes(o + 2, &[14, 38])
        .u32(o + 16, 0x1010) // entry point
        .u32(o + 20, 0x1000) // base of code
        .u64(o + 24, 0x1_8000_0000)
        .u32(o + 32, 0x1000)
        .u32(o + 36, 0x200)
        .u32(o + 56, 0x3000) // size of image
        .u32(o + 60, 0x200) // size of headers
        .u16(o + 68, 3)
        .u64(o + 72, 0x10_0000)
        .u32(o + 108, 16);
    // Debug directory entry.
    b.u32(o + 112 + 6 * 8, 0x2000).u32(o + 112 + 6 * 8 + 4, 28);
    let s = o + 0xF0;
    b.section(s, b".text", 0x20, 0x1000, 0x200, 0x200, 0x6000_0020);
    b.section(s + 40, b".rdata", 0x40, 0x2000, 0x200, 0x400, 0x4000_0040);
    b.u32(0x400 + 12, debug_type::REPRO);
    b.bytes(0x5FF, &[0]);
    b.0
}

#[test]
fn parses_image() {
    let data = image64();
    let pe = ImageFile::parse(&data).unwrap();
    assert_eq!(pe.machine(), Machine::AMD64);
    assert!(pe.is_dll());
    let opt = pe.optional_header();
    assert!(opt.is_64());
    assert_eq!(opt.image_base(), Va(0x1_8000_0000));
    assert_eq!(opt.address_of_entry_point(), 0x1010);
    assert_eq!(opt.size_of_stack_reserve(), 0x10_0000);
    assert_eq!(opt.base_of_data(), None);
    assert_eq!(
        (opt.major_linker_version(), opt.minor_linker_version()),
        (14, 38)
    );
    assert_eq!(pe.data_directories().len(), 16);
    assert!(pe.data_directory(directory::EXPORT).is_none());
    assert_eq!(pe.sections().len(), 2);
    assert_eq!(pe.section_name(&pe.sections()[1]), b".rdata");
    assert_eq!(pe.debug_directories().unwrap().len(), 1);
    assert!(pe.is_reproducible());
}

#[test]
fn rva_mapping() {
    let data = image64();
    let pe = ImageFile::parse(&data).unwrap();
    assert_eq!(pe.rva_to_offset(Rva(0x10)), Some(0x10)); // headers
    assert_eq!(pe.rva_to_offset(Rva(0x1000)), Some(0x200));
    assert_eq!(pe.rva_to_offset(Rva(0x101F)), Some(0x21F));
    assert_eq!(pe.rva_to_offset(Rva(0x1020)), None); // past the virtual size
    assert_eq!(pe.rva_to_offset(Rva(0x2010)), Some(0x410));
    assert_eq!(pe.rva_to_offset(Rva(0x5000)), None);
    assert_eq!(pe.bytes_at_rva(Rva(0x1000), 0x20).unwrap().len(), 0x20);
    assert!(pe.bytes_at_rva(Rva(0x1000), 0x21).is_err());
    assert!(pe.bytes_at_rva(Rva(0x1010), 0).unwrap().is_empty());
}

#[test]
fn directory_count_is_bounded_by_optional_header_size() {
    let mut data = image64();
    // Claim 100 directories; only 16 fit in the declared optional header.
    data[0x98 + 108..0x98 + 112].copy_from_slice(&100u32.to_le_bytes());
    assert_eq!(
        ImageFile::parse(&data).unwrap().data_directories().len(),
        16
    );
    data[0x98 + 108..0x98 + 112].copy_from_slice(&2u32.to_le_bytes());
    let pe = ImageFile::parse(&data).unwrap();
    assert_eq!(pe.data_directories().len(), 2);
    assert!(pe.debug_directories().unwrap().is_empty());
}

#[test]
fn malformed_images() {
    let data = image64();
    // Truncated in the section table.
    let err = ImageFile::parse(&data[..0x98 + 0xF0 + 50]).unwrap_err();
    assert_eq!(err.kind, ErrorKind::Truncated);
    // Bad optional header magic.
    let mut bad = data.clone();
    bad[0x98] = 0x77;
    assert_eq!(
        ImageFile::parse(&bad).unwrap_err().kind,
        ErrorKind::Unsupported
    );
    // No PE signature.
    let mut bad = data.clone();
    bad[0x80] = b'X';
    assert_eq!(
        ImageFile::parse(&bad).unwrap_err().kind,
        ErrorKind::BadMagic
    );
    // Every truncation is an error, never a panic.
    for len in 0..data.len() {
        let _ =
            ImageFile::parse(&data[..len]).map(|pe| (pe.debug_directories(), pe.is_reproducible()));
    }
}
