//! Reading the parts images and objects share, from synthetic objects.

use turbonop_global_alloc as _;

use turbonop_coff::raw::FileHeader;
use turbonop_coff::{Coff, Machine, StorageClass, section_characteristics as scn};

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
    fn section(&mut self, offset: usize, name: &[u8], raw: u32, ptr: u32, flags: u32) {
        self.bytes(offset, name)
            .u32(offset + 16, raw)
            .u32(offset + 20, ptr)
            .u32(offset + 36, flags);
    }
}

/// A minimal x64 object with a long section name and a COMDAT section.
fn object() -> Vec<u8> {
    let mut b = Buf::default();
    b.u16(0, Machine::AMD64.0)
        .u16(2, 2)
        .u32(8, 0x100)
        .u32(12, 4);
    b.section(20, b"/4", 0, 0, 0x4210_0040);
    b.section(60, b".text$mn", 0x10, 0xC0, 0x6050_1020);
    // Symbols at 0x100: .text$mn section symbol + 1 aux, then the COMDAT
    // symbol (long name), then an unrelated symbol.
    let sym = |b: &mut Buf, i: usize, name: &[u8], section: i16, class: StorageClass, aux: u8| {
        let o = 0x100 + i * 18;
        b.bytes(o, name)
            .u16(o + 12, section.cast_unsigned())
            .bytes(o + 16, &[class.0, aux]);
    };
    sym(&mut b, 0, b".text$mn", 2, StorageClass::STATIC, 1);
    sym(
        &mut b,
        2,
        &[0, 0, 0, 0, 16, 0, 0, 0],
        2,
        StorageClass::EXTERNAL,
        0,
    );
    sym(&mut b, 3, b"other", 1, StorageClass::STATIC, 0);
    // String table: ".debug$S" at 4, "verylongcomdatname" at 16.
    let st = 0x100 + 4 * 18;
    let strings = b"\0\0\0\0.debug$S\0\0\0\0verylongcomdatname\0";
    b.bytes(st, strings)
        .u32(st, u32::try_from(strings.len()).unwrap());
    b.0
}

fn read(data: &[u8]) -> turbonop_core::Result<Coff<'_>> {
    let header: FileHeader = *turbonop_core::read_at(data, 0)?;
    let count = u64::from(header.number_of_sections.get());
    Coff::new(data, header, 20, count, false)
}

#[test]
fn reads_sections_and_symbols() {
    let data = object();
    let coff = read(&data).unwrap();
    assert_eq!(coff.machine(), Machine::AMD64);
    assert!(!coff.is_bigobj());
    assert_eq!(coff.section_name(&coff.sections()[0]), b".debug$S");
    assert_eq!(coff.section_name(&coff.sections()[1]), b".text$mn");
    let symbols = coff.symbols().unwrap().unwrap();
    assert_eq!(symbols.iter().count(), 3);
    let comdat = symbols.comdat_symbol(2).unwrap();
    assert_eq!(symbols.name(&comdat), Some(&b"verylongcomdatname"[..]));
    assert_eq!(comdat.storage_class, StorageClass::EXTERNAL);
    assert!(symbols.comdat_symbol(1).is_none());
    assert_eq!(symbols.comdat_symbols(2)[2].map(|s| s.index), Some(2));
}

#[test]
fn symbol_tables_keep_what_fits() {
    let data = object();
    let coff = read(&data).unwrap();
    let symbols = coff.symbols().unwrap().unwrap();
    assert_eq!(symbols.record_size(), 18);
    assert_eq!(symbols.len(), 4);
    assert!(symbols.get(4).is_none());
    // The section symbol's aux count can't reach past the table.
    let s = symbols.get(0).unwrap();
    assert_eq!(s.aux_count(), 1);
    assert_eq!(s.section, 2);
    assert_eq!(s.section_definition().unwrap().number, 0);
    // A table that runs past the file is refused.
    let mut bad = data;
    bad[12..16].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(read(&bad).unwrap().symbols().is_err());
}

#[test]
fn moved_symbol_tables() {
    // The same symbol table, 0x40 bytes later.
    let data = object();
    let mut moved = data[..0x100].to_vec();
    moved.resize(0x140, 0);
    moved.extend_from_slice(&data[0x100..]);
    let coff = read(&moved).unwrap().with_symbol_table(0x140);
    let symbols = coff.symbols().unwrap().unwrap();
    let comdat = symbols.comdat_symbol(2).unwrap();
    assert_eq!(symbols.name(&comdat), Some(&b"verylongcomdatname"[..]));
    assert_eq!(coff.section_name(&coff.sections()[0]), b".debug$S");
}

#[test]
fn relocations() {
    let mut data = object();
    // Two relocations of .text$mn at 0x200.
    let at = data.len().max(0x200);
    data.resize(at + 20, 0);
    data[at..at + 4].copy_from_slice(&4u32.to_le_bytes());
    data[at + 8..at + 10].copy_from_slice(&4u16.to_le_bytes());
    data[60 + 24..60 + 28].copy_from_slice(&u32::try_from(at).unwrap().to_le_bytes());
    data[60 + 32..60 + 34].copy_from_slice(&2u16.to_le_bytes());
    let coff = read(&data).unwrap();
    let relocations = coff.section_relocations(&coff.sections()[1]);
    assert_eq!(relocations.len(), 2);
    assert_eq!(relocations[0].virtual_address.get(), 4);
    assert_eq!(relocations[0].kind.get(), 4);
    assert!(coff.section_relocations(&coff.sections()[0]).is_empty());
    // More than 0xFFFF: the first record holds the count, itself included.
    let flags = 0x6050_1020 | scn::LNK_NRELOC_OVFL;
    data[60 + 36..60 + 40].copy_from_slice(&flags.to_le_bytes());
    data[60 + 32..60 + 34].copy_from_slice(&0xFFFFu16.to_le_bytes());
    data[at..at + 4].copy_from_slice(&2u32.to_le_bytes());
    let coff = read(&data).unwrap();
    let relocations = coff.section_relocations(&coff.sections()[1]);
    assert_eq!(relocations.len(), 1);
    assert_eq!(relocations[0].kind.get(), 0);
}
