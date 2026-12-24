//! Reading objects in place, from synthetic objects.

use turbonop_coff::{ComdatSelection, Machine, StorageClass};
use turbonop_coff_object::ObjectFile;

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

/// A minimal x64 object with a long section name and a COMDAT section.
fn object() -> Vec<u8> {
    let mut b = Buf::default();
    b.u16(0, Machine::AMD64.0)
        .u16(2, 2)
        .u32(8, 0x100)
        .u32(12, 4);
    b.section(20, b"/4", 0, 0, 0, 0, 0x4210_0040);
    b.section(60, b".text$mn", 0, 0, 0x10, 0xC0, 0x6050_1020);
    // Symbols at 0x100: .text$mn section symbol + 1 aux, then the COMDAT
    // symbol (long name), then an unrelated symbol.
    let sym = |b: &mut Buf,
               i: usize,
               name: &[u8],
               value: u32,
               section: i16,
               class: StorageClass,
               aux: u8| {
        let o = 0x100 + i * 18;
        b.bytes(o, name)
            .u32(o + 8, value)
            .u16(o + 12, section as u16)
            .bytes(o + 16, &[class.0, aux]);
    };
    sym(&mut b, 0, b".text$mn", 0, 2, StorageClass::STATIC, 1);
    sym(
        &mut b,
        2,
        &[0, 0, 0, 0, 16, 0, 0, 0],
        0,
        2,
        StorageClass::EXTERNAL,
        0,
    );
    sym(&mut b, 3, b"other", 0, 1, StorageClass::STATIC, 0);
    // String table.
    let st = 0x100 + 4 * 18;
    // Offsets: ".debug$S" at 4, "verylongcomdatname" at 16.
    let strings = b"\0\0\0\0.debug$S\0\0\0\0verylongcomdatname\0";
    b.bytes(st, strings)
        .u32(st, u32::try_from(strings.len()).unwrap());
    b.0
}

#[test]
fn parses_object() {
    let data = object();
    let pe = ObjectFile::parse(&data).unwrap();
    assert_eq!(pe.section_name(&pe.sections()[0]), b".debug$S");
    assert_eq!(pe.section_name(&pe.sections()[1]), b".text$mn");
    let symbols = pe.symbols().unwrap().unwrap();
    assert_eq!(symbols.iter().count(), 3);
    let comdat = symbols.comdat_symbols(2)[2].unwrap();
    assert_eq!(symbols.name(&comdat), Some(&b"verylongcomdatname"[..]));
    assert!(symbols.comdat_symbols(2)[1].is_none());
}

/// A `/bigobj` object: one section, and symbols of 20 bytes, including a
/// section definition whose associated section number needs `HighNumber`.
fn bigobj() -> Vec<u8> {
    let mut b = Buf::default();
    b.u16(0, 0)
        .u16(2, 0xFFFF)
        .u16(4, 2)
        .u16(6, Machine::AMD64.0)
        .u32(8, 0x1234);
    b.bytes(
        12,
        &[
            0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4,
            0xDC, 0xB8,
        ],
    );
    b.u32(44, 1).u32(48, 0x100).u32(52, 3);
    b.section(56, b".text$mn", 0, 0, 0x10, 0xC0, 0x6050_1020);
    // Symbols at 0x100 (20 bytes each): the section symbol, its aux
    // record, then a COMDAT symbol.
    b.bytes(0x100, b".text$mn")
        .u32(0x100 + 8, 0)
        .u32(0x100 + 12, 1)
        .bytes(0x100 + 18, &[StorageClass::STATIC.0, 1]);
    let aux = 0x100 + 20;
    b.u32(aux, 0x10)
        .u16(aux + 4, 2)
        .u16(aux + 6, 0)
        .u32(aux + 8, 0xABCD)
        .u16(aux + 12, 0x0002)
        .bytes(aux + 14, &[5])
        .u16(aux + 16, 0x0001);
    let s = 0x100 + 40;
    b.bytes(s, b"comdat\0\0")
        .u32(s + 8, 0)
        .u32(s + 12, 1)
        .bytes(s + 18, &[StorageClass::EXTERNAL.0, 0]);
    // An empty string table.
    b.u32(0x100 + 60, 4);
    b.0
}

#[test]
fn parses_bigobj() {
    let data = bigobj();
    let pe = ObjectFile::parse(&data).unwrap();
    assert!(pe.is_bigobj());
    assert_eq!(pe.machine(), Machine::AMD64);
    assert_eq!(pe.file_header().time_date_stamp.get(), 0x1234);
    assert_eq!(pe.sections().len(), 1);
    assert_eq!(pe.section_name(&pe.sections()[0]), b".text$mn");
    let symbols = pe.symbols().unwrap().unwrap();
    assert_eq!(symbols.record_size(), 20);
    assert_eq!(symbols.len(), 3);
    let all: Vec<_> = symbols.iter().collect();
    assert_eq!(all.len(), 2);
    let def = all[0].section_definition().unwrap();
    assert_eq!(def.length, 0x10);
    assert_eq!(def.relocations, 2);
    assert_eq!(def.checksum, 0xABCD);
    assert_eq!(def.selection, ComdatSelection::ASSOCIATIVE);
    assert_eq!(def.number, 0x0001_0002);
    let comdat = symbols.comdat_symbols(2)[1].unwrap();
    assert_eq!(symbols.name(&comdat), Some(&b"comdat"[..]));
    assert_eq!(comdat.index, 2);
    assert!(all[1].section_definition().is_none());
    let one_pass = symbols.comdat_symbols(1);
    assert_eq!(one_pass[1].map(|s| s.index), Some(2));
    // Other anonymous objects (version 0: import objects) are not COFF.
    let mut import = data.clone();
    import[4] = 0;
    assert!(ObjectFile::parse(&import).is_err());
    // A section count beyond the file.
    let mut bad = data.clone();
    bad[44..48].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    assert!(ObjectFile::parse(&bad).is_err());
    // A symbol count beyond the file: no table.
    let mut bad = data;
    bad[52..56].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    let pe = ObjectFile::parse(&bad).unwrap();
    assert!(pe.symbols().is_err());
}

#[test]
fn symbol_tables_keep_what_fits() {
    let data = object();
    let pe = ObjectFile::parse(&data).unwrap();
    let symbols = pe.symbols().unwrap().unwrap();
    assert_eq!(symbols.record_size(), 18);
    assert_eq!(symbols.len(), 4);
    assert!(symbols.get(4).is_none());
    // The section symbol's aux count can't reach past the table.
    let s = symbols.get(0).unwrap();
    assert_eq!(s.aux_count(), 1);
    assert_eq!(s.section, 2);
    let def = s.section_definition().unwrap();
    assert_eq!(def.number, 0);
}

/// An object has no magic number: other files' first bytes read as a header.
#[test]
fn another_file_is_not_detected_as_an_object() {
    let data = object();
    assert!(ObjectFile::detect(&data).is_some());
    // A ZIP archive's local header: 1,027 sections of "machine" 0x4b50.
    let mut zip = vec![0; 0x10000];
    zip[..4].copy_from_slice(b"PK\x03\x04");
    assert_eq!(ObjectFile::parse(&zip).unwrap().sections().len(), 1027);
    assert!(ObjectFile::detect(&zip).is_none());
}
