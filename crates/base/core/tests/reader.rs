//! Fixed- and runtime-order integer reads, by `Reader` and at a position.

use turbonop_core::{
    Endian, ErrorKind, Reader, i16_at, i16_be_at, i16_le_at, i32_at, i32_be_at, i32_le_at, i64_at,
    i64_be_at, i64_le_at, u16_at, u16_be_at, u16_le_at, u32_at, u32_be_at, u32_le_at, u64_at,
    u64_be_at, u64_le_at,
};
use turbonop_global_alloc as _;

const DATA: [u8; 9] = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0xF9];

#[test]
fn reads_at_a_position() {
    assert_eq!(u16_le_at(&DATA, 0), Some(0x0201));
    assert_eq!(u16_be_at(&DATA, 0), Some(0x0102));
    assert_eq!(u32_le_at(&DATA, 1), Some(0x0504_0302));
    assert_eq!(u32_be_at(&DATA, 1), Some(0x0203_0405));
    assert_eq!(u64_le_at(&DATA, 0), Some(0x0807_0605_0403_0201));
    assert_eq!(u64_be_at(&DATA, 1), Some(0x0203_0405_0607_08F9));
    assert_eq!(i16_le_at(&DATA, 7), Some(-0x6F8));
    assert_eq!(i16_be_at(&DATA, 7), Some(0x08F9));
    assert_eq!(i32_be_at(&DATA, 5), Some(0x0607_08F9));
    assert_eq!(i32_le_at(&DATA, 5), Some(0xF908_0706_u32.cast_signed()));
    assert_eq!(
        i64_le_at(&DATA, 1),
        Some(0xF908_0706_0504_0302_u64.cast_signed())
    );
    assert_eq!(i64_be_at(&DATA, 0), Some(0x0102_0304_0506_0708));
    for (endian, le) in [(Endian::Little, true), (Endian::Big, false)] {
        macro_rules! pick {
            ($l:expr, $b:expr) => {
                if le { $l } else { $b }
            };
        }
        assert_eq!(
            u16_at(&DATA, 3, endian),
            pick!(u16_le_at(&DATA, 3), u16_be_at(&DATA, 3))
        );
        assert_eq!(
            u32_at(&DATA, 3, endian),
            pick!(u32_le_at(&DATA, 3), u32_be_at(&DATA, 3))
        );
        assert_eq!(
            u64_at(&DATA, 1, endian),
            pick!(u64_le_at(&DATA, 1), u64_be_at(&DATA, 1))
        );
        assert_eq!(
            i16_at(&DATA, 7, endian),
            pick!(i16_le_at(&DATA, 7), i16_be_at(&DATA, 7))
        );
        assert_eq!(
            i32_at(&DATA, 5, endian),
            pick!(i32_le_at(&DATA, 5), i32_be_at(&DATA, 5))
        );
        assert_eq!(
            i64_at(&DATA, 0, endian),
            pick!(i64_le_at(&DATA, 0), i64_be_at(&DATA, 0))
        );
    }
}

#[test]
fn reads_at_a_position_check_bounds() {
    assert_eq!(u16_le_at(&DATA, 8), None);
    assert_eq!(u16_be_at(&DATA, 7), Some(0x08F9));
    assert_eq!(u32_be_at(&DATA, 6), None);
    assert_eq!(u64_le_at(&DATA, 2), None);
    assert_eq!(u64_be_at(&DATA, 9), None);
    assert_eq!(i32_at(&DATA, 10, Endian::Big), None);
    // Offsets near the top of the address space don't wrap.
    assert_eq!(u32_le_at(&DATA, usize::MAX), None);
    assert_eq!(u64_at(&DATA, usize::MAX - 3, Endian::Little), None);
    assert_eq!(u16_le_at(&[], 0), None);
}

#[test]
fn reader_reads_either_order() {
    let mut r = Reader::with_base(&DATA, 0x40);
    assert_eq!(r.u16_be(), Ok(0x0102));
    assert_eq!(r.u16_le(), Ok(0x0403));
    assert_eq!(r.u32(Endian::Big), Ok(0x0506_0708));
    assert_eq!(r.i8(), Ok(-7));
    assert!(r.is_empty());
    let mut r = Reader::new(&DATA);
    assert_eq!(r.u64_be(), Ok(0x0102_0304_0506_0708));
    let e = r.u16(Endian::Little).unwrap_err();
    assert_eq!((e.kind, e.offset), (ErrorKind::Truncated, 8));
    // A failed read does not advance.
    assert_eq!(r.position(), 8);
    let mut r = Reader::new(&DATA);
    assert_eq!(r.i16_be(), Ok(0x0102));
    assert_eq!(r.i16_le(), Ok(0x0403));
    assert_eq!(r.i16(Endian::Big), Ok(0x0506));
    assert_eq!(r.i16(Endian::Little), Ok(0x0807));
    let mut r = Reader::new(&DATA[1..]);
    assert_eq!(r.i32_le(), Ok(0x0504_0302));
    assert_eq!(r.i32_be(), Ok(0x0607_08F9));
    let mut r = Reader::new(&DATA[1..]);
    assert_eq!(r.i32(Endian::Little), Ok(0x0504_0302));
    assert_eq!(r.i32(Endian::Big), Ok(0x0607_08F9));
    let mut r = Reader::new(&DATA);
    assert_eq!(r.i64_le(), Ok(0x0807_0605_0403_0201));
    let mut r = Reader::new(&DATA);
    assert_eq!(r.i64_be(), Ok(0x0102_0304_0506_0708));
    let mut r = Reader::new(&DATA[1..]);
    assert_eq!(r.u64(Endian::Little), Ok(0xF908_0706_0504_0302));
    let mut r = Reader::new(&DATA[1..]);
    assert_eq!(r.i64(Endian::Big), Ok(0x0203_0405_0607_08F9));
    let mut r = Reader::new(&DATA[5..]);
    assert_eq!(r.u32_le(), Ok(0xF908_0706));
    let mut r = Reader::new(&DATA[5..]);
    assert_eq!(r.u32_be(), Ok(0x0607_08F9));
    let mut r = Reader::new(&DATA);
    assert_eq!(r.u64_le(), Ok(0x0807_0605_0403_0201));
}
