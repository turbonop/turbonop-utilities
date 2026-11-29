//! CRC-32: known values, a bit-at-a-time reference, pieces, and inputs
//! large enough to be split across the cores.

use turbonop_core::crc32::{self, Crc32};
use turbonop_global_alloc as _;

/// The register updated a bit at a time: the definition.
fn reference(mut register: u32, data: &[u8]) -> u32 {
    for &b in data {
        register ^= u32::from(b);
        for _ in 0..8 {
            register = if register & 1 != 0 {
                (register >> 1) ^ 0xEDB8_8320
            } else {
                register >> 1
            };
        }
    }
    register
}

fn random(len: usize, mut seed: u64) -> Vec<u8> {
    (0..len)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed.to_le_bytes()[4]
        })
        .collect()
}

#[test]
fn known_values() {
    assert_eq!(crc32::checksum(b""), 0);
    assert_eq!(crc32::checksum(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        crc32::checksum(b"The quick brown fox jumps over the lazy dog"),
        0x414F_A339
    );
    assert_eq!(crc32::checksum(&[0; 32]), 0x190A_55AD);
    assert_eq!(crc32::checksum(&[0xFF; 32]), 0xFF6C_AB0B);
    // The bare register: zero in, zero out, for any number of zeros.
    assert_eq!(crc32::update(0, b""), 0);
    assert_eq!(crc32::update(0, &[0; 100]), 0);
    assert_eq!(crc32::update(!0, b"123456789"), !0xCBF4_3926);
}

/// At every length up to past where long inputs go in lanes, and at
/// every alignment of the start.
#[test]
fn matches_the_reference_at_every_length() {
    let data = random(100_100, 0x9E37_79B9_7F4A_7C15);
    for len in (0..1100).chain(4000..4300).chain([65_537, 100_003]) {
        let d = &data[..len];
        assert_eq!(crc32::checksum(d), !reference(!0, d), "{len}");
        assert_eq!(crc32::update(0, d), reference(0, d), "{len}");
        let d = &data[len % 16..len + len % 16];
        assert_eq!(crc32::update(0x1234_5678, d), reference(0x1234_5678, d));
    }
}

#[test]
fn pieces_give_the_whole() {
    let data = random(300, 7);
    let whole = crc32::checksum(&data);
    for split in 0..=data.len() {
        let mut c = Crc32::new();
        c.update(&data[..split]);
        c.update(&data[split..]);
        assert_eq!(c.finish(), whole, "{split}");
        // Registers of pieces combined.
        let first = crc32::update(!0, &data[..split]);
        let second = crc32::update(0, &data[split..]);
        assert_eq!(
            !crc32::combine(first, second, (data.len() - split) as u64),
            whole
        );
    }
    // Byte by byte, and nothing at all.
    let mut c = Crc32::default();
    for b in &data {
        c.update(core::slice::from_ref(b));
    }
    assert_eq!(c.finish(), whole);
    assert_eq!(Crc32::new().finish(), 0);
    // Any length combines.
    let _ = crc32::combine(1, 2, u64::MAX);
}

/// Inputs past the size split across the cores (with the `parallel`
/// feature) give the register of the bytes in order.
#[test]
fn large_inputs() {
    let data = random(37 << 20 | 5, 99);
    let want = reference(!0, &data);
    assert_eq!(crc32::update(!0, &data), want);
    assert_eq!(crc32::update(0, &data), reference(0, &data));
    let mut c = Crc32::new();
    c.update(&data[..13 << 20]);
    c.update(&data[13 << 20..]);
    assert_eq!(c.finish(), !want);
    // Combined past a long run of zeros.
    let zeros = vec![0u8; 9 << 20];
    let joined = [&data[..1000], &zeros[..]].concat();
    assert_eq!(
        crc32::combine(crc32::update(!0, &data[..1000]), 0, zeros.len() as u64),
        crc32::update(!0, &joined)
    );
}
