//! A ZIP archive made for a test (turbonop-deps' too).

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0u32, |mut crc, &b| {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (crc & 1).wrapping_neg());
        }
        crc
    })
}

/// An archive of `files`, stored.
pub fn stored(files: &[(&str, &[u8])]) -> Vec<u8> {
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    let u32 = |n: usize| u32::try_from(n).unwrap().to_le_bytes();
    let u16 = |n: usize| u16::try_from(n).unwrap().to_le_bytes();
    for (name, data) in files {
        let at = out.len();
        let mut common = vec![20, 0, 0, 0, 0, 0, 0, 0, 0x21, 0];
        common.extend(crc32(data).to_le_bytes());
        common.extend(u32(data.len()));
        common.extend(u32(data.len()));
        common.extend(u16(name.len()));
        common.extend([0; 2]);
        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(name.as_bytes());
        out.extend(*data);
        directory.extend(b"PK\x01\x02\x14\0");
        directory.extend(&common);
        directory.extend([0; 10]);
        directory.extend(u32(at));
        directory.extend(name.as_bytes());
    }
    let at = out.len();
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    out.extend(u16(files.len()));
    out.extend(u16(files.len()));
    out.extend(u32(directory.len()));
    out.extend(u32(at));
    out.extend([0; 2]);
    out
}
