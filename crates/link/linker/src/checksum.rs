//! The image's checksum, as `CheckSumMappedFile` computes it.

use crate::image_headers::ImageHeaders;

/// The image's checksum, as `CheckSumMappedFile` computes it: the
/// one's-complement sum of its 16-bit words (the CheckSum field as zero;
/// an odd last byte as a word), folded to 16 bits, plus its length. Summed
/// a megabyte a thread.
pub fn checksum(image: &[u8]) -> u32 {
    checksum_folded(checksum_sum(image), image.len())
}

/// Where the checksum of `image`, one the linker made, is.
pub fn checksum_offset(image: &[u8]) -> usize {
    ImageHeaders::of(image)
        .expect("the linker's image has headers")
        .check_sum()
}

/// [`checksum`]'s sum of the image's words, not yet folded (the CheckSum
/// field's taken out): so a word changed later is taken out and its new
/// value added ([`checksum_words`]), the image not summed again.
pub fn checksum_sum(image: &[u8]) -> u64 {
    const BLOCK: usize = 1 << 20;
    let field = checksum_offset(image);
    let sums = turbonop_par::map_range(image.len().div_ceil(BLOCK), 1, |i| {
        let start = i * BLOCK;
        let part = &image[start..(start + BLOCK).min(image.len())];
        let (words, rest) = part.as_chunks::<2>();
        let sum: u64 = words
            .iter()
            .map(|&w| u64::from(u16::from_le_bytes(w)))
            .sum();
        sum + rest.first().map_or(0, |&b| u64::from(b))
    });
    let sum: u64 = sums.iter().sum();
    // (The field's own words, taken out.)
    sum - checksum_words(&image[field..field + 4])
}

/// The sum of `bytes`' 16-bit words (an odd last byte as a word), at an
/// even offset in the image.
pub fn checksum_words(bytes: &[u8]) -> u64 {
    let (words, rest) = bytes.as_chunks::<2>();
    words
        .iter()
        .map(|&w| u64::from(u16::from_le_bytes(w)))
        .sum::<u64>()
        + rest.first().map_or(0, |&b| u64::from(b))
}

/// [`checksum_sum`]'s sum folded to 16 bits, plus the image's length.
pub fn checksum_folded(mut sum: u64, len: usize) -> u32 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    #[allow(clippy::cast_possible_truncation)]
    let sum = sum as u32;
    sum.wrapping_add(crate::n32(len))
}
