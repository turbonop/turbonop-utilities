//! What must not be called valid: signatures altered, cut short, of the
//! wrong hash, with chains that prove nothing, and with tables that
//! overlap; for Authenticode, Apple's, and those of JARs and Android
//! packages.

use turbonop_global_alloc as _;

mod apple;
mod authenticode;
mod built;
mod keys;
mod maker;
mod package;

/// The file `path` of testdata.
fn testdata(path: &str) -> Vec<u8> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    std::fs::read(root.join(path)).unwrap()
}

/// `data`'s 32 bits at `at`, in little-endian order.
fn u32_at(data: &[u8], at: usize) -> usize {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize
}

/// Sets `data`'s 32 bits at `at`, in little-endian order.
fn put_u32(data: &mut [u8], at: usize, value: usize) {
    data[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_le_bytes());
}

/// Sets `data`'s 32 bits at `at`, in big-endian order.
fn put_u32_be(data: &mut [u8], at: usize, value: usize) {
    data[at..at + 4].copy_from_slice(&u32::try_from(value).unwrap().to_be_bytes());
}
