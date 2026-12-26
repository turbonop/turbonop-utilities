//! A crate of one codegen unit.

#![no_std]

pub static PRICES: [u32; 64] = [7; 64];

pub mod rates {
    pub static RATES: [u16; 40] = [3; 40];
    static HIDDEN: [u8; 48] = [5; 48];

    #[inline(never)]
    pub fn hidden(i: usize) -> u8 {
        HIDDEN[i % 48]
    }
}

#[inline(never)]
pub fn price(i: usize) -> u32 {
    PRICES[i & 63]
}
