//! A crate of several codegen units: `shelves` has statics only.

#![no_std]

pub mod shelves {
    pub static SHELVES: [u32; 32] = [11; 32];
}

pub mod counts {
    pub static COUNTS: [u32; 48] = [2; 48];
    static OWN: [u16; 50] = [9; 50];

    #[inline(never)]
    pub fn count(i: usize) -> u32 {
        COUNTS[i % 48] + u32::from(OWN[i % 50])
    }
}

pub mod names {
    #[inline(never)]
    pub fn length(i: usize) -> usize {
        i * 3 + super::shelves::SHELVES[i & 31] as usize
    }
}
