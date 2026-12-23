//! Generic functions whose instantiations fold, or don't, for the tests of
//! `hexcavator types --templates`. See build-generics.cmd.

#![crate_type = "lib"]
#![no_std]

/// Its three instances for types of four bytes are the same code; the one
/// for a byte isn't.
#[inline(never)]
pub fn fill<T: Copy>(all: &mut [T; 16], one: &T) {
    for place in all {
        // (Volatile: loops stay loops.)
        unsafe { core::ptr::write_volatile(place, *one) };
    }
}

pub trait Weight {
    const WEIGHT: u32;
}

impl Weight for u8 {
    const WEIGHT: u32 = 12_345;
}

impl Weight for u32 {
    const WEIGHT: u32 = 23_456;
}

/// Its instances differ in a constant.
#[inline(never)]
pub fn weigh<T: Weight>(count: u32) -> u32 {
    count.wrapping_mul(T::WEIGHT).rotate_left(5) ^ count
}

/// One instance: no template to fold.
#[inline(never)]
pub fn once<T: Copy>(value: &T) -> T {
    unsafe { core::ptr::read_volatile(value) }
}

pub struct Everything {
    pub signed: [i32; 16],
    pub unsigned: [u32; 16],
    pub character: [char; 16],
    pub byte: [u8; 16],
}

#[unsafe(no_mangle)]
pub extern "C" fn start(e: &mut Everything) -> u32 {
    fill(&mut e.signed, &-1);
    fill(&mut e.unsigned, &1);
    fill(&mut e.character, &'a');
    fill(&mut e.byte, &2);
    weigh::<u8>(e.unsigned[0]) ^ weigh::<u32>(e.unsigned[1]) ^ once(&e.unsigned[2])
}
