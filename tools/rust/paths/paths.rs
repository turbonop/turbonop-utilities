// SPDX-License-Identifier: Apache-2.0
//! A program whose functions are described by the last parts of their names.
#![no_std]
#![no_main]

use core::hint::black_box;
use shelf::lists::{List, count_of};
use shelf::prices::{Price, total};

mod goods {
    pub struct Book(pub u32);
    pub struct Lamp(pub u32, pub u32);
}

impl Price for goods::Book {
    fn price(&self) -> u32 {
        self.0.wrapping_add(3)
    }
}

impl Price for goods::Lamp {
    fn price(&self) -> u32 {
        self.0 ^ self.1
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn start() -> u32 {
    let numbers = List::new(black_box(5u32));
    let letters = List::new(black_box('a'));
    let bytes = List::new(black_box(7u8));
    // (Folded: the same code for each.)
    let counts = count_of(black_box(&numbers)) + count_of(black_box(&letters));
    let last = numbers.last().unwrap_or(0) + u32::from(bytes.last().unwrap_or(0));
    let all: [&dyn Price; 2] = [&goods::Book(last), &goods::Lamp(last, 2)];
    total(black_box(&all)).wrapping_add(counts as u32)
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
