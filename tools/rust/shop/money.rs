//! A dependency of `shop`'s, compiled as two versions (see build-shop.cmd):
//! functions of its own, and generic ones its users instantiate.

#![no_std]

#[derive(Clone, Copy, PartialEq, PartialOrd)]
pub struct Amount(pub u32);

/// Its version's own arithmetic.
#[inline(never)]
pub fn round(amount: Amount, to: u32) -> Amount {
    #[cfg(new)]
    let amount = Amount(amount.0 + to / 2);
    // (Division by zero: a panic of the compiler's.)
    Amount(amount.0 / to * to)
}

#[inline(never)]
pub fn largest<T: Copy + PartialOrd>(items: &[T]) -> T {
    // (Out of bounds: another.)
    let mut best = items[0];
    for &item in items {
        if item > best {
            best = item;
        }
    }
    best
}
