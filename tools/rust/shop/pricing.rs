//! Another crate of `shop`'s own.

#![no_std]

/// A price with nothing off.
#[inline(never)]
pub fn total(prices: &mut [u32], discount: Option<u32>) -> u32 {
    sorting::sort(prices);
    let discount = discount.expect("a discount");
    prices.iter().sum::<u32>() - discount.min(money::largest(prices))
}
