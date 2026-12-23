//! A dependency of `shop`'s with nothing but generic functions: no unit of
//! its own is linked.

#![no_std]

#[inline(never)]
pub fn sort<T: PartialOrd>(items: &mut [T]) {
    for i in 1..items.len() {
        let mut at = i;
        while at > 0 && items[at] < items[at - 1] {
            items.swap(at, at - 1);
            at -= 1;
        }
    }
}
