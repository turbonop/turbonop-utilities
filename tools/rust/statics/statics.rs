//! The program: it uses what the crates `prices` and `stock` have.

#![no_std]
#![no_main]

pub static MAIN: [u64; 9] = [1; 9];

#[unsafe(no_mangle)]
pub extern "C" fn start(n: usize) -> usize {
    let rate = prices::rates::RATES[n % 40] as usize + prices::rates::hidden(n) as usize;
    let count = stock::counts::count(n) as usize + stock::names::length(n);
    prices::price(n) as usize + rate + count + MAIN[n % 9] as usize
}

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}
