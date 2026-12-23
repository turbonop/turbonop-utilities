//! A Rust program for the tests of what is said of one: two versions of a
//! dependency, one of generic functions alone, another crate of its own;
//! what panics; and async functions. See build-shop.cmd.

#![no_std]
#![no_main]

use core::ffi::c_void;
use core::pin::{Pin, pin};
use core::task::{Context, Poll, Waker};

/// Pending once.
struct Once(bool);

impl Future for Once {
    type Output = u32;

    fn poll(mut self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u32> {
        if core::mem::replace(&mut self.0, true) {
            Poll::Ready(1)
        } else {
            Poll::Pending
        }
    }
}

/// Two waits, over the second of which its buffer isn't kept.
async fn fetch(seed: u8) -> u32 {
    let page = [seed; 256];
    let first = Once(false).await;
    let sum: u32 = page.iter().map(|&b| u32::from(b)).sum();
    sum + first + Once(false).await
}

/// One async function in another, and an async block.
async fn checkout(items: &[u8]) -> u32 {
    let mut total = 0;
    for &item in items {
        total += fetch(item).await;
    }
    let tip = async { Once(false).await + 2 };
    total + tip.await
}

#[inline(never)]
fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let mut context = Context::from_waker(Waker::noop());
    loop {
        if let Poll::Ready(done) = future.as_mut().poll(&mut context) {
            return done;
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn start(seed: u32) -> u32 {
    let mut prices = [seed, seed ^ 5, seed ^ 9];
    let mut letters = [seed as u8, 7, 1];
    sorting::sort(&mut letters);
    let old = old_money::round(old_money::Amount(seed), seed & 6);
    let new = new_money::round(new_money::Amount(seed), seed & 3);
    if old.0 > 1000 {
        panic!("too expensive: {}", old.0);
    }
    pricing::total(&mut prices, seed.checked_sub(3))
        + u32::from(old_money::largest(&letters))
        + new_money::largest(&[new, new_money::Amount(3)]).0
        + run(checkout(&letters))
}

#[panic_handler]
fn panicked(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {}
}

/// (What a C library would have.)
///
/// # Safety
///
/// `from` and `to` each have `len` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn memcpy(to: *mut c_void, from: *const c_void, len: usize) -> *mut c_void {
    let (bytes, from) = (to.cast::<u8>(), from.cast::<u8>());
    for i in 0..len {
        // (Volatile, not to be made a call to itself.)
        unsafe { bytes.add(i).write_volatile(from.add(i).read_volatile()) };
    }
    to
}
