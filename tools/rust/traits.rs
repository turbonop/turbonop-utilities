//! Trait objects of each kind, for the tests of vtables: a type that needs
//! dropping and one that doesn't, a type of two traits, a trait above
//! another, a method that objects don't have, a closure, and a generic
//! type. See build-traits.cmd.

#![crate_type = "lib"]
#![no_std]

use core::sync::atomic::{AtomicU32, Ordering};

pub static CALLS: AtomicU32 = AtomicU32::new(0);

pub trait Named {
    fn name(&self) -> &'static str;
}

pub trait Shape: Named {
    fn area(&self) -> u32;
    /// (No object has it: its slot is empty, or not there.)
    fn scaled(&self, by: u32) -> Self
    where
        Self: Sized;
    fn sides(&self) -> u32 {
        CALLS.load(Ordering::Relaxed)
    }
}

/// Nothing to drop.
pub struct Square(pub u32);

/// Something to drop, and one of the default methods its own.
pub struct Ring<T> {
    pub outer: T,
    pub inner: T,
}

impl Named for Square {
    #[inline(never)]
    fn name(&self) -> &'static str {
        "square"
    }
}

impl Shape for Square {
    #[inline(never)]
    fn area(&self) -> u32 {
        self.0 * self.0
    }
    fn scaled(&self, by: u32) -> Self {
        Self(self.0 * by)
    }
}

impl<T> Drop for Ring<T> {
    #[inline(never)]
    fn drop(&mut self) {
        CALLS.fetch_add(1, Ordering::Relaxed);
    }
}

impl<T> Named for Ring<T> {
    #[inline(never)]
    fn name(&self) -> &'static str {
        "ring"
    }
}

impl<T: Copy + Into<u64>> Shape for Ring<T> {
    #[inline(never)]
    fn area(&self) -> u32 {
        (self.outer.into() - self.inner.into()) as u32
    }
    fn scaled(&self, _: u32) -> Self {
        Self {
            outer: self.outer,
            inner: self.inner,
        }
    }
    #[inline(never)]
    fn sides(&self) -> u32 {
        CALLS.load(Ordering::Relaxed) + 2
    }
}

/// (Calls through the tables, which the compiler can't see through.)
#[inline(never)]
pub fn measure(shape: &dyn Shape, each: &dyn Fn(u32) -> u32) -> u32 {
    each(shape.area()) + shape.sides() + shape.name().len() as u32
}

#[inline(never)]
pub fn ends(shape: *mut dyn Shape) {
    unsafe { core::ptr::drop_in_place(shape) }
}

#[unsafe(no_mangle)]
pub extern "C" fn start(by: u32) -> u32 {
    let plus = move |x: u32| x.wrapping_add(by);
    let mut ring = core::mem::ManuallyDrop::new(Ring {
        outer: 9u64,
        inner: 4,
    });
    let only: &dyn Named = &Square(by);
    let total = measure(&Square(by), &plus) + measure(&*ring, &plus);
    ends(&mut *ring);
    total + core::hint::black_box(only).name().len() as u32
}
