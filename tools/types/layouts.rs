//! Structures that change in each way between two builds (`--cfg v2`), for
//! the tests of a type layout's diff: C's layouts, as Rust compiles them
//! for every format. See build-layouts.cmd.

#![crate_type = "lib"]
#![no_std]

/// 16 bytes; then 8, nothing wasted.
#[cfg(not(v2))]
#[repr(C)]
pub struct Inner {
    pub flag: u8,
    pub wide: u64,
}
#[cfg(v2)]
#[repr(C)]
pub struct Inner {
    pub wide: u32,
    pub flag: u32,
}

/// `gone` is removed (and the hole after it), `new` added at the end;
/// `count` grows; `inner` shrinks and changes itself; `ratio` is of
/// another type, of the same size and in the same place.
#[cfg(not(v2))]
#[repr(C)]
pub struct Everything {
    pub first: u32,
    pub ratio: u32,
    pub gone: u8,
    pub count: u16,
    pub inner: Inner,
}
#[cfg(v2)]
#[repr(C)]
pub struct Everything {
    pub first: u32,
    pub ratio: f32,
    pub count: u32,
    pub inner: Inner,
    pub new: u8,
}

/// Only a member's type changes.
#[repr(C)]
pub struct Retyped {
    #[cfg(not(v2))]
    pub value: i32,
    #[cfg(v2)]
    pub value: f32,
}

/// Changes only in what its member is made of.
#[repr(C)]
pub struct Holder {
    pub first: [Retyped; 2],
}

/// Never changes.
#[repr(C)]
pub struct Same {
    pub a: u8,
    pub b: u32,
}

/// Only in one of the builds.
#[cfg(not(v2))]
#[repr(C)]
pub struct Old {
    pub x: u16,
}
#[cfg(v2)]
#[repr(C)]
pub struct New {
    pub x: u16,
    pub y: u8,
}

#[cfg(not(v2))]
type Only = Old;
#[cfg(v2)]
type Only = New;

#[repr(C)]
pub struct Data {
    pub everything: Everything,
    pub retyped: Retyped,
    pub holder: Holder,
    pub same: Same,
    pub only: Only,
}

#[unsafe(no_mangle)]
pub static SAMPLE: Data = unsafe { core::mem::zeroed() };
