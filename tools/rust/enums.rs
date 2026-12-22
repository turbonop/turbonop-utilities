//! Rust enums of each kind of layout, for the type layout tests: a null
//! niche, a niche in a field, a tag of its own (unsigned and signed), one
//! enum in another, no fields at all, one variant, and variants that can't
//! be; and a coroutine's states. See build-enums.cmd.

#![crate_type = "lib"]
#![no_std]

extern crate alloc;

use alloc::boxed::Box;
use alloc::string::String;
use core::convert::Infallible;

/// A tag of its own; bytes 2 and 3 are used by no variant.
pub enum Shape {
    Empty,
    Circle(f64),
    Dot(u8),
    Rectangle { width: u32, height: u32 },
}

/// Several variants in the niche of a field of another.
pub enum Message {
    Quit,
    Text(String),
    Move { x: i32, y: i32 },
}

/// No fields.
#[repr(i8)]
#[derive(Clone, Copy)]
pub enum Color {
    Red = 1,
    Green = 2,
    Blue = -4,
}

/// Signed discriminants, and fields.
#[repr(i64)]
pub enum Signed {
    Below(u8) = -5,
    Above(u16) = 7,
}

/// Discriminants wider than 64 bits.
#[repr(u128)]
pub enum Wide {
    Low(u8) = 1,
    High(u32) = 1 << 100,
}

/// One variant: no discriminant.
pub enum Single {
    Only(u32, u8),
}

/// Variants that can't be: one that takes no room, and one whose other
/// field does.
pub enum Fallible {
    Value(u64),
    Never(Infallible),
    Impossible(u16, Infallible),
}

pub struct Sample {
    pub boxed: Option<Box<u32>>,
    pub text: Option<String>,
    pub no_text: Option<String>,
    pub shape: Shape,
    pub message: Message,
    pub color: Color,
    pub no_color: Option<Color>,
    pub signed: Signed,
    pub wide: Wide,
    pub single: Single,
    pub fallible: Fallible,
    pub sure: Result<u32, Infallible>,
    pub nested: Option<Option<bool>>,
    pub maybe_shape: Option<Shape>,
}

/// Any future (one the compiler can't see through).
type Waited<'a> = &'a mut (dyn Future<Output = u16> + Unpin);

/// A coroutine: its states are variants, which DWARF numbers.
async fn wait(on: Waited<'_>, more: u16) -> u16 {
    on.await + more
}

/// (So that the coroutine is compiled.)
#[unsafe(no_mangle)]
pub fn poll(on: Waited<'_>, context: &mut core::task::Context<'_>) -> bool {
    let coroutine = core::pin::pin!(wait(on, 3));
    Future::poll(coroutine, context).is_ready()
}

#[unsafe(no_mangle)]
pub static SAMPLE: Sample = Sample {
    boxed: None,
    text: Some(String::new()),
    no_text: None,
    shape: Shape::Rectangle {
        width: 3,
        height: 4,
    },
    message: Message::Move { x: -1, y: 5 },
    color: Color::Blue,
    no_color: None,
    signed: Signed::Below(9),
    wide: Wide::High(77),
    single: Single::Only(6, 1),
    fallible: Fallible::Value(8),
    sure: Ok(10),
    nested: Some(None),
    maybe_shape: Some(Shape::Dot(2)),
};
