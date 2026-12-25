//! The bitcode fixtures' Rust types (see build.cmd): enums whose variants a
//! tag, a niche, or nothing tells apart, and rustc's own kinds of pointers.

#![no_std]

use core::num::NonZeroU32;

pub enum Plain {
    One,
    Two = 5,
    Three = 200,
}

pub enum Message<'a> {
    Quit,
    Move { x: i32, y: i64 },
    Write(&'a str),
    Color(u8, u16, u8),
}

#[repr(i8)]
pub enum Signed {
    Less(u8) = -1,
    More(u32) = 1,
}

pub struct Record<'a, T> {
    pub flag: bool,
    pub count: Option<NonZeroU32>,
    pub text: Option<&'a str>,
    pub value: T,
    pub pair: (u8, u64),
    pub list: [u16; 3],
    pub rest: &'a [T],
    pub visit: fn(&T) -> u32,
    pub nested: Option<Message<'a>>,
    pub plain: Plain,
    pub unit: (),
}

pub static LIMIT: Option<u16> = Some(12);

#[unsafe(no_mangle)]
pub fn weigh(r: &Record<'_, i16>, s: &Signed) -> u32 {
    let nested = match &r.nested {
        Some(Message::Move { x, .. }) => *x as u32,
        Some(Message::Write(text)) => text.len() as u32,
        Some(Message::Color(a, b, _)) => u32::from(*a) + u32::from(*b),
        Some(Message::Quit) | None => 0,
    };
    let signed = match s {
        Signed::Less(n) => u32::from(*n),
        Signed::More(n) => *n,
    };
    let limit = LIMIT.map_or(0, u32::from);
    (r.visit)(&r.value) + nested + signed + limit + r.count.map_or(0, NonZeroU32::get)
}
