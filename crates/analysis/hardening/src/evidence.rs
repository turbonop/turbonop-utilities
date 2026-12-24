//! What an image shows of how its code was compiled: the functions it names
//! and calls, and what its code and data hold. What is concluded from it is
//! no more than it proves: where a protection leaves no trace that would
//! still be there, that is said.

use std::collections::BTreeSet;

use memchr::memmem;
use turbonop_image::{AnyImage, ImageView as _, Imported, SectionFlags};

use super::{Check, State, c};

/// The functions and variables an image names.
#[derive(Clone, Debug, Default)]
pub(crate) struct Names<'a> {
    /// Those it uses of other files.
    pub imported: BTreeSet<&'a [u8]>,
    /// Those it defines.
    pub defined: BTreeSet<&'a [u8]>,
    /// Whether every function in it is named (it isn't stripped).
    pub every: bool,
    /// Whether what it uses of other files is named here (it is linked with
    /// libraries, or an object).
    pub imports: bool,
}

impl<'a> Names<'a> {
    /// Those `image` imports, as its loader's tables have them.
    pub(crate) fn of_imports(image: &AnyImage<'a>) -> BTreeSet<&'a [u8]> {
        let slots = image.import_slots().into_iter();
        slots
            .filter_map(|s| match s.imported {
                Imported::Name(n) => Some(n),
                _ => None,
            })
            .collect()
    }

    pub(crate) fn has(&self, name: &str) -> bool {
        self.uses(name) || self.defined.contains(name.as_bytes())
    }

    pub(crate) fn uses(&self, name: &str) -> bool {
        self.imported.contains(name.as_bytes())
    }
}

/// How a format's compilers check a function's stack.
pub(crate) struct Guard {
    /// What a function calls if its canary was overwritten.
    pub fails: &'static str,
    /// What else only such a function uses.
    pub others: &'static [&'static str],
}

/// The stack canaries of an image that names `names`. `reads`: how many
/// places in its code read the canary, where code that does can be told
/// (0: none can, or none does).
pub(crate) fn canaries(names: &Names<'_>, guard: &Guard, reads: usize) -> Check {
    let name = "Stack canaries";
    let fails = guard.fails;
    let used = |n: &&&str| names.uses(n);
    if let Some(n) = std::iter::once(&fails).chain(guard.others).find(used) {
        return c(name, State::On, format!("its code uses {n}"));
    }
    let own = std::iter::once(&fails)
        .chain(guard.others)
        .any(|n| names.has(n));
    if reads > 0 {
        let whose = if names.imports && !own {
            ""
        } else {
            " (a static program's C library may be what does)"
        };
        let places = if reads == 1 { "place" } else { "places" };
        return c(
            name,
            State::On,
            format!("its code reads the canary in {reads} {places}{whose}"),
        );
    }
    if own {
        return c(
            name,
            State::Unknown,
            format!(
                "it has a {fails} of its own, as a static program's C library does: whether \
                 its own code calls it isn't recorded"
            ),
        );
    }
    if names.every {
        return c(name, State::Off, format!("nothing in it is named {fails}"));
    }
    if names.imports {
        return c(name, State::Off, format!("it doesn't import {fails}"));
    }
    c(
        name,
        State::Unknown,
        format!("not all its functions are named, and it imports nothing: {fails} would be in it"),
    )
}

/// What of the C library an image calls has checked variants, and which.
pub(crate) struct Fortify<'a> {
    /// Before each name in the image (Mach-O's `_`).
    pub prefix: &'a str,
    /// The functions with checked variants.
    pub functions: &'a [&'a str],
    /// Whether there is Rust in it, whose calls have none.
    pub rust: bool,
    /// Whether its C library has none (musl).
    pub none: bool,
}

/// The calls an image makes of the C library's checked functions
/// (`_FORTIFY_SOURCE`), and of the unchecked ones they are for.
pub(crate) fn fortify(names: &Names<'_>, how: &Fortify<'_>) -> Check {
    let name = "FORTIFY_SOURCE";
    let prefix = how.prefix;
    let checked: Vec<String> = names
        .imported
        .iter()
        .filter_map(|n| std::str::from_utf8(n).ok()?.strip_prefix(prefix))
        .filter(|n| n.starts_with("__") && n.ends_with("_chk") && !n.starts_with("__stack_chk"))
        .map(str::to_string)
        .collect();
    let plain: Vec<&str> = how
        .functions
        .iter()
        .copied()
        .filter(|f| names.uses(&format!("{prefix}{f}")))
        .collect();
    let unchecked = plain.join(", ");
    if !checked.is_empty() {
        let mut detail = format!(
            "{} checked {} ({})",
            checked.len(),
            if checked.len() == 1 {
                "function"
            } else {
                "functions"
            },
            checked.join(", ")
        );
        if plain.is_empty() {
            return c(name, State::On, detail);
        }
        detail.push_str(&format!(
            "; unchecked, as where a buffer's size isn't known: {unchecked}"
        ));
        if how.rust {
            detail.push_str(" (Rust's calls always are)");
        }
        return c(name, State::Partial, detail);
    }
    if how.none {
        return c(
            name,
            State::NotApplicable,
            "its C library, musl, has no checked functions",
        );
    }
    if !plain.is_empty() {
        return if how.rust {
            c(
                name,
                State::Unknown,
                format!(
                    "unchecked: {unchecked}, as Rust's calls always are; whether C code in it \
                     makes any isn't recorded"
                ),
            )
        } else {
            c(name, State::Off, format!("unchecked: {unchecked}"))
        };
    }
    let own = |f: &&str| names.defined.contains(format!("{prefix}{f}").as_bytes());
    if names.imports || names.every && !how.functions.iter().any(own) {
        return c(
            name,
            State::NotApplicable,
            "it calls no function that has a checked variant",
        );
    }
    c(
        name,
        State::Unknown,
        "it imports nothing: what it calls of a C library in it isn't recorded",
    )
}

/// The bytes of `image`'s code, by section.
pub(crate) fn code<'a>(image: &AnyImage<'a>) -> Vec<&'a [u8]> {
    contents(image, |f| f.contains(SectionFlags::CODE))
}

/// The bytes of the data `image` loads, by section.
fn data<'a>(image: &AnyImage<'a>) -> Vec<&'a [u8]> {
    contents(image, |f| {
        !f.contains(SectionFlags::CODE) && !f.contains(SectionFlags::NOT_LOADED)
    })
}

fn contents<'a>(image: &AnyImage<'a>, of: impl Fn(SectionFlags) -> bool) -> Vec<&'a [u8]> {
    let sections = image.sections().iter().filter(|s| of(s.flags));
    sections.filter_map(|s| image.section_data(s)).collect()
}

/// Whether there is Rust in `image`: a name mangled as Rust's, or a path of
/// Rust's library as the messages of its panics have it.
pub(crate) fn is_rust(image: &AnyImage<'_>) -> bool {
    names_rust_s_library(&data(image)) || turbonop_size::crates::has_rust(image, None)
}

/// Whether `data` has a path of Rust's library, as its panics' messages do.
fn names_rust_s_library(data: &[&[u8]]) -> bool {
    let path = memmem::Finder::new(b"/rustc/");
    data.iter().any(|d| path.find(d).is_some())
}

/// Rust's checks of its arithmetic, by the messages of the panics they end
/// in: only code that can panic so has them in the image.
pub(crate) fn overflow_checks(image: &AnyImage<'_>) -> Check {
    overflow_messages(&data(image))
}

fn overflow_messages(data: &[&[u8]]) -> Check {
    let found: Vec<&str> = [
        ("add", "attempt to add with overflow"),
        ("subtract", "attempt to subtract with overflow"),
        ("multiply", "attempt to multiply with overflow"),
        ("negate", "attempt to negate with overflow"),
        ("shift left", "attempt to shift left with overflow"),
        ("shift right", "attempt to shift right with overflow"),
    ]
    .into_iter()
    .filter(|(_, message)| {
        let message = memmem::Finder::new(message.as_bytes());
        data.iter().any(|d| message.find(d).is_some())
    })
    .map(|(what, _)| what)
    .collect();
    let name = "Rust overflow checks";
    if !found.is_empty() {
        c(
            name,
            State::On,
            format!("code in it panics on overflow: {}", found.join(", ")),
        )
    } else if !names_rust_s_library(data) {
        c(
            name,
            State::Unknown,
            "no panic's message is in it, of an overflow or anything else: it may have been \
             built without them",
        )
    } else {
        c(
            name,
            State::Off,
            "no panic's message for an overflow is in it (a release build has none, unless with \
             overflow-checks)",
        )
    }
}

/// How many instructions of `code` read the canary where Linux's x86 has it:
/// `%fs:0x28`, or in 32-bit code `%gs:0x14`.
pub(crate) fn canary_reads(code: &[&[u8]], is_64: bool) -> usize {
    let count = |code: &[u8]| {
        if is_64 {
            // fs, REX.W, an opcode that reads into a register, and an
            // address with neither base nor index.
            let address = memmem::Finder::new(&[0x25, 0x28, 0, 0, 0]);
            address
                .find_iter(code)
                .filter(|&at| {
                    matches!(
                        at.checked_sub(4).and_then(|s| code.get(s..at)),
                        Some([0x64, 0x48 | 0x4C, 0x8B | 0x2B | 0x33 | 0x3B, modrm])
                            if modrm & 0xC7 == 0x04
                    )
                })
                .count()
        } else {
            let address = memmem::Finder::new(&[0x14, 0, 0, 0]);
            address
                .find_iter(code)
                .filter(|&at| {
                    let before = |n: usize| at.checked_sub(n).and_then(|s| code.get(s..at));
                    matches!(before(2), Some([0x65, 0xA1]))
                        || matches!(
                            before(3),
                            Some([0x65, 0x8B | 0x2B | 0x33 | 0x3B, modrm]) if modrm & 0xC7 == 0x05
                        )
                })
                .count()
        }
    };
    code.iter().map(|c| count(c)).sum()
}

/// How many functions of 64-bit ARM `code` sign their return addresses
/// (`paciasp`, `pacibsp`).
pub(crate) fn signed_returns(code: &[&[u8]]) -> usize {
    code.iter()
        .flat_map(|c| c.as_chunks::<4>().0)
        .filter(|w| matches!(w, [0x3F | 0x7F, 0x23, 0x03, 0xD5]))
        .count()
}
