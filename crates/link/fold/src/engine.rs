//! The driver every format's folding runs under: one entry point,
//! [`fold`], over a format's [`Engine`] (its reading of members, its units
//! and their identities, what stops a unit folding, its rewriting and
//! synthesizing), taking one [`Input`] and one [`Options`] for all three.
//!
//! The engines' phases are alike (read every member on every core, its
//! units hashed; group the units by identity; decide which groups fold;
//! lay out the synthesized members by the set of members that gave up
//! copies, and environment; rewrite the givers and make the synthesized
//! members on every core), but each is still its format's own code: COFF's
//! decides by selection and side effects with its CodeView, side tables,
//! locals, and member budget; ELF's and Mach-O's (which "follow the ELF
//! engine") by their names' definitions and a fixpoint over the names a
//! unit calls, with their DWARF. What they could share next is in
//! TODO.md ("Formats alike", step 6).

use crate::{Input, Options};

/// A format's folding engine.
pub trait Engine {
    /// What folding a library makes: its members, in order, and what it
    /// did.
    type Folded<'a>;

    /// Folds the library `inputs` as `options` say (each engine reads what
    /// applies to its format: see [`Options`]).
    fn fold<'a>(inputs: &[Input<'a>], options: &Options<'a>) -> Self::Folded<'a>;
}

/// COFF's engine ([`crate::coff::rewrite`]): `lib.exe`'s libraries.
#[derive(Clone, Copy, Debug)]
pub struct Coff;

/// ELF's engine ([`crate::elf`]): each rewritten member as parts, most of
/// them its input's ([`crate::elf::fold_parts`]; split units' `.dwo` files
/// aren't read).
#[derive(Clone, Copy, Debug)]
pub struct Elf;

/// Mach-O's engine ([`crate::macho`]).
#[derive(Clone, Copy, Debug)]
pub struct MachO;

impl Engine for Coff {
    type Folded<'a> = crate::coff::rewrite::Output<'a>;

    fn fold<'a>(inputs: &[Input<'a>], options: &Options<'a>) -> Self::Folded<'a> {
        crate::coff::rewrite::rewrite(inputs, *options)
    }
}

impl Engine for Elf {
    type Folded<'a> = (Vec<crate::elf::Output>, crate::elf::Report);

    fn fold<'a>(inputs: &[Input<'a>], options: &Options<'a>) -> Self::Folded<'a> {
        crate::elf::fold_parts(inputs, options, &|_, _| None)
    }
}

impl Engine for MachO {
    type Folded<'a> = (Vec<crate::macho::Output>, crate::macho::Report);

    fn fold<'a>(inputs: &[Input<'a>], options: &Options<'a>) -> Self::Folded<'a> {
        crate::macho::fold(inputs, options)
    }
}

/// Folds the library `inputs` with format `E`'s engine.
pub fn fold<'a, E: Engine>(inputs: &[Input<'a>], options: &Options<'a>) -> E::Folded<'a> {
    E::fold(inputs, options)
}
