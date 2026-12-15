//! `--min-saving`'s accounting: what a synthesized member saves, net of
//! everything making it adds to the library.
//!
//! A synthesized member's groups remove their copies from the members that
//! gave them up (the givers). What that removes from a giver's file:
//!
//! - each copy's sections: headers (40 bytes), stored data, relocations,
//!   and line numbers;
//! - its internal symbols (section symbols, labels), with their auxiliary
//!   records, and under MSVC's string table (an entry for each use) their
//!   long names and its sections' long names;
//! - a `.chks64` entry (8 bytes) for each section, when the giver has one
//!   of cl's form.
//!
//! What it adds:
//!
//! - in each giver, for each moved name: the alias weak external's
//!   auxiliary record (the symbol stays), and the plain undefined record
//!   the relocations name, with its long name under MSVC's string table;
//! - in each giver: the reference to the synthesized member's anchor (a
//!   record and its 51-byte name), the aliases' default (`__ImageBase`, a
//!   record and its name), what a fresh layout of the giver adds over the
//!   file as read (nothing for cl's and LLVM's objects), 4 bytes for each
//!   `.llvm_addrsig` entry (a ULEB128 index that may grow), and a byte of
//!   the archive's padding;
//! - the synthesized member itself: its bytes (measured, once made), its
//!   60-byte archive header and padding, its name in the long names (and
//!   their header and padding, if the library had none), and its anchor's
//!   index entries: in the first linker member (4 bytes and the name), the
//!   second (2 bytes, the name, and the member's 4-byte offset), and
//!   `/<ECSYMBOLS>/` (2 bytes and the name), with a byte of padding for
//!   each of the four. (Under `--pull=relaxed` the index lists the member
//!   for every name it defines, but each is a moved copy's name, which the
//!   index lists already, for the giver's alias: one entry per name.)
//!
//! The members' shared costs (a giver's default, its fresh layout, its
//! padding, the tables' padding) are charged in full to every synthesized
//! member that shares them, so the costs summed are at least what folding
//! adds, and a member is made only if what it saves, at least, less what
//! it costs, at most, is at least `--min-saving` bytes ([`Bounds::net`]).
//!
//! Before a member is made, [`Bounds::most`] is an upper bound on its net
//! saving: everything a giver's rewriting could save (its units' bytes,
//! all its names, its `.chks64` dropped, its side tables outside the units,
//! a fresh layout's slack), less what the member costs at least (its
//! headers and the sections it copies as they are, not its debug
//! information). A member whose upper bound is below the minimum isn't
//! made at all; the others are made, measured, and kept if [`Bounds::net`]
//! is at least the minimum.

use super::tables::Kind;
use super::units::{Facts, Unit};
use super::{Parsed, Pending, Synth, alias_default};
use crate::coff::{
    CHECKSUM_SIZE, FILE_HEADER_SIZE, RELOCATION_SIZE, SECTION_HEADER_SIZE, string_table_bytes,
};
use turbonop_archive::HEADER_SIZE as ARCHIVE_HEADER_SIZE;
use turbonop_coff::raw::SYMBOL_SIZE;
use turbonop_coff_object::{Object, Style};

/// A member's offset in an archive's index: a first linker member's
/// entry, and a member's entry in the second's offsets.
pub(super) const MEMBER_OFFSET: u64 = 4;
/// A member's index in an archive's index: a second linker member's and
/// `/<ECSYMBOLS>/`'s entry.
pub(super) const MEMBER_INDEX: u64 = 2;
/// The index's padding a member may add: a byte for each of the four
/// (see the module's notes).
const INDEX_PADDING: u64 = 4;
/// The length of an anchor's name (`__turbonop$anchor$` and 32 hex
/// digits; see `anchor_name`).
pub(super) const ANCHOR: u64 = 18 + 32;
/// The shortest synthesized member name (`turbonop_lib0-` and a 12-digit tag
/// and `.obj`).
const SHORTEST_NAME: u64 = 10 + 12 + 4;

/// What a member's file is to the accounting.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct MemberBytes {
    /// A symbol record's size (18, or 20 in a big-obj).
    stride: u64,
    /// Its string table is LLVM's (each name once, merged with names that
    /// end it) rather than MSVC's (an entry for each use).
    llvm: bool,
    /// It has a `.chks64` of cl's form (8 bytes for each section).
    chks64: bool,
    /// What a fresh layout of its file adds over the file as read.
    overhead: u64,
    /// What rewriting it could save beyond its units' own bytes: a fresh
    /// layout's slack, a `.chks64` of another form (dropped), its side
    /// tables outside units (which lose entries).
    slack: u64,
    /// The entries of its `.llvm_addrsig` tables.
    addrsig: u64,
}

/// What `object` (`len` bytes as read, with `facts`) is to the accounting.
pub(super) fn member(object: &Object<'_>, len: usize, facts: &Facts<'_>) -> MemberBytes {
    let stride = object.format.record_size() as u64;
    // (A fresh layout that can't be written: the rewriting fails too, and
    // the library falls back.)
    let fresh = object.fresh_len().unwrap_or(len) as u64;
    let len = len as u64;
    let checksums = object
        .sections
        .iter()
        .enumerate()
        .find(|(_, s)| s.name.as_bytes() == b".chks64");
    let chks64 =
        checksums.is_some_and(|(_, s)| s.size() as usize == CHECKSUM_SIZE * object.sections.len());
    let dropped = match checksums {
        Some((i, s)) if !chks64 => {
            // Its header, bytes, relocations, and the symbols in it.
            let symbols: u64 = object
                .symbols
                .iter()
                .filter(|y| y.section.id().is_some_and(|id| id.index() == i))
                .map(|y| stride * (1 + y.aux.count(stride as usize) as u64))
                .sum();
            SECTION_HEADER_SIZE
                + s.bytes().len() as u64
                + RELOCATION_SIZE * s.relocations.len() as u64
                + symbols
        }
        _ => 0,
    };
    let tables: u64 = facts
        .tables
        .tables
        .iter()
        .filter(|t| !t.comdat)
        .map(|t| {
            let s = &object.sections[t.section.index()];
            s.bytes().len() as u64 + RELOCATION_SIZE * s.relocations.len() as u64
        })
        .sum();
    MemberBytes {
        stride,
        llvm: object.style == Style::Llvm,
        chks64,
        overhead: fresh.saturating_sub(len),
        slack: len.saturating_sub(fresh) + dropped + tables,
        addrsig: facts
            .tables
            .tables
            .iter()
            .filter(|t| t.kind == Kind::Addrsig)
            .map(|t| t.entries.len() as u64)
            .sum(),
    }
}

/// A synthesized member's saving and cost, bounded, before it is made.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Bounds {
    /// What removing its copies saves in the givers, at least and at most.
    pub saved_least: i64,
    pub saved_most: i64,
    /// What it adds to the givers, at most and at least.
    pub givers_most: i64,
    pub givers_least: i64,
    /// What the member itself costs at least, before it is made (its
    /// headers and the sections it copies as they are).
    pub member_least: i64,
}

impl Bounds {
    /// An upper bound on its net saving, before it is made.
    pub fn most(&self) -> i64 {
        self.saved_most - self.givers_least - self.member_least
    }

    /// A lower bound on its net saving, once made: `len` bytes, with a
    /// name of `name` bytes, in a library that has long names (a member
    /// name over 15 bytes) if `long_names`.
    pub fn net(&self, len: u64, name: u64, long_names: bool) -> i64 {
        self.saved_least - self.givers_most - member_most(len, name, long_names) as i64
    }
}

/// What a synthesized member of `len` bytes, named with `name` bytes, costs
/// the library at most (see the module's notes).
pub(super) fn member_most(len: u64, name: u64, long_names: bool) -> u64 {
    let entry = ANCHOR + 1;
    let index = (MEMBER_OFFSET + entry)
        + (MEMBER_INDEX + entry + MEMBER_OFFSET)
        + (MEMBER_INDEX + entry)
        + INDEX_PADDING;
    let names = name
        + 1
        + if long_names {
            0
        } else {
            ARCHIVE_HEADER_SIZE + 1
        };
    len + (len & 1) + ARCHIVE_HEADER_SIZE + names + index
}

/// What removing member `m`'s copy `u` saves in its member, and adds to
/// it: the copy's part of [`Bounds`], without the giver's own costs or the
/// member's.
pub(super) fn copy(parsed: &[Parsed<'_>], m: usize, u: usize) -> Bounds {
    let mut b = Bounds::default();
    let mb = &parsed[m].bytes;
    let x = &parsed[m].facts.units[u];
    let ub = &x.bytes;
    let stride = mb.stride as i64;
    let own = (ub.sections + ub.statics) as i64;
    let chks = CHECKSUM_SIZE as i64 * i64::from(ub.section_count);
    b.saved_least +=
        own + if mb.llvm { 0 } else { ub.long_names as i64 } + if mb.chks64 { chks } else { 0 };
    b.saved_most += own + ub.long_names as i64 + chks;
    // Each external stays, with one auxiliary record.
    let externals = x.externals.len() as i64;
    let aux = stride * (externals - i64::from(ub.external_aux));
    b.givers_most += aux;
    b.givers_least += aux;
    for n in &x.externals {
        // The plain undefined record, of the same name.
        let name = string_table_bytes(n) as i64;
        b.givers_most += stride + if mb.llvm { 0 } else { name };
        b.givers_least += stride + if mb.llvm { 0 } else { name };
    }
    b
}

/// The bounds of synthesized member `s`, of the groups `pending`.
pub(super) fn bounds<'p>(
    s: &Synth,
    pending: impl Iterator<Item = &'p Pending>,
    parsed: &[Parsed<'_>],
) -> Bounds {
    let mut b = Bounds::default();
    let unit = |m: usize, u: usize| -> &Unit<'_> { &parsed[m].facts.units[u] };
    for p in pending {
        for &(m, u) in &p.removed {
            let c = copy(parsed, m, u);
            b.saved_least += c.saved_least;
            b.saved_most += c.saved_most;
            b.givers_most += c.givers_most;
            b.givers_least += c.givers_least;
        }
    }
    for &g in &s.givers {
        let mb = &parsed[g].bytes;
        let stride = mb.stride as i64;
        let anchor = (ANCHOR + 1) as i64;
        let default = string_table_bytes(alias_default(parsed[g].machine)) as i64;
        b.givers_most +=
            stride + anchor + stride + default + mb.overhead as i64 + 1 + 4 * mb.addrsig as i64;
        b.givers_least += stride + if mb.llvm { 0 } else { anchor };
        b.saved_most += mb.slack as i64;
    }
    // The member: its headers, the anchor, the copies' sections that it
    // copies as they are, and its index entries.
    let copied: u64 = s
        .units
        .iter()
        .map(|&(m, u)| {
            let ub = &unit(m, u).bytes;
            ub.sections - ub.debug_sections
        })
        .sum();
    b.member_least = (ARCHIVE_HEADER_SIZE
        + FILE_HEADER_SIZE
        + copied
        + SYMBOL_SIZE as u64
        + ANCHOR
        + 1
        + SHORTEST_NAME
        + 1
        + (MEMBER_OFFSET + ANCHOR + 1)
        + (MEMBER_INDEX + ANCHOR + 1 + MEMBER_OFFSET)) as i64;
    b
}
