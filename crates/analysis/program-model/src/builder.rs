//! Building a [`Model`], whatever the format: from a [`Layout`], what the
//! image says of where things are, and the [`Origins`] of its bytes, as its
//! debug information, a linker's map, or .NET metadata has them.
//!
//! - A contribution is attributed to the group containing its start, and to
//!   that group's section. Where the groups are named (a PDB's COFF groups,
//!   a map's), one in none of them is left out, as SizeBench does. Where they
//!   aren't (a stripped PDB; every other format), it is its section's, up to
//!   the section's end.
//! - Empty contributions (lld-link writes some) are ignored, and so are those
//!   the image itself says better ([`Layout::disbelieved`]).
//! - What describes code ([`Layout::descriptions`]) is attributed to the
//!   compiland whose code it describes.

use turbonop_hash::Map as HashMap;

use turbonop_core::Result;
use turbonop_debuginfo::{Contribution, DebugInfo};
use turbonop_image::Arch;

use crate::libraries::Known;
use crate::range::{self, Range};
use crate::{Compiland, Group, Library, Model, NO_GROUP, Piece, Section, has_named_groups};

/// What an image itself says of where things are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Layout {
    pub arch: Option<Arch>,
    /// Sorted by address, each with a name of its own.
    pub sections: Vec<Section>,
    /// Sorted by address, each in its section.
    pub groups: Vec<Group>,
    /// Each thing that describes code.
    pub descriptions: Vec<Description>,
    /// Where contributions are ignored.
    pub disbelieved: Vec<Range>,
}

/// Something that describes code (an entry of `.pdata`), and so belongs to
/// whoever has the code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    pub range: Range,
    /// An address in the code it describes.
    pub of: u64,
    pub section: u32,
    /// Its group, or [`NO_GROUP`].
    pub group: u32,
}

/// Where an image's bytes are from, whatever says so.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Origins {
    /// The groups named, if any are.
    pub groups: Vec<turbonop_debuginfo::Group>,
    pub compilands: Vec<turbonop_debuginfo::Compiland>,
    /// Each by a compiland, its index in `compilands`.
    pub contributions: Vec<Contribution>,
    pub identity: Identity,
}

/// Which of the compilands listed are one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Identity {
    /// None are (DWARF's units: every Rust crate has a `lib.rs`).
    AsListed,
    /// Those of one library and name, ignoring case; and only those that
    /// contribute something are shown (SizeBench's rule, for a PDB; and for a
    /// map).
    ByName,
    /// The same, but names that differ in case differ (.NET's types, which
    /// obfuscators name `a` and `A`).
    ByNameInCase,
}

impl Identity {
    /// What is alike of the names that are one.
    fn key(self, name: &str) -> String {
        match self {
            Self::AsListed | Self::ByNameInCase => name.to_string(),
            Self::ByName => name.to_lowercase(),
        }
    }
}

impl Origins {
    /// What `debug` says.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn of(debug: &DebugInfo<'_>, identity: Identity) -> Result<Self> {
        Ok(Self {
            groups: debug.groups()?.unwrap_or_default(),
            compilands: debug.compilands()?,
            contributions: debug.contributions()?,
            identity,
        })
    }
}

/// The model's compilands and libraries, as they are met.
struct Compilands<'o> {
    origins: &'o Origins,
    libraries: Vec<Library>,
    library_index: HashMap<String, u32>,
    compilands: Vec<Compiland>,
    compiland_index: HashMap<(u32, String), u32>,
    /// Each compiland's of the origins', if it has been met.
    known: Vec<Option<u32>>,
}

impl<'o> Compilands<'o> {
    fn new(origins: &'o Origins) -> Self {
        let mut new = Self {
            origins,
            libraries: Vec::new(),
            library_index: HashMap::default(),
            compilands: Vec::new(),
            compiland_index: HashMap::default(),
            known: vec![None; origins.compilands.len()],
        };
        if origins.identity == Identity::AsListed {
            // (The compilands in no library first: most formats' are.)
            new.library("");
            for i in 0..origins.compilands.len() {
                new.compiland(i);
            }
        }
        new
    }

    fn library(&mut self, name: &str) -> u32 {
        let key = self.origins.identity.key(name);
        *self.library_index.entry(key).or_insert_with(|| {
            self.libraries.push(Library {
                name: name.to_string(),
            });
            (self.libraries.len() - 1) as u32
        })
    }

    /// The model's compiland for the origins' `index`.
    fn compiland(&mut self, index: usize) -> Option<u32> {
        if let Some(known) = *self.known.get(index)? {
            return Some(known);
        }
        let c = self.origins.compilands.get(index)?;
        let library = self.library(&c.library);
        // (What a PDB or a map lists in no library is in none; a unit of
        // DWARF's says nothing of one, but for an archive a debug map's
        // object came from: see `crate::libraries`.)
        let library_known = match self.origins.identity {
            Identity::AsListed if c.library.is_empty() => Known::No,
            _ => Known::Linker,
        };
        let mut add = || {
            self.compilands.push(Compiland {
                name: c.name.clone(),
                library,
                library_known,
            });
            (self.compilands.len() - 1) as u32
        };
        let new = match self.origins.identity {
            Identity::AsListed => add(),
            identity => *self
                .compiland_index
                .entry((library, identity.key(&c.name)))
                .or_insert_with(add),
        };
        self.known[index] = Some(new);
        Some(new)
    }
}

/// Builds the model of an image laid out as `layout`, from `origins`.
pub fn build(layout: Layout, origins: &Origins) -> Model {
    let Layout {
        arch,
        sections,
        groups,
        descriptions,
        disbelieved,
    } = layout;
    let mut compilands = Compilands::new(origins);
    // The group containing an address (groups are sorted by address).
    let group_ranges: Vec<Range> = groups
        .iter()
        .map(|g| Range::new(g.addr, g.extent(), false))
        .collect();
    let group_index = range::Lookup::new(&group_ranges);
    let named = has_named_groups(&groups);

    let mut pieces = Vec::new();
    for c in &origins.contributions {
        let ignored = |r: &Range| c.addr >= r.addr && c.addr.saturating_add(c.size) <= r.end();
        if c.size == 0 || disbelieved.iter().any(ignored) {
            continue;
        }
        let group = group_index.first_containing(&group_ranges, c.addr);
        if named && group.is_none() {
            continue;
        }
        let Some(compiland) = compilands.compiland(c.compiland as usize) else {
            continue;
        };
        match group {
            Some(i) => pieces.push(Piece {
                range: Range::new(c.addr, c.size, groups[i].zero_fill()),
                compiland,
                section: groups[i].section,
                group: i as u32,
            }),
            None => pieces.extend(in_section(&sections, c.addr, c.size, compiland)),
        }
    }
    described(&descriptions, &sections, &mut pieces);
    pieces.sort_by_key(|p| (p.range.addr, p.range.len, p.compiland));

    Model {
        arch,
        sections,
        groups,
        libraries: compilands.libraries,
        compilands: compilands.compilands,
        pieces,
    }
}

/// Adds the pieces that describe code, each the compiland's whose code it
/// describes.
fn described(descriptions: &[Description], sections: &[Section], pieces: &mut Vec<Piece>) {
    if descriptions.is_empty() {
        return;
    }
    // Executable ranges of each compiland, sorted, for lookup.
    let mut code: Vec<(Range, u32)> = pieces
        .iter()
        .filter(|p| sections[p.section as usize].executable())
        .map(|p| (p.range, p.compiland))
        .collect();
    code.sort_by_key(|(r, c)| (r.addr, *c));
    let ranges: Vec<Range> = code.iter().map(|(r, _)| *r).collect();
    let index = range::Lookup::new(&ranges);
    for d in descriptions {
        // The first compiland (in order of appearance) whose code contains
        // the target; ranges can overlap.
        let owner = index.all_containing(&ranges, d.of).map(|i| code[i].1).min();
        if let Some(compiland) = owner {
            pieces.push(Piece {
                range: d.range,
                compiland,
                section: d.section,
                group: d.group,
            });
        }
    }
}

/// The pieces of `compiland`'s contribution at `addr`, in no group: its bytes
/// in the file, and those past the end of its section's there, which are only
/// in memory. None is past its section's end.
fn in_section(
    sections: &[Section],
    addr: u64,
    size: u64,
    compiland: u32,
) -> impl Iterator<Item = Piece> {
    let section = crate::section_at(sections, addr);
    section.into_iter().flat_map(move |i| {
        let s = &sections[i];
        let end = s.addr.saturating_add(s.size.vm);
        let size = size.min(end.saturating_sub(addr));
        let file = s.file_len(addr).min(size);
        let parts = [
            Range::new(addr, file, false),
            Range::new(addr.saturating_add(file), size - file, true),
        ];
        parts
            .into_iter()
            .filter(|r| r.len > 0)
            .map(move |range| Piece {
                range,
                compiland,
                section: i as u32,
                group: NO_GROUP,
            })
    })
}
