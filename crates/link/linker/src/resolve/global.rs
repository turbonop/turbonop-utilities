//! Global symbols: what defines each one, and who refers to it.

use super::guard::GuardSymbol;
use crate::index::{FileId, GlobalId, List, Place, SectionId, SymbolId};
use turbonop_coff::weak_search;

/// The link's globals.
pub type Globals = List<GlobalId, Global>;

/// What refers to a global, in 4 bytes: nothing, the command line (an
/// `/INCLUDE`, an export, the entry point), or a file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Referrer(u32);

impl Referrer {
    pub const NONE: Referrer = Referrer(u32::MAX);
    pub const COMMAND_LINE: Referrer = Referrer(u32::MAX - 1);

    /// File `f`.
    pub fn file(f: FileId) -> Referrer {
        Referrer(f.raw())
    }

    /// Whether anything does.
    pub fn is_some(self) -> bool {
        self != Referrer::NONE
    }

    /// Whether nothing does.
    pub fn is_none(self) -> bool {
        self == Referrer::NONE
    }

    /// The file, if one does (the first that refers to it, whatever else
    /// does).
    pub fn of_file(self) -> Option<FileId> {
        (self.0 < Referrer::COMMAND_LINE.0).then(|| FileId::from_raw(self.0))
    }
}

/// What defines a global.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Def {
    /// Nothing yet.
    Undefined,
    /// A section of an object (`section` 0-based), at `value`.
    Section {
        /// The file.
        file: FileId,
        /// 0-based.
        section: SectionId,
        /// The offset in the section.
        value: u32,
    },
    /// Common data of this size (the largest given), first defined by
    /// `file`.
    Common {
        /// The file.
        file: FileId,
        /// Its size.
        size: u32,
    },
    /// An absolute value.
    Absolute(u64),
    /// An absolute value the linker gives (`__guard_flags`), which any
    /// object's definition replaces.
    Synthetic(Synthetic),
    /// An import's address table entry (`__imp_x`).
    ImportAddress(FileId),
    /// An import's thunk (`x`: `jmp [__imp_x]`).
    ImportThunk(FileId),
    /// Another global's definition (a weak external's default, an
    /// `/ALTERNATENAME`).
    Alias(GlobalId),
    /// `__imp_x` for an `x` the image defines itself (link.exe's locally
    /// imported symbol, LNK4217): a pointer to global `x` the linker
    /// adds to `.rdata`.
    LocalImport(GlobalId),
    /// Defined by a `/GL` object, but left out of the code generated for
    /// it (the back end was told it was dead, or found it so): not looked
    /// for in libraries and not unresolved, as link.exe has it; a section
    /// in the image that refers to it is an error when the image is
    /// written.
    Dropped,
}

/// What the linker defines itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Synthetic {
    /// `__ImageBase`: the image's base address (RVA 0).
    ImageBase,
    /// A value the link fills in (the `/GUARD` tables and counts, zero
    /// when they are absent).
    Zero,
    /// `__guard_flags` without `/GUARD:CF`, where an object was compiled for
    /// it: "instrumented" (0x100).
    Instrumented,
    /// `__volatile_metadata`: the volatile metadata link.exe adds (x64).
    VolatileMetadata,
    /// One of `/GUARD:CF`'s tables, counts, or its flags.
    Guard(GuardSymbol),
    /// x86's `___safe_se_handler_table`: the SafeSEH handlers' table
    /// (`.rdata$sxdata`), 0 without one.
    SafeSehTable,
    /// x86's `___safe_se_handler_count`: how many handlers it has.
    SafeSehCount,
}

/// A global symbol.
#[derive(Clone, Debug)]
pub struct Global {
    /// Its name.
    pub name: &'static [u8],
    /// What defines it.
    pub def: Def,
    /// A weak external's default: the file and its symbol index, and the
    /// search characteristics (the first weak external of the name).
    pub weak: Option<(FileId, SymbolId, u32)>,
    /// The first file that refers to it (for messages), or what else does.
    pub referenced_by: Referrer,
    /// Whether nothing is wrong if it stays undefined (`_load_config_used`:
    /// taken from a library if one has it).
    pub optional: bool,
    /// Its alias is an `/ALTERNATENAME`'s: a library's definition still
    /// replaces it, as link.exe takes one (the alternate name is for a
    /// name nothing defines).
    pub alternate: bool,
    /// Only an `/ALTERNATENAME` asks for it (as its target): not needed
    /// once nothing is an alias of it.
    pub alias_only: bool,
    /// A section defines it that is a COMDAT by another symbol (its leader),
    /// or by its parent: no other copy may define it.
    pub follows_leader: bool,
}

impl Global {
    /// Whether it is an anti-dependency (ARM64EC's weak external) that
    /// nothing defines but by an alias: link.exe follows no alias to it, and
    /// the name that would be one stays undefined.
    pub(super) fn is_anti_dependency(&self) -> bool {
        matches!(self.def, Def::Undefined | Def::Alias(_))
            && matches!(self.weak, Some((_, _, weak_search::ANTI_DEPENDENCY)))
    }
}

// (chrome.dll's link has millions.)
#[cfg(target_pointer_width = "64")]
const _: () = assert!(size_of::<Global>() == 56);

/// The global that defines `g`: `g`, or where its aliases lead. An alias only
/// if it is one of a cycle, which nothing defines; there are none once the
/// symbols are resolved ([`Linker::end_alias_cycles`](super::Linker::end_alias_cycles)).
pub fn definition(globals: &Globals, g: GlobalId) -> GlobalId {
    // (`behind` goes one alias for every two: they meet only in a cycle.)
    let (mut at, mut behind) = (g, g);
    loop {
        for _ in 0..2 {
            match globals[at].def {
                Def::Alias(to) => at = to,
                _ => return at,
            }
        }
        if let Def::Alias(to) = globals[behind].def {
            behind = to;
        }
        if at == behind {
            return at;
        }
    }
}

/// The globals `is` holds for, in order: found by every thread, for the
/// passes over all of a large link's.
pub(super) fn globals_where(
    globals: &Globals,
    is: impl Fn(&Global) -> bool + Sync,
) -> Vec<GlobalId> {
    const PIECE: usize = 1 << 14;
    turbonop_par::map_range(globals.len().div_ceil(PIECE), 1, |piece| {
        let start = piece * PIECE;
        (start..)
            .zip(&globals.as_slice()[start..])
            .take(PIECE)
            .filter(|(_, g)| is(g))
            .map(|(i, _)| GlobalId::new(i))
            .collect::<Vec<_>>()
    })
    .concat()
}

/// Whether a symbol is undefined, or an alias that ends at one that is
/// (once no alias leads back to itself).
pub(super) fn ends_undefined(globals: &Globals, g: &Global) -> bool {
    match g.def {
        Def::Alias(to) => globals[definition(globals, to)].def == Def::Undefined,
        def => def == Def::Undefined,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_definition_is_where_aliases_lead() {
        let globals = |defs: &[Def]| -> Globals {
            let of = |&def| Global {
                name: b"f",
                def,
                weak: None,
                referenced_by: Referrer::NONE,
                optional: false,
                alternate: false,
                alias_only: false,
                follows_leader: false,
            };
            defs.iter().map(of).collect()
        };
        for length in [0, 1, 2, 3, 64, 65, 1000] {
            let mut defs: Vec<Def> = (1..=length).map(|g| Def::Alias(GlobalId::new(g))).collect();
            defs.push(Def::Absolute(1));
            let globals = globals(&defs);
            for g in [0, length / 2, length].map(GlobalId::new) {
                assert_eq!(definition(&globals, g).index(), length);
            }
        }
        // (Aliases of each other, and one that leads to them: one of them.)
        for cycle in 1..6 {
            let mut defs: Vec<Def> = (0..cycle)
                .map(|g| Def::Alias(GlobalId::new((g + 1) % cycle)))
                .collect();
            defs.push(Def::Alias(GlobalId::new(0)));
            let globals = globals(&defs);
            for g in globals.places() {
                assert!(definition(&globals, g).index() < cycle);
            }
        }
    }
}
