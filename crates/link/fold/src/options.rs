//! What every format's engine takes: the library's members ([`Input`]) and
//! how to fold them ([`Options`]), one set for all three, each engine
//! reading what applies to its format.

use crate::coff::rewrite::Precomp;
use crate::coff::rewrite::budget::MaxMembers;
use crate::macho::DebugTypes;
use crate::sections::Sections;

/// One input member: its name in the archive and its bytes.
#[derive(Clone, Copy, Debug)]
pub struct Input<'a> {
    pub name: &'a [u8],
    pub data: &'a [u8],
}

/// A file of PCH objects outside the library (`--pch`, COFF's): a COFF
/// object, or an archive whose members are searched. Its `path` is what
/// reports name it by.
#[derive(Clone, Copy, Debug)]
pub struct PchFile<'a> {
    pub path: &'a [u8],
    pub data: &'a [u8],
}

/// How a COFF member that gave a copy up keeps the copy's names
/// (`--moved-names`; see `docs/turbolib.md`, "Incremental linking").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MovedNames {
    /// Defined by a one-byte copy of the unit's leader, selection
    /// `largest`, beside the synthesized member's whole copy (also
    /// `largest`), which a link always loads with it and keeps instead.
    /// Every member that used a name still defines it, which link.exe's
    /// incremental relinks need: reading again a module that only refers
    /// to a COMDAT links in full whenever the index names a member whose
    /// copy the image doesn't use. And the archive index is lib.exe's own.
    /// But a `largest` copy wins over `any` ones: where another library
    /// holds a copy with other code (an ODR violation), the copy kept can
    /// differ from the one lib.exe's library gives.
    Copies,
    /// Defined as a common symbol (an undefined external whose value, 1,
    /// is a size): a definition that never wins over a real one, and
    /// gives the COMDAT no other selection. The synthesized member's copy
    /// keeps its selection. Every member that used a name still defines
    /// it, and the archive index is lib.exe's own.
    Commons,
    /// Defined as an alias weak external (`IMAGE_WEAK_EXTERN_SEARCH_ALIAS`)
    /// of `__ImageBase`, with a plain undefined record the relocations
    /// name; the index sends each name to the member it sent it to. The
    /// copy a link keeps is lib.exe's library's whatever other libraries
    /// hold, but link.exe relinks incrementally only while the members read
    /// again define what they use.
    #[default]
    Aliases,
}

/// Whether which members a link loads may change (`--pull`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    /// A link gets the same code for each name as before, and loads the
    /// same members: a group is folded only if every definition of its
    /// symbols in the library is a unit with the same code (COFF's
    /// environments may differ). On COFF, every member keeps each name it
    /// gave up defined, as an alias, so the index sends every name to the
    /// member it sent it to, and members with side effects fold too. ELF and
    /// Mach-O have no aliases: a giver's names become references there, the
    /// index sends them to the synthesized member, so the member the index
    /// named for them (their first definer) must have no side effects.
    Preserve,
    /// Fold regardless.
    Relaxed,
}

/// Which copies count as the same (`--fold`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fold {
    /// None: only types are shared (if `precomp` says so).
    None,
    /// Copies whose identities are equal.
    Identical,
    /// Copies the linker could substitute for each other, by their
    /// selection (see `docs/turbolib.md`, "`--fold`"), the survivor chosen
    /// by the [`Pick`]: `ANY` copies of one name whatever their code;
    /// `SAME_SIZE` and `EXACT_MATCH` ones when their sizes (and checksums)
    /// agree, identical ones otherwise; `LARGEST` ones keeping the largest.
    /// Only in one environment, as for `Identical`. COFF's alone.
    SelectAny(Pick),
}

/// Which copy survives under [`Fold::SelectAny`] (`--pick`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    /// The first in member order, which the archive index names.
    First,
    /// The one whose COMDAT section is largest (the first of those).
    Largest,
}

/// Units that reach internal-linkage symbols outside them (`--locals`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locals {
    /// They don't fold.
    Keep,
    /// They fold, with copies of what they reach (COFF's
    /// `coff::rewrite::locals`) in the synthesized member, one for each
    /// member a copy comes from. COFF's alone.
    Copy,
    /// As `Copy`, but a synthesized member holds one copy of each local
    /// with given contents. COFF's alone.
    Merge,
}

/// How to fold, for every format: what each engine reads of it.
///
/// - COFF ([`crate::coff::rewrite`]): all but `debug_types`.
/// - ELF ([`crate::elf`]) and Mach-O ([`crate::macho`]): `pull`, and Mach-O
///   `library_name` and `debug_types`. They fold identical copies whatever `fold`
///   says, keep units that reach locals whatever `locals` says (turbolib
///   refuses the others for them), and have no CodeView (`precomp`,
///   `pch_files`), no ODR report, and no member budget.
#[derive(Clone, Copy, Debug)]
pub struct Options<'a> {
    pub pull: Pull,
    pub fold: Fold,
    pub locals: Locals,
    /// Shared CodeView types (`--precomp`, COFF's).
    pub precomp: Precomp,
    /// Shared types only where the library's precompiled-types members
    /// would hold at least this many bytes of records, together; else each
    /// member keeps its own (`--precomp-min-size`). link.exe's incremental
    /// relinks read every precompiled-types module of a program again, and
    /// hash its records, each time (see `docs/turbolib.md`, "What a relink
    /// costs with shared types").
    pub precomp_min_size: u64,
    /// List the names whose definitions differ (`--report odr`, COFF's).
    pub odr: bool,
    /// A synthesized member is made only if it saves at least this many
    /// bytes of the library, net (`--min-saving`, COFF's): what its groups
    /// remove from the givers, at least, less everything making it adds,
    /// at most (its own bytes and headers, the givers' new records, the
    /// archive index's entries). The groups of one that would save less
    /// stay where they are. Every synthesized member a link loads is a
    /// module of the PDB, a stream of at least one block (4 KiB), so a
    /// member that saves less than that in the library costs more in each
    /// program's PDB than it saves. 0 makes every one, even one that makes
    /// the library larger.
    pub min_saving: u64,
    /// At most this many synthesized members (`--max-members`, COFF's),
    /// each group folded, where its own set's member isn't chosen, into
    /// the member of a subset of its set. `None`: one member for each set.
    pub max_members: Option<MaxMembers>,
    /// What tells this library's anchors from another's (its file name):
    /// part of each anchor's name (Mach-O's), and of the names of the
    /// members turbolib makes and their anchors (COFF's: without it, the
    /// members' names stand in).
    pub library_name: &'a [u8],
    /// How a synthesized member describes the classes its moved code names
    /// (`--debug-types`, Mach-O's).
    pub debug_types: DebugTypes,
    /// PCH objects outside the library (`--pch`, COFF's): the PCH objects
    /// of members whose `/Yc` object the library doesn't hold (see
    /// [`crate::coff::rewrite::external`]). Their order doesn't matter,
    /// and none is ever written to the library.
    pub pch_files: &'a [PchFile<'a>],
    /// The sections the user declared (`--sections`): what sections
    /// turbolib has no rule for hold, so that their members can fold
    /// ([`crate::sections`]). Each format reads them where it has such
    /// sections (see `docs/turbolib.md`).
    pub sections: Sections<'a>,
    /// Find, for each section name that keeps members from folding (no
    /// rule, and not declared), how many members and bytes it keeps
    /// (`--stats`; COFF's: [`crate::coff::rewrite::Report::unknown_sections`]).
    pub unknown_sections: bool,
    /// A group of copies may fold for some of its members only (COFF's):
    /// into the synthesized member of a subset of the members holding it,
    /// under the budget ([`crate::coff::rewrite::budget`]), or for the
    /// copies that can move while one that can't stays. Off, a group folds
    /// for every member holding it or not at all, so that no member keeps a
    /// copy of a name another member of the library gave up.
    pub partial_folds: bool,
    /// How a member that gave a copy up keeps its names (COFF's).
    pub moved_names: MovedNames,
    /// Under [`MovedNames::Commons`], at most this many copies of a group
    /// move (the rest stay where they are): each copy that moves leaves a
    /// common of each of its names in its member, and link.exe's
    /// incremental relink of a member read again takes time in proportion
    /// to how many members of the link hold each of its commons (measured:
    /// `tools/turbolib/incremental/commons_cost.py`). `None`: no limit.
    pub max_commons: Option<u32>,
    /// Incremental archiving (COFF's, `/TURBOLIB:previous=<path>`): fold
    /// from the previous library, keeping what it made and writing the
    /// members that changed unfolded ([`crate::coff::rewrite::previous`]).
    pub incremental: Option<crate::coff::rewrite::previous::Incremental<'a>>,
}

/// The default [`Options::min_saving`]: one PDB block.
pub const MIN_SAVING: u64 = 4096;

impl Options<'_> {
    /// Identical copies folded, nothing else asked: what an option not
    /// named is.
    pub const DEFAULT: Options<'static> = Options {
        pull: Pull::Preserve,
        fold: Fold::Identical,
        locals: Locals::Keep,
        precomp: Precomp::None,
        precomp_min_size: 0,
        odr: false,
        min_saving: MIN_SAVING,
        max_members: None,
        library_name: b"",
        debug_types: DebugTypes::Complete,
        pch_files: &[],
        sections: Sections::NONE,
        unknown_sections: false,
        partial_folds: true,
        moved_names: MovedNames::Aliases,
        max_commons: None,
        incremental: None,
    };
}

impl Default for Options<'_> {
    fn default() -> Self {
        Options::DEFAULT
    }
}
