//! Rewriting a library's members: each group of identical COMDATs is kept
//! once, in a synthesized member, and the members that held copies refer
//! to it.
//!
//! The steps, as `docs/turbonop-lib.md` ("Rewriting a library") describes
//! them:
//!
//! 1. **Read** every member in parallel into the object model, and find its
//!    fold units ([`units`]). Import objects, `/GL` objects, and members
//!    with sections turbonop-lib doesn't know are passed through.
//! 2. **Group** units by identity, and decide for each group whether it
//!    folds: at least two copies foldable, and under [`Pull::Preserve`]
//!    every definition of its names in the library a copy with the same
//!    code, and the member the archive index names for them without side
//!    effects.
//! 3. **Lay out** the synthesized members: one for each set of members that
//!    gave up copies (and environment), so that a synthesized member is
//!    wanted exactly when one of those members is.
//! 4. **Rewrite** each member that gave up copies: their sections go, the
//!    symbols they defined become alias weak externals (see
//!    [`alias_default`]), so the archive index names the same members for
//!    them, and the member refers to each synthesized member's anchor.
//! 5. **Write** each synthesized member: the surviving copies, their
//!    outside references as undefined externals, an anchor (which alone the
//!    index lists it for, under `Preserve`), `@feat.00`, and the
//!    environment's `/FAILIFMISMATCH` directives. Synthesized members come
//!    last in the archive under `Preserve`, first under `Relaxed`.
//!
//! Every step's result is independent of the number of threads: groups are
//! decided in member order, and the survivor is the first copy.
//!
//! Side tables (the `/guard` tables, `.sxdata`, FPO, `.voltbl`, and
//! `.retplne`) are split as [`tables`] describes: entries go with their
//! code.
//!
//! Each synthesized member carries its units' CodeView, renumbered into
//! types, checksums, and strings of its own ([`debug`]).
//!
//! Under [`Precomp::Library`], the records members share go into one
//! precompiled-types member, which every member holding some of them (and
//! every synthesized member) names ([`precomp`]).
//!
//! Under [`Fold::SelectAny`], copies of one name that the linker could
//! choose among fold though their code differs, and under
//! [`Locals::Copy`], units that reach internal-linkage symbols fold with
//! copies of what they reach ([`locals`]).

pub mod budget;
mod cost;
pub mod debug;
mod decide;
pub mod external;
mod giver;
pub mod locals;
pub mod precomp;
mod synthesize;
pub mod tables;
pub mod units;

use decide::*;
use giver::*;
use synthesize::*;

use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{ComdatSelection, Machine, StorageClass, weak_search};

use crate::coff::CHECKSUM_SIZE;
use crate::hash::H128;
use std::borrow::Cow;
use std::collections::BTreeMap;
use turbonop_coff_object::{
    Aux, File, Format, Name, Object, Relocation, Renumbering, Section, SectionData,
    SectionDefinition, SectionId, SectionNumber, Skeleton, Symbol, SymbolId, WeakExternal,
};
use turbonop_hash::Map as HashMap;
use units::{Facts, is_debug};

use crate::{Fold, Input, Locals, Options, Pick, Pull};

/// Shared types (`--precomp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precomp {
    /// Each member keeps its own types.
    None,
    /// One precompiled-types member for the library, holding the records
    /// at least `min` members hold.
    Library { min: u32 },
    /// Up to `max` precompiled-types members (by default, as many as the
    /// cost model chooses, up to 16), each for a group of members, holding
    /// the records at least `min` members of the group hold
    /// ([`precomp::cluster`]); `weight` is what a byte an average link
    /// reads weighs against a byte of the library
    /// ([`precomp::cluster::WEIGHT`] by default).
    Clustered {
        min: u32,
        max: Option<u32>,
        weight: u64,
    },
}

impl Precomp {
    /// The numbers of groups `Clustered` tries: the powers of two below
    /// its `max`, and `max`.
    pub fn tries(max: Option<u32>) -> Vec<u32> {
        let max = max.unwrap_or(16).max(1);
        let mut v: Vec<u32> = (0..32)
            .map(|i| 1u32 << i)
            .take_while(|&t| t < max)
            .collect();
        v.push(max);
        v
    }
}

/// Why a unit (or a whole member) isn't folded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unfoldable {
    /// An import object, passed through.
    Import,
    /// A `/GL` object, passed through.
    Ltcg,
    /// Another anonymous object, passed through.
    Anonymous,
    /// Not an object turbonop-lib can read, passed through.
    Unreadable,
    /// The member has a section of a kind turbonop-lib doesn't know, which the
    /// user didn't declare (`--sections`).
    UnknownSection,
    /// The member has a side table turbonop-lib can't read.
    SideTables,
    /// The unit has COFF line numbers.
    LineNumbers,
    /// The unit holds an initializer, terminator, or TLS callback entry
    /// (`.CRT$X*`: an inline variable's or a template's static member's
    /// dynamic initializer; or an entry of a section the user declared
    /// `initializers`). Moved into a synthesized member, it would run
    /// at that member's place in the order, not its own object's, and
    /// inline variables' initialization is ordered within each translation
    /// unit.
    Initializer,
    /// A relocation names no symbol.
    BadRelocation,
    /// The unit refers to a weak external.
    WeakExternalReference,
    /// The unit refers to a local symbol outside it (`--locals=keep`).
    LocalReference,
    /// The COMDAT's own symbol is local: internal linkage, never shared
    /// between objects by the linker (`--locals=keep`).
    InternalLinkage,
    /// Something outside the unit refers to one of its local symbols.
    ReferencedLocally,
    /// An auxiliary record kept as bytes.
    RawAuxiliary,
    /// Only one copy.
    Single,
    /// Another copy can't be folded.
    CopyUnfoldable,
    /// A symbol it defines is defined elsewhere in the library with other
    /// code, or not by a unit (`--pull=preserve`).
    OtherDefinitions,
    /// Its debug information can't be carried into a synthesized member
    /// (see [`debug`]).
    DebugInfo,
    /// Its object uses a PCH, but names neither the PCH object's symbol
    /// (so a synthesized member can't name the PCH) nor is the PCH object
    /// in the library (so its types can't be copied).
    PrecompMissing,
    /// It reaches a writable local (`--locals=copy`): a copy would be
    /// another variable.
    WritableLocal,
    /// Its debug information refers to a local symbol outside it
    /// (`--locals=copy`).
    LocalDebug,
    /// `SAME_SIZE` or `EXACT_MATCH` copies whose sizes or checksums differ,
    /// and no identical copy (`--fold=select-any`).
    SelectAnyMismatch,
    /// Copies with other code refer to other names, so keeping one for all
    /// could change which members a link loads (`--fold=select-any`,
    /// `--pull=preserve`).
    DifferingReferences,
    /// Its synthesized member would save less than `--min-saving` bytes
    /// (see [`Options::min_saving`](crate::Options::min_saving)).
    SmallMember,
    /// No synthesized member chosen under `--max-members` fits its copies'
    /// members (see [`budget`]); or, for the copies a partial fold keeps,
    /// its members aren't in the member chosen.
    Budget,
}

impl Unfoldable {
    /// A short description, for reports.
    pub fn describe(self) -> &'static str {
        match self {
            Unfoldable::Import => "import object",
            Unfoldable::Ltcg => "/GL object",
            Unfoldable::Anonymous => "anonymous object",
            Unfoldable::Unreadable => "not a readable object",
            Unfoldable::UnknownSection => "a section of an unknown kind",
            Unfoldable::SideTables => "a side table turbonop-lib can't read",
            Unfoldable::LineNumbers => "COFF line numbers",
            Unfoldable::Initializer => {
                "an initializer, terminator, or TLS callback (.CRT$X*, or a section declared initializers)"
            }
            Unfoldable::BadRelocation => "a relocation naming no symbol",
            Unfoldable::WeakExternalReference => "refers to a weak external",
            Unfoldable::LocalReference => "refers to a local symbol outside it",
            Unfoldable::InternalLinkage => "internal linkage (a local COMDAT)",
            Unfoldable::ReferencedLocally => "a local symbol of it is referred to from outside",
            Unfoldable::RawAuxiliary => "an auxiliary record turbonop-lib can't read",
            Unfoldable::Single => "only one copy",
            Unfoldable::CopyUnfoldable => "another copy can't be folded",
            Unfoldable::OtherDefinitions => {
                "its symbols are defined elsewhere with other code (--pull=preserve)"
            }
            Unfoldable::DebugInfo => "debug information turbonop-lib can't carry",
            Unfoldable::PrecompMissing => "its PCH is neither named nor in the library",
            Unfoldable::WritableLocal => "reaches a writable local (--locals=copy)",
            Unfoldable::LocalDebug => {
                "its debug information refers to a local outside it (--locals=copy)"
            }
            Unfoldable::SelectAnyMismatch => {
                "SAME_SIZE or EXACT_MATCH copies that disagree (--fold=select-any)"
            }
            Unfoldable::DifferingReferences => {
                "copies with other code refer to other names (--fold=select-any, --pull=preserve)"
            }
            Unfoldable::SmallMember => {
                "its synthesized member would save too little, net (--min-saving)"
            }
            Unfoldable::Budget => "no synthesized member chosen holds it (--max-members)",
        }
    }
}

/// Section data at least this large isn't copied into a rewritten or
/// synthesized member's bytes: it is left as a hole, filled from the input
/// when the library is written. Each hole costs its place in a list (24
/// bytes) and a piece for the writer to copy, so smaller data is copied.
const HOLE: usize = 32;

/// One output member.
#[derive(Clone, Debug)]
pub struct OutputMember<'a> {
    pub name: Cow<'a, [u8]>,
    /// Its bytes, but for the holes'.
    pub data: Cow<'a, [u8]>,
    /// The pieces of the member that `data` leaves out (see
    /// [`turbonop_coff_object::Skeleton`]): each offset in the member, and the
    /// bytes to put there, in order. Only section contents are left out:
    /// the headers are where the member has them.
    pub holes: Vec<(usize, &'a [u8])>,
    /// Where `data` has the symbol table (and the string table after it),
    /// for a member with holes (see [`turbonop_coff_object::Skeleton`]).
    pub symbol_table: Option<u32>,
    /// Made by turbonop-lib.
    pub synthesized: bool,
    /// The names the archive index lists for this member, if not the ones
    /// it defines: under [`Pull::Preserve`], a synthesized member is listed
    /// for its anchor alone, so that each folded name stays listed for the
    /// member it was listed for (see [`Pull::Preserve`]).
    pub index_only: Option<Vec<Vec<u8>>>,
}

impl OutputMember<'_> {
    /// The member's length.
    pub fn len(&self) -> usize {
        self.data.len() + self.holes.iter().map(|h| h.1.len()).sum::<usize>()
    }

    /// Whether the member is empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The member's bytes, gathered if it has holes.
    pub fn file(&self) -> Cow<'_, [u8]> {
        if self.holes.is_empty() {
            Cow::Borrowed(&self.data)
        } else {
            Cow::Owned(turbonop_coff_object::skeleton_parts(&self.data, &self.holes).concat())
        }
    }
}

/// What a rewrite did.
#[derive(Clone, Debug, Default)]
pub struct Report {
    /// Members read, and passed through whole (with why).
    pub members: u64,
    pub passed_through: BTreeMap<Unfoldable, u64>,
    /// Fold units found, and those that didn't fold (with why).
    pub units: u64,
    pub not_folded: BTreeMap<Unfoldable, u64>,
    /// The bytes a group's copies but one would save, for the groups not
    /// folded (with why): what each reason costs.
    pub not_folded_bytes: BTreeMap<Unfoldable, u64>,
    /// The bytes the removed copies held (their sections, as stored).
    pub removed_bytes: u64,
    /// Groups of copies folded, and copies removed from members.
    pub groups: u64,
    pub copies_removed: u64,
    /// Members rewritten, and members synthesized.
    pub rewritten: u64,
    pub synthesized: u64,
    /// Synthesized members not made because they would save less than
    /// `--min-saving` bytes, net (see [`cost`]); of them, those made and
    /// measured first (the others' upper bound was below it); and the
    /// members kept that were made again, their names and anchors changed
    /// by the ones before them that weren't.
    pub small_members: u64,
    pub small_members_measured: u64,
    pub remade: u64,
    /// Under `--min-saving`'s accounting, what the synthesized members
    /// made save at least, net: the sum of their lower bounds.
    pub net_saving: i64,
    /// Bytes of all members, before and after.
    pub bytes_in: u64,
    pub bytes_out: u64,
    /// How long each step took: read and find units, definers, group and
    /// decide, rewrite members, synthesize members.
    pub times: [std::time::Duration; 5],
    /// Shared types (`--precomp=library`).
    pub types: TypesReport,
    /// Groups folded whose copies' code differs (`--fold=select-any`).
    pub differing_groups: u64,
    /// `SAME_SIZE` and `EXACT_MATCH` copies of one name that disagree, left
    /// as they are (but for identical ones).
    pub mismatches: Vec<Mismatch>,
    /// Copies of locals (`--locals=copy`).
    pub locals: LocalsReport,
    /// Names whose definitions differ (`--report odr`).
    pub odr: Vec<OdrFinding>,
    /// What `--max-members` chose ([`budget`]).
    pub budget: Option<budget::Stats>,
    /// The PCH objects outside the library (`--pch`, [`external`]).
    pub external: external::ExternalReport,
    /// Under [`Options::unknown_sections`](crate::Options::unknown_sections):
    /// each section name that kept members from folding, most bytes first.
    pub unknown_sections: Vec<UnknownSections>,
    /// Under [`Pull::Relaxed`]: the names whose index entry a synthesized
    /// member took from the member it named.
    pub index_changes: IndexChanges,
}

/// A section name turbonop-lib has no rule for, not declared (`--sections`),
/// and what it kept from folding: the members holding it, passed through
/// whole ([`Unfoldable::UnknownSection`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnknownSections {
    pub name: Vec<u8>,
    /// The members it kept from folding, and of them, those with no other
    /// such section (which declaring this one alone would let fold).
    pub members: u64,
    pub alone: u64,
    /// The bytes of those members' COMDAT copies that would fold were
    /// their unknown sections declared `data` (each a foldable copy of a
    /// unit that has a foldable copy elsewhere, not counting a group's
    /// first copy when every copy is in such members), before
    /// `--pull=preserve`'s, `--min-saving`'s, and `--max-members`' rules:
    /// at most what declaring it would save.
    pub bytes: u64,
}

/// Under [`Pull::Relaxed`], the index entries synthesized members took: a
/// synthesized member comes first in the archive and is indexed for every
/// name it defines, so the index names it, not the member it named before
/// (the name's first definer), for each name it holds. A link that loaded
/// such a member only for those names no longer loads it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IndexChanges {
    /// The names, and the members they were taken from.
    pub names: u64,
    pub members: u64,
    /// The members with side effects of their own (initializers,
    /// terminators, TLS callbacks, `/INCLUDE` directives: see
    /// [`units::Facts::side_effects`]) among them, and those passed through
    /// (whose side effects turbonop-lib didn't read; but import objects, which
    /// have none), each with the names taken from it, in member order:
    /// those whose not loading can change what a program does by itself.
    /// (Not loading the others can too, through what they refer to: only a
    /// link shows that; see `tools/turbonop-lib/loads`.)
    pub with_side_effects: Vec<EntriesTaken>,
}

/// The index entries a synthesized member took from one member (see
/// [`IndexChanges`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EntriesTaken {
    pub member: usize,
    /// Why it was passed through, if it was (its side effects unread).
    pub passed_through: Option<Unfoldable>,
    /// The names, in the order their groups were decided.
    pub names: Vec<Vec<u8>>,
}

/// `SAME_SIZE` or `EXACT_MATCH` copies of one name that disagree.
#[derive(Clone, Debug)]
pub struct Mismatch {
    pub names: Vec<Vec<u8>>,
    pub selection: ComdatSelection,
    /// Each copy's member, COMDAT section size, and checksum.
    pub copies: Vec<(usize, u32, u32)>,
}

/// What copying locals did.
#[derive(Clone, Debug, Default)]
pub struct LocalsReport {
    /// Copies made of local units and of pieces, and their bytes.
    pub units_copied: u64,
    pub pieces_copied: u64,
    pub bytes_copied: u64,
    /// Local units removed from their members with what reached them, and
    /// their bytes.
    pub absorbed: u64,
    pub absorbed_bytes: u64,
}

/// A name whose definitions in the library differ (`--report odr`).
#[derive(Clone, Debug)]
pub struct OdrFinding {
    /// The external names the definitions define.
    pub names: Vec<Vec<u8>>,
    /// The definitions, in order of first appearance.
    pub variants: Vec<OdrVariant>,
    /// Whether two of them are in one environment (rather than in members
    /// compiled with other options).
    pub same_environment: bool,
}

/// One of an [`OdrFinding`]'s definitions.
#[derive(Clone, Debug)]
pub struct OdrVariant {
    pub code: u128,
    /// Its unit's bytes and selection.
    pub size: u64,
    pub selection: ComdatSelection,
    /// The members holding it, and their environments.
    pub members: Vec<Vec<u8>>,
    pub environments: Vec<u128>,
}

/// What sharing types did.
#[derive(Clone, Debug, Default)]
pub struct TypesReport {
    /// Precompiled-types members made, the records they hold, and their
    /// bytes (their `.debug$P`).
    pub pchs: u64,
    pub shared_records: u64,
    pub shared_bytes: u64,
    /// Members whose types could be shared; of those, the members that
    /// share (rewritten), that hold no shared record, and whose debug
    /// information couldn't be read through (with the first reason).
    pub candidates: u64,
    pub sharing: u64,
    pub nothing_shared: u64,
    pub unreadable: u64,
    pub first_unreadable: Option<String>,
    /// PCH users whose PCH object is in the library, absorbed.
    pub absorbed: u64,
    /// The sharing members' `.debug$T` bytes, before and after.
    pub types_before: u64,
    pub types_after: u64,
    /// How long finding the shared types took.
    pub time: std::time::Duration,
    /// Under `--precomp=clustered`, each machine's grouping.
    pub clusters: Vec<precomp::Clusters>,
}

/// One member, read: its object and what folding found in it.
struct Parsed<'a> {
    /// The object (`None` for a member that isn't one, and, when the
    /// members are made one at a time, once read: see [`Objects`]).
    object: Option<Object<'a>>,
    /// Whether the member is a COFF object.
    is_object: bool,
    /// The object's machine (unknown if it isn't one).
    machine: Machine,
    facts: Facts<'a>,
    /// Why it is passed through whole, if it is.
    passed_through: Option<Unfoldable>,
    debug: debug::Facts,
    /// Its types' section data (`.debug$T` or `.debug$P`), if it has
    /// records ([`debug::Types::Records`]).
    types: &'a [u8],
    /// The external symbols it defines (see [`definitions`]); taken once
    /// the definers are found.
    definitions: Vec<Cow<'a, [u8]>>,
    /// What shared types need of its object (under `--precomp`).
    scan: precomp::Scan<'a>,
    /// Under select-any with `--pull=preserve`, each unit's references
    /// ([`locals::references`]; 0 for a unit without external names).
    references: Vec<u128>,
    /// What its file is to `--min-saving`'s accounting ([`cost`]).
    bytes: cost::MemberBytes,
    /// Passed through for sections turbonop-lib has no rule for and the user
    /// didn't declare: their names, and the units it would have had with
    /// them declared `data` (when [`Needs::unknown_sections`]).
    unknown: Option<Box<Unknown<'a>>>,
}

/// A member passed through for sections of unknown kinds, as
/// [`UnknownSections`] counts it.
struct Unknown<'a> {
    names: Vec<Cow<'a, [u8]>>,
    /// Its units' identities, sizes, and whether each can fold (but for
    /// the sections), with the unknown sections declared `data`.
    units: Vec<(u128, u64, bool)>,
}

/// What reading a member computes beyond its facts, for the options.
#[derive(Clone, Copy, Debug, Default)]
struct Needs<'s> {
    mode: units::Mode<'s>,
    /// Shared types' [`precomp::Scan`], and its undefined names
    /// (`clustered`).
    precomp: bool,
    clustered: bool,
    /// Each unit's references (select-any, `--pull=preserve`).
    references: bool,
    /// What `--min-saving`'s accounting needs of each member ([`cost`]).
    accounting: bool,
    /// Keep the object (tests).
    keep: bool,
    /// For a member passed through for sections turbonop-lib doesn't know, what
    /// it would have given ([`UnknownSections`]).
    unknown_sections: bool,
}

impl<'s> Needs<'s> {
    fn of(options: &Options<'s>) -> Needs<'s> {
        Needs {
            mode: units::Mode {
                copy_locals: options.locals != Locals::Keep && options.fold != Fold::None,
                structural: options.odr,
                sections: options.sections,
            },
            // (With PCH objects outside the library, what their users'
            // .debug$S reach of them, for weighing them.)
            precomp: !matches!(options.precomp, Precomp::None) || !options.pch_files.is_empty(),
            clustered: matches!(options.precomp, Precomp::Clustered { .. }),
            references: matches!(options.fold, Fold::SelectAny(_))
                && options.pull == Pull::Preserve,
            accounting: (options.min_saving > 0 || options.max_members.is_some())
                && options.fold != Fold::None,
            keep: false,
            unknown_sections: options.unknown_sections && options.fold != Fold::None,
        }
    }
}

/// Where the members' objects are found while members are made: the ones
/// being worked on (the members are made one at a time, each object read
/// again and let go once its work is done, so that they aren't all in
/// memory at once), or (tests) those kept in `parsed`.
#[derive(Clone, Copy)]
struct Objects<'p, 'a> {
    parsed: &'p [Parsed<'a>],
    current: &'p [(usize, &'p Object<'a>)],
}

impl<'p, 'a> Objects<'p, 'a> {
    /// The objects kept in `parsed`.
    #[cfg(test)]
    fn kept(parsed: &'p [Parsed<'a>]) -> Self {
        Objects {
            parsed,
            current: &[],
        }
    }

    /// Member `m`'s object.
    fn get(&self, m: usize) -> &'p Object<'a> {
        match self.current.iter().find(|c| c.0 == m) {
            Some(&(_, o)) => o,
            None => self.parsed[m]
                .object
                .as_ref()
                .expect("units come from objects"),
        }
    }
}

/// Reads a member: its facts, and what `needs` asks for of its object,
/// which isn't kept (unless `needs.keep`): the members are made one at a
/// time, each object read again (see [`Objects`]).
fn parse<'a>(input: &Input<'a>, needs: Needs<'_>) -> Parsed<'a> {
    let pass = |why| Parsed {
        object: None,
        is_object: false,
        machine: Machine::UNKNOWN,
        facts: Facts::default(),
        passed_through: Some(why),
        debug: debug::Facts::default(),
        types: &[],
        definitions: Vec::new(),
        scan: precomp::Scan::default(),
        references: Vec::new(),
        bytes: cost::MemberBytes::default(),
        unknown: None,
    };
    let mut p = match File::parse(input.data) {
        Ok(File::Object(object)) => match units::find_with(&object, needs.mode) {
            Ok(mut facts) => {
                let debug = debug::read(&object, &mut facts);
                let types = match &debug.types {
                    debug::Types::Records { section, .. } => object.sections[section.index()]
                        .data
                        .borrowed()
                        .unwrap_or_default(),
                    _ => &[],
                };
                let references = if needs.references {
                    (0..facts.units.len())
                        .map(|k| {
                            if facts.units[k].name_key == 0 {
                                0
                            } else {
                                locals::references(&object, &facts, k)
                            }
                        })
                        .collect()
                } else {
                    Vec::new()
                };
                let bytes = if needs.accounting {
                    cost::member(&object, input.data.len(), &facts)
                } else {
                    cost::MemberBytes::default()
                };
                Parsed {
                    machine: object.machine,
                    object: Some(object),
                    is_object: true,
                    facts,
                    passed_through: None,
                    debug,
                    types,
                    definitions: Vec::new(),
                    scan: precomp::Scan::default(),
                    references,
                    bytes,
                    unknown: None,
                }
            }
            Err(why) => Parsed {
                // Read for its definitions, which still count.
                unknown: (why == Unfoldable::UnknownSection && needs.unknown_sections)
                    .then(|| Box::new(unknown(&object, needs.mode))),
                machine: object.machine,
                object: Some(object),
                is_object: true,
                facts: Facts::default(),
                passed_through: Some(why),
                debug: debug::Facts::default(),
                types: &[],
                definitions: Vec::new(),
                scan: precomp::Scan::default(),
                references: Vec::new(),
                bytes: cost::MemberBytes::default(),
            },
        },
        Ok(File::Opaque { kind, .. }) => pass(match kind {
            turbonop_coff::FileKind::Import => Unfoldable::Import,
            turbonop_coff::FileKind::Ltcg => Unfoldable::Ltcg,
            // (An opaque file is one of these three.)
            turbonop_coff::FileKind::Anonymous
            | turbonop_coff::FileKind::Image
            | turbonop_coff::FileKind::Object
            | turbonop_coff::FileKind::BigObj => Unfoldable::Anonymous,
        }),
        Err(_) => pass(Unfoldable::Unreadable),
    };
    p.definitions = definitions(input, &p);
    if needs.precomp
        && let Some(o) = &p.object
    {
        p.scan = precomp::scan(o, &p.debug, needs.clustered);
    }
    if !needs.keep {
        p.object = None;
    }
    p
}

/// What each section name of unknown kind kept from folding (see
/// [`UnknownSections`]), most bytes first.
fn unknown_sections(parsed: &[Parsed<'_>]) -> Vec<UnknownSections> {
    if parsed.iter().all(|p| p.unknown.is_none()) {
        return Vec::new();
    }
    // Each identity's foldable copies: in the members that fold, and in
    // those passed through for their sections.
    let mut copies: HashMap<u128, (u32, u32)> = HashMap::default();
    for p in parsed {
        for u in p.facts.units.iter().filter(|u| u.unfoldable.is_none()) {
            copies.entry(u.identity).or_default().0 += 1;
        }
        if let Some(x) = &p.unknown {
            for &(identity, _, foldable) in &x.units {
                if foldable {
                    copies.entry(identity).or_default().1 += 1;
                }
            }
        }
    }
    let mut first_taken: turbonop_hash::Set<u128> = turbonop_hash::Set::default();
    let mut by_name: BTreeMap<&[u8], UnknownSections> = BTreeMap::new();
    for x in parsed.iter().filter_map(|p| p.unknown.as_deref()) {
        let mut bytes = 0;
        for &(identity, size, foldable) in &x.units {
            let (folding, unknown) = copies.get(&identity).copied().unwrap_or_default();
            if !foldable || folding + unknown < 2 {
                continue;
            }
            // (With no copy in a member that folds, the first copy stays.)
            if folding == 0 && first_taken.insert(identity) {
                continue;
            }
            bytes += size;
        }
        for n in &x.names {
            let e = by_name.entry(n).or_insert_with(|| UnknownSections {
                name: n.to_vec(),
                ..UnknownSections::default()
            });
            e.members += 1;
            e.alone += u64::from(x.names.len() == 1);
            e.bytes += bytes;
        }
    }
    let mut out: Vec<UnknownSections> = by_name.into_values().collect();
    out.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(b.members.cmp(&a.members)));
    out
}

/// What a member passed through for sections of unknown kinds would have
/// given with them declared `data` (see [`UnknownSections`]).
fn unknown<'a>(object: &Object<'a>, mode: units::Mode<'_>) -> Unknown<'a> {
    let names = units::unknown_sections(object, mode.sections);
    let mut declared: Vec<crate::SectionDeclaration> = mode.sections.declarations().to_vec();
    declared.extend(names.iter().map(|n| crate::SectionDeclaration {
        name: n.to_vec(),
        prefix: false,
        kind: crate::SectionKind::Data,
    }));
    let mode = units::Mode {
        sections: crate::Sections::new(&declared),
        ..mode
    };
    let units = units::find_with(object, mode)
        .map(|f| {
            f.units
                .iter()
                .map(|u| (u.identity, u.size, u.unfoldable.is_none()))
                .collect()
        })
        .unwrap_or_default();
    Unknown { names, units }
}

/// The external symbols a member defines, as the archive index would list
/// them (for counting definers). Import objects define their symbol and
/// `__imp_` it; `/GL` objects aren't read.
fn definitions<'a>(input: &Input<'a>, parsed: &Parsed<'a>) -> Vec<Cow<'a, [u8]>> {
    if let Some(o) = &parsed.object {
        return o
            .symbols
            .iter()
            .filter(|s| s.is_external() && s.section.id().is_some())
            .map(|s| s.name.data())
            .collect();
    }
    if parsed.passed_through == Some(Unfoldable::Import)
        && let Ok(i) = turbonop_coff_object::import_object::ImportObject::parse(input.data)
    {
        let mut imp = b"__imp_".to_vec();
        imp.extend_from_slice(i.symbol);
        return vec![Cow::Borrowed(i.symbol), Cow::Owned(imp)];
    }
    Vec::new()
}

/// The member the archive index names for each name (its first definer),
/// and each name's code, if every definition of it in the library is a
/// unit with that code (whatever its environment); `None` if any differs,
/// or isn't a unit's.
///
/// Under select-any (`keys`), also each name's [`units::Unit::name_key`],
/// if every definition of it is a unit with that key; `None` if any
/// differs, or isn't a unit's.
type Definers<'p> = (
    NameMap<'p, usize>,
    NameMap<'p, Option<u128>>,
    NameMap<'p, Option<u128>>,
);

/// A map by name, split into shards by the names' hashes so that threads
/// can build it at once, each its own shards.
pub(crate) struct NameMap<'p, V> {
    shards: Vec<HashMap<&'p [u8], V>>,
    state: turbonop_hash::State,
}

impl<'p, V> NameMap<'p, V> {
    /// The shard of a name, of `shards`: from its hash's middle bits (the
    /// shards' maps use the low ones for buckets and the top ones for
    /// tags).
    #[allow(clippy::cast_possible_truncation)] // below `shards`, a thread count
    fn shard_of(state: &turbonop_hash::State, shards: usize, name: &[u8]) -> u16 {
        use std::hash::BuildHasher;
        if shards < 2 {
            return 0;
        }
        let middle = (state.hash_one(name) >> 24) & 0xFFFF_FFFF;
        ((middle * shards as u64) >> 32) as u16
    }

    fn get(&self, name: &[u8]) -> Option<&V> {
        self.shards[usize::from(Self::shard_of(&self.state, self.shards.len(), name))].get(name)
    }
}

/// Each member's names' shards (see [`NameMap`]): its definitions', its
/// units' external names' (in order, unit by unit), and its other
/// definitions'.
struct Shards {
    definitions: Vec<u16>,
    externals: Vec<u16>,
    others: Vec<u16>,
}

fn definers<'p>(
    parsed: &'p [Parsed<'_>],
    defs: &'p [Vec<Cow<'_, [u8]>>],
    keys: bool,
) -> Definers<'p> {
    // (At most 2^16 shards: a thread count.)
    let shards = turbonop_par::threads().clamp(1, 1 << 12);
    let state = turbonop_hash::State::default();
    let of = |n: &[u8]| NameMap::<()>::shard_of(&state, shards, n);
    let ids: Vec<Shards> = turbonop_par::map_costed(
        parsed.len(),
        |m| defs[m].len() as u64 + parsed[m].facts.units.len() as u64,
        |m| Shards {
            definitions: defs[m].iter().map(|n| of(n)).collect(),
            externals: parsed[m]
                .facts
                .units
                .iter()
                .flat_map(|u| u.externals.iter().map(|n| of(n)))
                .collect(),
            others: parsed[m]
                .facts
                .other_definitions
                .iter()
                .map(|n| of(n))
                .collect(),
        },
    );
    // Each shard's maps, built by one thread from the members in order (so
    // a name's first definer is its first): the results are those of one
    // pass over every name.
    let parts = turbonop_par::map_range(shards, 1, |shard| {
        let shard = u16::try_from(shard).unwrap_or(u16::MAX);
        let mut first_definer: HashMap<&[u8], usize> = HashMap::default();
        let mut one_code: HashMap<&[u8], Option<u128>> = HashMap::default();
        let mut one_key: HashMap<&[u8], Option<u128>> = HashMap::default();
        for (m, d) in defs.iter().enumerate() {
            for (name, _) in d.iter().zip(&ids[m].definitions).filter(|x| *x.1 == shard) {
                first_definer.entry(name.as_ref()).or_insert(m);
            }
        }
        for ((p, d), ids) in parsed.iter().zip(defs).zip(&ids) {
            if p.passed_through.is_some() {
                for (name, _) in d.iter().zip(&ids.definitions).filter(|x| *x.1 == shard) {
                    one_code.insert(name.as_ref(), None);
                    if keys {
                        one_key.insert(name.as_ref(), None);
                    }
                }
                continue;
            }
            let mut at = ids.externals.iter();
            for unit in &p.facts.units {
                for n in &unit.externals {
                    if at.next() != Some(&shard) {
                        continue;
                    }
                    let e = one_code.entry(n.as_ref()).or_insert(Some(unit.code));
                    if *e != Some(unit.code) {
                        *e = None;
                    }
                    if keys {
                        let e = one_key.entry(n.as_ref()).or_insert(Some(unit.name_key));
                        if *e != Some(unit.name_key) {
                            *e = None;
                        }
                    }
                }
            }
            for (n, _) in p
                .facts
                .other_definitions
                .iter()
                .zip(&ids.others)
                .filter(|x| *x.1 == shard)
            {
                one_code.insert(n.as_ref(), None);
                if keys {
                    one_key.insert(n.as_ref(), None);
                }
            }
        }
        (first_definer, one_code, one_key)
    });
    let mut maps = (Vec::new(), Vec::new(), Vec::new());
    for (a, b, c) in parts {
        maps.0.push(a);
        maps.1.push(b);
        maps.2.push(c);
    }
    (
        NameMap {
            shards: maps.0,
            state,
        },
        NameMap {
            shards: maps.1,
            state,
        },
        NameMap {
            shards: maps.2,
            state,
        },
    )
}

/// A synthesized member's contents: the surviving copies.
struct Synth {
    environment: u128,
    /// The members that gave copies, in order.
    givers: Vec<usize>,
    /// (member, unit), in member and unit order.
    units: Vec<(usize, usize)>,
    /// The locals its units reach, copied (`--locals=copy`).
    copies: Vec<LocalCopy>,
}

/// A local a synthesized member holds a copy of: a member's local unit or
/// piece.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LocalCopy {
    member: usize,
    node: locals::Node,
}

/// Rewrites `inputs` (a library's members, in archive order). The output is
/// the synthesized members, then the members in the same order, rewritten
/// where they gave up copies.
pub fn rewrite<'a>(inputs: &[Input<'a>], options: Options<'a>) -> Output<'a> {
    let mut clock = std::time::Instant::now();
    let mut times = [std::time::Duration::ZERO; 5];
    let mut lap = |k: usize| {
        let now = std::time::Instant::now();
        times[k] = now - clock;
        clock = now;
    };
    let needs = Needs::of(&options);
    let mode = needs.mode;
    // Largest first, a member a thread: one member can be a hundred
    // times another, and the largest, met last, held the others idle.
    let mut parsed: Vec<Parsed<'a>> = turbonop_par::map_costed(
        inputs.len(),
        |m| inputs[m].data.len() as u64,
        |m| parse(&inputs[m], needs),
    );
    // PCH objects outside the library (--pch), after its members: those
    // users take (see `external`).
    let library = inputs.len();
    let mut outside =
        (!options.pch_files.is_empty()).then(|| external::read(options.pch_files, &parsed));
    let found: Vec<Option<usize>>;
    if let Some(read) = &mut outside {
        parsed.append(&mut read.parsed);
        let first = debug::find_pchs(&parsed, library, &read.ambiguous);
        // Only those some user takes stay.
        let taken: Vec<bool> = (library..parsed.len())
            .map(|e| first.contains(&Some(e)))
            .collect();
        if taken.iter().any(|t| !t) {
            let mut k = 0;
            parsed.retain(|_| {
                k += 1;
                k <= library || taken[k - 1 - library]
            });
            let mut k = 0;
            read.entries.retain(|e| {
                k += 1;
                if !taken[k - 1] {
                    read.report.pchs.push(e.clone());
                }
                taken[k - 1]
            });
        }
        found = debug::find_pchs(&parsed, library, &read.ambiguous);
    } else {
        found = debug::find_pchs(&parsed, library, &turbonop_hash::Set::default());
    }
    let defs: Vec<Vec<Cow<'a, [u8]>>> = parsed
        .iter_mut()
        .map(|p| std::mem::take(&mut p.definitions))
        .collect();
    let clustering = match options.precomp {
        Precomp::Clustered { max, weight, .. } => Some(precomp::Clustering {
            tries: Precomp::tries(max),
            weight,
            definitions: &defs,
        }),
        _ => None,
    };
    // PCH users' PCH objects (their units' types are there): the
    // library's, and those outside it worth using.
    let absorbing = !matches!(options.precomp, Precomp::None);
    let mut external_report = external::ExternalReport::default();
    let take: Vec<bool> = match &mut outside {
        Some(read) if parsed.len() > library => external::choose(
            &mut parsed,
            library,
            &found,
            &options,
            clustering.as_ref(),
            &mut read.entries,
        ),
        _ => Vec::new(),
    };
    if let Some(read) = outside {
        external_report = read.report;
        external_report.pchs.extend(read.entries);
        external_report.pchs.sort_by(|a, b| {
            (a.signature, &a.file, &a.member).cmp(&(b.signature, &b.file, &b.member))
        });
    }
    debug::resolve(&mut parsed, absorbing, library, &found, &|e| {
        take.get(e - library).copied().unwrap_or(false)
    });
    if mode.copy_locals {
        // A unit that reaches a local unit whose debug information can't be
        // carried doesn't fold.
        for p in &mut parsed {
            locals::settle(&mut p.facts);
        }
    }
    let mut report = Report {
        members: inputs.len() as u64,
        bytes_in: inputs.iter().map(|i| i.data.len() as u64).sum(),
        external: external_report,
        ..Default::default()
    };
    for p in &parsed[..library] {
        if let Some(why) = p.passed_through {
            *report.passed_through.entry(why).or_default() += 1;
        }
        report.units += p.facts.units.len() as u64;
    }
    if needs.unknown_sections {
        report.unknown_sections = unknown_sections(&parsed);
    }

    lap(0);
    // The shared types, while the definers are found (on one thread).
    let types_clock = std::time::Instant::now();
    let (plan, (first_definer, one_code, one_key)) = turbonop_par::join(
        || match options.precomp {
            Precomp::Library { min } => Some((
                precomp::plan(&parsed, min.max(1), None),
                types_clock.elapsed(),
            )),
            Precomp::Clustered { min, .. } => Some((
                precomp::plan(&parsed, min.max(2), clustering.as_ref()),
                types_clock.elapsed(),
            )),
            Precomp::None => None,
        },
        || definers(&parsed, &defs, matches!(options.fold, Fold::SelectAny(_))),
    );
    let plan = plan.map(|(plan, time)| {
        let t = &mut report.types;
        // (Two groups with the same shared records have one member.)
        let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
        for p in plan.pchs.iter().filter(|p| seen.insert(&p.name)) {
            t.pchs += 1;
            t.shared_records += u64::from(p.count);
            t.shared_bytes += p.records.len() as u64;
        }
        t.candidates = plan
            .members
            .iter()
            .filter(|m| m.role == precomp::Role::Sharer)
            .count() as u64
            + plan.unreadable;
        t.unreadable = plan.unreadable;
        t.first_unreadable = plan.first_unreadable.clone();
        t.absorbed = parsed.iter().filter(|p| p.debug.absorbed).count() as u64;
        t.time = time;
        t.clusters = plan.clusters.clone();
        plan
    });

    lap(1);
    // Groups of copies, in order of first appearance: by identity, or, under
    // select-any, by environment, selection, and names (for units that have
    // external names).
    let select_any = matches!(options.fold, Fold::SelectAny(_));
    let mut groups: HashMap<u128, usize> = HashMap::default();
    let mut copies: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut named: Vec<bool> = Vec::new();
    for (m, p) in parsed
        .iter()
        .enumerate()
        .filter(|_| options.fold != Fold::None)
    {
        for (u, unit) in p.facts.units.iter().enumerate() {
            let by_name = select_any && unit.name_key != 0;
            let key = if by_name {
                let mut h = H128::new();
                h.u64(0x5345_4C45_4354);
                h.u128(p.facts.environment);
                h.u128(unit.name_key);
                h.finish()
            } else {
                unit.identity
            };
            let g = *groups.entry(key).or_insert_with(|| {
                copies.push(Vec::new());
                named.push(by_name);
                copies.len() - 1
            });
            copies[g].push((m, u));
        }
    }

    let mut d = Decider {
        parsed: &parsed,
        options,
        first_definer: &first_definer,
        one_code: &one_code,
        one_key: &one_key,
        report: &mut report,
        removals: vec![Vec::new(); parsed.len()],
        same: vec![Vec::new(); parsed.len()],
        synth_of: HashMap::default(),
        synths: Vec::new(),
        pending: Vec::new(),
    };
    for (c, &by_name) in copies.iter().zip(&named) {
        d.group(c, by_name);
    }
    let Decider {
        mut removals,
        mut same,
        mut synths,
        pending,
        ..
    } = d;
    // What deciding needed, let go before the members are made.
    drop((first_definer, one_code, one_key, groups, copies, named));
    drop(clustering);
    drop(defs);
    // --max-members: the members chosen, the groups in them (some
    // partially), and the groups none fits, unfolded.
    let mut pending = pending;
    if let Some(max) = options.max_members
        && options.fold != Fold::None
    {
        let min = i64::try_from(options.min_saving).unwrap_or(i64::MAX);
        let (s, p, unfolded, stats) =
            budget::choose(&parsed, synths, pending, max, inputs.len(), min);
        synths = s;
        pending = p;
        let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
        for g in &unfolded {
            let n = g.removed.len() as u64;
            *report.not_folded.entry(Unfoldable::Budget).or_default() += n;
            *report
                .not_folded_bytes
                .entry(Unfoldable::Budget)
                .or_default() += unit(g.survivor).size * n.saturating_sub(1);
        }
        if stats.kept_copies > 0 {
            *report.not_folded.entry(Unfoldable::Budget).or_default() += stats.kept_copies;
        }
        report.budget = Some(stats);
    }
    for s in &mut synths {
        s.units.sort_unstable();
    }

    // --min-saving's accounting (see `cost`): the members whose net saving
    // can't reach the minimum aren't made; the others are made, measured,
    // and kept if they reach it.
    let min = i64::try_from(options.min_saving).unwrap_or(i64::MAX);
    let accounting = options.min_saving > 0;
    let mut of_synth: Vec<Vec<usize>> = vec![Vec::new(); synths.len()];
    for (i, p) in pending.iter().enumerate() {
        of_synth[p.synth].push(i);
    }
    let bounds: Vec<cost::Bounds> = if accounting {
        turbonop_par::map_range(synths.len(), 64, |n| {
            cost::bounds(
                &synths[n],
                of_synth[n].iter().map(|&i| &pending[i]),
                &parsed,
            )
        })
    } else {
        Vec::new()
    };
    // (Under --locals=copy and merge, a member's absorbed locals save more
    // than the upper bound counts: every member is made and measured.)
    let bounded = options.locals == Locals::Keep;
    let mut list: Vec<usize> = (0..synths.len())
        .filter(|&n| !accounting || !bounded || bounds[n].most() >= min)
        .collect();
    report.small_members = (synths.len() - list.len()) as u64;
    if options.locals != Locals::Keep {
        for &n in &list {
            synths[n].copies = local_copies(&synths[n], &parsed, options.locals);
        }
    }

    lap(2);
    // Names and anchors, of the members in `list`.
    //
    // `turbonop-lib<n>-<the end of its anchor's hash>.obj`: a name no other
    // library's synthesized members have, so that a library made of folded
    // libraries (or lib.exe's combination of them) has no two members of
    // one name, which is one too many (lib.exe replaces one with the other
    // when it archives the library again with an object of that name).
    // Should an input member have the name anyway, the next `n` is taken.
    let taken: std::collections::HashSet<Vec<u8>> =
        inputs.iter().map(|i| i.name.to_ascii_lowercase()).collect();
    let naming = |list: &[usize]| -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let anchors: Vec<Vec<u8>> = list
            .iter()
            .enumerate()
            .map(|(n, &k)| anchor_name(n, &synths[k], inputs, &parsed))
            .collect();
        let mut k = 0usize;
        let names = anchors
            .iter()
            .map(|anchor| {
                let tag = &anchor[anchor.len().saturating_sub(12)..];
                loop {
                    let mut name = format!("turbonop-lib{k}-").into_bytes();
                    name.extend_from_slice(tag);
                    name.extend_from_slice(b".obj");
                    k += 1;
                    if !taken.contains(&name) {
                        break name;
                    }
                }
            })
            .collect();
        (anchors, names)
    };
    let synthesized = |s: &Synth, anchor: &[u8], name: &[u8], objects: Objects<'_, 'a>| {
        let skeleton = synthesize(s, objects, &parsed, plan.as_ref(), anchor, name);
        OutputMember {
            name: Cow::Owned(name.to_vec()),
            data: Cow::Owned(skeleton.bytes),
            holes: skeleton.holes,
            symbol_table: Some(skeleton.symbol_table),
            synthesized: true,
            index_only: (options.pull == Pull::Preserve).then(|| vec![anchor.to_vec()]),
        }
    };
    let (mut anchors, mut names) = naming(&list);
    // Under the accounting, the members are made first, and measured; one
    // kept keeps its bytes unless a member before it wasn't kept (its name
    // and anchor count the members before it), and is made again then.
    let mut made: Vec<Option<OutputMember<'a>>> = (0..list.len()).map(|_| None).collect();
    if accounting && !list.is_empty() {
        let members: Vec<&Synth> = list.iter().map(|&n| &synths[n]).collect();
        let nothing = vec![false; parsed.len()];
        let (_, measured) = one_at_a_time_members(
            inputs,
            &parsed,
            &nothing,
            &members,
            &vec![true; members.len()],
            &|_, _| unreachable!("no member is rewritten while members are measured"),
            &|n, objects| synthesized(members[n], &anchors[n], &names[n], objects),
        );
        let long_names = inputs
            .iter()
            .any(|i| i.name.len() > turbonop_archive::coff::MAX_SHORT_NAME);
        let net: Vec<i64> = list
            .iter()
            .zip(&measured)
            .map(|(&n, o)| {
                let o = o.as_ref().expect("every member measured");
                bounds[n].net(o.len() as u64, o.name.len() as u64, long_names)
            })
            .collect();
        let kept: Vec<usize> = (0..list.len()).filter(|&i| net[i] >= min).collect();
        report.small_members_measured = (list.len() - kept.len()) as u64;
        report.small_members += report.small_members_measured;
        report.net_saving = kept.iter().map(|&i| net[i]).sum();
        let mut measured = measured;
        if kept.len() == list.len() {
            made = measured;
        } else {
            let before = (anchors, names);
            list = kept.iter().map(|&i| list[i]).collect();
            (anchors, names) = naming(&list);
            made = kept
                .iter()
                .enumerate()
                .map(|(j, &i)| {
                    if before.0[i] == anchors[j] && before.1[i] == names[j] {
                        measured[i].take()
                    } else {
                        None
                    }
                })
                .collect();
            report.remade = made.iter().filter(|m| m.is_none()).count() as u64;
        }
    }

    // The groups of the members made, applied; the others' copies stay.
    let mut place: Vec<Option<usize>> = vec![None; synths.len()];
    for (i, &n) in list.iter().enumerate() {
        place[n] = Some(i);
    }
    apply(
        &parsed,
        &mut report,
        pending,
        &place,
        &mut removals,
        &mut same,
    );
    let synths: Vec<Synth> = {
        let mut all: Vec<Option<Synth>> = synths.into_iter().map(Some).collect();
        list.iter()
            .map(|&n| all[n].take().expect("each member once"))
            .collect()
    };

    // Under --locals=copy, a member's local units that only moved units
    // refer to go too (their copies are in the synthesized members).
    if options.locals != Locals::Keep {
        let absorbed: Vec<Vec<usize>> =
            turbonop_par::map_range(library, 16, |m| absorb(&parsed[m].facts, &same[m]));
        for (m, list) in absorbed.into_iter().enumerate() {
            report.locals.absorbed += list.len() as u64;
            for v in list {
                report.locals.absorbed_bytes += parsed[m].facts.units[v].size;
                removals[m].push(v);
            }
        }
        for s in &synths {
            for c in &s.copies {
                let facts = &parsed[c.member].facts;
                match c.node {
                    locals::Node::Unit(v) => {
                        report.locals.units_copied += 1;
                        report.locals.bytes_copied += facts.units[v as usize].size;
                    }
                    locals::Node::Piece(p) => {
                        let piece = &facts.pieces[p as usize];
                        report.locals.pieces_copied += 1;
                        report.locals.bytes_copied += u64::from(piece.end - piece.start)
                            + crate::coff::RELOCATION_SIZE * piece.relocations.len() as u64;
                    }
                }
            }
        }
    }

    let mut anchors_of: Vec<Vec<usize>> = vec![Vec::new(); parsed.len()];
    for (n, s) in synths.iter().enumerate() {
        for &m in &s.givers {
            anchors_of[m].push(n);
        }
    }

    // A member that gives up copies or shares types, rewritten from its
    // object (read again).
    let rewrite_member = |m: usize, mut object: Object<'a>| -> Rewritten<'a> {
        let input = &inputs[m];
        // Its shared types, if any (not of the sections it gives up).
        let edit = plan.as_ref().and_then(|plan| {
            let mut removed = vec![false; object.sections.len()];
            for &u in &removals[m] {
                for s in &parsed[m].facts.units[u].sections {
                    removed[s.index()] = true;
                }
            }
            plan.edit(&parsed, m, &object, &removed)
        });
        let sizes = edit.as_ref().map(|e| (e.before, e.after));
        if removals[m].is_empty() && edit.is_none() {
            // A member of a library folded before keeps nothing of the old
            // form of the aliases' default (see `LEGACY_ALIAS_DEFAULT`).
            if !renew_alias_default(&mut object) {
                return (m, passed_through(input), None);
            }
            let skeleton = object
                .write_skeleton(HOLE)
                .expect("a member renamed in place fits its format");
            return (
                m,
                OutputMember {
                    name: Cow::Borrowed(input.name),
                    data: Cow::Owned(skeleton.bytes),
                    holes: skeleton.holes,
                    symbol_table: Some(skeleton.symbol_table),
                    synthesized: false,
                    index_only: None,
                },
                None,
            );
        }
        let refers: Vec<&[u8]> = anchors_of[m]
            .iter()
            .map(|&n| anchors[n].as_slice())
            .collect();
        let skeleton = strip(object, &parsed[m], &removals[m], &refers, edit.as_ref());
        (
            m,
            OutputMember {
                name: Cow::Borrowed(input.name),
                data: Cow::Owned(skeleton.bytes),
                holes: skeleton.holes,
                symbol_table: Some(skeleton.symbol_table),
                synthesized: false,
                index_only: None,
            },
            sizes,
        )
    };
    let rewrites: Vec<bool> = turbonop_par::map_range(library, 64, |m| {
        !removals[m].is_empty()
            || plan.as_ref().is_some_and(|p| p.may_edit(m))
            || (parsed[m].is_object
                && parsed[m].passed_through.is_none()
                && may_have_legacy_alias_default(inputs[m].data))
    });
    let members_made: Vec<&Synth> = synths.iter().collect();
    let to_make: Vec<bool> = made.iter().map(Option::is_none).collect();
    let (members, again) = one_at_a_time_members(
        inputs,
        &parsed,
        &rewrites,
        &members_made,
        &to_make,
        &rewrite_member,
        &|n, objects| synthesized(members_made[n], &anchors[n], &names[n], objects),
    );
    let made: Vec<OutputMember<'a>> = made
        .into_iter()
        .zip(again)
        .map(|(a, b)| a.or(b).expect("every synthesized member made"))
        .collect();
    let mut rewritten = 0;
    for (m, _, sizes) in &members {
        if let Some((before, after)) = sizes {
            report.types.sharing += 1;
            report.types.types_before += before;
            report.types.types_after += after;
        }
        rewritten += u64::from(!removals[*m].is_empty() || sizes.is_some());
    }
    report.types.nothing_shared =
        report.types.candidates - report.types.unreadable - report.types.sharing;
    let members: Vec<OutputMember<'a>> = members.into_iter().map(|(_, o, _)| o).collect();
    lap(3);
    // The precompiled-types members, after them.
    let pchs: Vec<OutputMember<'a>> = plan
        .as_ref()
        .map(|plan| {
            let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
            plan.pchs
                .iter()
                // Two groups whose shared records are the same have the same
                // member (name, signature, and symbol): written once.
                .filter(|pch| seen.insert(pch.name.as_slice()))
                .map(|pch| (pch, precomp::Plan::member(pch).bytes))
                // One the library already has (compacted again): it stays
                // where it is.
                .filter(|(pch, data)| {
                    !inputs
                        .iter()
                        .any(|i| i.name == pch.name.as_slice() && i.data == data.as_slice())
                })
                .map(|(pch, data)| OutputMember {
                    name: Cow::Owned(pch.name.clone()),
                    data: Cow::Owned(data),
                    holes: Vec::new(),
                    symbol_table: None,
                    synthesized: true,
                    index_only: Some(vec![pch.symbol.clone()]),
                })
                .collect()
        })
        .unwrap_or_default();
    if options.odr {
        report.odr = odr(inputs, &parsed);
    }
    lap(4);
    report.times = times;
    report.rewritten = rewritten;
    report.synthesized = (made.len() + pchs.len()) as u64;
    // Under Preserve, synthesized members (and precompiled-types members)
    // last: they are indexed for their anchors (and PCH symbols) alone, so
    // nothing needs them first, and the original members keep their places
    // at the front of the archive. (It didn't change the order in which
    // link.exe loads the original members, measured; see TODO.md.) Under
    // Relaxed, first, so that the index names them for what they define.
    let out = if options.pull == Pull::Preserve {
        let mut out = members;
        out.extend(made);
        out.extend(pchs);
        out
    } else {
        let mut out = made;
        out.extend(pchs);
        out.extend(members);
        out
    };
    report.bytes_out = out.iter().map(|m| m.len() as u64).sum();
    Output {
        members: out,
        report,
    }
}

/// A member as rewritten: its position, the member, and its `.debug$T`'s
/// bytes before and after sharing types (if it shares).
type Rewritten<'a> = (usize, OutputMember<'a>, Option<(u64, u64)>);

/// The output of [`rewrite`].
#[derive(Clone, Debug)]
pub struct Output<'a> {
    pub members: Vec<OutputMember<'a>>,
    pub report: Report,
}

/// (Tests) [`rewrite`], with each member's bytes gathered, holes and all,
/// so that tests read the members as files.
#[cfg(test)]
pub(crate) fn gathered<'a>(inputs: &[Input<'a>], options: Options<'a>) -> Output<'a> {
    let mut out = rewrite(inputs, options);
    for m in &mut out.members {
        if !m.holes.is_empty() {
            m.data = Cow::Owned(m.file().into_owned());
            m.holes.clear();
            m.symbol_table = None;
        }
    }
    out
}

/// A synthesized member's anchor: a name no other library's anchor has,
/// from the members that refer to it and what it holds.
fn anchor_name(n: usize, s: &Synth, inputs: &[Input<'_>], parsed: &[Parsed<'_>]) -> Vec<u8> {
    let mut h = H128::new();
    h.u64(n as u64);
    h.u128(s.environment);
    for &m in &s.givers {
        h.u64(inputs[m].name.len() as u64);
        h.bytes(inputs[m].name);
    }
    for &(m, u) in &s.units {
        h.u128(parsed[m].facts.units[u].identity);
    }
    format!("__turbonop$anchor${:032x}", h.finish()).into_bytes()
}

/// The default of the alias weak externals that keep each moved copy's names
/// defined in the member that gave it up.
///
/// As an alias, the name counts as defined: the archive index still names
/// the members it named (`lib.exe` indexes aliases), and a member that gave
/// up a copy never sends the linker to the library for it. Were the name
/// undefined there, a link could resolve it through the index, loading the
/// first definer, before the member's anchor brought the copy, and so load
/// members the original library's link didn't (measured with link.exe).
///
/// The default itself never matters: each such member refers to the anchor
/// of the synthesized member holding the copy, whose strong definition
/// overrides the alias. But it must be the same everywhere, since link.exe
/// refuses two weak externals for one name with different defaults
/// (LNK1227), and both linkers require it resolved. It is `__ImageBase`
/// (`___ImageBase` for x86, whose C names are decorated), which both
/// linkers define themselves in every image, so that no member defines it:
/// `lib.exe` warns LNK4006 for a name two members define (an error under
/// `/WX`), which the absolute definition each synthesized member had
/// ([`LEGACY_ALIAS_DEFAULT`]) made it do whenever it combined folded
/// libraries. No relocation names the default, so nothing refers to the
/// image base that didn't.
pub fn alias_default(machine: Machine) -> &'static [u8] {
    if machine == Machine::I386 {
        b"___ImageBase"
    } else {
        b"__ImageBase"
    }
}

/// The aliases' default as turbonop-lib wrote it before [`alias_default`]: a
/// name every synthesized member defined, as the absolute 0. A library
/// folded then and folded again comes out in the new form: each record of
/// the name, an alias's default or a definition, becomes an undefined
/// reference to [`alias_default`] ([`renew_alias_default`]), so that one
/// library never has aliases of one name with two defaults (LNK1227).
pub const LEGACY_ALIAS_DEFAULT: &[u8] = b"__turbonop$alias";

/// Turns each external record of [`LEGACY_ALIAS_DEFAULT`] in `object` (an
/// alias's default, or a synthesized member's absolute definition) into an
/// undefined [`alias_default`], in place, so that no symbol table index
/// moves; and forgets the layout read, so that the string table written
/// holds the names used, not the old one too. Whether there was one.
fn renew_alias_default(object: &mut Object<'_>) -> bool {
    let new = alias_default(object.machine);
    let mut changed = false;
    for s in &mut object.symbols {
        if s.is_external() && s.name.as_bytes() == LEGACY_ALIAS_DEFAULT {
            s.name = Name::new(new.to_vec());
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.kind = 0;
            s.aux = Aux::None;
            changed = true;
        }
    }
    if changed {
        object.forget_layout();
    }
    changed
}

/// Whether a member may hold [`LEGACY_ALIAS_DEFAULT`] (a quick look at its
/// bytes, for the name, which only turbonop-lib writes).
fn may_have_legacy_alias_default(data: &[u8]) -> bool {
    memchr::memmem::find(data, LEGACY_ALIAS_DEFAULT).is_some()
}

/// The rewritten members (in member order, each as [`Rewritten`]) and the
/// synthesized members `make` says to make (in their order; `None` for
/// the others), made one member's object at a
/// time (see [`Objects`]): each member's work is the synthesized members
/// whose units are its own (in chunks, so that a member holding many isn't
/// one thread's work) and its rewriting (if `rewrites` says so), and its
/// object is read again for them and let go when the last is done. Its
/// rewriting comes last, and edits the object in place when no other work
/// holds it (it is copied otherwise). A synthesized member whose units come
/// from several members gets those members' objects read on its own.
fn one_at_a_time_members<'a>(
    inputs: &[Input<'a>],
    parsed: &[Parsed<'a>],
    rewrites: &[bool],
    synths: &[&Synth],
    make: &[bool],
    rewrite: &(dyn Fn(usize, Object<'a>) -> Rewritten<'a> + Sync),
    synthesized: &(dyn Fn(usize, Objects<'_, 'a>) -> OutputMember<'a> + Sync),
) -> (Vec<Rewritten<'a>>, Vec<Option<OutputMember<'a>>>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    /// The units' bytes a chunk of synthesized members holds, at least.
    const CHUNK: u64 = 4 << 20;
    let read = |m: usize| match File::parse(inputs[m].data) {
        Ok(File::Object(o)) => o,
        _ => unreachable!("a member read as an object before"),
    };
    // The work: (member, Some(synthesized members)) or (member, None) for
    // its rewriting, with its cost.
    let mut home: Vec<Vec<usize>> = vec![Vec::new(); parsed.len()];
    let mut several: Vec<usize> = Vec::new();
    for (n, s) in synths.iter().enumerate().filter(|&(n, _)| make[n]) {
        let m0 = s.units[0].0;
        if s.units.iter().all(|&(m, _)| m == m0) {
            home[m0].push(n);
        } else {
            several.push(n);
        }
    }
    let mut work: Vec<(usize, Option<Vec<usize>>, u64)> = Vec::new();
    // (The members: not the PCH objects outside the library after them.)
    for m in 0..inputs.len() {
        let mut chunk = Vec::new();
        let mut bytes = 0;
        for &n in &home[m] {
            chunk.push(n);
            bytes += synths[n]
                .units
                .iter()
                .map(|&(m, u)| parsed[m].facts.units[u].size)
                .sum::<u64>();
            if bytes >= CHUNK {
                work.push((m, Some(std::mem::take(&mut chunk)), bytes));
                bytes = 0;
            }
        }
        if !chunk.is_empty() {
            work.push((m, Some(chunk), bytes));
        }
        if rewrites[m] {
            work.push((m, None, inputs[m].data.len() as u64));
        }
    }
    // Each member's object while its work is being done, and how much of
    // its work is left.
    let objects: Vec<Mutex<Option<Arc<Object<'a>>>>> =
        (0..parsed.len()).map(|_| Mutex::new(None)).collect();
    let left: Vec<AtomicUsize> = (0..parsed.len()).map(|_| AtomicUsize::new(0)).collect();
    let mut jobs = vec![0usize; parsed.len()];
    for (m, _, _) in &work {
        left[*m].fetch_add(1, Ordering::Relaxed);
        jobs[*m] += 1;
    }
    let lock = |m: usize| {
        objects[m]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    };
    // The member's object, shared with its other work, and whether this
    // was its last work to start (which lets the shared object go).
    let shared = |m: usize| {
        let object = lock(m).get_or_insert_with(|| Arc::new(read(m))).clone();
        let last = left[m].fetch_sub(1, Ordering::AcqRel) == 1;
        if last {
            lock(m).take();
        }
        object
    };
    // A member's work all at once, the dearest members' first (and within
    // a member, in order: its rewriting last): its object is read once,
    // and held no longer than it takes.
    let mut member_cost = vec![0u64; parsed.len()];
    for (m, _, c) in &work {
        member_cost[*m] += c;
    }
    enum Done<'a> {
        Member(Rewritten<'a>),
        Made(Vec<OutputMember<'a>>),
    }
    let done = turbonop_par::map_costed(
        work.len(),
        |i| member_cost[work[i].0],
        |i| {
            let (m, ref job, _) = work[i];
            match job {
                // Its only work: an object of its own, edited in place.
                None if jobs[m] == 1 => Done::Member(rewrite(m, read(m))),
                None => {
                    let object = shared(m);
                    let object = Arc::try_unwrap(object).unwrap_or_else(|o| (*o).clone());
                    Done::Member(rewrite(m, object))
                }
                Some(chunk) => {
                    let object = shared(m);
                    let current = [(m, &*object)];
                    let objects = Objects {
                        parsed,
                        current: &current,
                    };
                    Done::Made(chunk.iter().map(|&n| synthesized(n, objects)).collect())
                }
            }
        },
    );
    let mut members: Vec<Option<Rewritten<'a>>> = (0..inputs.len()).map(|_| None).collect();
    let mut made: Vec<Option<OutputMember<'a>>> = (0..synths.len()).map(|_| None).collect();
    for ((m, job, _), out) in work.iter().zip(done) {
        match (job, out) {
            (Some(chunk), Done::Made(out)) => {
                for (&n, o) in chunk.iter().zip(out) {
                    made[n] = Some(o);
                }
            }
            (None, Done::Member(r)) => members[*m] = Some(r),
            _ => unreachable!("each job's own result"),
        }
    }
    // Those whose units are several members' (folding identical copies,
    // none: every group's survivor is its first copy, of the set's first
    // giver; `select-any`'s largest pick and copied locals can), each with
    // its members' objects.
    let rest = turbonop_par::map_balanced(&several, 1, |&n| {
        let mut held: Vec<(usize, Object<'a>)> = Vec::new();
        for &(m, _) in &synths[n].units {
            if !held.iter().any(|h| h.0 == m) {
                held.push((m, read(m)));
            }
        }
        let current: Vec<(usize, &Object<'a>)> = held.iter().map(|(m, o)| (*m, o)).collect();
        synthesized(
            n,
            Objects {
                parsed,
                current: &current,
            },
        )
    });
    for (&n, o) in several.iter().zip(rest) {
        made[n] = Some(o);
    }
    let members = members
        .into_iter()
        .enumerate()
        .map(|(m, o)| o.unwrap_or_else(|| (m, passed_through(&inputs[m]), None)))
        .collect();
    (members, made)
}

/// A member as it is.
fn passed_through<'a>(input: &Input<'a>) -> OutputMember<'a> {
    OutputMember {
        name: Cow::Borrowed(input.name),
        data: Cow::Borrowed(input.data),
        holes: Vec::new(),
        symbol_table: None,
        synthesized: false,
        index_only: None,
    }
}

#[cfg(test)]
#[path = "rewrite_loose_tests.rs"]
mod loose_tests;
#[cfg(test)]
#[path = "rewrite_sections_tests.rs"]
mod sections_tests;
#[cfg(test)]
#[path = "rewrite_tests.rs"]
mod tests;
