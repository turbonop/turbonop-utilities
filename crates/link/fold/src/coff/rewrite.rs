//! Rewriting a library's members: each group of identical COMDATs is kept
//! once, in a synthesized member, and the members that held copies refer
//! to it.
//!
//! The steps, as `docs/turbolib.md` ("Rewriting a library") describes
//! them:
//!
//! 1. **Read** every member in parallel into the object model, and find its
//!    fold units ([`units`]). Import objects, `/GL` objects, and members
//!    with sections turbolib doesn't know are passed through.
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
pub mod external;
pub mod locals;
pub mod precomp;
pub mod previous;
pub mod tables;
pub mod units;

use turbonop_coff::{ComdatSelection, Machine, StorageClass, weak_search};

use crate::hash::H128;
use std::borrow::Cow;
use std::collections::BTreeMap;
use turbonop_coff_object::{
    Aux, File, Format, Name, Object, Relocation, Renumbering, Section, SectionData,
    SectionDefinition, SectionId, SectionNumber, Skeleton, Symbol, SymbolId, WeakExternal,
};
use turbonop_hash::Map as HashMap;
use units::{Facts, is_debug};

use crate::{Fold, Input, Locals, MovedNames, Options, Pick, Pull};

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
    /// Not an object turbolib can read, passed through.
    Unreadable,
    /// The member has a section of a kind turbolib doesn't know, which the
    /// user didn't declare (`--sections`).
    UnknownSection,
    /// The member has a side table turbolib can't read.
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
    /// Another definition of one of its names in the library doesn't move
    /// into the same synthesized member (`partial-folds=off`: see
    /// [`one_definition_per_name`]).
    NameElsewhere,
    /// Its member is the one the archive index names for one of its names
    /// (the name's first definer), which keeps its copy (`--pull=preserve`:
    /// link.exe's incremental relink refuses a member read again when the
    /// index names an alias for a name another member defines; see
    /// `docs/turbolib.md`, "Incremental linking").
    IndexedHere,
    /// Its selection is neither `any` nor `largest`, which a one-byte copy
    /// of selection `largest` would change (`--moved-names=copies`).
    Selection,
    /// Its group already moves as many copies as `--max-commons` allows.
    MaxCommons,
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
            Unfoldable::SideTables => "a side table turbolib can't read",
            Unfoldable::LineNumbers => "COFF line numbers",
            Unfoldable::Initializer => {
                "an initializer, terminator, or TLS callback (.CRT$X*, or a section declared initializers)"
            }
            Unfoldable::BadRelocation => "a relocation naming no symbol",
            Unfoldable::WeakExternalReference => "refers to a weak external",
            Unfoldable::LocalReference => "refers to a local symbol outside it",
            Unfoldable::InternalLinkage => "internal linkage (a local COMDAT)",
            Unfoldable::ReferencedLocally => "a local symbol of it is referred to from outside",
            Unfoldable::RawAuxiliary => "an auxiliary record turbolib can't read",
            Unfoldable::Single => "only one copy",
            Unfoldable::CopyUnfoldable => "another copy can't be folded",
            Unfoldable::OtherDefinitions => {
                "its symbols are defined elsewhere with other code (--pull=preserve)"
            }
            Unfoldable::DebugInfo => "debug information turbolib can't carry",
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
            Unfoldable::NameElsewhere => {
                "another definition of one of its names stays where it is (partial-folds=off)"
            }
            Unfoldable::IndexedHere => {
                "the index names its member for its names, which keeps it (--pull=preserve)"
            }
            Unfoldable::Selection => {
                "its selection is neither any nor largest (--moved-names=copies)"
            }
            Unfoldable::MaxCommons => "its group moves as many copies as allowed (--max-commons)",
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
    /// Made by turbolib.
    pub synthesized: bool,
    /// The names the archive index lists for this member, if not the ones
    /// it defines: under [`Pull::Preserve`], a synthesized member is listed
    /// for its anchor alone, so that each folded name stays listed for the
    /// member it was listed for (see [`Pull::Preserve`]).
    pub index_only: Option<Vec<Vec<u8>>>,
    /// Names the archive index lists for this member as definitions,
    /// whatever its records say: under [`MovedNames::Commons`], the common
    /// symbols it keeps of the names it gave up, which `lib.exe` would let
    /// a later definition, or a later common, take (so the index stays
    /// the original's).
    pub index_defined: Vec<Vec<u8>>,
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
    /// Incremental archiving's (`previous=`), if asked for.
    pub incremental: Option<previous::Report>,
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

/// A section name turbolib has no rule for, not declared (`--sections`),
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
    /// (whose side effects turbolib didn't read; but import objects, which
    /// have none), each with the names taken from it, in member order:
    /// those whose not loading can change what a program does by itself.
    /// (Not loading the others can too, through what they refer to: only a
    /// link shows that; see `tools/turbolib/loads`.)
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

struct Parsed<'a> {
    /// The object (`None` for a member that isn't one, and, when the
    /// members are made one at a time, once read: see [`Objects`]).
    object: Option<Object<'a>>,
    /// Whether the member is a COFF object.
    is_object: bool,
    /// The object's machine (unknown if it isn't one).
    machine: Machine,
    facts: Facts<'a>,
    passed: Option<Unfoldable>,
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
    /// Passed through for sections turbolib has no rule for and the user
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
    /// For a member passed through for sections turbolib doesn't know, what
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
        passed: Some(why),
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
                    passed: None,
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
                passed: Some(why),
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
/// [`UnknownSections`]), most bytes first. Under `preserve`, each copy's
/// first member (its names' first definer) keeps it ([`Unfoldable::IndexedHere`]).
fn unknown_sections(parsed: &[Parsed<'_>], preserve: bool) -> Vec<UnknownSections> {
    if parsed.iter().all(|p| p.unknown.is_none()) {
        return Vec::new();
    }
    // Each identity's foldable copies: in the members that fold, and in
    // those passed through for their sections; and under `preserve`, its
    // first member, and whether that one was passed through.
    let mut copies: HashMap<u128, (u32, u32)> = HashMap::default();
    let mut first: HashMap<u128, (usize, bool)> = HashMap::default();
    for (m, p) in parsed.iter().enumerate() {
        for u in p.facts.units.iter().filter(|u| u.unfoldable.is_none()) {
            copies.entry(u.identity).or_default().0 += 1;
            if preserve {
                first.entry(u.identity).or_insert((m, false));
            }
        }
        if let Some(x) = &p.unknown {
            for &(identity, _, foldable) in &x.units {
                if foldable {
                    copies.entry(identity).or_default().1 += 1;
                    if preserve {
                        first.entry(identity).or_insert((m, true));
                    }
                }
            }
        }
    }
    let mut first_taken: turbonop_hash::Set<u128> = turbonop_hash::Set::default();
    let mut by_name: BTreeMap<&[u8], UnknownSections> = BTreeMap::new();
    let unknown = parsed
        .iter()
        .enumerate()
        .filter_map(|(m, p)| p.unknown.as_deref().map(|x| (m, x)));
    for (m, x) in unknown {
        let mut bytes = 0;
        for &(identity, size, foldable) in &x.units {
            let (mut folding, unknown) = copies.get(&identity).copied().unwrap_or_default();
            let mut copies_that_move = folding + unknown;
            if preserve && let Some(&(at, passed)) = first.get(&identity) {
                // The first member's copy stays.
                if at == m {
                    continue;
                }
                copies_that_move -= 1;
                folding -= u32::from(!passed);
            }
            if !foldable || copies_that_move < 2 {
                continue;
            }
            // (With no copy that moves in a member that folds, the first
            // that moves is the synthesized member's.)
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
    if parsed.passed == Some(Unfoldable::Import)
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
            if p.passed.is_some() {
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
    /// The debug key ([`debug::key`]) of its units' members: units of
    /// members that name different PCHs go to different members.
    debug: u64,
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
    let Some(incremental) = options.incremental else {
        return rewrite_fresh(inputs, options);
    };
    // Incremental archiving: the previous library's members kept, the
    // changed ones written unfolded; or, failing that, a fresh fold. Each
    // with the state the next one reads (see `previous`).
    let fresh = match previous::reuse(inputs, &incremental, &options) {
        Ok((mut output, report)) => {
            output.report.incremental = Some(report);
            return output;
        }
        Err(why) => why,
    };
    let mut output = rewrite_fresh(inputs, options);
    let state = previous::fresh_state(inputs, &output, incremental.fingerprint, options.salt);
    output.members.push(state);
    output.report.incremental = Some(previous::Report {
        fresh: Some(fresh),
        input_bytes: inputs.iter().map(|i| i.data.len() as u64).sum(),
        ..previous::Report::default()
    });
    output
}

/// [`rewrite`], folding afresh.
fn rewrite_fresh<'a>(inputs: &[Input<'a>], options: Options<'a>) -> Output<'a> {
    let mut clock = std::time::Instant::now();
    let mut times = [std::time::Duration::ZERO; 5];
    let mut lap = |k: usize| {
        let now = std::time::Instant::now();
        times[k] = now - clock;
        clock = now;
    };
    let needs = Needs::of(&options);
    let mode = needs.mode;
    let identity = library_identity(inputs, options.salt);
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
        if let Some(why) = p.passed {
            *report.passed_through.entry(why).or_default() += 1;
        }
        report.units += p.facts.units.len() as u64;
    }
    if needs.unknown_sections {
        report.unknown_sections = unknown_sections(
            &parsed,
            options.pull == Pull::Preserve && options.moved_names == MovedNames::Aliases,
        );
    }

    lap(0);
    // The shared types, while the definers are found (on one thread).
    let types_clock = std::time::Instant::now();
    let (plan, (first_definer, one_code, one_key)) = turbonop_par::join(
        || match options.precomp {
            Precomp::Library { min } => Some((
                precomp::plan(&parsed, identity, min.max(1), None),
                types_clock.elapsed(),
            )),
            Precomp::Clustered { min, .. } => Some((
                precomp::plan(&parsed, identity, min.max(2), clustering.as_ref()),
                types_clock.elapsed(),
            )),
            Precomp::None => None,
        },
        || definers(&parsed, &defs, matches!(options.fold, Fold::SelectAny(_))),
    );
    // (An experiment, to be removed: TURBOLIB_DEBUG_PRECOMP_MIN_LIBRARY_BYTES,
    // no shared types in a library whose types member would hold fewer
    // bytes: link.exe's relinks pay for each precompiled-types module.)
    let plan = plan.filter(|(plan, _)| {
        std::env::var("TURBOLIB_DEBUG_PRECOMP_MIN_LIBRARY_BYTES")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .is_none_or(|min| plan.pchs.iter().map(|p| p.records.len()).sum::<usize>() >= min)
    });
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
        let (s, p, unfolded, stats) = budget::choose(
            &parsed,
            synths,
            pending,
            max,
            inputs.len(),
            min,
            options.partial_folds,
        );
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
    if !options.partial_folds && options.fold != Fold::None {
        let (s, p, dropped) = one_definition_per_name(
            &parsed[..library],
            synths,
            pending,
            options.pull == Pull::Preserve && options.moved_names == MovedNames::Aliases,
        );
        synths = s;
        pending = p;
        let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
        for g in &dropped {
            let n = g.removed.len() as u64;
            *report
                .not_folded
                .entry(Unfoldable::NameElsewhere)
                .or_default() += n;
            *report
                .not_folded_bytes
                .entry(Unfoldable::NameElsewhere)
                .or_default() += unit(g.survivor).size * n.saturating_sub(1);
        }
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
    // Both are made from what an edit of a member's source leaves as it
    // was: the library (its members' names, `identity`) and the set of
    // members the synthesized member is for, never its contents or its
    // place among the others. link.exe's incremental links find a library
    // member again by its name: one renamed between two links (a name made
    // from contents changes with every edit that changes what it holds)
    // fails the link (LNK1236), and members that kept their stamps keep
    // referring to an anchor that is gone (a full link). See the plan's
    // "Incremental linking".
    //
    // `turbolib<n>-<the end of its anchor's hash>.obj`: a name no other
    // library's synthesized members have, so that a library made of folded
    // libraries (or lib.exe's combination of them) has no two members of
    // one name, which is one too many (lib.exe replaces one with the other
    // when it archives the library again with an object of that name).
    // `n` is 0 unless an input member, or a member made before it, has the
    // name: then the next is taken.
    let taken: std::collections::HashSet<Vec<u8>> =
        inputs.iter().map(|i| i.name.to_ascii_lowercase()).collect();
    let naming = |list: &[usize]| -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let mut used: turbonop_hash::Set<Vec<u8>> = turbonop_hash::Set::default();
        let anchors: Vec<Vec<u8>> = list
            .iter()
            .map(|&k| {
                // (Two members for one set, which the budget's rigid and
                // flexible members could give, get the next salt.)
                let mut salt = 0;
                loop {
                    let a = anchor_name(identity, salt, &synths[k], inputs);
                    if used.insert(a.clone()) {
                        break a;
                    }
                    salt += 1;
                }
            })
            .collect();
        let mut names_used: turbonop_hash::Set<Vec<u8>> = turbonop_hash::Set::default();
        let names = anchors
            .iter()
            .map(|anchor| {
                let tag = &anchor[anchor.len().saturating_sub(12)..];
                let mut k = 0usize;
                loop {
                    let mut name = format!("turbolib{k}-").into_bytes();
                    name.extend_from_slice(tag);
                    name.extend_from_slice(b".obj");
                    k += 1;
                    let lower = name.to_ascii_lowercase();
                    if !taken.contains(&lower) && names_used.insert(lower) {
                        break name;
                    }
                }
            })
            .collect();
        (anchors, names)
    };
    // An experiment (to be removed): `TURBOLIB_DEBUG_SYNTH_OWN_TYPES`, the
    // synthesized members keep their own type records (no LF_PRECOMP);
    // `TURBOLIB_DEBUG_GIVERS_OWN_TYPES`, the members giving up copies do.
    let synth_plan = plan
        .as_ref()
        .filter(|_| std::env::var_os("TURBOLIB_DEBUG_SYNTH_OWN_TYPES").is_none());
    let givers_own = std::env::var_os("TURBOLIB_DEBUG_GIVERS_OWN_TYPES").is_some();
    let synthesized = |s: &Synth, anchor: &[u8], name: &[u8], objects: Objects<'_, 'a>| {
        let mut skeleton = synthesize(
            s,
            objects,
            &parsed,
            synth_plan,
            anchor,
            name,
            options.moved_names,
        );
        // Its stamp, from what it holds and not from the shared types'
        // numbering (which an edit of any member can change): the member
        // as it would be without them, whose records are numbered by what
        // its units reach alone. See `giver_stamp`.
        let hash = match plan {
            Some(_) => skeleton_hash(&synthesize(
                s,
                objects,
                &parsed,
                None,
                anchor,
                name,
                options.moved_names,
            )),
            None => skeleton_hash(&skeleton),
        };
        set_stamp(&mut skeleton.bytes, precomp::nonzero_stamp(hash));
        OutputMember {
            name: Cow::Owned(name.to_vec()),
            data: Cow::Owned(skeleton.bytes),
            holes: skeleton.holes,
            symbol_table: Some(skeleton.symbol_table),
            synthesized: true,
            index_only: (options.pull == Pull::Preserve).then(|| vec![anchor.to_vec()]),
            index_defined: Vec::new(),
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
        let long_names = inputs.iter().any(|i| i.name.len() > 15);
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
                            + 10 * piece.relocations.len() as u64;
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
        let edit = plan
            .as_ref()
            .filter(|_| !(givers_own && !removals[m].is_empty()))
            .and_then(|plan| {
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
            object.time_date_stamp = giver_stamp(input, &[], &[], true);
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
                    index_defined: Vec::new(),
                },
                None,
            );
        }
        let refers: Vec<&[u8]> = anchors_of[m]
            .iter()
            .map(|&n| anchors[n].as_slice())
            .collect();
        // A member that only shares types keeps its stamp: its records are
        // renumbered, but they are the same records, so a link that has it
        // already needn't read it again. One that gives up copies has a
        // stamp of its own (see `giver_stamp`).
        // Under Commons, from what it is once rewritten (but for how its
        // types are numbered: as written without the shared types), so that
        // a recompiled member whose rewrite is the same keeps its stamp and
        // isn't read again: after a header edit, its moved copies changed
        // and the rest of it didn't, and the synthesized member read again
        // alone relinks incrementally, where the members read again with it
        // didn't (measured: `tools/turbolib/incremental/commons.py`).
        let by_output = !removals[m].is_empty() && options.moved_names == MovedNames::Commons;
        if !removals[m].is_empty() {
            object.time_date_stamp = if by_output {
                0
            } else {
                giver_stamp(input, &removals[m], &refers, false)
            };
        }
        let plain = (by_output && edit.is_some()).then(|| {
            strip(
                object.clone(),
                &parsed[m],
                &removals[m],
                &refers,
                None,
                options.moved_names,
            )
        });
        let mut skeleton = strip(
            object,
            &parsed[m],
            &removals[m],
            &refers,
            edit.as_ref(),
            options.moved_names,
        );
        if by_output {
            let hash = skeleton_hash(plain.as_ref().unwrap_or(&skeleton));
            set_stamp(&mut skeleton.bytes, precomp::nonzero_stamp(hash));
        }
        (
            m,
            OutputMember {
                name: Cow::Borrowed(input.name),
                data: Cow::Owned(skeleton.bytes),
                holes: skeleton.holes,
                symbol_table: Some(skeleton.symbol_table),
                synthesized: false,
                index_only: None,
                index_defined: if options.moved_names == MovedNames::Commons {
                    removals[m]
                        .iter()
                        .flat_map(|&u| parsed[m].facts.units[u].externals.iter())
                        .map(|n| n.to_vec())
                        .collect()
                } else {
                    Vec::new()
                },
            },
            sizes,
        )
    };
    let rewrites: Vec<bool> = turbonop_par::map_range(library, 64, |m| {
        !removals[m].is_empty()
            || plan.as_ref().is_some_and(|p| p.may_edit(m))
            || (parsed[m].is_object
                && parsed[m].passed.is_none()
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
                    index_defined: Vec::new(),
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
    // Under Preserve, synthesized members last: they are indexed for their
    // anchors alone, so nothing needs them first, and the original members
    // keep their places. (It didn't change the order in which link.exe
    // loads the original members, measured; see TODO.md.) Precompiled-types
    // members first, though, indexed for their PCH symbols alone: an
    // incremental relink reads a changed member's PCH again, at its offset
    // in the new library but within the old library's size, so a types
    // member at the end of a library that grew fails as "corrupt or
    // invalid COFF symbol table" (LNK1235; see `docs/turbolib.md`,
    // "Incremental linking"). Under Relaxed, all first, so that the index
    // names them for what they define.
    let out = if options.pull == Pull::Preserve {
        let mut out = pchs;
        out.extend(members);
        out.extend(made);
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

/// Decides, group by group, which copies fold, and lays out the
/// synthesized members that hold the survivors.
struct Decider<'d, 'p, 'a> {
    parsed: &'p [Parsed<'a>],
    options: Options<'d>,
    first_definer: &'d NameMap<'p, usize>,
    one_code: &'d NameMap<'p, Option<u128>>,
    one_key: &'d NameMap<'p, Option<u128>>,
    report: &'d mut Report,
    /// Each member's units that move, and how.
    removals: Vec<Vec<usize>>,
    /// Each member's units that move whose copy is the survivor's code (so
    /// the synthesized member holds the same locals they reach).
    same: Vec<Vec<usize>>,
    synth_of: HashMap<(u128, u64, Vec<usize>), usize>,
    synths: Vec<Synth>,
    /// The groups decided to fold, in order (see [`apply`]).
    pending: Vec<Pending>,
}

impl<'a> Decider<'_, '_, 'a> {
    fn unit(&self, (m, u): (usize, usize)) -> &units::Unit<'a> {
        &self.parsed[m].facts.units[u]
    }

    /// One group of copies: by identity, or (`by_name`) by name under
    /// select-any.
    fn group(&mut self, c: &[(usize, usize)], by_name: bool) {
        // (Debugging aids, to bisect what folds: see `fold_filter`.)
        if let Some((mask, value)) = fold_filter()
            && self.unit(c[0]).identity & mask != value
        {
            return;
        }
        if let Some(only) = fold_only()
            && !self
                .unit(c[0])
                .externals
                .iter()
                .any(|n| only.contains(n.as_ref()))
        {
            return;
        }
        // The copies that can move; the first of them survives. A copy that
        // can't stays where it is. Under Preserve, so does the copy in the
        // member the index names for one of its names (its first definer):
        // with an alias there, link.exe's incremental relink refuses any
        // giver read again ("multiple definitions found"), while a copy
        // kept there beside the others' aliases relinks.
        // (Under Copies, every giver keeps a one-byte copy of what it gave
        // up: the first definer's is a definition the index can name.)
        let preserve =
            self.options.pull == Pull::Preserve && self.options.moved_names == MovedNames::Aliases;
        let copies = self.options.moved_names == MovedNames::Copies;
        let indexed_here: Vec<bool> = c
            .iter()
            .map(|&x| {
                preserve
                    && self
                        .unit(x)
                        .externals
                        .iter()
                        .any(|n| self.first_definer.get(n.as_ref()) == Some(&x.0))
            })
            .collect();
        let mut kept_indexed: usize = 0;
        let mut movable: Vec<(usize, usize)> = Vec::with_capacity(c.len());
        for (&x, &indexed) in c.iter().zip(&indexed_here) {
            let selection = self.unit(x).selection;
            if let Some(w) = self.unit(x).unfoldable {
                *self.report.not_folded.entry(w).or_default() += 1;
            } else if copies
                && selection != ComdatSelection::ANY
                && selection != ComdatSelection::LARGEST
            {
                *self
                    .report
                    .not_folded
                    .entry(Unfoldable::Selection)
                    .or_default() += 1;
            } else if indexed {
                kept_indexed += 1;
            } else {
                movable.push(x);
            }
        }
        if kept_indexed > 0 {
            *self
                .report
                .not_folded
                .entry(Unfoldable::IndexedHere)
                .or_default() += kept_indexed as u64;
        }
        // Under Commons, at most `max_commons` copies move: the first ones,
        // in member order; the rest stay (a partial fold).
        if self.options.moved_names == MovedNames::Commons
            && let Some(cap) = self.options.max_commons
            && movable.len() > cap as usize
        {
            let keep = cap as usize;
            let over = movable.len() - keep;
            movable.truncate(keep);
            *self
                .report
                .not_folded
                .entry(Unfoldable::MaxCommons)
                .or_default() += over as u64;
            kept_indexed += over;
        }
        if !self.options.partial_folds && movable.len() + kept_indexed < c.len() {
            // A copy that can't move would stay beside the others' aliases.
            for &x in &movable {
                let _ = x;
                *self
                    .report
                    .not_folded
                    .entry(Unfoldable::CopyUnfoldable)
                    .or_default() += 1;
            }
            return;
        }
        if movable.len() < 2 {
            if movable.len() == 1 {
                // Alone: the others stay, all for the index (the first
                // definer's copy, of two), or some because they can't move.
                let w = if c.len() < 2 {
                    Unfoldable::Single
                } else if movable.len() + kept_indexed == c.len() {
                    Unfoldable::IndexedHere
                } else {
                    Unfoldable::CopyUnfoldable
                };
                *self.report.not_folded.entry(w).or_default() += 1;
            }
            return;
        }
        if by_name {
            self.select_any(&movable);
        } else {
            self.identical(&movable);
        }
    }

    fn not_folded(&mut self, c: &[(usize, usize)], why: Unfoldable) {
        *self.report.not_folded.entry(why).or_default() += c.len().max(1) as u64;
        if c.len() > 1 {
            *self.report.not_folded_bytes.entry(why).or_default() +=
                self.unit(c[0]).size * (c.len() as u64 - 1);
        }
    }

    /// Copies with the same identity (`--fold=identical`, and what
    /// select-any leaves).
    fn identical(&mut self, c: &[(usize, usize)]) {
        let first = c[0];
        // Under Preserve, a link must get the same code for each name, from
        // the same members. Which copy a link keeps depends on which members
        // it loads and in what order, so a name folds only if every
        // definition of it in the library is a unit with the same code;
        // then any copy is the same. Which members load doesn't change,
        // whatever they do when loaded: every member keeps each name it gave
        // up defined, as an alias, so the index sends every name to the
        // member it sent it to (see `Pull::Preserve`).
        if self.options.pull == Pull::Preserve
            && self.unit(first).externals.iter().any(|n| {
                self.one_code.get(n.as_ref()).copied().flatten() != Some(self.unit(first).code)
            })
        {
            self.not_folded(c, Unfoldable::OtherDefinitions);
            return;
        }
        self.fold(first, c, false);
    }

    /// Copies of one name, selection, and environment, under select-any:
    /// what the linker could choose among (see `docs/turbolib.md`,
    /// "`--fold`").
    fn select_any(&mut self, c: &[(usize, usize)]) {
        let first = c[0];
        let all_same = c
            .iter()
            .all(|&x| self.unit(x).identity == self.unit(first).identity);
        let selection = self.unit(first).selection;
        // SAME_SIZE and EXACT_MATCH copies that disagree would fail a link
        // that has two of them: they stay, and only identical ones fold.
        let agree = match selection {
            ComdatSelection::SAME_SIZE => c
                .iter()
                .all(|&x| self.unit(x).leader_size == self.unit(first).leader_size),
            ComdatSelection::EXACT_MATCH => c.iter().all(|&x| {
                self.unit(x).checksum == self.unit(first).checksum
                    && self.unit(x).leader_size == self.unit(first).leader_size
            }),
            _ => true,
        };
        if !agree {
            self.report.mismatches.push(Mismatch {
                names: self
                    .unit(first)
                    .externals
                    .iter()
                    .map(|n| n.to_vec())
                    .collect(),
                selection,
                copies: c
                    .iter()
                    .map(|&x| (x.0, self.unit(x).leader_size, self.unit(x).checksum))
                    .collect(),
            });
            // By identity, in order of first appearance.
            let mut subgroups: Vec<Vec<(usize, usize)>> = Vec::new();
            let mut of: HashMap<u128, usize> = HashMap::default();
            for &x in c {
                let g = *of.entry(self.unit(x).identity).or_insert_with(|| {
                    subgroups.push(Vec::new());
                    subgroups.len() - 1
                });
                subgroups[g].push(x);
            }
            for g in subgroups {
                if g.len() < 2 {
                    *self
                        .report
                        .not_folded
                        .entry(Unfoldable::SelectAnyMismatch)
                        .or_default() += 1;
                } else {
                    self.identical(&g);
                }
            }
            return;
        }
        // The survivor: the first, or the largest (as LARGEST keeps it).
        let pick_largest = selection == ComdatSelection::LARGEST
            || matches!(self.options.fold, Fold::SelectAny(Pick::Largest));
        let survivor = if pick_largest {
            let mut best = first;
            for &x in c {
                if self.unit(x).leader_size > self.unit(best).leader_size {
                    best = x;
                }
            }
            best
        } else {
            first
        };
        let mut why = None;
        if self.options.pull == Pull::Preserve {
            // Every definition of its names in the library is a copy of
            // this group's kind, so whichever copy a link would have kept,
            // it could have kept the survivor.
            if self.unit(first).externals.iter().any(|n| {
                self.one_key.get(n.as_ref()).copied().flatten() != Some(self.unit(first).name_key)
            }) {
                why = Some(Unfoldable::OtherDefinitions);
            }
            // The survivor refers to no name a copy it stands for doesn't:
            // each member that gave a copy keeps the copy's references, so
            // a link that loads it needs nothing new, and loads no other
            // member.
            if why.is_none() && !all_same {
                // (Read with the members' objects.)
                let refs = |x: (usize, usize)| self.parsed[x.0].references[x.1];
                let r0 = refs(survivor);
                if c.iter().any(|&x| refs(x) != r0) {
                    why = Some(Unfoldable::DifferingReferences);
                }
            }
        }
        if let Some(w) = why {
            self.not_folded(c, w);
            return;
        }
        self.fold(survivor, c, !all_same);
    }

    /// Folds `removed` (the copies that move, in member order) into the
    /// synthesized member for their members, holding `survivor`: as a
    /// pending group, which [`apply`] applies once every group is
    /// decided and its synthesized member is known to save enough.
    fn fold(&mut self, survivor: (usize, usize), removed: &[(usize, usize)], differing: bool) {
        let mut givers: Vec<usize> = removed.iter().map(|&(m, _)| m).collect();
        givers.dedup();
        // (And the PCH its CodeView names, if any: see debug::key.)
        let environment = self.parsed[survivor.0].facts.environment;
        let debug = debug::key(&self.parsed[survivor.0]);
        let key = (environment, debug, givers.clone());
        let synths = &mut self.synths;
        let s = *self.synth_of.entry(key).or_insert_with(|| {
            synths.push(Synth {
                environment,
                debug,
                givers,
                units: Vec::new(),
                copies: Vec::new(),
            });
            synths.len() - 1
        });
        self.synths[s].units.push(survivor);
        let taken = if self.options.pull == Pull::Relaxed {
            self.unit(survivor)
                .externals
                .iter()
                .filter_map(|n| {
                    let &m = self.first_definer.get(n.as_ref())?;
                    let p = &self.parsed[m];
                    let hazard =
                        p.facts.side_effects || p.passed.is_some_and(|w| w != Unfoldable::Import);
                    Some((m, hazard.then(|| n.to_vec())))
                })
                .collect()
        } else {
            Vec::new()
        };
        self.pending.push(Pending {
            synth: s,
            survivor,
            removed: removed.to_vec(),
            differing,
            taken,
        });
    }
}

/// Applies the pending groups, in the order they were decided, of the
/// synthesized members made (`place`: each member's place among those
/// made, if it is); the others' copies stay where they are.
fn apply(
    parsed: &[Parsed<'_>],
    report: &mut Report,
    pending: Vec<Pending>,
    place: &[Option<usize>],
    removals: &mut [Vec<usize>],
    same: &mut [Vec<usize>],
) {
    let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
    let mut taken_from = vec![false; parsed.len()];
    let mut hazards: BTreeMap<usize, Vec<Vec<u8>>> = BTreeMap::new();
    for p in pending {
        if place[p.synth].is_none() {
            // As the groups that don't fold for other reasons are counted:
            // every copy, and what all but one would save.
            let n = p.removed.len() as u64;
            *report
                .not_folded
                .entry(Unfoldable::SmallMember)
                .or_default() += n;
            *report
                .not_folded_bytes
                .entry(Unfoldable::SmallMember)
                .or_default() += unit(p.survivor).size * n.saturating_sub(1);
            continue;
        }
        report.groups += 1;
        for (m, name) in p.taken {
            taken_from[m] = true;
            report.index_changes.names += 1;
            if let Some(n) = name {
                hazards.entry(m).or_default().push(n);
            }
        }
        report.differing_groups += u64::from(p.differing);
        let identity = unit(p.survivor).identity;
        for &(m, u) in &p.removed {
            removals[m].push(u);
            if parsed[m].facts.units[u].identity == identity {
                same[m].push(u);
            }
        }
        report.copies_removed += p.removed.len() as u64;
        report.removed_bytes += p.removed.iter().map(|&x| unit(x).size).sum::<u64>();
    }
    report.index_changes.members = taken_from.iter().filter(|&&t| t).count() as u64;
    report.index_changes.with_side_effects = hazards
        .into_iter()
        .map(|(member, names)| EntriesTaken {
            member,
            passed_through: parsed[member].passed,
            names,
        })
        .collect();
}

/// A group decided to fold, applied by [`apply`] if its synthesized
/// member is made.
struct Pending {
    /// Its synthesized member (an index into [`Decider::synths`]).
    synth: usize,
    survivor: (usize, usize),
    /// The copies that move, in member order.
    removed: Vec<(usize, usize)>,
    /// Its copies' code differs (`--fold=select-any`).
    differing: bool,
    /// Under [`Pull::Relaxed`], the index entries its synthesized member
    /// takes: each name's member before, and the name if that member has
    /// (or may have) side effects ([`IndexChanges`]).
    taken: Vec<(usize, Option<Vec<u8>>)>,
}

/// The local units of a member (`facts`) that go with the units it gives
/// up whose copies are the survivors' (`same`): each local unit those
/// reach that nothing else refers to (nothing that stays, and no local
/// unit that stays), and that can be copied.
fn absorb(facts: &units::Facts, same: &[usize]) -> Vec<usize> {
    if same.is_empty() {
        return Vec::new();
    }
    let n = facts.units.len();
    let mut removed = vec![false; n];
    for &u in same {
        removed[u] = true;
    }
    let mut going = vec![false; n];
    for &u in same {
        for node in facts.units[u].closure().iter().skip(1) {
            if let locals::Node::Unit(v) = *node {
                let v = v as usize;
                let unit = &facts.units[v];
                if unit.pure_local() && !unit.pinned() && unit.blocked().is_none() {
                    going[v] = true;
                }
            }
        }
    }
    loop {
        let mut changed = false;
        for v in 0..n {
            if going[v]
                && facts.units[v]
                    .referrers()
                    .iter()
                    .any(|&r| !removed[r as usize] && !going[r as usize])
            {
                going[v] = false;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    (0..n).filter(|&v| going[v]).collect()
}

/// The locals a synthesized member holds copies of: what its units reach,
/// each once for each member it comes from (`copy`), or each once by its
/// contents (`merge`), in the order its units reach them.
fn local_copies(s: &Synth, parsed: &[Parsed<'_>], mode: Locals) -> Vec<LocalCopy> {
    let mut out: Vec<LocalCopy> = Vec::new();
    let mut seen: HashMap<(u8, u128), ()> = HashMap::default();
    for &(m, u) in &s.units {
        let facts = &parsed[m].facts;
        for &node in facts.units[u].closure().iter().skip(1) {
            let key = match (mode, node) {
                (Locals::Merge, locals::Node::Unit(v)) => (1, facts.units[v as usize].structural()),
                (Locals::Merge, locals::Node::Piece(p)) => (2, facts.pieces[p as usize].closure),
                (_, locals::Node::Unit(v)) => (3, (m as u128) << 64 | u128::from(v)),
                (_, locals::Node::Piece(p)) => (4, (m as u128) << 64 | u128::from(p)),
            };
            if seen.insert(key, ()).is_none() {
                out.push(LocalCopy { member: m, node });
            }
        }
    }
    out
}

/// Names whose definitions in the library differ (`--report odr`): units
/// defining the same external names whose code differs (their locals by
/// content), in order of first appearance.
fn odr(inputs: &[Input<'_>], parsed: &[Parsed<'_>]) -> Vec<OdrFinding> {
    let mut of: HashMap<u128, usize> = HashMap::default();
    let mut found: Vec<Vec<(usize, usize)>> = Vec::new();
    for (m, p) in parsed.iter().enumerate() {
        for (u, unit) in p.facts.units.iter().enumerate() {
            if unit.externals.is_empty() {
                continue;
            }
            let mut names: Vec<&[u8]> = unit.externals.iter().map(AsRef::as_ref).collect();
            names.sort_unstable();
            let mut h = H128::new();
            for n in names {
                h.u64(n.len() as u64);
                h.bytes(n);
            }
            let g = *of.entry(h.finish()).or_insert_with(|| {
                found.push(Vec::new());
                found.len() - 1
            });
            found[g].push((m, u));
        }
    }
    let mut out = Vec::new();
    for copies in found {
        let unit = |(m, u): (usize, usize)| &parsed[m].facts.units[u];
        let first = unit(copies[0]).structural();
        if copies.iter().all(|&x| unit(x).structural() == first) {
            continue;
        }
        let mut variants: Vec<OdrVariant> = Vec::new();
        for &(m, u) in &copies {
            let x = unit((m, u));
            let name = inputs[m].name.to_vec();
            match variants.iter_mut().find(|v| v.code == x.structural()) {
                Some(v) => {
                    if v.members.last() != Some(&name) {
                        v.members.push(name);
                    }
                    if !v.environments.contains(&parsed[m].facts.environment) {
                        v.environments.push(parsed[m].facts.environment);
                    }
                }
                None => variants.push(OdrVariant {
                    code: x.structural(),
                    size: x.size,
                    selection: x.selection,
                    members: vec![name],
                    environments: vec![parsed[m].facts.environment],
                }),
            }
        }
        // Whether one environment has two of them (not merely other
        // compiler options in other members).
        let mut envs: Vec<u128> = variants
            .iter()
            .flat_map(|v| v.environments.iter().copied())
            .collect();
        let total = envs.len();
        envs.sort_unstable();
        envs.dedup();
        out.push(OdrFinding {
            names: unit(copies[0])
                .externals
                .iter()
                .map(|n| n.to_vec())
                .collect(),
            same_environment: envs.len() < total,
            variants,
        });
    }
    out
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
fn anchor_name(identity: u128, salt: u64, s: &Synth, inputs: &[Input<'_>]) -> Vec<u8> {
    let mut h = H128::new();
    h.u64(0x414E_4348_4F52); // "ANCHOR"
    h.u128(identity);
    h.u64(salt);
    h.u128(s.environment);
    h.u64(s.debug);
    h.u64(s.givers.len() as u64);
    for &m in &s.givers {
        h.bytes(inputs[m].name);
    }
    format!("__turbolib$anchor${:032x}", h.finish()).into_bytes()
}

/// The stamp of a member rewritten to give up copies (`removals`, its
/// units), referring to the synthesized members' anchors `refers` (or
/// `renewed`: rewritten for the aliases' default alone): made from what
/// it was (its stamp and contents) and what it gave up, never from how
/// its types were renumbered.
///
/// link.exe's incremental links read a library member again only when its
/// COFF header's stamp changed (measured with link.exe 14.52: a change to
/// its contents, size, place, or archive date under the same stamp goes
/// unnoticed; see the plan's "Incremental linking"). So the stamp changes
/// whenever what the member holds does: when its source does, or when an
/// edit elsewhere changes which of its copies fold, which would otherwise
/// leave the link with both the old copy and the synthesized member's
/// ("multiple definitions found"). And it stays when only the shared
/// types' numbering changed, which an edit of any member can do.
fn giver_stamp(input: &Input<'_>, removals: &[usize], refers: &[&[u8]], renewed: bool) -> u32 {
    let mut h = H128::new();
    h.u64(0x0047_4956_4552); // "GIVER"
    h.bytes(input.data);
    h.u64(u64::from(renewed));
    let mut units = removals.to_vec();
    units.sort_unstable();
    h.u64(units.len() as u64);
    for u in units {
        h.u64(u as u64);
    }
    let mut anchors = refers.to_vec();
    anchors.sort_unstable();
    h.u64(anchors.len() as u64);
    for a in anchors {
        h.bytes(a);
    }
    precomp::nonzero_stamp(h.finish())
}

/// The groups (of `parsed`, the library's members) whose every name is
/// defined, in the library, only by copies moving into one synthesized
/// member (`partial-folds=off`), but for the copy the index names under
/// `preserve` (`indexed_stays`: the first definer's, which stays where it
/// is), the synthesized members holding them (those left with none gone),
/// and the groups that don't fold.
///
/// A group's own copies all move (`partial-folds=off` folds no group
/// partially), but a name may have other definitions: a group of other
/// code, or of the same code in another environment, which doesn't fold
/// or folds elsewhere. Every group defining such a name stays where it is;
/// that can leave another name short, so it repeats until nothing changes.
/// (This was for incremental links, when link.exe seemed to refuse any
/// copy kept beside an alias in one library; measured under the index
/// turbolib writes, only the first definer's alias matters, and it keeps
/// its copy: see `docs/turbolib.md`, "Incremental linking".)
fn one_definition_per_name(
    parsed: &[Parsed<'_>],
    synths: Vec<Synth>,
    pending: Vec<Pending>,
    indexed_stays: bool,
) -> (Vec<Synth>, Vec<Pending>, Vec<Pending>) {
    // Every definition of each name in the library, by any unit; under
    // `preserve`, but the first definer's (a name folds only if every
    // definition of it is a unit, so its first unit's member is the one
    // the index names).
    let mut definitions: HashMap<&[u8], u64> = HashMap::default();
    let mut seen: turbonop_hash::Set<&[u8]> = turbonop_hash::Set::default();
    for p in parsed {
        for unit in &p.facts.units {
            for name in &unit.externals {
                if indexed_stays && seen.insert(name.as_ref()) {
                    continue;
                }
                *definitions.entry(name.as_ref()).or_default() += 1;
            }
        }
    }
    let names = |p: &Pending| -> &[Cow<'_, [u8]>] {
        &parsed[p.survivor.0].facts.units[p.survivor.1].externals
    };
    let mut keep = vec![true; pending.len()];
    loop {
        // Each name's copies moving, and the synthesized members they go to.
        let mut moving: HashMap<&[u8], (u64, Option<usize>, bool)> = HashMap::default();
        for (i, p) in pending.iter().enumerate() {
            if !keep[i] {
                continue;
            }
            for name in names(p) {
                let e = moving
                    .entry(name.as_ref())
                    .or_insert((0, Some(p.synth), true));
                e.0 += p.removed.len() as u64;
                if e.1 != Some(p.synth) {
                    e.2 = false;
                }
            }
        }
        let mut changed = false;
        for (i, p) in pending.iter().enumerate() {
            if !keep[i] {
                continue;
            }
            let whole = names(p).iter().all(|name| {
                let (count, _, one) = moving[name.as_ref()];
                one && definitions.get(name.as_ref()).copied() == Some(count)
            });
            if !whole {
                keep[i] = false;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // The synthesized members left, numbered again, with their survivors.
    let mut renumber: Vec<Option<usize>> = vec![None; synths.len()];
    let mut out_synths: Vec<Synth> = Vec::new();
    let mut old: Vec<Option<Synth>> = synths.into_iter().map(Some).collect();
    let mut kept = Vec::new();
    let mut dropped = Vec::new();
    for (i, mut p) in pending.into_iter().enumerate() {
        if !keep[i] {
            dropped.push(p);
            continue;
        }
        let s = *renumber[p.synth].get_or_insert_with(|| {
            let mut s = old[p.synth].take().expect("each synthesized member once");
            s.units.clear();
            out_synths.push(s);
            out_synths.len() - 1
        });
        out_synths[s].units.push(p.survivor);
        p.synth = s;
        kept.push(p);
    }
    (out_synths, kept, dropped)
}

/// A hash of a member's bytes, holes included.
fn skeleton_hash(skeleton: &Skeleton<'_>) -> u128 {
    let mut h = H128::new();
    h.u64(0x0053_594E_5448); // "SYNTH"
    h.bytes(&skeleton.bytes);
    for &(at, bytes) in &skeleton.holes {
        h.u64(at as u64);
        h.bytes(bytes);
    }
    h.finish()
}

/// Sets the COFF header's stamp of a member written as `bytes` (a regular
/// object, or a big-obj, whose header starts with 0, 0xFFFF).
fn set_stamp(bytes: &mut [u8], stamp: u32) {
    let at = if bytes.len() >= 4 && bytes[0..2] == [0, 0] && bytes[2..4] == [0xFF, 0xFF] {
        8
    } else {
        4
    };
    bytes[at..at + 4].copy_from_slice(&stamp.to_le_bytes());
}

/// A library's identity, for the names of the members turbolib makes in
/// it ([`anchor_name`], the precompiled-types member's): its file name
/// (`salt`), or without one, its members' names in order. An edit of a
/// member's source leaves it as it was (and a member added or removed
/// leaves the file name as it was), so the names stay the same from one
/// build to the next, which incremental links need (see the plan's
/// "Incremental linking"); and two libraries linked together differ in
/// it.
fn library_identity(inputs: &[Input<'_>], salt: &[u8]) -> u128 {
    let mut h = H128::new();
    h.u64(0x004C_4942_5241_5259); // "LIBRARY"
    if !salt.is_empty() {
        h.u64(1);
        h.bytes(salt);
        return h.finish();
    }
    h.u64(inputs.len() as u64);
    for i in inputs {
        h.bytes(i.name);
    }
    h.finish()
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

/// The aliases' default as turbolib wrote it before [`alias_default`]: a
/// name every synthesized member defined, as the absolute 0. A library
/// folded then and folded again comes out in the new form: each record of
/// the name, an alias's default or a definition, becomes an undefined
/// reference to [`alias_default`] ([`renew_alias_default`]), so that one
/// library never has aliases of one name with two defaults (LNK1227).
pub const LEGACY_ALIAS_DEFAULT: &[u8] = b"__turbolib$alias";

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
/// bytes, for the name, which only turbolib writes).
fn may_have_legacy_alias_default(data: &[u8]) -> bool {
    memchr::memmem::find(data, LEGACY_ALIAS_DEFAULT).is_some()
}

/// Turns the leader section of each unit of `removals` into a one-byte
/// copy (`MovedNames::Copies`): one byte (`int3` for code, 0 for data;
/// uninitialized data stays uninitialized), no relocations or line
/// numbers, selection `largest` (the synthesized member's whole copy is
/// `largest` too, so link.exe keeps it: a link that loads this member
/// loads that one through the anchor), and every symbol defined in it at
/// offset 0. The names stay defined here, so the archive index is the
/// original's and no member only refers to a name it used.
fn small_copies(object: &mut Object<'_>, facts: &units::Facts<'_>, removals: &[usize]) {
    const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
    for &u in removals {
        let unit = &facts.units[u];
        let leader = unit.leader;
        let s = &mut object.sections[leader.index()];
        s.data = match s.data {
            SectionData::Uninitialized(_) => SectionData::Uninitialized(1),
            SectionData::Bytes(_) if s.characteristics & IMAGE_SCN_CNT_CODE != 0 => {
                SectionData::Bytes(Cow::Borrowed(&[0xCC]))
            }
            SectionData::Bytes(_) => SectionData::Bytes(Cow::Borrowed(&[0])),
        };
        s.relocations.clear();
        s.line_numbers.clear();
        for &id in &unit.symbols {
            let sym = &mut object.symbols[id.index()];
            if sym.section != SectionNumber::Section(leader) {
                continue;
            }
            sym.value = 0;
            if let Aux::Section(d) = &mut sym.aux {
                d.selection = ComdatSelection::LARGEST;
                d.length = 1;
                d.relocations = 0;
                d.line_numbers = 0;
                d.checksum = 0;
            }
        }
    }
    object.forget_layout();
}

/// A member (its `object`, as read, edited in place) with the copies it
/// gives up removed: under [`MovedNames::Copies`], each unit's leader
/// section kept as a one-byte copy (see [`small_copies`]), its associated
/// sections removed; under [`MovedNames::Aliases`], every section of the
/// unit removed and its names aliases.
fn strip<'a>(
    mut object: Object<'a>,
    parsed: &Parsed<'a>,
    removals: &[usize],
    anchors: &[&[u8]],
    edit: Option<&precomp::Edit>,
    moved_names: MovedNames,
) -> Skeleton<'a> {
    let as_read = AsRead::of(&object);
    let facts = &parsed.facts;
    let copies = moved_names == MovedNames::Copies;
    let commons = moved_names == MovedNames::Commons;
    let mut removed = vec![false; object.sections.len()];
    for &u in removals {
        let unit = &facts.units[u];
        for s in &unit.sections {
            removed[s.index()] = !(copies && *s == unit.leader);
        }
    }
    // With its types shared, its precomputed type hashes (lld's .debug$H)
    // would be stale. Its section checksums (.chks64) are kept for the
    // sections that stay as they were (see `checksums`), or, in a form
    // not known, dropped.
    let sections = object.sections.len();
    for (i, s) in object.sections.iter().enumerate() {
        let name = s.name.as_bytes();
        if (name == b".chks64" && s.size() as usize != 8 * sections)
            || (edit.is_some() && name == b".debug$H")
        {
            removed[i] = true;
        }
    }
    // The side tables, from the symbols as read.
    let fields = tables::strip(&mut object, &facts.tables, &removed);
    // The symbols that become alias weak externals: made after the edit,
    // since an auxiliary record moves the symbol table indices the side
    // tables hold.
    let mut weak: Vec<SymbolId> = Vec::new();
    // (And the aliases a library folded before has, in the new form.)
    renew_alias_default(&mut object);
    if copies {
        small_copies(&mut object, facts, removals);
    }
    if commons {
        // Each moved name a common symbol of size 1 (see `MovedNames`):
        // the relocations naming it stay as they are.
        for &u in removals {
            for &id in &facts.units[u].symbols {
                let s = &mut object.symbols[id.index()];
                if !s.is_external() {
                    continue;
                }
                s.section = SectionNumber::Undefined;
                s.value = 1;
                s.aux = Aux::None;
            }
        }
    }
    for &u in removals.iter().filter(|_| !copies && !commons) {
        let unit = &facts.units[u];
        for &id in &unit.symbols {
            if !object.symbols[id.index()].is_external() {
                continue;
            }
            // A moved copy's name stays defined here, as an alias (see
            // `alias_default`).
            weak.push(id);
            let s = &mut object.symbols[id.index()];
            s.section = SectionNumber::Undefined;
            s.value = 0;
            s.aux = Aux::None;
        }
    }
    let renumbering = object
        .remove_sections(|id, _| removed[id.index()])
        .expect("a foldable unit is referred to only by external symbols");
    let before = object.symbol_table_indices();
    let mut tag = None;
    // (Alias record, the plain record the relocations now name.)
    let mut retarget: Vec<(SymbolId, SymbolId)> = Vec::new();
    for id in weak {
        let id = renumbering
            .symbol(id)
            .expect("a unit's external symbols stay, undefined");
        let tag = *tag.get_or_insert_with(|| {
            object.push_symbol(Symbol::new(
                Name::new(alias_default(object.machine).to_vec()),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            ))
        });
        // Two records of the name: the alias first, then a plain undefined
        // external, which the relocations name. link.exe's ICF takes a
        // reference through a weak external for another target than one to
        // the name, so with the alias alone, code calling a moved function
        // stopped folding with identical code elsewhere (measured: 4,870
        // more functions in llvm-nm under /OPT:REF). And lld-link reads the
        // records in order: a plain undefined name first loads the member
        // the index names for it (95 more in llvm-nm), while after the alias
        // it loads nothing.
        let s = &object.symbols[id.index()];
        let kind = s.kind;
        let plain = Symbol::new(
            s.name.clone(),
            0,
            SectionNumber::Undefined,
            kind,
            StorageClass::EXTERNAL,
        );
        retarget.push((id, object.push_symbol(plain)));
        let s = &mut object.symbols[id.index()];
        s.storage_class = StorageClass::WEAK_EXTERNAL;
        s.aux = Aux::WeakExternal(WeakExternal {
            tag,
            search: weak_search::ALIAS,
        });
    }
    if !retarget.is_empty() {
        let mut to: Vec<Option<SymbolId>> = vec![None; object.symbols.len()];
        for &(from, plain) in &retarget {
            to[from.index()] = Some(plain);
        }
        for sec in &mut object.sections {
            for r in &mut sec.relocations {
                if let Some(p) = to.get(r.symbol.index()).copied().flatten() {
                    r.symbol = p;
                }
            }
        }
    }
    // The anchors come before every external and weak external record (see
    // `anchors_first`).
    let first = anchors_first(&object);
    // All at once: inserting each renumbers every reference in the object
    // (on clangSema.lib, with hundreds of anchors in a member, rewriting
    // took 11 to 15 s instead of 0.15 s).
    let new: Vec<Symbol<'_>> = anchors
        .iter()
        .map(|a| {
            Symbol::new(
                Name::new(a.to_vec()),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::EXTERNAL,
            )
        })
        .collect();
    object.insert_symbols(SymbolId(first as u32), new);
    let now = object.symbol_table_indices();
    tables::renumber(&mut object, &fields, &renumbering, &|i| {
        let id = before
            .binary_search(&i)
            .expect("a table's entry names a symbol's primary record");
        now[if id >= first { id + anchors.len() } else { id }]
    });
    if let Some(edit) = edit {
        // Its types and symbols, renumbered into the shared types, and a
        // reference to the precompiled-types member, as a /Yu object's.
        let mut changed = vec![None; object.sections.len()];
        for (id, data) in &edit.sections {
            let id = renumbering
                .section(*id)
                .expect("a shared member's debug sections stay");
            object.sections[id.index()].data = SectionData::Bytes(Cow::Owned(data.clone()));
            changed[id.index()] = Some(object.sections[id.index()].size());
        }
        for s in &mut object.symbols {
            if let (SectionNumber::Section(id), Aux::Section(d)) = (s.section, &mut s.aux)
                && let Some(Some(size)) = changed.get(id.index())
            {
                d.length = *size;
            }
        }
        object.forget_layout();
        object.push_symbol(Symbol::new(
            Name::new(edit.symbol.clone()),
            0,
            SectionNumber::Undefined,
            0,
            StorageClass::EXTERNAL,
        ));
    }
    checksums(&as_read, &mut object, &renumbering);
    object
        .write_skeleton(HOLE)
        .expect("a rewritten member fits its format")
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
        index_defined: Vec::new(),
    }
}

/// Where a member that gave up copies gets its references to the anchors:
/// before its first external or weak external record, so after only the
/// static records (`.file`, `@comp.id`, `@feat.00`, section symbols) that
/// precede it.
///
/// This keeps link.exe's load order. A library sweep goes through the
/// undefined names in the order they became undefined, a loaded member's
/// in the order of its records (measured: a member's anchors were found in
/// its symbol table's order, and then the names of the members loaded after
/// it). With the anchors last, a sweep reached a member's moved names (still
/// undefined, the synthesized members not yet loaded) before its anchors,
/// and some sweeps ended early once an anchored member loaded: the members
/// they would have gone on to load came in a later pass, in another order,
/// and two of `llvm-nm`'s 55 C++ initializers moved. (Reproduced with five
/// of `LLVMObject.lib`'s members and one synthesized member; which records
/// end the sweep, and why, isn't known: hand-made objects of the same
/// shape didn't.) With the anchors first, the synthesized members load
/// before the sweep reaches the moved names, and `llvm-nm` loads its 637
/// members in the original order.
fn anchors_first(object: &Object<'_>) -> usize {
    object
        .symbols
        .iter()
        .position(|s| s.is_external() || s.storage_class == StorageClass::WEAK_EXTERNAL)
        .unwrap_or(object.symbols.len())
}

/// What [`checksums`] needs of a member as read, before it is edited in
/// place: where each section's bytes were (a section that still has them
/// is as it was), and its `.chks64`'s bytes.
struct AsRead<'a> {
    sections: Vec<(*const u8, usize)>,
    checksums: Option<Cow<'a, [u8]>>,
}

impl<'a> AsRead<'a> {
    fn of(object: &Object<'a>) -> Self {
        AsRead {
            sections: object
                .sections
                .iter()
                .map(|s| (s.bytes().as_ptr(), s.bytes().len()))
                .collect(),
            checksums: object
                .sections
                .iter()
                .find(|s| s.name.as_bytes() == b".chks64")
                .map(|s| match s.data.borrowed() {
                    Some(b) => Cow::Borrowed(b),
                    None => Cow::Owned(s.bytes().to_vec()),
                }),
        }
    }
}

/// Rewrites a changed member's `.chks64` (one 8-byte checksum for each
/// section, in section order, as cl writes it): the checksums of the
/// sections that stay as they were (the same bytes as in `original`), and
/// 0 (as cl gives `.bss`) for those that changed. link.exe takes the
/// contributions' CRCs in its PDB from them (likely: without them, every
/// contribution of a changed member had none), and neither linker checks
/// them in a full link (phase 0).
fn checksums(original: &AsRead<'_>, object: &mut Object<'_>, renumbering: &Renumbering) {
    let Some(c) = object
        .sections
        .iter()
        .position(|s| s.name.as_bytes() == b".chks64")
    else {
        return;
    };
    let Some(old) = &original.checksums else {
        return;
    };
    let mut of_new = vec![None; object.sections.len()];
    for i in 0..original.sections.len() {
        if let Some(n) = renumbering.section(SectionId(i as u32)) {
            of_new[n.index()] = Some(i);
        }
    }
    let mut data = Vec::with_capacity(8 * object.sections.len());
    for (j, s) in object.sections.iter().enumerate() {
        let b = s.bytes();
        let entry = match of_new[j] {
            Some(i) if j != c && original.sections[i] == (b.as_ptr(), b.len()) => {
                old[8 * i..8 * i + 8].try_into().expect("eight bytes")
            }
            _ if j == c => [0; 8],
            _ if chks("rewritten") => section_checksum(&object.sections[j]),
            _ => [0; 8],
        };
        data.extend_from_slice(&entry);
    }
    let size = data.len() as u32;
    object.sections[c].data = SectionData::Bytes(Cow::Owned(data));
    for s in &mut object.symbols {
        if s.section == SectionNumber::Section(SectionId(c as u32))
            && let Aux::Section(d) = &mut s.aux
        {
            d.length = size;
        }
    }
    object.forget_layout();
}

/// A section's checksum as cl's `.chks64` holds it: the first eight bytes
/// of the SHA-256 of its raw data; 0 for uninitialized data. (link.exe
/// hashes a section whose checksum is missing or 0 itself, at each link
/// that reads its member: measured, in each incremental relink, for every
/// precompiled-types member and synthesized member, which had none.)
/// An experiment (to be removed): `TURBOLIB_DEBUG_CHKS`, which of
/// `types`, `synth` and `rewritten` get section checksums.
pub(super) fn chks(what: &str) -> bool {
    std::env::var("TURBOLIB_DEBUG_CHKS")
        .is_ok_and(|v| v.split(',').any(|w| w == what || w == "all"))
}

fn section_checksum(s: &Section<'_>) -> [u8; 8] {
    use sha2::{Digest, Sha256};
    if s.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
        return [0; 8];
    }
    let digest = Sha256::digest(s.bytes());
    digest[..8].try_into().expect("eight bytes")
}

/// Adds cl's `.chks64` to an object turbolib makes (a synthesized or
/// precompiled-types member): eight bytes for each section, its own
/// included (0), with its section symbol, as cl writes it.
pub(super) fn add_checksums(o: &mut Object<'_>) {
    let n = o.sections.len() + 1;
    let mut data = Vec::with_capacity(8 * n);
    for s in &o.sections {
        data.extend_from_slice(&section_checksum(s));
    }
    data.extend_from_slice(&[0; 8]);
    let id = o.push_section(Section::new(
        Name::new(b".chks64".to_vec()),
        IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE,
        SectionData::Bytes(Cow::Owned(data)),
    ));
    let mut sym = Symbol::new(
        Name::new(b".chks64".to_vec()),
        0,
        SectionNumber::Section(id),
        0,
        StorageClass::STATIC,
    );
    sym.aux = Aux::Section(SectionDefinition::default());
    o.push_symbol(sym);
}

const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
const IMAGE_SCN_ALIGN_1BYTES: u32 = 0x0010_0000;
/// The most sections a regular object can have; past it, big-obj.
const MAX_REGULAR_SECTIONS: usize = 65_279;

/// A synthesized member, named `name`. Under [`MovedNames::Copies`], the
/// folded units' leaders are selection `largest` (see [`small_copies`]).
fn synthesize<'a>(
    s: &Synth,
    objects: Objects<'_, 'a>,
    parsed: &[Parsed<'a>],
    plan: Option<&precomp::Plan>,
    anchor: &[u8],
    name: &[u8],
    moved_names: MovedNames,
) -> Skeleton<'a> {
    let (m0, _) = s.units[0];
    let first = objects.get(m0);
    let facts0 = &parsed[m0].facts;
    let mut o = Object::new(Format::Regular, first.machine);

    // Directives and the absolute symbols first, as compilers write them.
    if !facts0.mismatches.is_empty() {
        let mut text = Vec::new();
        for d in &facts0.mismatches {
            text.push(b' ');
            text.extend_from_slice(d);
        }
        let id = o.push_section(Section::new(
            Name::new(b".drectve".to_vec()),
            IMAGE_SCN_LNK_INFO | IMAGE_SCN_LNK_REMOVE | IMAGE_SCN_ALIGN_1BYTES,
            SectionData::Bytes(Cow::Owned(text)),
        ));
        o.push_symbol(section_symbol(
            b".drectve",
            id,
            SectionDefinition::default(),
        ));
    }
    if let Some(v) = facts0.comp_id {
        o.push_symbol(Symbol::new(
            Name::new(b"@comp.id".to_vec()),
            v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }
    if let Some(v) = facts0.feat00 {
        o.push_symbol(Symbol::new(
            Name::new(b"@feat.00".to_vec()),
            v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }
    for (name, v) in &facts0.markers {
        o.push_symbol(Symbol::new(
            Name::new(name.clone()),
            *v,
            SectionNumber::Absolute,
            0,
            StorageClass::STATIC,
        ));
    }

    // What is placed as a unit: the folded units, then the copies of the
    // local units they reach (`--locals=copy`).
    let mut placements: Vec<(usize, usize)> = s.units.clone();
    // Each copy's placement, or its piece's symbol here once made.
    let mut copy_at: Vec<usize> = vec![usize::MAX; s.copies.len()];
    for (i, c) in s.copies.iter().enumerate() {
        if let locals::Node::Unit(v) = c.node {
            copy_at[i] = placements.len();
            placements.push((c.member, v as usize));
        }
    }
    let folded = s.units.len();

    // The units' CodeView, renumbered into the member's own (phase 2.4);
    // its per-object .debug$S first, as compilers write it.
    let mut debug = debug::Builder::new(parsed, objects, plan);
    debug.begin(&mut o, &placements);

    // The units: their sections and symbols. Relocations are filled in after, once every
    // unit's symbols are in.
    let mut placed: Vec<Placed> = Vec::with_capacity(placements.len());
    let mut defined: HashMap<Vec<u8>, SymbolId> = HashMap::default();
    // The local COMDAT symbols' names of the local units copied, which two
    // copies mustn't share.
    let mut local_comdats: HashMap<Vec<u8>, u32> = HashMap::default();
    for (k, &(m, u)) in placements.iter().enumerate() {
        let object = objects.get(m);
        let unit = &parsed[m].facts.units[u];
        let mut p = Placed {
            sections: HashMap::default(),
            symbols: HashMap::default(),
        };
        for &id in &unit.sections {
            let sec = &object.sections[id.index()];
            let copy = if tables::moves_with_unit(sec.name.as_bytes()) {
                let mut copy = sec.clone();
                copy.relocations = Vec::new();
                copy
            } else if is_debug(sec.name.as_bytes()) {
                debug.section(k, m, id, sec)
            } else {
                let mut copy = sec.clone();
                copy.relocations = Vec::new();
                copy
            };
            p.sections.insert(id.0, o.push_section(copy));
        }
        let mut leader_named = false;
        for &id in &unit.symbols {
            let sym = &object.symbols[id.index()];
            let Some(old) = sym.section.id() else {
                continue;
            };
            let Some(&new) = p.sections.get(&old.0) else {
                continue;
            };
            let mut copy = sym.clone();
            copy.section = SectionNumber::Section(new);
            copy.aux = match &sym.aux {
                Aux::Section(d) => {
                    let mut d = *d;
                    d.number = if d.selection == ComdatSelection::ASSOCIATIVE {
                        d.number.and_then(|n| p.sections.get(&n.0).copied())
                    } else {
                        None
                    };
                    if moved_names == MovedNames::Copies
                        && k < folded
                        && old == unit.leader
                        && d.selection != ComdatSelection::ASSOCIATIVE
                    {
                        d.selection = ComdatSelection::LARGEST;
                    }
                    Aux::Section(d)
                }
                // Function definitions' links to .bf and line numbers don't
                // survive a move; MSVC and LLVM write none.
                Aux::Function(_) => Aux::None,
                other => other.clone(),
            };
            // A copied local unit's COMDAT symbol: another copy's name gets
            // a suffix, as one object can't have two COMDATs of one name.
            if k >= folded
                && !leader_named
                && old == unit.leader
                && !matches!(sym.aux, Aux::Section(_))
            {
                leader_named = true;
                let n = local_comdats
                    .entry(sym.name.as_bytes().to_vec())
                    .or_insert(0);
                if *n > 0 {
                    let mut v = sym.name.as_bytes().to_vec();
                    v.extend_from_slice(format!("$turbolib{n}").as_bytes());
                    copy.name = Name::new(v);
                }
                *n += 1;
            }
            let new_id = o.push_symbol(copy);
            if sym.is_external() {
                defined.insert(o.symbols[new_id.index()].name.as_bytes().to_vec(), new_id);
            }
            p.symbols.insert(id.0, new_id);
        }
        placed.push(p);
    }

    // The pieces copied: each a section of its own, with one symbol.
    let mut pieces: Vec<(usize, SectionId, SymbolId)> = Vec::new();
    for (i, c) in s.copies.iter().enumerate() {
        let locals::Node::Piece(p) = c.node else {
            continue;
        };
        let object = objects.get(c.member);
        let piece = &parsed[c.member].facts.pieces[p as usize];
        let source = &object.sections[piece.section.index()];
        let bytes = &source.bytes()[piece.start as usize..piece.end as usize];
        let id = o.push_section(Section::new(
            Name::new(source.name.as_bytes().to_vec()),
            source.characteristics,
            SectionData::Bytes(Cow::Owned(bytes.to_vec())),
        ));
        o.push_symbol(section_symbol(
            source.name.as_bytes(),
            id,
            SectionDefinition::default(),
        ));
        let label = &object.symbols[piece.labels[0].index()];
        let symbol = o.push_symbol(Symbol::new(
            label.name.clone(),
            0,
            SectionNumber::Section(id),
            label.kind,
            StorageClass::STATIC,
        ));
        copy_at[i] = pieces.len();
        pieces.push((i, id, symbol));
    }
    let mut exact = HashMap::default();
    let mut by_contents = HashMap::default();
    for (i, c) in s.copies.iter().enumerate() {
        exact.insert((c.member, c.node), i);
        by_contents
            .entry(contents(parsed, c.member, c.node))
            .or_insert(i);
    }
    let copies = Copies {
        parsed,
        placements: &placements,
        copy_at: &copy_at,
        pieces: &pieces,
        exact,
        by_contents,
    };

    // Relocations: inside a unit, to its own symbols; to a local it
    // reaches, to the copy's; outside, by name, to a symbol defined here or
    // to an undefined external.
    let mut names = Names {
        defined,
        undefined: HashMap::default(),
        weak: HashMap::default(),
    };
    for (k, &(m, u)) in placements.iter().enumerate() {
        let object = objects.get(m);
        let unit = &parsed[m].facts.units[u];
        for &id in &unit.sections {
            let Some(&new) = placed[k].sections.get(&id.0) else {
                continue;
            };
            let mut relocations = Vec::with_capacity(object.sections[id.index()].relocations.len());
            for r in &object.sections[id.index()].relocations {
                let symbol = match placed[k].symbols.get(&r.symbol.0) {
                    Some(&inside) => inside,
                    None => match copies.local(m, unit.edges(), r.symbol, &placed) {
                        Some(copy) => copy,
                        None => names.outside(&mut o, object, &object.symbols[r.symbol.index()]),
                    },
                };
                relocations.push(Relocation {
                    offset: debug.offset(k, id, r.offset),
                    symbol,
                    kind: r.kind,
                });
            }
            o.sections[new.index()].relocations = relocations;
        }
    }
    for &(i, id, _) in &pieces {
        let c = &s.copies[i];
        let locals::Node::Piece(p) = c.node else {
            continue;
        };
        let object = objects.get(c.member);
        let piece = &parsed[c.member].facts.pieces[p as usize];
        let source = &object.sections[piece.section.index()];
        let mut relocations = Vec::with_capacity(piece.relocations.len());
        for &ri in &piece.relocations {
            let r = &source.relocations[ri as usize];
            let symbol = match copies.local(c.member, &piece.edges, r.symbol, &placed) {
                Some(copy) => copy,
                None => names.outside(&mut o, object, &object.symbols[r.symbol.index()]),
            };
            relocations.push(Relocation {
                offset: r.offset - piece.start,
                symbol,
                kind: r.kind,
            });
        }
        o.sections[id.index()].relocations = relocations;
    }
    let table_fields = tables::place(
        &mut o,
        &placements,
        parsed,
        objects,
        &placed,
        &mut |o, k, old| {
            let (m, u) = placements[k];
            let object = objects.get(m);
            match copies.local(m, parsed[m].facts.units[u].edges(), old, &placed) {
                Some(copy) => copy,
                None => names.outside(o, object, &object.symbols[old.index()]),
            }
        },
    );
    debug.finish(&mut o, m0, name);
    if moved_names == MovedNames::Commons {
        referred_commons(&mut o, s, parsed);
    }
    o.push_symbol(Symbol::new(
        Name::new(anchor.to_vec()),
        0,
        SectionNumber::Absolute,
        0,
        StorageClass::EXTERNAL,
    ));
    if o.sections.len() > MAX_REGULAR_SECTIONS {
        o.set_format(Format::BigObj)
            .expect("a new object converts to big-obj");
    }
    tables::finish(&mut o, &table_fields);
    // Section checksums as cl writes them, when the members it is made of
    // have them (link.exe hashes the sections of a member without them at
    // each link that reads it).
    if chks("synth")
        && s.units.iter().any(|&(m, _)| {
            objects
                .get(m)
                .sections
                .iter()
                .any(|x| x.name.as_bytes() == b".chks64")
        })
    {
        add_checksums(&mut o);
    }
    o.sync_section_definitions();
    o.write_skeleton(HOLE)
        .expect("a synthesized member fits its format")
}

/// Under [`MovedNames::Commons`]: each name a synthesized member `o` only
/// refers to, which every member that gave it copies defines in a COMDAT,
/// becomes a common symbol of size 1 (a definition that never wins over a
/// real one). link.exe relinks a module read again that only refers to a
/// COMDAT in full whenever the index names another member than the one
/// whose copy the image uses ("multiple definitions found"); a module that
/// defines the name is spared. A link loads a synthesized member only
/// through a giver's anchor, and each giver defines the name, by a copy of
/// its own or a common its synthesized member's copy stands behind, so a
/// real definition is always there.
fn referred_commons(o: &mut Object<'_>, s: &Synth, parsed: &[Parsed<'_>]) {
    let mut every: Option<turbonop_hash::Set<&[u8]>> = None;
    for &g in &s.givers {
        let names: turbonop_hash::Set<&[u8]> = parsed[g]
            .facts
            .units
            .iter()
            .flat_map(|u| u.externals.iter().map(AsRef::as_ref))
            .collect();
        every = Some(match every {
            None => names,
            Some(e) => e.intersection(&names).copied().collect(),
        });
    }
    let Some(every) = every else { return };
    let mut changed = false;
    for sym in &mut o.symbols {
        if sym.is_external()
            && sym.section == SectionNumber::Undefined
            && sym.value == 0
            && every.contains(sym.name.as_bytes())
        {
            sym.value = 1;
            changed = true;
        }
    }
    if changed {
        o.forget_layout();
    }
}

/// Where a synthesized member's copies of locals went.
struct Copies<'c, 'p, 'a> {
    parsed: &'p [Parsed<'a>],
    /// What is placed as a unit (member, unit).
    placements: &'c [(usize, usize)],
    /// Each copy's placement (a local unit) or position in `pieces`.
    copy_at: &'c [usize],
    /// The pieces made: (copy, section, symbol).
    pieces: &'c [(usize, SectionId, SymbolId)],
    /// Each copy by (member, node), and by contents.
    exact: HashMap<(usize, locals::Node), usize>,
    by_contents: HashMap<(u8, u128), usize>,
}

impl Copies<'_, '_, '_> {
    /// The symbol here for member `m`'s local `target`, which a placed
    /// unit or a piece copied reaches through `edges`, if it is one.
    fn local(
        &self,
        m: usize,
        edges: &[locals::Edge],
        target: SymbolId,
        placed: &[Placed],
    ) -> Option<SymbolId> {
        let e = edges.iter().find(|e| e.symbol == target)?;
        let i = self.find(m, e.node)?;
        match e.node {
            locals::Node::Unit(_) => {
                let k = self.copy_at[i];
                let (cm, cu) = self.placements[k];
                let source = *self.parsed[cm].facts.units[cu]
                    .symbols
                    .get(e.position as usize)?;
                placed[k].symbols.get(&source.0).copied()
            }
            locals::Node::Piece(_) => Some(self.pieces[self.copy_at[i]].2),
        }
    }

    /// The copy that stands for member `m`'s `node`: its own, or (under
    /// `merge`) one with the same contents.
    fn find(&self, m: usize, node: locals::Node) -> Option<usize> {
        if let Some(&i) = self.exact.get(&(m, node)) {
            return Some(i);
        }
        self.by_contents
            .get(&contents(self.parsed, m, node))
            .copied()
    }
}

/// What `merge` makes one copy of: a local's kind and contents.
fn contents(parsed: &[Parsed<'_>], m: usize, node: locals::Node) -> (u8, u128) {
    let f = &parsed[m].facts;
    match node {
        locals::Node::Unit(v) => (1, f.units[v as usize].structural()),
        locals::Node::Piece(p) => (2, f.pieces[p as usize].closure),
    }
}
/// Where one unit's sections and symbols went in a synthesized member, by
/// their numbers in the member they came from.
struct Placed {
    sections: HashMap<u32, SectionId>,
    symbols: HashMap<u32, SymbolId>,
}

/// The symbols a synthesized member names things outside its units by.
struct Names {
    /// External symbols defined here, by name.
    defined: HashMap<Vec<u8>, SymbolId>,
    /// Undefined externals and weak externals made here, by name.
    undefined: HashMap<Vec<u8>, SymbolId>,
    weak: HashMap<Vec<u8>, SymbolId>,
}

impl Names {
    /// A symbol by name: defined here, or an undefined external.
    fn by_name(&mut self, o: &mut Object<'_>, name: &[u8], kind: u16) -> SymbolId {
        if let Some(&d) = self.defined.get(name) {
            return d;
        }
        *self.undefined.entry(name.to_vec()).or_insert_with(|| {
            o.push_symbol(Symbol::new(
                Name::new(name.to_vec()),
                0,
                SectionNumber::Undefined,
                kind,
                StorageClass::EXTERNAL,
            ))
        })
    }

    /// The symbol here for `target`, a symbol of `object` outside the
    /// units: by name, or a weak external made again here, its default by
    /// name.
    fn outside(
        &mut self,
        o: &mut Object<'_>,
        object: &Object<'_>,
        target: &Symbol<'_>,
    ) -> SymbolId {
        let Some((search, default)) = units::weak_default(object, target) else {
            return self.by_name(o, target.name.as_bytes(), target.kind);
        };
        let name = target.name.as_bytes();
        if let Some(&w) = self.weak.get(name) {
            return w;
        }
        // (A library folded before: its aliases' default, in the new form.)
        let default = if default == LEGACY_ALIAS_DEFAULT {
            alias_default(object.machine)
        } else {
            default
        };
        let tag = self.by_name(o, default, 0);
        let mut w = Symbol::new(
            Name::new(name.to_vec()),
            0,
            SectionNumber::Undefined,
            target.kind,
            StorageClass::WEAK_EXTERNAL,
        );
        w.aux = Aux::WeakExternal(WeakExternal { tag, search });
        let id = o.push_symbol(w);
        self.weak.insert(name.to_vec(), id);
        id
    }
}

fn section_symbol(name: &[u8], id: SectionId, def: SectionDefinition) -> Symbol<'static> {
    let mut s = Symbol::new(
        Name::new(name.to_vec()),
        0,
        SectionNumber::Section(id),
        0,
        StorageClass::STATIC,
    );
    s.aux = Aux::Section(def);
    s
}

#[cfg(test)]
#[path = "rewrite_incremental_tests.rs"]
mod incremental_tests;
#[cfg(test)]
#[path = "rewrite_loose_tests.rs"]
mod loose_tests;
#[cfg(test)]
#[path = "rewrite_sections_tests.rs"]
mod sections_tests;
#[cfg(test)]
#[path = "rewrite_tests.rs"]
mod tests;

/// `TURBOLIB_FOLD_FILTER=mask:value` (hex), read once: a debugging aid
/// that folds only the groups whose first copy's identity has
/// `identity & mask == value`, to bisect which folds a problem comes of.
fn fold_filter() -> Option<(u128, u128)> {
    static FILTER: std::sync::OnceLock<Option<(u128, u128)>> = std::sync::OnceLock::new();
    *FILTER.get_or_init(|| {
        let text = std::env::var("TURBOLIB_FOLD_FILTER").ok()?;
        let (mask, value) = text.split_once(':')?;
        Some((
            u128::from_str_radix(mask, 16).ok()?,
            u128::from_str_radix(value, 16).ok()?,
        ))
    })
}

/// `TURBOLIB_FOLD_ONLY=<file>`, read once: a debugging aid that folds only
/// the groups one of whose names is a line of the file.
fn fold_only() -> Option<&'static std::collections::HashSet<Vec<u8>>> {
    static ONLY: std::sync::OnceLock<Option<std::collections::HashSet<Vec<u8>>>> =
        std::sync::OnceLock::new();
    ONLY.get_or_init(|| {
        let path = std::env::var_os("TURBOLIB_FOLD_ONLY")?;
        let text = std::fs::read(path).ok()?;
        Some(
            text.split(|&b| b == b'\n')
                .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
                .filter(|l| !l.is_empty())
                .collect(),
        )
    })
    .as_ref()
}
