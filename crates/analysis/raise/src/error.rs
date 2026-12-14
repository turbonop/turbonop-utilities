//! Why raising or lowering failed.

use core::fmt;

use turbonop_coff::{FileKind, Machine};
use turbonop_isa::{Part, Relation, SectionId};
use turbonop_isa_any::AnyField;
use turbonop_isa_code::{AssembleError, DataField};

/// Why an object couldn't be raised.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RaiseError {
    /// It didn't read.
    Read(turbonop_core::Error),
    /// It's an object the format model keeps as bytes: an import object,
    /// a `/GL` (LTCG) object, another anonymous object.
    Opaque(FileKind),
    /// It has relocations, but its machine has no relocation map.
    Machine(Machine),
    /// A relocation can't be raised.
    Relocation {
        /// The section's.
        section: SectionId,
        /// Its offset in the section.
        offset: u32,
        /// Its type.
        kind: u16,
        /// Its machine (to name the type).
        machine: Machine,
        /// Why.
        problem: RelocationProblem,
    },
    /// An image raising doesn't support (yet, or in tier A).
    Unsupported(Unsupported),
    /// Part of an image can't be raised: at an RVA, and why.
    Image {
        /// Where.
        rva: u32,
        /// Why.
        problem: ImageProblem,
    },
}

/// An image raising doesn't support.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Unsupported {
    /// Its machine: only x64 is raised (ARM64 comes in 8.6.4, x86 in
    /// 8.6.6).
    Machine(Machine),
    /// The PDB describes another machine's image.
    DebugMachine(Machine),
    /// Its PDB has no FIXUP stream: tier A needs `/DEBUGTYPE:FIXUP`.
    NoFixups,
    /// A `/clr` or IL-only image (it has a COM descriptor).
    Clr,
    /// An ARM64EC or ARM64X image (it has hybrid metadata).
    Hybrid,
    /// It has a dynamic value relocation table.
    DynamicRelocations,
    /// XFG: its hashes before functions aren't modelled yet.
    Xfg,
    /// Its base relocations don't fill an output section of their own.
    BaseRelocations,
    /// A base relocation of a type other than `DIR64` and `HIGHLOW`.
    BaseRelocationType(u8),
}

/// Why part of an image can't be raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ImageProblem {
    /// A section contribution lies outside its section.
    ContributionOutside,
    /// Two section contributions overlap.
    ContributionsOverlap,
    /// A FIXUP record's type has no mapping, or none an image holds.
    FixupType {
        /// The image's machine (to name the type).
        machine: Machine,
        /// The type.
        kind: u16,
    },
    /// A FIXUP record's site isn't in any piece, or its field runs past
    /// its piece.
    SiteOutside,
    /// A FIXUP record's site is in bytes the file doesn't hold.
    SiteUninitialized,
    /// A piece the file holds only the start of, its rest (zeros the
    /// file doesn't hold) longer than the whole file.
    PartlyHeld,
    /// Two references' fields overlap.
    FieldsOverlap,
    /// A reference's target isn't in any piece (nor the image's base).
    TargetOutside,
    /// A reference's target is inside a table whose entries lowering
    /// sorts.
    TargetInSortedTable,
    /// A reference's site doesn't hold its target plus a small addend: it
    /// points outside the image.
    SiteValue,
    /// Its addend doesn't fit its field as an object's would.
    Addend,
    /// A base relocation's site holds no absolute reference.
    BaseRelocationUnaccounted,
    /// An absolute reference has no base relocation, in an image that has
    /// them.
    NoBaseRelocation,
    /// A decoded PC-relative operand leaves its piece with no reference.
    PcRelativeUnaccounted,
    /// A table the format defines disagrees with the FIXUP record at the
    /// same site.
    TableDisagrees,
    /// A data directory points where no piece is.
    DirectoryOutside,
    /// A sorted table's entries don't fill its piece.
    SortedTable,
}

/// Why a relocation can't be raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RelocationProblem {
    /// Its type has no mapping.
    NoMapping,
    /// Its field isn't in the section's bytes.
    OutOfBounds,
    /// Its field overlaps another's.
    Overlaps,
    /// Its symbol doesn't exist.
    Symbol,
}

impl fmt::Display for RaiseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RaiseError::Read(e) => write!(f, "{e}"),
            RaiseError::Opaque(kind) => write!(f, "an opaque object ({kind:?})"),
            RaiseError::Machine(m) => write!(f, "no relocation map for machine {:#06x}", m.0),
            RaiseError::Relocation {
                section,
                offset,
                kind,
                machine,
                problem,
            } => {
                write!(f, "section {} at {offset:#x}: relocation ", section.0 + 1)?;
                match turbonop_coff::relocation::name(*machine, *kind) {
                    Some(name) => write!(f, "{name}")?,
                    None => write!(f, "type {kind:#x}")?,
                }
                f.write_str(match problem {
                    RelocationProblem::NoMapping => " has no mapping",
                    RelocationProblem::OutOfBounds => " is past the section's bytes",
                    RelocationProblem::Overlaps => " overlaps another",
                    RelocationProblem::Symbol => " names no symbol",
                })
            }
            RaiseError::Unsupported(u) => match u {
                Unsupported::Machine(m) => write!(
                    f,
                    "machine {:#06x}: only x64 and ARM64 images are raised (x86 comes in 8.6.6)",
                    m.0
                ),
                Unsupported::DebugMachine(m) => {
                    write!(f, "the PDB is for machine {:#06x}, not the image's", m.0)
                }
                Unsupported::NoFixups => f.write_str(
                    "the PDB has no FIXUP stream: raising an image needs /DEBUGTYPE:CV,FIXUP",
                ),
                Unsupported::Clr => {
                    f.write_str("a /clr or IL-only image (it has a COM descriptor)")
                }
                Unsupported::Hybrid => f.write_str("an ARM64EC or ARM64X image"),
                Unsupported::DynamicRelocations => {
                    f.write_str("an image with a dynamic value relocation table")
                }
                Unsupported::Xfg => {
                    f.write_str("an XFG image: its function hashes aren't modelled yet")
                }
                Unsupported::BaseRelocations => {
                    f.write_str("the base relocations don't fill an output section of their own")
                }
                Unsupported::BaseRelocationType(t) => {
                    write!(f, "a base relocation of type {t}")
                }
            },
            RaiseError::Image { rva, problem } => {
                write!(f, "RVA {rva:#x}: ")?;
                f.write_str(match problem {
                    ImageProblem::ContributionOutside => {
                        "a section contribution lies outside its section"
                    }
                    ImageProblem::ContributionsOverlap => "two section contributions overlap",
                    ImageProblem::FixupType { .. } => "a FIXUP record's type has no mapping",
                    ImageProblem::SiteOutside => "a FIXUP record's field isn't inside one piece",
                    ImageProblem::SiteUninitialized => {
                        "a FIXUP record's site has no bytes in the file"
                    }
                    ImageProblem::PartlyHeld => {
                        "a piece the file holds only the start of runs on past it further than the file is long"
                    }
                    ImageProblem::FieldsOverlap => "two references' fields overlap",
                    ImageProblem::TargetOutside => "a reference's target is in no piece",
                    ImageProblem::TargetInSortedTable => {
                        "a reference's target is inside a table lowering sorts"
                    }
                    ImageProblem::SiteValue => {
                        "the site doesn't hold its target plus an addend inside the image"
                    }
                    ImageProblem::Addend => "the addend doesn't fit its field",
                    ImageProblem::BaseRelocationUnaccounted => {
                        "a base relocation whose site holds no absolute reference"
                    }
                    ImageProblem::NoBaseRelocation => {
                        "an absolute reference with no base relocation"
                    }
                    ImageProblem::PcRelativeUnaccounted => {
                        "a PC-relative operand leaves its piece, and no FIXUP record names it"
                    }
                    ImageProblem::TableDisagrees => {
                        "a table the format defines disagrees with the FIXUP record there"
                    }
                    ImageProblem::DirectoryOutside => "a data directory points where no piece is",
                    ImageProblem::SortedTable => "a sorted table's entries don't fill its piece",
                })?;
                if let ImageProblem::FixupType { machine, kind } = problem {
                    match turbonop_coff::relocation::name(*machine, *kind) {
                        Some(name) => write!(f, " ({name})")?,
                        None => write!(f, " (type {kind:#x})")?,
                    }
                }
                Ok(())
            }
        }
    }
}

impl core::error::Error for RaiseError {}

impl From<turbonop_core::Error> for RaiseError {
    fn from(e: turbonop_core::Error) -> Self {
        RaiseError::Read(e)
    }
}

/// Why a module couldn't be lowered.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LowerError {
    /// A section has code, but the module has no instruction set.
    NoInstructionSet {
        /// Which.
        section: SectionId,
    },
    /// There are references, but the machine has no relocation map.
    NoMap,
    /// A section's code didn't assemble.
    Assemble {
        /// Which.
        section: SectionId,
        /// Why.
        error: AssembleError,
    },
    /// A reference the format can't relocate (v1: only to symbols).
    Referent {
        /// Its section.
        section: SectionId,
        /// Its field's offset.
        offset: u64,
    },
    /// No relocation type fills a field so.
    NoType {
        /// Its section.
        section: SectionId,
        /// Its field's offset.
        offset: u64,
        /// Its field.
        field: DataField<AnyField>,
        /// Its relation.
        relation: Relation,
        /// Its part.
        part: Part,
    },
    /// An addend doesn't fit its field.
    Addend {
        /// Its section.
        section: SectionId,
        /// Its field's offset.
        offset: u64,
        /// The relocation type.
        kind: u16,
    },
    /// A section is too large for the format.
    TooLarge {
        /// Which.
        section: SectionId,
    },
    /// A symbol's label isn't bound in its section.
    Label {
        /// The symbol's index.
        symbol: u32,
    },
    /// The object didn't write.
    Write(turbonop_core::Error),
    /// An order of a function's blocks isn't one: not each block once,
    /// the entry not first, or a pinned region split or reordered.
    Order {
        /// The function's index.
        function: usize,
    },
    /// Control must jump where it fell through, and the instruction set
    /// has no jump to add.
    NoJump,
    /// A displaced reference in an instruction doesn't take its new
    /// addend.
    Reference {
        /// The section.
        section: SectionId,
        /// The instruction's item.
        item: usize,
    },
    /// Metadata couldn't be regenerated, and keeping functions in their
    /// original order didn't help.
    Metadata,
    /// The module isn't of the format asked for.
    Format,
    /// A reference's value can't be written: its referent has no address,
    /// or the value doesn't fit its field.
    Value {
        /// Its section.
        section: SectionId,
        /// Its field's offset.
        offset: u64,
    },
    /// The pieces don't lay out as an image can be: a sorted table's
    /// entries don't fill it, an absolute reference lies in a sorted
    /// table, or the base relocations come before a section with absolute
    /// references.
    Layout,
    /// A pinned piece can't keep its RVA: what is before it in its
    /// section grew past it, or its section moved, or it grew into the
    /// next pinned piece.
    Pinned {
        /// Its RVA.
        rva: u32,
    },
}

impl fmt::Display for LowerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LowerError::NoInstructionSet { section } => {
                write!(f, "section {}: code, but no instruction set", section.0 + 1)
            }
            LowerError::NoMap => f.write_str("references, but no relocation map"),
            LowerError::Assemble { section, error } => {
                write!(f, "section {}: {error}", section.0 + 1)
            }
            LowerError::Referent { section, offset } => write!(
                f,
                "section {} at {offset:#x}: a reference no relocation can name",
                section.0 + 1
            ),
            LowerError::NoType {
                section,
                offset,
                field,
                relation,
                part,
            } => write!(
                f,
                "section {} at {offset:#x}: no relocation type for {field:?}, {relation:?}, {part:?}",
                section.0 + 1
            ),
            LowerError::Addend {
                section,
                offset,
                kind,
            } => write!(
                f,
                "section {} at {offset:#x}: the addend doesn't fit relocation type {kind:#x}",
                section.0 + 1
            ),
            LowerError::TooLarge { section } => {
                write!(f, "section {}: too large", section.0 + 1)
            }
            LowerError::Label { symbol } => {
                write!(f, "symbol {symbol}: its label isn't bound")
            }
            LowerError::Write(e) => write!(f, "{e}"),
            LowerError::Order { function } => {
                write!(f, "function {function}: not an order of its blocks")
            }
            LowerError::NoJump => f.write_str("a jump is needed, and the instruction set has none"),
            LowerError::Reference { section, item } => write!(
                f,
                "section {} item {item}: a displaced reference doesn't take its new addend",
                section.0 + 1
            ),
            LowerError::Metadata => f.write_str("metadata can't be regenerated"),
            LowerError::Format => f.write_str("the module isn't of this format"),
            LowerError::Value { section, offset } => write!(
                f,
                "section {} at {offset:#x}: a reference's value can't be written",
                section.0 + 1
            ),
            LowerError::Layout => f.write_str("the pieces don't lay out as an image"),
            LowerError::Pinned { rva } => write!(
                f,
                "RVA {rva:#x}: a pinned piece can't keep its place (what is before it grew past it)"
            ),
        }
    }
}

impl core::error::Error for LowerError {}
