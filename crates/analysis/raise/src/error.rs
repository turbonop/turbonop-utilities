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
        }
    }
}

impl core::error::Error for LowerError {}
