//! PE images: raised into a [`Module`](crate::Module) from the image, its
//! PDB, and the PDB's FIXUP stream (tier A of docs/raising-images.md), and
//! lowered back. x64 and ARM64 (with its range-extension thunks, dropped
//! at raise and made again at lowering).
//!
//! - [`struct@Debug`]: what raising reads from the PDB: the FIXUP stream's
//!   records, the section contributions and their modules, and the
//!   publics, procedures, and data symbols ([`Debug::read`]).
//! - [`raise`]: each section contribution a piece (a module
//!   [`Section`](crate::Section)), and the bytes no contribution covers
//!   pieces of their own; each FIXUP record a reference, its addend read
//!   from the bytes and its referent the record's target; code pieces
//!   disassembled with a symbolizer that answers from those references,
//!   as for objects; the PDB's symbols bound to labels; and the tables
//!   the format defines that FIXUP doesn't cover (the debug directory's
//!   other entries, exports, resources) read as references. It is checked
//!   as it goes: every base relocation's site holds an absolute reference,
//!   every reference's site holds its target plus its addend, and every
//!   PC-relative operand that leaves its piece has a reference.
//! - [`lower`]: the pieces laid out in order in their output sections,
//!   each at its alignment with the section's fill byte between; code
//!   assembled from its original lengths; every reference patched; and
//!   the derived tables made again (base relocations, `.pdata` and the
//!   guard tables sorted, the data directories and header sizes, the
//!   checksum). A module raised and not changed lowers to the image it
//!   was raised from, byte for byte.
//!
//! Carried and derived: a table that is data with references (imports,
//! the load config, TLS, the debug directory, exports, resources, `.xdata`
//! and the EH tables) is a piece and moves like any data. A table computed
//! from the module is derived at lowering: the base relocations (an output
//! section of their own, [`OutputContents::BaseRelocations`]), `.pdata`
//! and the guard tables (pieces whose entries are sorted,
//! [`PieceFormat::sort`]), the data directories ([`DirectoryFormat`]), the
//! header sizes, and the checksum.

mod debug;
mod freedom;
mod functions;
mod infer;
mod lower;
mod pdb;
mod pin;
mod raise;
mod thunks;
mod value;

pub use debug::{Contribution, Debug, DebugSymbol, DebugSymbolKind};
pub use freedom::{Freedom, freedom};
pub use functions::{
    ImageFunctions, ImageKeep, LoweredFunctions, ModuleDebug, PinnedLowering, read_modules,
};
pub use infer::{
    Confidence, Inference, Inferred, JumpTable, Score, ScoreLine, Source, Tier, infer,
    inferred_references, jump_table_shapes, raise_inferred, score,
};
pub use lower::{
    Fit, LabelPlace, Lowered, OVERFLOW, Relocation, SortedPiece, can_overflow, fit, lower,
    lower_pieces, overflow, overflow_data,
};
pub use pdb::{
    FixupCounts, FixupError, PdbError, WithPdb, address_map, fixups, identify, with_pdb,
    with_pdb_functions,
};
pub use pin::{MoveError, PinReason, Pinning, Trust, pin, raise_for_moving};
pub use raise::{raise, references};

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_isa::{Certainty, Reference, Relation};
use turbonop_pe_image::model;

pub use crate::code::KindChoice;

/// What of an image a module doesn't interpret: its headers and section
/// table as the format model holds them, each output section's fill and
/// what it holds, and where the data directories and the entry point
/// point, as references.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageFormat<'data> {
    /// The image as the format model read it, every section's bytes taken
    /// out: lowering starts from its headers, its DOS stub and Rich
    /// header, and its overlay.
    pub image: model::Image<'data>,
    /// The output sections, by the image's section order.
    pub outputs: Vec<OutputSection>,
    /// The entry point, if the image has one.
    pub entry: Option<Reference>,
    /// The data directories, by index.
    pub directories: Vec<DirectoryFormat>,
    /// The PDB's modules' names, by index: what each piece's
    /// [`module`](PieceFormat::module) names.
    pub modules: Vec<Cow<'data, [u8]>>,
    /// Whether the image is relocatable (it has base relocations), so
    /// that each absolute reference is given one.
    pub relocatable: bool,
    /// The TLS template's start and end (`ImageRelative` references), if
    /// the image has a TLS directory: a section offset (`SECREL`) of a
    /// thread-local is from the template's start, wherever its groups
    /// were merged, as link.exe has it.
    pub tls: Option<(Reference, Reference)>,
    /// Whether a table lowering sorts (the exception directory, a guard
    /// table) is more than one piece (a PDB's contributions cut it), so
    /// that only each piece's entries are sorted: lowering then keeps the
    /// pieces in their order, placing none past a pinned one.
    pub unsorted_tables: bool,
    /// Whether the image may move anywhere (`DYNAMIC_BASE`) and no field a
    /// base relocation patches crosses a page in it: link.exe moves a
    /// piece on until none of its does, and lowering places pieces so.
    pub pages_uncrossed: bool,
    /// ARM64: whether the image had room for range-extension thunks after
    /// its pieces of code that branch out of themselves (link.exe's, under
    /// `/DEBUG`, once the code is 32 KB); `None` if it had no such piece,
    /// or not the code for them, so that lowering follows link.exe's rule.
    pub thunk_rooms: Option<bool>,
}

/// One output section of an image: its header is the
/// [`ImageFormat::image`]'s.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OutputSection {
    /// The byte between its pieces: `0xCC` in code, 0 in data.
    pub fill: u8,
    /// What it holds.
    pub contents: OutputContents,
}

/// What an output section holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputContents {
    /// The pieces whose [`output`](PieceFormat::output) it is, in the
    /// module's order.
    Pieces,
    /// The base relocations: derived from every absolute reference.
    BaseRelocations,
}

/// Where a data directory points.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryFormat {
    /// Nowhere: its address and size are kept as they were (zero, or
    /// what nothing in the image holds).
    Kept(model::Directory),
    /// A range of the image: from where `start` resolves to, up to where
    /// `end` does (`ImageRelative` references).
    Range {
        /// Its first byte.
        start: Reference,
        /// Its end.
        end: Reference,
    },
    /// The base relocations' output section, all of it.
    BaseRelocations,
    /// The certificate table: a file offset and a size, kept, and dropped
    /// when the image is lowered changed.
    Certificate(model::Directory),
}

/// What of a piece of an image the module doesn't interpret: where it was,
/// and where it came from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PieceFormat<'data> {
    /// Its output section's index in the image's section table.
    pub output: u16,
    /// Its RVA in the image it was raised from.
    pub rva: u32,
    /// Its size there.
    pub size: u32,
    /// Its contributing module, by index into
    /// [`ImageFormat::modules`]; `None` for bytes no contribution covers.
    pub module: Option<u16>,
    /// Its grouped section's name (`.text$mn`, `.CRT$XCU`), where the
    /// image's POGO debug entry names one.
    pub group: Option<Cow<'data, [u8]>>,
    /// Its entries' order, if lowering sorts them.
    pub sort: Option<Sort>,
    /// The relocation types its references had where the map would choose
    /// another: what the FIXUP stream said.
    pub kinds: Vec<KindChoice>,
    /// Whether lowering keeps it at its RVA ([`rva`](Self::rva)), whatever
    /// moves around it: tiers B and C pin what something they couldn't
    /// account for may point into ([`pin`]). Its size can't change.
    pub pinned: bool,
}

/// How a piece's entries are sorted at lowering: by the 32-bit value
/// (an RVA) each starts with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sort {
    /// Each entry's size.
    pub stride: u32,
    /// What it is.
    pub table: SortedTable,
}

/// Which table a sorted piece is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SortedTable {
    /// `.pdata`.
    RuntimeFunctions,
    /// The guard CF function table.
    GuardFunctions,
    /// The guard address-taken IAT entry table.
    GuardAddressTakenImports,
    /// The guard long jump target table.
    GuardLongJumpTargets,
    /// The guard EH continuation table.
    GuardEhContinuations,
    /// x86's SafeSEH table: the RVAs of the image's exception handlers
    /// (the load config's `SEHandlerTable`).
    SafeSehHandlers,
}

/// What of a symbol of an image the module doesn't interpret: where in
/// the PDB it came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SymbolFormat {
    /// What it is.
    pub kind: SymbolKind,
    /// Its RVA in the image it was raised from.
    pub rva: u32,
}

/// Where a symbol of an image came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SymbolKind {
    /// The PDB's.
    Debug(DebugSymbolKind),
    /// A FIXUP record's target no symbol of the PDB names: nameless.
    Target {
        /// The record's flags (function, label).
        flags: u16,
    },
    /// The image's base (`__ImageBase`): RVA 0, the headers.
    ImageBase,
}

/// A reference an image's raise found, before its module is made: from a
/// record (the FIXUP stream's, or one inferred in its form) or from a table
/// the format defines.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ImageReference {
    /// Its field's RVA.
    pub site: u32,
    /// Its field's size.
    pub width: u32,
    /// The RVA of what it names, without the addend.
    pub target: u32,
    /// Its addend, as an object's bytes would hold it.
    pub addend: i64,
    /// Its record's COFF relocation type; 0 for a table's.
    pub kind: u16,
    /// Its relation.
    pub relation: Relation,
    /// Whether it was inferred.
    pub certainty: Certainty,
    /// Whether it is a table's the raise read itself (exports, resources,
    /// the debug directory, the guard tables), not a record's.
    pub table: bool,
}
