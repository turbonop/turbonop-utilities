//! Layer 3: a module's code as functions of basic blocks ([`raise`]), and
//! the functions lowered back to code with their blocks in any order
//! ([`FunctionModule::lower`]). See docs/raising.md, *Functions and
//! blocks*.
//!
//! - **Functions** come from the object's symbols (function symbols,
//!   COMDAT leaders) and its `.pdata`, which names each function's start,
//!   end, and unwind information. Where these disagree, raising fails and
//!   says where ([`FunctionError`]).
//! - **Blocks** are split at branch targets, at what data refers to (jump
//!   tables), after terminators (calls included), and at every symbol.
//!   Each knows its terminator, its successors, and the block (or the
//!   function's end) it falls through to. Data inside a function (a jump
//!   table in `.text`) stays with the block it follows.
//! - **Pinned regions**: blocks that must stay together, in order: a
//!   function whose layout matters in ways the model can't see (an
//!   indirect jump whose targets aren't known, code that falls into
//!   bytes) is one region.
//! - **Metadata** each function owns is held as ranges over the module's
//!   data, for the steps that regenerate it: its `.pdata` entry, its
//!   unwind information, the handler data reachable from it, and its
//!   `.debug$S` procedure records and line tables.
//! - **Displaced references**: a reference to a symbol plus an addend
//!   that lands in code elsewhere than the symbol (`.pdata`'s end, a scope
//!   table's offsets, a jump table's entry by section and offset) is held
//!   by the label where it lands, so lowering writes the addend the new
//!   layout needs.
//!
//! Lowering places each function's blocks in the order given (the entry
//! first, pinned regions whole and in order), adding an unconditional jump
//! ([`AnyEncode::jump`](turbonop_isa_code::any::AnyEncode::jump)) wherever
//! control fell through to a block that is no longer next; branches that no
//! longer reach are widened by assembling's relaxation. In the original
//! order nothing is added, and the module lowers to the same bytes.

mod lower;
mod metadata;
mod raise;
mod rebuild;
mod shuffle;

use alloc::vec::Vec;
use core::ops::Range;

use turbonop_isa::{Label, SectionId, SymbolId};

use crate::module::Module;

pub use lower::{Lowered, item_offsets};
pub use raise::raise;
pub use rebuild::{KeepReason, Kept, OVERFLOW_TABLES, ProcedureMap, RebuiltProcedure};
pub use shuffle::{movable_units, shuffle, shuffle_placed};

/// A module raised to functions of blocks: its code sections' items, cut
/// into functions and blocks, and what lowering needs to place them.
#[derive(Clone, Debug)]
pub struct FunctionModule<'data> {
    /// The module. Its code sections hold their items as raised, with a
    /// label bound at each block's start and each function's end.
    pub module: Module<'data>,
    /// Each code section that has functions: its pieces in order.
    pub sections: Vec<CodeLayout>,
    /// The functions, in the order of their sections and offsets.
    pub functions: Vec<Function>,
    /// The references whose addends depend on the layout.
    pub displaced: Vec<DisplacedReference>,
}

/// A code section's items: functions, and the items between them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeLayout {
    /// The section.
    pub section: SectionId,
    /// Its pieces, in order; together, every item.
    pub pieces: Vec<Piece>,
}

/// A piece of a code section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Piece {
    /// Items outside every function (padding between functions, code no
    /// function covers), lowered where they are.
    Items(Range<usize>),
    /// A function, by its index in [`FunctionModule::functions`].
    Function(usize),
}

/// A function: its blocks, and the metadata it owns.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Function {
    /// Its section.
    pub section: SectionId,
    /// The symbols at its entry (a function symbol, a COMDAT's, MSVC's
    /// `$LN`), in the module's order; none if only `.pdata` names it.
    pub symbols: Vec<SymbolId>,
    /// Its entry: its first block's label.
    pub entry: Label,
    /// A label bound after its last item: its end.
    pub end: Label,
    /// Its items in the section's code, the end label included.
    pub items: Range<usize>,
    /// Its blocks, in their original order: the entry first.
    pub blocks: Vec<Block>,
    /// Its pinned regions: blocks that stay together, in order.
    pub regions: Vec<PinnedRegion>,
    /// Its `.pdata` entry and unwind information, if it has them.
    pub unwind: Option<Unwind>,
    /// Its `.debug$S` records.
    pub debug: DebugRecords,
}

impl Function {
    /// The blocks' original order: lowered so, the function's code is
    /// what it was.
    pub fn identity(&self) -> Vec<usize> {
        (0..self.blocks.len()).collect()
    }

    /// The index of the block labelled `label`.
    pub fn block(&self, label: Label) -> Option<usize> {
        self.blocks.iter().position(|b| b.label == label)
    }
}

/// What an order of a function's blocks must keep for its metadata to be
/// regenerated ([`FunctionModule::placements`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Placement {
    /// For each block, whether the next block must follow it: they hold
    /// one prolog or epilog between them (a prolog that calls
    /// `__chkstk`, an epilog a branch enters partway).
    pub glued: Vec<bool>,
    /// A block that must end the function: x64 code that runs off the
    /// function's end (a jump added after it would leave the function,
    /// which the unwinder takes as an epilog's).
    pub last: Option<usize>,
}

/// A basic block: instructions that run in order from its label, ended by
/// its terminator, and any data that follows them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// Its label, bound at its start.
    pub label: Label,
    /// Its items in the section's code: its label, its instructions, and
    /// data after them.
    pub items: Range<usize>,
    /// How control leaves its last instruction.
    pub terminator: Terminator,
    /// The blocks control may go to from it, by label: its branch's
    /// target, a jump table's targets, and the block it falls through to.
    pub successors: Vec<Label>,
    /// The label control falls through to after it, if it does: the next
    /// block's, or the function's end (it runs off the end).
    pub fall_through: Option<Label>,
    /// Its pinned region, by index in [`Function::regions`].
    pub region: Option<u32>,
    /// The data after its instructions (a jump table in `.text`), by
    /// item, and the alignment each keeps when the block moves.
    pub data: Vec<DataItem>,
}

/// Data in a block, after its instructions (where the compiler put it):
/// it moves with the block, and keeps its alignment through an
/// `Item::Align` before it whenever its section is laid out anew.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DataItem {
    /// The item, in the section's code.
    pub item: usize,
    /// The alignment it keeps: the largest power of two its original
    /// offset was a multiple of, at most 16.
    pub alignment: u32,
}

/// How control leaves a block.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Terminator {
    /// An unconditional direct jump: to a block, or out of the function
    /// (a tail call).
    Branch,
    /// A conditional direct branch: to its target, or on.
    ConditionalBranch,
    /// An indirect jump: through a jump table, a pointer (a tail call
    /// through an import), or a register.
    Indirect,
    /// A return (on, too, if conditional).
    Return,
    /// A call: control comes back and goes on.
    Call,
    /// No transfer: the next block starts here (a branch target, a
    /// symbol).
    FallThrough,
    /// A trap or halt (`int3`, `ud2`, `brk`): control goes nowhere.
    Trap,
}

/// Blocks that stay together, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PinnedRegion {
    /// The blocks, by index.
    pub blocks: Range<usize>,
    /// Why.
    pub reason: Pin,
}

/// Why blocks are pinned together.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Pin {
    /// An indirect jump whose targets aren't known: no jump table refers
    /// into the function, or bytes in it may be one whose entries are
    /// distances (which no relocation describes).
    IndirectJump,
    /// Control falls from an instruction into data or bytes.
    FallsIntoData,
    /// A branch lands inside an instruction or in data.
    BranchIntoInstruction,
    /// The function starts with data or bytes.
    StartsWithData,
    /// An instruction with a delay slot.
    DelaySlot,
    /// Data holds a distance to code in the section that no label
    /// describes: a jump table's entry relative to the table (clang's, in
    /// `.rdata`, by `REL32` to the section plus an addend that counts the
    /// entry's own place). Every function in the section is pinned, so
    /// that the section's layout stays as it is.
    Distance,
    /// The instruction set has no jump to add ([`AnyEncode::jump`](turbonop_isa_code::any::AnyEncode::jump)).
    NoJump,
}

/// A range of bytes of a section of data.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DataRange {
    /// The section.
    pub section: SectionId,
    /// Its first byte's offset.
    pub start: u32,
    /// The offset past its last byte.
    pub end: u32,
}

/// A function's `.pdata` entry and what it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unwind {
    /// The entry (x64: begin, end, and unwind information, 12 bytes;
    /// ARM64: begin, and unwind information or packed unwind data, 8).
    pub entry: DataRange,
    /// Its unwind information in `.xdata`, from where the entry names to
    /// the next label; `None` for ARM64's packed unwind data, in the entry.
    pub information: Option<DataRange>,
    /// Its exception handler, if the unwind information names one.
    pub handler: Option<Handler>,
}

/// An exception handler that unwind information names, and its data.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Handler {
    /// The handler's field: its image-relative address, in `.xdata`.
    pub field: DataRange,
    /// The handler (`__C_specific_handler`, `__CxxFrameHandler4`, ...), if
    /// the field refers to a symbol.
    pub symbol: Option<SymbolId>,
    /// The handler's data: from after the field to the unwind
    /// information's end, and every range of `.xdata` reachable from it by
    /// references (FuncInfo, its maps, try blocks, IP-to-state tables),
    /// each from where it is referred to to the next label.
    pub data: Vec<DataRange>,
}

/// A function's `.debug$S` records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DebugRecords {
    /// Each procedure record (`S_GPROC32`, `S_LPROC32`, their `_ID` and
    /// `_DPC` kinds) whose address refers to the function's entry,
    /// through the `S_END` that closes it.
    pub procedures: Vec<DataRange>,
    /// Each line table (`DEBUG_S_LINES` subsection) for the function.
    pub lines: Vec<DataRange>,
    /// x86: each frame data subsection (`DEBUG_S_FRAMEDATA`, its contents:
    /// the base, then the records) whose base is in the function's code,
    /// and the base as an offset from the entry. Its records' starts are
    /// offsets from the base.
    pub frames: Vec<(DataRange, u32)>,
    /// x86: each FPO record (`FPO_DATA`, in a `.debug$F` section) whose
    /// start is in the function's code, and that start as an offset from
    /// the entry.
    pub fpo: Vec<(DataRange, u32)>,
}

/// A reference to a symbol plus an addend that lands in code elsewhere
/// than the symbol: its addend is the distance between them, which a new
/// layout changes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DisplacedReference {
    /// Where the reference is.
    pub location: ReferenceLocation,
    /// The symbol it refers to.
    pub symbol: SymbolId,
    /// The label where it lands, in the symbol's section.
    pub target: Label,
    /// How far past the label.
    pub offset: u32,
}

/// Where a reference is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ReferenceLocation {
    /// In a section of data: its index among the data's references.
    Data {
        /// The section.
        section: SectionId,
        /// The reference's index.
        reference: usize,
    },
    /// In data in a code section: the item, and the reference's index
    /// among its references.
    CodeData {
        /// The section.
        section: SectionId,
        /// The item.
        item: usize,
        /// The reference's index.
        reference: usize,
    },
    /// In an instruction: the item, and its field's offset in it.
    Instruction {
        /// The section.
        section: SectionId,
        /// The item.
        item: usize,
        /// The field's offset from the instruction's start.
        field: u32,
    },
}

/// Why a module couldn't be raised to functions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FunctionError {
    /// A code section didn't assemble, or its instructions didn't decode
    /// where assembling put them.
    Layout {
        /// The section.
        section: SectionId,
    },
    /// A `.pdata` entry can't be read: its begin or end isn't a reference
    /// to code, its end isn't past its begin, its unwind information isn't
    /// in a section of data.
    Pdata {
        /// The `.pdata` section.
        section: SectionId,
        /// The entry's offset.
        offset: u32,
    },
    /// Two `.pdata` ranges overlap: the second's start is inside the
    /// first. (A function symbol inside a range is an extra entry: a
    /// block of that function, not a function.)
    Overlap {
        /// The code section.
        section: SectionId,
        /// The second's start.
        offset: u32,
    },
    /// A function starts or ends inside an instruction or data.
    Boundary {
        /// The code section.
        section: SectionId,
        /// Where.
        offset: u32,
    },
    /// An instruction's reference can't be written with another addend.
    Reference {
        /// The code section.
        section: SectionId,
        /// The instruction's offset.
        offset: u32,
    },
}

impl core::fmt::Display for FunctionError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FunctionError::Layout { section } => write!(
                f,
                "section {}: its code doesn't lay out as it assembles",
                section.0 + 1
            ),
            FunctionError::Pdata { section, offset } => write!(
                f,
                "section {} at {offset:#x}: a .pdata entry that names no function",
                section.0 + 1
            ),
            FunctionError::Overlap { section, offset } => write!(
                f,
                "section {} at {offset:#x}: a .pdata range starts inside another's",
                section.0 + 1
            ),
            FunctionError::Boundary { section, offset } => write!(
                f,
                "section {} at {offset:#x}: a function starts or ends inside an instruction",
                section.0 + 1
            ),
            FunctionError::Reference { section, offset } => write!(
                f,
                "section {} at {offset:#x}: an instruction's reference can't take another addend",
                section.0 + 1
            ),
        }
    }
}

impl core::error::Error for FunctionError {}
