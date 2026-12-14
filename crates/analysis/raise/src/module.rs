//! The module: a binary's sections of code and data, its symbols, and its
//! groups, every address in them a [`Reference`](turbonop_isa::Reference),
//! all named by typed handles.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_isa::{Label, SectionId, SymbolId};
use turbonop_isa_any::{AnyField, AnyIsa};
use turbonop_isa_code::{AnyCode, Data};

use crate::{coff, pe};

/// The program model: sections of code and data, symbols, and groups.
///
/// `SectionId(n)` is `sections[n]`, `SymbolId(n)` is `symbols[n]`; labels
/// are unique across the module ([`Module::label`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Module<'data> {
    /// The instruction set its code is (x64, ARM64, ...); `None` if it
    /// has none raised (no code, or a machine with no instruction set
    /// here).
    pub isa: Option<AnyIsa>,
    /// The sections, by [`SectionId`].
    pub sections: Vec<Section<'data>>,
    /// The symbols, by [`SymbolId`].
    pub symbols: Vec<Symbol<'data>>,
    /// COMDATs (and, later, ELF groups): their members and selection.
    pub groups: Vec<Group>,
    /// The number of the next new label.
    pub labels: u32,
    /// What the module doesn't interpret, kept for the round trip.
    /// Lowering starts from it.
    pub format: FormatData<'data>,
}

impl Module<'_> {
    /// A new label, unique in the module, not yet bound.
    pub fn label(&mut self) -> Label {
        let label = Label(self.labels);
        self.labels += 1;
        label
    }

    /// The section `id`.
    pub fn section(&self, id: SectionId) -> Option<&Section<'_>> {
        self.sections.get(id.0 as usize)
    }

    /// The symbol `id`.
    pub fn symbol(&self, id: SymbolId) -> Option<&Symbol<'_>> {
        self.symbols.get(id.0 as usize)
    }

    /// The machine it was raised from (COFF's numbering).
    pub fn machine(&self) -> turbonop_coff::Machine {
        match &self.format {
            FormatData::Coff(f) => f.object.machine,
            FormatData::Pe(f) => turbonop_coff::Machine(f.image.headers.machine),
        }
    }
}

/// One section.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Section<'data> {
    /// Its name.
    pub name: Cow<'data, [u8]>,
    /// What it holds.
    pub kind: SectionKind,
    /// Its alignment, in bytes; 0 if it doesn't say.
    pub alignment: u32,
    /// The format's characteristics or flags, verbatim (COFF's
    /// `IMAGE_SCN_*`; its alignment bits are [`alignment`](Self::alignment)'s).
    pub flags: u64,
    /// Its contents.
    pub contents: Contents,
    /// What of it the module doesn't interpret.
    pub format: SectionFormat<'data>,
}

/// What a section holds, as its name and flags say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionKind {
    /// Code.
    Code,
    /// Data, writable.
    Data,
    /// Data, read-only.
    ReadOnly,
    /// Data with no bytes in the file (`.bss`).
    Uninitialized,
    /// Debug information (`.debug$S`, `.debug$T`, ...).
    Debug,
    /// Unwind information (`.pdata`, `.xdata`).
    Unwind,
    /// Anything else: linker directives, metadata.
    Other,
}

/// A section's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contents {
    /// Code: machine instructions, labels, and data
    /// ([`turbonop_isa_code`]'s, behind [`turbonop_isa_any`]'s dispatch).
    Code(AnyCode),
    /// Bytes with references and labels in them (a pointer table,
    /// `.pdata`, CodeView records; code that isn't raised).
    Data(Data<AnyField>),
    /// No bytes, a size.
    Uninitialized(Uninitialized),
}

/// An uninitialized section's contents.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct Uninitialized {
    /// Its size.
    pub size: u64,
    /// The labels bound in it, and their offsets, sorted by offset.
    pub labels: Vec<(Label, u64)>,
}

/// One symbol.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol<'data> {
    /// Its name.
    pub name: Cow<'data, [u8]>,
    /// Who sees it.
    pub binding: Binding,
    /// Where it is.
    pub definition: Definition,
    /// What of it the module doesn't interpret.
    pub format: SymbolFormat<'data>,
}

/// Who sees a symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Binding {
    /// Its own object only.
    Local,
    /// Every object.
    Global,
    /// Every object, giving way to a global of the same name: and, if it
    /// is not defined, the symbol `default` is (a COFF weak external's).
    Weak {
        /// What it is if nothing defines it.
        default: Option<SymbolId>,
    },
}

/// Where a symbol is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Definition {
    /// At a label in a section: it moves with what follows the label.
    Label {
        /// The section.
        section: SectionId,
        /// The label.
        label: Label,
    },
    /// Elsewhere: another object defines it.
    Undefined,
    /// Common: the linker allocates it.
    Common {
        /// Its size.
        size: u64,
        /// Its alignment (0: the format's default).
        alignment: u32,
    },
    /// An absolute value.
    Absolute(u64),
    /// None the module models: the format's own (COFF's `.file` and
    /// other debug symbols, a section number past the last), kept in its
    /// [`format`](Symbol::format).
    Format,
}

/// A COMDAT: sections the linker keeps or drops together, choosing one
/// copy among objects.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Group {
    /// How the linker chooses among copies.
    pub selection: Selection,
    /// The symbol it's chosen by (COFF's COMDAT symbol), if there is one.
    pub symbol: Option<SymbolId>,
    /// Its sections: the COMDAT section, then those associated with it
    /// (`.pdata`, `.xdata`, `.debug$S`, ...).
    pub sections: Vec<SectionId>,
}

/// How the linker chooses among a COMDAT's copies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Selection {
    /// More than one is an error.
    NoDuplicates,
    /// Any one.
    Any,
    /// Any one; they must be the same size.
    SameSize,
    /// Any one; they must be the same, byte for byte.
    ExactMatch,
    /// The largest.
    Largest,
    /// The newest.
    Newest,
}

/// What a module doesn't interpret: the format's headers and layout.
// (One per module: the variants' sizes don't matter.)
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatData<'data> {
    /// A COFF object's.
    Coff(coff::ObjectFormat<'data>),
    /// A PE image's.
    Pe(pe::ImageFormat<'data>),
}

/// What a section the module doesn't interpret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SectionFormat<'data> {
    /// Made in the module: lowered with the format's defaults.
    New,
    /// A COFF section's.
    Coff(coff::SectionFormat<'data>),
    /// A piece of a PE image's.
    Pe(pe::PieceFormat<'data>),
}

/// What of a symbol the module doesn't interpret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SymbolFormat<'data> {
    /// Made in the module: lowered with the format's defaults.
    New,
    /// A COFF symbol's: its record as read.
    Coff(coff::SymbolFormat<'data>),
    /// A PE image's symbol: where in its PDB it came from.
    Pe(pe::SymbolFormat),
}
