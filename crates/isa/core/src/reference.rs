//! References: what an operand (or a datum) names, symbolically, and which
//! value of it it holds.
//!
//! An operation (see [`Encode`](crate::Encode)) holds no addresses: a
//! branch's target, a RIP-relative datum, an import's slot, an absolute
//! address a relocation covers, a WebAssembly function's index, an MSIL
//! token are each a [`Reference`]: its [`Referent`] (what it names,
//! strongly typed), an addend, its [`Relation`] (which value of the
//! referent: its address, its RVA, its GOT slot, ...), and its [`Part`]
//! (all of the value, or the bits of it a field holds).
//!
//! Two kinds of handle name referents:
//!
//! - **Ids** ([`Label`], [`DataId`], [`SectionId`], [`SymbolId`],
//!   [`ImportId`]) are handles into tables the layer above (the program
//!   model, an assembler's caller) owns: they mean nothing on their own.
//! - **Indices** ([`FunctionIndex`], [`TypeIndex`], ..., and
//!   [`MetadataToken`]) are a container's own numbers (a WebAssembly
//!   module's index spaces, .NET's metadata tokens): instructions encode
//!   them as they are.
//!
//! Each is its own type, so one can't be passed for another.

macro_rules! handle {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub u32);
    };
}

handle! {
    /// A point in code: an instruction, a block, a function's entry
    /// (an id: the caller's table says where).
    Label
}

handle! {
    /// A data object: a string, a table, a global, raised from a section
    /// (an id).
    DataId
}

handle! {
    /// A section (an id).
    SectionId
}

handle! {
    /// A symbol defined elsewhere: an external, or one the linker defines
    /// (`_gp`, `.TOC.`, `__tls_index`) (an id).
    SymbolId
}

handle! {
    /// An imported function or datum: its slot, GOT entry, or stub (an
    /// id).
    ImportId
}

handle! {
    /// A function's index (WebAssembly's function index space).
    FunctionIndex
}

handle! {
    /// A type's index (a signature, a class).
    TypeIndex
}

handle! {
    /// A global's index.
    GlobalIndex
}

handle! {
    /// A table's index.
    TableIndex
}

handle! {
    /// A memory's index.
    MemoryIndex
}

handle! {
    /// A local's index.
    LocalIndex
}

handle! {
    /// An argument's index.
    ArgumentIndex
}

handle! {
    /// A data segment's index.
    DataSegmentIndex
}

handle! {
    /// An element segment's index.
    ElementSegmentIndex
}

handle! {
    /// An exception tag's index.
    TagIndex
}

handle! {
    /// A field's index.
    FieldIndex
}

handle! {
    /// A string's index.
    StringIndex
}

handle! {
    /// A constant pool entry's index.
    ConstantIndex
}

handle! {
    /// A .NET metadata token: its table in its top byte, its row below.
    MetadataToken
}

impl MetadataToken {
    /// Its table's number.
    #[inline]
    pub const fn table(self) -> u8 {
        (self.0 >> 24) as u8
    }

    /// Its row (from 1; 0 is no row).
    #[inline]
    pub const fn row(self) -> u32 {
        self.0 & 0x00FF_FFFF
    }
}

/// What a reference names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Referent {
    /// The image itself: its base (`__ImageBase`, `__mh_execute_header`).
    Image,
    /// A point in code.
    Label(Label),
    /// A data object.
    Data(DataId),
    /// A section.
    Section(SectionId),
    /// A symbol defined elsewhere.
    Symbol(SymbolId),
    /// An import.
    Import(ImportId),
    /// A function, by index.
    Function(FunctionIndex),
    /// A type, by index.
    Type(TypeIndex),
    /// A global, by index.
    Global(GlobalIndex),
    /// A table, by index.
    Table(TableIndex),
    /// A memory, by index.
    Memory(MemoryIndex),
    /// A local, by index.
    Local(LocalIndex),
    /// An argument, by index.
    Argument(ArgumentIndex),
    /// A data segment, by index.
    DataSegment(DataSegmentIndex),
    /// An element segment, by index.
    ElementSegment(ElementSegmentIndex),
    /// An exception tag, by index.
    Tag(TagIndex),
    /// A field, by index.
    Field(FieldIndex),
    /// A string, by index.
    String(StringIndex),
    /// A constant pool's entry, by index.
    Constant(ConstantIndex),
    /// What a .NET metadata token names.
    Token(MetadataToken),
}

impl Referent {
    /// An index's (or token's) own number: what an instruction encodes for
    /// it, the container's number; `None` for an id (a label, a symbol,
    /// ...) and the image, which mean nothing on their own.
    #[inline]
    pub const fn number(self) -> Option<u32> {
        match self {
            Referent::Function(FunctionIndex(n))
            | Referent::Type(TypeIndex(n))
            | Referent::Global(GlobalIndex(n))
            | Referent::Table(TableIndex(n))
            | Referent::Memory(MemoryIndex(n))
            | Referent::Local(LocalIndex(n))
            | Referent::Argument(ArgumentIndex(n))
            | Referent::DataSegment(DataSegmentIndex(n))
            | Referent::ElementSegment(ElementSegmentIndex(n))
            | Referent::Tag(TagIndex(n))
            | Referent::Field(FieldIndex(n))
            | Referent::String(StringIndex(n))
            | Referent::Constant(ConstantIndex(n))
            | Referent::Token(MetadataToken(n)) => Some(n),
            Referent::Image
            | Referent::Label(_)
            | Referent::Data(_)
            | Referent::Section(_)
            | Referent::Symbol(_)
            | Referent::Import(_) => None,
        }
    }
}

/// How a thread-local variable is reached (the ELF models; COFF's is
/// [`Relation::SectionRelative`] in `.tls`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsAccess {
    /// Its offset from the thread pointer (local exec: `TPOFF`).
    LocalExec,
    /// The GOT slot holding that offset (initial exec: `GOTTPOFF`).
    InitialExec,
    /// The GOT pair `__tls_get_addr` takes (general dynamic: `TLSGD`).
    GeneralDynamic,
    /// The module's GOT pair (local dynamic: `TLSLD`).
    LocalDynamic,
    /// Its offset in its module's block (`DTPOFF`).
    ModuleOffset,
    /// Its TLS descriptor (`TLSDESC`).
    Descriptor,
}

/// Which value of a referent a reference holds (before its addend and
/// [`Part`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Relation {
    /// Where it is: absolute, or from the instruction's address (the
    /// field says which).
    Address,
    /// Where it is, from the image's base (its RVA: `ADDR32NB`).
    ImageRelative,
    /// Where it is, from its section's start (`SECREL`).
    SectionRelative,
    /// Its section's number (`SECTION`).
    SectionIndex,
    /// Where it is, less where another is: a jump table's entries, a
    /// Mach-O `SUBTRACTOR` pair, `.eh_frame`'s.
    Difference(Referent),
    /// Where its GOT slot is (`GOTPCREL`, a GOT page and offset).
    GotEntry,
    /// Where it is, from the GOT's (x86-32's `GOTOFF`).
    GotRelative,
    /// Where its PLT stub (or an import's thunk) is.
    ProcedureLinkage,
    /// Where it is, from the TOC pointer (PowerPC's `@toc`).
    TocRelative,
    /// Where it is, from the global pointer (MIPS's `$gp`: `GPREL`).
    GlobalPointerRelative,
    /// Its thread-local storage, so reached.
    Tls(TlsAccess),
    /// Its size (`SIZE32`).
    Size,
    /// Its index in its space (a WebAssembly index, an MSIL token): the
    /// referent's own number.
    Index,
    /// Where it is in the file: an image's file offset of the bytes it
    /// names (a debug directory entry's `PointerToRawData`).
    FileOffset,
}

/// Which bits of a reference's value a field holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Part {
    /// All of it.
    Whole,
    /// Its 4 KiB page, from the instruction's (ARM64's `adrp`,
    /// LoongArch's `pcalau12i`).
    Page,
    /// Its offset in its 4 KiB page (`:lo12:`).
    PageOffset,
    /// `width` bits from bit `shift`: `%hi` and `%lo`, `@ha`, `@h`, `@l`,
    /// `@higher`, `movw`/`movt`, `movz`/`movk`'s groups. `adjusted`: plus
    /// the sign of the bits below (`%hi`, `@ha`: the low part is added as
    /// signed). `checked`: the bits above must be the sign's (`movz`'s
    /// `G1`, not `G1_NC`).
    Bits {
        /// The lowest bit.
        shift: u8,
        /// How many bits.
        width: u8,
        /// Rounded for a signed low part added after.
        adjusted: bool,
        /// The value must fit.
        checked: bool,
    },
    /// The low 12 bits of what the `auipc` at the label computed (RISC-V's
    /// `%pcrel_lo`): this reference's referent is that instruction's.
    PcRelativeLow(Label),
}

/// How a reference is known.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Certainty {
    /// For certain: a relocation says so, or the field holds only
    /// addresses (a PC-relative one), or it was built so.
    #[default]
    Certain,
    /// Inferred: a number that falls where something is, in an image
    /// with no relocation to say it's an address. A transform may refuse
    /// to move what it might name.
    Inferred,
}

/// A value an operand (or a datum) holds, symbolically: its referent's
/// value as its relation says, plus its addend, of which its part.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reference {
    /// What it names.
    pub referent: Referent,
    /// Added to the referent's value.
    pub addend: i64,
    /// Which value of the referent.
    pub relation: Relation,
    /// Which bits of the value the field holds.
    pub part: Part,
    /// How it's known.
    pub certainty: Certainty,
}

impl Reference {
    /// `referent`'s value as `relation` says, plus `addend`, whole, for
    /// certain.
    #[inline]
    pub const fn new(referent: Referent, addend: i64, relation: Relation) -> Self {
        Reference {
            referent,
            addend,
            relation,
            part: Part::Whole,
            certainty: Certainty::Certain,
        }
    }

    /// `referent`'s address, plus `addend`.
    #[inline]
    pub const fn address(referent: Referent, addend: i64) -> Self {
        Self::new(referent, addend, Relation::Address)
    }

    /// `label`'s address.
    #[inline]
    pub const fn to(label: Label) -> Self {
        Self::address(Referent::Label(label), 0)
    }

    /// `referent`'s own number (an index, a token).
    #[inline]
    pub const fn index(referent: Referent) -> Self {
        Self::new(referent, 0, Relation::Index)
    }

    /// Its value with no resolver: an index's (or token's) own number
    /// ([`Referent::number`]) plus its addend, for [`Relation::Index`] of
    /// the whole value; `None` for any other. An encoder encodes such a
    /// reference whatever its resolver says, failing the resolver.
    #[inline]
    #[allow(clippy::cast_lossless)] // (`From` isn't const.)
    pub const fn own_value(&self) -> Option<i64> {
        match (self.referent.number(), self.relation, self.part) {
            (Some(n), Relation::Index, Part::Whole) => Some((n as i64).wrapping_add(self.addend)),
            _ => None,
        }
    }

    /// The same, of which `part`.
    #[inline]
    #[must_use]
    pub const fn part(mut self, part: Part) -> Self {
        self.part = part;
        self
    }

    /// The same, inferred.
    #[inline]
    #[must_use]
    pub const fn inferred(mut self) -> Self {
        self.certainty = Certainty::Inferred;
        self
    }
}
