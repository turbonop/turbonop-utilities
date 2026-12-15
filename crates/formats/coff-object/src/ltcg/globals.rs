//! `.cil$gl`, the global symbol table: a 30-byte header, then records one
//! after another, each led by a tag ([`tag`]), the linker directives last.
//! See docs/ltcg-il.md for each record's fields and the evidence for them.
//!
//! The records are walked in turn. Should one not be understood (a tag or
//! a field's value not seen before), what follows is still searched for
//! the functions' and variables' heads, as this reader did before it
//! walked them ([`Globals::walked`] says which).

use alloc::vec::Vec;
use turbonop_core::{Error, ErrorKind, Result, u32_le_at};

use super::{COMPRESSED_32, Reader, Types};

/// The records' tags.
pub mod tag {
    /// A variable (or a function's local) of a scalar type.
    pub const SCALAR: u8 = 0x01;
    /// A variable of an aggregate type (an array, a structure): as
    /// [`SCALAR`], with its alignment.
    pub const AGGREGATE: u8 = 0x02;
    /// A function declared (defined elsewhere, or not at all).
    pub const FUNCTION: u8 = 0x04;
    /// A `.cil$sy` stream's end.
    pub const END: u8 = 0x06;
    /// A local static (`.cil$sy`): a function's own name for a global.
    pub const LOCAL_STATIC: u8 = 0x07;
    /// A constant (`const` or `constexpr` with a value the IL keeps).
    pub const CONSTANT: u8 = 0x08;
    /// A section (`#pragma section`, `data_seg`, `code_seg`; the compiler's
    /// own, such as `.CRT$XCU` and `.rdata$r`).
    pub const SECTION: u8 = 0x09;
    /// The linker directives, which end `.cil$gl`.
    pub const DIRECTIVES: u8 = 0x0A;
    /// A named type (a class, an enumeration, a typedef).
    pub const TYPE: u8 = 0x0B;
    /// A scope's start (`.cil$sy`).
    pub const BEGIN: u8 = 0x0D;
    /// A function with a body.
    pub const BODY: u8 = 0x0E;
    /// A vector deleting destructor (`??_E`), declared: as [`FUNCTION`],
    /// with the scalar deleting destructor (`??_G`) it calls.
    pub const VECTOR_DELETING: u8 = 0x10;
    /// A source file, with its checksum.
    pub const SOURCE_FILE: u8 = 0x12;
    /// Three compressed values (the table's first records: what they
    /// describe is not known).
    pub const PREDEFINED: u8 = 0x18;
    /// An unnamed local (`.cil$sy`): a temporary the compiler made.
    pub const UNNAMED: u8 = 0x1A;
    /// A namespace.
    pub const NAMESPACE: u8 = 0x1C;
    /// An attribute (`[[nodiscard]]`, `[[msvc::forceinline]]`, ...).
    pub const ATTRIBUTE: u8 = 0x1D;
    /// Five bytes, all zero where seen (C++20 objects only).
    pub const CXX20: u8 = 0x1E;
}

/// A source file the object was compiled from (the main file and every
/// header), with its checksum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceFile<'data> {
    /// Its record's id.
    pub id: u32,
    /// Its path, as the compiler opened it.
    pub path: &'data [u8],
    /// CodeView's checksum kind (`CV_SourceChksum_t`, [`checksum_kind`]):
    /// MD5, SHA-1, or SHA-256 (or none).
    pub checksum_kind: u8,
    /// Its checksum (empty for none).
    pub checksum: &'data [u8],
}

/// A linker directive, from `#pragma comment(lib)` or `(linker)`, or
/// `#pragma detect_mismatch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Directive<'data> {
    /// What it is.
    pub kind: DirectiveKind,
    /// Its text: a library's name, or the linker option.
    pub text: &'data [u8],
}

/// What a linker directive is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectiveKind {
    /// A library to search (`#pragma comment(lib)`: `/DEFAULTLIB`).
    Library,
    /// A linker option (`#pragma comment(linker)`, `detect_mismatch`'s
    /// `/FAILIFMISMATCH`).
    Linker,
    /// Another kind, not seen.
    Other(u8),
}

impl DirectiveKind {
    /// [`DirectiveKind::Library`]'s byte.
    const LIBRARY: u8 = 0x04;
    /// [`DirectiveKind::Linker`]'s byte.
    const LINKER: u8 = 0x0A;

    /// The kind whose byte is `byte`.
    fn of(byte: u8) -> Self {
        match byte {
            Self::LIBRARY => Self::Library,
            Self::LINKER => Self::Linker,
            other => Self::Other(other),
        }
    }
}

/// How a symbol is defined or declared.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Storage {
    /// Defined here, with external linkage.
    Defined,
    /// Defined here and `__declspec(dllexport)`.
    Exported,
    /// Declared only (defined elsewhere).
    Declared,
    /// Declared `__declspec(dllimport)`.
    Imported,
    /// Defined here, internal linkage (`static`).
    Static,
    /// A C tentative definition (`int x;`): a common symbol.
    Common,
    /// A byte not seen.
    Unknown(u8),
}

/// A function record's storage bytes ([`Storage::of_function`]).
mod function_storage {
    /// [`super::Storage::Static`].
    pub const STATIC: u8 = 0x03;
    /// [`super::Storage::Declared`].
    pub const DECLARED: u8 = 0x04;
    /// [`super::Storage::Defined`].
    pub const DEFINED: u8 = 0x05;
    /// [`super::Storage::Exported`].
    pub const EXPORTED: u8 = 0x09;
    /// [`super::Storage::Imported`].
    pub const IMPORTED: u8 = 0x0A;
}

/// A variable record's storage bytes ([`Storage::of_data`]).
mod data_storage {
    /// [`super::Storage::Defined`].
    pub const DEFINED: u8 = 0x01;
    /// [`super::Storage::Declared`].
    pub const DECLARED: u8 = 0x02;
    /// [`super::Storage::Common`].
    pub const COMMON: u8 = 0x03;
    /// [`super::Storage::Static`].
    pub const STATIC: u8 = 0x04;
    /// [`super::Storage::Exported`].
    pub const EXPORTED: u8 = 0x07;
    /// [`super::Storage::Imported`].
    pub const IMPORTED: u8 = 0x08;
}

impl Storage {
    /// Whether the symbol is defined here, visible to other objects.
    pub fn is_public_definition(self) -> bool {
        matches!(self, Self::Defined | Self::Exported | Self::Common)
    }

    /// Its name, as hexcavator shows it.
    pub fn name(self) -> &'static str {
        match self {
            Self::Defined => "defined",
            Self::Exported => "dllexport",
            Self::Declared => "declared",
            Self::Imported => "dllimport",
            Self::Static => "static",
            Self::Common => "common",
            Self::Unknown(_) => "unknown",
        }
    }

    /// A function record's storage, from its byte.
    fn of_function(byte: u8) -> Self {
        match byte {
            function_storage::STATIC => Self::Static,
            function_storage::DECLARED => Self::Declared,
            function_storage::DEFINED => Self::Defined,
            function_storage::EXPORTED => Self::Exported,
            function_storage::IMPORTED => Self::Imported,
            other => Self::Unknown(other),
        }
    }

    /// A variable record's storage, from its byte.
    fn of_data(byte: u8) -> Self {
        match byte {
            data_storage::DEFINED => Self::Defined,
            data_storage::DECLARED => Self::Declared,
            data_storage::COMMON => Self::Common,
            data_storage::STATIC => Self::Static,
            data_storage::EXPORTED => Self::Exported,
            data_storage::IMPORTED => Self::Imported,
            other => Self::Unknown(other),
        }
    }
}

/// A function's attributes ([`SymbolKind::Function`]'s `attributes`).
pub mod function {
    /// The low bits that say the calling convention (seen on x86 objects).
    pub const CALLING_CONVENTION: u8 = 0x0F;
    /// [`CALLING_CONVENTION`]'s value for `__fastcall` (seen on one
    /// fixture's x86 functions: likely).
    pub const FASTCALL: u8 = 4;
    /// The callee pops its arguments (`__stdcall`, x86 `__thiscall`).
    pub const CALLEE_POPS: u8 = 0x10;
    /// It is inline (`inline`, `__forceinline`, or defined in its class).
    pub const INLINE: u8 = 0x20;
    /// It takes variable arguments.
    pub const VARARGS: u8 = 0x40;
    /// It doesn't return (`__declspec(noreturn)`, `[[noreturn]]`).
    pub const NORETURN: u8 = 0x80;
    /// [`super::FunctionIl::body_flags`]: the definition is emitted
    /// whether or not anything refers to it (a function not inline, an
    /// explicit instantiation).
    pub const EMITTED: u32 = 0x20;
}

/// A variable's attributes ([`Traits::attributes`] of a variable).
pub mod data {
    /// It has an initializer in `.cil$in` (and its record lists what the
    /// initializer refers to).
    pub const INITIALIZED: u8 = 0x80;
    /// `__declspec(selectany)` (or C++17's `inline`, with an
    /// initializer): any one definition is kept.
    pub const SELECTANY: u8 = 0x40;
    /// Defined in every object that needs it, kept only if something
    /// refers to it: string literals, RTTI and vftables, variable
    /// templates, local statics of inline functions.
    pub const COMDAT: u8 = 0x20;
    /// Seen on vftables only.
    pub const VFTABLE: u8 = 0x10;
}

/// What a global symbol is: a function or a variable, and what its record
/// says of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolKind {
    /// A function.
    Function {
        /// How it is defined or declared.
        storage: Storage,
        /// [`function`]'s bits.
        attributes: u8,
        /// Whether its record has a body (tag 0x0E; 0x04 is declared,
        /// 0x10 a virtual function declared).
        body: bool,
    },
    /// A variable.
    Data {
        /// How it is defined or declared.
        storage: Storage,
        /// Whether it is writable (not `const`).
        writable: bool,
        /// Its size, as the IL sees it (pointers that will become RVAs
        /// counted at pointer size).
        size: u64,
    },
}

/// A list of ids (each in the IL's id encoding).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ids<'data> {
    data: &'data [u8],
    count: u32,
}

impl Ids<'_> {
    /// How many ids there are.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether there are none.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// The ids, in order.
    pub fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        let mut reader = Reader::new(self.data, 0);
        (0..self.count).map_while(move |_| reader.id())
    }
}

/// What a function's body or a variable's initializer refers to: each
/// symbol's id, and how many times the IL names it (a compressed 16-bit
/// count). A call, a read, a write, and an address taken each count one; a
/// virtual function called through its vtable is listed with 0, and the
/// indirect calls as uses of id 0.
///
/// (Worked out from objects of `tools/coff/ltcg-refs.cpp`: a function
/// naming one symbol 1 to 361 times, and one naming 150 symbols.)
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Refs<'data> {
    data: &'data [u8],
    count: u32,
}

impl Refs<'_> {
    /// How many symbols are referred to.
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether none are.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Each symbol's id, and how many times it is named.
    pub fn iter(&self) -> impl Iterator<Item = (u32, u16)> + '_ {
        let mut reader = Reader::new(self.data, 0);
        (0..self.count).map_while(move |_| {
            let id = reader.id()?;
            let uses = reader.compressed_u16()?;
            Some((id, uses))
        })
    }
}

/// The fields every symbol-like record has after its type's description:
/// attributes, flags, the section it goes in, its kind, and what its kind
/// brings (see docs/ltcg-il.md, "the common fields").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traits<'data> {
    /// A function's [`function`] bits, a variable's [`data`] bits.
    pub attributes: u8,
    /// Flags: 0x80 brings [`Traits::extra`], 0x02 [`Traits::section`]; the
    /// others are not known (0x20 is set on variables whose address is
    /// taken, 0x01 on ones referred to, it seems).
    pub flags: u8,
    /// Sixteen bits more: 0x8000 on variables of class type, 0x0014 on
    /// vftables, 0x0080 on a dynamic initializer and its pointer (whose
    /// references then come without a count).
    pub extra: Option<u16>,
    /// The section record's id, if it goes in a section of its own.
    pub section: Option<u32>,
    /// Four bytes: the kind (the first: for a function, 0x01 a virtual
    /// member, 0x02 a special member or operator, 0x08 pure; for a
    /// variable, 0x02 a vftable or type descriptor), 0x80 in the second on
    /// compiler-made functions, 0x01 in the third when attributes follow
    /// the record, and 0x02 in the fourth from C++17 on.
    pub kind: [u8; 4],
    /// A virtual member function's classes: the class and the bases whose
    /// slots it overrides (CodeView type indexes, it seems), and a byte
    /// before them.
    pub virtual_classes: Option<(u8, Ids<'data>)>,
    /// A special member's or operator's two bytes (the first: 0x01 a
    /// constructor, 0x81 a copy constructor, 0x02 an assignment, 0x03 a
    /// destructor, 0x08 a comparison, 0x09 `operator new`, 0x0A `operator
    /// delete`); a vftable's or type descriptor's.
    pub special: Option<[u8; 2]>,
    /// A type descriptor's (`??_R0`) type: its CodeView type index.
    pub described_type: Option<u32>,
    /// The attribute records ([`Attribute`]) that apply to it.
    pub attribute_ids: Ids<'data>,
}

/// [`Traits::flags`]' bits that bring fields.
mod traits_flag {
    /// [`super::Traits::extra`] follows.
    pub const EXTRA: u8 = 0x80;
    /// [`super::Traits::section`] follows.
    pub const SECTION: u8 = 0x02;
}

/// [`Traits::kind`]'s bits.
mod traits_kind {
    /// A function's first byte: a virtual member
    /// ([`super::Traits::virtual_classes`] follows).
    pub const VIRTUAL: u8 = 0x01;
    /// A function's first byte: a special member or operator
    /// ([`super::Traits::special`] follows).
    pub const SPECIAL: u8 = 0x02;
    /// A function's first byte: the bits not known (a record with any is
    /// not understood; 0x80 and 0x08 bring nothing).
    pub const FUNCTION_UNKNOWN: u8 = 0x74;
    /// A variable's first byte: the bits that say what follows.
    pub const DATA_MASK: u8 = 0x7F;
    /// A variable's first byte, masked: a vftable or type descriptor
    /// ([`super::Traits::special`] follows).
    pub const DESCRIPTOR: u8 = 0x02;
    /// The first byte of a descriptor's [`super::Traits::special`]: the
    /// type described follows ([`super::Traits::described_type`]).
    pub const DESCRIBES_TYPE: u8 = 0x01;
    /// The third byte: attributes follow the record.
    pub const HAS_ATTRIBUTES: u8 = 0x01;
}

/// A 32-bit field of the common fields, and of a function's body, that
/// is 1 in every record seen (a record with another value is not
/// understood).
const ALWAYS_ONE: u32 = 1;

/// [`Traits::extra`]'s bit on a dynamic initializer and its pointer (whose
/// references come without a count).
const EXTRA_DYNAMIC_INITIALIZER: u16 = 0x80;

/// A variable record's byte for a writable variable.
const WRITABLE: u8 = 0x02;

/// [`IlSymbol::machine_type`]'s bit for an explicit alignment (a byte
/// follows it).
const EXPLICIT_ALIGNMENT: u8 = 0x40;

impl Traits<'_> {
    /// Whether attributes follow the record.
    fn has_attributes(&self) -> bool {
        self.kind[2] & traits_kind::HAS_ATTRIBUTES != 0
    }
}

/// What a function with a body (tag 0x0E) records of it: see the module's
/// documentation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionIl<'data> {
    /// Its type's index in `.cil$db` (an `LF_PROCEDURE` or `LF_MFUNCTION`).
    pub type_index: u32,
    /// Its id record's index in `.cil$db` (an `LF_FUNC_ID` or
    /// `LF_MFUNC_ID`).
    pub id_index: u32,
    /// Where its IL starts in `.cil$ex`.
    pub il_offset: u32,
    /// Where its local symbols start in `.cil$sy`.
    pub symbols_offset: u32,
    /// A measure of its body that grows with it (by about one for each
    /// operation its IL has: the inliner's measure of its size, it seems).
    pub weight: u16,
    /// Bits (the second of two 32-bit fields; the first is 1):
    /// [`function::EMITTED`]; the others are not known.
    pub body_flags: u32,
    /// How many parameters it takes (`this` counted).
    pub params: u16,
    /// What it refers to: each symbol's id, and how many times.
    refs: Refs<'data>,
}

impl FunctionIl<'_> {
    /// What it refers to: each symbol's id (as [`IlSymbol::id`]; 0 for
    /// indirect calls), and how many times its IL names it (0 for a
    /// virtual function called through its vtable).
    pub fn refs(&self) -> impl Iterator<Item = (u32, u16)> + '_ {
        self.refs.iter()
    }

    /// How many symbols it refers to.
    pub fn ref_count(&self) -> u32 {
        self.refs.count
    }
}

/// A function or variable in the global symbol table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IlSymbol<'data> {
    /// The record's offset in `.cil$gl`.
    pub offset: usize,
    /// Where the record ends (its name's end, if the record was found by
    /// its head rather than walked).
    pub end: usize,
    /// Its id, by which other records refer to it.
    pub id: u32,
    /// The byte before the name: 0x26 for special members, RTTI, and
    /// vftables the compiler made, 0x25 for string literals, 0x24 for
    /// variables of internal linkage, 0 for most (what its bits mean is
    /// not known).
    pub flags: u8,
    /// Its decorated name (x86 C names without the leading underscore).
    pub name: &'data [u8],
    /// A function or a variable, and what its record says of it.
    pub kind: SymbolKind,
    /// A function with a body: its IL, type, and what it refers to.
    pub il: Option<FunctionIl<'data>>,
    /// Its value's type: the low four bits its alignment (2 one byte, 4
    /// two, 6 four, 8 eight, ..., 0xE 64), 0x80 always, 0x40 with an
    /// explicit alignment. (A function's: its return value's.)
    pub machine_type: u8,
    /// The class of its type (1 an integer, 2 unsigned or `bool`, 3 a
    /// pointer, 4 a function pointer, 5 floating point, 6 an aggregate, 7
    /// `void`: as seen).
    pub type_class: u8,
    /// Its type's index in `.cil$db` (or a CodeView primitive's).
    pub type_index: Option<u32>,
    /// A function's id record's index in `.cil$db`.
    pub id_index: Option<u32>,
    /// The common fields (none if the record was found by its head).
    pub traits: Traits<'data>,
    /// A variable's alignment (an aggregate's, tag 0x02).
    pub alignment: Option<u8>,
    /// What a variable's initializer refers to.
    pub data_refs: Refs<'data>,
    /// A vector deleting destructor's scalar deleting destructor's id.
    pub scalar_deleting: Option<u32>,
}

impl<'data> IlSymbol<'data> {
    /// How it is defined or declared.
    pub fn storage(&self) -> Storage {
        match self.kind {
            SymbolKind::Function { storage, .. } | SymbolKind::Data { storage, .. } => storage,
        }
    }

    /// What it refers to (a function's body, a variable's initializer):
    /// each symbol's id, and how many times.
    pub fn refs(&self) -> Refs<'data> {
        self.il.as_ref().map_or(self.data_refs, |il| il.refs)
    }

    /// Whether the compiler emits it whatever refers to it (lib.exe's and
    /// the linker's roots): a function not inline (or explicitly
    /// instantiated); a `static` function not inline; a variable not
    /// COMDAT (or `selectany`), static or not; a common symbol.
    pub fn is_root(&self) -> bool {
        match self.kind {
            SymbolKind::Function {
                storage,
                attributes,
                ..
            } => match &self.il {
                Some(il) if il.body_flags & function::EMITTED != 0 => true,
                Some(_) => storage == Storage::Static && attributes & function::INLINE == 0,
                None => false,
            },
            SymbolKind::Data { storage, .. } => match storage {
                Storage::Common => true,
                Storage::Defined | Storage::Exported | Storage::Static => {
                    let attributes = self.traits.attributes;
                    attributes & data::COMDAT == 0 || attributes & data::SELECTANY != 0
                }
                _ => false,
            },
        }
    }
}

/// A section record: one the source names (`#pragma section`,
/// `data_seg`, `__declspec(allocate)`, `code_seg`) or the compiler does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section<'data> {
    /// The record's offset in `.cil$gl`.
    pub offset: usize,
    /// Its id, by which symbols' records refer to it.
    pub id: u32,
    /// Its name.
    pub name: &'data [u8],
    /// Flags (0x01, 0x04, 0x07, 0x1D seen; what they mean is not known).
    pub flags: u8,
    /// Its class (`CODE`, `DATA`, `CONST`, or none).
    pub class: &'data [u8],
    /// Its COFF section characteristics, if the source gave them (0
    /// otherwise).
    pub characteristics: u32,
}

/// A namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Namespace<'data> {
    /// The record's offset in `.cil$gl`.
    pub offset: usize,
    /// Its name.
    pub name: &'data [u8],
    /// The common fields.
    pub traits: Traits<'data>,
}

/// A named type: a class, an enumeration, a typedef (its qualified name,
/// as written, not decorated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamedType<'data> {
    /// The record's offset in its section.
    pub offset: usize,
    /// Its id.
    pub id: u32,
    /// Its qualified name.
    pub name: &'data [u8],
    /// Its index in `.cil$db` (or a CodeView primitive's).
    pub type_index: u32,
    /// The common fields.
    pub traits: Traits<'data>,
}

/// A constant: a `const` or `constexpr` variable whose value the IL
/// keeps (in the record, not in `.cil$in`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constant<'data> {
    /// The record's offset in its section.
    pub offset: usize,
    /// Its id.
    pub id: u32,
    /// Its decorated name.
    pub name: &'data [u8],
    /// Its type's index in `.cil$db` (or a CodeView primitive's).
    pub type_index: u32,
    /// Its value's type (as [`IlSymbol::machine_type`]).
    pub machine_type: u8,
    /// The class of its type (as [`IlSymbol::type_class`]).
    pub type_class: u8,
    /// Its type's size.
    pub size: u8,
    /// Its value: little-endian, at least two bytes, sign-extended.
    pub value: &'data [u8],
}

impl Constant<'_> {
    /// Its value as an integer (sign-extended from its bytes).
    pub fn integer(&self) -> Option<i64> {
        let value = self.value;
        if value.is_empty() || value.len() > 8 {
            return None;
        }
        let mut bytes = if value[value.len() - 1] & 0x80 != 0 {
            [0xFF; 8]
        } else {
            [0; 8]
        };
        bytes[..value.len()].copy_from_slice(value);
        Some(i64::from_le_bytes(bytes))
    }
}

/// An attribute (`[[nodiscard]]`, `[[deprecated("why")]]`,
/// `[[msvc::forceinline]]`), which the records it applies to list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attribute<'data> {
    /// The record's offset in `.cil$gl`.
    pub offset: usize,
    /// Its id, by which the records it applies to list it.
    pub id: u32,
    /// Its namespace (`msvc`), or none.
    pub scope: &'data [u8],
    /// Its name (`nodiscard`, `forceinline`).
    pub name: &'data [u8],
    /// Its arguments: each a kind (0 a string) and its text.
    pub args: Vec<(u8, &'data [u8])>,
}

/// `.cil$gl`, read.
#[derive(Clone, Debug)]
pub struct Globals<'data> {
    /// The 30-byte header (what it holds is not known).
    pub header: &'data [u8],
    /// The source files, in order.
    pub source_files: Vec<SourceFile<'data>>,
    /// The functions and variables, in order.
    pub symbols: Vec<IlSymbol<'data>>,
    /// The linker directives.
    pub directives: Vec<Directive<'data>>,
    /// The section records.
    pub sections: Vec<Section<'data>>,
    /// The namespaces.
    pub namespaces: Vec<Namespace<'data>>,
    /// The named types.
    pub types: Vec<NamedType<'data>>,
    /// The constants.
    pub constants: Vec<Constant<'data>>,
    /// The attributes.
    pub attributes: Vec<Attribute<'data>>,
    /// The predefined records' values (tag 0x18).
    pub predefined: Vec<[u16; 3]>,
    /// Where each record starts and ends, and its tag, in order (the
    /// records walked).
    pub spans: Vec<(usize, usize, u8)>,
    /// Whether every record was walked in turn; else where the first not
    /// understood starts (what follows was searched for the functions' and
    /// variables' heads).
    pub walked: core::result::Result<(), usize>,
}

impl Globals<'_> {
    /// Each symbol's IL size (a function with a body's; `None` for the
    /// rest), in the order of [`Globals::symbols`]: from its offset in
    /// `.cil$ex` (`il_len` bytes long) to the next body's, or the end. (A
    /// function's IL unit, [`IlUnits`](super::IlUnits), is exact where
    /// this counts the IL of functions with no record that follow it.)
    pub fn il_sizes(&self, il_len: usize) -> Vec<Option<u32>> {
        let mut starts: Vec<(u32, usize)> = self
            .symbols
            .iter()
            .enumerate()
            .filter_map(|(index, symbol)| Some((symbol.il?.il_offset, index)))
            .collect();
        starts.sort_unstable();
        let mut out = alloc::vec![None; self.symbols.len()];
        let end = u32::try_from(il_len).unwrap_or(u32::MAX);
        for (rank, &(offset, index)) in starts.iter().enumerate() {
            let next = starts.get(rank + 1).map_or(end, |following| following.0);
            out[index] = next.checked_sub(offset);
        }
        out
    }

    /// Whether lib.exe lists each symbol (in the order of
    /// [`Globals::symbols`]) in a library's index: the public definitions
    /// (and commons) that a root ([`IlSymbol::is_root`]) refers to, through
    /// any number of others, directly or by address (a virtual call needs
    /// the vftable, not the function); a vector deleting destructor refers
    /// to its scalar deleting destructor. Inline functions nothing refers
    /// to that way aren't listed. (Checked against lib.exe's index for
    /// some 440 objects: x64, x86, and ARM64.)
    pub fn lib_listed(&self) -> Vec<bool> {
        let mut by_id: Vec<(u32, usize)> = self
            .symbols
            .iter()
            .enumerate()
            .map(|(index, symbol)| (symbol.id, index))
            .collect();
        by_id.sort_unstable();
        let find = |id: u32| -> Option<usize> {
            by_id
                .binary_search_by_key(&id, |entry| entry.0)
                .ok()
                .map(|found| by_id[found].1)
        };
        let mut seen = alloc::vec![false; self.symbols.len()];
        let mut work: Vec<usize> = Vec::new();
        for (index, symbol) in self.symbols.iter().enumerate() {
            if symbol.is_root() {
                seen[index] = true;
                work.push(index);
            }
        }
        while let Some(index) = work.pop() {
            let symbol = &self.symbols[index];
            let refs = symbol.refs();
            let targets = refs
                .iter()
                .filter(|&(_, uses)| uses != 0)
                .map(|(id, _)| id)
                .chain(symbol.scalar_deleting);
            for id in targets {
                if let Some(target) = find(id)
                    && !seen[target]
                {
                    seen[target] = true;
                    work.push(target);
                }
            }
        }
        self.symbols
            .iter()
            .zip(seen)
            .map(|(symbol, reached)| reached && symbol.storage().is_public_definition())
            .collect()
    }

    /// The symbol whose id is `id`.
    pub fn symbol(&self, id: u32) -> Option<&IlSymbol<'_>> {
        self.symbols.iter().find(|symbol| symbol.id == id)
    }
}

/// The size of `.cil$gl`'s header.
pub(super) const GLOBALS_HEADER: usize = 30;

/// The directives record's head: its tag and two zero bytes (a count
/// follows).
const DIRECTIVES_HEAD: [u8; 3] = [tag::DIRECTIVES, 0, 0];
/// The smallest directives record: its head and its count.
const DIRECTIVES_MIN_SIZE: usize = DIRECTIVES_HEAD.len() + 1;

/// The size of a [`tag::CXX20`] record: its tag and five bytes.
const CXX20_SIZE: usize = 6;

/// The bytes after a name by which a record found by its head is checked:
/// a function's machine type, class, storage, return size, attributes, and
/// flags; a variable's machine type, class, a zero, writability, storage,
/// and its size's first byte.
const HEAD_FIELDS: usize = 6;
/// Of [`HEAD_FIELDS`], those before a variable's size.
const DATA_HEAD_BEFORE_SIZE: usize = 5;
/// The highest flags byte a record found by its head has.
const HEAD_FLAGS_MAX: u8 = 0x3F;
/// A machine type's high bits ([`IlSymbol::machine_type`]), which are
/// [`MACHINE_TYPE_HIGH`] (0x80 always; 0x40, an explicit alignment, is
/// not taken from a record found by its head).
const MACHINE_TYPE_HIGH_MASK: u8 = 0xF0;
/// A machine type's high bits, as every record found by its head has them.
const MACHINE_TYPE_HIGH: u8 = 0x80;
/// How far past a record head's start another head that ends at the same
/// name is looked for.
const HEAD_LOOKAHEAD: usize = 8;
/// Where, from past a function's [`HEAD_FIELDS`], its body's compressed
/// type index is looked for.
const BODY_SEARCH: core::ops::Range<usize> = 8..24;
/// The bound under which a type or id index found by search is taken for
/// one.
const INDEX_LIMIT: u32 = 0x0100_0000;

/// Whether `name` could be a symbol's name: of the characters decorated
/// and C names are made of, starting as they do.
fn is_name(name: &[u8]) -> bool {
    matches!(
        name.first(),
        Some(b'?' | b'_' | b'$' | b'@' | b'a'..=b'z' | b'A'..=b'Z')
    ) && name.iter().all(|&byte| {
        byte.is_ascii_alphanumeric()
            || matches!(byte, b'?' | b'@' | b'$' | b'_' | b'<' | b'>' | b'-')
    })
}

/// The common fields ([`Traits`]), but for the attributes, which follow
/// the record's end. `function`: a function's record (whose kind brings
/// other fields than a variable's).
pub(super) fn traits<'d>(reader: &mut Reader<'d>, function: bool) -> Option<Traits<'d>> {
    let attributes = reader.u8()?;
    let flags = reader.u8()?;
    let extra = if flags & traits_flag::EXTRA != 0 {
        Some(reader.u16()?)
    } else {
        None
    };
    let section = if flags & traits_flag::SECTION != 0 {
        Some(reader.id()?)
    } else {
        None
    };
    if reader.u32()? != ALWAYS_ONE {
        return None;
    }
    let kind = reader.u32()?.to_le_bytes();
    let mut traits = Traits {
        attributes,
        flags,
        extra,
        section,
        kind,
        ..Traits::default()
    };
    let first_kind = kind[0];
    if function {
        if first_kind & traits_kind::VIRTUAL != 0 {
            let first = reader.u8()?;
            let count = reader.u8()?;
            let start = reader.position;
            for _ in 0..count {
                reader.id()?;
            }
            traits.virtual_classes = Some((
                first,
                Ids {
                    data: &reader.data[start..reader.position],
                    count: count.into(),
                },
            ));
        }
        if first_kind & traits_kind::SPECIAL != 0 {
            traits.special = Some([reader.u8()?, reader.u8()?]);
        }
        if first_kind & traits_kind::FUNCTION_UNKNOWN != 0 {
            return None;
        }
    } else {
        match first_kind & traits_kind::DATA_MASK {
            0 => {}
            traits_kind::DESCRIPTOR => {
                let first_special = reader.u8()?;
                let second_special = reader.u8()?;
                traits.special = Some([first_special, second_special]);
                if first_special & traits_kind::DESCRIBES_TYPE != 0 {
                    traits.described_type = Some(reader.uleb128()?);
                }
            }
            _ => return None,
        }
    }
    Some(traits)
}

/// The attributes that end a record, if its kind says it has them.
pub(super) fn attribute_list<'d>(reader: &mut Reader<'d>, traits: &mut Traits<'d>) -> Option<()> {
    if traits.has_attributes() {
        let count = reader.compressed_u16()?;
        let start = reader.position;
        for _ in 0..count {
            reader.id()?;
        }
        traits.attribute_ids = Ids {
            data: &reader.data[start..reader.position],
            count: count.into(),
        };
    }
    Some(())
}

/// `count` references: each an id, and how many times it is named.
fn refs<'d>(reader: &mut Reader<'d>, count: u32) -> Option<Refs<'d>> {
    let start = reader.position;
    for _ in 0..count {
        reader.id()?;
        reader.compressed_u16()?;
    }
    Some(Refs {
        data: &reader.data[start..reader.position],
        count,
    })
}

/// A value's type: its machine type (and the byte an explicit alignment
/// brings) and its class.
pub(super) fn value_type(reader: &mut Reader<'_>) -> Option<(u8, u8)> {
    let machine_type = reader.u8()?;
    if machine_type & EXPLICIT_ALIGNMENT != 0 {
        reader.u8()?;
    }
    Some((machine_type, reader.u8()?))
}

/// A variable's record from its tag (0x01 or 0x02) on: `local`, a
/// `.cil$sy` local's (whose fields after its name are the same).
pub(super) fn data_record<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<IlSymbol<'d>> {
    let tag = reader.u8()?;
    let _scope = reader.u8()?;
    let id = reader.id()?;
    let flags = reader.u8()?;
    let name = reader.c_string()?;
    let (machine_type, type_class) = value_type(reader)?;
    let _zero = reader.u8()?;
    let writable = reader.u8()? == WRITABLE;
    let storage = Storage::of_data(reader.u8()?);
    let size = reader.compressed_u32()?;
    let mut traits = traits(reader, false)?;
    let type_index = reader.compressed_u32()?;
    let alignment = if tag == tag::AGGREGATE {
        Some(reader.u8()?)
    } else {
        None
    };
    // (A dynamic initializer's pointer lists the variable and the
    // initializer without a count.)
    let data_refs = if traits
        .extra
        .is_some_and(|extra| extra & EXTRA_DYNAMIC_INITIALIZER != 0)
    {
        refs(reader, 2)?
    } else if traits.attributes & data::INITIALIZED != 0 {
        let count = reader.compressed_u32()?;
        refs(reader, count)?
    } else {
        Refs::default()
    };
    attribute_list(reader, &mut traits)?;
    Some(IlSymbol {
        offset,
        end: reader.position,
        id,
        flags,
        name,
        kind: SymbolKind::Data {
            storage,
            writable,
            size: size.into(),
        },
        il: None,
        machine_type,
        type_class,
        type_index: Some(type_index),
        id_index: None,
        traits,
        alignment,
        data_refs,
        scalar_deleting: None,
    })
}

fn function_record<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<IlSymbol<'d>> {
    let tag = reader.u8()?;
    let id = reader.id()?;
    let flags = reader.u8()?;
    let name = reader.c_string()?;
    let (machine_type, type_class) = value_type(reader)?;
    let storage = Storage::of_function(reader.u8()?);
    let _return_size = reader.u8()?;
    let mut traits = traits(reader, true)?;
    let type_index = reader.compressed_u32()?;
    let id_index = reader.u32()?;
    let mut il = None;
    let mut scalar_deleting = None;
    if tag == tag::BODY {
        let il_offset = reader.compressed_u32()?;
        let symbols_offset = reader.compressed_u32()?;
        let weight = reader.compressed_u16()?;
        if reader.u32()? != ALWAYS_ONE {
            return None;
        }
        let body_flags = reader.u32()?;
        let params = reader.compressed_u16()?;
        let count = reader.compressed_u32()?;
        let refs = refs(reader, count)?;
        il = Some(FunctionIl {
            type_index,
            id_index,
            il_offset,
            symbols_offset,
            weight,
            body_flags,
            params,
            refs,
        });
    } else if tag == tag::VECTOR_DELETING {
        scalar_deleting = Some(reader.id()?);
    }
    attribute_list(reader, &mut traits)?;
    Some(IlSymbol {
        offset,
        end: reader.position,
        id,
        flags,
        name,
        kind: SymbolKind::Function {
            storage,
            attributes: traits.attributes,
            body: tag == tag::BODY,
        },
        il,
        machine_type,
        type_class,
        type_index: Some(type_index),
        id_index: Some(id_index),
        traits,
        alignment: None,
        data_refs: Refs::default(),
        scalar_deleting,
    })
}

/// A source file's checksum kinds: CodeView's (`CV_SourceChksum_t`,
/// turbonop-codeview's `lines::checksum_kind`, a crate this one comes
/// before), those the IL has been seen to hold.
pub mod checksum_kind {
    /// None.
    pub const NONE: u8 = 0;
    /// MD5.
    pub const MD5: u8 = 1;
    /// SHA-1.
    pub const SHA1: u8 = 2;
    /// SHA-256.
    pub const SHA256: u8 = 3;
}

/// The size of an MD5 digest.
const MD5_SIZE: usize = 16;
/// The size of a SHA-1 digest.
const SHA1_SIZE: usize = 20;
/// The size of a SHA-256 digest.
const SHA256_SIZE: usize = 32;

/// The source file whose record (tag 0x12, id, path, checksum's length
/// and kind, checksum) starts at `position`, and where it ends.
fn file_at(section: &[u8], position: usize) -> Option<(SourceFile<'_>, usize)> {
    if *section.get(position)? != tag::SOURCE_FILE {
        return None;
    }
    let mut reader = Reader::new(section, position + 1);
    let id = reader.id()?;
    let path = reader.c_string()?;
    let len = usize::from(reader.u8()?);
    let checksum_kind = reader.u8()?;
    let plausible = path.len() >= 2
        && path.iter().all(|&b| b >= 0x20)
        && (path.contains(&b'\\') || path.contains(&b'/'))
        && matches!(
            (checksum_kind, len),
            (checksum_kind::MD5, MD5_SIZE)
                | (checksum_kind::SHA1, SHA1_SIZE)
                | (checksum_kind::SHA256, SHA256_SIZE)
                | (checksum_kind::NONE, 0)
        );
    if !plausible {
        return None;
    }
    let checksum = reader.take(len)?;
    Some((
        SourceFile {
            id,
            path,
            checksum_kind,
            checksum,
        },
        reader.position,
    ))
}

fn directives_at(section: &[u8], at: usize) -> Option<Vec<Directive<'_>>> {
    let mut reader = Reader::new(section, at.checked_add(DIRECTIVES_HEAD.len())?);
    if section.get(at..at.checked_add(DIRECTIVES_HEAD.len())?)? != DIRECTIVES_HEAD {
        return None;
    }
    let count = reader.u8()?;
    let mut out = Vec::with_capacity(count.into());
    for _ in 0..count {
        let kind = reader.u8()?;
        let text = reader.c_string()?;
        if text.is_empty() || !text.iter().all(|&b| b >= 0x20) {
            return None;
        }
        out.push(Directive {
            kind: DirectiveKind::of(kind),
            text,
        });
    }
    (reader.position == section.len()).then_some(out)
}

impl<'data> Globals<'data> {
    /// Reads `.cil$gl`: walks its records, and if one is not understood,
    /// searches what follows ([`Globals::walked`]). Fails only if the
    /// section is too short for its header and a directives record.
    pub fn parse(section: &'data [u8]) -> Result<Self> {
        if section.len() < GLOBALS_HEADER + DIRECTIVES_MIN_SIZE {
            return Err(Error::new(ErrorKind::Truncated, 0, ".cil$gl header"));
        }
        let mut out = Self {
            header: &section[..GLOBALS_HEADER],
            source_files: Vec::new(),
            symbols: Vec::new(),
            directives: Vec::new(),
            sections: Vec::new(),
            namespaces: Vec::new(),
            types: Vec::new(),
            constants: Vec::new(),
            attributes: Vec::new(),
            predefined: Vec::new(),
            spans: Vec::new(),
            walked: Ok(()),
        };
        let mut position = GLOBALS_HEADER;
        loop {
            if position >= section.len() {
                // (No directives record: not one walked to the end.)
                out.walked = Err(position);
                break;
            }
            match out.record(section, position) {
                Some(None) => break,
                Some(Some(end)) => position = end,
                None => {
                    out.walked = Err(position);
                    break;
                }
            }
        }
        if let Err(at) = out.walked {
            out.scan(section, at)?;
        }
        Ok(out)
    }

    /// Reads the record at `position`: where it ends, or `None` inside for the
    /// directives (the last); `None` if it is not understood.
    fn record(&mut self, section: &'data [u8], position: usize) -> Option<Option<usize>> {
        let tag = *section.get(position)?;
        let mut reader = Reader::new(section, position);
        match tag {
            tag::DIRECTIVES => {
                self.directives = directives_at(section, position)?;
                self.spans.push((position, section.len(), tag));
                return Some(None);
            }
            tag::PREDEFINED => {
                reader.u8()?;
                self.predefined.push([
                    reader.compressed_u16()?,
                    reader.compressed_u16()?,
                    reader.compressed_u16()?,
                ]);
            }
            tag::SOURCE_FILE => {
                let (file, end) = file_at(section, position)?;
                self.source_files.push(file);
                reader.position = end;
            }
            tag::SECTION => {
                reader.u8()?;
                let id = reader.id()?;
                let name = reader.c_string()?;
                let flags = reader.u8()?;
                let class = reader.c_string()?;
                let characteristics = reader.u32()?;
                self.sections.push(Section {
                    offset: position,
                    id,
                    name,
                    flags,
                    class,
                    characteristics,
                });
            }
            tag::NAMESPACE => {
                reader.u8()?;
                let name = reader.c_string()?;
                let mut traits = traits(&mut reader, false)?;
                attribute_list(&mut reader, &mut traits)?;
                self.namespaces.push(Namespace {
                    offset: position,
                    name,
                    traits,
                });
            }
            tag::TYPE => {
                let named_type = named_type_at(&mut reader, position)?;
                self.types.push(named_type);
            }
            tag::CONSTANT => {
                let constant = constant_at(&mut reader, position)?;
                self.constants.push(constant);
            }
            tag::ATTRIBUTE => {
                let attribute = attribute(&mut reader, position)?;
                self.attributes.push(attribute);
            }
            tag::CXX20 => {
                reader.take(CXX20_SIZE)?;
            }
            tag::SCALAR | tag::AGGREGATE => {
                let symbol = data_record(&mut reader, position)?;
                self.symbols.push(symbol);
            }
            tag::BODY | tag::FUNCTION | tag::VECTOR_DELETING => {
                let symbol = function_record(&mut reader, position)?;
                self.symbols.push(symbol);
            }
            _ => return None,
        }
        self.spans.push((position, reader.position, tag));
        Some(Some(reader.position))
    }

    /// What follows a record not understood (at `from`): the directives,
    /// found from the end; and the functions and variables, by their
    /// heads (as this reader found them before it walked the records).
    fn scan(&mut self, section: &'data [u8], from: usize) -> Result<()> {
        let (directives, directives_at) = Self::find_directives(section, from);
        self.directives = directives;
        let end = directives_at.min(section.len());
        let mut position = from;
        while position < end {
            // (Source files come among the symbols too: those first
            // included where they are.)
            if let Some((file, file_end)) = file_at(&section[..end], position) {
                self.source_files.push(file);
                position = file_end;
                continue;
            }
            match symbol_at(&section[..end], position) {
                Some((mut symbol, symbol_end)) => {
                    // (A record head that starts a few bytes later and
                    // ends at the same name has the longer name: it is
                    // the record, the first a run of bytes before it,
                    // its id's, that happened to look like one.)
                    for later in position + 1..(position + HEAD_LOOKAHEAD).min(symbol_end) {
                        if let Some((other, other_end)) = symbol_at(&section[..end], later)
                            && other_end == symbol_end
                            && other.name.len() > symbol.name.len()
                        {
                            symbol = other;
                        }
                    }
                    self.symbols.push(symbol);
                    position = symbol_end;
                }
                None => position += 1,
            }
        }
        Ok(())
    }

    /// The directives record (tag 0x0A, two zero bytes, a count, and
    /// (kind, string) pairs), which ends the table; and where it starts.
    fn find_directives(section: &'data [u8], from: usize) -> (Vec<Directive<'data>>, usize) {
        // (The last place one parses to the very end; searched for from
        // the end.)
        let mut at = section.len().saturating_sub(DIRECTIVES_MIN_SIZE);
        while at >= from {
            if let Some(directives) = directives_at(section, at) {
                return (directives, at);
            }
            if at == 0 {
                break;
            }
            at -= 1;
        }
        (Vec::new(), section.len())
    }
}

pub(super) fn named_type_at<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<NamedType<'d>> {
    reader.u8()?;
    let _scope = reader.u8()?;
    let id = reader.id()?;
    let name = reader.c_string()?;
    let _zero = reader.u8()?;
    let type_index = reader.compressed_u32()?;
    let mut traits = traits(reader, false)?;
    attribute_list(reader, &mut traits)?;
    Some(NamedType {
        offset,
        id,
        name,
        type_index,
        traits,
    })
}

pub(super) fn constant_at<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<Constant<'d>> {
    reader.u8()?;
    let _scope = reader.u8()?;
    let id = reader.id()?;
    let name = reader.c_string()?;
    let type_index = reader.compressed_u32()?;
    let (machine_type, type_class) = value_type(reader)?;
    let _zero = reader.u8()?;
    let size = reader.u8()?;
    let len = reader.u8()?;
    let value = reader.take(len.into())?;
    Some(Constant {
        offset,
        id,
        name,
        type_index,
        machine_type,
        type_class,
        size,
        value,
    })
}

fn attribute<'d>(reader: &mut Reader<'d>, offset: usize) -> Option<Attribute<'d>> {
    reader.u8()?;
    let id = reader.id()?;
    let scope = reader.counted_string()?;
    let name = reader.counted_string()?;
    let count = reader.u8()?;
    let mut args = Vec::with_capacity(count.into());
    for _ in 0..count {
        let kind = reader.u8()?;
        args.push((kind, reader.counted_string()?));
    }
    Some(Attribute {
        offset,
        id,
        scope,
        name,
        args,
    })
}

/// The symbol whose record head starts at `position` (found without walking the
/// records before it), and where its name ends.
fn symbol_at(section: &[u8], position: usize) -> Option<(IlSymbol<'_>, usize)> {
    let tag = *section.get(position)?;
    let function = matches!(tag, tag::BODY | tag::FUNCTION | tag::VECTOR_DELETING);
    let data = matches!(tag, 0x01..=0x03);
    if !function && !data {
        return None;
    }
    // A record walked from here is the record.
    let mut reader = Reader::new(section, position);
    let walked = if function {
        function_record(&mut reader, position)
    } else {
        data_record(&mut reader, position)
    };
    if let Some(symbol) = walked
        && is_name(symbol.name)
    {
        let name_end = symbol.end;
        return Some((symbol, name_end));
    }
    let mut reader = Reader::new(section, position + 1);
    if data && reader.u8()? != 0 {
        return None;
    }
    let id = reader.id()?;
    let flags = reader.u8()?;
    if flags > HEAD_FLAGS_MAX {
        return None;
    }
    let name = reader.c_string()?;
    if !is_name(name) {
        return None;
    }
    let end = reader.position;
    let fields = section.get(reader.position..reader.position.checked_add(HEAD_FIELDS)?)?;
    if fields[0] & MACHINE_TYPE_HIGH_MASK != MACHINE_TYPE_HIGH {
        return None;
    }
    let kind = if function {
        let storage = match Storage::of_function(fields[2]) {
            Storage::Unknown(_) => return None,
            storage => storage,
        };
        SymbolKind::Function {
            storage,
            attributes: fields[4],
            body: tag == tag::BODY,
        }
    } else {
        if fields[2] != 0 {
            return None;
        }
        let writable = match fields[3] {
            0x02 => true,
            0x04 | 0x08 => false,
            _ => return None,
        };
        // (A variable found by its head is never dllimport.)
        let storage = match Storage::of_data(fields[4]) {
            Storage::Unknown(_) | Storage::Imported => return None,
            storage => storage,
        };
        reader.position += DATA_HEAD_BEFORE_SIZE;
        let size = reader.compressed_u32()?;
        SymbolKind::Data {
            storage,
            writable,
            size: size.into(),
        }
    };
    let il = if tag == tag::BODY {
        function_il(section, end + HEAD_FIELDS)
    } else {
        None
    };
    Some((
        IlSymbol {
            offset: position,
            end,
            id,
            flags,
            name,
            kind,
            il,
            machine_type: fields[0],
            type_class: fields[1],
            type_index: il.map(|body| body.type_index),
            id_index: il.map(|body| body.id_index),
            traits: Traits::default(),
            alignment: None,
            data_refs: Refs::default(),
            scalar_deleting: None,
        },
        end,
    ))
}

/// A function body's record after its attributes (at `position`), found by its
/// type's index and its id's: a compressed type index (`0x80`, then 32
/// bits) and an id index after it, both past `.cil$db`'s first index and
/// the id past the type.
fn function_il(section: &[u8], position: usize) -> Option<FunctionIl<'_>> {
    let first = Types::FIRST_INDEX;
    let at = (position + BODY_SEARCH.start..position + BODY_SEARCH.end).find(|&candidate| {
        section.get(candidate) == Some(&COMPRESSED_32)
            && matches!(
                (u32_le_at(section, candidate + 1), u32_le_at(section, candidate + 5)),
                (Some(type_candidate), Some(id_candidate)) if type_candidate >= first && type_candidate < INDEX_LIMIT && id_candidate > type_candidate && id_candidate < INDEX_LIMIT
            )
    })?;
    let mut reader = Reader::new(section, at);
    let type_index = reader.compressed_u32()?;
    let id_index = reader.u32()?;
    let il_offset = reader.compressed_u32()?;
    let symbols_offset = reader.compressed_u32()?;
    let weight = reader.compressed_u16()?;
    reader.u32()?;
    let body_flags = reader.u32()?;
    let params = reader.compressed_u16()?;
    let count = reader.compressed_u32()?;
    let refs = refs(&mut reader, count)?;
    Some(FunctionIl {
        type_index,
        id_index,
        il_offset,
        symbols_offset,
        weight,
        body_flags,
        params,
        refs,
    })
}
