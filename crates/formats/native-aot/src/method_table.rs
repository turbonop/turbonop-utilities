//! Method tables: what the runtime knows a type by. Each object starts with
//! a pointer to its type's.
//!
//! One has flags, the size of an object, the base type's (or an array's
//! element's, ...), the virtual methods' code, the interfaces', then how
//! far some other things are, if it has them. Before it is where in an
//! object the garbage collector finds references.

use turbonop_core::{Error, ErrorKind, Result};

use crate::header::Runtime;
use crate::program::NativeAot;

/// The bits of [`MethodTable::flags`].
pub mod flags {
    pub const KIND: u32 = 0x0003_0000;
    pub const FUNCTION_POINTER: u32 = 0x0001_0000;
    /// An array's, a pointer's, or a reference's.
    pub const PARAMETERIZED: u32 = 0x0002_0000;
    pub const GENERIC_DEFINITION: u32 = 0x0003_0000;
    pub const HAS_DISPATCH_MAP: u32 = 0x0004_0000;
    pub const IS_DYNAMIC: u32 = 0x0008_0000;
    pub const HAS_FINALIZER: u32 = 0x0010_0000;
    /// .NET 8's.
    pub const HAS_POINTERS_NET8: u32 = 0x0020_0000;
    pub const HAS_SEALED_VIRTUAL_METHODS: u32 = 0x0040_0000;
    pub const HAS_VARIANCE: u32 = 0x0080_0000;
    pub const HAS_POINTERS: u32 = 0x0100_0000;
    /// What the bit of [`HAS_POINTERS`] is in .NET 8.
    pub const HAS_OPTIONAL_FIELDS_NET8: u32 = 0x0100_0000;
    pub const IS_GENERIC: u32 = 0x0200_0000;
    pub const HAS_COMPONENT_SIZE: u32 = 0x8000_0000;
}

/// What sort of type a method table's is, as its flags say.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Element {
    /// A primitive's: its IL name.
    Primitive(&'static str),
    ValueType,
    Nullable,
    Class,
    Interface,
    /// `System.Array`'s own.
    SystemArray,
    /// An array of more than one dimension, or with other bounds.
    Array,
    SzArray,
    ByReference,
    Pointer,
    FunctionPointer,
    Unknown,
}

impl Element {
    fn of(flags: u32) -> Self {
        match (flags >> 26) & 0x1F {
            0x01 => Self::Primitive("void"),
            0x02 => Self::Primitive("bool"),
            0x03 => Self::Primitive("char"),
            0x04 => Self::Primitive("int8"),
            0x05 => Self::Primitive("uint8"),
            0x06 => Self::Primitive("int16"),
            0x07 => Self::Primitive("uint16"),
            0x08 => Self::Primitive("int32"),
            0x09 => Self::Primitive("uint32"),
            0x0A => Self::Primitive("int64"),
            0x0B => Self::Primitive("uint64"),
            0x0C => Self::Primitive("native int"),
            0x0D => Self::Primitive("native uint"),
            0x0E => Self::Primitive("float32"),
            0x0F => Self::Primitive("float64"),
            0x10 => Self::ValueType,
            0x12 => Self::Nullable,
            0x14 => Self::Class,
            0x15 => Self::Interface,
            0x16 => Self::SystemArray,
            0x17 => Self::Array,
            0x18 => Self::SzArray,
            0x19 => Self::ByReference,
            0x1A => Self::Pointer,
            0x1B => Self::FunctionPointer,
            _ => Self::Unknown,
        }
    }

    /// In words: `class`, `value type`, `int32`, ...
    pub fn name(self) -> &'static str {
        match self {
            Self::Primitive(name) => name,
            Self::ValueType => "value type",
            Self::Nullable => "nullable",
            Self::Class => "class",
            Self::Interface => "interface",
            Self::SystemArray => "System.Array",
            Self::Array => "array of dimensions",
            Self::SzArray => "array",
            Self::ByReference => "reference",
            Self::Pointer => "pointer",
            Self::FunctionPointer => "function pointer",
            Self::Unknown => "unknown",
        }
    }

    /// Whether its values are kept in place, not referred to.
    pub fn is_value(self) -> bool {
        matches!(self, Self::Primitive(_) | Self::ValueType | Self::Nullable)
    }
}

/// A method table.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MethodTable {
    pub address: u64,
    /// Where what belongs to it starts: before it is what the garbage
    /// collector reads.
    pub start: u64,
    /// Where it ends.
    pub end: u64,
    /// See [`flags`].
    pub flags: u32,
    pub element: Element,
    /// An object's size on the heap, with its header; an array's without its
    /// elements.
    pub base_size: u32,
    /// How many parameters a generic definition has.
    pub parameters: u32,
    /// Its base type's method table; an array's element's, a pointer's or a
    /// reference's what it points to.
    pub related: Option<u64>,
    /// The virtual methods' code; `None` for one that is never called.
    pub methods: Vec<Option<u64>>,
    /// The interfaces' method tables.
    pub interfaces: Vec<Option<u64>>,
    pub hash: u32,
    /// The generic type that it is an instance of, and what is a list of its
    /// arguments, or its one argument.
    pub generic: Option<(u64, u64)>,
}

/// A garbage collector's series, and a value type's in an array.
const MOST_SERIES: i64 = 1 << 16;

impl MethodTable {
    /// The one at `address`.
    pub(crate) fn read(program: &NativeAot<'_>, address: u64) -> Result<Self> {
        let pointer = u64::from(program.memory().pointer_size());
        if !address.is_multiple_of(4) {
            return Err(Error::new(
                ErrorKind::Malformed,
                address,
                "method table not aligned",
            ));
        }
        let fixed = |at: u64| program.word(address.saturating_add(at));
        let flags = fixed(0)?;
        let is_net8 = program.header().runtime() == Some(Runtime::Net8);
        let kind = flags & flags::KIND;
        let counts = fixed(8 + pointer)?;
        // (As `slot` has it.)
        let after = address.saturating_add(8 + pointer + 8);
        let slots = u64::from(counts & 0xFFFF);
        let interfaces = u64::from(counts >> 16);
        let list = |from: u64, count: u64| -> Result<Vec<Option<u64>>> {
            (0..count)
                .map(|i| program.pointer(from + i * pointer))
                .collect()
        };
        let base_size = fixed(4)?;
        let mut at = after + (slots + interfaces) * pointer;
        // The module's data, and its own that is written.
        at += 8;
        let has = |flag: u32| flags & flag != 0;
        let is_definition = kind == flags::GENERIC_DEFINITION;
        let is_instance = has(flags::IS_GENERIC) && !is_definition;
        for present in [
            has(flags::HAS_DISPATCH_MAP),
            has(flags::HAS_FINALIZER),
            is_net8 && has(flags::HAS_OPTIONAL_FIELDS_NET8),
            has(flags::HAS_SEALED_VIRTUAL_METHODS),
        ] {
            at += if present { 4 } else { 0 };
        }
        let mut generic = None;
        if is_instance {
            let its = |at: u64| {
                program.relative(at)?.ok_or_else(|| {
                    Error::new(
                        ErrorKind::Malformed,
                        at,
                        "method table of an instance of nothing",
                    )
                })
            };
            generic = Some((its(at)?, its(at + 4)?));
            at += 8;
        } else if is_definition && has(flags::HAS_VARIANCE) {
            at += 4;
        }
        if kind == flags::FUNCTION_POINTER {
            at += 4 * u64::from(base_size & 0xFFFF);
        }
        let has_pointers = has(if is_net8 {
            flags::HAS_POINTERS_NET8
        } else {
            flags::HAS_POINTERS
        });
        // (One of a type that no object is made of, which the code only
        // compares with, has neither methods nor this.)
        let references = if has_pointers && slots + interfaces > 0 {
            series_size(program, address, pointer)?
        } else {
            0
        };
        Ok(Self {
            address,
            start: address.saturating_sub(references),
            end: at,
            flags,
            element: if is_definition {
                Element::Unknown
            } else {
                Element::of(flags)
            },
            base_size: if is_definition { 0 } else { base_size },
            parameters: match (is_definition, is_net8) {
                (false, _) => 0,
                (true, false) => base_size,
                (true, true) => flags & 0xFFFF,
            },
            related: program.pointer(address + 8)?,
            methods: list(after, slots)?,
            interfaces: list(after + slots * pointer, interfaces)?,
            hash: fixed(8 + pointer + 4)?,
            generic,
        })
    }

    /// Where the virtual method `index`'s code is said to be, in an image
    /// with pointers of `pointer` bytes.
    pub fn slot(&self, index: usize, pointer: u32) -> u64 {
        let pointer = u64::from(pointer);
        let before = (index as u64).saturating_mul(pointer);
        let first = self.address.saturating_add(8 + pointer + 8);
        first.saturating_add(before)
    }

    /// Whether it is of a generic type itself, not an instance of one.
    pub fn is_generic_definition(&self) -> bool {
        self.flags & flags::KIND == flags::GENERIC_DEFINITION
    }

    /// The size of an array's element; a string's character's.
    pub fn component_size(&self) -> Option<u32> {
        (self.flags & flags::HAS_COMPONENT_SIZE != 0).then_some(self.flags & 0xFFFF)
    }
}

/// How many bytes before the method table at `address` say where an object's
/// references are: a count of runs, then each (two words); or, if the count
/// is negative, of the runs in each element of an array (a word each), after
/// where the elements start.
fn series_size(program: &NativeAot<'_>, address: u64, pointer: u64) -> Result<u64> {
    let at = address.saturating_sub(pointer);
    let count = if pointer == 8 {
        i64::from_le_bytes(program.array(at)?)
    } else {
        i64::from(program.word(at)?.cast_signed())
    };
    if !(-MOST_SERIES..=MOST_SERIES).contains(&count) {
        return Err(Error::new(
            ErrorKind::Malformed,
            at,
            "count of a type's runs of references",
        ));
    }
    let runs = count.unsigned_abs();
    Ok(match count {
        0.. => pointer * (1 + 2 * runs),
        _ => pointer * (2 + runs),
    })
}
