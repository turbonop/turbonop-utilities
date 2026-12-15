//! Named values of COFF's header, section, and symbol fields.

/// `IMAGE_FILE_*`: the file header's `Characteristics` flags.
pub mod file_characteristics {
    pub const RELOCS_STRIPPED: u16 = 0x0001;
    pub const EXECUTABLE_IMAGE: u16 = 0x0002;
    pub const LINE_NUMS_STRIPPED: u16 = 0x0004;
    pub const LOCAL_SYMS_STRIPPED: u16 = 0x0008;
    pub const AGGRESSIVE_WS_TRIM: u16 = 0x0010;
    pub const LARGE_ADDRESS_AWARE: u16 = 0x0020;
    pub const BYTES_REVERSED_LO: u16 = 0x0080;
    pub const MACHINE_32BIT: u16 = 0x0100;
    pub const DEBUG_STRIPPED: u16 = 0x0200;
    pub const REMOVABLE_RUN_FROM_SWAP: u16 = 0x0400;
    pub const NET_RUN_FROM_SWAP: u16 = 0x0800;
    pub const SYSTEM: u16 = 0x1000;
    pub const DLL: u16 = 0x2000;
    pub const UP_SYSTEM_ONLY: u16 = 0x4000;
    pub const BYTES_REVERSED_HI: u16 = 0x8000;
}

/// `IMAGE_SCN_*`: a section header's `Characteristics` flags.
pub mod section_characteristics {
    pub const TYPE_NO_PAD: u32 = 0x0000_0008;
    pub const CNT_CODE: u32 = 0x0000_0020;
    pub const CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
    pub const CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;
    pub const LNK_OTHER: u32 = 0x0000_0100;
    pub const LNK_INFO: u32 = 0x0000_0200;
    pub const LNK_REMOVE: u32 = 0x0000_0800;
    pub const LNK_COMDAT: u32 = 0x0000_1000;
    pub const NO_DEFER_SPEC_EXC: u32 = 0x0000_4000;
    pub const GPREL: u32 = 0x0000_8000;
    pub const MEM_PURGEABLE: u32 = 0x0002_0000;
    pub const MEM_LOCKED: u32 = 0x0004_0000;
    pub const MEM_PRELOAD: u32 = 0x0008_0000;
    /// Objects only: `(flags & ALIGN_MASK) >> ALIGN_SHIFT` is
    /// log2(alignment) + 1.
    pub const ALIGN_MASK: u32 = 0x00F0_0000;
    /// The position of [`ALIGN_MASK`]'s lowest bit.
    pub const ALIGN_SHIFT: u32 = ALIGN_MASK.trailing_zeros();
    /// The alignment of an object section that asks for none, as a linker
    /// gives it.
    pub const DEFAULT_ALIGNMENT: u32 = 16;
    pub const LNK_NRELOC_OVFL: u32 = 0x0100_0000;
    pub const MEM_DISCARDABLE: u32 = 0x0200_0000;
    pub const MEM_NOT_CACHED: u32 = 0x0400_0000;
    pub const MEM_NOT_PAGED: u32 = 0x0800_0000;
    pub const MEM_SHARED: u32 = 0x1000_0000;
    pub const MEM_EXECUTE: u32 = 0x2000_0000;
    pub const MEM_READ: u32 = 0x4000_0000;
    pub const MEM_WRITE: u32 = 0x8000_0000;

    /// The bits that say a section is aligned to `alignment`, a power of 2
    /// up to 8192 (`ALIGN_16BYTES` is 16's).
    pub const fn aligned(alignment: u32) -> u32 {
        (alignment.trailing_zeros() + 1) << ALIGN_SHIFT
    }

    /// The alignment an object section requests, in bytes, if any.
    pub const fn alignment(flags: u32) -> Option<u32> {
        match (flags & ALIGN_MASK) >> ALIGN_SHIFT {
            n @ 1..=14 => Some(1 << (n - 1)),
            _ => None,
        }
    }
}

/// A symbol's special section numbers (`IMAGE_SYM_*`): what a symbol's
/// `SectionNumber` says when it names no section.
pub mod section_number {
    /// `IMAGE_SYM_UNDEFINED`: an external reference, or (with a nonzero
    /// value) a common symbol.
    pub const UNDEFINED: i32 = 0;
    /// `IMAGE_SYM_ABSOLUTE`: the value is an absolute value.
    pub const ABSOLUTE: i32 = -1;
    /// `IMAGE_SYM_DEBUG`: debugging information (`.file`).
    pub const DEBUG: i32 = -2;
    /// The largest section number a regular object's 16-bit field holds
    /// (`IMAGE_SYM_SECTION_MAX`): the values above it are negative
    /// numbers, as the object model and LLVM read them.
    pub const MAX_REGULAR: u16 = 0xFEFF;
    /// The most negative number a regular object's 16-bit field holds:
    /// 0xFF00, the first above [`MAX_REGULAR`], read as signed.
    pub const MIN_REGULAR: i32 = -0x100;
}

#[cfg(test)]
mod tests {
    use super::section_number;

    #[test]
    fn regular_section_numbers() {
        assert_eq!(
            section_number::MIN_REGULAR,
            i32::from((section_number::MAX_REGULAR + 1).cast_signed())
        );
    }
}

/// A symbol's storage class (`IMAGE_SYM_CLASS_*`): what kind of symbol it
/// is. Any value can be held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StorageClass(pub u8);

impl StorageClass {
    pub const END_OF_FUNCTION: StorageClass = StorageClass(0xFF);
    pub const NULL: StorageClass = StorageClass(0);
    pub const AUTOMATIC: StorageClass = StorageClass(1);
    pub const EXTERNAL: StorageClass = StorageClass(2);
    pub const STATIC: StorageClass = StorageClass(3);
    pub const REGISTER: StorageClass = StorageClass(4);
    pub const EXTERNAL_DEF: StorageClass = StorageClass(5);
    pub const LABEL: StorageClass = StorageClass(6);
    pub const UNDEFINED_LABEL: StorageClass = StorageClass(7);
    pub const MEMBER_OF_STRUCT: StorageClass = StorageClass(8);
    pub const ARGUMENT: StorageClass = StorageClass(9);
    pub const STRUCT_TAG: StorageClass = StorageClass(10);
    pub const MEMBER_OF_UNION: StorageClass = StorageClass(11);
    pub const UNION_TAG: StorageClass = StorageClass(12);
    pub const TYPE_DEFINITION: StorageClass = StorageClass(13);
    pub const UNDEFINED_STATIC: StorageClass = StorageClass(14);
    pub const ENUM_TAG: StorageClass = StorageClass(15);
    pub const MEMBER_OF_ENUM: StorageClass = StorageClass(16);
    pub const REGISTER_PARAM: StorageClass = StorageClass(17);
    pub const BIT_FIELD: StorageClass = StorageClass(18);
    pub const FAR_EXTERNAL: StorageClass = StorageClass(68);
    pub const BLOCK: StorageClass = StorageClass(100);
    /// `.bf`, `.ef`, and `.lf`.
    pub const FUNCTION: StorageClass = StorageClass(101);
    pub const END_OF_STRUCT: StorageClass = StorageClass(102);
    /// `.file`.
    pub const FILE: StorageClass = StorageClass(103);
    pub const SECTION: StorageClass = StorageClass(104);
    pub const WEAK_EXTERNAL: StorageClass = StorageClass(105);
    pub const CLR_TOKEN: StorageClass = StorageClass(107);
}

/// How the linker chooses among COMDAT sections of the same name
/// (`IMAGE_COMDAT_SELECT_*`, a section definition's `Selection`). Any
/// value can be held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ComdatSelection(pub u8);

impl ComdatSelection {
    pub const NODUPLICATES: ComdatSelection = ComdatSelection(1);
    pub const ANY: ComdatSelection = ComdatSelection(2);
    pub const SAME_SIZE: ComdatSelection = ComdatSelection(3);
    pub const EXACT_MATCH: ComdatSelection = ComdatSelection(4);
    pub const ASSOCIATIVE: ComdatSelection = ComdatSelection(5);
    pub const LARGEST: ComdatSelection = ComdatSelection(6);
    pub const NEWEST: ComdatSelection = ComdatSelection(7);
}

/// The `Type` field's complex type for a function (`IMAGE_SYM_DTYPE_FUNCTION
/// << 4`), and its mask.
pub mod symbol_type {
    /// A function: `0x20`, as MSVC and LLVM write for every function.
    pub const FUNCTION: u16 = 0x20;
    /// The complex type's bits.
    pub const COMPLEX_MASK: u16 = 0x30;

    /// Whether a symbol of the type `kind` is a function.
    pub const fn is_function(kind: u16) -> bool {
        kind & COMPLEX_MASK == FUNCTION
    }
}

/// The bits of an object's `@feat.00` symbol's value: what the compiler says
/// the object is fit for, or was compiled with.
pub mod object_features {
    /// Its exception handlers are in `.sxdata` (x86's SafeSEH).
    pub const SAFE_SEH: u32 = 0x0000_0001;
    /// `/GS`.
    pub const GS: u32 = 0x0000_0100;
    /// `/sdl`.
    pub const SDL: u32 = 0x0000_0200;
    /// `/guard:cf`.
    pub const GUARD_CF: u32 = 0x0000_0800;
    /// `/guard:ehcont`.
    pub const GUARD_EHCONT: u32 = 0x0000_4000;
    /// `/kernel`.
    pub const KERNEL: u32 = 0x4000_0000;
    /// The compiler knows of `/kernel`.
    pub const KNOWS_KERNEL: u32 = 0x8000_0000;
}

/// The names of the symbols an import library defines (`lib.exe`'s, and what
/// every linker looks for): an import's, and its library's own objects'.
pub mod import_names {
    /// Before an imported name: the symbol of its import address table's
    /// entry (`__imp_f`).
    pub const ADDRESS_PREFIX: &[u8] = b"__imp_";
    /// Before a DLL's name without its extension: the symbol of its import
    /// descriptor (`__IMPORT_DESCRIPTOR_KERNEL32`).
    pub const DESCRIPTOR_PREFIX: &[u8] = b"__IMPORT_DESCRIPTOR_";
    /// The null import descriptor's symbol: the import directory's end.
    pub const NULL_DESCRIPTOR: &[u8] = b"__NULL_IMPORT_DESCRIPTOR";
    /// The first byte of a null thunk's symbol, before its DLL's name
    /// without its extension (`\x7fKERNEL32_NULL_THUNK_DATA`): the end of the
    /// DLL's import lookup and address tables.
    pub const NULL_THUNK_FIRST: u8 = 0x7F;
    /// The end of a null thunk's symbol.
    pub const NULL_THUNK_SUFFIX: &[u8] = b"_NULL_THUNK_DATA";
}

/// `IMAGE_WEAK_EXTERN_SEARCH_*`: how a weak external's default is used.
pub mod weak_search {
    /// No library search for the symbol: the default is used if no object
    /// defines it.
    pub const NOLIBRARY: u32 = 1;
    /// Libraries are searched for the symbol before the default is used.
    pub const LIBRARY: u32 = 2;
    /// The symbol is an alias of the default.
    pub const ALIAS: u32 = 3;
    /// An anti-dependency (ARM64EC): the default is used unless the symbol
    /// is defined, and the symbol doesn't pull a member in.
    pub const ANTI_DEPENDENCY: u32 = 4;
}

/// Hexadecimal formatting shows the value (`{:#x}`), as of the number.
macro_rules! hex {
    ($($t:ty),*) => {$(
        impl core::fmt::LowerHex for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::LowerHex::fmt(&self.0, f)
            }
        }

        impl core::fmt::UpperHex for $t {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                core::fmt::UpperHex::fmt(&self.0, f)
            }
        }
    )*};
}

hex!(StorageClass, ComdatSelection, crate::Machine);
