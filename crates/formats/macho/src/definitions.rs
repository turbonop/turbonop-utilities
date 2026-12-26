//! Mach-O's definitions (`<mach-o/loader.h>`'s, `<mach-o/nlist.h>`'s, and
//! `<mach-o/fat.h>`'s, as LLVM's `BinaryFormat/MachO.h` has them): typed
//! where a value has a closed meaning, constants where it is a set of
//! flags or a mask.

use turbonop_core::Endian;

macro_rules! newtype {
    (
        $(#[$meta:meta])*
        $name:ident($int:ty) {
            $($(#[$const_meta:meta])* $constant:ident = $value:expr;)*
        }
    ) => {
        $(#[$meta])*
        ///
        /// Any value can be held, not only those named here: a file written
        /// back keeps the value it was read with.
        #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub $int);

        impl $name {
            $($(#[$const_meta])* pub const $constant: $name = $name($value);)*
        }

        impl From<$int> for $name {
            fn from(value: $int) -> Self {
                $name(value)
            }
        }
    };
}

/// The magic numbers: a thin file's first word (in its byte order; read
/// little-endian, a big-endian file's is the `CIGAM`), and a universal
/// file's (big-endian always).
pub mod magic {
    /// A 32-bit file's (`MH_MAGIC`).
    pub const MH_MAGIC: u32 = 0xFEED_FACE;
    /// A 32-bit file's, of the other byte order (`MH_CIGAM`).
    pub const MH_CIGAM: u32 = 0xCEFA_EDFE;
    /// A 64-bit file's (`MH_MAGIC_64`).
    pub const MH_MAGIC_64: u32 = 0xFEED_FACF;
    pub const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
    /// A universal file's (`FAT_MAGIC`), with 32-bit offsets.
    pub const FAT_MAGIC: u32 = 0xCAFE_BABE;
    pub const FAT_CIGAM: u32 = 0xBEBA_FECA;
    /// A universal file's with 64-bit offsets (`FAT_MAGIC_64`).
    pub const FAT_MAGIC_64: u32 = 0xCAFE_BABF;
    pub const FAT_CIGAM_64: u32 = 0xBFBA_FECA;
}

newtype! {
    /// What a file is (`filetype`, `MH_*`).
    FileType(u32) {
        /// A relocatable object (`MH_OBJECT`).
        OBJECT = 0x1;
        EXECUTE = 0x2;
        /// A fixed-VM shared library.
        FVMLIB = 0x3;
        CORE = 0x4;
        PRELOAD = 0x5;
        DYLIB = 0x6;
        /// The dynamic linker (`dyld`).
        DYLINKER = 0x7;
        BUNDLE = 0x8;
        /// A library's symbols only (its stubs).
        DYLIB_STUB = 0x9;
        /// A companion file with only debug sections (`MH_DSYM`).
        DSYM = 0xA;
        KEXT_BUNDLE = 0xB;
        /// A file set: a kernel collection (`MH_FILESET`).
        FILESET = 0xC;
        GPU_EXECUTE = 0xD;
        GPU_DYLIB = 0xE;
    }
}

impl FileType {
    /// Its name as llvm-readobj shows it (`Relocatable`, `Executable`,
    /// `DynamicLibrary`, ...), for those LLVM names.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            FileType::OBJECT => "Relocatable",
            FileType::EXECUTE => "Executable",
            FileType::FVMLIB => "FixedVMLibrary",
            FileType::CORE => "Core",
            FileType::PRELOAD => "PreloadedExecutable",
            FileType::DYLIB => "DynamicLibrary",
            FileType::DYLINKER => "DynamicLinker",
            FileType::BUNDLE => "Bundle",
            FileType::DYLIB_STUB => "DynamicLibraryStub",
            FileType::DSYM => "DWARFSymbol",
            FileType::KEXT_BUNDLE => "KextBundle",
            _ => return None,
        })
    }
}

/// What kind of Mach-O file a file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A universal ("fat") file, holding thin files for several CPUs.
    Universal,
    /// A thin file, of this type.
    Thin(FileType),
}

/// What kind of Mach-O file `data` is, from its magic and (a thin file's)
/// file type alone, or `None` if it isn't Mach-O or is too short to say.
/// A universal file's magic is a Java class file's too; they are told
/// apart as [`is_fat`](crate::is_fat) does.
pub fn file_kind(data: &[u8]) -> Option<FileKind> {
    if crate::is_fat(data) {
        return Some(FileKind::Universal);
    }
    let endian = match turbonop_core::u32_at(data, 0, Endian::Little)? {
        magic::MH_MAGIC | magic::MH_MAGIC_64 => Endian::Little,
        magic::MH_CIGAM | magic::MH_CIGAM_64 => Endian::Big,
        _ => return None,
    };
    Some(FileKind::Thin(FileType(turbonop_core::u32_at(
        data, 12, endian,
    )?)))
}

/// The header's flags (`flags`, `MH_*`): a set of bits.
pub mod header_flags {
    /// No undefined references.
    pub const MH_NOUNDEFS: u32 = 0x1;
    pub const MH_INCRLINK: u32 = 0x2;
    /// For the dynamic linker.
    pub const MH_DYLDLINK: u32 = 0x4;
    pub const MH_BINDATLOAD: u32 = 0x8;
    pub const MH_PREBOUND: u32 = 0x10;
    pub const MH_SPLIT_SEGS: u32 = 0x20;
    pub const MH_LAZY_INIT: u32 = 0x40;
    /// Two-level namespace bindings.
    pub const MH_TWOLEVEL: u32 = 0x80;
    pub const MH_FORCE_FLAT: u32 = 0x100;
    pub const MH_NOMULTIDEFS: u32 = 0x200;
    pub const MH_NOFIXPREBINDING: u32 = 0x400;
    pub const MH_PREBINDABLE: u32 = 0x800;
    pub const MH_ALLMODSBOUND: u32 = 0x1000;
    /// An object's sections can be split at its symbols.
    pub const MH_SUBSECTIONS_VIA_SYMBOLS: u32 = 0x2000;
    pub const MH_CANONICAL: u32 = 0x4000;
    pub const MH_WEAK_DEFINES: u32 = 0x8000;
    pub const MH_BINDS_TO_WEAK: u32 = 0x1_0000;
    /// The stack may be executed.
    pub const MH_ALLOW_STACK_EXECUTION: u32 = 0x2_0000;
    pub const MH_ROOT_SAFE: u32 = 0x4_0000;
    pub const MH_SETUID_SAFE: u32 = 0x8_0000;
    pub const MH_NO_REEXPORTED_DYLIBS: u32 = 0x10_0000;
    /// Loaded at a random address.
    pub const MH_PIE: u32 = 0x20_0000;
    pub const MH_DEAD_STRIPPABLE_DYLIB: u32 = 0x40_0000;
    pub const MH_HAS_TLV_DESCRIPTORS: u32 = 0x80_0000;
    /// The heap may not be executed.
    pub const MH_NO_HEAP_EXECUTION: u32 = 0x100_0000;
    pub const MH_APP_EXTENSION_SAFE: u32 = 0x200_0000;
    pub const MH_NLIST_OUTOFSYNC_WITH_DYLDINFO: u32 = 0x400_0000;
    pub const MH_SIM_SUPPORT: u32 = 0x800_0000;
    /// In the dyld shared cache.
    pub const MH_DYLIB_IN_CACHE: u32 = 0x8000_0000;

    /// The flags llvm-readobj names, and their names, in value order.
    pub const NAMES: &[(&str, u32)] = &[
        ("MH_NOUNDEFS", MH_NOUNDEFS),
        ("MH_INCRLINK", MH_INCRLINK),
        ("MH_DYLDLINK", MH_DYLDLINK),
        ("MH_BINDATLOAD", MH_BINDATLOAD),
        ("MH_PREBOUND", MH_PREBOUND),
        ("MH_SPLIT_SEGS", MH_SPLIT_SEGS),
        ("MH_LAZY_INIT", MH_LAZY_INIT),
        ("MH_TWOLEVEL", MH_TWOLEVEL),
        ("MH_FORCE_FLAT", MH_FORCE_FLAT),
        ("MH_NOMULTIDEFS", MH_NOMULTIDEFS),
        ("MH_NOFIXPREBINDING", MH_NOFIXPREBINDING),
        ("MH_PREBINDABLE", MH_PREBINDABLE),
        ("MH_ALLMODSBOUND", MH_ALLMODSBOUND),
        ("MH_SUBSECTIONS_VIA_SYMBOLS", MH_SUBSECTIONS_VIA_SYMBOLS),
        ("MH_CANONICAL", MH_CANONICAL),
        ("MH_WEAK_DEFINES", MH_WEAK_DEFINES),
        ("MH_BINDS_TO_WEAK", MH_BINDS_TO_WEAK),
        ("MH_ALLOW_STACK_EXECUTION", MH_ALLOW_STACK_EXECUTION),
        ("MH_ROOT_SAFE", MH_ROOT_SAFE),
        ("MH_SETUID_SAFE", MH_SETUID_SAFE),
        ("MH_NO_REEXPORTED_DYLIBS", MH_NO_REEXPORTED_DYLIBS),
        ("MH_PIE", MH_PIE),
        ("MH_DEAD_STRIPPABLE_DYLIB", MH_DEAD_STRIPPABLE_DYLIB),
        ("MH_HAS_TLV_DESCRIPTORS", MH_HAS_TLV_DESCRIPTORS),
        ("MH_NO_HEAP_EXECUTION", MH_NO_HEAP_EXECUTION),
        ("MH_APP_EXTENSION_SAFE", MH_APP_EXTENSION_SAFE),
    ];
}

newtype! {
    /// A load command's type (`cmd`, `LC_*`). Those dyld must understand
    /// to load the image have [`LoadCommandType::REQ_DYLD`] set.
    LoadCommandType(u32) {
        SEGMENT = 0x1;
        SYMTAB = 0x2;
        SYMSEG = 0x3;
        THREAD = 0x4;
        UNIXTHREAD = 0x5;
        LOADFVMLIB = 0x6;
        IDFVMLIB = 0x7;
        IDENT = 0x8;
        FVMFILE = 0x9;
        PREPAGE = 0xA;
        DYSYMTAB = 0xB;
        LOAD_DYLIB = 0xC;
        ID_DYLIB = 0xD;
        LOAD_DYLINKER = 0xE;
        ID_DYLINKER = 0xF;
        PREBOUND_DYLIB = 0x10;
        ROUTINES = 0x11;
        SUB_FRAMEWORK = 0x12;
        SUB_UMBRELLA = 0x13;
        SUB_CLIENT = 0x14;
        SUB_LIBRARY = 0x15;
        TWOLEVEL_HINTS = 0x16;
        PREBIND_CKSUM = 0x17;
        LOAD_WEAK_DYLIB = 0x8000_0018;
        SEGMENT_64 = 0x19;
        ROUTINES_64 = 0x1A;
        UUID = 0x1B;
        RPATH = 0x8000_001C;
        CODE_SIGNATURE = 0x1D;
        SEGMENT_SPLIT_INFO = 0x1E;
        REEXPORT_DYLIB = 0x8000_001F;
        LAZY_LOAD_DYLIB = 0x20;
        ENCRYPTION_INFO = 0x21;
        DYLD_INFO = 0x22;
        DYLD_INFO_ONLY = 0x8000_0022;
        LOAD_UPWARD_DYLIB = 0x8000_0023;
        VERSION_MIN_MACOSX = 0x24;
        VERSION_MIN_IPHONEOS = 0x25;
        FUNCTION_STARTS = 0x26;
        DYLD_ENVIRONMENT = 0x27;
        MAIN = 0x8000_0028;
        DATA_IN_CODE = 0x29;
        SOURCE_VERSION = 0x2A;
        DYLIB_CODE_SIGN_DRS = 0x2B;
        ENCRYPTION_INFO_64 = 0x2C;
        LINKER_OPTION = 0x2D;
        LINKER_OPTIMIZATION_HINT = 0x2E;
        VERSION_MIN_TVOS = 0x2F;
        VERSION_MIN_WATCHOS = 0x30;
        NOTE = 0x31;
        BUILD_VERSION = 0x32;
        DYLD_EXPORTS_TRIE = 0x8000_0033;
        DYLD_CHAINED_FIXUPS = 0x8000_0034;
        FILESET_ENTRY = 0x8000_0035;
        ATOM_INFO = 0x36;
        FUNCTION_VARIANTS = 0x37;
        FUNCTION_VARIANT_FIXUPS = 0x38;
        TARGET_TRIPLE = 0x39;
    }
}

impl LoadCommandType {
    /// The bit set in the commands dyld must understand to load the image
    /// (`LC_REQ_DYLD`).
    pub const REQ_DYLD: u32 = 0x8000_0000;

    /// Its constant's name (`LC_SEGMENT_64`), for those named.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::SEGMENT => "LC_SEGMENT",
            Self::SYMTAB => "LC_SYMTAB",
            Self::SYMSEG => "LC_SYMSEG",
            Self::THREAD => "LC_THREAD",
            Self::UNIXTHREAD => "LC_UNIXTHREAD",
            Self::LOADFVMLIB => "LC_LOADFVMLIB",
            Self::IDFVMLIB => "LC_IDFVMLIB",
            Self::IDENT => "LC_IDENT",
            Self::FVMFILE => "LC_FVMFILE",
            Self::PREPAGE => "LC_PREPAGE",
            Self::DYSYMTAB => "LC_DYSYMTAB",
            Self::LOAD_DYLIB => "LC_LOAD_DYLIB",
            Self::ID_DYLIB => "LC_ID_DYLIB",
            Self::LOAD_DYLINKER => "LC_LOAD_DYLINKER",
            Self::ID_DYLINKER => "LC_ID_DYLINKER",
            Self::PREBOUND_DYLIB => "LC_PREBOUND_DYLIB",
            Self::ROUTINES => "LC_ROUTINES",
            Self::SUB_FRAMEWORK => "LC_SUB_FRAMEWORK",
            Self::SUB_UMBRELLA => "LC_SUB_UMBRELLA",
            Self::SUB_CLIENT => "LC_SUB_CLIENT",
            Self::SUB_LIBRARY => "LC_SUB_LIBRARY",
            Self::TWOLEVEL_HINTS => "LC_TWOLEVEL_HINTS",
            Self::PREBIND_CKSUM => "LC_PREBIND_CKSUM",
            Self::LOAD_WEAK_DYLIB => "LC_LOAD_WEAK_DYLIB",
            Self::SEGMENT_64 => "LC_SEGMENT_64",
            Self::ROUTINES_64 => "LC_ROUTINES_64",
            Self::UUID => "LC_UUID",
            Self::RPATH => "LC_RPATH",
            Self::CODE_SIGNATURE => "LC_CODE_SIGNATURE",
            Self::SEGMENT_SPLIT_INFO => "LC_SEGMENT_SPLIT_INFO",
            Self::REEXPORT_DYLIB => "LC_REEXPORT_DYLIB",
            Self::LAZY_LOAD_DYLIB => "LC_LAZY_LOAD_DYLIB",
            Self::ENCRYPTION_INFO => "LC_ENCRYPTION_INFO",
            Self::DYLD_INFO => "LC_DYLD_INFO",
            Self::DYLD_INFO_ONLY => "LC_DYLD_INFO_ONLY",
            Self::LOAD_UPWARD_DYLIB => "LC_LOAD_UPWARD_DYLIB",
            Self::VERSION_MIN_MACOSX => "LC_VERSION_MIN_MACOSX",
            Self::VERSION_MIN_IPHONEOS => "LC_VERSION_MIN_IPHONEOS",
            Self::FUNCTION_STARTS => "LC_FUNCTION_STARTS",
            Self::DYLD_ENVIRONMENT => "LC_DYLD_ENVIRONMENT",
            Self::MAIN => "LC_MAIN",
            Self::DATA_IN_CODE => "LC_DATA_IN_CODE",
            Self::SOURCE_VERSION => "LC_SOURCE_VERSION",
            Self::DYLIB_CODE_SIGN_DRS => "LC_DYLIB_CODE_SIGN_DRS",
            Self::ENCRYPTION_INFO_64 => "LC_ENCRYPTION_INFO_64",
            Self::LINKER_OPTION => "LC_LINKER_OPTION",
            Self::LINKER_OPTIMIZATION_HINT => "LC_LINKER_OPTIMIZATION_HINT",
            Self::VERSION_MIN_TVOS => "LC_VERSION_MIN_TVOS",
            Self::VERSION_MIN_WATCHOS => "LC_VERSION_MIN_WATCHOS",
            Self::NOTE => "LC_NOTE",
            Self::BUILD_VERSION => "LC_BUILD_VERSION",
            Self::DYLD_EXPORTS_TRIE => "LC_DYLD_EXPORTS_TRIE",
            Self::DYLD_CHAINED_FIXUPS => "LC_DYLD_CHAINED_FIXUPS",
            Self::FILESET_ENTRY => "LC_FILESET_ENTRY",
            Self::ATOM_INFO => "LC_ATOM_INFO",
            Self::FUNCTION_VARIANTS => "LC_FUNCTION_VARIANTS",
            Self::FUNCTION_VARIANT_FIXUPS => "LC_FUNCTION_VARIANT_FIXUPS",
            Self::TARGET_TRIPLE => "LC_TARGET_TRIPLE",
            _ => return None,
        })
    }
}

/// A segment's flags (`flags`, `SG_*`): a set of bits.
pub mod segment_flags {
    pub const SG_HIGHVM: u32 = 0x1;
    pub const SG_FVMLIB: u32 = 0x2;
    pub const SG_NORELOC: u32 = 0x4;
    pub const SG_PROTECTED_VERSION_1: u32 = 0x8;
    pub const SG_READ_ONLY: u32 = 0x10;
}

/// A segment's protections (`maxprot`, `initprot`): a set of bits.
pub mod vm_protection {
    pub const VM_PROT_NONE: u32 = 0;
    pub const VM_PROT_READ: u32 = 1;
    pub const VM_PROT_WRITE: u32 = 2;
    pub const VM_PROT_EXECUTE: u32 = 4;
}

newtype! {
    /// A section's type (the low byte of its flags, `S_*`).
    SectionType(u8) {
        REGULAR = 0x0;
        /// Zero-fill on demand: no bytes in the file.
        ZEROFILL = 0x1;
        CSTRING_LITERALS = 0x2;
        /// `S_4BYTE_LITERALS`.
        FOUR_BYTE_LITERALS = 0x3;
        /// `S_8BYTE_LITERALS`.
        EIGHT_BYTE_LITERALS = 0x4;
        LITERAL_POINTERS = 0x5;
        NON_LAZY_SYMBOL_POINTERS = 0x6;
        LAZY_SYMBOL_POINTERS = 0x7;
        SYMBOL_STUBS = 0x8;
        MOD_INIT_FUNC_POINTERS = 0x9;
        MOD_TERM_FUNC_POINTERS = 0xA;
        /// Duplicates the linker coalesces: one of several definitions is
        /// kept.
        COALESCED = 0xB;
        /// Zero-fill that may be larger than 4 GiB.
        GB_ZEROFILL = 0xC;
        INTERPOSING = 0xD;
        /// `S_16BYTE_LITERALS`.
        SIXTEEN_BYTE_LITERALS = 0xE;
        DTRACE_DOF = 0xF;
        LAZY_DYLIB_SYMBOL_POINTERS = 0x10;
        THREAD_LOCAL_REGULAR = 0x11;
        THREAD_LOCAL_ZEROFILL = 0x12;
        THREAD_LOCAL_VARIABLES = 0x13;
        THREAD_LOCAL_VARIABLE_POINTERS = 0x14;
        THREAD_LOCAL_INIT_FUNCTION_POINTERS = 0x15;
        INIT_FUNC_OFFSETS = 0x16;
    }
}

impl SectionType {
    /// The type section flags give (their low byte).
    pub const fn from_flags(flags: u32) -> SectionType {
        SectionType((flags & section_flags::SECTION_TYPE) as u8)
    }

    /// Whether it occupies memory only (zero-fill: `S_ZEROFILL`,
    /// `S_GB_ZEROFILL`, `S_THREAD_LOCAL_ZEROFILL`).
    pub const fn is_zerofill(self) -> bool {
        matches!(
            self,
            SectionType::ZEROFILL | SectionType::GB_ZEROFILL | SectionType::THREAD_LOCAL_ZEROFILL
        )
    }

    /// Its name as llvm-readobj shows it (`Regular`, `ZeroFill`, ...), for
    /// those LLVM names.
    pub fn name(self) -> Option<&'static str> {
        const NAMES: &[&str] = &[
            "Regular",
            "ZeroFill",
            "CStringLiterals",
            "4ByteLiterals",
            "8ByteLiterals",
            "LiteralPointers",
            "NonLazySymbolPointers",
            "LazySymbolPointers",
            "SymbolStubs",
            "ModInitFuncPointers",
            "ModTermFuncPointers",
            "Coalesced",
            "GBZeroFill",
            "Interposing",
            "16ByteLiterals",
            "DTraceDOF",
            "LazyDylibSymbolPointers",
            "ThreadLocalRegular",
            "ThreadLocalZerofill",
            "ThreadLocalVariables",
            "ThreadLocalVariablePointers",
            "ThreadLocalInitFunctionPointers",
        ];
        NAMES.get(usize::from(self.0)).copied()
    }
}

/// A section's flags (`flags`): its type (the low byte, a
/// [`SectionType`]) and its attributes (`S_ATTR_*`, a set of bits).
pub mod section_flags {
    /// The type's bits (`SECTION_TYPE`).
    pub const SECTION_TYPE: u32 = 0xFF;
    /// The attributes' bits (`SECTION_ATTRIBUTES`).
    pub const SECTION_ATTRIBUTES: u32 = 0xFFFF_FF00;
    /// The attributes the user sets (`SECTION_ATTRIBUTES_USR`).
    pub const SECTION_ATTRIBUTES_USR: u32 = 0xFF00_0000;
    /// The attributes the assembler sets (`SECTION_ATTRIBUTES_SYS`).
    pub const SECTION_ATTRIBUTES_SYS: u32 = 0x00FF_FF00;
    /// Only instructions.
    pub const S_ATTR_PURE_INSTRUCTIONS: u32 = 0x8000_0000;
    pub const S_ATTR_NO_TOC: u32 = 0x4000_0000;
    pub const S_ATTR_STRIP_STATIC_SYMS: u32 = 0x2000_0000;
    pub const S_ATTR_NO_DEAD_STRIP: u32 = 0x1000_0000;
    pub const S_ATTR_LIVE_SUPPORT: u32 = 0x0800_0000;
    pub const S_ATTR_SELF_MODIFYING_CODE: u32 = 0x0400_0000;
    /// Debug information (DWARF), not loaded.
    pub const S_ATTR_DEBUG: u32 = 0x0200_0000;
    /// Some instructions.
    pub const S_ATTR_SOME_INSTRUCTIONS: u32 = 0x0000_0400;
    pub const S_ATTR_EXT_RELOC: u32 = 0x0000_0200;
    pub const S_ATTR_LOC_RELOC: u32 = 0x0000_0100;
}

newtype! {
    /// A symbol's type (`n_type`'s `N_TYPE` bits; see [`nlist`]).
    SymbolType(u8) {
        /// Undefined (or, with a value, common).
        UNDF = 0x0;
        ABS = 0x2;
        /// Defined in the section `n_sect`.
        SECT = 0xE;
        /// Prebound undefined.
        PBUD = 0xC;
        /// An alias of another symbol (its value is the other's name's
        /// offset in the string table).
        INDR = 0xA;
    }
}

impl SymbolType {
    /// The type an `n_type` gives (its `N_TYPE` bits).
    pub const fn from_n_type(n_type: u8) -> SymbolType {
        SymbolType(n_type & nlist::N_TYPE)
    }
}

newtype! {
    /// A debugger (STABS) entry's type (`n_type`, when any `N_STAB` bit is
    /// set): the debug map a linker leaves in an image whose DWARF stays
    /// in its objects, among others.
    StabType(u8) {
        /// A global variable (its address, from ld64, is 0: the symbol's).
        GSYM = 0x20;
        FNAME = 0x22;
        /// A function: its address, then (an entry with no name) its size.
        FUN = 0x24;
        /// A static variable.
        STSYM = 0x26;
        /// A static variable in zero-fill memory.
        LCSYM = 0x28;
        /// A function's start (the entries up to `N_ENSYM` describe it).
        BNSYM = 0x2E;
        PC = 0x30;
        /// An AST file's path (Swift's modules).
        AST = 0x32;
        OPT = 0x3C;
        RSYM = 0x40;
        SLINE = 0x44;
        /// A function's end.
        ENSYM = 0x4E;
        SSYM = 0x60;
        /// A source file (an empty name ends the object's entries).
        SO = 0x64;
        /// An object file: its path, and its modification time.
        OSO = 0x66;
        LIB = 0x68;
        LSYM = 0x80;
        BINCL = 0x82;
        SOL = 0x84;
        PARAMS = 0x86;
        VERSION = 0x88;
        OLEVEL = 0x8A;
        PSYM = 0xA0;
        EINCL = 0xA2;
        ENTRY = 0xA4;
        LBRAC = 0xC0;
        EXCL = 0xC2;
        RBRAC = 0xE0;
        BCOMM = 0xE2;
        ECOMM = 0xE4;
        ECOML = 0xE8;
        LENG = 0xFE;
    }
}

/// A symbol's fields' bits and special values (`<mach-o/nlist.h>`).
pub mod nlist {
    /// `n_type`: the bits that make it a debugger (STABS) entry
    /// (`N_STAB`; the whole byte is then a `StabType`).
    pub const N_STAB: u8 = 0xE0;
    /// `n_type`: private external.
    pub const N_PEXT: u8 = 0x10;
    /// `n_type`: the bits of its `SymbolType`.
    pub const N_TYPE: u8 = 0x0E;
    /// `n_type`: external.
    pub const N_EXT: u8 = 0x01;

    /// `n_sect`: in no section.
    pub const NO_SECT: u8 = 0;
    /// `n_sect`: the most sections a file can number.
    pub const MAX_SECT: u8 = 0xFF;

    /// `n_desc`: an undefined symbol's reference type's bits.
    pub const REFERENCE_TYPE: u16 = 0x7;
    pub const REFERENCE_FLAG_UNDEFINED_NON_LAZY: u16 = 0;
    pub const REFERENCE_FLAG_UNDEFINED_LAZY: u16 = 1;
    pub const REFERENCE_FLAG_DEFINED: u16 = 2;
    pub const REFERENCE_FLAG_PRIVATE_DEFINED: u16 = 3;
    pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_NON_LAZY: u16 = 4;
    pub const REFERENCE_FLAG_PRIVATE_UNDEFINED_LAZY: u16 = 5;
    /// `n_desc`: a Thumb function.
    pub const N_ARM_THUMB_DEF: u16 = 0x8;
    /// `n_desc`: referenced by dyld (never stripped).
    pub const REFERENCED_DYNAMICALLY: u16 = 0x10;
    pub const N_NO_DEAD_STRIP: u16 = 0x20;
    /// `n_desc`: a weak reference: it may stay undefined.
    pub const N_WEAK_REF: u16 = 0x40;
    /// `n_desc`: a weak definition: another may take its place.
    pub const N_WEAK_DEF: u16 = 0x80;
    pub const N_SYMBOL_RESOLVER: u16 = 0x100;
    /// `n_desc`: an entry within the atom before it, not an atom's start.
    pub const N_ALT_ENTRY: u16 = 0x200;
    pub const N_COLD_FUNC: u16 = 0x400;

    /// A two-level namespace library ordinal (`n_desc`'s high byte; a
    /// bind's ordinal): the image itself.
    pub const SELF_LIBRARY_ORDINAL: u8 = 0x0;
    pub const MAX_LIBRARY_ORDINAL: u8 = 0xFD;
    pub const DYNAMIC_LOOKUP_ORDINAL: u8 = 0xFE;
    pub const EXECUTABLE_ORDINAL: u8 = 0xFF;
}

/// The indirect symbol table's special entries (`INDIRECT_SYMBOL_*`).
pub mod indirect_symbol {
    /// A local symbol's entry (no index).
    pub const INDIRECT_SYMBOL_LOCAL: u32 = 0x8000_0000;
    /// An absolute symbol's entry.
    pub const INDIRECT_SYMBOL_ABS: u32 = 0x4000_0000;
}

newtype! {
    /// The platform an image is built for (`LC_BUILD_VERSION`'s
    /// `platform`, `PLATFORM_*`).
    Platform(u32) {
        UNKNOWN = 0;
        MACOS = 1;
        IOS = 2;
        TVOS = 3;
        WATCHOS = 4;
        BRIDGEOS = 5;
        MACCATALYST = 6;
        IOSSIMULATOR = 7;
        TVOSSIMULATOR = 8;
        WATCHOSSIMULATOR = 9;
        DRIVERKIT = 10;
        XROS = 11;
        XROS_SIMULATOR = 12;
    }
}

impl Platform {
    /// Its name as `ld -platform_version` spells it (`macos`, `ios`,
    /// `iossim`, `macCatalyst`, `xros`, ...), for those it names.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Platform::MACOS => "macos",
            Platform::IOS => "ios",
            Platform::TVOS => "tvos",
            Platform::WATCHOS => "watchos",
            Platform::BRIDGEOS => "bridgeos",
            Platform::MACCATALYST => "macCatalyst",
            Platform::IOSSIMULATOR => "iossim",
            Platform::TVOSSIMULATOR => "tvossim",
            Platform::WATCHOSSIMULATOR => "watchossim",
            Platform::DRIVERKIT => "driverkit",
            Platform::XROS => "xros",
            Platform::XROS_SIMULATOR => "xrsimulator",
            _ => return None,
        })
    }
}

impl Platform {
    /// Its name as Apple writes it: `macOS`, `iOS Simulator`, `visionOS`.
    pub const fn title(self) -> Option<&'static str> {
        Some(match self {
            Platform::MACOS => "macOS",
            Platform::IOS => "iOS",
            Platform::TVOS => "tvOS",
            Platform::WATCHOS => "watchOS",
            Platform::BRIDGEOS => "bridgeOS",
            Platform::MACCATALYST => "Mac Catalyst",
            Platform::IOSSIMULATOR => "iOS Simulator",
            Platform::TVOSSIMULATOR => "tvOS Simulator",
            Platform::WATCHOSSIMULATOR => "watchOS Simulator",
            Platform::DRIVERKIT => "DriverKit",
            Platform::XROS => "visionOS",
            Platform::XROS_SIMULATOR => "visionOS Simulator",
            _ => return None,
        })
    }
}

impl core::fmt::Display for Platform {
    /// Its [`name`](Platform::name), or `unknown(<n>)`.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.name() {
            Some(name) => f.write_str(name),
            None => write!(f, "unknown({})", self.0),
        }
    }
}

newtype! {
    /// A tool that built an image (`build_tool_version`'s `tool`,
    /// `TOOL_*`).
    Tool(u32) {
        CLANG = 1;
        SWIFT = 2;
        /// Apple's ld64, or its successor.
        LD = 3;
        LLD = 4;
        DSYMUTIL = 5;
        METAL = 1024;
        AIRLLD = 1025;
        AIRNT = 1026;
        AIRNT_PLUGIN = 1027;
        AIRPACK = 1028;
        GPUARCHIVER = 1031;
        METAL_FRAMEWORK = 1032;
    }
}

impl Tool {
    /// Its name (`clang`, `swift`, `ld`, `lld`, ...), for those named.
    pub const fn name(self) -> Option<&'static str> {
        Some(match self {
            Tool::CLANG => "clang",
            Tool::SWIFT => "swift",
            Tool::LD => "ld",
            Tool::LLD => "lld",
            Tool::DSYMUTIL => "dsymutil",
            Tool::METAL => "metal",
            Tool::AIRLLD => "airlld",
            Tool::AIRNT => "airnt",
            Tool::AIRNT_PLUGIN => "airnt-plugin",
            Tool::AIRPACK => "airpack",
            Tool::GPUARCHIVER => "gpuarchiver",
            Tool::METAL_FRAMEWORK => "metal-framework",
            _ => return None,
        })
    }
}
