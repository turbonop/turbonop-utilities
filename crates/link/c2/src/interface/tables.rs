//! The interfaces, as tables of their methods: the slots and signatures
//! `hexcavator vtables` reads from the back end's public symbols
//! (docs/turbonop-link-c2.md has every slot; here are those that are called).

use std::ffi::c_void;

use super::com::{Com, Given, Guid, HResult, Interface, Memory, Taken, Wide, interface};
use crate::{Error, Handle, Token};

/// The class whose objects `DllGetObjHandler` makes (`CLSID`), as link.exe
/// asks for it (observed: docs/turbonop-link-c2.md, "Getting in"). The
/// same as a `/GL` object's class ID, `turbonop_coff::LTCG_CLASS_ID`.
pub const OBJECT_HANDLER_CLASS: Guid = Guid::new(0x0cb3_fe38_d9a5_4dab_ac9b_d6b6_2226_53c2);

interface! {
    /// What every object has.
    IUnknown {}
}

interface! {
    /// Bytes, whichever side's.
    ILinkDataRO {
        /// Where they are, and how many.
        3: fn data_pointer() -> (bytes: *const u8, count: i32) = "GetDataPointer";
    }
}

// ---------------------------------------------------------------------------
// The back end.

interface! {
    /// The back end.
    IObjHandler6 (0x0737_f2d8_976c_4a67_a950_456c_c5a6_5db4) {
        /// Opens the `/GL` object of `size` bytes at `offset` in the file
        /// `path`. (What `flags` say isn't known.)
        11: fn open_object(
                path: &Wide, machine: u16, offset: u32, size: u32, token: Token, kind: u32
            ) -> (object: Com<IObjFile2>, flags: u32) = "IObjFileForFile2";
    }
    unsafe {
        /// Initializes it for `linker`, with the `argc` switches at `argv`.
        4: fn init_with(linker: &Com<IUnknown>, zero: i32, argc: i32, argv: Memory<*const u16>)
            -> () = "Init";
    }
}

interface! {
    /// The back end, as later versions have it.
    IObjHandler9 (0x447e_3a28_b77b_4d2e_bb4c_6fdb_1622_c57f) {
        /// The DLL to write PDBs with.
        14: fn set_pdb_dll(path: &Wide) -> (loaded: *const u16) = "SetPdbDll";
    }
}

interface! {
    /// The back end, as still later versions have it.
    IObjHandler10 (0x5121_79b7_ae57_40a2_ac1e_5986_586a_6e4d) {}
    unsafe {
        /// Generates code for the objects that are open, with the `argc`
        /// switches at `argv` and link.exe's three lists of handles.
        /// (`code_order` and `address_taken`: records of a token and a
        /// section's number. `flag` and `third` were 0 and an empty buffer
        /// in every test, and what they are isn't known.)
        15: fn generate_with(
                argc: i32, argv: Memory<*const u16>,
                roots: &Com<ILinkDataRO>, imports: &Com<ILinkDataRO>, dead: &Com<ILinkDataRO>
            ) -> (
                code_order: Option<Com<ILinkDataRO>>, address_taken: Option<Com<ILinkDataRO>>,
                flag: i32, third: Option<Com<ILinkDataRO>>
            ) = "CodeGen6";
    }
}

interface! {
    /// An error the back end tells the linker of.
    ILinkError2 {
        3: fn kind() -> (kind: i32) = "ErrorType";
        6: fn text() -> (text: *const u16) = "Sz";
    }
}

// ---------------------------------------------------------------------------
// A /GL object.

interface! {
    /// A `/GL` object.
    IObjFile2 {
        4: fn close_cache(zero: i32) -> () = "CloseCache";
        5: fn publics() -> (publics: Com<IEnumPublics>) and (token: Token) = "EnumPublics";
        7: fn machine() -> (machine: u16) = "Machine";
        8: fn directives() -> (directives: Com<ILinkDataRO>) = "PbDirectives";
        9: fn external_names() -> (names: Com<IEnumExternalFilenames>) = "EnumExternalFilenames";
    }
}

interface! {
    /// The files an object needs (a precompiled header's).
    IEnumExternalFilenames {}
}

interface! {
    /// The same, and how they are asked for.
    IEnumExternalFilenames2 (0x47bf_ade0_1ca7_4b72_83db_018c_5a31_6b54) {
        3: fn next(count: u32) -> (kind: u32, name: *const u16, got: u32)
            = "IEnumExternalFilenames2::Next";
        5: fn reset() -> () = "IEnumExternalFilenames2::Reset";
    }
}

interface! {
    /// A `/GL` object's publics.
    IEnumPublics {
        3: fn next(count: u32) -> (public: Option<Com<IPublicSym>>, got: u32)
            = "IEnumPublics::Next";
        5: fn reset() -> () = "IEnumPublics::Reset";
    }
}

interface! {
    /// A public.
    IPublicSym {
        3: fn comdat() -> (is_comdat: i32, selection: u8) = "FComdat";
        4: fn handle() -> (handle: Handle) = "ISym";
        6: fn name() -> (name: Com<ILinkDataRO>) = "SzName";
        7: fn kind() -> (kind: u32) = "SymType";
        8: fn default_name() -> (name: Com<ILinkDataRO>) = "SzNameDefaultSym";
    }
}

interface! {
    /// A public, and what it refers to.
    IPublicSym2 (0x14c0_a371_7254_4eb5_b86e_c0d4_db84_4720) {
        9: fn reference_count() -> (count: u32) = "CRefs";
    }
    unsafe {
        /// Writes them where the pointer at `list` points: room for
        /// `reference_count` of them.
        10: fn references_into(list: Memory<*mut Handle>) -> () = "RgISymRefs";
    }
}

interface! {
    /// A public, and its size.
    IPublicSym3 (0x370e_c183_8a62_4df7_8216_4cdd_b590_f040) {
        11: fn size() -> (size: u32) = "Size";
    }
}

interface! {
    /// A public, and the C++ module it's in. (What `a`, `b` and `c` say
    /// isn't known: link.exe asks for them, and so does the linker.)
    IPublicSym5 (0xf23a_afa9_3655_4b33_a84d_1eeb_fce2_32d3) {
        13: fn module() -> (a: i32, b: i32, c: i32, name: Option<Com<ILinkDataRO>>)
            = "CxxModuleInfo";
    }
}

// ---------------------------------------------------------------------------
// The generated code.

interface! {
    /// The generated code, as a COFF object.
    ICOFFObj (0xa947_0bb0_911f_11d1_a712_0060_083e_8c78) {
        4: fn section_count() -> (count: u32) = "CContrib";
        /// Section `number`, from 1.
        10: fn section(number: u32) -> (section: Com<IObjectContrib>) = "GetContribForISec";
        13: fn symbols() -> (symbols: Com<ICOFFSymTabRO>) = "GetSymbolTableRO";
    }
}

interface! {
    /// A section of the generated code.
    IObjectContrib {
        3: fn size() -> (size: u32) = "CbContents";
        4: fn characteristics() -> (characteristics: u32) = "Characteristics";
        6: fn relocation_count() -> (count: u32) = "CRelocs";
        /// `IMAGE_RELOCATION`s.
        12: fn relocations() -> (relocations: Com<ILinkDataRO>) = "RgRelocs";
        14: fn name() -> (name: Com<ILinkDataRO>) = "SzSectionName";
    }
    unsafe {
        /// Writes its contents to `buffer`, of `size` bytes.
        8: fn contents_into(buffer: Memory<u8>, size: u32) -> (written: u32) = "PbContents";
    }
}

interface! {
    /// The generated code's symbol table.
    ICOFFSymTabRO {
        3: fn count() -> (count: u32) = "CSymbols";
        /// Symbol `index` (auxiliary records counted).
        4: fn symbol(index: u32) -> (symbol: Com<ICOFFSymRO>) = "GetCOFFSymRO";
        /// The index of the symbol after `symbol`.
        5: fn after(symbol: &Com<ICOFFSymRO>) -> (index: u32) = "ISYMNextCOFFSymRO";
    }
}

interface! {
    /// A symbol of the generated code.
    ICOFFSymRO {
        3: fn auxiliary_count() -> (count: u8) = "CAuxSym";
        4: fn section() -> (number: i32) = "ISection";
        6: fn storage_class() -> (class: u8) = "StorageClass";
        8: fn name() -> (name: Com<ILinkDataRO>) = "ICOFFSymRO::SzName";
        /// The object it comes from.
        9: fn file() -> (file: Token) = "TkFile";
        10: fn kind() -> (kind: u16) = "Type";
        11: fn value() -> (value: u32) = "Value";
        12: fn auxiliaries() -> (auxiliaries: Com<IEnumAuxSym>) = "EnumAuxSym";
    }
}

interface! {
    /// A symbol's auxiliary records.
    IEnumAuxSym {
        3: fn next(count: u32) -> (auxiliary: Option<Com<ICOFFAuxSym>>, got: u32)
            = "IEnumAuxSym::Next";
    }
}

interface! {
    /// An auxiliary record, a field at a time (`ImgAuxSym`, slot 4, leaves
    /// its buffer empty).
    ICOFFAuxSym {
        5: fn length() -> (length: u32) = "Length";
        6: fn relocation_count() -> (count: u32) = "ICOFFAuxSym::CRelocs";
        7: fn line_count() -> (count: u32) = "CLineNo";
        8: fn checksum() -> (checksum: u32) = "CheckSum";
        9: fn section() -> (number: i32) = "ICOFFAuxSym::ISection";
        10: fn selection() -> (selection: u8) = "SelType";
        11: fn tag() -> (symbol: u32) = "TagIndex";
        /// A weak external's search characteristics.
        14: fn total_size() -> (size: u32) = "MiscTotalSize";
    }
}
