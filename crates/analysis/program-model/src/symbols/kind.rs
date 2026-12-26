//! The kinds of symbols, and what each is called.

/// What a [`Symbol`](super::Symbol) is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolKind {
    /// A function in one piece.
    Function,
    /// The main block of a function whose code is split (by PGO, say).
    PrimaryBlock,
    /// A separated block of such a function.
    SeparatedBlock,
    Thunk,
    Data,
    /// A public symbol with no other debug information.
    Public,
    /// A string literal (a `??_C@` public).
    String,
    /// A `.pdata` entry (`RUNTIME_FUNCTION`) pointing to unwind data.
    Pdata,
    /// An ARM `.pdata` entry holding packed unwind data itself.
    PackedPdata,
    /// An ARM `.pdata` entry forwarding to another entry.
    ForwarderPdata,
    /// Unwind data (`UNWIND_INFO`, or ARM `.xdata`), with its handler's
    /// language-specific data.
    Unwind,
    /// x64 unwind data chained to another function's.
    ChainUnwind,
    /// C++ EH: a `FuncInfo` (or FH4 `FuncInfo4`).
    CppXdata,
    /// C++ EH: the state unwind map.
    StateUnwindMap,
    /// C++ EH: the try block map.
    TryMap,
    /// C++ EH: a try block's catch handlers.
    HandlerMap,
    /// C++ EH: an IP-to-state map.
    IpToStateMap,
    /// FH4: a separated function's segment map.
    SegmentMap,
    /// An `IMAGE_IMPORT_DESCRIPTOR` or `IMAGE_DELAYLOAD_DESCRIPTOR`.
    ImportDescriptor,
    /// An import name (or delay-load address) table entry.
    ImportThunk,
    /// An imported function's hint and name (`IMAGE_IMPORT_BY_NAME`).
    ImportByName,
    /// An imported DLL's name.
    ImportString,
    /// A PE data directory's table, or a debug directory entry's data.
    PeDirectory,
    /// A guard table of the load configuration.
    LoadConfigTable,
    /// A resource directory table.
    RsrcDirectory,
    /// A resource data entry (`IMAGE_RESOURCE_DATA_ENTRY`).
    RsrcDataEntry,
    /// A resource directory's name string.
    RsrcString,
    /// A resource's data.
    RsrcData,
    /// An icon group and its icons.
    RsrcGroupIcon,
    /// A cursor group and its cursors.
    RsrcGroupCursor,
    /// A run of string tables.
    RsrcStringTables,
    /// .NET metadata: a member's or type's rows and heap entries (named
    /// `[metadata] <member>`, charged to it), or a table's or heap's that
    /// no one member owns (`[CLR metadata: TypeRef]`).
    ClrMetadata,
    /// A .NET method's native code, compiled ahead of time (named
    /// `[native] <method>`, as its IL is a function of its name).
    NativeCode,
    /// A method's IL in an image that has native code too (C++/CLI's), whose
    /// functions are that code. (A .NET assembly's methods are functions.)
    IlCode,
    /// A .NET manifest resource embedded in the image.
    ClrResource,
    /// What a file of Java's or Android's bytecode has of a class, method,
    /// or field besides its code and declaration's own bytes (named
    /// `[metadata] <member>`, charged to it): a class's definition and
    /// constant pool, annotations, debug information.
    BytecodeMetadata,
    /// What no class of such a file owns: a DEX file's ids and strings.
    BytecodeTable,
    /// What an archive spends on an entry besides its data (`[ZIP] <class>`),
    /// or on itself.
    ZipEntry,
    /// A file in a JAR, or a package, that is no class.
    ArchiveFile,
    /// A native library in one.
    NativeLibrary,
    /// Another name for a function or variable (LLVM bitcode's aliases and
    /// ifuncs).
    Alias,
    /// A function or variable that a bitcode module uses and doesn't define
    /// (named `[declaration] <its name>` if another module of the file does).
    Declaration,
    /// What LLVM bitcode has of a function or variable besides its
    /// instructions or initial value (named `[metadata] <its name>`,
    /// charged to it): its record, name, and attachments.
    BitcodeMetadata,
    /// What no one function or variable of a bitcode file has: its types,
    /// debug information, strings.
    BitcodeTable,
    /// A function no symbol names, found by what the image keeps when it
    /// is stripped (see [`crate::inferred`]): called `sub_` and its address.
    Inferred,
}

impl SymbolKind {
    /// A short lowercase name for the kind, for queries and tables
    /// (`function`, `primary-block`, `pdata`, ...).
    pub fn label(self) -> &'static str {
        use SymbolKind as K;
        match self {
            K::Function => "function",
            K::PrimaryBlock => "primary-block",
            K::SeparatedBlock => "separated-block",
            K::Thunk => "thunk",
            K::Data => "data",
            K::Public => "public",
            K::String => "string",
            K::Pdata => "pdata",
            K::PackedPdata => "packed-pdata",
            K::ForwarderPdata => "forwarder-pdata",
            K::Unwind => "unwind",
            K::ChainUnwind => "chain-unwind",
            K::CppXdata => "cpp-xdata",
            K::StateUnwindMap => "state-unwind-map",
            K::TryMap => "try-map",
            K::HandlerMap => "handler-map",
            K::IpToStateMap => "ip-to-state-map",
            K::SegmentMap => "segment-map",
            K::ImportDescriptor => "import-descriptor",
            K::ImportThunk => "import-thunk",
            K::ImportByName => "import-by-name",
            K::ImportString => "import-string",
            K::PeDirectory => "pe-directory",
            K::LoadConfigTable => "load-config-table",
            K::RsrcDirectory => "resource-directory",
            K::RsrcDataEntry => "resource-data-entry",
            K::RsrcString => "resource-string",
            K::RsrcData => "resource-data",
            K::RsrcGroupIcon => "resource-icon-group",
            K::RsrcGroupCursor => "resource-cursor-group",
            K::RsrcStringTables => "resource-string-tables",
            K::ClrMetadata => "clr-metadata",
            K::NativeCode => "native-code",
            K::IlCode => "il-code",
            K::ClrResource => "clr-resource",
            K::BytecodeMetadata => "bytecode-metadata",
            K::BytecodeTable => "bytecode-table",
            K::ZipEntry => "zip-entry",
            K::ArchiveFile => "archive-file",
            K::NativeLibrary => "native-library",
            K::Alias => "alias",
            K::Declaration => "declaration",
            K::BitcodeMetadata => "bitcode-metadata",
            K::BitcodeTable => "bitcode-table",
            K::Inferred => "inferred",
        }
    }

    /// The name of SizeBench's class for this kind of symbol.
    pub fn sizebench_name(self) -> &'static str {
        match self {
            SymbolKind::Function => "SimpleFunctionCodeSymbol",
            SymbolKind::PrimaryBlock => "PrimaryCodeBlockSymbol",
            SymbolKind::SeparatedBlock => "SeparatedCodeBlockSymbol",
            SymbolKind::Thunk => "ThunkSymbol",
            SymbolKind::Data => "StaticDataSymbol",
            SymbolKind::Public => "PublicSymbol",
            SymbolKind::String => "StringSymbol",
            SymbolKind::Pdata => "PDataSymbol",
            SymbolKind::PackedPdata => "PackedUnwindDataPDataSymbol",
            SymbolKind::ForwarderPdata => "ForwarderPDataSymbol",
            SymbolKind::Unwind => "UnwindInfoSymbol",
            SymbolKind::ChainUnwind => "ChainUnwindInfoSymbol",
            SymbolKind::CppXdata => "CppXdataSymbol",
            SymbolKind::StateUnwindMap => "StateUnwindMapSymbol",
            SymbolKind::TryMap => "TryMapSymbol",
            SymbolKind::HandlerMap => "HandlerMapSymbol",
            SymbolKind::IpToStateMap => "IpToStateMapSymbol",
            SymbolKind::SegmentMap => "SeparatedIpToStateMapSymbol",
            SymbolKind::ImportDescriptor => "ImportDescriptorSymbol",
            SymbolKind::ImportThunk => "ImportThunkSymbol",
            SymbolKind::ImportByName => "ImportByNameSymbol",
            SymbolKind::ImportString => "ImportStringSymbol",
            SymbolKind::PeDirectory => "PEDirectorySymbol",
            SymbolKind::LoadConfigTable => "LoadConfigTableSymbol",
            SymbolKind::RsrcDirectory => "RsrcDirectorySymbol",
            SymbolKind::RsrcDataEntry => "RsrcDataEntrySymbol",
            SymbolKind::RsrcString => "RsrcStringSymbol",
            SymbolKind::RsrcData => "RsrcDataSymbol",
            SymbolKind::RsrcGroupIcon => "RsrcGroupIconDataSymbol",
            SymbolKind::RsrcGroupCursor => "RsrcGroupCursorDataSymbol",
            SymbolKind::RsrcStringTables => "RsrcGroupStringTablesDataSymbol",
            // (SizeBench reads no bytecode: names of their kind.)
            SymbolKind::ClrMetadata => "ClrMetadataSymbol",
            SymbolKind::NativeCode => "NativeCodeSymbol",
            SymbolKind::IlCode => "IlCodeSymbol",
            SymbolKind::ClrResource => "ClrResourceSymbol",
            SymbolKind::BytecodeMetadata => "BytecodeMetadataSymbol",
            SymbolKind::BytecodeTable => "BytecodeTableSymbol",
            SymbolKind::ZipEntry => "ZipEntrySymbol",
            SymbolKind::ArchiveFile => "ArchiveFileSymbol",
            SymbolKind::NativeLibrary => "NativeLibrarySymbol",
            SymbolKind::Alias => "AliasSymbol",
            SymbolKind::Declaration => "DeclarationSymbol",
            SymbolKind::BitcodeMetadata => "BitcodeMetadataSymbol",
            SymbolKind::BitcodeTable => "BitcodeTableSymbol",
            SymbolKind::Inferred => "InferredFunctionSymbol",
        }
    }

    /// Every kind, in declaration order (`ALL[k as usize] == k`).
    pub const ALL: [SymbolKind; 45] = [
        SymbolKind::Function,
        SymbolKind::PrimaryBlock,
        SymbolKind::SeparatedBlock,
        SymbolKind::Thunk,
        SymbolKind::Data,
        SymbolKind::Public,
        SymbolKind::String,
        SymbolKind::Pdata,
        SymbolKind::PackedPdata,
        SymbolKind::ForwarderPdata,
        SymbolKind::Unwind,
        SymbolKind::ChainUnwind,
        SymbolKind::CppXdata,
        SymbolKind::StateUnwindMap,
        SymbolKind::TryMap,
        SymbolKind::HandlerMap,
        SymbolKind::IpToStateMap,
        SymbolKind::SegmentMap,
        SymbolKind::ImportDescriptor,
        SymbolKind::ImportThunk,
        SymbolKind::ImportByName,
        SymbolKind::ImportString,
        SymbolKind::PeDirectory,
        SymbolKind::LoadConfigTable,
        SymbolKind::RsrcDirectory,
        SymbolKind::RsrcDataEntry,
        SymbolKind::RsrcString,
        SymbolKind::RsrcData,
        SymbolKind::RsrcGroupIcon,
        SymbolKind::RsrcGroupCursor,
        SymbolKind::RsrcStringTables,
        SymbolKind::ClrMetadata,
        SymbolKind::NativeCode,
        SymbolKind::IlCode,
        SymbolKind::ClrResource,
        SymbolKind::BytecodeMetadata,
        SymbolKind::BytecodeTable,
        SymbolKind::ZipEntry,
        SymbolKind::ArchiveFile,
        SymbolKind::NativeLibrary,
        SymbolKind::Alias,
        SymbolKind::Declaration,
        SymbolKind::BitcodeMetadata,
        SymbolKind::BitcodeTable,
        SymbolKind::Inferred,
    ];

    /// The prefix of the names of symbols of this kind that describe
    /// another (`[pdata] f()`), if it is one.
    pub fn prefix(self) -> Option<&'static str> {
        Some(match self {
            SymbolKind::Pdata => "[pdata]",
            SymbolKind::PackedPdata => "[packedUnwindData-pdata]",
            SymbolKind::ForwarderPdata => "[forwarder-pdata]",
            SymbolKind::Unwind => "[unwind]",
            SymbolKind::ChainUnwind => "[chain-unwind]",
            SymbolKind::CppXdata => "[cppxdata]",
            SymbolKind::StateUnwindMap => "[stateUnwindMap]",
            SymbolKind::TryMap => "[tryMap]",
            SymbolKind::HandlerMap => "[handlerMap]",
            SymbolKind::IpToStateMap => "[ip2state]",
            SymbolKind::SegmentMap => "[seg2ip2state]",
            SymbolKind::ClrMetadata
            | SymbolKind::BytecodeMetadata
            | SymbolKind::BitcodeMetadata => "[metadata]",
            SymbolKind::Declaration => "[declaration]",
            SymbolKind::ZipEntry => "[ZIP]",
            _ => return None,
        })
    }
}
