//! The symbols of an image: what occupies each range of bytes, by name.
//!
//! Symbols come from the debug information (functions, blocks of code,
//! thunks, data, publics) and from the image's own structures: exception
//! data ([`crate::eh`]), imports and directories ([`crate::pe_symbols`]),
//! and resources ([`crate::rsrc`]).
//!
//! Several names can share one address: identical COMDAT folding (ICF)
//! keeps one copy of identical functions or data. One name is *canonical*
//! (the least, by ordinal comparison, as SizeBench chooses) and carries the
//! size; the others are listed as *folded*, with size 0, so that sizes sum
//! to the bytes the image holds.

use turbonop_hash::{Map as HashMap, Set as HashSet};

use turbonop_core::Result;
use turbonop_debuginfo::{DebugInfo, Symbol as DebugSymbol, SymbolKind as DebugKind};
use turbonop_image::{AnyImage, ImageView};

use crate::{Model, Size};

/// What a [`Symbol`] is.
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

/// A symbol of the image.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Symbol {
    pub addr: u64,
    /// File and memory size; zero for folded symbols.
    pub size: Size,
    pub kind: SymbolKind,
    /// Whether this name was folded into another symbol at the same address.
    pub folded: bool,
    pub name: String,
    /// The compiland whose debug information holds the symbol, if known.
    pub compiland: Option<u32>,
    /// A variable with internal linkage at file scope (C++ `static`, or
    /// `const` without `extern`): every compiland that includes its
    /// definition gets a copy.
    pub file_static: bool,
}

/// A candidate symbol at one address, before folding is resolved.
struct Candidate<'a> {
    kind: SymbolKind,
    size: u64,
    name: String,
    /// What makes two names at one address the same name.
    identity: (String, u32),
    debug: &'a DebugSymbol,
}

/// Builds the symbol list of `image` from `debug`, attributing sizes as
/// file or memory-only by the groups of `model`.
pub fn build(image: &AnyImage<'_>, debug: &DebugInfo<'_>, model: &Model) -> Result<Vec<Symbol>> {
    if debug.clr().is_some() {
        return Ok(crate::clr::model(image)?.1);
    }
    if let Some(bytecode) = debug.bytecode() {
        return Ok(crate::bytecode::symbols(bytecode));
    }
    if let Some(bitcode) = debug.bitcode() {
        return Ok(crate::bitcode::symbols(bitcode));
    }
    let symbols = native(image, debug, model)?;
    if debug.pdb().is_some() && crate::clr::is_mixed(image) {
        return crate::clr::with_managed(image, debug, symbols);
    }
    Ok(symbols)
}

/// [`build`], of what has native code alone, or that of a mixed image.
fn native(image: &AnyImage<'_>, debug: &DebugInfo<'_>, model: &Model) -> Result<Vec<Symbol>> {
    let mut symbols = debug.symbols()?;
    size_vtables(image, &mut symbols);
    // Thunks of modules with no section contributions at all (lld-link
    // records its import thunks in such modules, `Import:<dll>`) are not
    // shown, as DIA doesn't show them; they still give the publics at the
    // same addresses their sizes. (Other symbols of such modules are shown:
    // a module all of whose code was folded into others' contributes
    // nothing, but its functions are folded names.)
    // (Only a PDB has thunks.)
    let contributing: HashSet<u32> = if symbols.iter().any(|s| s.kind == DebugKind::Thunk) {
        let contributions = debug.contributions()?;
        contributions.iter().map(|c| c.compiland).collect()
    } else {
        HashSet::default()
    };
    let (mut shown, hidden): (Vec<DebugSymbol>, Vec<DebugSymbol>) =
        symbols.into_iter().partition(|s| {
            s.kind != DebugKind::Thunk || s.compiland.is_none_or(|m| contributing.contains(&m))
        });
    // Functions are named with their signatures, which also tells
    // overloads apart. (On every core, each with its own cache.)
    let namer = crate::names::Namer::of_every_language(debug);
    turbonop_par::for_each_chunk_mut(&mut shown, 2048, |part| {
        let mut namer = namer.fork();
        let mut demangler = turbonop_demangle::itanium::Demangler::new();
        for s in part {
            if s.kind == DebugKind::Function && s.name.starts_with("_Z") {
                // (One with no name but its symbol's, such as
                // `non-virtual thunk to C::f()`: whole.)
                let mut whole = String::new();
                if demangler.demangle_into(&s.name, &mut whole) {
                    s.name = whole;
                }
            } else if s.kind == DebugKind::Data && s.name == UNNAMED {
                if let Some(text) = literal(image, debug, s) {
                    s.name = text;
                }
            } else if matches!(s.kind, DebugKind::Function | DebugKind::SeparatedBlock) {
                let ty = turbonop_debuginfo::TypeRef(s.type_index);
                s.name = namer.function_of(s.compiland, &s.name, ty);
            } else if let (DebugKind::Data, Some(f)) = (s.kind, &s.function) {
                // A function's static: `x (in static bool C::f())`.
                s.name = format!(
                    "{} (in {})",
                    s.name,
                    namer.qualified_function(s.compiland, &f.name, f.ty, &f.params)
                );
            }
        }
    });
    // What the image itself describes, found while the rest are named.
    let pe = image
        .pe()
        .filter(|_| image.kind() != turbonop_image::FileType::Object);
    let handlers = pe.map(|pe| {
        let named = shown.iter().chain(&hidden).filter(|s| {
            matches!(
                s.kind,
                DebugKind::Function | DebugKind::Thunk | DebugKind::Public
            )
        });
        let named = named.map(|s| (s.name.as_str(), s.addr));
        crate::structures::handlers(pe, named, debug.is_none())
    });
    let scan = || {
        let pe = pe.zip(handlers);
        pe.map(|(pe, handlers)| crate::structures::Structures::scan(pe, handlers))
    };
    let (structures, from_debug) = turbonop_par::join(scan, || {
        // Publics undecorated (mangled by whichever scheme: Microsoft's, Rust's
        // and Swift's on Windows too, and Itanium's in a MinGW image's), each
        // once, on every core.
        let public_names: Vec<&str> = {
            let mut v: Vec<&str> = shown
                .iter()
                .filter(|s| s.kind == DebugKind::Public && !s.name.starts_with("??_C@"))
                .map(|s| s.name.as_str())
                .collect();
            v.sort_unstable();
            v.dedup();
            v
        };
        let undecorated: HashMap<&str, String> = public_names
            .iter()
            .copied()
            .zip(turbonop_par::map_chunks(&public_names, 1024, |part| {
                let mut any = turbonop_demangle::Demangler::new();
                part.iter()
                    .map(|n| {
                        any.demangle(n, turbonop_demangle::msvc::flags::NO_PTR64)
                            .unwrap_or_else(|| (*n).to_string())
                    })
                    .collect()
            }))
            .collect();
        // The publics at each address, for naming vtables.
        let mut publics_at: HashMap<u64, Vec<&str>> = HashMap::default();
        for s in shown.iter().filter(|s| s.kind == DebugKind::Public) {
            publics_at.entry(s.addr).or_default().push(&s.name);
        }
        // (A namer for each thread: its own demangler.)
        let (undecorated, publics_at) = (&undecorated, &publics_at);
        let make_display = || {
            let mut demangler = turbonop_demangle::msvc::Demangler::default();
            move |s: &DebugSymbol, kind: SymbolKind, size: u64, name: String| match kind {
                SymbolKind::String if s.kind == DebugKind::Public => {
                    string_name(image, s.addr, size, &s.name).unwrap_or(name)
                }
                SymbolKind::Public => undecorated.get(name.as_str()).cloned().unwrap_or(name),
                // A thunk is named by its public, if it has one (x86 C names keep
                // their underscore), undecorated without access, `virtual`, return
                // type, calling convention, `this` qualifiers, or class-keys:
                // `[thunk]:C::f`adjustor{8}' (void)` (undname flags 0xA2E6).
                SymbolKind::Thunk => match publics_at.get(&s.addr).and_then(|p| p.iter().min()) {
                    Some(public) => {
                        use turbonop_demangle::msvc::flags::*;
                        let flags = NO_ACCESS_SPECIFIERS
                            | NO_MEMBER_TYPE
                            | NO_FUNCTION_RETURNS
                            | NO_MS_KEYWORDS
                            | NO_THISTYPE
                            | NO_ECSU
                            | NO_PTR64;
                        demangler
                            .demangle(public, flags)
                            .unwrap_or_else(|| public.to_string())
                    }
                    None => name,
                },
                // A vtable's data symbol records `X::`vftable'`; its public has the
                // whole name, `X::`vftable'{for `Base'}`. Of several publics here
                // (vtables folded together), the least name.
                SymbolKind::Data if name.ends_with("`vftable'") => publics_at
                    .get(&s.addr)
                    .into_iter()
                    .flatten()
                    .filter_map(|p| demangler.demangle(p, turbonop_demangle::msvc::flags::NO_PTR64))
                    .map(|p| p.strip_prefix("const ").map(str::to_string).unwrap_or(p))
                    .filter(|p| p.starts_with(name.as_str()))
                    .min()
                    .unwrap_or(name),
                _ => name,
            }
        };
        from_debug_symbols(&shown, &hidden, model, &make_display)
    });

    let Some(structures) = structures else {
        // (DWARF describes only what was compiled with it: the image's own
        // symbols name the rest, as a PDB's publics do; and an object's
        // symbols name what its CodeView doesn't.)
        return Ok(if debug.is_none() {
            undescribed(image, model, from_debug)
        } else {
            with_image_symbols(image, model, from_debug, Sizes::Measured)
        });
    };
    Ok(if debug.is_none() {
        // (The functions its exception data describes are found last, and
        // name it then.)
        let described = structures.described();
        let mut out = undescribed(image, model, structures.among(from_debug));
        crate::structures::name_exception_data(&mut out, &described);
        out
    } else if debug.pdb().is_none() {
        // (With DWARF, as MinGW builds an image: its COFF symbols and exports
        // name what the DWARF doesn't, as a PDB's publics would.)
        with_image_symbols(image, model, structures.among(from_debug), Sizes::Measured)
    } else {
        structures.among(from_debug)
    })
}

/// The symbols of an image without debug information: `structures` (what
/// the image itself describes), what its symbol tables and exports name,
/// and the functions they don't ([`crate::inferred`]), as
/// [`SymbolKind::Inferred`], named by their addresses.
fn undescribed(image: &AnyImage<'_>, model: &Model, structures: Vec<Symbol>) -> Vec<Symbol> {
    // (An object's functions are its symbols': it isn't linked, so nothing
    // in it says where others are, and it is stripped of none.)
    if image.kind() == turbonop_image::FileType::Object {
        return with_image_symbols(image, model, structures, Sizes::Measured);
    }
    let mut symbols = with_image_symbols(image, model, structures, Sizes::Recorded);
    let covered: Vec<(u64, u64)> = symbols
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (s.addr, s.addr.saturating_add(s.size.vm.max(s.size.file))))
        .filter(|r| r.0 < r.1)
        .collect();
    let wanted = crate::inferred::Wanted::All;
    let found = crate::inferred::functions(image, &model.sections, &covered, &[], wanted);
    symbols.extend(found.into_iter().map(|f| {
        let size = f.end - f.start;
        Symbol {
            addr: f.start,
            size: Size {
                file: size,
                vm: size,
            },
            kind: f.kind(),
            folded: false,
            name: f.name,
            compiland: None,
            file_static: false,
        }
    }));
    symbols.sort_by_key(|s| s.addr);
    symbols
}

/// Which sizes of an image's symbols are theirs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sizes {
    /// Also those that run to the next symbol, where none is recorded: of
    /// an image whose symbols are all there.
    Measured,
    /// Those recorded: of an image stripped of others, a symbol without
    /// one is known only to start where it does. A function's is then
    /// found otherwise ([`crate::inferred`]).
    Recorded,
}

/// `symbols` (from the debug information, by address) with the image's
/// own symbols (its symbol tables', its exports, a WebAssembly module's
/// names) where none of them is: code and data the debug information
/// doesn't describe (the C runtime's, assembly, what the linker made, a
/// library built without it), as publics, as a PDB's publics name them.
fn with_image_symbols(
    image: &AnyImage<'_>,
    model: &Model,
    mut symbols: Vec<Symbol>,
    sizes: Sizes,
) -> Vec<Symbol> {
    use turbonop_image::{SymbolKind as ImageKind, SymbolSource};
    // What the debug information's symbols cover, by start.
    let mut covered: Vec<(u64, u64)> = symbols
        .iter()
        .filter(|s| !s.folded)
        .map(|s| {
            (
                s.addr,
                s.addr.saturating_add(s.size.vm.max(s.size.file).max(1)),
            )
        })
        .collect();
    covered.sort_unstable();
    let overlaps = |start: u64, end: u64| {
        let i = covered.partition_point(|&(s, _)| s < end);
        // (A few back: symbols inside others.)
        covered[..i].iter().rev().take(8).any(|&(_, e)| e > start)
    };
    let c_prefix = image.symbol_prefix();
    let mut demangler = turbonop_demangle::Demangler::new();
    let mut seen: HashSet<u64> = HashSet::default();
    let mut extra = Vec::new();
    let named = image.symbols();
    // (A symbol table with local symbols hasn't been stripped: its data's
    // sizes are to the next.)
    let whole = named
        .iter()
        .any(|s| s.source == SymbolSource::SymbolTable && !s.global);
    for s in named {
        let size = if sizes == Sizes::Measured || s.size_recorded {
            s.size.filter(|&n| n > 0)
        } else if s.kind == ImageKind::Data {
            // (Else 0, as a stripped PDB's public has.)
            s.size.map(|n| if whole { n } else { 0 })
        } else {
            None
        };
        let Some(size) = size else {
            continue;
        };
        if !matches!(s.kind, ImageKind::Function | ImageKind::Data)
            || overlaps(s.address, s.address.saturating_add(size))
            || !seen.insert(s.address)
        {
            continue;
        }
        extra.push(Symbol {
            addr: s.address,
            // (In no section, an absolute symbol's: not in the file.)
            size: model.size_of(s.address, size).unwrap_or(Size::new(0, size)),
            kind: SymbolKind::Public,
            folded: false,
            name: demangler.source_name(
                &String::from_utf8_lossy(s.name),
                turbonop_demangle::msvc::flags::NO_PTR64,
                c_prefix,
            ),
            compiland: None,
            file_static: s.source == SymbolSource::SymbolTable && !s.global,
        });
    }
    for (start, text) in c_strings(image) {
        let size = text.len() as u64;
        // (Zeros between strings align the next.)
        if text == [0] || overlaps(start, start.saturating_add(size)) || !seen.insert(start) {
            continue;
        }
        extra.push(Symbol {
            addr: start,
            size: Size::new(size, size),
            kind: SymbolKind::String,
            folded: false,
            name: literal_name(text, 1),
            compiland: None,
            file_static: false,
        });
    }
    if !extra.is_empty() {
        symbols.extend(extra);
        symbols.sort_by_key(|s| s.addr);
    }
    symbols
}

/// A Mach-O image's C strings, each a literal of its own in a section of
/// nothing else (its debug information leaves them out): where each is, and
/// its bytes, its terminator too.
fn c_strings<'d>(image: &AnyImage<'d>) -> impl Iterator<Item = (u64, &'d [u8])> {
    let strings = u32::from(turbonop_macho::SectionType::CSTRING_LITERALS.0);
    let sections = image
        .sections()
        .iter()
        .filter(move |s| image.macho().is_some() && s.raw_flags & 0xFF == strings);
    sections.flat_map(|s| {
        let bytes = image.bytes_at(s.address, s.vm_size).unwrap_or_default();
        let mut at = s.address;
        bytes.split_inclusive(|&b| b == 0).map(move |text| {
            let start = at;
            at = at.saturating_add(text.len() as u64);
            (start, text)
        })
    })
}

/// Gives the vtables that DWARF names (clang's; it doesn't say their
/// sizes) the sizes of the image's own symbols for them; a WebAssembly
/// module has none, so there a vtable is as long as its words go on being
/// a vtable's: the offset to the whole object and the type information,
/// then places of functions in the module's table, and again for each
/// other base's.
fn size_vtables(image: &AnyImage<'_>, symbols: &mut [DebugSymbol]) {
    let unsized_vtable = |s: &DebugSymbol| {
        s.kind == DebugKind::Data && s.size.is_none() && s.name.starts_with("vtable for ")
    };
    if !symbols.iter().any(unsized_vtable) {
        return;
    }
    if image.wasm().is_none() {
        let sizes: HashMap<u64, u64> = image
            .symbols()
            .iter()
            .filter_map(|s| Some((s.address, s.size?)))
            .collect();
        for s in symbols.iter_mut().filter(|s| unsized_vtable(s)) {
            s.size = sizes.get(&s.addr).copied();
        }
        return;
    }
    let functions: HashSet<u64> = image.function_table().iter().map(|f| f.0).collect();
    let mut starts: Vec<u64> = symbols
        .iter()
        .filter(|s| s.kind == DebugKind::Data && !s.thread_local)
        .map(|s| s.addr)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let width = u64::from(image.arch().pointer_size().unwrap_or(4));
    for s in symbols.iter_mut().filter(|s| unsized_vtable(s)) {
        let next = starts.partition_point(|&a| a <= s.addr);
        let end = starts.get(next).copied().unwrap_or(u64::MAX);
        let word = |i: u64| -> Option<u64> {
            let at = s.addr.checked_add(i.checked_mul(width)?)?;
            if at.checked_add(width)? > end {
                return None;
            }
            let bytes = image.bytes_at(at, width)?;
            Some(bytes.iter().rev().fold(0, |v, &b| (v << 8) | u64::from(b)))
        };
        let is_function = |i: u64| word(i).is_some_and(|v| functions.contains(&v));
        let rtti = word(1);
        let mut words = 2;
        while is_function(words) {
            words += 1;
        }
        // (Another base's: its offset to the whole object is negative.)
        let sign = 1u64 << (8 * width - 1);
        while word(words).is_some_and(|v| v & sign != 0)
            && word(words + 1) == rtti
            && is_function(words + 2)
        {
            words += 2;
            while is_function(words) {
                words += 1;
            }
        }
        s.size = (words > 2).then_some(words * width);
    }
}

/// What a variable with no name is called (a string literal's, in DWARF).
const UNNAMED: &str = "(anonymous)";

/// How a string literal's name starts.
const LITERAL: &str = "`string': ";

/// The name of the string literal the unnamed variable `s` is (clang
/// describes each literal it puts in the image as one), if it is an array
/// of characters.
fn literal(image: &AnyImage<'_>, debug: &DebugInfo<'_>, s: &DebugSymbol) -> Option<String> {
    use turbonop_debuginfo::{BasicType, TypeRef, TypeShape};
    let TypeShape::Array { element, .. } = debug.type_shape(TypeRef(s.type_index)) else {
        return None;
    };
    let mut shape = debug.type_shape(element);
    if let TypeShape::Modified { base, .. } = shape {
        shape = debug.type_shape(base);
    }
    let TypeShape::Basic { kind, size } = shape else {
        return None;
    };
    let text = matches!(
        kind,
        BasicType::Char
            | BasicType::Char8
            | BasicType::Char16
            | BasicType::Char32
            | BasicType::WideChar
    );
    let bytes = image.bytes_at(s.addr, s.size?)?;
    text.then(|| literal_name(bytes, size))
}

/// The name of the string literal of `bytes`, its characters each `width`
/// bytes: `` `string': "text" ``, up to its terminator.
pub(crate) fn literal_name(bytes: &[u8], width: u64) -> String {
    let text = match width {
        2 => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&u| u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        }
        4 => bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| u32::from_le_bytes(*c))
            .take_while(|&u| u != 0)
            .map(|u| char::from_u32(u).unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect(),
        _ => {
            let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
            String::from_utf8_lossy(&bytes[..end]).into_owned()
        }
    };
    let escaped = text
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t");
    let wide = if width > 1 { "L" } else { "" };
    format!("{LITERAL}{wide}\"{escaped}\"")
}

/// A string literal's name as SizeBench shows it: `` `string': "text" ``
/// (`L"text"` for wide strings), with newlines, returns, and tabs escaped.
/// Its contents are read from the image; `None` if they can't be.
pub fn string_name(image: &AnyImage<'_>, addr: u64, size: u64, decorated: &str) -> Option<String> {
    let bytes = image.bytes_at(addr, size)?;
    let wide = decorated.starts_with("??_C@_1");
    Some(literal_name(bytes, if wide { 2 } else { 1 }))
}

/// The length in bytes of a string literal from its decorated name,
/// `??_C@_<width><length>@...`: the length is a decorated number (a digit
/// `d` for d + 1, or hex digits written `A`-`P` ending in `@`).
pub fn string_literal_length(name: &str) -> Option<u64> {
    let rest = name.strip_prefix("??_C@_")?;
    let mut chars = rest.bytes();
    let _width = chars.next().filter(|c| matches!(c, b'0' | b'1'))?;
    match chars.next()? {
        d @ b'0'..=b'9' => Some(u64::from(d - b'0') + 1),
        first @ b'A'..=b'P' => {
            let mut value = u64::from(first - b'A');
            for c in chars {
                match c {
                    b'A'..=b'P' => value = value.checked_mul(16)? + u64::from(c - b'A'),
                    b'@' => return Some(value),
                    _ => return None,
                }
            }
            None
        }
        _ => None,
    }
}

/// The symbols from the debug information's `symbols`; `hidden` symbols
/// are not shown but size the publics at their addresses.
/// `display` gives each candidate's shown name from the symbol, its kind,
/// its size, and its name so far.
pub fn from_debug_symbols<D>(
    symbols: &[DebugSymbol],
    hidden: &[DebugSymbol],
    model: &Model,
    make_display: &(impl Fn() -> D + Sync),
) -> Vec<Symbol>
where
    D: FnMut(&DebugSymbol, SymbolKind, u64, String) -> String,
{
    // (The tables below, each made on its own core.)
    let sized_at = || {
        // A public at the same address as a sized symbol has that size.
        let mut sized_at: HashMap<u64, u64> = HashMap::default();
        for s in symbols.iter().chain(hidden) {
            if matches!(s.kind, DebugKind::Function | DebugKind::Thunk)
                && let Some(size) = s.size
            {
                sized_at.entry(s.addr).or_insert(size);
            }
        }
        sized_at
    };
    // Publics have no size of their own: they extend to the next public or
    // to the end of the contribution that holds them, whichever is first
    // (a vtable's public starts after the pointer to its complete object
    // locator, and the next vtable may follow in the same contribution).
    let public_addrs = || {
        let mut public_addrs: Vec<u64> = symbols
            .iter()
            .filter(|s| s.kind == DebugKind::Public)
            .map(|s| s.addr)
            .collect();
        public_addrs.dedup();
        public_addrs
    };
    // Data of a basic type takes no more than its public says: assembly
    // declares labels such as `Foo_End` as (say) 8-byte integers.
    let public_by_name = || -> HashMap<&str, u64> {
        symbols
            .iter()
            .filter(|s| s.kind == DebugKind::Public)
            .map(|s| (s.name.as_str(), s.addr))
            .collect()
    };
    // Labels: a public at one is an alternate entry point into code.
    let labels = || -> HashSet<u64> {
        symbols
            .iter()
            .filter(|s| s.kind == DebugKind::Label)
            .map(|s| s.addr)
            .collect()
    };
    // Functions whose code is split: their addresses.
    let split = || -> HashSet<u64> {
        symbols
            .iter()
            .filter(|s| s.kind == DebugKind::SeparatedBlock)
            .filter_map(|s| s.parent)
            .collect()
    };
    use turbonop_par::join;
    let ((sized_at, public_addrs), (public_by_name, (labels, split))) = join(
        || join(sized_at, public_addrs),
        || join(public_by_name, || join(labels, split)),
    );
    // A public outside every contribution has size 0.
    let public_size = |addr: u64| -> u64 {
        let i = model.pieces.partition_point(|p| p.range.addr <= addr);
        let Some(limit) = model.pieces[..i]
            .iter()
            .rev()
            .take(8)
            .find(|p| p.range.contains(addr))
            .map(|p| p.range.end())
        else {
            return 0;
        };
        let next = public_addrs.partition_point(|&a| a <= addr);
        public_addrs.get(next).map_or(limit, |&n| n.min(limit)) - addr
    };

    // Each address's symbols (`symbols[i..j]`), resolved on every core:
    // each pushes its names to `out` and says what it covers. Which of them
    // lie within the symbol before them is decided after, in order.
    let mut groups: Vec<(usize, usize)> = Vec::new();
    // (At 0 is what the linker dropped, but where something is laid out
    // there: a Mach-O object's first function.)
    let has_zero = model.pieces.first().is_some_and(|p| p.range.contains(0));
    let mut i = 0;
    while i < symbols.len() {
        let addr = symbols[i].addr;
        let mut j = i;
        while j < symbols.len() && symbols[j].addr == addr {
            j += 1;
        }
        if addr != 0 || has_zero {
            groups.push((i, j));
        }
        i = j;
    }
    let resolve = |i: usize,
                   j: usize,
                   display: &mut dyn FnMut(&DebugSymbol, SymbolKind, u64, String) -> String,
                   out: &mut Vec<Symbol>|
     -> Option<Resolved> {
        let addr = symbols[i].addr;
        let here = &symbols[i..j];
        let i = j;

        // The candidates at this address, in the order names are considered:
        // code and data, then thunks, then publics.
        let mut candidates: Vec<Candidate<'_>> = Vec::new();
        for s in here {
            let (kind, name) = match s.kind {
                DebugKind::Function if split.contains(&s.addr) => (
                    SymbolKind::PrimaryBlock,
                    format!("Block of code in {}", s.name),
                ),
                DebugKind::Function => (SymbolKind::Function, s.name.clone()),
                DebugKind::SeparatedBlock => (
                    SymbolKind::SeparatedBlock,
                    format!("Block of code in {}", s.name),
                ),
                DebugKind::Thunk => (SymbolKind::Thunk, s.name.clone()),
                // A thread-local's offset is in the TLS template, not an address
                // (it can land anywhere: in the import address table, say).
                DebugKind::Data if s.thread_local => continue,
                // Nameless data (ARM literal pools, jump tables) lies in
                // its function's code, which holds its bytes.
                DebugKind::Data if s.name.is_empty() || s.name.starts_with(" (in ") => continue,
                DebugKind::Data if s.name.starts_with(LITERAL) => {
                    (SymbolKind::String, s.name.clone())
                }
                DebugKind::Data => (SymbolKind::Data, s.name.clone()),
                DebugKind::Public if s.name.starts_with("??_C@") => {
                    (SymbolKind::String, s.name.clone())
                }
                DebugKind::Public => (SymbolKind::Public, s.name.clone()),
                // (Blocks and labels have no bytes of their own; nor do
                // kinds other debug formats will add, for now.)
                _ => continue,
            };
            // A marker the compiler puts at each function's unwind data (the
            // unwind data itself is described from the image), and unnamed
            // data (ARM32 literal pools).
            if name == "$xdatasym" || name.is_empty() {
                continue;
            }
            let size = match kind {
                SymbolKind::String => {
                    let length = string_literal_length(&s.name).or(s.size);
                    length.unwrap_or_else(|| public_size(s.addr))
                }
                SymbolKind::Public => sized_at
                    .get(&s.addr)
                    .copied()
                    .unwrap_or_else(|| public_size(s.addr)),
                // A vtable's type doesn't give its size; its public does.
                SymbolKind::Data
                    if s.name.contains("`vftable'")
                        && public_addrs.binary_search(&s.addr).is_ok() =>
                {
                    public_size(s.addr)
                }
                // A global of one of PDB's simple types (a basic type, or a
                // pointer to one) is no larger than its public says. (Only
                // PDBs have publics: for other formats this changes
                // nothing.)
                SymbolKind::Data
                    if s.global
                        && turbonop_debuginfo::TypeRef(s.type_index)
                            .pdb_index()
                            .is_simple() =>
                {
                    let size = s.size.unwrap_or(0);
                    public_by_name
                        .get(s.name.as_str())
                        .map_or(size, |&a| size.min(public_size(a)))
                }
                _ => s.size.unwrap_or(0),
            };
            // Names as shown (publics undecorated, strings by their
            // contents) decide which name is canonical, and two symbols of
            // one name are one symbol (functions' names include their
            // signatures, so overloads stay apart).
            let name = display(s, kind, size, name);
            let identity = (name.clone(), 0);
            candidates.push(Candidate {
                kind,
                size,
                name,
                identity,
                debug: s,
            });
        }
        // A function's static recorded both in the function and at file
        // scope (an inline function's, compiled in several modules) is one
        // variable, named for its function.
        let raw = |c: &Candidate<'_>| -> String {
            match &c.debug.function {
                Some(_) => c
                    .debug
                    .name
                    .rsplit_once(" (in ")
                    .map_or(&*c.debug.name, |r| r.0)
                    .to_string(),
                None => c.debug.name.clone(),
            }
        };
        let scoped: Vec<(String, u64)> = candidates
            .iter()
            .filter(|c| c.kind == SymbolKind::Data && c.debug.function.is_some())
            .map(|c| (raw(c), c.size))
            .collect();
        if !scoped.is_empty() {
            candidates.retain(|c| {
                c.kind != SymbolKind::Data
                    || c.debug.function.is_some()
                    || !scoped
                        .iter()
                        .any(|(n, size)| *n == c.debug.name && *size == c.size)
            });
        }
        if candidates.is_empty() {
            return None;
        }
        let rank = |k: SymbolKind| match k {
            SymbolKind::Thunk => 1,
            SymbolKind::Public | SymbolKind::String => 2,
            _ => 0,
        };
        candidates.sort_by_key(|c| rank(c.kind));

        // Names considered for folding: publics only if nothing else is
        // here, thunks only if only thunks (and publics) are.
        // A name recorded more than once (a variable's definition and an
        // `extern` declaration of it, or one record per compiler that saw
        // it) counts once, at the largest size that fits within the public
        // of that name, if there is one (DIA instead picks one arbitrarily).
        let best_rank = rank(candidates[0].kind);
        // The next symbol's address bounds a variable here.
        let next_addr = symbols.get(i).map(|s| s.addr);
        let fits = |c: &Candidate<'_>| {
            c.kind != SymbolKind::Data
                || (next_addr.is_none_or(|n| addr.saturating_add(c.size) <= n)
                    && public_by_name
                        .get(c.name.as_str())
                        .is_none_or(|&a| a != addr || c.size <= public_size(a)))
        };
        let mut names: Vec<&Candidate<'_>> = Vec::new();
        // Index into `names` by identity (one address can have hundreds of
        // folded names); all thunks share one slot: folded thunks are
        // shown as one.
        let mut index: HashMap<&str, usize> = HashMap::default();
        let mut thunk: Option<usize> = None;
        for c in &candidates {
            if rank(c.kind) != best_rank {
                continue;
            }
            let slot = if c.kind == SymbolKind::Thunk {
                &mut thunk
            } else {
                // A fresh slot per identity, through the index.
                let existing = index.get(c.identity.0.as_str()).copied();
                &mut { existing }
            };
            match *slot {
                Some(i) => {
                    let n = names[i];
                    let better = match (fits(c), fits(n)) {
                        (true, false) => true,
                        (false, true) => false,
                        _ => c.size > n.size,
                    };
                    if better {
                        names[i] = c;
                    }
                }
                None => {
                    if c.kind == SymbolKind::Thunk {
                        thunk = Some(names.len());
                    } else {
                        index.insert(c.identity.0.as_str(), names.len());
                    }
                    names.push(c);
                }
            }
        }

        // The primary symbol: the largest candidate. Skip everything here if
        // it lies within the previous symbol (labels and alternate entry
        // points inside a function, say).
        let primary_size = names.iter().map(|c| c.size).max().unwrap_or(0);
        let end = addr.saturating_add(primary_size.max(1));

        // The canonical name is the least; it carries the size.
        let canonical = names
            .iter()
            .enumerate()
            .min_by(|a, b| a.1.name.cmp(&b.1.name))
            .map_or(0, |(k, _)| k);
        for (k, c) in names.iter().enumerate() {
            let folded = k != canonical;
            let size = if folded {
                Size::default()
            } else {
                // (In no section, an object's: its sections aren't laid out.)
                let size = model.size_of(addr, c.size);
                size.unwrap_or(Size::new(c.size, c.size))
            };
            out.push(Symbol {
                addr,
                size,
                kind: c.kind,
                folded,
                name: c.name.clone(),
                compiland: c.debug.compiland,
                file_static: c.kind == SymbolKind::Data
                    && !c.debug.global
                    && c.debug.function.is_none()
                    && c.debug.compiland.is_some(),
            });
        }
        Some(Resolved {
            addr,
            end,
            public: best_rank == rank(SymbolKind::Public),
            len: names.len(),
        })
    };
    let batches: Vec<&[(usize, usize)]> = groups.chunks(1024).collect();
    let parts = turbonop_par::map_balanced(&batches, 1, |part| {
        let mut display = make_display();
        let (mut heads, mut out) = (Vec::new(), Vec::new());
        for &(i, j) in *part {
            heads.extend(resolve(i, j, &mut display, &mut out));
        }
        (heads, out)
    });
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.1.len()).sum());
    let mut previous_end: Option<(u64, u64)> = None; // (start, end) of the last non-folded symbol
    for (heads, symbols) in parts {
        let mut symbols = symbols.into_iter();
        for h in heads {
            let these = symbols.by_ref().take(h.len);
            // Everything at an address within the previous symbol is
            // skipped (labels and alternate entry points inside a
            // function, say). An alternate entry point (a public at a
            // label) that starts within the previous symbol is part of it,
            // even if the public seems to extend beyond it.
            let within = previous_end.is_some_and(|(start, prev_end)| {
                start <= h.addr
                    && (h.end <= prev_end
                        || (h.addr < prev_end && h.public && labels.contains(&h.addr)))
            });
            if within {
                these.for_each(drop);
                continue;
            }
            previous_end = Some((h.addr, h.end));
            out.extend(these);
        }
    }
    out
}

/// What one address's symbols resolved to: the names pushed (`len` of
/// them), the extent of the largest, and whether they are publics.
struct Resolved {
    addr: u64,
    end: u64,
    public: bool,
    len: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Compiland, Group, GroupOrigin, NO_GROUP, Piece, Range, Section};

    fn sym(kind: DebugKind, addr: u64, size: Option<u64>, name: &str) -> DebugSymbol {
        DebugSymbol {
            kind,
            addr,
            size,
            name: name.into(),
            compiland: Some(0),
            global: true,
            thread_local: false,
            function: None,
            parent: None,
            type_index: 0,
            flags: 0,
        }
    }

    /// A model with one code section (0x1000..0x2000, one contribution)
    /// and one data section with a zero-fill group at 0x3000.
    fn model() -> Model {
        Model {
            sections: vec![
                Section {
                    name: ".text".into(),
                    addr: 0x1000,
                    size: Size::new(0x1000, 0x1000),
                    vm_padding: 0,
                    characteristics: 0x6000_0020,
                    flags: turbonop_image::coff_section_flags(0x6000_0020),
                },
                Section {
                    name: ".data".into(),
                    addr: 0x3000,
                    size: Size::new(0, 0x100),
                    vm_padding: 0,
                    characteristics: 0xC000_0080,
                    flags: turbonop_image::coff_section_flags(0xC000_0080),
                },
            ],
            groups: vec![Group {
                name: ".bss".into(),
                section: 1,
                addr: 0x3000,
                size: Size::new(0, 0x100),
                padding: Size::default(),
                characteristics: 0xC000_0080,
                origin: GroupOrigin::DebugInfo,
            }],
            compilands: vec![Compiland {
                name: "a.obj".into(),
                library: 0,
                library_known: crate::libraries::Known::Linker,
            }],
            pieces: vec![Piece {
                range: Range::new(0x1000, 0x200, false),
                compiland: 0,
                section: 0,
                group: NO_GROUP,
            }],
            ..Model::default()
        }
    }

    fn run(symbols: &[DebugSymbol], hidden: &[DebugSymbol]) -> Vec<Symbol> {
        let mut sorted = symbols.to_vec();
        sorted.sort_by_key(|s| s.addr);
        from_debug_symbols(&sorted, hidden, &model(), &|| |_: &DebugSymbol, _, _, n| n)
    }

    #[test]
    fn folded_names_share_one_size() {
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x20), "zeta()"),
                sym(DebugKind::Function, 0x1000, Some(0x20), "alpha()"),
                sym(DebugKind::Function, 0x1000, Some(0x20), "alpha()"),
            ],
            &[],
        );
        // One name per distinct name; the least is canonical.
        assert_eq!(out.len(), 2);
        let canonical = out.iter().find(|s| !s.folded).unwrap();
        assert_eq!(canonical.name, "alpha()");
        assert_eq!(canonical.size, Size::new(0x20, 0x20));
        let folded = out.iter().find(|s| s.folded).unwrap();
        assert_eq!(
            (folded.name.as_str(), folded.size),
            ("zeta()", Size::default())
        );
    }

    #[test]
    fn symbols_inside_the_previous_one_are_skipped() {
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x40), "outer()"),
                sym(DebugKind::Data, 0x1010, Some(4), "inside"),
                sym(DebugKind::Function, 0x1040, Some(0x10), "next()"),
                // Address 0 never names anything.
                sym(DebugKind::Data, 0, Some(4), "__ImageBase"),
            ],
            &[],
        );
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["outer()", "next()"]);
    }

    #[test]
    fn publics_yield_to_other_symbols_and_thunks_to_code() {
        let out = run(
            &[
                sym(DebugKind::Public, 0x1000, None, "?f@@YAXXZ"),
                sym(DebugKind::Thunk, 0x1000, Some(0x10), "f_thunk"),
                sym(DebugKind::Function, 0x1000, Some(0x10), "f()"),
            ],
            &[],
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].kind, SymbolKind::Function);
    }

    #[test]
    fn public_sizes() {
        let out = run(
            &[
                // Ends at the next public.
                sym(DebugKind::Public, 0x1000, None, "first"),
                sym(DebugKind::Public, 0x1018, None, "second"),
                // Ends at its contribution's end (0x1200).
                sym(DebugKind::Public, 0x1100, None, "last"),
                // Outside every contribution: 0.
                sym(DebugKind::Public, 0x1800, None, "nowhere"),
            ],
            &[],
        );
        let size = |n: &str| out.iter().find(|s| s.name == n).unwrap().size.file;
        assert_eq!(size("first"), 0x18);
        assert_eq!(size("second"), 0x1100 - 0x1018);
        assert_eq!(size("last"), 0x100);
        assert_eq!(size("nowhere"), 0);
        // A hidden thunk at a public's address gives it the thunk's size.
        let out = run(
            &[sym(DebugKind::Public, 0x1000, None, "memset")],
            &[sym(DebugKind::Thunk, 0x1000, Some(6), "memset")],
        );
        assert_eq!(out[0].size.file, 6);
    }

    #[test]
    fn duplicate_records_take_the_largest_that_fits() {
        let out = run(
            &[
                sym(DebugKind::Data, 0x1000, Some(0), "table"),
                sym(DebugKind::Data, 0x1000, Some(8), "table"),
                sym(DebugKind::Data, 0x1000, Some(64), "table"),
                sym(DebugKind::Data, 0x1010, Some(4), "after"),
            ],
            &[],
        );
        let table = out.iter().find(|s| s.name == "table").unwrap();
        // 64 would run into `after`; 8 fits.
        assert_eq!(table.size.file, 8);
        assert_eq!(out.iter().filter(|s| s.name == "table").count(), 1);
    }

    #[test]
    fn alternate_entry_points_are_part_of_their_procedure() {
        let mut label = sym(DebugKind::Label, 0x1008, None, "AltEntry");
        label.compiland = Some(0);
        let out = run(
            &[
                sym(DebugKind::Function, 0x1000, Some(0x10), "Proc()"),
                label,
                // The public at the label seems to run past the procedure.
                sym(DebugKind::Public, 0x1008, None, "AltEntry"),
                sym(DebugKind::Function, 0x1010, Some(0x8), "Next()"),
            ],
            &[],
        );
        let names: Vec<&str> = out.iter().map(|s| s.name.as_str()).collect();
        assert_eq!(names, ["Proc()", "Next()"]);
    }

    #[test]
    fn zero_fill_data_has_no_file_size() {
        let out = run(&[sym(DebugKind::Data, 0x3010, Some(0x20), "buffer")], &[]);
        assert_eq!(out[0].size, Size::new(0, 0x20));
        // (Without groups, by its section: a `.bss`.)
        let model = Model {
            groups: Vec::new(),
            ..model()
        };
        assert_eq!(model.size_of(0x3010, 0x20), Some(Size::new(0, 0x20)));
        assert_eq!(model.size_of(0x3100, 0x20), None);
        assert_eq!(model.size_of(0x1000, 0x20), Some(Size::new(0x20, 0x20)));
    }

    #[test]
    fn markers_and_nameless_data_are_left_out() {
        let out = run(
            &[
                sym(DebugKind::Data, 0x1000, Some(1), "$xdatasym"),
                sym(DebugKind::Data, 0x1004, Some(4), ""),
                sym(DebugKind::Block, 0x1008, Some(4), "block"),
            ],
            &[],
        );
        assert!(out.is_empty());
    }

    #[test]
    fn strings_are_sized_by_their_decorated_length() {
        let out = run(
            &[sym(
                DebugKind::Public,
                0x1000,
                None,
                "??_C@_03KJCAMLEN@abc?$AA@",
            )],
            &[],
        );
        assert_eq!(out[0].kind, SymbolKind::String);
        assert_eq!(out[0].size.file, 4);
    }
}
