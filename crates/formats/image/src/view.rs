//! The common view: [`ImageView`], what every kind of file here offers
//! alike, and the values it gives.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use turbonop_core::Endian;

use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImportSlot, PointerSlot, Section,
};

/// What every kind of file here has, alike: PE images, COFF objects, ELF
/// images and objects, Mach-O images and objects, WebAssembly modules (each
/// a kind's view: [`crate::PeImage`], [`crate::CoffObject`],
/// [`crate::ElfImage`], [`crate::ElfObject`], [`crate::MachOImage`],
/// [`crate::MachOObject`], [`crate::WasmModule`]), and [`crate::AnyImage`],
/// which is any of them.
///
/// Every kind has every concept, though its list may be empty (an object
/// loads no libraries): a new kind implements each method, and missing one
/// is a compile error. What isn't common (a PE image's load configuration,
/// an ELF image's version tables, a Mach-O image's debug map) is each
/// format's reader's, through [`crate::AnyImage`]'s accessors.
///
/// Tables are made once, when first asked for, and kept: [`sections`],
/// [`segments`], and [`unwind_tables`] are slices. Lists that are a
/// result (symbols, imports, exports) are made per call.
///
/// Addresses are as the crate's documentation says: RVAs for PE images,
/// virtual addresses for ELF and Mach-O, a laid-out object's for objects.
///
/// [`sections`]: ImageView::sections
/// [`segments`]: ImageView::segments
/// [`unwind_tables`]: ImageView::unwind_tables
pub trait ImageView<'data> {
    // ------------------------------------------------------- What it is

    /// The file's bytes.
    fn data(&self) -> &'data [u8];

    /// Its container format.
    fn format(&self) -> Format;

    /// Whether it is linked, an object, a dump, or debug information only.
    fn kind(&self) -> FileType;

    /// The instruction set of its code (for a hybrid image, of its native
    /// code: see [`ImageView::hybrid`]).
    fn arch(&self) -> Arch;

    /// How the image mixes code of several architectures, if it does.
    fn hybrid(&self) -> Option<Hybrid>;

    /// The byte order of its data.
    fn endian(&self) -> Endian;

    /// What its symbol table puts before a C name (`f` is `_f`): Mach-O's
    /// `_`; nothing elsewhere. (A 32-bit x86 COFF name's `_` is a
    /// decoration of its calling convention, which its demangler reads.)
    fn symbol_prefix(&self) -> &'static str;

    // ------------------------------------------------------- Sections

    /// The sections, in file order (see [`Section::index`]).
    fn sections(&self) -> &[Section<'data>];

    /// The first section named `name` (a Mach-O section's name without its
    /// segment's).
    fn section_by_name(&self, name: &[u8]) -> Option<&Section<'data>> {
        self.sections().iter().find(|s| s.name == name)
    }

    /// A section's contents in the file: its file data, but a PE
    /// section's padding to the file alignment (past its size in memory).
    /// Empty for a section without file data (zero-fill); `None` if its
    /// data isn't all in the file.
    fn section_data(&self, section: &Section<'_>) -> Option<&'data [u8]> {
        let len = if section.vm_size > 0 {
            section.file_size.min(section.vm_size)
        } else {
            section.file_size
        };
        let start = usize::try_from(section.file_offset).ok()?;
        let len = usize::try_from(len).ok()?;
        self.data().get(start..start.checked_add(len)?)
    }

    /// The alignment of sections in memory, for linked images that say.
    fn section_alignment(&self) -> Option<u64>;

    /// The alignment of section data in the file, for linked images that
    /// say.
    fn file_alignment(&self) -> Option<u64>;

    // ----------------------------------------------- Addresses, loading

    /// What addresses here are relative to: for PE images, the address the
    /// image prefers to be loaded at (its addresses are RVAs); 0 for
    /// everything else (their addresses are already virtual), and for
    /// objects. Add it to an address for the address the format's own
    /// tools show.
    fn image_base(&self) -> u64;

    /// An address (see the crate's addresses) as the format's own tools
    /// show it: a PE image's at its preferred base (a virtual address); a
    /// WebAssembly module's data at its address in linear memory (its
    /// code's offsets as they are); others' as they are.
    fn shown_address(&self, address: u64) -> u64 {
        address.wrapping_add(self.image_base())
    }

    /// What a pointer's value, as the program holds it, is less the
    /// address in the image it points to (wrapping): a PE image's
    /// preferred base; a WebAssembly module's pointers, addresses in its
    /// linear memory, are less [`crate::WASM_MEMORY`]; 0 elsewhere.
    fn pointer_base(&self) -> u64 {
        self.image_base()
    }

    /// `len` bytes of file data at `address`. They must all be present in the
    /// file, in one section: memory-only (zero-fill) bytes have no file
    /// data, and objects' sections are where they're laid out.
    fn bytes_at(&self, address: u64, len: u64) -> Option<&'data [u8]>;

    /// Where in the file the byte at `address` is, if the file holds it: by
    /// an image's segments (a PE image's headers too), by an object's
    /// sections as laid out.
    fn address_to_offset(&self, address: u64) -> Option<u64>;

    /// Where it starts running, if it says: a PE image's
    /// `AddressOfEntryPoint` (a DLL's `DllMain` caller), an ELF file's
    /// `e_entry`, a Mach-O executable's `LC_MAIN`, a WebAssembly module's
    /// start function (or else its `_start` export, a WASI command's).
    /// `None` for objects, and images that have none.
    fn entry(&self) -> Option<u64>;

    /// What the loader maps, by address: a PE image's headers and each of
    /// its sections, an ELF image's `PT_LOAD` segments, a Mach-O image's
    /// segments (`__PAGEZERO` too). None for objects and modules, which
    /// aren't loaded so.
    fn segments(&self) -> &[Segment<'data>];

    /// Where the file is mapped: the address its first byte is mapped at
    /// and the bytes it spans from there (see [`Mapping`]). `None` for
    /// objects, modules, and images that map nothing.
    fn mapping(&self) -> Option<Mapping>;

    /// The image's extent in memory, as `[start, end)` in the format's
    /// tools' addresses (PE images with their preferred base added): where
    /// its first loaded byte goes, and past its last. The start is what a
    /// `module+offset` address counts from. An object's is from 0 to past
    /// its last section, as its sections are laid out (see
    /// [`Section::address`]): its offsets are its addresses. `None` for
    /// images that load nothing.
    fn extent(&self) -> Option<(u64, u64)>;

    // ------------------------------------------------------ Identity

    /// What identifies the code itself, as a symbol server or a dump's
    /// module list keys it (see [`CodeId`]).
    fn code_id(&self) -> Option<CodeId<'data>>;

    /// The identities of the debug information files for this image, in the
    /// order the image lists them.
    fn debug_ids(&self) -> Vec<DebugId<'data>>;

    // ------------------------------------------------------- Symbols

    /// The image's own symbols with addresses, sorted by address; at an
    /// address named in more than one table, the full table's first. Files
    /// and sections' names, and undefined and absolute symbols, are left
    /// out.
    ///
    /// In a linked image and in an object (whose symbols are where its
    /// sections are laid out) every format's are alike: each symbol is code or
    /// data by its section if its format doesn't say (a Mach-O symbol, a
    /// PE export), has a size (to the next symbol in its section, if its
    /// format records none), and a 32-bit ARM function's address is
    /// without its Thumb bit.
    fn symbols(&self) -> Vec<ImageSymbol<'data>>;

    // ---------------------------------------- Imports, exports, libraries

    /// The libraries it loads, in the order it names them: a PE image's
    /// imports, then its delay-load imports; an ELF image's `DT_NEEDED`
    /// entries; a Mach-O image's dylib commands; a WebAssembly module's
    /// import modules (each once, in the order first imported from), then
    /// its `dylink.0` needed libraries. Objects load none.
    fn libraries(&self) -> Vec<Library<'data>>;

    /// What it exports, in the order its table lists them: a PE image's
    /// export table (forwarders too), an ELF image's defined dynamic
    /// symbols that other modules see (default or protected, global or
    /// weak), a Mach-O image's exports trie, a WebAssembly module's
    /// exports. Objects export nothing (their symbols are the linker's).
    fn exports(&self) -> Vec<Export<'data>>;

    /// The slots its loader fills with other modules' addresses, by
    /// address (each once): what [`ImageView::pointer_slots`] has no
    /// target for, named. An object's are those of what it doesn't define
    /// (its linker finds it).
    fn import_slots(&self) -> Vec<ImportSlot<'data>>;

    /// The words the loader writes addresses into, by address: PE's base
    /// relocations and import address tables; ELF's dynamic relocations
    /// that write an address (relative, absolute, GOT and PLT entries,
    /// indirect functions) and its packed relative relocations (RELR);
    /// Mach-O's rebases and binds (chained fixups, or the older opcodes).
    /// An object's are the words its relocations ask its linker for a whole
    /// address in: see [`crate::AnyImage::placement`]. (Those that hold
    /// another module's address, [`ImageView::import_slots`] names.)
    fn pointer_slots(&self) -> Vec<PointerSlot>;

    // -------------------------------------------- Initializers and TLS

    /// The lists of functions its loader calls, and its single ones (see
    /// [`InitializerList`]): an ELF image's `.preinit_array`,
    /// `.init_array`, `.fini_array`, `.ctors`, `.dtors`, `DT_INIT`, and
    /// `DT_FINI`; a Mach-O image's `S_MOD_INIT_FUNC_POINTERS`,
    /// `S_MOD_TERM_FUNC_POINTERS`, and `S_INIT_FUNC_OFFSETS` sections. (A
    /// PE image's CRT lists, `.CRT$X*`, are its debug information's COFF
    /// groups, not the image's own; its TLS callbacks are
    /// [`ImageView::tls_callbacks`].)
    fn initializers(&self) -> Vec<InitializerList>;

    /// The functions the loader calls as each thread starts and ends: a PE
    /// image's TLS callbacks, at their addresses. (ELF's and Mach-O's
    /// thread-local data has no callbacks.)
    fn tls_callbacks(&self) -> Vec<u64>;

    // ---------------------------------------------------- Unwinding

    /// Its tables of how to unwind its functions, in the order an unwinder
    /// tries them (see [`UnwindTable`]).
    fn unwind_tables(&self) -> &[UnwindTable<'data>];

    /// The unwind table of `kind`, if it has one.
    fn unwind_table(&self, kind: UnwindKind) -> Option<&UnwindTable<'data>> {
        self.unwind_tables().iter().find(|t| t.kind == kind)
    }
}

/// A run of memory the loader maps (see [`ImageView::segments`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Segment<'data> {
    /// Its name: a Mach-O segment's, a PE section's (its headers' empty);
    /// an ELF segment's is empty.
    pub name: &'data [u8],
    /// Its address.
    pub address: u64,
    /// Its size in memory.
    pub vm_size: u64,
    /// Where its file data starts.
    pub file_offset: u64,
    /// How many bytes of the file the loader maps there, as the format's
    /// loader reads them: an ELF segment's `p_filesz`; a Mach-O segment's
    /// file size, but no more than its size in memory; a PE section's raw
    /// size, but no more than its size in memory (its padding to the file
    /// alignment isn't mapped).
    pub file_size: u64,
    /// How it's mapped: [`crate::SectionFlags::READ`], `WRITE`, and
    /// `EXECUTE`.
    pub flags: crate::SectionFlags,
}

/// Where a file is mapped (see [`ImageView::mapping`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The address its first byte (its headers) is mapped at: 0 for a PE
    /// image (its addresses are RVAs); an ELF image's lowest `PT_LOAD`
    /// segment's address less that segment's offset; a Mach-O image's
    /// segment at file offset 0 (`__TEXT`).
    pub file_address: u64,
    /// The bytes it spans in memory from there: a PE image's
    /// `SizeOfImage`; to the end of its last segment (but those below
    /// `file_address`: `__PAGEZERO`).
    pub size: u64,
}

/// What identifies an image's code, as a symbol server or a dump's module
/// list keys it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CodeId<'data> {
    /// A PE image's header's time stamp and size in memory (a symbol
    /// server's key, with the name), and its checksum (which a trace may
    /// record too).
    Pe {
        /// The file header's `TimeDateStamp`.
        time_date_stamp: u32,
        /// The optional header's `SizeOfImage`.
        size_of_image: u32,
        /// The optional header's `CheckSum`.
        check_sum: u32,
    },
    /// A build ID: an ELF image's `NT_GNU_BUILD_ID` note (in a note section
    /// or segment), a WebAssembly module's `build_id` section.
    BuildId(&'data [u8]),
    /// A Mach-O image's `LC_UUID`.
    Uuid([u8; 16]),
}

/// How an image loads a library (see [`ImageView::libraries`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LibraryKind {
    /// Loaded with it: a PE import, ELF's `DT_NEEDED`, Mach-O's
    /// `LC_LOAD_DYLIB`, a WebAssembly module's `dylink.0` needed library.
    Needed,
    /// A PE delay-load import: loaded on its first call.
    DelayLoad,
    /// Mach-O's `LC_LOAD_WEAK_DYLIB`: missing is no failure.
    Weak,
    /// Mach-O's `LC_REEXPORT_DYLIB`: its exports are this image's too.
    Reexport,
    /// Mach-O's `LC_LAZY_LOAD_DYLIB`.
    Lazy,
    /// Mach-O's `LC_LOAD_UPWARD_DYLIB`.
    Upward,
    /// A WebAssembly import's module: another module's, or the host's
    /// (its runtime's, JavaScript's: `env`, `wasi_snapshot_preview1`).
    ImportModule,
}

/// A library an image loads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Library<'data> {
    /// Its name, as the image names it: a PE DLL's, an ELF `DT_NEEDED`
    /// entry's, a Mach-O dylib's install name, a WebAssembly import's
    /// module.
    pub name: &'data [u8],
    /// How it is loaded.
    pub kind: LibraryKind,
}

/// What an export is (see [`Export`]).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExportTarget<'data> {
    /// An address in the image (a WebAssembly function's: its body's, see
    /// the crate's addresses; an absolute ELF symbol's, or a Mach-O one's:
    /// its value).
    Address(u64),
    /// A PE forwarder: another DLL's export, as `DLL.Name` or `DLL.#n`.
    Forwarder(&'data [u8]),
    /// A Mach-O re-export: another library's export, by the library's
    /// ordinal (from 1, in [`ImageView::libraries`]' order) and its name
    /// there.
    Reexport {
        /// The library's ordinal.
        library: u64,
        /// Its name there.
        name: Cow<'data, [u8]>,
    },
    /// A WebAssembly export of what has no address: a table, a memory, a
    /// global, a tag, an imported function; its index in its kind's index
    /// space.
    Index(u32),
}

/// A symbol an image exports.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Export<'data> {
    /// Its name (a PE export by ordinal alone has none; a Mach-O export's,
    /// made from its trie's edges, is owned).
    pub name: Option<Cow<'data, [u8]>>,
    /// A PE export's ordinal.
    pub ordinal: Option<u32>,
    /// What it is.
    pub target: ExportTarget<'data>,
}

/// When the loader calls an [`InitializerList`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum When {
    /// Before any library's initializers (an ELF program's
    /// `.preinit_array`).
    PreInit,
    /// When the image is loaded: `DT_INIT`, then `.ctors`, then
    /// `.init_array`; Mach-O's initializers.
    Init,
    /// When it is unloaded (or the program exits).
    Fini,
}

/// A list of functions the loader calls (see [`ImageView::initializers`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitializerList {
    /// Its section's name (`.init_array`, `__mod_init_func`), or the
    /// dynamic table's entry's (`DT_INIT`).
    pub name: alloc::string::String,
    /// Its name with its segment's, for a Mach-O section
    /// (`__DATA,__mod_init_func`); else its name.
    pub full_name: alloc::string::String,
    /// When the loader calls it.
    pub when: When,
    /// Its section's extent, `(start, end)` (none for a dynamic table's
    /// entry).
    pub section: Option<(u64, u64)>,
    /// Each function, in the order the loader calls them: where its
    /// address is (a list's slot), and the address (a Thumb function's
    /// without its low bit).
    pub entries: Vec<(Option<u64>, u64)>,
}

/// What an unwind table is (see [`UnwindTable`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnwindKind {
    /// A PE image's exception directory (`.pdata`): x64's, ARM64's, and
    /// ARM's function tables.
    Pdata,
    /// A Mach-O image's compact unwind information (`__unwind_info`).
    CompactUnwind,
    /// A 32-bit ARM ELF file's exception index (`.ARM.exidx`).
    ArmExidx,
    /// DWARF call frame information, as loaded (`.eh_frame`,
    /// `__eh_frame`).
    EhFrame,
    /// DWARF call frame information, as debug information
    /// (`.debug_frame`, `__debug_frame`).
    DebugFrame,
}

/// A table of how to unwind an image's functions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindTable<'data> {
    /// What it is.
    pub kind: UnwindKind,
    /// Its address.
    pub address: u64,
    /// Its contents (a PE exception directory's: its entries, as the
    /// directory sizes them; empty if they aren't all in the file).
    pub data: &'data [u8],
}

/// Code to run on whichever kind of file an [`crate::AnyImage`] is: generic,
/// compiled once for each (see [`crate::AnyImage::visit`]).
pub trait Visit<'data> {
    /// What it returns.
    type Output;

    /// Runs on `image`.
    fn visit<V: ImageView<'data>>(self, image: &V) -> Self::Output;
}
