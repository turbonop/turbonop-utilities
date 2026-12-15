//! The pieces an image's sections are made of.

use crate::address::Rva;
use crate::config::Machine;
use crate::index::{DelayDllId, DllId, FileId, GlobalId, SectionId};
use crate::own_code::{Code, OwnCode};

/// One piece of an output section.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChunkKind {
    /// An input section: file, 0-based section.
    Input(FileId, SectionId),
    /// Common data: the global.
    Common(GlobalId),
    /// An import's thunk (`jmp [__imp_x]`): the import's file.
    Thunk(FileId),
    /// The incremental layout's stubs (`jmp rel32`, five bytes each): what
    /// code and data refer to for each function, so that a relink that
    /// moves a function rewrites its stub alone (see [`Layout::stubs`](super::Layout::stubs)).
    Stubs,
    /// The import directory's entries (one per DLL).
    ImportDirectory,
    /// The import directory's null entry (`.idata$3`).
    NullImportDescriptor,
    /// A DLL's import lookup table: its index among the DLLs.
    ImportLookup(DllId),
    /// A DLL's import address table.
    ImportAddresses(DllId),
    /// The imports' hint/name entries and the DLLs' names.
    ImportNames,
    /// The base relocations.
    BaseRelocations,
    /// The export directory.
    Exports,
    /// The resources' directory (`.rsrc$01`).
    Resources,
    /// The resources' data (`.rsrc$02`, right after the directory).
    ResourceData,
    /// The debug directory (at the end of the `.rdata` group).
    DebugDirectory,
    /// A locally imported symbol's pointer (`__imp_x`, global `.0`).
    LocalImport(GlobalId),
    /// The `coffgrp` debug data: every COFF group's address, size, name.
    CoffGroups,
    /// `/Brepro`'s debug data: its hash.
    Repro,
    /// `/DEBUG`'s CodeView record (`RSDS`: the PDB's GUID, age, path).
    CodeView,
    /// `/DEBUG`'s VC feature counts (how many objects were compiled how).
    VcFeature,
    /// The CET options' extended DLL characteristics (4 bytes).
    ExDllCharacteristics,
    /// The volatile metadata the load configuration points to (x64).
    VolatileMetadata,
    /// x86's SafeSEH table (`.rdata$sxdata`): the handlers' RVAs.
    SafeSehTable,
    /// A group whose every section /OPT:REF discarded: no bytes, but where
    /// it starts is aligned as they were (as link.exe keeps the group:
    /// guard_support.obj's 128-byte `.rdata$CastGuardVftablesA` puts the
    /// next group on 128 bytes).
    Empty,
    /// The delay-load directory (`.didat$2`): a descriptor per delay-loaded
    /// DLL.
    DelayDirectory,
    /// Its null descriptor (`.didat$3`).
    DelayNullDescriptor,
    /// A delay-loaded DLL's name table (`.didat$4`): its index among them.
    DelayNames(DelayDllId),
    /// The delay-loaded imports' hint/name entries (`.didat$6`).
    DelayHintNames,
    /// A delay-loaded DLL's bound address table (`.didat$7`, zeros).
    DelayBound(DelayDllId),
    /// The room link.exe leaves after the bound tables (zeros: 0x100 bytes
    /// and a tenth of the bound tables' size).
    DelayBoundRoom,
    /// A delay-loaded DLL's unload table (`.didat$8`, `/DELAY:UNLOAD`: a
    /// copy of its address table).
    DelayUnload(DelayDllId),
    /// A delay-loaded DLL's address table (`.didat$5`, in `.data`).
    DelayAddresses(DelayDllId),
    /// A delay-loaded DLL's name (in `.rdata`, where its first import loads).
    DelayDllName(DelayDllId),
    /// A delay-loaded DLL's module handle (`__hmod__dll`, in `.bss`).
    DelayHandle(DelayDllId),
    /// A delay-loaded DLL's `__tailMerge_dll`: saves the arguments, calls
    /// `__delayLoadHelper2` with the DLL's descriptor, jumps to the import.
    TailMerge(DelayDllId),
    /// The tail merge's unwind data (in `.xdata`).
    TailMergeUnwind(DelayDllId),
    /// The tail merge's `.pdata` entry.
    TailMergeFunction(DelayDllId),
    /// A delay-loaded import's `__imp_load_x`: `lea rax, [__imp_x]`, then a
    /// jump to its DLL's tail merge (the import's file).
    DelayThunk(FileId),
    /// One of `/GUARD`'s tables (as `crate::resolve::GuardSymbol::Table` numbers them).
    GuardTable(u8),
}

impl ChunkKind {
    /// Whether there may be as many of it as the link has input: not one of
    /// the linker's own few.
    pub fn is_one_of_many(self) -> bool {
        matches!(
            self,
            ChunkKind::Input(..) | ChunkKind::Common(_) | ChunkKind::Thunk(_) | ChunkKind::Empty
        )
    }

    /// The linker's own code that it is, if it's any but the stubs.
    pub fn own_code(&self, machine: Machine) -> Option<&'static Code> {
        let own = OwnCode::of(machine);
        match self {
            ChunkKind::Thunk(_) => Some(&own.thunk),
            ChunkKind::DelayThunk(_) => Some(&own.delay_thunk),
            ChunkKind::TailMerge(_) => Some(&own.tail_merge),
            _ => None,
        }
    }
}

/// A chunk placed.
#[derive(Clone, Copy, Debug)]
pub struct Chunk {
    /// What it is.
    pub kind: ChunkKind,
    /// Its alignment.
    pub align: u32,
    /// Its size.
    pub size: u32,
    /// Whether it has no contents in the file (uninitialized data).
    pub uninitialized: bool,
    /// Its address (relative to the image base), once laid out.
    pub rva: Rva,
}

// (A debug build of clang has millions.)
const _: () = assert!(size_of::<Chunk>() == 28);

impl Chunk {
    /// A chunk with contents, not placed yet.
    pub fn new(kind: ChunkKind, align: u32, size: u32) -> Chunk {
        Chunk {
            kind,
            align,
            size,
            uninitialized: false,
            rva: Rva::ZERO,
        }
    }

    /// One of the linker's own code.
    pub fn of_code(kind: ChunkKind, code: &Code) -> Chunk {
        Chunk::new(kind, code.align, code.size())
    }
}
