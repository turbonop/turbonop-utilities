//! A file of LLVM bitcode: IR, which a compiler (`clang -c -emit-llvm`,
//! `-flto`) wrote in place of an object, and a linker compiles; or a static
//! library whose objects are all such files.
//!
//! It isn't machine code, and has no addresses. As a file of a virtual
//! machine's bytecode is ([`crate::BytecodeFile`]), it is taken to be in
//! memory as a file is: an address is an offset into it. Its sections are
//! its blocks, a module's one level deep, named as llvm-bcanalyzer names
//! them; a byte is in the block its first bit is in. Its symbols are its
//! functions, variables, aliases, and ifuncs, each where
//! [`turbonop_llvm_module::layout::objects`] says.

use alloc::borrow::Cow;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ops::Range;
use std::sync::OnceLock;

use turbonop_archive::{Archive, MemberKind};
use turbonop_core::{Endian, Result};
use turbonop_llvm_bitcode::tables::FUNCTION_BLOCK_ID;
use turbonop_llvm_module::layout::{RegionKind, layout, objects, regions};
use turbonop_llvm_module::{Bitcode, LibraryPart, Module, ValueRef};

use crate::view::{CodeId, Export, InitializerList, Library, Mapping, Segment, UnwindTable};
use crate::{
    AnyImage, Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot,
    PointerSlot, Section, SectionFlags, SymbolKind, SymbolSource,
};

/// A bitcode file's view (see [`ImageView`]).
#[derive(Clone, Debug)]
pub struct BitcodeFile<'data> {
    bitcode: Arc<Bitcode<'data>>,
    sections: OnceLock<Vec<Section<'data>>>,
}

impl<'data> BitcodeFile<'data> {
    /// Reads `data`, a bitcode file: every module of it. (Or of a static
    /// library's objects, if they are all bitcode.)
    ///
    /// # Errors
    ///
    /// If it is damaged past reading.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Ok(Self {
            bitcode: Arc::new(Self::read(data)?),
            sections: OnceLock::new(),
        })
    }

    /// The bitcode of `data`, such a file or library.
    ///
    /// # Errors
    ///
    /// If it is damaged past reading.
    pub fn read(data: &'data [u8]) -> Result<Bitcode<'data>> {
        match library_parts(data) {
            Some((members, between)) => Ok(Bitcode::of_library(data, &members, between)),
            None => Bitcode::parse(data),
        }
    }

    /// Its modules.
    pub fn bitcode(&self) -> &Arc<Bitcode<'data>> {
        &self.bitcode
    }
}

/// Whether `data` is a file of LLVM bitcode, or a static library whose
/// objects all are.
pub fn is_bitcode(data: &[u8]) -> bool {
    turbonop_llvm_bitcode::is_bitcode(data) || library_parts(data).is_some()
}

/// Why a universal file of bitcode isn't opened, and what is.
pub const UNIVERSAL_BITCODE: &str = "a universal file of LLVM bitcode: open one architecture's, \
                                     by its name after the file's, as `<file>!/arm64`";

/// Whether `data` is a universal file, and what it has for each
/// architecture is bitcode, or a static library of it.
pub fn is_universal_bitcode(data: &[u8]) -> bool {
    turbonop_macho::fat_archs(data).is_some_and(|all| {
        !all.is_empty()
            && all.iter().all(|a| {
                let start = usize::try_from(a.offset).unwrap_or(usize::MAX);
                let size = usize::try_from(a.size).unwrap_or(usize::MAX);
                let bytes = data.get(start..start.saturating_add(size));
                bytes.is_some_and(is_bitcode)
            })
    })
}

/// A library's objects (their names, and where they are), and the rest.
type LibraryParts<'data> = (
    Vec<(Cow<'data, [u8]>, Range<u64>)>,
    Vec<(Range<u64>, LibraryPart)>,
);

/// Each byte of `data` once, if it is a static library with bitcode among
/// its members and no object of machine code.
fn library_parts(data: &[u8]) -> Option<LibraryParts<'_>> {
    if !Archive::is_archive(data) {
        return None;
    }
    let archive = Archive::parse(data).ok()?;
    let mut objects = Vec::new();
    let mut between: Vec<(Range<u64>, LibraryPart)> = Vec::new();
    let mut at = 0;
    for m in archive.members() {
        // (A thin library's files are elsewhere.)
        let end = m.data_offset.checked_add(m.data.len() as u64)?;
        if m.data.is_empty() || m.data_offset < at || end > data.len() as u64 {
            continue;
        }
        let range = m.data_offset..end;
        let part = match m.kind {
            MemberKind::File if turbonop_llvm_bitcode::is_bitcode(m.data) => None,
            MemberKind::File => {
                let is_nested = Archive::is_archive(m.data) || turbonop_macho::is_fat(m.data);
                let is_object = |i: AnyImage<'_>| i.kind() == FileType::Object;
                if !is_nested && AnyImage::parse(m.data).is_ok_and(is_object) {
                    return None;
                }
                Some(LibraryPart::Other)
            }
            // (Long names are part of the members' headers.)
            MemberKind::LongNames => continue,
            MemberKind::SymbolTable | MemberKind::EcSymbolTable | MemberKind::XfgHashMap => {
                Some(LibraryPart::Symbols)
            }
        };
        if at < range.start {
            between.push((at..range.start, LibraryPart::Headers));
        }
        at = end;
        match part {
            Some(part) => between.push((range, part)),
            None => objects.push((m.name, range)),
        }
    }
    if at < data.len() as u64 {
        between.push((at..data.len() as u64, LibraryPart::Headers));
    }
    (!objects.is_empty()).then_some((objects, between))
}

fn sections<'data>(bitcode: &Bitcode<'data>) -> Vec<Section<'data>> {
    regions(bitcode)
        .into_iter()
        .enumerate()
        .map(|(index, r)| {
            let flags = SectionFlags::READ
                | if r.kind == RegionKind::Block(FUNCTION_BLOCK_ID) {
                    SectionFlags::CODE
                } else {
                    SectionFlags::DATA
                };
            Section {
                index,
                name: r.kind.name().as_bytes(),
                segment: b"",
                address: r.start,
                vm_size: r.end - r.start,
                file_offset: r.start,
                file_size: r.end - r.start,
                flags: SectionFlags(flags),
                raw_flags: flags,
            }
        })
        .collect()
}

/// A global object's name, whether it is code, and whether other modules
/// can refer to it.
fn object<'a, 'data>(
    m: &'a Module<'data>,
    value: u32,
) -> Option<(&'a Cow<'data, [u8]>, SymbolKind, bool)> {
    Some(match m.value(value)? {
        ValueRef::Function(f) => {
            let f = m.functions.get(f)?;
            (&f.name, SymbolKind::Function, !f.linkage.is_local())
        }
        ValueRef::Global(g) => {
            let g = m.globals.get(g)?;
            (&g.name, SymbolKind::Data, !g.linkage.is_local())
        }
        ValueRef::Alias(a) => {
            let a = m.aliases.get(a)?;
            (&a.name, SymbolKind::Other, !a.linkage.is_local())
        }
        ValueRef::Constant(_) => return None,
    })
}

impl<'data> ImageView<'data> for BitcodeFile<'data> {
    fn data(&self) -> &'data [u8] {
        self.bitcode.data
    }

    fn format(&self) -> Format {
        Format::Bitcode
    }

    fn kind(&self) -> FileType {
        FileType::Object
    }

    fn arch(&self) -> Arch {
        Arch::LlvmIr
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        Endian::Little
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| sections(&self.bitcode))
    }

    fn section_alignment(&self) -> Option<u64> {
        None
    }

    fn file_alignment(&self) -> Option<u64> {
        None
    }

    fn image_base(&self) -> u64 {
        0
    }

    fn bytes_at(&self, address: u64, len: u64) -> Option<&'data [u8]> {
        let start = usize::try_from(address).ok()?;
        let end = start.checked_add(usize::try_from(len).ok()?)?;
        self.data().get(start..end)
    }

    fn address_to_offset(&self, address: u64) -> Option<u64> {
        (address < self.data().len() as u64).then_some(address)
    }

    fn entry(&self) -> Option<u64> {
        None
    }

    fn segments(&self) -> &[Segment<'data>] {
        &[]
    }

    fn mapping(&self) -> Option<Mapping> {
        None
    }

    fn extent(&self) -> Option<(u64, u64)> {
        Some((0, self.data().len() as u64))
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        None
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        Vec::new()
    }

    /// The functions, variables, aliases, and ifuncs defined. (Names of
    /// bitcode from before the string table, 2017's LLVM 5, are not in one
    /// piece in the file: those have none here.)
    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        let parts = layout(&self.bitcode);
        let all = objects(&self.bitcode, &parts).into_iter();
        all.filter_map(|o| {
            let m = self.bitcode.modules.get(o.module as usize)?;
            let is_declared = match m.value(o.value)? {
                ValueRef::Function(f) => m.functions.get(f)?.is_declaration,
                ValueRef::Global(g) => m.globals.get(g)?.initializer.is_none(),
                ValueRef::Alias(_) | ValueRef::Constant(_) => false,
            };
            let (name, kind, global) = object(m, o.value)?;
            let (Cow::Borrowed(name), false) = (name, is_declared || name.is_empty()) else {
                return None;
            };
            let part = parts.get(o.part as usize)?;
            Some(ImageSymbol {
                address: part.start,
                size: Some(part.end - part.start),
                size_recorded: true,
                name,
                kind,
                source: SymbolSource::SymbolTable,
                global,
                weak: false,
            })
        })
        .collect()
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        Vec::new()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        Vec::new()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        Vec::new()
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        Vec::new()
    }

    fn initializers(&self) -> Vec<InitializerList> {
        Vec::new()
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        &[]
    }
}
