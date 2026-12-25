//! A file of LLVM bitcode: IR, which a compiler (`clang -c -emit-llvm`,
//! `-flto`) wrote in place of an object, and a linker compiles.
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
use std::sync::OnceLock;

use turbonop_core::{Endian, Result};
use turbonop_llvm_bitcode::tables::FUNCTION_BLOCK_ID;
use turbonop_llvm_module::layout::{RegionKind, layout, objects, regions};
use turbonop_llvm_module::{Bitcode, Module, ValueRef};

use crate::view::{CodeId, Export, InitializerList, Library, Mapping, Segment, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section, SectionFlags, SymbolKind, SymbolSource,
};

/// A bitcode file's view (see [`ImageView`]).
#[derive(Clone, Debug)]
pub struct BitcodeFile<'data> {
    bitcode: Arc<Bitcode<'data>>,
    sections: OnceLock<Vec<Section<'data>>>,
}

impl<'data> BitcodeFile<'data> {
    /// Reads `data`, a bitcode file: every module of it.
    ///
    /// # Errors
    ///
    /// If it is damaged past reading.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        Ok(Self {
            bitcode: Arc::new(Bitcode::parse(data)?),
            sections: OnceLock::new(),
        })
    }

    /// Its modules.
    pub fn bitcode(&self) -> &Arc<Bitcode<'data>> {
        &self.bitcode
    }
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
