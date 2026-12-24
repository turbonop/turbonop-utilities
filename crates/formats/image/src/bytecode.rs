//! Files of a virtual machine's bytecode: a Java class file, a JAR, and an
//! Android DEX file.
//!
//! None is loaded at an address: the runtime reads it as a file. So here an
//! address is an offset into the file, the whole of which is "in memory",
//! and the sections are the file's own parts, every byte in one: a DEX
//! file's as its map lists them, a class file's as its format orders them, a
//! JAR's entries, then its central directory.

use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_core::{Endian, Result};
use turbonop_dex::{Dex, MapItemType};
use turbonop_java::{ClassFile, Jar};

use crate::view::{CodeId, Export, InitializerList, Library, Mapping, Segment, UnwindTable};
use crate::{
    Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot, PointerSlot,
    Section, SectionFlags,
};

/// Which kind of file of bytecode one is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum BytecodeKind {
    /// An Android DEX file (or a container of several).
    Dex,
    /// A Java class file.
    Class,
    /// A JAR: a ZIP archive with a manifest or classes.
    Jar,
}

impl BytecodeKind {
    /// What `data` is, by its first bytes (and a ZIP archive's entries), if
    /// it is one of these.
    pub fn of(data: &[u8]) -> Option<Self> {
        if turbonop_dex::header::is_dex(data) {
            return Some(Self::Dex);
        }
        if turbonop_java::is_class(data) {
            return Some(Self::Class);
        }
        if !data.starts_with(b"PK\x03\x04") {
            return None;
        }
        let archive = Jar::parse(data).ok()?;
        let is_jar = archive.archive().entries().iter().any(|e| {
            let name = e.name();
            name.eq_ignore_ascii_case(turbonop_java::jar::MANIFEST_NAME)
                || name.ends_with(".class")
        });
        // (An APK has a manifest too, if it is signed the old way: its code
        // is DEX files, which this doesn't read out of it.)
        let is_android = archive.archive().find("AndroidManifest.xml").is_some();
        (is_jar && !is_android).then_some(Self::Jar)
    }
}

/// A file of bytecode's view (see [`ImageView`]).
#[derive(Clone, Debug)]
pub struct BytecodeFile<'data> {
    kind: BytecodeKind,
    data: &'data [u8],
    sections: OnceLock<Vec<Section<'data>>>,
}

impl<'data> BytecodeFile<'data> {
    /// Reads `data`, a file of `kind`: checks that it reads.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn parse(data: &'data [u8], kind: BytecodeKind) -> Result<Self> {
        match kind {
            BytecodeKind::Dex => drop(Dex::parse_all(data)?),
            BytecodeKind::Class => drop(ClassFile::parse(data)?),
            BytecodeKind::Jar => drop(Jar::parse(data)?),
        }
        Ok(Self {
            kind,
            data,
            sections: OnceLock::new(),
        })
    }

    /// Which kind of file it is.
    pub fn bytecode(&self) -> BytecodeKind {
        self.kind
    }
}

const DATA: u32 = SectionFlags::READ | SectionFlags::DATA;
const CODE: u32 = SectionFlags::READ | SectionFlags::EXECUTE | SectionFlags::CODE;

/// Each part's start, name, and flags.
type Starts = Vec<(u64, &'static [u8], u32)>;

fn sections<'data>(data: &'data [u8], kind: BytecodeKind) -> Vec<Section<'data>> {
    let mut starts = match kind {
        BytecodeKind::Dex => dex(data),
        BytecodeKind::Class => class(data),
        BytecodeKind::Jar => jar(data),
    };
    let len = data.len() as u64;
    starts.retain(|s| s.0 < len);
    starts.sort_by_key(|s| s.0);
    // (Two parts at one place: only an empty or a damaged one's.)
    starts.dedup_by_key(|s| s.0);
    if starts.first().is_none_or(|s| s.0 > 0) {
        starts.insert(0, (0, b"unknown", DATA));
    }
    let ends: Vec<u64> = starts.iter().skip(1).map(|s| s.0).chain([len]).collect();
    starts
        .into_iter()
        .zip(ends)
        .enumerate()
        .map(|(index, ((start, name, flags), end))| Section {
            index,
            name,
            segment: b"",
            address: start,
            vm_size: end - start,
            file_offset: start,
            file_size: end - start,
            flags: SectionFlags(flags),
            raw_flags: flags,
        })
        .collect()
}

/// A DEX file's parts, as its map lists them (each of a container's).
fn dex(data: &[u8]) -> Starts {
    let mut out = Starts::new();
    for d in Dex::parse_all(data).unwrap_or_default() {
        out.push((d.offset() as u64, b"header_item", DATA));
        for i in d.map().unwrap_or_default() {
            let flags = if i.kind == MapItemType::CodeItem {
                CODE
            } else {
                DATA
            };
            out.push((u64::from(i.offset), dex_section(i.kind), flags));
        }
        let h = d.header();
        if h.link_size > 0 {
            out.push((u64::from(h.link_off), b"link_data", DATA));
        }
    }
    out
}

/// A part of a DEX file's name, as the format's document has it.
fn dex_section(kind: MapItemType) -> &'static [u8] {
    use MapItemType as I;
    match kind {
        I::HeaderItem => b"header_item",
        I::StringIdItem => b"string_id_item",
        I::TypeIdItem => b"type_id_item",
        I::ProtoIdItem => b"proto_id_item",
        I::FieldIdItem => b"field_id_item",
        I::MethodIdItem => b"method_id_item",
        I::ClassDefItem => b"class_def_item",
        I::CallSiteIdItem => b"call_site_id_item",
        I::MethodHandleItem => b"method_handle_item",
        I::MapList => b"map_list",
        I::TypeList => b"type_list",
        I::AnnotationSetRefList => b"annotation_set_ref_list",
        I::AnnotationSetItem => b"annotation_set_item",
        I::ClassDataItem => b"class_data_item",
        I::CodeItem => b"code_item",
        I::StringDataItem => b"string_data_item",
        I::DebugInfoItem => b"debug_info_item",
        I::AnnotationItem => b"annotation_item",
        I::EncodedArrayItem => b"encoded_array_item",
        I::AnnotationsDirectoryItem => b"annotations_directory_item",
        I::HiddenapiClassDataItem => b"hiddenapi_class_data_item",
        I::Unknown(_) => b"unknown",
    }
}

/// A class file's parts, in its format's order.
fn class(data: &[u8]) -> Starts {
    let Ok(file) = ClassFile::parse(data) else {
        return Starts::new();
    };
    let l = file.layout();
    [
        (&l.header, &b"header"[..], DATA),
        (&l.constant_pool, b"constant_pool", DATA),
        (&l.declaration, b"declaration", DATA),
        (&l.fields, b"fields", DATA),
        (&l.methods, b"methods", CODE),
        (&l.attributes, b"attributes", DATA),
    ]
    .into_iter()
    .filter(|(r, ..)| r.start < r.end)
    .map(|(r, name, flags)| (r.start, name, flags))
    .collect()
}

/// A JAR's: its entries, and its central directory (with what ends it).
fn jar(data: &[u8]) -> Starts {
    let Ok(jar) = Jar::parse(data) else {
        return Starts::new();
    };
    let directory = jar.archive().central_directory();
    let mut out: Starts = alloc::vec![(0, b"entries", CODE)];
    out.retain(|_| directory.start > 0);
    out.push((directory.start, b"central directory", DATA));
    out
}

impl<'data> ImageView<'data> for BytecodeFile<'data> {
    fn data(&self) -> &'data [u8] {
        self.data
    }

    fn format(&self) -> Format {
        match self.kind {
            BytecodeKind::Dex => Format::Dex,
            BytecodeKind::Class => Format::Class,
            BytecodeKind::Jar => Format::Jar,
        }
    }

    fn kind(&self) -> FileType {
        FileType::Linked
    }

    fn arch(&self) -> Arch {
        match self.kind {
            BytecodeKind::Dex => Arch::Dalvik,
            BytecodeKind::Class | BytecodeKind::Jar => Arch::Jvm,
        }
    }

    fn hybrid(&self) -> Option<Hybrid> {
        None
    }

    fn endian(&self) -> Endian {
        match self.kind {
            BytecodeKind::Class => Endian::Big,
            BytecodeKind::Dex | BytecodeKind::Jar => Endian::Little,
        }
    }

    fn symbol_prefix(&self) -> &'static str {
        ""
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections
            .get_or_init(|| sections(self.data, self.kind))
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
        self.data.get(start..end)
    }

    fn address_to_offset(&self, address: u64) -> Option<u64> {
        (address < self.data.len() as u64).then_some(address)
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
        Some((0, self.data.len() as u64))
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        None
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        Vec::new()
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        // (Its classes' members: `turbonop_debuginfo::bytecode_backend`'s.)
        Vec::new()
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
