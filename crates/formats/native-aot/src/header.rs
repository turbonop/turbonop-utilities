//! The header .NET's runtime starts from: `__ReadyToRunHeader`, which says
//! where everything else it needs is.
//!
//! Its layout is ReadyToRun's (a signature, the format's version, flags),
//! then a table of sections, each with pointers to its start and end (or,
//! since .NET 11, its size and a pointer to its start).

use turbonop_core::{Error, ErrorKind, Result};
use turbonop_image::{AnyImage, Format, ImageView};

use crate::memory::Memory;

/// `RTR` and a zero.
const SIGNATURE: [u8; 4] = *b"RTR\0";
/// The bytes before the table of sections.
const FIXED: u64 = 16;
/// The kinds of a table entry: a section of the module's (the only one the
/// compiler writes).
const MODULE_SECTION: u8 = 1;
/// More sections than any version has.
const MOST_SECTIONS: u16 = 512;
/// How far into an image's constants the pointer to the header is looked
/// for: past the C runtime's initializers, before everything else.
const NEAR: usize = 1 << 20;

/// The version of .NET whose compiler made an image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Runtime {
    Net8,
    Net9,
    Net10,
    Net11,
}

impl Runtime {
    /// The one that wrote version `major` of the format, if it is one
    /// released.
    pub fn of_format(major: u16) -> Option<Self> {
        match major {
            9 => Some(Self::Net8),
            10 => Some(Self::Net9),
            16 => Some(Self::Net10),
            26 => Some(Self::Net11),
            _ => None,
        }
    }

    /// `.NET 9`.
    pub fn name(self) -> &'static str {
        match self {
            Self::Net8 => ".NET 8",
            Self::Net9 => ".NET 9",
            Self::Net10 => ".NET 10",
            Self::Net11 => ".NET 11",
        }
    }
}

/// The header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    pub address: u64,
    pub major_version: u16,
    pub minor_version: u16,
    pub flags: u32,
    /// In the table's order.
    pub sections: Vec<Section>,
    /// Its size, with the table.
    pub size: u64,
}

/// A section: what one part of the runtime needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Section {
    /// See [`section_name`].
    pub id: u32,
    pub address: u64,
    /// `None` if the header doesn't say where it ends.
    pub size: Option<u64>,
}

/// The sections' numbers.
pub mod section {
    pub const STRING_TABLE: u32 = 200;
    pub const GC_STATIC_REGION: u32 = 201;
    pub const THREAD_STATIC_REGION: u32 = 202;
    pub const TYPE_MANAGER_INDIRECTION: u32 = 204;
    pub const EAGER_CLASS_CONSTRUCTORS: u32 = 205;
    pub const FROZEN_OBJECT_REGION: u32 = 206;
    pub const DEHYDRATED_DATA: u32 = 207;
    pub const THREAD_STATIC_OFFSET_REGION: u32 = 208;
    pub const INTERFACE_DISPATCH_CELL_INFO_REGION: u32 = 209;
    pub const INTERFACE_DISPATCH_CELL_REGION: u32 = 210;
    pub const IMPORT_ADDRESS_TABLES: u32 = 212;
    pub const MODULE_INITIALIZER_LIST: u32 = 213;
    pub const GENERIC_VIRTUAL_DISPATCH_CELL_INFO_REGION: u32 = 214;
    pub const GENERIC_VIRTUAL_DISPATCH_CELL_REGION: u32 = 215;
    /// What reflection's tables' numbers start from.
    const REFLECTION: u32 = 300;
    pub const TYPE_MAP: u32 = REFLECTION + 1;
    pub const ARRAY_MAP: u32 = REFLECTION + 2;
    pub const POINTER_TYPE_MAP: u32 = REFLECTION + 3;
    pub const FUNCTION_POINTER_TYPE_MAP: u32 = REFLECTION + 4;
    pub const INVOKE_MAP: u32 = REFLECTION + 6;
    pub const VIRTUAL_INVOKE_MAP: u32 = REFLECTION + 7;
    pub const COMMON_FIXUPS_TABLE: u32 = REFLECTION + 8;
    pub const FIELD_ACCESS_MAP: u32 = REFLECTION + 9;
    pub const CLASS_CONSTRUCTOR_CONTEXT_MAP: u32 = REFLECTION + 10;
    pub const BY_REF_TYPE_MAP: u32 = REFLECTION + 11;
    pub const EMBEDDED_METADATA: u32 = REFLECTION + 13;
    pub const UNBOXING_AND_INSTANTIATING_STUB_MAP: u32 = REFLECTION + 15;
    pub const STRUCT_MARSHALLING_STUB_MAP: u32 = REFLECTION + 16;
    pub const DELEGATE_MARSHALLING_STUB_MAP: u32 = REFLECTION + 17;
    pub const GENERIC_VIRTUAL_METHOD_TABLE: u32 = REFLECTION + 18;
    pub const INTERFACE_GENERIC_VIRTUAL_METHOD_TABLE: u32 = REFLECTION + 19;
    pub const TYPE_TEMPLATE_MAP: u32 = REFLECTION + 21;
    pub const GENERIC_METHODS_TEMPLATE_MAP: u32 = REFLECTION + 22;
    pub const RESOURCE_INDEX: u32 = REFLECTION + 24;
    pub const RESOURCE_DATA: u32 = REFLECTION + 25;
    pub const STACK_TRACE_EMBEDDED_METADATA: u32 = REFLECTION + 26;
    pub const STACK_TRACE_METHOD_MAP: u32 = REFLECTION + 27;
    pub const STACK_TRACE_LINE_NUMBERS: u32 = REFLECTION + 28;
    pub const STACK_TRACE_DOCUMENTS: u32 = REFLECTION + 29;
    pub const NATIVE_LAYOUT_INFO: u32 = REFLECTION + 30;
    pub const NATIVE_REFERENCES: u32 = REFLECTION + 31;
    pub const GENERICS_HASHTABLE: u32 = REFLECTION + 32;
    pub const NATIVE_STATICS: u32 = REFLECTION + 33;
    pub const STATICS_INFO_HASHTABLE: u32 = REFLECTION + 34;
    pub const GENERIC_METHODS_HASHTABLE: u32 = REFLECTION + 35;
    pub const EXACT_METHOD_INSTANTIATIONS: u32 = REFLECTION + 36;
    pub const EXTERNAL_TYPE_MAP: u32 = REFLECTION + 40;
    pub const PROXY_TYPE_MAP: u32 = REFLECTION + 41;
}

/// A section's name, as .NET's sources have it.
pub fn section_name(id: u32) -> Option<&'static str> {
    use section as s;
    Some(match id {
        s::STRING_TABLE => "StringTable",
        s::GC_STATIC_REGION => "GCStaticRegion",
        s::THREAD_STATIC_REGION => "ThreadStaticRegion",
        s::TYPE_MANAGER_INDIRECTION => "TypeManagerIndirection",
        s::EAGER_CLASS_CONSTRUCTORS => "EagerCctor",
        s::FROZEN_OBJECT_REGION => "FrozenObjectRegion",
        s::DEHYDRATED_DATA => "DehydratedData",
        s::THREAD_STATIC_OFFSET_REGION => "ThreadStaticOffsetRegion",
        s::INTERFACE_DISPATCH_CELL_INFO_REGION => "InterfaceDispatchCellInfoRegion",
        s::INTERFACE_DISPATCH_CELL_REGION => "InterfaceDispatchCellRegion",
        s::IMPORT_ADDRESS_TABLES => "ImportAddressTables",
        s::MODULE_INITIALIZER_LIST => "ModuleInitializerList",
        s::GENERIC_VIRTUAL_DISPATCH_CELL_INFO_REGION => "GvmDispatchCellInfoRegion",
        s::GENERIC_VIRTUAL_DISPATCH_CELL_REGION => "GvmDispatchCellRegion",
        s::TYPE_MAP => "TypeMap",
        s::ARRAY_MAP => "ArrayMap",
        s::POINTER_TYPE_MAP => "PointerTypeMap",
        s::FUNCTION_POINTER_TYPE_MAP => "FunctionPointerTypeMap",
        s::INVOKE_MAP => "InvokeMap",
        s::VIRTUAL_INVOKE_MAP => "VirtualInvokeMap",
        s::COMMON_FIXUPS_TABLE => "CommonFixupsTable",
        s::FIELD_ACCESS_MAP => "FieldAccessMap",
        s::CLASS_CONSTRUCTOR_CONTEXT_MAP => "CCtorContextMap",
        s::BY_REF_TYPE_MAP => "ByRefTypeMap",
        s::EMBEDDED_METADATA => "EmbeddedMetadata",
        s::UNBOXING_AND_INSTANTIATING_STUB_MAP => "UnboxingAndInstantiatingStubMap",
        s::STRUCT_MARSHALLING_STUB_MAP => "StructMarshallingStubMap",
        s::DELEGATE_MARSHALLING_STUB_MAP => "DelegateMarshallingStubMap",
        s::GENERIC_VIRTUAL_METHOD_TABLE => "GenericVirtualMethodTable",
        s::INTERFACE_GENERIC_VIRTUAL_METHOD_TABLE => "InterfaceGenericVirtualMethodTable",
        s::TYPE_TEMPLATE_MAP => "TypeTemplateMap",
        s::GENERIC_METHODS_TEMPLATE_MAP => "GenericMethodsTemplateMap",
        s::RESOURCE_INDEX => "ResourceIndex",
        s::RESOURCE_DATA => "ResourceData",
        s::STACK_TRACE_EMBEDDED_METADATA => "StackTraceEmbeddedMetadata",
        s::STACK_TRACE_METHOD_MAP => "StackTraceMethodRvaToTokenMapping",
        s::STACK_TRACE_LINE_NUMBERS => "StackTraceLineNumbers",
        s::STACK_TRACE_DOCUMENTS => "StackTraceDocuments",
        s::NATIVE_LAYOUT_INFO => "NativeLayoutInfo",
        s::NATIVE_REFERENCES => "NativeReferences",
        s::GENERICS_HASHTABLE => "GenericsHashtable",
        s::NATIVE_STATICS => "NativeStatics",
        s::STATICS_INFO_HASHTABLE => "StaticsInfoHashtable",
        s::GENERIC_METHODS_HASHTABLE => "GenericMethodsHashtable",
        s::EXACT_METHOD_INSTANTIATIONS => "ExactMethodInstantiationsHashtable",
        s::EXTERNAL_TYPE_MAP => "ExternalTypeMap",
        s::PROXY_TYPE_MAP => "ProxyTypeMap",
        _ => return None,
    })
}

impl Header {
    /// The header at `address`.
    pub(crate) fn read(memory: &Memory<'_>, address: u64) -> Result<Self> {
        let fixed: [u8; FIXED as usize] = memory.array(address)?;
        if fixed[..4] != SIGNATURE {
            return Err(Error::new(
                ErrorKind::BadMagic,
                address,
                "not a ReadyToRun header",
            ));
        }
        let half = |at: usize| u16::from_le_bytes([fixed[at], fixed[at + 1]]);
        let word = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|i| fixed[at + i]));
        let (major_version, count) = (half(4), half(12));
        let (entry_size, entry_type) = (fixed[14], fixed[15]);
        let pointer = u64::from(memory.pointer_size());
        // Two words, then one pointer, or two.
        let has_ends = match u64::from(entry_size).checked_sub(8) {
            Some(n) if n == 2 * pointer => true,
            Some(n) if n == pointer => false,
            _ => {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    address + 14,
                    "size of a ReadyToRun header's entry",
                ));
            }
        };
        if entry_type != MODULE_SECTION || count > MOST_SECTIONS {
            return Err(Error::new(
                ErrorKind::Malformed,
                address + 12,
                "ReadyToRun header's table",
            ));
        }
        let mut sections = Vec::with_capacity(usize::from(count));
        for i in 0..u64::from(count) {
            let at = address + FIXED + i * u64::from(entry_size);
            let id = u32::from_le_bytes(memory.array(at)?);
            let word = u32::from_le_bytes(memory.array(at + 4)?);
            // (A null start: nothing of the section is there.)
            let Some(start) = memory.pointer(at + 8)? else {
                continue;
            };
            // (A section is somewhere the image has, if only at its end.)
            if memory.section(start.saturating_sub(1)).is_none() && memory.section(start).is_none()
            {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    at,
                    "ReadyToRun section outside the image",
                ));
            }
            let size = if has_ends {
                // (The flag that there is an end.)
                let end = if word & 1 != 0 {
                    memory.pointer(at + 8 + pointer)?
                } else {
                    None
                };
                end.and_then(|end| end.checked_sub(start))
            } else {
                Some(u64::from(word))
            };
            sections.push(Section {
                id,
                address: start,
                size,
            });
        }
        Ok(Self {
            address,
            major_version,
            minor_version: half(6),
            flags: word(8),
            sections,
            size: FIXED + u64::from(count) * u64::from(entry_size),
        })
    }

    /// The header of `image`, whose memory `memory` is, if it has one.
    pub(crate) fn find(image: &AnyImage<'_>, memory: &mut Memory<'_>) -> Option<Self> {
        if image.format() != Format::Pe {
            // The linker keeps the pointers to the modules' headers in a
            // section of their own.
            let section = image.section_by_name(b"__modules")?;
            let (start, size) = (section.address, section.vm_size);
            memory.read_slots(image);
            return Self::pointed_to(memory, start, size);
        }
        // They are the image's among its constants, after the C runtime's
        // lists of initializers; elsewhere if its linker put them so. What
        // debuggers find it by is exported, unless the program was built not
        // to be debugged.
        let near = memory
            .sections()
            .iter()
            .filter(|s| !s.executable)
            .find_map(|s| Self::pointed_to_from(memory, &s.bytes[..s.bytes.len().min(NEAR)]));
        if near.is_some() || !is_exporting_debug_header(image) {
            return near;
        }
        memory.sections().iter().find_map(|s| {
            let places = memchr::memmem::find_iter(s.bytes, &SIGNATURE);
            places
                .filter_map(|i| s.address.checked_add(i as u64))
                .find_map(|at| Self::convincing(memory, at))
        })
    }

    /// The header that one of the pointers in `size` bytes at `start` points
    /// to.
    fn pointed_to(memory: &Memory<'_>, start: u64, size: u64) -> Option<Self> {
        let pointer = u64::from(memory.pointer_size());
        (0..size / pointer).find_map(|i| {
            let target = memory.pointer(start.checked_add(i * pointer)?).ok()??;
            Self::convincing(memory, target)
        })
    }

    /// The header that one of the pointers in `bytes`, which hold their
    /// addresses themselves, points to.
    fn pointed_to_from(memory: &Memory<'_>, bytes: &[u8]) -> Option<Self> {
        let width = usize::from(memory.pointer_size());
        bytes.chunks_exact(width).find_map(|word| {
            let target = memory.address_of(word)?;
            // (The compiler aligns it as a pointer.)
            if !target.is_multiple_of(width as u64) || memory.section(target)?.executable {
                return None;
            }
            Self::convincing(memory, target)
        })
    }

    /// The header at `address`, if one is there.
    fn convincing(memory: &Memory<'_>, address: u64) -> Option<Self> {
        let signature: [u8; 4] = memory.array(address).ok()?;
        if signature != SIGNATURE {
            return None;
        }
        Self::read(memory, address)
            .ok()
            .filter(Self::is_convincing)
    }

    /// Whether its sections are Native AOT's: ReadyToRun's assemblies' have
    /// numbers below them.
    fn is_convincing(&self) -> bool {
        !self.sections.is_empty()
            && self
                .sections
                .iter()
                .all(|s| (section::STRING_TABLE..400).contains(&s.id))
    }

    /// Section `id`.
    pub fn section(&self, id: u32) -> Option<Section> {
        self.sections.iter().find(|s| s.id == id).copied()
    }

    /// The version of .NET that wrote it, if it is one released.
    pub fn runtime(&self) -> Option<Runtime> {
        Runtime::of_format(self.major_version)
    }
}

/// Whether `image` exports what debuggers find .NET's runtime in it by.
fn is_exporting_debug_header(image: &AnyImage<'_>) -> bool {
    image
        .exports()
        .iter()
        .any(|e| e.name.as_deref() == Some(b"DotNetRuntimeDebugHeader"))
}
