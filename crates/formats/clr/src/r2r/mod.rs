//! ReadyToRun images (native code compiled ahead of time beside the IL,
//! as crossgen2 writes them): the `READYTORUN_HEADER` the CLI header's
//! ManagedNativeHeader points to (or, of a composite image, the
//! `RTR_HEADER` export), its flags, and its sections; and what is in them:
//!
//! - [`ReadyToRun`]: the methods with native code, instantiations of
//!   generic ones too, the runtime functions each is of, and the cells it
//!   imports, with what the runtime fills them with;
//! - [`signature`]: the types, methods, fields, and fixups those are of;
//!   [`names`]: their names;
//! - [`debug`]: which IL each piece of a method's native code is of.
//!
//! The format is dotnet/runtime's
//! docs/design/coreclr/botr/readytorun-format.md.

pub mod debug;
pub mod exceptions;
mod image;
pub mod inlining;
pub mod names;
pub mod native;
pub mod signature;
pub mod variables;

pub use image::{
    Cell, Component, ImportSection, NativeKind, NativeMethod, ReadyToRun, RuntimeFunction,
};

use turbonop_core::{ErrorKind, Result};

use crate::reader::Cursor;

/// The header's signature, `RTR\0`.
pub const READYTORUN_SIGNATURE: u32 = 0x0052_5452;

/// Header flags (`READYTORUN_FLAG_*`).
pub mod flags {
    /// Compiled from a platform-neutral (AnyCPU) assembly.
    pub const PLATFORM_NEUTRAL_SOURCE: u32 = 0x0000_0001;
    /// The compiler has checked its types: the runtime needn't.
    pub const SKIP_TYPE_VALIDATION: u32 = 0x0000_0002;
    /// Only some methods are compiled.
    pub const PARTIAL: u32 = 0x0000_0004;
    /// P/Invoke stubs are compiled into the image.
    pub const NONSHARED_PINVOKE_STUBS: u32 = 0x0000_0008;
    /// The IL is embedded (a component of a composite image).
    pub const EMBEDDED_MSIL: u32 = 0x0000_0010;
    /// A component of a composite image.
    pub const COMPONENT: u32 = 0x0000_0020;
    /// Its version bubble spans modules.
    pub const MULTIMODULE_VERSION_BUBBLE: u32 = 0x0000_0040;
    /// It holds code for methods it doesn't define.
    pub const UNRELATED_R2R_CODE: u32 = 0x0000_0080;
    /// The composite image that has its code is in the platform's own
    /// format, not PE.
    pub const PLATFORM_NATIVE_IMAGE: u32 = 0x0000_0100;
}

/// The flags' names.
pub const FLAG_NAMES: &[(u32, &str)] = &[
    (flags::PLATFORM_NEUTRAL_SOURCE, "platform-neutral source"),
    (flags::SKIP_TYPE_VALIDATION, "types not validated"),
    (flags::PARTIAL, "partial"),
    (flags::NONSHARED_PINVOKE_STUBS, "non-shared P/Invoke stubs"),
    (flags::EMBEDDED_MSIL, "embedded IL"),
    (flags::COMPONENT, "component"),
    (
        flags::MULTIMODULE_VERSION_BUBBLE,
        "multi-module version bubble",
    ),
    (flags::UNRELATED_R2R_CODE, "unrelated code"),
    (flags::PLATFORM_NATIVE_IMAGE, "platform native image"),
];

/// The types of the sections read here (`ReadyToRunSectionType`).
#[allow(missing_docs)]
pub mod section {
    pub const COMPILER_IDENTIFIER: u32 = 100;
    pub const IMPORT_SECTIONS: u32 = 101;
    pub const RUNTIME_FUNCTIONS: u32 = 102;
    pub const METHOD_ENTRY_POINTS: u32 = 103;
    pub const EXCEPTION_INFO: u32 = 104;
    pub const DEBUG_INFO: u32 = 105;
    pub const INSTANCE_ENTRY_POINTS: u32 = 109;
    pub const MANIFEST_METADATA: u32 = 112;
    pub const INLINING_INFO2: u32 = 114;
    pub const COMPONENT_ASSEMBLIES: u32 = 115;
    pub const OWNER_COMPOSITE_EXECUTABLE: u32 = 116;
    pub const MANIFEST_ASSEMBLY_MVIDS: u32 = 118;
    pub const CROSS_MODULE_INLINE_INFO: u32 = 119;
    pub const HOT_COLD_MAP: u32 = 120;
}

/// A section type's name (`ReadyToRunSectionType`).
pub fn section_name(ty: u32) -> Option<&'static str> {
    Some(match ty {
        100 => "CompilerIdentifier",
        101 => "ImportSections",
        102 => "RuntimeFunctions",
        103 => "MethodDefEntryPoints",
        104 => "ExceptionInfo",
        105 => "DebugInfo",
        106 => "DelayLoadMethodCallThunks",
        107 => "AvailableTypes (obsolete)",
        108 => "AvailableTypes",
        109 => "InstanceMethodEntryPoints",
        110 => "InliningInfo",
        111 => "ProfileDataInfo",
        112 => "ManifestMetadata",
        113 => "AttributePresence",
        114 => "InliningInfo2",
        115 => "ComponentAssemblies",
        116 => "OwnerCompositeExecutable",
        117 => "PgoInstrumentationData",
        118 => "ManifestAssemblyMvids",
        119 => "CrossModuleInlineInfo",
        120 => "HotColdMap",
        121 => "MethodIsGenericMap",
        122 => "EnclosingTypeMap",
        123 => "TypeGenericInfoMap",
        124 => "ExternalTypeMaps",
        125 => "ProxyTypeMaps",
        126 => "TypeMapAssemblyTargets",
        128 => "AuxiliaryModuleMetadata",
        _ => return None,
    })
}

/// A section: its type, and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadyToRunSection {
    /// Its type (100 and up).
    pub ty: u32,
    /// Its RVA.
    pub rva: u32,
    /// Its size.
    pub size: u32,
}

/// The header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadyToRunHeader {
    /// Major version (5 and up: .NET Core 3 and later).
    pub major_version: u16,
    /// Minor version.
    pub minor_version: u16,
    /// Flags ([`flags`]).
    pub flags: u32,
    /// The sections.
    pub sections: Vec<ReadyToRunSection>,
}

impl ReadyToRunHeader {
    /// Parses a header (its signature first).
    pub fn parse(data: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(data);
        if c.u32("ReadyToRun signature")? != READYTORUN_SIGNATURE {
            return Err(c.error(ErrorKind::BadMagic, "ReadyToRun signature"));
        }
        let major_version = c.u16("ReadyToRun header")?;
        let minor_version = c.u16("ReadyToRun header")?;
        Self::sections(&mut c, major_version, minor_version)
    }

    /// Parses the header of one of a composite image's assemblies: its
    /// flags and its sections (their versions are the image's).
    pub fn parse_component(data: &[u8]) -> Result<Self> {
        Self::sections(&mut Cursor::new(data), 0, 0)
    }

    fn sections(c: &mut Cursor<'_>, major_version: u16, minor_version: u16) -> Result<Self> {
        let flags = c.u32("ReadyToRun header")?;
        let n = c.u32("ReadyToRun section count")? as usize;
        let n = c.check_count(n, 12, "ReadyToRun section count")?;
        let mut sections = Vec::with_capacity(n);
        for _ in 0..n {
            sections.push(ReadyToRunSection {
                ty: c.u32("ReadyToRun section")?,
                rva: c.u32("ReadyToRun section")?,
                size: c.u32("ReadyToRun section")?,
            });
        }
        Ok(Self {
            major_version,
            minor_version,
            flags,
            sections,
        })
    }

    /// The section of type `ty`.
    pub fn section(&self, ty: u32) -> Option<&ReadyToRunSection> {
        self.sections.iter().find(|s| s.ty == ty)
    }

    /// The names of its flags that are set.
    pub fn flag_names(&self) -> Vec<&'static str> {
        FLAG_NAMES
            .iter()
            .filter(|(bit, _)| self.flags & bit != 0)
            .map(|&(_, n)| n)
            .collect()
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use super::*;

    #[test]
    fn header() {
        let mut d = READYTORUN_SIGNATURE.to_le_bytes().to_vec();
        d.extend_from_slice(&9u16.to_le_bytes());
        d.extend_from_slice(&2u16.to_le_bytes());
        d.extend_from_slice(&(flags::PLATFORM_NEUTRAL_SOURCE | flags::PARTIAL).to_le_bytes());
        d.extend_from_slice(&1u32.to_le_bytes());
        for v in [100u32, 0x2000, 0x10] {
            d.extend_from_slice(&v.to_le_bytes());
        }
        let h = ReadyToRunHeader::parse(&d).unwrap();
        assert_eq!((h.major_version, h.minor_version), (9, 2));
        assert_eq!(h.flag_names(), ["platform-neutral source", "partial"]);
        assert_eq!(h.section(100).unwrap().rva, 0x2000);
        assert_eq!(section_name(100), Some("CompilerIdentifier"));
        for n in 0..d.len() {
            assert!(ReadyToRunHeader::parse(&d[..n]).is_err());
        }
        d[12] = 0xFF;
        assert!(ReadyToRunHeader::parse(&d).is_err());
        assert!(ReadyToRunHeader::parse(b"RTR").is_err());
    }
}
