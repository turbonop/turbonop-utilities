//! Short import objects (`IMPORT_OBJECT_HEADER`), the members of import
//! libraries: each describes one function or variable a DLL exports,
//! from which the linker synthesizes the import thunk and descriptors.
//!
//! The header is 20 bytes: `Sig1` (0), `Sig2` (0xFFFF), `Version` (0),
//! `Machine`, `TimeDateStamp`, `SizeOfData` (the names' size),
//! `OrdinalOrHint`, then 16 bits holding the [`ImportType`] (2 bits), the
//! [`ImportNameType`] (3 bits), and 11 reserved bits. The names follow,
//! each NUL-terminated: the symbol, the DLL, and (for
//! [`ImportNameType::ExportAs`], and in `lib.exe`'s ARM64EC imports by
//! ordinal) the name to import.
//!
//! What `lib /DEF` (MSVC 14.52) and `llvm-lib /DEF` (LLVM 24) put in them:
//!
//! - `TimeDateStamp`: `lib.exe`, the time it ran; with `/Brepro`, a value
//!   that differs per object (some hash; not reproduced here).
//!   `llvm-lib`: 0.
//! - `OrdinalOrHint`: for an import by ordinal, the ordinal. `lib.exe`
//!   imports by ordinal every export given one (`@n`), and gives each
//!   other its position among the named exports (all but `NONAME` ones,
//!   `PRIVATE` ones included) sorted by the names they're exported as
//!   (see `turbonop-moduledef`'s `imports`). `llvm-lib` imports by name
//!   an export given an ordinal without `NONAME`, with the ordinal as its
//!   hint, and gives the others hint 0.
//! - The name type: by name, except on x86, where the symbol is the name
//!   with `_` in front (unless it starts with `?` or `@`), imported without
//!   that prefix; and for ARM64EC code, the mangled symbol (`#f`,
//!   `?f@@$$h...`) with the plain name to import after the DLL's.

use alloc::vec::Vec;

use turbonop_coff::raw::ImportHeader;
use turbonop_coff::{ANONYMOUS_SIG1, ANONYMOUS_SIG2, ANONYMOUS_SIGNATURE, Machine};
use turbonop_core::{Error, ErrorKind, Result, U16Le, U32Le, as_bytes, from_bytes};

/// The size of the header.
pub const HEADER_SIZE: usize = size_of::<ImportHeader>();

/// The bits of the header's last field ([`ImportHeader::type_bits`]) that
/// hold the [`ImportType`].
const TYPE_MASK: u16 = 0b11;
/// Where the [`ImportNameType`] starts in the header's last field.
const NAME_TYPE_SHIFT: u16 = 2;
/// The [`ImportNameType`]'s bits, once shifted down.
const NAME_TYPE_MASK: u16 = 0b111;
/// Where the reserved bits start in the header's last field.
const RESERVED_SHIFT: u16 = 5;

/// What an import is (`IMPORT_OBJECT_TYPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImportType {
    /// A function (`IMPORT_OBJECT_CODE`): the import gives a thunk too.
    Code,
    /// A variable (`IMPORT_OBJECT_DATA`).
    Data,
    /// A constant (`IMPORT_OBJECT_CONST`).
    Const,
    /// Another value, kept to be written back.
    Unknown(u8),
}

impl ImportType {
    /// Its 2-bit value.
    pub fn bits(self) -> u16 {
        match self {
            ImportType::Code => 0,
            ImportType::Data => 1,
            ImportType::Const => 2,
            ImportType::Unknown(k) => u16::from(k) & TYPE_MASK,
        }
    }
}

/// How the import's name is found (`IMPORT_OBJECT_NAME_TYPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ImportNameType {
    /// By ordinal (`ordinal_or_hint` is the ordinal).
    Ordinal,
    /// The symbol's name as is.
    Name,
    /// The symbol's name without a leading `?`, `@`, or `_`.
    NoPrefix,
    /// As `NoPrefix`, and cut at the first `@`.
    Undecorate,
    /// The name given after the DLL's name.
    ExportAs,
    /// Another value, kept to be written back.
    Unknown(u8),
}

impl ImportNameType {
    /// Its 3-bit value.
    pub fn bits(self) -> u16 {
        match self {
            ImportNameType::Ordinal => 0,
            ImportNameType::Name => 1,
            ImportNameType::NoPrefix => 2,
            ImportNameType::Undecorate => 3,
            ImportNameType::ExportAs => 4,
            ImportNameType::Unknown(k) => u16::from(k) & NAME_TYPE_MASK,
        }
    }
}

/// A short import object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportObject<'data> {
    /// The header's `Version` (0).
    pub version: u16,
    /// The machine the DLL is for.
    pub machine: Machine,
    /// `TimeDateStamp`.
    pub time_date_stamp: u32,
    /// The size of the data after the header (the names).
    pub size_of_data: u32,
    /// The ordinal to import by ([`ImportNameType::Ordinal`]), or else
    /// where the loader looks for the name first.
    pub ordinal_or_hint: u16,
    /// What is imported.
    pub kind: ImportType,
    /// How the name to import is found.
    pub name_type: ImportNameType,
    /// The 11 bits after the name type (0 in every import seen).
    pub reserved: u16,
    /// The public symbol the import defines (`__imp_` is added for the
    /// import address table entry).
    pub symbol: &'data [u8],
    /// The DLL's name.
    pub dll: &'data [u8],
    /// A third name, after the DLL's: for [`ImportNameType::ExportAs`],
    /// the name to import.
    pub export_name: Option<&'data [u8]>,
}

/// Why an import object can't be written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportWriteError {
    /// A name holds a NUL.
    NulInName,
    /// The names are too long for `SizeOfData`.
    TooLarge,
}

impl core::fmt::Display for ImportWriteError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            ImportWriteError::NulInName => "a name holds a NUL",
            ImportWriteError::TooLarge => "the names are too long",
        })
    }
}

impl core::error::Error for ImportWriteError {}

impl<'data> ImportObject<'data> {
    /// Whether `data` starts with an import object's signature (an
    /// anonymous object header of version 0).
    pub fn is_import_object(data: &[u8]) -> bool {
        data.starts_with(&ANONYMOUS_SIGNATURE)
            && data.get(ANONYMOUS_SIGNATURE.len()..ANONYMOUS_SIGNATURE.len() + 2) == Some(&[0, 0])
    }

    /// Reads an import object: its header and its names. A damaged object
    /// whose names run past its data keeps what it has.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let header: &ImportHeader = from_bytes(data)
            .filter(|_| Self::is_import_object(data))
            .ok_or(Error::new(ErrorKind::BadMagic, 0, "import object header"))?;
        let size_of_data = header.size_of_data.get();
        let bits = header.type_bits.get();
        let kind = match (bits & TYPE_MASK) as u8 {
            0 => ImportType::Code,
            1 => ImportType::Data,
            2 => ImportType::Const,
            k => ImportType::Unknown(k),
        };
        let name_type = match ((bits >> NAME_TYPE_SHIFT) & NAME_TYPE_MASK) as u8 {
            0 => ImportNameType::Ordinal,
            1 => ImportNameType::Name,
            2 => ImportNameType::NoPrefix,
            3 => ImportNameType::Undecorate,
            4 => ImportNameType::ExportAs,
            k => ImportNameType::Unknown(k),
        };
        let end = HEADER_SIZE
            .saturating_add(usize::try_from(size_of_data).unwrap_or(usize::MAX))
            .min(data.len());
        // Each name ends with a NUL (or, damaged, with the data).
        let mut rest = &data[HEADER_SIZE..end];
        let mut next = || {
            if rest.is_empty() {
                return None;
            }
            let at = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            let name = &rest[..at];
            rest = rest.get(at + 1..).unwrap_or(&[]);
            Some(name)
        };
        let symbol = next().unwrap_or(&[]);
        let dll = next().ok_or(Error::new(
            ErrorKind::Truncated,
            HEADER_SIZE as u64,
            "import object names",
        ))?;
        let export_name = next();
        Ok(Self {
            version: header.version.get(),
            machine: Machine(header.machine.get()),
            time_date_stamp: header.time_date_stamp.get(),
            size_of_data,
            ordinal_or_hint: header.ordinal_or_hint.get(),
            kind,
            name_type,
            reserved: bits >> RESERVED_SHIFT,
            symbol,
            dll,
            export_name,
        })
    }

    /// A new import (version 0, time stamp 0, no reserved bits) of
    /// `symbol` from `dll`.
    pub fn new(
        machine: Machine,
        kind: ImportType,
        name_type: ImportNameType,
        ordinal_or_hint: u16,
        symbol: &'data [u8],
        dll: &'data [u8],
        export_name: Option<&'data [u8]>,
    ) -> Self {
        let mut import = Self {
            version: 0,
            machine,
            time_date_stamp: 0,
            size_of_data: 0,
            ordinal_or_hint,
            kind,
            name_type,
            reserved: 0,
            symbol,
            dll,
            export_name,
        };
        import.size_of_data = u32::try_from(import.names_len()).unwrap_or(u32::MAX);
        import
    }

    /// The names' size, each with its NUL.
    pub fn names_len(&self) -> usize {
        self.symbol.len() + self.dll.len() + 2 + self.export_name.map_or(0, |n| n.len() + 1)
    }

    /// The object's bytes, as [`write_into`](Self::write_into) writes them.
    pub fn to_vec(&self) -> core::result::Result<Vec<u8>, ImportWriteError> {
        let mut out = Vec::with_capacity(HEADER_SIZE + self.names_len());
        self.write_into(&mut out)?;
        Ok(out)
    }

    /// Appends the object to `out`: the header (every field as it is here,
    /// but `SizeOfData`, which is the names' size), then the names.
    pub fn write_into(&self, out: &mut Vec<u8>) -> core::result::Result<(), ImportWriteError> {
        let names = [Some(self.symbol), Some(self.dll), self.export_name];
        if names.iter().flatten().any(|name| name.contains(&0)) {
            return Err(ImportWriteError::NulInName);
        }
        let size = u32::try_from(self.names_len()).map_err(|_| ImportWriteError::TooLarge)?;
        let header = ImportHeader {
            sig1: U16Le::new(ANONYMOUS_SIG1),
            sig2: U16Le::new(ANONYMOUS_SIG2),
            version: U16Le::new(self.version),
            machine: U16Le::new(self.machine.0),
            time_date_stamp: U32Le::new(self.time_date_stamp),
            size_of_data: U32Le::new(size),
            ordinal_or_hint: U16Le::new(self.ordinal_or_hint),
            type_bits: U16Le::new(
                self.kind.bits()
                    | (self.name_type.bits() << NAME_TYPE_SHIFT)
                    | (self.reserved << RESERVED_SHIFT),
            ),
        };
        out.extend_from_slice(as_bytes(&header));
        for name in names.into_iter().flatten() {
            out.extend_from_slice(name);
            out.push(0);
        }
        Ok(())
    }

    /// The name the DLL exports, as the loader looks it up; `None` for
    /// imports by ordinal.
    pub fn import_name(&self) -> Option<&'data [u8]> {
        let strip = |name: &'data [u8]| match name.first() {
            Some(b'?' | b'@' | b'_') => &name[1..],
            _ => name,
        };
        Some(match self.name_type {
            ImportNameType::Ordinal => return None,
            ImportNameType::Name | ImportNameType::Unknown(_) => self.symbol,
            ImportNameType::NoPrefix => strip(self.symbol),
            ImportNameType::Undecorate => {
                let name = strip(self.symbol);
                name.split(|&b| b == b'@').next().unwrap_or(name)
            }
            ImportNameType::ExportAs => self.export_name.unwrap_or(self.symbol),
        })
    }

    /// The object's size: the header and its names.
    pub fn size(&self) -> u64 {
        HEADER_SIZE as u64 + u64::from(self.size_of_data)
    }
}
