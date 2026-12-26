//! .NET assemblies: ECMA-335 CLI metadata, in a PE image or a portable
//! PDB.
//!
//! - [`CliImage`]: a PE image's CLI header (data directory 14,
//!   `COM_DESCRIPTOR`), its metadata, method bodies, managed resources,
//!   strong-name signature, v-table fixups, and ReadyToRun header.
//! - [`r2r`]: a ReadyToRun image's native code: its methods and the
//!   instantiations of generic ones, their functions, what each needs the
//!   runtime to resolve, the IL each piece of it is of, where its variables
//!   are, and which methods were inlined into which.
//! - [`Metadata`]: the metadata root and its streams: the tables (`#~`, or
//!   `#-` with its `Ptr` tables), `#Strings`, `#US`, `#GUID`, `#Blob`, and a
//!   portable PDB's `#Pdb`. Every table of II.22 and of the portable PDB
//!   has a typed row ([`tables`]), and the lookups between them (a type's
//!   fields, methods, events, properties, nested types, generic
//!   parameters; a token's custom attributes, constant, marshalling) are
//!   methods.
//! - [`signature`]: method, field, property, local, type and method spec
//!   signatures; [`names`]: types, signatures, and members as IL spells
//!   them.
//! - [`body`]: method bodies (tiny and fat headers, exception clauses);
//!   their code is MSIL, which turbonop-msil decodes, and the names of the
//!   tokens its instructions take are [`Metadata::token_text`]'s.
//! - [`attributes`]: custom attribute values, permission sets,
//!   marshalling descriptors; [`resources`]: `.resources` files; [`pdb`]:
//!   document names and sequence points.
//!
//! Everything is read on demand from the borrowed bytes, and every read is
//! checked: damaged data gives errors, never a panic.
//!
//! # Evidence
//!
//! Covers ECMA-335 metadata in assemblies, netmodules, and portable PDBs,
//! and the image-level parts above. Leaves out: decoding MSIL (turbonop-msil's),
//! ReadyToRun's garbage collection information and profile
//! data; and Windows PDBs (turbonop-pdb's).
//!
//! Its oracles, and how they're checked:
//!
//! - System.Reflection.Metadata, through tools/clr/ClrDump.cs:
//!   turbonop-dump's `tests/it/dotnet.rs` (`hexcavator dump dotnet`) writes
//!   testdata/clr's fixtures as ClrDump does (every
//!   row, body and its IL, signature, attribute, resource, portable PDB
//!   record) and compares them line for line with its committed output
//!   (CI: `sample_dll_matches_the_oracle`, `sample_pdb_matches_the_oracle`,
//!   `netmodule_matches_the_oracle`, `hello_exe_matches_the_oracle`); and
//!   the machine's framework assemblies against ClrDump run live, where
//!   `dotnet` runs (`framework_assemblies_match_the_oracle`, a sample; and
//!   by hand, `every_framework_assembly_matches_the_oracle`, ignored).
//!   (private: 4,420 managed files of the .NET SDK, the shared framework,
//!   and .NET Framework 4, dumped the same before and after the MSIL split;
//!   see #141.)
//! - What the oracle checks only as bytes (resources, marshalling
//!   descriptors, permission sets) and the image-level readers:
//!   `tests/image.rs` (CI), against what the fixtures' sources say.
//! - What portable PDBs say besides lines: `tests/it/debugging.rs` (CI).
//!   Imports, against System.Reflection.Metadata's; constants, state
//!   machines, and custom debug information, which it leaves as bytes,
//!   against tools/clr/Debugging.cs, which the C# compiler wrote them of.
//! - ReadyToRun: the runtime itself. tools/clr/NativeEntries.cs runs some of
//!   the framework and prints each entry point the runtime took from an
//!   image; at each, [`r2r`] names the same type and method, with as many
//!   parameters (by hand, tools/clr/compare_entries.py: 4,845 of 4,845 on x64,
//!   and 4,706 of 4,706 on x86, of .NET 8.0.34, 10.0.15, and 11.0.0, whose
//!   images are of versions 9.1, 16.0, and 26.1). `tests/native.rs` (CI):
//!   the fixture tools/clr/readytorun.py lays out by the documented format;
//!   and, where there's a .NET runtime, that its images' tables agree with
//!   each other (every function is one method's; every signature, fixup list,
//!   and bound reads, and is within what it is of).
//! - ReadyToRun's exception clauses: `exception_clauses` (CI), against what
//!   tools/clr/Handlers.cs has. (By hand: System.Private.CoreLib of .NET 8,
//!   10, and 11, and .NET 11's System.Net.Http: each clause's handler, and
//!   filter, begins where the function table says that a function of the
//!   method does; and each type caught is one that a clause of the IL
//!   catches.)
//! - Where ReadyToRun's methods have their variables: turbonop-debuginfo's
//!   `tests/it/clr.rs` (CI): of each machine, the fixtures' arguments are
//!   where its calling convention has them. (By hand: in
//!   System.Private.CoreLib of .NET 8, 10, and 11, for x64 Windows, all
//!   204,132 arguments that are in a register as their method starts, of
//!   methods the compiler passes nothing else, are in the one that the
//!   convention gives them, and the 10,188 on the stack where a call leaves
//!   them.)
//! - What ReadyToRun's methods have inlined in them: `tests/it/inlining.rs`
//!   (CI): each method said to be inlined into another, in
//!   testdata/clr/crossgen's images, is one that the other's IL calls, or
//!   that of a method inlined into it does. (By hand: of the 211,000 pairs in
//!   .NET 6's, 8's, and 11's System.Private.CoreLib and three more of the
//!   framework's, all but 560: calls in code that the compiler wrote itself,
//!   and through methods that the list leaves out. In 1,027 images of .NET 6
//!   to 11, each method with something inlined into it has native code.)
//! - ReadyToRun, of each machine and system, and a composite image: .NET's
//!   ahead-of-time compiler, crossgen2. `tests/it/crossgen.rs` (CI): where
//!   each method's native code is in testdata/clr/crossgen's images, its
//!   size, and its name, against the maps the compiler wrote of them.
//! - Mixed images (C++/CLI's): their linker. `tests/it/image.rs` (CI): the
//!   slots native code calls testdata/clr/Mixed.exe's methods through are
//!   where the linker's map has their symbols; and turbonop-program-model's
//!   `clr/tests.rs` (CI): each of its 96 IL bodies is where the PDB has a
//!   contribution of IL, as long, and there is no other.
//! - Applications in one file: the .NET SDK's own bundler
//!   (Microsoft.NET.HostModel), of versions 1, 2, and 6 of the format.
//!   `tests/it/bundle.rs` (CI): each file is where the list it wrote of
//!   testdata/clr/bundle's says, of the kind it says, and as long, and has
//!   the bytes that were put in.
//! - The machine's framework assemblies read with no errors:
//!   `tests/framework.rs` (where there's a .NET runtime).
//! - Each reader's parts: the unit tests in `src/`.
//! - Damage: `tests/hostile.rs` (CI: the fixtures changed, cut short, and
//!   stretched), and the `clr` fuzz target (every table, heap, signature,
//!   body and its IL, attribute, resource, and PDB record), its fixed
//!   findings replayed by apps/fuzz's `regressions` test (CI).

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

pub mod attributes;
pub mod body;
pub mod bundle;
pub mod header;
pub mod heaps;
pub mod identity;
pub mod metadata;
pub mod names;
pub mod pdb;
pub mod r2r;
pub mod reader;
pub mod resources;
pub mod signature;
pub mod state_machine;
pub mod tables;
#[cfg(test)]
mod testutil;

use turbonop_core::{Error, ErrorKind, Result, Rva};
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::directory;

pub use body::MethodBody;
pub use header::{Cor20Header, Directory};
pub use heaps::{BlobIndex, Guid, GuidIndex, StringIndex};
pub use metadata::{Metadata, Stream, Version};
pub use r2r::ReadyToRunHeader;
pub use tables::{CodedIndex, CodedIndexKind, Row, TableId, Tables, Token};

use tables::{ManifestResourceRow, MethodDefRow};

/// A managed PE image: its CLI header and metadata.
#[derive(Debug)]
pub struct CliImage<'d> {
    pe: ImageFile<'d>,
    header: Cor20Header,
    metadata: Metadata<'d>,
}

/// What the entry point is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EntryPoint {
    /// None.
    None,
    /// A method (or, in a multi-module assembly, a File) token.
    Token(Token),
    /// A native entry point's RVA.
    Native(u32),
}

/// An embedded manifest resource.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmbeddedResource<'d> {
    /// Its ManifestResource row.
    pub rid: u32,
    /// Its offset in the resources directory (its length's).
    pub offset: u32,
    /// Where its data is in the file.
    pub file_offset: u64,
    /// Its data (after the length).
    pub data: &'d [u8],
}

/// The strong-name signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StrongNameSignature<'d> {
    /// Its directory.
    pub directory: Directory,
    /// Where it is in the file.
    pub file_offset: u64,
    /// Its bytes.
    pub data: &'d [u8],
}

impl StrongNameSignature<'_> {
    /// Whether it's all zeros: space reserved (delay or public signing)
    /// but no signature.
    pub fn is_zero(&self) -> bool {
        self.data.iter().all(|&b| b == 0)
    }
}

impl<'d> CliImage<'d> {
    /// The CLI image `pe` is, or `None` if it has no CLI header (data
    /// directory 14 is empty).
    pub fn parse(pe: &ImageFile<'d>) -> Result<Option<Self>> {
        let Some(dir) = pe.data_directory(directory::COM_DESCRIPTOR) else {
            return Ok(None);
        };
        let (rva, size) = (dir.virtual_address.get(), dir.size.get());
        if rva == 0 || size == 0 {
            return Ok(None);
        }
        let bytes = pe.bytes_at_rva(Rva(rva), size.max(header::COR20_HEADER_SIZE))?;
        let base = pe.rva_to_offset(Rva(rva)).unwrap_or(0);
        let header = Cor20Header::parse(bytes, base)?;
        let md = pe
            .bytes_at_rva(Rva(header.metadata.rva), header.metadata.size)
            .map_err(|e| Error::new(e.kind, e.offset, "CLI metadata"))?;
        let md_base = pe.rva_to_offset(Rva(header.metadata.rva)).unwrap_or(0);
        let metadata =
            Metadata::parse(md).map_err(|e| Error::new(e.kind, e.offset + md_base, e.what))?;
        Ok(Some(Self {
            pe: *pe,
            header,
            metadata,
        }))
    }

    /// Parses `data` as a PE image, and it as a CLI image.
    pub fn parse_bytes(data: &'d [u8]) -> Result<Option<Self>> {
        Self::parse(&ImageFile::parse(data)?)
    }

    /// The PE image.
    pub fn pe(&self) -> &ImageFile<'d> {
        &self.pe
    }

    /// The CLI header.
    pub fn header(&self) -> &Cor20Header {
        &self.header
    }

    /// The metadata.
    pub fn metadata(&self) -> &Metadata<'d> {
        &self.metadata
    }

    /// The entry point.
    pub fn entry_point(&self) -> EntryPoint {
        match self.header.entry_point {
            0 => EntryPoint::None,
            e if self.header.flags & header::flags::NATIVE_ENTRYPOINT != 0 => EntryPoint::Native(e),
            e => EntryPoint::Token(Token(e)),
        }
    }

    /// The file's bytes from `rva` to the end of its section's raw data,
    /// and the file offset of `rva`.
    pub fn bytes_from_rva(&self, rva: u32) -> Result<(&'d [u8], u64)> {
        let bad = || Error::new(ErrorKind::Malformed, u64::from(rva), "RVA not in file");
        let offset = self.pe.rva_to_offset(Rva(rva)).ok_or_else(bad)?;
        let data = self.pe.data();
        let end = self
            .pe
            .sections()
            .iter()
            .find(|s| {
                let start = s.virtual_address.get();
                let raw = s.size_of_raw_data.get();
                rva >= start && rva - start < raw
            })
            .map_or(
                u64::from(self.pe.optional_header().size_of_headers()),
                |s| u64::from(s.pointer_to_raw_data.get()) + u64::from(s.size_of_raw_data.get()),
            )
            .min(data.len() as u64);
        let bytes = data
            .get(
                usize::try_from(offset).map_err(|_| bad())?
                    ..usize::try_from(end).map_err(|_| bad())?,
            )
            .ok_or_else(bad)?;
        Ok((bytes, offset))
    }

    /// The method body at `rva`.
    pub fn method_body_at(&self, rva: u32) -> Result<MethodBody<'d>> {
        let (bytes, offset) = self.bytes_from_rva(rva)?;
        body::parse_method_body(bytes, offset)
    }

    /// Method `rid`'s body, if it has one (an RVA) of IL: a mixed image's
    /// native methods (C++/CLI's; ECMA-335 II.23.1.11's code type) have none.
    pub fn method_body(&self, rid: u32) -> Result<Option<MethodBody<'d>>> {
        let m: MethodDefRow = self.metadata.row(rid).ok_or(Error::new(
            ErrorKind::Malformed,
            u64::from(rid),
            "MethodDef",
        ))?;
        /// `MethodImplAttributes.CodeTypeMask`, and its `Native`.
        const CODE_TYPE: u16 = 3;
        const NATIVE: u16 = 1;
        if m.rva == 0 || m.impl_flags & CODE_TYPE == NATIVE {
            return Ok(None);
        }
        self.method_body_at(m.rva).map(Some)
    }

    /// Every method's body (those with an RVA), by rid, parsed on every
    /// core.
    pub fn method_bodies(&self) -> Vec<(u32, Result<MethodBody<'d>>)>
    where
        Self: Sync,
    {
        let n = self.metadata.tables().rows(TableId::MethodDef) as usize;
        turbonop_par::map_range(n, 512, |i| {
            let rid = u32::try_from(i + 1).unwrap_or(u32::MAX);
            self.method_body(rid).transpose().map(|b| (rid, b))
        })
        .into_iter()
        .flatten()
        .collect()
    }

    /// The managed resource at `offset` in the resources directory: a
    /// 4-byte length, then the data.
    pub fn resource_at(&self, offset: u32) -> Result<(&'d [u8], u64)> {
        let dir = self.header.resources;
        let bad = |what| Error::new(ErrorKind::Malformed, u64::from(offset), what);
        if offset.checked_add(4).is_none_or(|end| end > dir.size) {
            return Err(bad("resource offset past the resources"));
        }
        let all = self.pe.bytes_at_rva(Rva(dir.rva), dir.size)?;
        let at = offset as usize;
        let len = u32::from_le_bytes([all[at], all[at + 1], all[at + 2], all[at + 3]]) as usize;
        let data = all
            .get(at + 4..)
            .and_then(|r| r.get(..len))
            .ok_or_else(|| bad("resource past the resources"))?;
        let base = self.pe.rva_to_offset(Rva(dir.rva)).unwrap_or(0);
        Ok((data, base + at as u64 + 4))
    }

    /// The resources embedded in this file (ManifestResource rows with no
    /// Implementation), each with its data or why it can't be read.
    pub fn embedded_resources(&self) -> Vec<Result<EmbeddedResource<'d>>> {
        self.metadata
            .tables()
            .iter::<ManifestResourceRow>()
            .filter(|(_, r)| r.implementation.is_null())
            .map(|(rid, r)| {
                let (data, file_offset) = self.resource_at(r.offset)?;
                Ok(EmbeddedResource {
                    rid,
                    offset: r.offset,
                    file_offset,
                    data,
                })
            })
            .collect()
    }

    /// The strong-name signature, if the header has one.
    pub fn strong_name_signature(&self) -> Option<Result<StrongNameSignature<'d>>> {
        let dir = self.header.strong_name_signature;
        if dir.is_empty() {
            return None;
        }
        Some(
            self.pe
                .bytes_at_rva(Rva(dir.rva), dir.size)
                .map(|data| StrongNameSignature {
                    directory: dir,
                    file_offset: self.pe.rva_to_offset(Rva(dir.rva)).unwrap_or(0),
                    data,
                }),
        )
    }

    /// The ReadyToRun header, if ManagedNativeHeader points to one.
    pub fn ready_to_run(&self) -> Result<Option<ReadyToRunHeader>> {
        let dir = self.header.managed_native_header;
        if dir.is_empty() {
            return Ok(None);
        }
        let bytes = self.pe.bytes_at_rva(Rva(dir.rva), dir.size)?;
        if bytes.get(..4) != Some(&r2r::READYTORUN_SIGNATURE.to_le_bytes()) {
            return Ok(None);
        }
        let (all, _) = self.bytes_from_rva(dir.rva)?;
        ReadyToRunHeader::parse(all).map(Some)
    }

    /// The ReadyToRun image's tables, read, if it is one.
    pub fn native_image(&self) -> Result<Option<r2r::ReadyToRun<'d>>> {
        let dir = self.header.managed_native_header;
        if dir.is_empty() {
            return Ok(None);
        }
        r2r::ReadyToRun::read(&self.pe, Some(&self.metadata), Some(dir.rva))
    }

    /// A ReadyToRun image's compiler identifier (its CompilerIdentifier
    /// section's string).
    pub fn compiler_identifier(&self) -> Option<String> {
        let r2r = self.ready_to_run().ok()??;
        let s = r2r.section(100)?;
        let b = self.pe.bytes_at_rva(Rva(s.rva), s.size).ok()?;
        let b = &b[..b.iter().position(|&c| c == 0).unwrap_or(b.len())];
        Some(String::from_utf8_lossy(b).into_owned())
    }

    /// Whether it has native code beside its IL, as C++/CLI's images do: it
    /// says that it isn't IL alone, and that isn't for native code compiled
    /// from the IL (ReadyToRun).
    pub fn is_mixed(&self) -> bool {
        self.header.flags & header::flags::ILONLY == 0
            && !matches!(self.ready_to_run(), Ok(Some(_)))
    }

    /// The words that the v-table fixups are of, through which native code
    /// calls IL: the RVA of each, and the method whose address the loader
    /// writes there.
    pub fn vtable_slots(&self) -> Vec<(u32, Token)> {
        let mut out = Vec::new();
        // (No more than the image has words, whatever overlapping fixups say.)
        let most = self.pe.data().len() / 4;
        for f in self.vtable_fixups().unwrap_or_default() {
            let width = if f.flags & header::vtable::BIT64 != 0 {
                8
            } else {
                4
            };
            for i in 0..u32::from(f.count) {
                if out.len() >= most {
                    return out;
                }
                let Some(at) = f.rva.checked_add(i * width) else {
                    break;
                };
                let Ok(&[a, b, c, d]) = self.pe.bytes_at_rva(Rva(at), 4) else {
                    break;
                };
                out.push((at, Token(u32::from_le_bytes([a, b, c, d]))));
            }
        }
        out
    }

    /// The v-table fixups.
    pub fn vtable_fixups(&self) -> Result<Vec<header::VTableFixup>> {
        let dir = self.header.vtable_fixups;
        if dir.is_empty() {
            return Ok(Vec::new());
        }
        let bytes = self.pe.bytes_at_rva(Rva(dir.rva), dir.size)?;
        header::parse_vtable_fixups(bytes, self.pe.rva_to_offset(Rva(dir.rva)).unwrap_or(0))
    }
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    #[test]
    fn types_are_send_and_sync() {
        fn check<T: Send + Sync>() {}
        check::<crate::CliImage<'_>>();
        check::<crate::Metadata<'_>>();
    }
}
