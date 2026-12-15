//! The last image: read while a patch is planned, then patched.

use super::counts::rich_header;
use super::{Declined, Failed, Write};
use crate::address::Rva;
use crate::identity::NameHash;
use crate::ilk::Ilk;
use crate::image_headers::{ImageHeaders, NEW_HEADER_OFFSET_FIELD, u16_at, u32_at, u64_at};
use crate::incremental::{SectionState, State};
use std::io::{Read, Seek, SeekFrom, Write as _};
use std::mem::{offset_of, size_of};
use std::path::Path;
use turbonop_hash::Set;
use turbonop_pe_image::exports::ExportDirectory;
use turbonop_pe_image::imports::{DelayLoadDescriptor, ImportDescriptor};
use turbonop_pe_image::raw::DebugDirectory;
use turbonop_pe_image::{debug_type, directory, dll_characteristics};

/// The last image, to be read: nothing is written to it until
/// [`LastImage::begin`] says that it isn't the last link's any more.
pub(super) struct LastImage(std::fs::File);

/// The image, being patched. An error from here on leaves it neither link's.
pub(super) struct ImageWriter(LastImage);

/// What a patch needs of the last image's headers.
pub(super) struct ImageHead {
    /// Its entry point's RVA.
    pub entry: Rva,
    /// Its export directory's RVA and size (0s if it has none), and whether
    /// it has control flow guard's tables: lists of functions' addresses,
    /// not through stubs.
    pub exports: (Rva, u32),
    pub guarded: bool,
    /// Each section header's offset in the file, and its section's RVA.
    pub section_headers: Vec<(usize, Rva)>,
    /// The exception directory's size's offset in the file, and its size.
    pub exceptions: (usize, u32),
    /// The base relocation directory's, likewise.
    pub base_relocations: (usize, u32),
}

impl LastImage {
    /// Opens it, to be written too: one that can't be, declines.
    pub fn open(path: &Path) -> Result<LastImage, Declined> {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path);
        Ok(LastImage(
            file.map_err(|e| format!("{}: {e}", path.display()))?,
        ))
    }

    /// Reads `size` bytes at `at`.
    pub fn read(&mut self, at: u64, size: usize) -> std::io::Result<Vec<u8>> {
        let bytes = self.read_up_to(at, size)?;
        if bytes.len() < size {
            return Err(std::io::ErrorKind::UnexpectedEof.into());
        }
        Ok(bytes)
    }

    /// Reads `size` bytes at `at`, or those there are.
    fn read_up_to(&mut self, at: u64, size: usize) -> std::io::Result<Vec<u8>> {
        // (What the image says may be more than there is.)
        const LARGEST_GUESS: usize = 1 << 26;
        let mut bytes = Vec::with_capacity(size.min(LARGEST_GUESS));
        self.0.seek(SeekFrom::Start(at))?;
        (&mut self.0).take(size as u64).read_to_end(&mut bytes)?;
        Ok(bytes)
    }

    /// Its start, with all its headers, and where they are.
    pub fn headers(&mut self) -> std::io::Result<(Vec<u8>, ImageHeaders)> {
        let unread = || std::io::Error::other("the last image's headers aren't readable");
        let mut head = self.read_up_to(0, crate::config::PAGE as usize)?;
        let mut headers = ImageHeaders::of(&head).ok_or_else(unread)?;
        if headers.end() > head.len() {
            head = self.read(0, headers.end())?;
            headers = ImageHeaders::of(&head).ok_or_else(unread)?;
        }
        Ok((head, headers))
    }

    /// What a patch needs of its headers.
    pub fn head(&mut self) -> Result<ImageHead, Declined> {
        let (head, headers) = self.headers()?;
        let read = || {
            let number = |at: usize| u32_at(&head, at);
            let address = |at: usize| number(at).map(Rva::new);
            let size_of = |index: usize| number(headers.directory_size(index));
            let flags = u16_at(&head, headers.dll_characteristics())?;
            Some(ImageHead {
                entry: address(headers.entry_point())?,
                exports: match size_of(directory::EXPORT)? {
                    0 => (Rva::ZERO, 0),
                    size => (address(headers.directory(directory::EXPORT))?, size),
                },
                guarded: flags & dll_characteristics::GUARD_CF != 0,
                exceptions: (
                    headers.directory_size(directory::EXCEPTION),
                    size_of(directory::EXCEPTION)?,
                ),
                base_relocations: (
                    headers.directory_size(directory::BASERELOC),
                    size_of(directory::BASERELOC)?,
                ),
                section_headers: (0..headers.sections)
                    .map(|i| Some((headers.section(i), headers.section_rva(&head, i)?)))
                    .collect::<Option<_>>()?,
            })
        };
        Ok(read().ok_or("the last image's headers aren't read")?)
    }

    /// Makes `ilk` no state of it, and lets it be written.
    pub fn begin(self, ilk: &Ilk) -> Result<ImageWriter, Failed> {
        ilk.begin()?;
        Ok(ImageWriter(self))
    }
}

impl ImageWriter {
    fn write(&mut self, at: u64, bytes: &[u8]) -> std::io::Result<()> {
        let file = &mut self.0.0;
        file.seek(SeekFrom::Start(at))?;
        file.write_all(bytes)
    }

    /// Writes what was planned.
    pub fn write_all(&mut self, writes: &[Write]) -> Result<(), Failed> {
        for (at, bytes) in writes {
            self.write(*at as u64, bytes)?;
        }
        Ok(())
    }

    /// Sets its time stamps to `stamp` (the file header's, and each debug
    /// directory entry's if `entries_too`), and its CodeView record's PDB's
    /// GUID and age.
    pub fn identify(
        &mut self,
        stamp: u32,
        entries_too: bool,
        guid: &[u8; 16],
        age: u32,
    ) -> Result<(), Failed> {
        let (head, headers) = self.0.headers()?;
        self.write(headers.time_stamp() as u64, &stamp.to_le_bytes())?;
        let number = |at: usize| u32_at(&head, at).unwrap_or(0);
        let rva = Rva::new(number(headers.directory(directory::DEBUG)));
        let size = number(headers.directory_size(directory::DEBUG));
        let Some(at) = headers.file_offset(&head, rva) else {
            return Ok(());
        };
        let mut entries = debug_entries_of(&self.0.read(at, size as usize)?).to_vec();
        if entries_too {
            for entry in &mut entries {
                entry.time_date_stamp = stamp.into();
            }
            let bytes: Vec<u8> = entries
                .iter()
                .flat_map(turbonop_core::as_bytes)
                .copied()
                .collect();
            self.write(at, &bytes)?;
        }
        let mut entries = entries.iter();
        if let Some(codeview) = entries.rfind(|e| e.kind.get() == debug_type::CODEVIEW) {
            // ("RSDS", the GUID, the age.)
            let identity = [&guid[..], &age.to_le_bytes()].concat();
            let record = u64::from(codeview.pointer_to_raw_data.get());
            self.write(record + 4, &identity)?;
        }
        Ok(())
    }

    /// Moves the PE header, the optional header and the section headers to
    /// follow the Rich header and `padding` empty entries (as a full link
    /// places them, the padding following the key), the bytes they leave
    /// zero, and `e_lfanew` to them. Nothing in the image refers to where
    /// they are but `e_lfanew`; the headers' size is the same.
    pub fn move_pe_header(&mut self, padding: u32) -> Result<(), Failed> {
        let (mut head, headers) = self.0.headers()?;
        let pe = headers.pe;
        let rich_at = rich_header(&head, pe).ok_or("no Rich header")?;
        let len = headers.end() - pe;
        let now = rich_at + 8 + 8 * padding as usize;
        // (There is room: the plan saw to it.)
        if now + len > head.len() {
            head.resize(now + len, 0);
        }
        let block = head[pe..pe + len].to_vec();
        let start = pe.min(now);
        let end = (pe + len).max(now + len);
        head[start..end].fill(0);
        head[now..now + len].copy_from_slice(&block);
        self.write(
            NEW_HEADER_OFFSET_FIELD as u64,
            &crate::n32(now).to_le_bytes(),
        )?;
        Ok(self.write(start as u64, &head[start..end])?)
    }
}

/// The addresses the last image (`image`'s, its state `last`) exports (a
/// forwarder's too: the place of its name).
pub(super) fn exported_addresses(
    image: &mut LastImage,
    last: &State,
    head: &ImageHead,
) -> Result<Set<Rva>, Declined> {
    const UNREAD: &str = "the last image's exports aren't read";
    let mut read = |rva: Rva, size: usize| -> Result<Vec<u8>, Declined> {
        let at = super::patcher::file_offset(&last.sections, rva).ok_or(UNREAD)?;
        Ok(image.read(at as u64, size)?)
    };
    let directory = read(head.exports.0, size_of::<ExportDirectory>())?;
    let directory: &ExportDirectory = turbonop_core::from_bytes(&directory).ok_or(UNREAD)?;
    let count = directory.number_of_functions.get() as usize;
    if count > 0xFFFF {
        return Err(UNREAD.into());
    }
    let addresses = read(Rva::new(directory.address_of_functions.get()), 4 * count)?;
    let addresses = addresses.as_chunks::<4>().0.iter();
    Ok(addresses.map(|&a| Rva::from_le_bytes(a)).collect())
}

/// The debug directory `bytes`' entries.
pub(super) fn debug_entries_of(bytes: &[u8]) -> &[DebugDirectory] {
    turbonop_core::slice_from_bytes(bytes, bytes.len() / size_of::<DebugDirectory>())
        .unwrap_or_default()
}

/// The last image's bytes, to find its imports in (mapped: only the pages
/// its import tables and names are on are read).
struct Imports<'a> {
    bytes: turbonop_mmap::Mmap,
    sections: &'a [SectionState],
    headers: ImageHeaders,
}

const IMPORTS_UNREAD: &str = "the last image's imports aren't read";

impl<'a> Imports<'a> {
    fn open(image: &Path, last: &'a State) -> Result<Imports<'a>, Declined> {
        // (Read only, beside the handle that the patch will write with.)
        let bytes = turbonop_mmap::Mmap::open_updatable(image);
        let bytes = bytes.map_err(|e| format!("{}: {e}", image.display()))?;
        let headers = ImageHeaders::of(&bytes).ok_or(IMPORTS_UNREAD)?;
        Ok(Imports {
            bytes,
            sections: &last.sections,
            headers,
        })
    }

    fn section_of(&self, rva: Rva) -> Option<&SectionState> {
        let has = |s: &&SectionState| rva >= s.rva && rva - s.rva < s.raw_size.max(1);
        self.sections.iter().find(has)
    }

    /// Where in the file `rva` is.
    fn at(&self, rva: Rva) -> Option<usize> {
        let s = self.section_of(rva)?;
        usize::try_from(rva - s.rva + s.file_offset).ok()
    }

    fn string(&self, rva: Rva) -> Option<&[u8]> {
        let rest = self.bytes.get(self.at(rva)?..)?;
        Some(&rest[..rest.iter().position(|&c| c == 0)?])
    }

    /// A string's end, its terminator and the even padding after it.
    fn string_end(&self, rva: Rva) -> Option<Rva> {
        let len = crate::n32(self.string(rva)?.len());
        Some(Rva::new(rva.checked_add(len)?.checked_add(2)?.raw() & !1))
    }

    /// The entries of the lookup table at `rva`, up to its terminator: each
    /// one's hint/name entry's RVA, or none for an import by ordinal.
    fn entries(&self, rva: Rva) -> Option<Vec<Option<Rva>>> {
        let mut entries = Vec::new();
        let mut at = self.at(rva)?;
        loop {
            let (entry, by_ordinal) = if self.headers.is_64 {
                let entry = u64_at(&self.bytes, at)?;
                (entry, entry >> 63 != 0)
            } else {
                let entry = u32_at(&self.bytes, at)?;
                (u64::from(entry), entry >> 31 != 0)
            };
            if entry == 0 {
                return Some(entries);
            }
            entries.push(match by_ordinal {
                true => None,
                false => Some(Rva::new(u32::try_from(entry).ok()?)),
            });
            at += if self.headers.is_64 { 8 } else { 4 };
        }
    }

    /// The descriptors in the directory `index`, each `size` bytes, up to
    /// its terminator: the values at the offsets `lookup` and `name`, and the
    /// descriptor's own place in the file.
    fn descriptors(
        &self,
        index: usize,
        size: usize,
        lookup: usize,
        name: usize,
    ) -> Option<Vec<(Rva, Rva, usize)>> {
        let mut descriptors = Vec::new();
        let address = |at: usize| u32_at(&self.bytes, at).map(Rva::new);
        let rva = address(self.headers.directory(index))?;
        if rva == Rva::ZERO {
            return Some(descriptors);
        }
        let mut at = self.at(rva)?;
        loop {
            let found = (address(at + lookup)?, address(at + name)?);
            if found == (Rva::ZERO, Rva::ZERO) {
                return Some(descriptors);
            }
            descriptors.push((found.0, found.1, at));
            at += size;
        }
    }

    /// The import directory's (see [`Self::descriptors`]).
    fn regular(&self) -> Option<Vec<(Rva, Rva, usize)>> {
        self.descriptors(
            directory::IMPORT,
            size_of::<ImportDescriptor>(),
            offset_of!(ImportDescriptor, import_name_table),
            offset_of!(ImportDescriptor, name),
        )
    }

    /// The delay-load directory's.
    fn delayed(&self) -> Option<Vec<(Rva, Rva, usize)>> {
        self.descriptors(
            directory::DELAY_IMPORT,
            size_of::<DelayLoadDescriptor>(),
            offset_of!(DelayLoadDescriptor, import_name_table),
            offset_of!(DelayLoadDescriptor, dll_name),
        )
    }

    /// The ids of the names in the lookup table at `rva`, sorted.
    fn names(&self, rva: Rva) -> Option<Vec<NameHash>> {
        let mut names = Vec::new();
        for entry in self.entries(rva)?.into_iter().flatten() {
            // (After the hint.)
            let name = self.string(entry.checked_add(2)?)?;
            names.push(NameHash::of(&[name]));
            names.push(NameHash::of(&[&[&b"__imp_"[..], name].concat()]));
        }
        names.sort_unstable();
        Some(names)
    }
}

/// The image's (`image`'s, `last` its state) imported DLLs (the import
/// directory's, then the delay-load one's), each its imports' names' ids
/// (`__imp_X` and `X`, of those imported by name), sorted.
pub(super) fn import_dlls(image: &Path, last: &State) -> Result<Vec<Vec<NameHash>>, Declined> {
    let imports = Imports::open(image, last)?;
    let read = || {
        let descriptors = [imports.regular()?, imports.delayed()?].concat();
        let mut dlls = descriptors.iter();
        dlls.try_fold(Vec::new(), |mut dlls, &(lookup, _, _)| {
            dlls.push(imports.names(lookup)?);
            Some(dlls)
        })
    };
    Ok(read().ok_or(IMPORTS_UNREAD)?)
}

/// One of the image's regular import descriptors' tables (see
/// [`import_room`]): its lookup and address tables' RVAs, its entries,
/// and the slots each table has before the next thing (its terminator
/// among them).
pub(super) struct ImportTables {
    /// The DLL's name, as the descriptor names it.
    pub name: Vec<u8>,
    pub lookup: Rva,
    pub addresses: Rva,
    pub entries: u32,
    pub slots: u32,
}

/// The image's room for imports a patch adds: each regular DLL's tables,
/// in the descriptors' order, and the free span after the hint/name
/// entries and DLL names (to the end of their section's file data), from
/// the image itself (the incremental layout leaves null slots after each
/// table and room after the names).
pub(super) fn import_room(
    image: &Path,
    last: &State,
) -> Result<(Vec<ImportTables>, (Rva, Rva)), Declined> {
    let imports = Imports::open(image, last)?;
    if !imports.headers.is_64 {
        return Err("imports added to a 32-bit image".into());
    }
    let read = || {
        let mut tables: Vec<ImportTables> = Vec::new();
        let (mut names_start, mut names_end) = (Rva::new(u32::MAX), Rva::ZERO);
        for (lookup, name, at) in imports.regular()? {
            let addresses = at + offset_of!(ImportDescriptor, import_address_table);
            let entries = imports.entries(lookup)?;
            names_start = names_start.min(name);
            names_end = names_end.max(imports.string_end(name)?);
            for &entry in entries.iter().flatten() {
                names_start = names_start.min(entry);
                names_end = names_end.max(imports.string_end(entry.checked_add(2)?)?);
            }
            tables.push(ImportTables {
                name: imports.string(name)?.to_vec(),
                lookup,
                addresses: Rva::new(u32_at(&imports.bytes, addresses)?),
                entries: crate::n32(entries.len()),
                slots: 0,
            });
        }
        // (Each table's slots: as far as the next table, or the names.)
        let starts = tables.iter().flat_map(|t| [t.lookup, t.addresses]);
        let mut starts: Vec<Rva> = starts.chain([names_start]).collect();
        starts.sort_unstable();
        for t in &mut tables {
            let next = |x: Rva| starts.iter().copied().find(|&s| s > x).unwrap_or(x);
            let slots = |x: Rva| (next(x) - x) / 8;
            t.slots = slots(t.lookup).min(slots(t.addresses));
        }
        let names = imports.section_of(names_start)?;
        Some((tables, (names_end, names.rva + names.raw_size)))
    };
    Ok(read().ok_or(IMPORTS_UNREAD)?)
}
