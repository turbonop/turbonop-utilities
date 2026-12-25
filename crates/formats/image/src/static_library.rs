//! A static library (`.lib`, `.a`, `.rlib`): its objects, laid out one after
//! another.
//!
//! An object has no address space, and is given one (see
//! [`Section::address`]); so is a library, with each object's after the
//! last's, from a multiple of [`ALIGNMENT`], the first at that: what is at `a` in an object is
//! at [`Member::base`]` + a` in its library. Sections, symbols, and the rest
//! are each object's, at those addresses, in the library's order.
//!
//! A library's objects are normally all of one format and instruction set.
//! Of one whose aren't, those like the first are read, and the others are
//! [`StaticLibrary::unread`], with what isn't an object that is read here
//! (an import object, a compiler's intermediate language, LLVM bitcode, a
//! text).

use alloc::borrow::Cow;
use alloc::string::String;
use alloc::vec::Vec;
use std::sync::OnceLock;

use turbonop_archive::Archive;
use turbonop_core::{Endian, Error, ErrorKind, Result};
use turbonop_object_placed::Placement;

use crate::view::{CodeId, Export, InitializerList, Library, Mapping, Segment, UnwindTable};
use crate::{
    AnyImage, Arch, DebugId, FileType, Format, Hybrid, ImageSymbol, ImageView, ImportSlot,
    PointerSlot, STATIC_LIBRARY, Section,
};

/// What each object's addresses start at a multiple of.
pub const ALIGNMENT: u64 = 0x1000;

/// An object of a library.
#[derive(Clone, Debug)]
pub struct Member<'data> {
    /// Its name, as the library has it.
    pub name: Cow<'data, [u8]>,
    /// Where its contents start in the library.
    pub offset: u64,
    /// What is added to an address in it for the one in the library.
    pub base: u64,
    /// It.
    pub image: AnyImage<'data>,
}

impl<'data> Member<'data> {
    /// `address`, one of the object's, in the library: 0 stays 0, if that is
    /// where sections of its format that aren't laid out are.
    pub fn in_library(&self, address: u64) -> u64 {
        if address == 0 && self.image.format() != Format::MachO {
            0
        } else {
            self.base.saturating_add(address)
        }
    }

    /// Its contents.
    pub fn image_data(&self) -> &'data [u8] {
        self.image.data()
    }

    /// Its name, as text.
    pub fn name(&self) -> Cow<'_, str> {
        String::from_utf8_lossy(&self.name)
    }
}

/// A member of a library that isn't read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unread<'data> {
    /// Its name.
    pub name: Cow<'data, [u8]>,
    /// Its contents.
    pub data: &'data [u8],
    /// The format and instruction set it is of, if it is an object that is
    /// read by itself: another than the library's.
    pub other: Option<(Format, Arch)>,
}

/// A static library's view (see [`ImageView`], and the module's
/// documentation).
#[derive(Clone, Debug)]
pub struct StaticLibrary<'data> {
    data: &'data [u8],
    members: Vec<Member<'data>>,
    unread: Vec<Unread<'data>>,
    sections: OnceLock<Vec<Section<'data>>>,
    unwind: OnceLock<Vec<UnwindTable<'data>>>,
    placement: OnceLock<Option<Placement<'data>>>,
}

impl<'data> StaticLibrary<'data> {
    /// Reads the library `data`.
    ///
    /// # Errors
    ///
    /// If it has no object that is read ([`STATIC_LIBRARY`]): an import
    /// library, or a thin one, whose objects are files of their own.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let archive = Archive::parse(data)?;
        let mut members: Vec<Member<'data>> = Vec::new();
        let mut unread = Vec::new();
        // (Not from 0, which would be nowhere.)
        let mut next: u64 = ALIGNMENT;
        for file in archive.files() {
            // (An archive in an archive isn't read as objects of this one,
            // nor a universal file, which may be of archives.)
            let nested = Archive::is_archive(file.data) || turbonop_macho::is_fat(file.data);
            let image = if nested {
                None
            } else {
                AnyImage::parse(file.data).ok()
            };
            // (Nor is LLVM bitcode, whose sizes and addresses are its IR's.)
            let image = image.filter(|image| {
                image.kind() == FileType::Object && image.format() != Format::Bitcode
            });
            let kind = image.as_ref().map(|i| (i.format(), i.arch()));
            let image = image.filter(|_| {
                let first = members.first().map(|m| (m.image.format(), m.image.arch()));
                first.is_none() || first == kind
            });
            let extent = image
                .as_ref()
                .and_then(ImageView::extent)
                .map_or(0, |e| e.1);
            let after = next
                .checked_add(extent)
                .and_then(|end| end.checked_next_multiple_of(ALIGNMENT));
            let (Some(image), Some(after)) = (image, after) else {
                unread.push(Unread {
                    name: file.name,
                    data: file.data,
                    other: kind,
                });
                continue;
            };
            members.push(Member {
                name: file.name,
                offset: file.data_offset,
                base: next,
                image,
            });
            // (Each has addresses of its own, though it have no contents.)
            next = after.max(next.saturating_add(ALIGNMENT));
        }
        if members.is_empty() {
            return Err(Error::new(ErrorKind::Unsupported, 0, STATIC_LIBRARY));
        }
        Ok(Self {
            data,
            members,
            unread,
            sections: OnceLock::new(),
            unwind: OnceLock::new(),
            placement: OnceLock::new(),
        })
    }

    /// Its objects, in its order (at least one), by address.
    pub fn members(&self) -> &[Member<'data>] {
        &self.members
    }

    /// Its objects' relocations, applied where their sections are laid out,
    /// as if all were linked together (see [`crate::AnyImage::placement`]).
    pub fn placement(&self) -> Option<&Placement<'data>> {
        self.placement
            .get_or_init(|| crate::placed::place_library(self))
            .as_ref()
    }

    /// Says its relocations are applied already: `placement`'s.
    pub(crate) fn set_placement(&self, placement: Placement<'data>) {
        // (Asked for of a library just parsed: nothing has set it.)
        let _ = self.placement.set(Some(placement));
    }

    /// Its members that aren't read.
    pub fn unread(&self) -> &[Unread<'data>] {
        &self.unread
    }

    /// The position of the object that `address` is in.
    pub fn member_at(&self, address: u64) -> Option<usize> {
        self.members
            .partition_point(|m| m.base <= address)
            .checked_sub(1)
    }

    /// The object that `address` is in, and the address there.
    fn locate(&self, address: u64) -> Option<(&Member<'data>, u64)> {
        let member = self.members.get(self.member_at(address)?)?;
        Some((member, address - member.base))
    }

    /// The first object: what is alike in all is as it has it.
    fn first(&self) -> &AnyImage<'data> {
        // (`parse` makes none without one.)
        &self.members[0].image
    }
}

impl<'data> ImageView<'data> for StaticLibrary<'data> {
    fn data(&self) -> &'data [u8] {
        self.data
    }

    fn format(&self) -> Format {
        self.first().format()
    }

    fn kind(&self) -> FileType {
        FileType::Object
    }

    fn arch(&self) -> Arch {
        self.first().arch()
    }

    fn hybrid(&self) -> Option<Hybrid> {
        self.first().hybrid()
    }

    fn endian(&self) -> Endian {
        self.first().endian()
    }

    fn symbol_prefix(&self) -> &'static str {
        self.first().symbol_prefix()
    }

    fn sections(&self) -> &[Section<'data>] {
        self.sections.get_or_init(|| {
            let mut out: Vec<Section<'data>> = Vec::new();
            for m in &self.members {
                for s in m.image.sections() {
                    // (A WebAssembly object's code is at 0 and is laid out.)
                    let address = if m.image.is_laid_out(s) {
                        m.base.saturating_add(s.address)
                    } else {
                        m.in_library(s.address)
                    };
                    out.push(Section {
                        index: out.len(),
                        address,
                        file_offset: m.offset.saturating_add(s.file_offset),
                        ..*s
                    });
                }
            }
            out
        })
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
        let (member, address) = self.locate(address)?;
        member.image.bytes_at(address, len)
    }

    fn address_to_offset(&self, address: u64) -> Option<u64> {
        let (member, address) = self.locate(address)?;
        let offset = member.image.address_to_offset(address)?;
        member.offset.checked_add(offset)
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
        let ends = self.members.iter().filter_map(|m| {
            let (_, end) = m.image.extent()?;
            m.base.checked_add(end)
        });
        Some((0, ends.max()?))
    }

    fn code_id(&self) -> Option<CodeId<'data>> {
        None
    }

    fn debug_ids(&self) -> Vec<DebugId<'data>> {
        // (Each object's debug information is its own.)
        Vec::new()
    }

    fn symbols(&self) -> Vec<ImageSymbol<'data>> {
        let mut out = Vec::new();
        for m in &self.members {
            out.extend(m.image.symbols().into_iter().map(|s| ImageSymbol {
                address: m.in_library(s.address),
                ..s
            }));
        }
        out
    }

    fn libraries(&self) -> Vec<Library<'data>> {
        Vec::new()
    }

    fn exports(&self) -> Vec<Export<'data>> {
        Vec::new()
    }

    fn import_slots(&self) -> Vec<ImportSlot<'data>> {
        let width = self.arch().pointer_size().unwrap_or(8);
        self.placement()
            .map_or_else(Vec::new, |p| crate::placed::import_slots(p, width))
    }

    fn pointer_slots(&self) -> Vec<PointerSlot> {
        let width = self.arch().pointer_size().unwrap_or(8);
        self.placement()
            .map_or_else(Vec::new, |p| crate::placed::pointer_slots(p, width))
    }

    fn initializers(&self) -> Vec<InitializerList> {
        Vec::new()
    }

    fn tls_callbacks(&self) -> Vec<u64> {
        Vec::new()
    }

    fn unwind_tables(&self) -> &[UnwindTable<'data>] {
        self.unwind.get_or_init(|| {
            let mut out = Vec::new();
            for m in &self.members {
                out.extend(m.image.unwind_tables().iter().map(|t| UnwindTable {
                    address: m.in_library(t.address),
                    ..*t
                }));
            }
            out
        })
    }
}
