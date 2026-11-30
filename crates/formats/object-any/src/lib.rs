//! Every relocatable object format on [`turbonop_object`]'s interface, as
//! one value: [`AnyObject`], the object a file is, detected
//! ([`AnyObject::parse`]), and generic code run on it ([`AnyObject::visit`]).
//!
//! A tool written over [`ObjectView`] (`fn index<O: ObjectView<'d>>(o: &O)
//! ...`) is compiled once per format, with no dispatch per symbol; a caller
//! that learns the format only from a file picks the compiled copy once,
//! per object. `AnyObject` is itself an [`ObjectView`], dispatching each
//! call (its iterators dispatch once, as they're made).
//!
//! ```
//! use turbonop_object::{Binding, Definition, ObjectView};
//! use turbonop_object_any::{AnyObject, Visit};
//!
//! /// How many symbols an object defines for other objects.
//! struct Exported;
//!
//! impl<'d> Visit<'d> for Exported {
//!     type Output = usize;
//!     fn visit<O: ObjectView<'d>>(self, object: &O) -> usize {
//!         object
//!             .symbols()
//!             .filter(|s| s.binding != Binding::Local && s.definition != Definition::Undefined)
//!             .count()
//!     }
//! }
//!
//! # fn count(data: &[u8]) -> turbonop_core::Result<usize> {
//! let object = AnyObject::parse(data)?;
//! Ok(object.visit(Exported))
//! # }
//! ```

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;

use turbonop_core::{Arch, Endian, Error, ErrorKind, Result};
use turbonop_object::{
    Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection, ObjectSymbol, ObjectView,
    SectionIndex,
};

/// A relocatable object of any format here. Exhaustive: a new format is a
/// compile error where formats are matched.
#[derive(Clone, Debug)]
pub enum AnyObject<'data> {
    /// A COFF object (regular or `/bigobj`).
    Coff(turbonop_coff_object::ObjectFile<'data>),
    /// A relocatable ELF object.
    Elf(turbonop_elf_object::ObjectFile<'data>),
    /// A (thin) relocatable Mach-O object.
    MachO(turbonop_macho_object::ObjectFile<'data>),
}

/// Code to run on whichever format an [`AnyObject`] is: generic, compiled
/// once for each.
pub trait Visit<'data> {
    /// What it returns.
    type Output;

    /// Runs on `object`.
    fn visit<O: ObjectView<'data>>(self, object: &O) -> Self::Output;
}

/// `$body` with `$o` each format's object.
macro_rules! dispatch {
    ($object:expr, $o:ident => $body:expr) => {
        match $object {
            AnyObject::Coff($o) => $body,
            AnyObject::Elf($o) => $body,
            AnyObject::MachO($o) => $body,
        }
    };
}

impl<'data> AnyObject<'data> {
    /// The object `data` is: an ELF relocatable object, a thin Mach-O
    /// object, or a COFF object (by its header's machine, or `/bigobj`'s
    /// signature).
    ///
    /// # Errors
    ///
    /// If it is none of these (an image, an import object, an LTCG
    /// object, a universal file), or is damaged.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        if turbonop_elf::Elf::is_elf(data) {
            return turbonop_elf_object::ObjectFile::parse(data).map(AnyObject::Elf);
        }
        if turbonop_macho::is_macho(data) {
            return turbonop_macho_object::ObjectFile::parse(data).map(AnyObject::MachO);
        }
        match turbonop_coff::file_kind(data) {
            Some(turbonop_coff::FileKind::Object | turbonop_coff::FileKind::BigObj) => {
                turbonop_coff_object::ObjectFile::parse(data).map(AnyObject::Coff)
            }
            Some(
                turbonop_coff::FileKind::Image
                | turbonop_coff::FileKind::Import
                | turbonop_coff::FileKind::Ltcg
                | turbonop_coff::FileKind::Anonymous,
            ) => Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "a COFF file, but not an object",
            )),
            None => Err(Error::new(ErrorKind::BadMagic, 0, "object file format")),
        }
    }

    /// Runs `v` on the format's object this is: generic code, compiled once
    /// for each format, dispatched once.
    pub fn visit<V: Visit<'data>>(&self, v: V) -> V::Output {
        dispatch!(self, o => v.visit(o))
    }
}

/// An iterator of whichever format's iterator an [`AnyObject`]'s is.
#[derive(Clone, Debug)]
pub enum AnyIter<C, E, M> {
    /// A COFF object's.
    Coff(C),
    /// An ELF object's.
    Elf(E),
    /// A Mach-O object's.
    MachO(M),
}

impl<T, C, E, M> Iterator for AnyIter<C, E, M>
where
    C: Iterator<Item = T>,
    E: Iterator<Item = T>,
    M: Iterator<Item = T>,
{
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        match self {
            AnyIter::Coff(i) => i.next(),
            AnyIter::Elf(i) => i.next(),
            AnyIter::MachO(i) => i.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            AnyIter::Coff(i) => i.size_hint(),
            AnyIter::Elf(i) => i.size_hint(),
            AnyIter::MachO(i) => i.size_hint(),
        }
    }
}

impl<'data> ObjectView<'data> for AnyObject<'data> {
    fn data(&self) -> &'data [u8] {
        dispatch!(self, o => ObjectView::data(o))
    }

    fn format(&self) -> ObjectFormat {
        dispatch!(self, o => ObjectView::format(o))
    }

    fn machine(&self) -> Machine {
        dispatch!(self, o => ObjectView::machine(o))
    }

    fn arch(&self) -> Arch {
        dispatch!(self, o => ObjectView::arch(o))
    }

    fn endian(&self) -> Endian {
        dispatch!(self, o => ObjectView::endian(o))
    }

    fn section_count(&self) -> usize {
        dispatch!(self, o => ObjectView::section_count(o))
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>> {
        match self {
            AnyObject::Coff(o) => AnyIter::Coff(ObjectView::sections(o)),
            AnyObject::Elf(o) => AnyIter::Elf(ObjectView::sections(o)),
            AnyObject::MachO(o) => AnyIter::MachO(ObjectView::sections(o)),
        }
    }

    fn section(&self, index: SectionIndex) -> Option<ObjectSection<'data>> {
        dispatch!(self, o => ObjectView::section(o, index))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        match self {
            AnyObject::Coff(o) => AnyIter::Coff(ObjectView::symbols(o)),
            AnyObject::Elf(o) => AnyIter::Elf(ObjectView::symbols(o)),
            AnyObject::MachO(o) => AnyIter::MachO(ObjectView::symbols(o)),
        }
    }

    fn relocations(&self, section: SectionIndex) -> Vec<ObjectRelocation> {
        dispatch!(self, o => ObjectView::relocations(o, section))
    }

    fn groups(&self) -> Vec<Group<'data>> {
        dispatch!(self, o => ObjectView::groups(o))
    }
}
