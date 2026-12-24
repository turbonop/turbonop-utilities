//! Every relocatable object format on [`turbonop_object`]'s interface, as
//! one value: [`AnyObject`], the object a file is (COFF, ELF, Mach-O, or
//! LLVM bitcode), detected ([`AnyObject::parse`]; any ELF or Mach-O file
//! read as one, [`AnyObject::parse_any`]), and generic code run on it
//! ([`AnyObject::visit`]). [`file_kind`] tells what a file is by its
//! signature alone (the objects', and COFF's import and LTCG objects,
//! WebAssembly modules). [`AnyModel`] is an object read into its format's
//! model, to be edited and written again, on the same view.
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
//!
//! # Evidence
//!
//! Covers detecting and dispatching COFF, ELF, Mach-O, and bitcode
//! objects, and the three formats' models. Leaves out: reading any format
//! (its crate's), WebAssembly objects (not on the view yet), and a model
//! of bitcode.
//!
//! No external oracle: its tests check the view against each format's own
//! reader, whose oracles are its crate's. `tests/it/main.rs` (CI) reads
//! every `.o`, `.obj`, and `.bc` file in testdata and checks the view's
//! sections, symbols (binding, definition, weak externals, format-specific
//! flags), relocations, and groups against the reader's
//! (`every_object_in_testdata`), the model's view against the file's
//! (`models_say_what_their_files_say`), dispatch by `visit` against
//! direct calls (`visit_and_dispatch_agree`, `models_dispatch_as_files_do`),
//! and what isn't an object (`not_objects`). Damage: the `object-view`
//! fuzz target (every file read in place and as `parse_any`, each model's
//! view against the file's, `AnyModel` written), its fixed findings
//! replayed by apps/fuzz's `regressions` test (CI).

#![no_std]
#![warn(missing_docs)]

extern crate alloc;

use alloc::vec::Vec;

use turbonop_core::{Arch, Endian, Error, ErrorKind, Result};
use turbonop_object::{
    Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection, ObjectSymbol, ObjectView,
    SectionNumber,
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
    /// LLVM bitcode (bare or wrapped): its symbol table.
    Bitcode(turbonop_llvm_bitcode::ObjectFile<'data>),
}

/// What a file is, by its signature alone (nothing past it read): which
/// reader takes it. Exhaustive: a new kind is a compile error where kinds
/// are matched.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// ELF (any type of file).
    Elf,
    /// A thin Mach-O file (any type).
    MachO,
    /// A COFF object (regular or `/bigobj`), as `turbonop_coff::file_kind`
    /// tells.
    Coff,
    /// A COFF import object.
    CoffImport,
    /// A COFF LTCG (`/GL`) object, whose code is the compiler's
    /// intermediate language.
    CoffLtcg,
    /// LLVM bitcode, bare or wrapped.
    Bitcode,
    /// A WebAssembly module.
    Wasm,
}

/// What `data` is, by its signature (see [`FileKind`]); `None` for none
/// of these (a PE image, a universal file, an archive, text).
pub fn file_kind(data: &[u8]) -> Option<FileKind> {
    if turbonop_elf::Elf::is_elf(data) {
        return Some(FileKind::Elf);
    }
    if turbonop_macho::is_macho(data) {
        return Some(FileKind::MachO);
    }
    if turbonop_llvm_bitcode::is_bitcode(data) {
        return Some(FileKind::Bitcode);
    }
    if turbonop_wasm::is_wasm(data) {
        return Some(FileKind::Wasm);
    }
    match turbonop_coff::file_kind(data)? {
        turbonop_coff::FileKind::Object | turbonop_coff::FileKind::BigObj => Some(FileKind::Coff),
        turbonop_coff::FileKind::Import => Some(FileKind::CoffImport),
        turbonop_coff::FileKind::Ltcg => Some(FileKind::CoffLtcg),
        turbonop_coff::FileKind::Image | turbonop_coff::FileKind::Anonymous => None,
    }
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
            AnyObject::Bitcode($o) => $body,
        }
    };
}

impl<'data> AnyObject<'data> {
    /// The object `data` is: an ELF relocatable object, a thin Mach-O
    /// object, a COFF object (by its header's machine, or `/bigobj`'s
    /// signature), or LLVM bitcode.
    ///
    /// # Errors
    ///
    /// If it is none of these (an image, an import object, an LTCG
    /// object, a universal file, bitcode without a symbol table), or is
    /// damaged.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        if turbonop_elf::Elf::is_elf(data) {
            return turbonop_elf_object::ObjectFile::parse(data).map(AnyObject::Elf);
        }
        if turbonop_macho::is_macho(data) {
            return turbonop_macho_object::ObjectFile::parse(data).map(AnyObject::MachO);
        }
        Self::parse_coff_or_bitcode(data)
    }

    /// [`parse`](Self::parse), but an ELF or Mach-O file of any type (an
    /// executable, a shared library) is read as an object too (its
    /// sections and symbols), as LLVM's `ObjectFile` reads every one: for
    /// what takes every file alike, as archivers' indexes do.
    ///
    /// # Errors
    ///
    /// As [`parse`](Self::parse)'s, but for images of those formats.
    pub fn parse_any(data: &'data [u8]) -> Result<Self> {
        if turbonop_elf::Elf::is_elf(data) {
            return turbonop_elf_object::ObjectFile::parse_any(data).map(AnyObject::Elf);
        }
        if turbonop_macho::is_macho(data) {
            return turbonop_macho_object::ObjectFile::parse_any(data).map(AnyObject::MachO);
        }
        Self::parse_coff_or_bitcode(data)
    }

    fn parse_coff_or_bitcode(data: &'data [u8]) -> Result<Self> {
        if turbonop_llvm_bitcode::is_bitcode(data) {
            return turbonop_llvm_bitcode::ObjectFile::parse(data).map(AnyObject::Bitcode);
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

/// An object of any format here read into its format's model, which reads,
/// modifies, and writes (COFF's, ELF's, and Mach-O's `Object`): an archive's
/// member opened to be edited and written back in its place. Its view is
/// the model's (`&Object` is an [`ObjectView`]): [`AnyModel::visit`] runs
/// generic code on it, as [`AnyObject::visit`] does on a file read in
/// place. (Bitcode has no model.)
#[derive(Clone, Debug)]
pub enum AnyModel<'data> {
    /// A COFF object's.
    Coff(turbonop_coff_object::Object<'data>),
    /// A relocatable ELF object's.
    Elf(turbonop_elf_object::Object<'data>),
    /// A relocatable Mach-O object's.
    MachO(turbonop_macho_object::Object<'data>),
}

impl<'data> AnyModel<'data> {
    /// The model of the object `data` is (as [`AnyObject::parse`] tells
    /// objects).
    ///
    /// # Errors
    ///
    /// If `data` is no object a model is made of (bitcode, an image, an
    /// import or LTCG object), or the model can't read it.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        match AnyObject::parse(data)? {
            AnyObject::Coff(_) => turbonop_coff_object::Object::parse(data).map(AnyModel::Coff),
            AnyObject::Elf(_) => turbonop_elf_object::Object::parse(data).map(AnyModel::Elf),
            AnyObject::MachO(_) => turbonop_macho_object::Object::parse(data).map(AnyModel::MachO),
            AnyObject::Bitcode(_) => Err(Error::new(
                ErrorKind::Unsupported,
                0,
                "bitcode, which has no model",
            )),
        }
    }

    /// The object, written.
    ///
    /// # Errors
    ///
    /// As its format's writer's.
    pub fn write(&self) -> Result<Vec<u8>> {
        match self {
            AnyModel::Coff(o) => o.write(),
            AnyModel::Elf(o) => o.write(),
            AnyModel::MachO(o) => o.write(),
        }
    }

    /// Runs `v` on the model's view: generic code, compiled once for each
    /// format, dispatched once.
    pub fn visit<'m, V: Visit<'m>>(&'m self, v: V) -> V::Output {
        match self {
            AnyModel::Coff(o) => v.visit(&o),
            AnyModel::Elf(o) => v.visit(&o),
            AnyModel::MachO(o) => v.visit(&o),
        }
    }
}

/// An iterator of whichever format's iterator an [`AnyObject`]'s is.
#[derive(Clone, Debug)]
pub enum AnyIter<C, E, M, B> {
    /// A COFF object's.
    Coff(C),
    /// An ELF object's.
    Elf(E),
    /// A Mach-O object's.
    MachO(M),
    /// Bitcode's.
    Bitcode(B),
}

impl<T, C, E, M, B> Iterator for AnyIter<C, E, M, B>
where
    C: Iterator<Item = T>,
    E: Iterator<Item = T>,
    M: Iterator<Item = T>,
    B: Iterator<Item = T>,
{
    type Item = T;

    #[inline]
    fn next(&mut self) -> Option<T> {
        match self {
            AnyIter::Coff(i) => i.next(),
            AnyIter::Elf(i) => i.next(),
            AnyIter::MachO(i) => i.next(),
            AnyIter::Bitcode(i) => i.next(),
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            AnyIter::Coff(i) => i.size_hint(),
            AnyIter::Elf(i) => i.size_hint(),
            AnyIter::MachO(i) => i.size_hint(),
            AnyIter::Bitcode(i) => i.size_hint(),
        }
    }
}

impl<'data> ObjectView<'data> for AnyObject<'data> {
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
            AnyObject::Bitcode(o) => AnyIter::Bitcode(ObjectView::sections(o)),
        }
    }

    fn section(&self, number: SectionNumber) -> Option<ObjectSection<'data>> {
        dispatch!(self, o => ObjectView::section(o, number))
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        match self {
            AnyObject::Coff(o) => AnyIter::Coff(ObjectView::symbols(o)),
            AnyObject::Elf(o) => AnyIter::Elf(ObjectView::symbols(o)),
            AnyObject::MachO(o) => AnyIter::MachO(ObjectView::symbols(o)),
            AnyObject::Bitcode(o) => AnyIter::Bitcode(ObjectView::symbols(o)),
        }
    }

    fn relocations(&self, section: SectionNumber) -> Vec<ObjectRelocation> {
        dispatch!(self, o => ObjectView::relocations(o, section))
    }

    fn groups(&self) -> Vec<Group<'data>> {
        dispatch!(self, o => ObjectView::groups(o))
    }

    fn lto_symbols(&self) -> Option<Result<Vec<ObjectSymbol<'data>>>> {
        dispatch!(self, o => ObjectView::lto_symbols(o))
    }
}
