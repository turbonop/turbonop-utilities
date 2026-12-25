//! LLVM bitcode in a library: an object of a build with link-time
//! optimization, among native ones or not. It has its own sections (its
//! blocks) and symbols (its functions and variables, by what their IR takes),
//! and, IR as it is, no memory.

use turbonop_archive::Archive;
use turbonop_debuginfo::bitcode_backend::BitcodeInfo;
use turbonop_image::{AnyImage, Arch, ImageView as _};
use turbonop_program_model::symbols::Symbol;

use crate::builder::{self, Architecture, Extent, Image, Input, Name, Part, Place};
use crate::dwarf_units::DwarfInput;
use crate::pe::shown_name;
use crate::rangemap::{Label, Labels};
use crate::sources::Source;

pub(crate) struct BitcodeMember<'d> {
    image: AnyImage<'d>,
    symbols: Vec<Symbol>,
    /// Where it starts in the input.
    offset: u64,
    name: String,
}

impl<'d> BitcodeMember<'d> {
    /// The library's member `data`, if it is bitcode that can be read.
    pub fn new(data: &'d [u8], offset: u64, name: &[u8]) -> Option<Self> {
        if !turbonop_llvm_bitcode::is_bitcode(data) {
            return None;
        }
        let image = AnyImage::parse(data).ok()?;
        let info = BitcodeInfo::parse(data).ok()?;
        Some(Self {
            image,
            symbols: turbonop_program_model::bitcode::symbols(&info),
            offset,
            name: String::from_utf8_lossy(name).into_owned(),
        })
    }

    fn end(&self) -> u64 {
        self.offset.saturating_add(self.data().len() as u64)
    }

    /// See [`builder::Format::parts`].
    pub fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        if !matches!(part, Part::Segments | Part::Sections | Part::Fallback) {
            return;
        }
        for s in self.image.sections() {
            let start = self.offset.saturating_add(s.file_offset);
            let extent = (None, (start, start.saturating_add(s.file_size)));
            let name = String::from_utf8_lossy(s.name);
            if part == Part::Fallback {
                add(&format!("[section {name}]"), extent);
            } else {
                add(&name, extent);
            }
        }
    }

    pub fn input(&self) -> Input<'_, 'd> {
        Input {
            image: self,
            offset: self.offset,
            moved: 0,
            memory: (0, 0),
            member: Some(self.name.clone()),
        }
    }

    /// What its bytes are of, whatever the rest of the library is.
    pub fn architecture(&self) -> Architecture {
        Architecture {
            name: Arch::LlvmIr.name().to_string(),
            bytes: (self.offset, self.end()),
            memory: Vec::new(),
        }
    }
}

impl<'d> Image<'d> for BitcodeMember<'d> {
    fn data(&self) -> &'d [u8] {
        self.image.data()
    }

    fn arch(&self) -> Arch {
        Arch::LlvmIr
    }

    fn is_wide(&self) -> bool {
        false
    }

    fn is_relocated(&self) -> bool {
        false
    }

    fn symbols(&self) -> Vec<builder::Symbol<'_>> {
        let symbols = self.symbols.iter().filter(|s| s.size.file > 0);
        symbols
            .map(|s| builder::Symbol {
                name: Name::Shown(shown_name(s).into()),
                place: Place::File(s.addr, s.addr.saturating_add(s.size.file)),
                address: None,
                is_function: false,
                strong: false,
            })
            .collect()
    }

    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        Vec::new()
    }

    /// The object is its own compiland.
    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        let whole = Place::File(0, self.data().len() as u64);
        (source == Source::CompileUnits).then(|| vec![(whole, labels.intern(&self.name))])
    }
}

/// The first file in the library `data` that isn't bitcode: what says which
/// format's library it is. `None` if there is none, or it is no library.
pub(crate) fn first_native(data: &[u8]) -> Option<&[u8]> {
    if !Archive::is_archive(data) {
        return None;
    }
    let library = Archive::parse(data).ok()?;
    let mut files = library.files().map(|m| m.data);
    files.find(|d| !turbonop_llvm_bitcode::is_bitcode(d))
}

#[cfg(test)]
#[path = "bitcode_member_tests.rs"]
mod tests;
