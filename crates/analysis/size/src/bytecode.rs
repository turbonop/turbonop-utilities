//! The data sources of a file of bytecode (a DEX file, a Java class, a JAR,
//! an APK, and the like) or LLVM bitcode, whose program is a
//! [`turbonop_program_model::Model`]: its compilands are its classes (or
//! modules), its libraries their packages, and its symbols cover every byte of
//! the file. A file is what it is in memory: a part's address is where it is
//! in the file.

use turbonop_debuginfo::bytecode_backend::BytecodeInfo;
use turbonop_image::{AnyImage, Arch, ImageView as _};

use crate::builder::{self, Architecture, Extent, Format, Image, Input, Name, Part, Place};
use crate::crates::Crates;
use crate::dwarf_units::DwarfInput;
use crate::pe::{shown_name, stated};
use crate::rangemap::{Label, Labels};
use crate::sources::{Inputs, Maps, Source};

/// Builds the maps of `file` for `sources`.
pub fn maps(file: &AnyImage<'_>, inputs: Inputs<'_>, sources: &[Source]) -> Maps {
    let unread = Crates::default();
    let len = file.data().len() as u64;
    let of = Of { file, inputs };
    let crates = inputs.crates.unwrap_or(&unread);
    builder::maps(&of, len, inputs.file_name, sources, crates)
}

/// A file, and what is known of its program.
struct Of<'a, 'd> {
    file: &'a AnyImage<'d>,
    inputs: Inputs<'a>,
}

impl Of<'_, '_> {
    /// The package of what is at `at`, in a file of bytecode.
    fn package(&self, at: u64) -> Option<&str> {
        self.file.bytecode()?;
        let model = self.inputs.model?;
        let i = model.pieces.partition_point(|p| p.range.addr <= at);
        let p = model.pieces.get(i.checked_sub(1)?)?;
        let p = (at < p.range.end()).then_some(p)?;
        turbonop_program_model::bytecode::package_of(model, p.compiland)
    }
}

impl<'d> Format<'d> for Of<'_, 'd> {
    fn parts(&self, part: Part, add: &mut dyn FnMut(&str, Extent)) {
        let is_fallback = part == Part::Fallback;
        if !is_fallback && !matches!(part, Part::Segments | Part::Sections) {
            return;
        }
        for s in self.file.sections() {
            let extent = (
                Some((s.address, s.vm_size)),
                (s.address, s.address + s.vm_size),
            );
            let name = String::from_utf8_lossy(s.name);
            if is_fallback && self.file.format() == turbonop_image::Format::Bitcode {
                // (As its symbols name what no function has.)
                add(&format!("[{name}]"), extent);
            } else if is_fallback {
                add(&format!("[section {name}]"), extent);
            } else {
                add(&name, extent);
            }
        }
    }

    fn inputs(&self) -> Vec<Input<'_, 'd>> {
        vec![Input {
            image: self,
            offset: 0,
            moved: 0,
            memory: (0, u64::MAX),
            member: None,
        }]
    }

    /// The native libraries', and then (what is left) the virtual
    /// machine's.
    fn architectures(&self) -> Vec<Architecture> {
        let of = |arch: Arch, start: u64, end: u64| Architecture {
            name: arch.name().to_string(),
            bytes: (start, end),
            memory: vec![(start, end)],
        };
        let mut out = Vec::new();
        if self
            .file
            .bytecode()
            .is_some_and(|f| f.bytecode().is_archive())
            && let Ok(info) = BytecodeInfo::parse(self.file.data())
        {
            let native = info.contents().native_libraries.iter();
            out.extend(native.filter_map(|l| Some(of(l.arch?, l.addr, l.addr + l.size))));
        }
        out.push(of(self.file.arch(), 0, u64::MAX));
        out
    }

    fn absorbs_padding(&self) -> bool {
        false
    }
}

impl<'d> Image<'d> for Of<'_, 'd> {
    fn data(&self) -> &'d [u8] {
        self.file.data()
    }

    fn arch(&self) -> Arch {
        self.file.arch()
    }

    fn is_wide(&self) -> bool {
        false
    }

    /// The model's. (None is a function here: there is no native code to
    /// read.)
    fn symbols(&self) -> Vec<builder::Symbol<'_>> {
        let symbols = self.inputs.symbols.unwrap_or_default().iter();
        symbols
            .filter(|s| s.size.file > 0)
            .map(|s| builder::Symbol {
                name: Name::Shown(shown_name(s).into()),
                place: Place::Memory(s.addr, s.addr.saturating_add(s.size.file)),
                address: Some(s.addr),
                is_function: false,
                strong: false,
            })
            .collect()
    }

    fn dwarf(&self, _offset: u64, _moved: u64) -> Vec<DwarfInput<'_>> {
        Vec::new()
    }

    fn stated(&self, source: Source, labels: &mut Labels) -> Option<Vec<(Place, Label)>> {
        stated(&self.inputs, source, labels)
    }

    fn name_for(
        &self,
        source: Source,
        _crates: &Crates,
        shown: &str,
        address: Option<u64>,
    ) -> Option<String> {
        match source {
            Source::Crates => self.package(address?).map(str::to_string),
            Source::RawSymbols | Source::FullSymbols => Some(shown.to_string()),
            _ => None,
        }
    }
}
