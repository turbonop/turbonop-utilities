//! How an image was built to resist attack, and built at all:
//!
//! - [`check`]: the exploit mitigations of a PE, ELF, or Mach-O image, or a
//!   WebAssembly module, each on, off, or not applicable, with why;
//! - [`builds`]: the compilers and options its objects were built with,
//!   from its debug information (a PDB's `S_COMPILE3` and build
//!   information; DWARF units' `DW_AT_producer`), and what differs;
//! - [`toolchain`]: what the image itself records of its tools.
//!
//! Everything is read from the files; nothing is run.

pub mod builds;
mod elf;
mod macho;
mod pe;
pub mod toolchain;
mod wasm;

use serde::{Serialize, Serializer};
use turbonop_image::AnyImage;

#[cfg(test)]
use turbonop_global_alloc as _;

/// A mitigation's state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    On,
    Partial,
    Off,
    /// Not applicable to this kind of image or architecture.
    NotApplicable,
    /// Information, not a mitigation.
    Info,
}

impl State {
    /// As a table of checks has it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            State::On => "yes",
            State::Partial => "partial",
            State::Off => "NO",
            State::NotApplicable => "n/a",
            State::Info => "",
        }
    }

    /// As it is serialized.
    #[must_use]
    pub fn key(self) -> &'static str {
        match self {
            State::On => "on",
            State::Partial => "partial",
            State::Off => "off",
            State::NotApplicable => "not-applicable",
            State::Info => "info",
        }
    }
}

impl Serialize for State {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.key())
    }
}

/// One check: its name, state, and what says so.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub state: State,
    pub detail: String,
}

/// The mitigations `image` was built with, and its format's name.
#[must_use]
pub fn check(image: &AnyImage<'_>) -> (&'static str, Vec<Check>) {
    match image {
        AnyImage::Pe(pe) => ("pe", pe::pe_checks(pe.file())),
        AnyImage::CoffObject(_) => (
            "pe",
            vec![c("image", State::Info, "an object, not an image")],
        ),
        AnyImage::Elf(elf) => ("elf", elf::elf_checks(elf.file().elf(), Some(elf.file()))),
        AnyImage::ElfObject(o) => ("elf", elf::elf_checks(o.file().elf(), None)),
        AnyImage::MachO(image) => (
            "macho",
            macho::macho_checks(image.file().macho(), Some(image.file())),
        ),
        AnyImage::MachOObject(o) => ("macho", macho::macho_checks(o.file().macho(), None)),
        AnyImage::Wasm(m) => ("wasm", wasm::wasm_checks(m.file())),
        AnyImage::Bytecode(_) => (
            "bytecode",
            vec![c(
                "image",
                State::Info,
                "bytecode: the virtual machine that runs it checks its accesses, and compiles it",
            )],
        ),
    }
}

fn c(name: &'static str, state: State, detail: impl Into<String>) -> Check {
    Check {
        name,
        state,
        detail: detail.into(),
    }
}

fn on_off(b: bool) -> State {
    if b { State::On } else { State::Off }
}
