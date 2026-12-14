//! Bitcode as an object: its symbol table (the `irsymtab` LTO links with)
//! on the common object view (`turbonop_object::ObjectView`), as LLVM's
//! `IRObjectFile` is a symbolic file beside the formats' object files, so
//! that what reads objects' symbols (archivers' indexes) reads bitcode's
//! alike.
//!
//! Bitcode has no sections yet: its defined symbols are
//! [`Definition::Intermediate`], and it has no relocations or groups (its
//! comdats are by symbol, not by section). Its machine is its target
//! triple's ([`Machine::Bitcode`]; the instruction set and byte order its
//! architecture's).

use alloc::vec::Vec;

use turbonop_core::{Arch, Endian, Error, ErrorKind, Result};
use turbonop_object::{
    Binding, Definition, Group, Machine, ObjectFormat, ObjectRelocation, ObjectSection,
    ObjectSymbol, ObjectView, SymbolKind,
};

use crate::symtab::{Symtab, SymtabSymbol, flags};

/// A bitcode file (bare or wrapped) read as an object: its symbol table,
/// decoded once.
#[derive(Clone, Debug)]
pub struct ObjectFile<'data> {
    symtab: Symtab<'data>,
    symbols: Vec<SymtabSymbol<'data>>,
}

impl<'data> ObjectFile<'data> {
    /// Reads `data`'s symbol table.
    ///
    /// # Errors
    ///
    /// If `data` isn't LLVM IR bitcode or is damaged; `Unsupported` if it
    /// has no symbol table (an old producer's); `Truncated` if its table's
    /// header isn't all there.
    pub fn parse(data: &'data [u8]) -> Result<Self> {
        let symtab = crate::read_symtab(data)?.ok_or(Error::new(
            ErrorKind::Unsupported,
            0,
            "bitcode without a symbol table",
        ))?;
        if !symtab.is_valid() {
            return Err(Error::new(
                ErrorKind::Truncated,
                0,
                "bitcode's symbol table",
            ));
        }
        Ok(Self {
            symbols: symtab.symbols(),
            symtab,
        })
    }

    /// The symbol table.
    pub fn symtab(&self) -> &Symtab<'data> {
        &self.symtab
    }

    /// The target triple.
    pub fn target_triple(&self) -> &'data [u8] {
        self.symtab.target_triple()
    }
}

/// The instruction set and byte order of a target triple's architecture
/// (its first component, as LLVM's `Triple` names them); `Unknown` and
/// little-endian for one not here.
pub fn triple_arch(triple: &[u8]) -> (Arch, Endian) {
    let arch = triple.split(|&b| b == b'-').next().unwrap_or_default();
    let little = |a| (a, Endian::Little);
    let big = |a| (a, Endian::Big);
    match arch {
        b"x86_64" | b"amd64" | b"x86_64h" => little(Arch::X64),
        b"i386" | b"i486" | b"i586" | b"i686" | b"i786" | b"i886" | b"i986" | b"x86" => {
            little(Arch::X86)
        }
        b"aarch64" | b"arm64" | b"arm64e" | b"arm64ec" | b"aarch64_32" | b"arm64_32" => {
            little(Arch::Arm64)
        }
        b"aarch64_be" => big(Arch::Arm64),
        b"wasm32" => little(Arch::Wasm32),
        b"wasm64" => little(Arch::Wasm64),
        b"riscv32" => little(Arch::RiscV32),
        b"riscv64" => little(Arch::RiscV64),
        b"loongarch32" => little(Arch::LoongArch32),
        b"loongarch64" => little(Arch::LoongArch64),
        b"mips" => big(Arch::Mips),
        b"mipsel" => little(Arch::Mips),
        b"mips64" => big(Arch::Mips64),
        b"mips64el" => little(Arch::Mips64),
        b"powerpc" | b"ppc" => big(Arch::PowerPc),
        b"powerpcle" | b"ppcle" => little(Arch::PowerPc),
        b"powerpc64" | b"ppc64" => big(Arch::PowerPc64),
        b"powerpc64le" | b"ppc64le" => little(Arch::PowerPc64),
        b"s390x" | b"systemz" => big(Arch::S390x),
        b"sparc" => big(Arch::Sparc),
        b"sparcel" => little(Arch::Sparc),
        b"sparcv9" | b"sparc64" => big(Arch::Sparc64),
        b"m68k" => big(Arch::M68k),
        _ if arch.starts_with(b"armeb") || arch.starts_with(b"thumbeb") => big(Arch::Arm),
        _ if arch.starts_with(b"arm") || arch.starts_with(b"thumb") => little(Arch::Arm),
        _ => little(Arch::Unknown),
    }
}

impl<'data> ObjectView<'data> for ObjectFile<'data> {
    fn format(&self) -> ObjectFormat {
        ObjectFormat::Bitcode
    }

    fn machine(&self) -> Machine {
        Machine::Bitcode
    }

    fn arch(&self) -> Arch {
        triple_arch(self.target_triple()).0
    }

    fn endian(&self) -> Endian {
        triple_arch(self.target_triple()).1
    }

    fn section_count(&self) -> usize {
        0
    }

    fn sections(&self) -> impl Iterator<Item = ObjectSection<'data>> {
        core::iter::empty()
    }

    fn symbols(&self) -> impl Iterator<Item = ObjectSymbol<'data>> {
        self.symbols.iter().enumerate().map(|(i, s)| symbol(i, s))
    }

    fn relocations(&self, _section: turbonop_object::SectionNumber) -> Vec<ObjectRelocation> {
        Vec::new()
    }

    fn groups(&self) -> Vec<Group<'data>> {
        Vec::new()
    }
}

/// Symbol `index` of the table, as the view has it.
fn symbol<'data>(index: usize, s: &SymtabSymbol<'data>) -> ObjectSymbol<'data> {
    let binding = match (s.has(flags::GLOBAL), s.has(flags::WEAK)) {
        (false, _) => Binding::Local,
        (true, false) => Binding::Global,
        (true, true) => Binding::Weak,
    };
    let definition = if s.has(flags::UNDEFINED) {
        Definition::Undefined
    } else if s.has(flags::COMMON) {
        Definition::Common {
            size: s.common_size,
            alignment: u64::from(s.common_align),
        }
    } else {
        Definition::Intermediate
    };
    let kind = if s.has(flags::EXECUTABLE) {
        SymbolKind::Function
    } else if s.has(flags::TLS) {
        SymbolKind::Tls
    } else if definition == Definition::Undefined {
        SymbolKind::Other
    } else {
        SymbolKind::Data
    };
    ObjectSymbol {
        index,
        name: s.name,
        binding,
        definition,
        kind,
        value: 0,
        size: if s.has(flags::COMMON) {
            s.common_size
        } else {
            0
        },
        // (LLVM's visibilities: 1 hidden.)
        hidden: s.visibility() == 1,
        weak_external: None,
        format_specific: s.has(flags::FORMAT_SPECIFIC),
    }
}
