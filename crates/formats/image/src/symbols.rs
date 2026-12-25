//! An image's own symbols: what it names without debug information (PE
//! exports and COFF symbols, ELF symbol tables, Mach-O's, WebAssembly's
//! `name` section), and the extent of the image in memory.

use alloc::vec::Vec;

use crate::ImageView;
use turbonop_elf::{SectionType, SymbolBinding, SymbolType, section_index};

/// What an [`ImageSymbol`] names.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolKind {
    /// Code.
    Function,
    /// Data.
    Data,
    /// Something else, or not said: in a linked image, only what is in no
    /// section (the others are known by their sections).
    Other,
}

/// Where an [`ImageSymbol`] is from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum SymbolSource {
    /// The full symbol table (ELF `.symtab`, Mach-O's, COFF's, a WebAssembly
    /// object's).
    SymbolTable,
    /// What the dynamic linker sees (ELF `.dynsym`, PE exports).
    Exported,
    /// WebAssembly's `name` section.
    Names,
}

/// A symbol the image names itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImageSymbol<'data> {
    /// Its address (see the crate's addresses).
    pub address: u64,
    /// Its size: as the format records it (ELF, WebAssembly), or else, in
    /// a linked image, to the next symbol in its section or the section's
    /// end (see [`ImageSymbol::size_recorded`]).
    pub size: Option<u64>,
    /// Whether the format recorded its size (not measured to the next
    /// symbol).
    pub size_recorded: bool,
    /// Its name, as linked (decorated, mangled).
    pub name: &'data [u8],
    /// What it names.
    pub kind: SymbolKind,
    /// Where it is from.
    pub source: SymbolSource,
    /// Whether it is global (seen from other modules).
    pub global: bool,
    /// Whether another file may define it alike, and any one be kept: weak,
    /// or in a COMDAT section.
    pub weak: bool,
}

/// A kind's symbols (`symbols`, as its tables have them) made alike: in a
/// linked image, completed by their sections; by address.
pub(crate) fn finish<'data, V: ImageView<'data> + ?Sized>(
    view: &V,
    mut symbols: Vec<ImageSymbol<'data>>,
) -> Vec<ImageSymbol<'data>> {
    complete(view, &mut symbols);
    sort(&mut symbols);
    symbols
}

/// `symbols`' kinds, Thumb bits, and sizes, by their sections.
fn complete<'data, V: ImageView<'data> + ?Sized>(view: &V, symbols: &mut Vec<ImageSymbol<'data>>) {
    use crate::section::SectionFlags as F;
    let mut sections: Vec<&crate::Section<'data>> = view
        .sections()
        .iter()
        .filter(|s| s.vm_size > 0 && !s.flags.contains(F::NOT_LOADED))
        .collect();
    sections.sort_by_key(|s| s.address);
    let section_of = |addr: u64| {
        let i = sections
            .partition_point(|s| s.address <= addr)
            .checked_sub(1)?;
        sections.get(i).copied().filter(|s| s.contains(addr))
    };
    let thumb = view.arch() == crate::Arch::Arm;
    for s in symbols.iter_mut() {
        let Some(section) = section_of(s.address) else {
            continue;
        };
        if s.kind == SymbolKind::Other {
            // (Code by what the section holds, not its mapping: a
            // Mach-O image's `__TEXT,__const` is executable data.)
            s.kind = if section.flags.contains(F::CODE) {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            };
        }
        if thumb && s.kind == SymbolKind::Function {
            s.address &= !1;
        }
    }
    sort(symbols);
    // Sizes: to the next address named in the same section, or its end.
    let starts: Vec<u64> = symbols.iter().map(|s| s.address).collect();
    for s in symbols.iter_mut().filter(|s| s.size.is_none()) {
        let Some(section) = section_of(s.address) else {
            continue;
        };
        let end = section.end().unwrap_or(u64::MAX);
        let next = starts[starts.partition_point(|&a| a <= s.address)..]
            .first()
            .copied()
            .filter(|&n| n < end)
            .unwrap_or(end);
        s.size = Some(next - s.address).filter(|&n| n > 0);
    }
}

/// By address; at an address, the full symbol table's first, then those
/// with sizes; each name at an address once.
fn sort(symbols: &mut Vec<ImageSymbol<'_>>) {
    symbols.sort_by(|a, b| {
        (a.address, a.source, !a.size_recorded, b.size.is_some())
            .cmp(&(b.address, b.source, !b.size_recorded, a.size.is_some()))
            .then_with(|| a.name.cmp(b.name))
    });
    symbols.dedup_by(|a, b| a.address == b.address && a.name == b.name);
}

pub(crate) fn pe_symbols<'data>(
    pe: &turbonop_pe_image::ImageFile<'data>,
) -> Vec<ImageSymbol<'data>> {
    use turbonop_pe_image::exports::ExportTarget;
    let mut out = Vec::new();
    if let Some(exports) = pe.exports() {
        for e in exports.iter() {
            if let (Some(name), ExportTarget::Rva(rva)) = (e.name, e.target) {
                out.push(ImageSymbol {
                    address: u64::from(rva.0),
                    size: None,
                    size_recorded: false,
                    name,
                    kind: SymbolKind::Other,
                    source: SymbolSource::Exported,
                    global: true,
                    weak: false,
                });
            }
        }
    }
    // A COFF symbol table (MinGW's images keep one).
    coff_symbols(pe.coff(), None, &mut out);
    out
}

/// The defined symbols of a COFF symbol table, at their section's address
/// (an image's RVA; an object's, its header's, normally 0) and value.
pub(crate) fn coff_symbols<'data>(
    pe: &turbonop_coff::Coff<'data>,
    laid_out: Option<&[u64]>,
    out: &mut Vec<ImageSymbol<'data>>,
) {
    if let Ok(Some(table)) = pe.symbols() {
        let sections = pe.sections();
        let mut i = 0;
        while let Some(s) = table.get(i) {
            i += 1 + s.aux_count();
            let Some((n, header)) = usize::try_from(s.section - 1)
                .ok()
                .and_then(|n| Some((n, sections.get(n)?)))
            else {
                continue;
            };
            let start = match laid_out {
                Some(addresses) => addresses.get(n).copied().unwrap_or(0),
                None => u64::from(header.virtual_address.get()),
            };
            // (In a section that isn't laid out, as debug information's.)
            if laid_out.is_some() && start == 0 {
                continue;
            }
            // External, static, and label symbols; not files, sections,
            // or functions' begin and end markers.
            use turbonop_coff::StorageClass;
            if !matches!(
                s.storage_class,
                StorageClass::EXTERNAL | StorageClass::STATIC
            ) || (s.storage_class == StorageClass::STATIC && s.value == 0 && s.aux_count() > 0)
            {
                continue;
            }
            let Some(name) = table.name(&s).filter(|n| !n.is_empty()) else {
                continue;
            };
            let code = s.kind >> 4 == 2;
            // (A compiler's own label within an object's code, as of a jump
            // table: of COFF's symbols, which have no sizes, it would end
            // the function it is in.)
            let executable = header.characteristics.get()
                & turbonop_coff::section_characteristics::MEM_EXECUTE
                != 0;
            if laid_out.is_some() && !code && executable && name.starts_with(b".L") {
                continue;
            }
            out.push(ImageSymbol {
                address: start.saturating_add(u64::from(s.value)),
                size: None,
                size_recorded: false,
                name,
                kind: if code {
                    SymbolKind::Function
                } else {
                    SymbolKind::Other
                },
                source: SymbolSource::SymbolTable,
                global: s.storage_class == turbonop_coff::StorageClass::EXTERNAL,
                weak: header.characteristics.get()
                    & turbonop_coff::section_characteristics::LNK_COMDAT
                    != 0,
            });
        }
    }
}

pub(crate) fn elf_symbols<'data>(
    elf: &turbonop_elf::Elf<'data>,
    laid_out: Option<&[u64]>,
) -> Vec<ImageSymbol<'data>> {
    let mut out = Vec::new();
    for table in elf
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
    {
        let source = if table.kind == SectionType::SYMTAB {
            SymbolSource::SymbolTable
        } else {
            SymbolSource::Exported
        };
        for s in elf.symbols_in(table) {
            // Defined in a section (not undefined, absolute, or common).
            // (A linked image's thread-local data is at an offset, not an
            // address; an object's is in a section, as anything else is.)
            if s.shndx == section_index::UNDEF
                || s.shndx >= section_index::LORESERVE
                || s.name.is_empty()
                || (s.kind == SymbolType::TLS && laid_out.is_none())
            {
                continue;
            }
            // (An object's is an offset in its section, which may not be laid
            // out, as debug information's isn't.)
            let start = laid_out.map(|a| a.get(s.shndx as usize).copied().unwrap_or(0));
            if start == Some(0) {
                continue;
            }
            // (ARM's mapping symbols mark code and data, naming nothing.)
            if s.name.starts_with(b"$") {
                continue;
            }
            let kind = match s.kind {
                // (An indirect function's value is its resolver's.)
                SymbolType::FUNC | SymbolType::GNU_IFUNC => SymbolKind::Function,
                SymbolType::OBJECT | SymbolType::TLS => SymbolKind::Data,
                SymbolType::NOTYPE if s.bind != SymbolBinding::LOCAL => SymbolKind::Other,
                _ => continue,
            };
            out.push(ImageSymbol {
                // (Thumb functions' addresses have their low bit set.)
                address: start.unwrap_or(0).saturating_add(
                    if kind == SymbolKind::Function
                        && elf.header().machine == turbonop_elf::Machine::ARM
                    {
                        s.value & !1
                    } else {
                        s.value
                    },
                ),
                size: (s.size > 0).then_some(s.size),
                size_recorded: s.size > 0,
                name: s.name,
                kind,
                source,
                global: s.bind != SymbolBinding::LOCAL,
                weak: !matches!(s.bind, SymbolBinding::LOCAL | SymbolBinding::GLOBAL),
            });
        }
    }
    out
}

pub(crate) fn macho_symbols<'data>(m: &turbonop_macho::MachO<'data>) -> Vec<ImageSymbol<'data>> {
    use turbonop_macho::nlist::N_EXT;
    let mut out = Vec::new();
    for s in m.symbols() {
        if !s.is_section_defined() || s.name.is_empty() {
            continue;
        }
        out.push(ImageSymbol {
            address: s.n_value,
            size: None,
            size_recorded: false,
            name: s.name,
            kind: SymbolKind::Other,
            source: SymbolSource::SymbolTable,
            global: s.n_type & N_EXT != 0,
            weak: s.n_desc & turbonop_macho::nlist::N_WEAK_DEF != 0,
        });
    }
    out
}

/// A module's functions, at their bodies (as DWARF's addresses are: see
/// `wasm::function_range`).
pub(crate) fn wasm_symbols<'data>(m: &turbonop_wasm::Module<'data>) -> Vec<ImageSymbol<'data>> {
    let mut out = Vec::new();
    let functions = m.functions();
    let first = functions.first().map_or(0, |f| f.index);
    let function = |index: u32| {
        index
            .checked_sub(first)
            .and_then(|i| functions.get(usize::try_from(i).ok()?))
    };
    // (Exported functions are global: seen from the host, by their export
    // names too.)
    /// An export's kind: a function.
    const EXPORT_FUNCTION: u8 = 0;
    let exports: Vec<turbonop_wasm::Export<'data>> = m
        .exports()
        .into_iter()
        .filter(|e| e.kind == EXPORT_FUNCTION)
        .collect();
    // (Their indexes, sorted: a module can export thousands.)
    let mut indexes: Vec<u32> = exports.iter().map(|e| e.index).collect();
    indexes.sort_unstable();
    let exported = |index: u32| indexes.binary_search(&index).is_ok();
    for n in m.names(turbonop_wasm::NAME_FUNCTION) {
        let Some((addr, size)) = function(n.index).and_then(|f| crate::wasm::function_range(m, f))
        else {
            continue;
        };
        out.push(ImageSymbol {
            address: addr,
            size: Some(size),
            size_recorded: true,
            name: n.name,
            kind: SymbolKind::Function,
            source: SymbolSource::Names,
            global: exported(n.index),
            weak: false,
        });
    }
    for e in &exports {
        let Some((addr, size)) = function(e.index).and_then(|f| crate::wasm::function_range(m, f))
        else {
            continue;
        };
        out.push(ImageSymbol {
            address: addr,
            size: Some(size),
            size_recorded: true,
            name: e.name,
            kind: SymbolKind::Function,
            source: SymbolSource::Exported,
            global: true,
            weak: false,
        });
    }
    // Exported globals that hold addresses in linear memory (wasm-ld's for
    // exported data, `__data_end`, `__heap_base`): data there. (A mutable
    // one, the stack pointer, holds no data's address.)
    /// An export's kind: a global.
    const EXPORT_GLOBAL: u8 = 3;
    if m.is_object() {
        out.extend(crate::wasm::object::symbols(m));
    } else {
        let globals = m.globals();
        for e in m.exports().into_iter().filter(|e| e.kind == EXPORT_GLOBAL) {
            let Some(g) = globals.iter().find(|g| g.index == e.index && !g.mutable) else {
                continue;
            };
            let at = match g.init {
                turbonop_wasm::Init::I32(v) => u64::from(v.cast_unsigned()),
                turbonop_wasm::Init::I64(v) => v.cast_unsigned(),
                _ => continue,
            };
            out.push(ImageSymbol {
                address: crate::wasm::WASM_MEMORY.wrapping_add(at),
                size: None,
                size_recorded: false,
                name: e.name,
                kind: SymbolKind::Data,
                source: SymbolSource::Exported,
                global: true,
                weak: false,
            });
        }
    }
    out
}
