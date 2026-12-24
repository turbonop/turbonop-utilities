//! What an image's exported symbols cost, and what hiding them would save
//! (see [`recommend`]): each export's entry in the dynamic symbol table,
//! its name, its hash entries, and its version (ELF), its share of the
//! exports trie (Mach-O), or its export address table entry, its name's
//! pointer and ordinal, and its name (PE), or its export section's entry,
//! and the functions kept for it alone (WebAssembly); and, in an ELF shared object, the library's calls
//! to its own exported functions, which go through the PLT (a PLT entry, a
//! GOT slot, and a relocation each) because another library might replace
//! them.
//!
//! Exports are measured from the image; whether one may be hidden isn't
//! (a library's API is what others import), except for what's never API:
//! a C++ library's inline functions and template instantiations (vague
//! linkage: weak definitions). The rest are hidable when the importers
//! given (the executables and libraries that load the image) don't import
//! them ([`Imports`]). (A WebAssembly module's may be its host's to call,
//! which no file shows: that is said.)

mod wasm;

use rustc_hash::FxHashSet;
use turbonop_image::ImageView;

use crate::recommend::{MIN_SAVING, Recommendation};
use turbonop_elf::{
    DynamicTag, Machine, SectionType, SymbolBinding, SymbolType, SymbolVisibility, section_index,
};

/// An exported symbol, and what it costs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export<'d> {
    /// Its (mangled) name, as importers name it (Mach-O's with its `_`).
    pub name: &'d [u8],
    /// The bytes its export costs: its symbol, name, hash, and version
    /// entries (ELF), or its share of the exports trie (Mach-O).
    pub table: u64,
    /// The bytes of the PLT entry, GOT slot, and relocation by which the
    /// library calls it (ELF; 0 if it doesn't).
    pub plt: u64,
    /// A function.
    pub function: bool,
    /// Its ordinal (PE's), by which an importer may import it instead of
    /// its name.
    pub ordinal: Option<u32>,
    /// Of vague linkage: a C++ inline function or template instantiation
    /// (a weak definition of an Itanium-mangled function).
    pub vague: bool,
}

/// What kind of image exports them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exporter {
    /// An ELF shared object or PIE (with a dynamic symbol table).
    ElfShared,
    /// A Mach-O dylib or bundle.
    MachOLibrary,
    /// A Mach-O executable (which exports its global symbols by default).
    MachOExecutable,
    /// A PE image with an export table (a DLL, usually).
    Pe,
    /// A WebAssembly module.
    Wasm,
}

/// An image's exports.
#[derive(Clone, Debug)]
pub struct Exports<'d> {
    pub exporter: Exporter,
    /// Its name as importers record it: an ELF `DT_SONAME` (or else the
    /// file name), a Mach-O install name (if any).
    pub name: Option<&'d [u8]>,
    pub list: Vec<Export<'d>>,
    /// A WebAssembly module's functions' calls.
    calls: Option<wasm::Calls<'d>>,
}

/// The JUMP_SLOT relocation type of `machine`.
fn jump_slot_type(machine: Machine) -> Option<u32> {
    use turbonop_elf::relocation::*;
    Some(match machine {
        Machine::X86_64 => x86_64::R_X86_64_JUMP_SLOT,
        Machine::I386 => i386::R_386_JUMP_SLOT,
        Machine::AARCH64 => aarch64::R_AARCH64_JUMP_SLOT,
        Machine::ARM => arm::R_ARM_JUMP_SLOT,
        Machine::RISCV => riscv::R_RISCV_JUMP_SLOT,
        Machine::PPC64 => ppc64::R_PPC64_JMP_SLOT,
        _ => return None,
    })
}

/// Symbols every ELF shared object defines that its linker makes, which
/// hiding the rest leaves (or which aren't API either way).
fn linker_defined(name: &[u8]) -> bool {
    matches!(
        name,
        b"_init"
            | b"_fini"
            | b"_edata"
            | b"_end"
            | b"__bss_start"
            | b"_DYNAMIC"
            | b"_GLOBAL_OFFSET_TABLE_"
    )
}

/// An image's exports, if it's an ELF shared object (or PIE) with a
/// dynamic symbol table, a Mach-O image with an exports trie, a PE image
/// with an export table, or a WebAssembly module (without those its host
/// uses by convention: its memory, `_start`, ...).
pub fn exports<'d>(image: &turbonop_image::AnyImage<'d>) -> Option<Exports<'d>> {
    if image.elf().is_some() {
        // (An object has no dynamic symbols to export.)
        return image.elf_image().and_then(elf_exports);
    }
    if image.macho().is_some() {
        // (An object has no exports trie.)
        return image.macho_image().and_then(macho_exports);
    }
    if let Some(pe) = image.pe() {
        return pe_exports(image, pe);
    }
    if let Some(m) = image.wasm() {
        return wasm::exports(m);
    }
    None
}

/// A PE image's exports: each one's export address table entry, its
/// name's pointer and ordinal table entries, and its name (forwarders
/// aside: another DLL's).
fn pe_exports<'d>(
    image: &turbonop_image::AnyImage<'d>,
    pe: &turbonop_pe_image::ImageFile<'d>,
) -> Option<Exports<'d>> {
    use turbonop_pe_image::exports::ExportTarget;
    let table = pe.exports()?;
    let code: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| s.flags.contains(turbonop_image::SectionFlags::CODE))
        .filter_map(|s| Some((s.address, s.end()?)))
        .collect();
    let list = table
        .iter()
        .filter_map(|e| {
            let ExportTarget::Rva(rva) = e.target else {
                return None;
            };
            let at = u64::from(rva.0);
            // (By ordinal alone: its address entry. By name: its name, a
            // pointer to it, and an ordinal entry too.)
            let cost = 4 + e.name.map_or(0, |n| 4 + 2 + n.len() as u64 + 1);
            Some(Export {
                name: e.name.unwrap_or_default(),
                table: cost,
                plt: 0,
                function: code.iter().any(|&(s, end)| at >= s && at < end),
                ordinal: Some(e.ordinal),
                vague: false,
            })
        })
        .collect();
    Some(Exports {
        exporter: Exporter::Pe,
        name: table.dll_name(),
        list,
        calls: None,
    })
}

fn elf_exports<'d>(image: &turbonop_elf_image::ImageFile<'d>) -> Option<Exports<'d>> {
    let elf = image.elf();
    let sections = elf.sections();
    let dynsym = sections.iter().find(|s| s.kind == SectionType::DYNSYM)?;
    let symbols = elf.symbols_in(dynsym);
    let word: u64 = if elf.class() == turbonop_elf::Class::Elf64 {
        8
    } else {
        4
    };
    let entry = if dynsym.entsize != 0 {
        dynsym.entsize
    } else {
        3 * word
    };
    let defined = symbols
        .iter()
        .filter(|s| s.shndx != section_index::UNDEF)
        .count() as u64;
    let size_of = |kind: SectionType| {
        sections
            .iter()
            .find(|s| s.kind == kind)
            .map_or(0, |s| s.size)
    };
    let versym = if size_of(SectionType::GNU_VERSYM) > 0 {
        2
    } else {
        0
    };
    // Each defined symbol's share of .gnu.hash (its chain word, and the
    // buckets and Bloom filter among them); each symbol's of .hash.
    let gnu_hash = size_of(SectionType::GNU_HASH);
    let sysv_hash = size_of(SectionType::HASH);
    let share = |total: u64, count: u64| total.checked_div(count).unwrap_or(0);
    let hash = share(gnu_hash, defined) + share(sysv_hash, symbols.len() as u64);
    // The library's calls to its own exported functions: JUMP_SLOT
    // relocations of symbols it defines, each with its share of the PLT
    // (.plt, and .plt.sec with IBT), a GOT slot, and the relocation.
    let mut plt_of: rustc_hash::FxHashMap<u32, u64> = rustc_hash::FxHashMap::default();
    if let Some(jump) = jump_slot_type(elf.header().machine) {
        let plt_size: u64 = sections
            .iter()
            .filter(|s| {
                s.kind == SectionType::PROGBITS && (s.name == b".plt" || s.name == b".plt.sec")
            })
            .map(|s| s.size)
            .sum();
        let mut slots: Vec<(u32, u64)> = Vec::new();
        for s in sections
            .iter()
            .filter(|s| (s.kind == SectionType::RELA || s.kind == SectionType::REL) && s.is_alloc())
        {
            let rel = if s.entsize != 0 {
                s.entsize
            } else if s.kind == SectionType::RELA {
                3 * word
            } else {
                2 * word
            };
            for r in elf.relocations_in(s) {
                if r.kind == jump {
                    slots.push((r.symbol, rel));
                }
            }
        }
        let plt_share = share(plt_size, slots.len() as u64);
        for (sym, rel) in slots {
            let Some(s) = symbols.get(sym as usize) else {
                continue;
            };
            if s.shndx != section_index::UNDEF && s.visibility == SymbolVisibility::DEFAULT {
                *plt_of.entry(sym).or_default() += plt_share + word + rel;
            }
        }
    }
    let list = symbols
        .iter()
        .filter(|s| {
            s.shndx != section_index::UNDEF
                && matches!(
                    s.bind,
                    SymbolBinding::GLOBAL | SymbolBinding::WEAK | SymbolBinding::GNU_UNIQUE
                )
                && matches!(
                    s.visibility,
                    SymbolVisibility::DEFAULT | SymbolVisibility::PROTECTED
                )
                && !s.name.is_empty()
                && !linker_defined(s.name)
        })
        .map(|s| {
            let function = matches!(s.kind, SymbolType::FUNC | SymbolType::GNU_IFUNC);
            Export {
                name: s.name,
                table: entry + s.name.len() as u64 + 1 + versym + hash,
                plt: u32::try_from(s.index)
                    .ok()
                    .and_then(|i| plt_of.get(&i).copied())
                    .unwrap_or(0),
                function,
                ordinal: None,
                vague: function && s.bind == SymbolBinding::WEAK && s.name.starts_with(b"_Z"),
            }
        })
        .collect();
    let dynamic = image.dynamic();
    let name = dynamic
        .iter()
        .find(|d| d.tag == DynamicTag::SONAME)
        .and_then(|d| dynstr(elf, sections, d.value));
    Some(Exports {
        exporter: Exporter::ElfShared,
        name,
        list,
        calls: None,
    })
}

/// The string at `offset` in the dynamic string table.
fn dynstr<'d>(
    elf: &turbonop_elf::Elf<'d>,
    sections: &[turbonop_elf::Section<'d>],
    offset: u64,
) -> Option<&'d [u8]> {
    let s = sections.iter().find(|s| s.name == b".dynstr")?;
    let data = elf.section_data(s).get(usize::try_from(offset).ok()?..)?;
    Some(&data[..data.iter().position(|&b| b == 0)?])
}

fn macho_exports<'d>(m: &turbonop_macho_image::ImageFile<'d>) -> Option<Exports<'d>> {
    use turbonop_macho::{FileType, nlist, section_flags};
    use turbonop_macho_image::fixups::EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION;
    let trie = m.export_trie();
    if trie.is_empty() {
        return None;
    }
    let exporter = match m.header().filetype {
        FileType::EXECUTE => Exporter::MachOExecutable,
        FileType::DYLIB | FileType::BUNDLE => Exporter::MachOLibrary,
        _ => return None,
    };
    let exports = m.exports();
    // Names are borrowed from the symbol table (the trie's are built).
    let names: rustc_hash::FxHashMap<&[u8], (&'d [u8], u8)> = m
        .symbols()
        .into_iter()
        .filter(|s| s.is_section_defined() && s.n_type & nlist::N_EXT != 0)
        .map(|s| (s.name, (s.name, s.n_sect)))
        .collect();
    let code: FxHashSet<u8> = m
        .sections()
        .iter()
        .filter(|s| {
            s.flags
                & (section_flags::S_ATTR_PURE_INSTRUCTIONS
                    | section_flags::S_ATTR_SOME_INSTRUCTIONS)
                != 0
        })
        .filter_map(|s| u8::try_from(s.index + 1).ok())
        .collect();
    let share = trie.len() as u64 / exports.len().max(1) as u64;
    let list = exports
        .iter()
        .filter(|e| e.reexport.is_none() && e.name != b"__mh_execute_header")
        .filter_map(|e| {
            let &(name, sect) = names.get(e.name.as_slice())?;
            let function = code.contains(&sect);
            Some(Export {
                name,
                table: share,
                plt: 0,
                function,
                ordinal: None,
                vague: function
                    && e.flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0
                    && name.starts_with(b"__Z"),
            })
        })
        .collect();
    let name = m.install_name();
    Some(Exports {
        exporter,
        name,
        list,
        calls: None,
    })
}

/// What importers import of an image: the names the executables and
/// libraries that load it leave undefined.
#[derive(Clone, Debug, Default)]
pub struct Imports {
    /// The importers read (those that load the image).
    pub importers: usize,
    /// The names they import (as they name them).
    pub names: FxHashSet<Vec<u8>>,
}

/// What an importer (`data`, an image of the same format) imports of the
/// image that exports `exports`, named `name`: see [`imports_of`]. A
/// WebAssembly module's importers are those that import from a module of its
/// name, or anything of a name it exports: the names its host gives modules
/// aren't in any file.
pub fn imports_from(
    data: &[u8],
    exports: &Exports<'_>,
    name: Option<&[u8]>,
) -> Option<Vec<Vec<u8>>> {
    if exports.exporter != Exporter::Wasm {
        return imports_of(data, name);
    }
    let image = turbonop_image::AnyImage::parse(data).ok()?;
    wasm::imports_from(image.wasm()?, exports, name)
}

/// What an importer (`data`, an ELF or Mach-O image) imports of the image
/// named `name` (its `DT_SONAME` or install name, or file name): its
/// undefined symbols, if it loads that image (`DT_NEEDED`, a Mach-O
/// dylib command), or any image when `name` is `None`.
pub fn imports_of(data: &[u8], name: Option<&[u8]>) -> Option<Vec<Vec<u8>>> {
    let image = turbonop_image::AnyImage::parse(data).ok()?;
    let base = |p: &[u8]| -> Vec<u8> {
        p.rsplit(|&c| c == b'/' || c == b'\\')
            .next()
            .unwrap_or(p)
            .to_vec()
    };
    if let Some(elf) = image.elf() {
        let sections = elf.sections();
        if let Some(want) = name {
            // (An object needs none.)
            let needed = image
                .libraries()
                .iter()
                .any(|l| l.name == want || base(l.name) == base(want));
            if !needed {
                return None;
            }
        }
        let dynsym = sections.iter().find(|s| s.kind == SectionType::DYNSYM)?;
        return Some(
            elf.symbols_in(dynsym)
                .into_iter()
                .filter(|s| s.shndx == section_index::UNDEF && !s.name.is_empty())
                .map(|s| s.name.to_vec())
                .collect(),
        );
    }
    if let Some(m) = image.macho() {
        use turbonop_macho::{SymbolType, nlist};
        if let Some(want) = name {
            // (An object links nothing.)
            let loads = image
                .libraries()
                .iter()
                .any(|l| l.name == want || base(l.name) == base(want));
            if !loads {
                return None;
            }
        }
        return Some(
            m.symbols()
                .into_iter()
                .filter(|s| {
                    !s.is_stab()
                        && SymbolType::from_n_type(s.n_type) == SymbolType::UNDF
                        && s.n_type & nlist::N_EXT != 0
                })
                .filter(|s| !s.name.is_empty())
                .map(|s| s.name.to_vec())
                .collect(),
        );
    }
    if let Some(pe) = image.pe() {
        // Its imports of the DLL (delay-loaded too), by name, or by
        // ordinal (`#n`).
        use turbonop_pe_image::imports::ImportName;
        let wanted =
            |dll: &[u8]| name.is_none_or(|want| base(dll).eq_ignore_ascii_case(&base(want)));
        let mut out = Vec::new();
        let mut loads = false;
        let mut take = |import: ImportName<'_>| match import {
            ImportName::Name { name, .. } => out.push(name.to_vec()),
            ImportName::Ordinal(o) => out.push(format!("#{o}").into_bytes()),
        };
        for dll in pe.imports().filter(|d| wanted(d.name)) {
            loads = true;
            dll.thunks().for_each(|t| take(t.import));
        }
        for dll in pe.delay_imports().filter(|d| wanted(d.name)) {
            loads = true;
            dll.thunks().for_each(|t| take(t.import));
        }
        return loads.then_some(out);
    }
    None
}

/// The recommendations an image's exports make (each saving at least
/// [`MIN_SAVING`] bytes; names demangled by `name`):
///
/// - `vague-linkage`: its exported template instantiations and inline
///   functions (`-fvisibility=hidden`; `-fvisibility-inlines-hidden` hides
///   only inline member functions, and the image doesn't say which are
///   which), their entries and the
///   library's calls to them through the PLT.
/// - `bsymbolic`: an ELF library's calls to its other exported functions
///   through the PLT (`-Bsymbolic-functions`, `-fno-semantic-interposition`).
/// - `visibility`: the rest of its exports, those `imports` (if given)
///   don't name (`-fvisibility=hidden`, a version script, or an exported
///   symbols list); for a Mach-O executable, which exports its global
///   symbols by default, all of them unless given; for a WebAssembly
///   module, with the functions kept for them alone.
pub fn recommend(
    exports: &Exports<'_>,
    imports: Option<&Imports>,
    name: &dyn Fn(&[u8]) -> String,
) -> Vec<Recommendation> {
    let mut out = Vec::new();
    let elf = exports.exporter == Exporter::ElfShared;
    let examples = |list: &[&Export<'_>], cost: &dyn Fn(&Export<'_>) -> u64| {
        let mut v: Vec<(String, u64)> = list.iter().map(|e| (name(e.name), cost(e))).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v
    };
    // Inline functions and template instantiations.
    let vague: Vec<&Export<'_>> = exports.list.iter().filter(|e| e.vague).collect();
    let all = |e: &Export<'_>| e.table + e.plt;
    let saving: u64 = vague.iter().map(|e| all(e)).sum();
    if saving >= MIN_SAVING {
        let calls = vague.iter().filter(|e| e.plt > 0).count();
        out.push(Recommendation {
            kind: "vague-linkage",
            advice: format!(
                "compile with -fvisibility=hidden, marking its API visible (-fvisibility-inlines-hidden hides only inline member functions): it exports {} template instantiations and inline functions, which importers make their own copies of{}",
                vague.len(),
                if calls > 0 {
                    format!(", and {calls} of them called through the PLT")
                } else {
                    String::new()
                }
            ),
            saving,
            examples: examples(&vague, &all),
        });
    }
    // Calls through the PLT to the library's other exports.
    if elf {
        let called: Vec<&Export<'_>> = exports
            .list
            .iter()
            .filter(|e| !e.vague && e.plt > 0)
            .collect();
        let saving: u64 = called.iter().map(|e| e.plt).sum();
        if saving >= MIN_SAVING {
            out.push(Recommendation {
                kind: "bsymbolic",
                advice: format!(
                    "link with -Wl,-Bsymbolic-functions (or compile with -fno-semantic-interposition): it calls {} of its own exported functions through the PLT, as if another library might replace them",
                    called.len()
                ),
                saving,
                examples: examples(&called, &|e| e.plt),
            });
        }
    }
    // The rest, unless imported.
    let executable = exports.exporter == Exporter::MachOExecutable;
    if imports.is_some() || executable {
        // (A PE export imported by ordinal is imported too.)
        let imported = |i: &Imports, e: &Export<'_>| {
            (!e.name.is_empty() && i.names.contains(e.name))
                || e.ordinal
                    .is_some_and(|o| i.names.contains(format!("#{o}").as_bytes()))
        };
        let hidable: Vec<&Export<'_>> = exports
            .list
            .iter()
            .filter(|e| !e.vague && imports.is_none_or(|i| !imported(i, e)))
            .collect();
        // (And what a WebAssembly module's linker would drop with them.)
        let mut examples = examples(&hidable, &|e| e.table);
        let kept = exports.calls.as_ref().map(|c| c.kept_for(&hidable));
        let dropped = kept.as_ref().map_or(0, Vec::len);
        if let Some(kept) = kept {
            let mut sizes: rustc_hash::FxHashMap<String, u64> = examples.into_iter().collect();
            for (function, size) in kept {
                *sizes.entry(name(&function)).or_default() += size;
            }
            examples = sizes.into_iter().collect();
        }
        examples.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        let saving: u64 = examples.iter().map(|e| e.1).sum();
        if saving >= MIN_SAVING {
            let by = |i: &Imports| match i.importers {
                0 => "any importer (none of those given loads it)".to_string(),
                1 => "the importer given".to_string(),
                n => format!("any of the {n} importers given"),
            };
            let advice = match (exports.exporter, imports) {
                (Exporter::MachOExecutable, None) => Some(format!(
                    "link with -Wl,-no_exported_symbols (or compile with -fvisibility=hidden): an executable exports its global symbols, {} here, which only plugins it loads could use",
                    hidable.len()
                )),
                (Exporter::Pe, Some(i)) => Some(format!(
                    "stop exporting what isn't imported (its __declspec(dllexport), or its .def file's EXPORTS entry): {} exports aren't imported by {}",
                    hidable.len(),
                    by(i)
                )),
                (Exporter::Wasm, Some(i)) => Some(format!(
                    "stop exporting what isn't imported (wasm-ld's --export and --export-dynamic, or export_name attributes; in Rust, #[no_mangle]), if its host doesn't use it either, which no file shows: {} exports aren't imported by {}{}",
                    hidable.len(),
                    by(i),
                    match dropped {
                        0 => String::new(),
                        1 => ", and 1 function is there for them alone".to_string(),
                        n => format!(", and {n} functions are there for them alone"),
                    }
                )),
                (Exporter::ElfShared, Some(i)) => Some(format!(
                    "compile with -fvisibility=hidden, marking what's imported visible (or link with a version script exporting only it): {} exported symbols aren't imported by {}",
                    hidable.len(),
                    by(i)
                )),
                (_, Some(i)) => Some(format!(
                    "compile with -fvisibility=hidden, marking what's imported visible (or link with -Wl,-exported_symbols_list): {} exported symbols aren't imported by {}",
                    hidable.len(),
                    by(i)
                )),
                // (Only an executable's are judged without importers.)
                (_, None) => None,
            };
            if let Some(advice) = advice {
                out.push(Recommendation {
                    kind: "visibility",
                    advice,
                    saving,
                    examples,
                });
            }
        }
    }
    out
}
