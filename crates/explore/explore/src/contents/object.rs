//! An object's symbols and relocations, as its own tables have them.

use rustc_hash::FxHashMap;
use turbonop_coff::relocation::name as coff_relocation;
use turbonop_demangle::Demangler;
use turbonop_image::{AnyImage, ImageView, wasm_function_range};
use turbonop_object::{
    Definition, Machine, ObjectSymbol, ObjectView, RelocationTarget, SectionNumber, SymbolKind,
};
use turbonop_object_any::AnyObject;
use turbonop_wasm::{LinkingSymbol, Module, SECTION_CODE};

use super::{Address, Contents, Parts, Relocation, Symbol, names, text};

/// Adds what `parts` asks for of the object `image` to `out`, which has its
/// sections already, if they, or its relocations, are asked for.
pub(super) fn fill(image: &AnyImage<'_>, parts: Parts, out: &mut Contents) {
    if let Some(module) = image.wasm() {
        return webassembly(image, module, parts, out);
    }
    match image {
        AnyImage::CoffObject(o) => native(image, o.file(), parts, out),
        AnyImage::ElfObject(o) => native(image, o.file(), parts, out),
        AnyImage::MachOObject(o) => native(image, o.file(), parts, out),
        _ if !parts.symbols => {}
        // (Bitcode's are its symbol table's; without one, what its module
        // defines.)
        _ => match AnyObject::parse(image.data()) {
            Ok(object) => out.symbols = Some(symbols(image, &object)),
            Err(_) => {
                let mut defined = super::symbols(image);
                for s in &mut defined {
                    s.state = super::state_word(Definition::Intermediate);
                    s.address = None;
                }
                out.symbols = Some(defined);
            }
        },
    }
}

fn native<'d, O: ObjectView<'d>>(
    image: &AnyImage<'d>,
    object: &O,
    parts: Parts,
    out: &mut Contents,
) {
    if parts.symbols {
        out.symbols = Some(symbols(image, object));
    }
    if !parts.relocations {
        return;
    }
    // (By what relocations number them by.)
    let linked: FxHashMap<usize, &[u8]> = object
        .symbols()
        .map(|s| (s.index, named(image, &s)))
        .collect();
    for section in out.sections.iter_mut().flatten() {
        let Ok(number) = u32::try_from(section.number) else {
            continue;
        };
        let all = object.relocations(SectionNumber(number));
        if all.is_empty() {
            continue;
        }
        let one = |r: turbonop_object::ObjectRelocation| {
            let mut out = Relocation {
                offset: Some(r.offset),
                kind: relocation_type(object.machine(), r.kind),
                addend: r.addend,
                ..Relocation::default()
            };
            match r.target {
                RelocationTarget::Symbol(i) => out.symbol = linked.get(&i).map(|n| text(n)),
                RelocationTarget::Section(n) => {
                    out.section = section_at(image, n).map(super::section_name);
                }
                RelocationTarget::Address(a) => out.target = Some(Address(a)),
                RelocationTarget::None => {}
            }
            out
        };
        section.relocations = Some(all.into_iter().map(one).collect());
    }
}

fn section_at<'i, 'd>(
    image: &'i AnyImage<'d>,
    number: SectionNumber,
) -> Option<&'i turbonop_image::Section<'d>> {
    let i = usize::try_from(number.0.checked_sub(1)?).ok()?;
    image.sections().get(i)
}

/// A symbol's name: a section's own, if its symbol has none (ELF's).
fn named<'d>(image: &AnyImage<'d>, symbol: &ObjectSymbol<'d>) -> &'d [u8] {
    match symbol.definition {
        Definition::Section(n) if symbol.name.is_empty() && symbol.kind == SymbolKind::Section => {
            section_at(image, n).map_or(symbol.name, |s| s.name)
        }
        _ => symbol.name,
    }
}

/// A relocation's type, by its name; its number, if it has none.
fn relocation_type(machine: Machine, kind: u32) -> String {
    let name = match machine {
        Machine::Coff(m) => u16::try_from(kind)
            .ok()
            .and_then(|kind| coff_relocation(turbonop_coff::Machine(m), kind))
            .map(str::to_string),
        Machine::Elf(m) => turbonop_elf::relocation_name(turbonop_elf::Machine(m), kind),
        Machine::MachO { cputype, .. } => u8::try_from(kind)
            .ok()
            .and_then(|kind| {
                turbonop_macho::relocation_name(turbonop_macho::CpuType(cputype), kind)
            })
            .map(str::to_string),
        Machine::Bitcode => None,
    };
    name.unwrap_or_else(|| format!("{kind:#x}"))
}

fn symbols<'d, O: ObjectView<'d>>(image: &AnyImage<'d>, object: &O) -> Vec<Symbol> {
    let mut demangler = Demangler::new();
    let one = |s: ObjectSymbol<'d>| {
        let (name, mangled) = names(&mut demangler, named(image, &s), image.symbol_prefix());
        let mut out = Symbol {
            name,
            mangled,
            kind: match s.kind {
                SymbolKind::Function => "function",
                SymbolKind::Data => "data",
                SymbolKind::Section => "section",
                SymbolKind::File => "file",
                SymbolKind::Tls => "thread-local",
                SymbolKind::Debug => "debug",
                SymbolKind::Other => "other",
            },
            binding: super::binding_word(s.binding),
            state: super::state_word(s.definition),
            size: (s.size > 0).then_some(s.size),
            ..Symbol::default()
        };
        match s.definition {
            Definition::Section(n) => {
                out.section_number = usize::try_from(n.0).ok();
                // (A Mach-O symbol's value is an address, its section's too.)
                let start = match object.machine() {
                    Machine::MachO { .. } => section_at(image, n).map_or(0, |s| s.address),
                    _ => 0,
                };
                out.offset = s.value.checked_sub(start);
            }
            Definition::Common { size, .. } => out.size = Some(size),
            _ => {}
        }
        out
    };
    object.symbols().map(one).collect()
}

/// `WASM_SYM_BINDING_WEAK`.
const WEAK: u32 = 1;
/// `WASM_SYM_BINDING_LOCAL`.
const LOCAL: u32 = 2;
/// `WASM_SYM_TLS`.
const THREAD_LOCAL: u32 = 0x100;
/// `WASM_SYM_ABSOLUTE`.
const ABSOLUTE: u32 = 0x200;

/// A WebAssembly object's.
fn webassembly(image: &AnyImage<'_>, module: &Module<'_>, parts: Parts, out: &mut Contents) {
    let all = module.linking_symbols();
    // (Each kind of import is numbered by itself, before what is defined.)
    let mut counts: FxHashMap<u8, u32> = FxHashMap::default();
    let mut imported: FxHashMap<(u8, u32), &[u8]> = FxHashMap::default();
    for i in module.imports() {
        let next = counts.entry(i.kind).or_default();
        imported.insert((i.kind, *next), i.field);
        *next = next.saturating_add(1);
    }
    let linked = |s: &LinkingSymbol<'_>| -> String {
        // (An undefined one's is its import's, if it has none of its own.)
        let name = s.name.or_else(|| match s.kind {
            turbonop_wasm::SYMBOL_SECTION => module
                .sections()
                .get(usize::try_from(s.index).ok()?)
                .map(|s| s.name),
            kind => imported.get(&(import_kind(kind), s.index)).copied(),
        });
        name.map(text).unwrap_or_default()
    };
    if parts.symbols {
        let functions: FxHashMap<u32, turbonop_wasm::Piece> = module
            .functions()
            .into_iter()
            .map(|f| (f.index, f))
            .collect();
        let code = module.sections().iter().position(|s| s.id == SECTION_CODE);
        // (An object's segments are sections after its own.)
        let own = module.sections().len();
        let segments = module.data_segments().len();
        let segments_known = image.sections().len() == own + segments;
        let mut demangler = Demangler::new();
        let one = |s: &LinkingSymbol<'_>| {
            let (name, mangled) = names(&mut demangler, linked(s).as_bytes(), "");
            let is_defined = s.flags & turbonop_wasm::SYMBOL_UNDEFINED == 0;
            let mut out = Symbol {
                name,
                mangled,
                kind: match s.kind {
                    _ if s.flags & THREAD_LOCAL != 0 => "thread-local",
                    turbonop_wasm::SYMBOL_FUNCTION => "function",
                    turbonop_wasm::SYMBOL_DATA => "data",
                    turbonop_wasm::SYMBOL_GLOBAL => "global",
                    turbonop_wasm::SYMBOL_SECTION => "section",
                    turbonop_wasm::SYMBOL_TAG => "tag",
                    turbonop_wasm::SYMBOL_TABLE => "table",
                    _ => "other",
                },
                binding: match s.flags & (WEAK | LOCAL) {
                    0 => "global",
                    WEAK => "weak",
                    LOCAL => "local",
                    _ => "other",
                },
                state: match s.flags {
                    _ if !is_defined => "undefined",
                    f if f & ABSOLUTE != 0 => "absolute",
                    _ => "defined",
                },
                ..Symbol::default()
            };
            if let Some((segment, offset, size)) = s.data.filter(|_| is_defined) {
                let segment = usize::try_from(segment).ok().filter(|_| segments_known);
                out.section_number = segment.and_then(|n| n.checked_add(own + 1));
                out.offset = Some(offset);
                out.size = Some(size);
            } else if s.kind == turbonop_wasm::SYMBOL_FUNCTION
                && is_defined
                && let Some(f) = functions.get(&s.index)
                && let Some((at, size)) = wasm_function_range(module, f)
            {
                out.section_number = code.map(|i| i + 1);
                out.offset = Some(at);
                out.size = Some(size);
            } else if s.kind == turbonop_wasm::SYMBOL_SECTION {
                out.section_number = usize::try_from(s.index).ok().and_then(|i| i.checked_add(1));
                out.offset = Some(0);
            }
            out
        };
        out.symbols = Some(all.iter().map(one).collect());
    }
    if !parts.relocations {
        return;
    }
    for (section, relocations) in module.relocations() {
        let i = usize::try_from(section).ok();
        let Some(section) = i.and_then(|i| out.sections.as_mut()?.get_mut(i)) else {
            continue;
        };
        let one = |r: turbonop_wasm::Relocation| {
            let name = turbonop_wasm::relocation_name(r.kind);
            // (A type's index is no symbol's.)
            let of_type = name == Some("R_WASM_TYPE_INDEX_LEB");
            let symbol = usize::try_from(r.index).ok().and_then(|i| all.get(i));
            Relocation {
                offset: Some(r.offset),
                kind: name.map_or_else(|| format!("{:#x}", r.kind), str::to_string),
                symbol: symbol.filter(|_| !of_type).map(linked),
                addend: r.addend,
                ..Relocation::default()
            }
        };
        section.relocations = Some(relocations.into_iter().map(one).collect());
    }
}

/// The kind of import that an undefined symbol of `kind` is.
fn import_kind(kind: u8) -> u8 {
    match kind {
        turbonop_wasm::SYMBOL_TABLE => 1,
        turbonop_wasm::SYMBOL_GLOBAL => 3,
        turbonop_wasm::SYMBOL_TAG => 4,
        // (A function's.)
        _ => 0,
    }
}
