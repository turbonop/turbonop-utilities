//! A WebAssembly object's symbols, and what its relocations refer to, as
//! `turbonop-object-placed` says of other formats' objects. None is applied:
//! an object's code and data hold the addresses of what it defines already,
//! where it lays its data out.
//!
//! Evidence: `turbonop-program`'s `alike` test (CI) finds the same references
//! in three objects of one C program (wasm32, position-independent, and
//! wasm64) as in its ELF, COFF, and Mach-O ones; those of the first were read
//! beside `llvm-objdump -r`'s. References to thread-local data and through
//! imported globals follow the tool conventions' document of relocations, and
//! only the latter have a fixture.

use alloc::vec::Vec;

use rustc_hash::FxHashMap;
use turbonop_object_placed::{PlacedSymbol, Placement, Reference, ReferenceKind};
use turbonop_wasm::{
    LinkingSymbol, Module, SECTION_CODE, SECTION_DATA, SYMBOL_DATA, SYMBOL_FUNCTION,
};

use super::{WASM_MEMORY, function_addresses, function_range, placed_segments};
use crate::{ImageSymbol, SymbolKind, SymbolSource};

/// How far apart undefined symbols are laid out, and the boundary the first
/// is on: as in other formats' placements.
const APART: u64 = 64;
const AFTER: u64 = 0x1_0000;

/// A symbol another object may define too.
const WEAK: u32 = 1;
/// A symbol visible in its object alone.
const LOCAL: u32 = 2;

/// An object of several, by where it is laid out.
struct Part<'m, 'data> {
    base: u64,
    module: &'m Module<'data>,
    symbols: Vec<LinkingSymbol<'data>>,
    /// Where each symbol is, if the object defines it.
    addresses: Vec<Option<u64>>,
}

impl<'m, 'data> Part<'m, 'data> {
    fn new(base: u64, module: &'m Module<'data>) -> Self {
        let functions: FxHashMap<u32, u64> = function_addresses(module).collect();
        let segments: FxHashMap<u32, u64> = placed_segments(module)
            .iter()
            .map(|p| (p.index, p.address))
            .collect();
        let symbols = module.linking_symbols();
        let address = |s: &LinkingSymbol<'_>| {
            let at = match s.kind {
                SYMBOL_FUNCTION => *functions.get(&s.index)?,
                SYMBOL_DATA => {
                    let (segment, offset, _) = s.data?;
                    segments.get(&segment)?.wrapping_add(offset)
                }
                _ => return None,
            };
            Some(at.wrapping_add(base))
        };
        Self {
            base,
            module,
            addresses: symbols.iter().map(address).collect(),
            symbols,
        }
    }

    /// Its symbols' names: an undefined function's, its import's.
    fn names(&self) -> Vec<Option<&'data [u8]>> {
        let imports = self.module.imports();
        let functions: Vec<&[u8]> = imports
            .iter()
            .filter(|i| i.kind == 0)
            .map(|i| i.field)
            .collect();
        let of = |s: &LinkingSymbol<'data>| match (s.name, s.kind) {
            (None, SYMBOL_FUNCTION) => functions.get(s.index as usize).copied(),
            (name, _) => name,
        };
        self.symbols.iter().map(of).collect()
    }

    /// Where what it lays out ends.
    fn end(&self) -> u64 {
        let segments = placed_segments(self.module);
        let ends = segments.iter().map(|p| p.address.saturating_add(p.size));
        self.base
            .saturating_add(ends.max().unwrap_or(0).max(WASM_MEMORY))
    }

    /// Adds what its relocations refer to, its symbols being where
    /// `addresses` says.
    fn references(&self, addresses: &[Option<u64>], out: &mut Vec<Reference>) {
        let segments = placed_segments(self.module);
        for (section, relocations) in self.module.relocations() {
            let Some(s) = self.module.sections().get(section as usize) else {
                continue;
            };
            let place = |offset: u64| match s.id {
                SECTION_CODE => Some(offset),
                SECTION_DATA => {
                    let at = s.contents_offset.checked_add(offset)?;
                    let of = |p: &&super::Placed| {
                        at.checked_sub(p.file_offset).is_some_and(|o| o < p.size)
                    };
                    let i = segments.partition_point(|p| p.file_offset <= at);
                    let p = segments.get(i.checked_sub(1)?).filter(of)?;
                    p.address.checked_add(at - p.file_offset)
                }
                // (What is of no address: DWARF's.)
                _ => None,
            };
            for r in relocations {
                let (Some(kind), Some(address)) = (reference_kind(r.kind), place(r.offset)) else {
                    continue;
                };
                let Some(&Some(symbol)) = addresses.get(r.index as usize) else {
                    continue;
                };
                out.push(Reference {
                    address: address.wrapping_add(self.base),
                    kind,
                    symbol: Some(symbol),
                    target: Some(symbol.wrapping_add_signed(r.addend.unwrap_or(0))),
                });
            }
        }
    }
}

/// The functions and data an object defines, as its symbol table has them.
pub(crate) fn symbols<'data>(module: &Module<'data>) -> Vec<ImageSymbol<'data>> {
    let sizes: FxHashMap<u64, u64> = module
        .functions()
        .iter()
        .filter_map(|f| function_range(module, f))
        .collect();
    let part = Part::new(0, module);
    let all = part.symbols.iter().zip(&part.addresses);
    all.filter_map(|(s, address)| {
        let address = (*address)?;
        let (kind, size) = match s.data {
            Some((_, _, size)) => (SymbolKind::Data, size),
            None => (SymbolKind::Function, *sizes.get(&address)?),
        };
        Some(ImageSymbol {
            address,
            size: Some(size),
            size_recorded: true,
            name: s.name?,
            kind,
            source: SymbolSource::SymbolTable,
            global: s.flags & LOCAL == 0,
            weak: s.flags & WEAK != 0,
        })
    })
    .collect()
}

/// What is at the place of a relocation of the type `R_WASM_*` numbered
/// `kind`, if it is of a function or data. (A function's pointer is its place
/// in a table, which stands for it.)
fn reference_kind(kind: u8) -> Option<ReferenceKind> {
    Some(match turbonop_wasm::relocation_name(kind)? {
        "R_WASM_TABLE_INDEX_I32" | "R_WASM_MEMORY_ADDR_I32" => ReferenceKind::Address(4),
        "R_WASM_TABLE_INDEX_I64" | "R_WASM_MEMORY_ADDR_I64" => ReferenceKind::Address(8),
        "R_WASM_MEMORY_ADDR_LOCREL_I32" => ReferenceKind::Distance(4),
        "R_WASM_FUNCTION_INDEX_LEB"
        | "R_WASM_TABLE_INDEX_SLEB"
        | "R_WASM_TABLE_INDEX_REL_SLEB"
        | "R_WASM_TABLE_INDEX_SLEB64"
        | "R_WASM_TABLE_INDEX_REL_SLEB64"
        | "R_WASM_MEMORY_ADDR_LEB"
        | "R_WASM_MEMORY_ADDR_SLEB"
        | "R_WASM_MEMORY_ADDR_REL_SLEB"
        | "R_WASM_MEMORY_ADDR_LEB64"
        | "R_WASM_MEMORY_ADDR_SLEB64"
        | "R_WASM_MEMORY_ADDR_REL_SLEB64"
        | "R_WASM_MEMORY_ADDR_TLS_SLEB"
        | "R_WASM_MEMORY_ADDR_TLS_SLEB64"
        // (An imported global that holds a symbol's address.)
        | "R_WASM_GLOBAL_INDEX_LEB" => ReferenceKind::Instruction,
        _ => return None,
    })
}

/// `objects`, each at the address given, placed as one program: what one
/// doesn't define is the first's that does; what none does is laid out after
/// them all.
pub(crate) fn place<'m, 'data: 'm>(
    objects: impl IntoIterator<Item = (u64, &'m Module<'data>)>,
) -> Placement<'data> {
    let parts: Vec<Part<'_, 'data>> = objects.into_iter().map(|(b, m)| Part::new(b, m)).collect();
    let names: Vec<Vec<Option<&'data [u8]>>> = parts.iter().map(Part::names).collect();
    let mut defined: FxHashMap<&[u8], u64> = FxHashMap::default();
    for (part, names) in parts.iter().zip(&names) {
        for ((s, address), name) in part.symbols.iter().zip(&part.addresses).zip(names) {
            if let (Some(address), Some(name), 0) = (address, name, s.flags & LOCAL) {
                defined.entry(name).or_insert(*address);
            }
        }
    }
    let mut out = Placement::default();
    let end = parts.iter().map(Part::end).max().unwrap_or(0);
    let mut next = end.checked_next_multiple_of(AFTER).unwrap_or(end);
    for (part, names) in parts.iter().zip(&names) {
        let mut addresses = part.addresses.clone();
        for ((s, address), name) in part.symbols.iter().zip(&mut addresses).zip(names) {
            let of_program = matches!(s.kind, SYMBOL_FUNCTION | SYMBOL_DATA);
            let (None, true, Some(name)) = (*address, of_program, name) else {
                continue;
            };
            let at = *defined.entry(name).or_insert_with(|| {
                out.symbols.push(PlacedSymbol {
                    name,
                    address: next,
                    size: 0,
                    common: false,
                });
                next = next.saturating_add(APART);
                next - APART
            });
            *address = Some(at);
        }
        part.references(&addresses, &mut out.references);
    }
    out.references.sort_by_key(|r| r.address);
    out
}
