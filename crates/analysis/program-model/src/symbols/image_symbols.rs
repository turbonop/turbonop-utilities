//! What the image's own symbol tables name that its debug information
//! doesn't, and the functions neither does.

use turbonop_hash::Set as HashSet;
use turbonop_image::{AnyImage, ImageView};

use super::literals::{c_strings, literal_name};
use super::{Symbol, SymbolKind};
use crate::{Model, Size};

/// The symbols of an image without debug information: `structures` (what
/// the image itself describes), what its symbol tables and exports name,
/// and the functions they don't ([`crate::inferred`]), as
/// [`SymbolKind::Inferred`], named by their addresses.
pub(super) fn undescribed(
    image: &AnyImage<'_>,
    model: &Model,
    structures: Vec<Symbol>,
) -> Vec<Symbol> {
    // (An object's functions are its symbols': it isn't linked, so nothing
    // in it says where others are, and it is stripped of none.)
    if image.kind() == turbonop_image::FileType::Object {
        return with_image_symbols(image, model, structures, Sizes::Measured);
    }
    let mut symbols = with_image_symbols(image, model, structures, Sizes::Recorded);
    let covered: Vec<(u64, u64)> = symbols
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (s.addr, s.addr.saturating_add(s.size.vm.max(s.size.file))))
        .filter(|r| r.0 < r.1)
        .collect();
    let wanted = crate::inferred::Wanted::All;
    let found = crate::inferred::functions(image, &model.sections, &covered, &[], wanted);
    symbols.extend(found.into_iter().map(|f| {
        let size = f.end - f.start;
        Symbol {
            addr: f.start,
            size: Size {
                file: size,
                vm: size,
            },
            kind: f.kind(),
            folded: false,
            name: f.name,
            compiland: None,
            file_static: false,
        }
    }));
    symbols.sort_by_key(|s| s.addr);
    symbols
}

/// Which sizes of an image's symbols are theirs.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Sizes {
    /// Also those that run to the next symbol, where none is recorded: of
    /// an image whose symbols are all there.
    Measured,
    /// Those recorded: of an image stripped of others, a symbol without
    /// one is known only to start where it does. A function's is then
    /// found otherwise ([`crate::inferred`]).
    Recorded,
}

/// `symbols` (from the debug information, by address) with the image's
/// own symbols (its symbol tables', its exports, a WebAssembly module's
/// names) where none of them is: code and data the debug information
/// doesn't describe (the C runtime's, assembly, what the linker made, a
/// library built without it), as publics, as a PDB's publics name them.
pub(super) fn with_image_symbols(
    image: &AnyImage<'_>,
    model: &Model,
    mut symbols: Vec<Symbol>,
    sizes: Sizes,
) -> Vec<Symbol> {
    use turbonop_image::{SymbolKind as ImageKind, SymbolSource};
    // What the debug information's symbols cover, by start.
    let mut covered: Vec<(u64, u64)> = symbols
        .iter()
        .filter(|s| !s.folded)
        .map(|s| {
            (
                s.addr,
                s.addr.saturating_add(s.size.vm.max(s.size.file).max(1)),
            )
        })
        .collect();
    covered.sort_unstable();
    let overlaps = |start: u64, end: u64| {
        let i = covered.partition_point(|&(s, _)| s < end);
        // (A few back: symbols inside others.)
        covered[..i].iter().rev().take(8).any(|&(_, e)| e > start)
    };
    let c_prefix = image.symbol_prefix();
    let mut demangler = turbonop_demangle::Demangler::new();
    let mut seen: HashSet<u64> = HashSet::default();
    let mut extra = Vec::new();
    let named = image.symbols();
    // (A symbol table with local symbols hasn't been stripped: its data's
    // sizes are to the next.)
    let whole = named
        .iter()
        .any(|s| s.source == SymbolSource::SymbolTable && !s.global);
    for s in named {
        let size = if sizes == Sizes::Measured || s.size_recorded {
            s.size.filter(|&n| n > 0)
        } else if s.kind == ImageKind::Data {
            // (Else 0, as a stripped PDB's public has.)
            s.size.map(|n| if whole { n } else { 0 })
        } else {
            None
        };
        let Some(size) = size else {
            continue;
        };
        if !matches!(s.kind, ImageKind::Function | ImageKind::Data)
            || overlaps(s.address, s.address.saturating_add(size))
            || !seen.insert(s.address)
        {
            continue;
        }
        extra.push(Symbol {
            addr: s.address,
            // (In no section, an absolute symbol's: not in the file.)
            size: model.size_of(s.address, size).unwrap_or(Size::new(0, size)),
            kind: SymbolKind::Public,
            folded: false,
            name: demangler.source_name(
                &String::from_utf8_lossy(s.name),
                turbonop_demangle::msvc::flags::NO_PTR64,
                c_prefix,
            ),
            compiland: None,
            file_static: s.source == SymbolSource::SymbolTable && !s.global,
        });
    }
    for (start, text) in c_strings(image) {
        let size = text.len() as u64;
        // (Zeros between strings align the next.)
        if text == [0] || overlaps(start, start.saturating_add(size)) || !seen.insert(start) {
            continue;
        }
        extra.push(Symbol {
            addr: start,
            size: Size::new(size, size),
            kind: SymbolKind::String,
            folded: false,
            name: literal_name(text, 1),
            compiland: None,
            file_static: false,
        });
    }
    if !extra.is_empty() {
        symbols.extend(extra);
        symbols.sort_by_key(|s| s.addr);
    }
    symbols
}
