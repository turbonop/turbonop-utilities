//! The sizes of the vtables DWARF names.

use turbonop_debuginfo::{Symbol as DebugSymbol, SymbolKind as DebugKind};
use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_image::{AnyImage, ImageView};

/// Gives the vtables that DWARF names (clang's; it doesn't say their
/// sizes) the sizes of the image's own symbols for them; a WebAssembly
/// module has none, so there a vtable is as long as its words go on being
/// a vtable's: the offset to the whole object and the type information,
/// then places of functions in the module's table, and again for each
/// other base's.
pub(super) fn size_vtables(image: &AnyImage<'_>, symbols: &mut [DebugSymbol]) {
    let unsized_vtable = |s: &DebugSymbol| {
        s.kind == DebugKind::Data && s.size.is_none() && s.name.starts_with("vtable for ")
    };
    if !symbols.iter().any(unsized_vtable) {
        return;
    }
    if image.wasm().is_none() {
        let sizes: HashMap<u64, u64> = image
            .symbols()
            .iter()
            .filter_map(|s| Some((s.address, s.size?)))
            .collect();
        for s in symbols.iter_mut().filter(|s| unsized_vtable(s)) {
            s.size = sizes.get(&s.addr).copied();
        }
        return;
    }
    let functions: HashSet<u64> = image.function_table().iter().map(|f| f.0).collect();
    let mut starts: Vec<u64> = symbols
        .iter()
        .filter(|s| s.kind == DebugKind::Data && !s.thread_local)
        .map(|s| s.addr)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let width = u64::from(image.arch().pointer_size().unwrap_or(4));
    for s in symbols.iter_mut().filter(|s| unsized_vtable(s)) {
        let next = starts.partition_point(|&a| a <= s.addr);
        let end = starts.get(next).copied().unwrap_or(u64::MAX);
        let word = |i: u64| -> Option<u64> {
            let at = s.addr.checked_add(i.checked_mul(width)?)?;
            if at.checked_add(width)? > end {
                return None;
            }
            let bytes = image.bytes_at(at, width)?;
            Some(bytes.iter().rev().fold(0, |v, &b| (v << 8) | u64::from(b)))
        };
        let is_function = |i: u64| word(i).is_some_and(|v| functions.contains(&v));
        let rtti = word(1);
        let mut words = 2;
        while is_function(words) {
            words += 1;
        }
        // (Another base's: its offset to the whole object is negative.)
        let sign = 1u64 << (8 * width - 1);
        while word(words).is_some_and(|v| v & sign != 0)
            && word(words + 1) == rtti
            && is_function(words + 2)
        {
            words += 2;
            while is_function(words) {
                words += 1;
            }
        }
        s.size = (words > 2).then_some(words * width);
    }
}
