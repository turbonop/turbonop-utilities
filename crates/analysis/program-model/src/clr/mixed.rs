//! Mixed images: C++/CLI's, native code and IL together. Their linker writes
//! a Windows PDB, as it does of any native image, which has the size model
//! (each object's contributions, of IL too), the types, and the native
//! code's symbols; the metadata, in the image, has its methods and says
//! where their IL is, and what the rest of its own bytes are.

use turbonop_core::Result;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::AnyImage;

use crate::symbols::{Symbol, SymbolKind};

/// Whether `image` is mixed.
pub fn is_mixed(image: &AnyImage<'_>) -> bool {
    let cli = image
        .pe()
        .and_then(|pe| turbonop_clr::CliImage::parse(pe).ok()?);
    cli.is_some_and(|cli| cli.is_mixed())
}

/// `native`, the symbols of the PDB of the mixed image `image` and of what
/// it holds as any PE image does, with those of its IL (of the kind
/// [`SymbolKind::IlCode`], named as its metadata names the methods) and its
/// metadata, each its object's as the PDB's section contributions have it.
///
/// # Errors
///
/// If the metadata is damaged.
pub(crate) fn with_managed(
    image: &AnyImage<'_>,
    debug: &DebugInfo<'_>,
    native: Vec<Symbol>,
) -> Result<Vec<Symbol>> {
    let (_, managed) = super::model(image)?;
    let mut contributions = debug.contributions()?;
    contributions.sort_by_key(|c| c.addr);
    let extent = |s: &Symbol| (s.addr, s.addr.saturating_add(s.size.vm.max(s.size.file)));
    let is_il = |s: &&Symbol| s.kind == SymbolKind::Function;
    // (Not overlapping, and by address: a model's.)
    let il: Vec<(u64, u64)> = managed.iter().filter(is_il).map(extent).collect();
    let in_il = |at: u64| {
        let i = il.partition_point(|r| r.0 <= at);
        i.checked_sub(1).is_some_and(|i| at < il[i].1)
    };
    // (What the PDB has at IL is its public's mangled name.)
    let mut out: Vec<Symbol> = native.into_iter().filter(|s| !in_il(s.addr)).collect();
    let mut covered: Vec<(u64, u64)> = out.iter().filter(|s| !s.folded).map(extent).collect();
    covered.retain(|r| r.0 < r.1);
    covered.sort_unstable();
    let is_free = |(start, end): (u64, u64)| {
        let i = covered.partition_point(|r| r.0 < end);
        // (A few back: symbols inside others.)
        !covered[..i].iter().rev().take(8).any(|r| r.1 > start)
    };
    for mut s in managed {
        if s.kind == SymbolKind::Function {
            s.kind = SymbolKind::IlCode;
        } else if !is_free(extent(&s)) {
            // (A global variable's initial value, which the PDB names; the
            // tables that a native image's structures are.)
            continue;
        }
        // (A symbol's compiland is of the PDB's modules, not the model's.)
        let i = contributions.partition_point(|c| c.addr <= s.addr);
        let its = i.checked_sub(1).map(|i| &contributions[i]);
        let its = its.filter(|c| s.addr - c.addr < c.size);
        s.compiland = its.map(|c| c.compiland);
        out.push(s);
    }
    out.sort_by_key(|s| s.addr);
    Ok(out)
}
