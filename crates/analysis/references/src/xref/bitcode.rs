//! The references of files of LLVM bitcode.

use super::*;

/// The cross-reference graph of a file of LLVM bitcode, from its symbols (its
/// functions, variables, and aliases, and the metadata of each, which belongs
/// to it) and what their instructions and initial values name. What a module
/// only declares is a node too: what uses `malloc` is known, though not where
/// it is.
///
/// Roots: what other modules can see. What is used of it is its link's to
/// decide ([`Unknown::Object`]).
pub fn bitcode(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
) -> Result<Xref, Error> {
    let info = debug.bitcode().ok_or(Error::Format)?;
    let code: rustc_hash::FxHashSet<u64> = symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Function)
        .map(|s| s.addr)
        .collect();
    let nodes = symbol_nodes(symbols, &|addr| code.contains(&addr));
    let (mut b, infos) = builder(nodes);
    for r in info.references() {
        let kind = if r.call { Edge::Call } else { Edge::Address };
        b.edge_at(r.from, r.to, kind);
    }
    let contents = info.contents();
    for p in &contents.parts {
        if let turbonop_debuginfo::bitcode_backend::Owner::Rest(o) = p.owner
            && let Some(o) = contents.objects.get(o as usize)
        {
            b.edge_at(o.addr, p.addr, Edge::Attached);
        }
    }
    let open = contents
        .objects
        .iter()
        .filter(|o| o.is_defined && !o.is_local);
    let roots = open
        .filter_map(|o| {
            let why = Root::Kept("other modules can see it".into());
            Some((b.node_starting_at(o.addr)?, why))
        })
        .collect();
    let arch = image.arch();
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Bitcode, |_| true)?;
    x.unknown = Some(Unknown::Object);
    Ok(x)
}
