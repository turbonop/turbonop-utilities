//! .NET assemblies' references.

use turbonop_clr::tables::{MethodDefRow, TableId, TypeDefRow};
use turbonop_clr::{EntryPoint, Metadata, Token};

use super::*;
use crate::clr::Assembly;

/// `TypeAttributes.VisibilityMask`, `Public`, and `NestedPublic`; and
/// `MethodAttributes.MemberAccessMask` and `Public`.
const TYPE_VISIBILITY: u32 = 7;
const PUBLIC: u32 = 1;
const NESTED_PUBLIC: u32 = 2;
const METHOD_ACCESS: u16 = 7;
const METHOD_PUBLIC: u16 = 6;

/// The cross-reference graph of a .NET assembly, from its symbols (its
/// methods' IL, its fields' initial data, and the metadata of each, which
/// belongs to it) and what the tokens in its IL name: the methods it calls
/// (a virtual one: the one named, not what overrides it) and those and the
/// fields' data whose addresses it takes. Roots: its entry point, and the
/// public methods of its public types.
///
/// What nothing reaches isn't known to be unused: reflection finds methods
/// by name, the runtime calls type initializers and overrides, and a friend
/// assembly can use what isn't public ([`Unknown::Managed`]).
pub fn clr(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
) -> Result<Xref, Error> {
    let assembly = Assembly::of(image).ok_or(Error::Format)?;
    let cli = assembly.image().ok_or(Error::Format)?;
    let md = cli.metadata();
    let is_code = |s: &Symbol| s.kind == SymbolKind::Function;
    let code: rustc_hash::FxHashSet<u64> = symbols
        .iter()
        .filter(|s| is_code(s))
        .map(|s| s.addr)
        .collect();
    let nodes = symbol_nodes(symbols, &|addr| code.contains(&addr));
    let (mut b, infos) = builder(nodes);
    let found = turbonop_par::map(assembly.methods(), 256, |m| assembly.references(m));
    for r in found.into_iter().flatten() {
        b.edge_at(r.from, r.to, r.kind);
    }
    // Each member's metadata is its own.
    let members: rustc_hash::FxHashMap<&str, u64> = symbols
        .iter()
        .filter(|s| is_code(s) || s.kind == SymbolKind::Data)
        .map(|s| (s.name.as_str(), s.addr))
        .collect();
    for s in symbols.iter().filter(|s| s.kind == SymbolKind::ClrMetadata) {
        let of = s.name.strip_prefix("[metadata] ");
        if let Some(&member) = of.and_then(|name| members.get(name)) {
            b.edge_at(member, s.addr, Edge::Attached);
        }
    }
    let mut roots: Vec<(u32, Root)> = Vec::new();
    if let EntryPoint::Token(token) = cli.entry_point()
        && let Some(n) = assembly.address(token).and_then(|a| b.node_at(a))
    {
        roots.push((n, Root::EntryPoint));
    }
    for m in assembly.methods() {
        if let Some(n) = b.node_starting_at(m.addr)
            && is_public(md, m.rid)
        {
            let why = "it is public: other assemblies can use it";
            roots.push((n, Root::Kept(why.into())));
        }
    }
    // (Its code is IL, whatever machine its header is for: nothing that
    // reads the graph's code again may take it for that machine's.)
    let arch = turbonop_core::Arch::Msil;
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Managed, |_| false)?;
    x.unknown = Some(Unknown::Managed);
    Ok(x)
}

/// Whether other assemblies see method `rid`: it is public, as are the
/// types it is in.
fn is_public(md: &Metadata<'_>, rid: u32) -> bool {
    let method = md.row::<MethodDefRow>(rid);
    if method.is_none_or(|m| m.flags & METHOD_ACCESS != METHOD_PUBLIC) {
        return false;
    }
    let mut owner = md.method_owner(rid);
    // (Types nest a few deep; a damaged file's, without end.)
    for _ in 0..64 {
        let Some(t) = owner else { return true };
        let token = Token::new(TableId::TypeDef, t);
        let row = md.row::<TypeDefRow>(token.rid());
        let visibility = row.map_or(0, |t| t.flags & TYPE_VISIBILITY);
        if visibility != PUBLIC && visibility != NESTED_PUBLIC {
            return false;
        }
        owner = md.enclosing_type(t);
    }
    false
}
