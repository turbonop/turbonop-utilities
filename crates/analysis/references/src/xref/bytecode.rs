//! The references of files of Java's and Android's bytecode.

use turbonop_debuginfo::bytecode_backend::{BytecodeInfo, Method};
use turbonop_hash::Map as HashMap;

use super::*;

/// `ACC_PUBLIC`, `ACC_PROTECTED`, and `ACC_STATIC`: a class file's and a DEX
/// file's.
const PUBLIC: u32 = 1;
const PROTECTED: u32 = 4;
const STATIC: u32 = 8;

/// The cross-reference graph of a file of bytecode, from its symbols (its
/// methods' code, its fields, and the metadata of each, which belongs to
/// it) and what its instructions name: the methods they call (a virtual one:
/// the one named, or that it is inherited from, which refers to what overrides
/// it), and the fields they read and write. Roots: a `main` that starts a program,
/// and what is public (or protected) of its public classes.
///
/// What nothing reaches isn't known to be unused: reflection finds methods
/// by name, and the virtual machine calls class initializers and overrides of
/// methods the file doesn't have
/// ([`Unknown::Bytecode`]).
pub fn bytecode(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    symbols: &[Symbol],
) -> Result<Xref, Error> {
    let info = debug.bytecode().ok_or(Error::Format)?;
    let is_code = |s: &Symbol| s.kind == SymbolKind::Function;
    let code: rustc_hash::FxHashSet<u64> = symbols
        .iter()
        .filter(|s| is_code(s))
        .map(|s| s.addr)
        .collect();
    let nodes = symbol_nodes(symbols, &|addr| code.contains(&addr));
    let (mut b, infos) = builder(nodes);
    for r in info.references() {
        let kind = if r.call { Edge::Call } else { Edge::Address };
        b.edge_at(r.from, r.to, kind);
    }
    let methods = &info.contents().methods;
    for o in info.overrides() {
        let [base, by] = [o.base, o.by].map(|m| methods[m as usize].addr);
        b.edge_at(base, by, Edge::Overridden);
    }
    // Each member's metadata is its own.
    let members: HashMap<&str, u64> = symbols
        .iter()
        .filter(|s| is_code(s) || s.kind == SymbolKind::Data)
        .map(|s| (s.name.as_str(), s.addr))
        .collect();
    for s in symbols {
        let of = match s.kind {
            SymbolKind::BytecodeMetadata => s.name.strip_prefix("[metadata] "),
            _ => None,
        };
        if let Some(&member) = of.and_then(|name| members.get(name)) {
            b.edge_at(member, s.addr, Edge::Attached);
        }
    }
    let mut roots: Vec<(u32, Root)> = Vec::new();
    for m in methods {
        let Some(why) = root(info, m) else { continue };
        if let Some(n) = b.node_starting_at(m.addr) {
            roots.push((n, why));
        }
    }
    for f in &info.contents().fields {
        if is_open(info, f.class, f.access)
            && let Some(n) = b.node_starting_at(f.addr)
        {
            roots.push((n, Root::Kept(OPEN.into())));
        }
    }
    let arch = image.arch();
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Bytecode, |_| false)?;
    x.unknown = Some(Unknown::Bytecode);
    Ok(x)
}

const OPEN: &str = "it is public: other classes can use it";

/// Why `method` is where the program starts, or is entered, if it is.
fn root(info: &BytecodeInfo<'_>, method: &Method) -> Option<Root> {
    let is_main = method.simple == "main"
        && method.descriptor == "([Ljava/lang/String;)V"
        && method.access & (PUBLIC | STATIC) == PUBLIC | STATIC;
    if is_main {
        return Some(Root::EntryPoint);
    }
    is_open(info, method.class, method.access).then(|| Root::Kept(OPEN.into()))
}

/// Whether other packages' classes see a member of `class` whose access
/// flags are `access`.
fn is_open(info: &BytecodeInfo<'_>, class: u32, access: u32) -> bool {
    let class = info.contents().classes.get(class as usize);
    access & (PUBLIC | PROTECTED) != 0 && class.is_some_and(|c| c.access & PUBLIC != 0)
}
