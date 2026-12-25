//! .NET assemblies' references.

use turbonop_clr::r2r::signature::{self, Method, Operand, method_flags};
use turbonop_clr::tables::{MethodDefRow, TableId, TypeDefRow};
use turbonop_clr::{CliImage, EntryPoint, Metadata, Token};
use turbonop_debuginfo::clr_native::{NativeCode, definition};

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
/// A ReadyToRun image's native code refers to what its instructions do: the
/// other functions it calls, and the cells the runtime fills in, which refer
/// to the native code of the methods they are filled with (its IL, of one
/// with none). A method's IL has its native code: the runtime takes it for
/// the IL's.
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
    let is_code = |s: &Symbol| matches!(s.kind, SymbolKind::Function | SymbolKind::NativeCode);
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
    if let Some(native) = assembly.info().native() {
        native_edges(&mut b, cli, native);
    }
    metadata_edges(&mut b, symbols);
    // (And each native function's unwind information and table's entry.)
    let native: rustc_hash::FxHashMap<&str, u64> = symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::NativeCode)
        .map(|s| (s.name.as_str(), s.addr))
        .collect();
    let describes = |s: &&Symbol| matches!(s.kind, SymbolKind::Unwind | SymbolKind::Pdata);
    for s in symbols.iter().filter(describes) {
        let of = s.kind.prefix().and_then(|p| s.name.strip_prefix(p));
        if let Some(&function) = of.and_then(|name| native.get(name.trim_start())) {
            b.edge_at(function, s.addr, Edge::Attached);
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
    // (Its code is IL, whatever machine its header is for, but a ReadyToRun
    // image's native code: nothing that reads the graph's code again may
    // take it all for that machine's.)
    let arch = turbonop_core::Arch::Msil;
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Managed, |_| false)?;
    x.unknown = Some(Unknown::Managed);
    let native = assembly.info().native();
    x.native = native.map(|n| n.image().target().0.arch());
    Ok(x)
}

/// Each member's metadata is its own.
fn metadata_edges(b: &mut Builder, symbols: &[Symbol]) {
    let has_metadata = |s: &&Symbol| {
        matches!(
            s.kind,
            SymbolKind::Function | SymbolKind::IlCode | SymbolKind::Data
        )
    };
    let members = symbols.iter().filter(has_metadata);
    let members: rustc_hash::FxHashMap<&str, u64> =
        members.map(|s| (s.name.as_str(), s.addr)).collect();
    for s in symbols.iter().filter(|s| s.kind == SymbolKind::ClrMetadata) {
        let of = s.name.strip_prefix("[metadata] ");
        if let Some(&member) = of.and_then(|name| members.get(name)) {
            b.edge_at(member, s.addr, Edge::Attached);
        }
    }
}

/// The references of a mixed image's IL, as [`clr`] has an assembly's, and
/// of the words that native code calls it through. Its entry point, if that
/// is a method.
pub(super) fn mixed(
    b: &mut Builder,
    image: &turbonop_image::AnyImage<'_>,
    symbols: &[Symbol],
) -> Option<u32> {
    let assembly = Assembly::of(image)?;
    let cli = assembly.image()?;
    let found = turbonop_par::map(assembly.methods(), 256, |m| assembly.references(m));
    for r in found.into_iter().flatten() {
        b.edge_at(r.from, r.to, r.kind);
    }
    for (slot, token) in cli.vtable_slots() {
        if let Some(to) = assembly.address(token) {
            b.edge_at(u64::from(slot), to, Edge::Pointer);
        }
    }
    metadata_edges(b, symbols);
    match cli.entry_point() {
        EntryPoint::Token(token) => b.node_at(assembly.address(token)?),
        _ => None,
    }
}

/// The references of a ReadyToRun image's native code.
fn native_edges(b: &mut Builder, cli: &CliImage<'_>, native: &NativeCode<'_>) {
    let md = cli.metadata();
    let image = native.image();
    // Its code's.
    let arch = image.target().0.arch();
    if matches!(arch, Arch::X64 | Arch::X86 | Arch::Arm64 | Arch::Arm) {
        b.image_base(0);
        b.absolute_bias(cli.pe().optional_header().image_base().get());
        let mut code: Vec<(u32, &[u8])> = Vec::new();
        for i in 0..native.functions().len() {
            let range = native.range(i);
            let place = (u32::try_from(range.start)).and_then(|at| {
                let size = u32::try_from(range.end - range.start)?;
                Ok((at, size))
            });
            if let Ok((at, size)) = place
                && let Some(node) = b.node_starting_at(range.start)
                && let Ok(bytes) = cli.pe().bytes_at_rva(Rva(at), size)
            {
                code.push((node, bytes));
            }
        }
        b.code_all(arch, &code, &|_| None);
    }
    // The cells': the method a call through one is of.
    let mut of: rustc_hash::FxHashMap<Method, u64> = rustc_hash::FxHashMap::default();
    for m in image.methods() {
        let start = native.range(m.functions.start as usize).start;
        of.entry(key(&m.method)).or_insert(start);
    }
    for (cell, _) in native.cells(Some(md)) {
        let Some(fixup) = &cell.fixup else { continue };
        let kind = match signature::is_call(fixup.kind) {
            true => Edge::Call,
            false => Edge::Address,
        };
        for operand in &fixup.operands {
            let Operand::Method(m) = operand else {
                continue;
            };
            let its_il = || {
                let token = definition(md, m)?;
                let row = md.row::<MethodDefRow>(token.rid())?;
                (row.rva != 0).then_some(u64::from(row.rva))
            };
            if let Some(to) = of.get(&key(m)).copied().or_else(its_il) {
                b.edge_at(u64::from(cell.rva), to, kind);
            }
        }
    }
    // A method's IL has its native code, and that the rest of it.
    for m in image.methods() {
        let start = native.range(m.functions.start as usize).start;
        if let Some(row) = definition(md, &m.method)
            .and_then(|t| md.row::<MethodDefRow>(t.rid()))
            .filter(|r| r.rva != 0)
        {
            b.edge_at(u64::from(row.rva), start, Edge::Attached);
        }
        let rest = m.functions.clone().skip(1).chain(m.cold.clone());
        for f in rest {
            b.edge_at(start, native.range(f as usize).start, Edge::Attached);
        }
    }
}

/// What tells the method `m` is from others, however it is given.
fn key(m: &Method) -> Method {
    /// The flags that say it is another's code: a stub's, a variant's.
    const CODE: u32 = method_flags::UNBOXING_STUB
        | method_flags::INSTANTIATING_STUB
        | method_flags::ASYNC_VARIANT;
    Method {
        flags: m.flags & CODE,
        constrained: None,
        ..m.clone()
    }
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
