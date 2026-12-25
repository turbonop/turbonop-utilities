//! Relocatable objects' references, of every format.

use turbonop_image::{AnyImage, Placement, Reference, ReferenceKind};

use super::*;

/// The cross-reference graph of an object (COFF's, ELF's, or Mach-O's), from
/// its symbols, code, and relocations:
///
/// - Each relocation, in code or data, is a reference from its place to its
///   symbol (its addend taken into account), or to where in a section it
///   says. Its code is read as a linker would leave it where the sections
///   are laid out ([`turbonop_image::AnyImage::placed_in`]), as an image's
///   is: so which references are calls, and those within a section, which
///   assemblers resolve themselves, are found alike.
/// - Nodes: its symbols, unlabeled data, and what it refers to and doesn't
///   define ([`Xref::undefined`]), and its common symbols.
/// - Exception data: what each function's entry (`.pdata`, `.eh_frame`,
///   `.ARM.exidx`, `__compact_unwind`) names is attached to it.
///
/// It has no roots: what is used of it is its link's to decide.
///
/// # Errors
///
/// If it isn't an object, its machine isn't one whose references are read,
/// or its debug information can't be.
pub fn object(
    image: &AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    let placement = image.placement().ok_or(Error::Format)?;
    let arch = image.arch();
    if !turbonop_isa_code::decodes(arch) {
        return Err(Error::Machine(arch.name().to_string()));
    }
    let file = image.placed_file().ok_or(Error::Format)?;
    let placed = image.placed_in(&file).map_err(|_| Error::Format)?;
    let code = Loaded::of(model.sections.iter().filter(|s| s.code()));
    let tables = ExceptionIndexes::of(image);

    let width = arch.pointer_size().unwrap_or(8);
    let mut slots: Vec<PointerSlot> = Vec::new();
    let mut filled: Vec<u64> = Vec::new();
    let mut others: Vec<&Reference> = Vec::new();
    for r in &placement.references {
        if tables.kind_at(r.address).is_some() {
            continue;
        }
        if r.kind == ReferenceKind::Address(width) {
            slots.push(PointerSlot {
                address: r.address,
                width,
                target: r.target,
            });
        }
        others.push(r);
        if !code.holds(r.address) {
            filled.push(r.address);
        }
    }
    slots.dedup_by_key(|s| s.address);
    let outside = outside_nodes(image, placement);
    let given = Given {
        slots: &slots,
        nodes: outside,
        filled: &filled,
        table: &placement.table,
        ..Given::default()
    };
    let (mut b, infos) = common(&placed, model, symbols, arch, given, unnamed);

    let through = contents_entries(image, placement);
    let starts = b.starts_referred_to();
    let runtime = type_information_slots(&b, &infos, u64::from(width));
    for r in others {
        let in_code = code.holds(r.address);
        let Some(to) = target_of(&b, &starts, &placed, r, in_code) else {
            continue;
        };
        let to = match through.get(&to) {
            Some(&entry) if in_code => entry,
            _ => to,
        };
        if let Some(&vtable) = runtime.get(&r.address)
            && let Some(t) = b.node_at(to)
        {
            b.edge(vtable, t, Edge::Attached);
            continue;
        }
        pointer_edge(&mut b, r.address, to);
    }
    attach_exception_data(&mut b, &placed);
    tables.attach(&mut b, placement);

    let linker = match image.format() {
        turbonop_image::Format::Pe => Linker::Msvc,
        turbonop_image::Format::MachO => Linker::MachO,
        _ => Linker::Elf,
    };
    let mut x = finish(b, &infos, Vec::new(), debug, arch, linker, |c| {
        linker != Linker::Msvc || c.characteristics & LNK_COMDAT != 0
    })?;
    x.undefined = undefined(&x, placement);
    Ok(x)
}

/// The nodes of what the object `x` is of doesn't define.
pub(super) fn undefined(x: &Xref, placement: &Placement<'_>) -> Vec<u32> {
    let symbols = placement.symbols.iter().filter(|s| !s.common);
    let undefined: rustc_hash::FxHashSet<u64> = symbols.map(|s| s.address).collect();
    x.ids()
        .filter(|&n| undefined.contains(&x.graph.nodes()[n as usize].start))
        .collect()
}

/// The nodes of what an object doesn't define, and of its common symbols.
pub(super) fn outside_nodes(image: &AnyImage<'_>, placement: &Placement<'_>) -> Vec<(Node, Info)> {
    let prefix = image.symbol_prefix();
    let mut demangler = turbonop_demangle::Demangler::new();
    let mut nodes: Vec<(Node, Info)> = Vec::new();
    for s in &placement.symbols {
        nodes.push((
            Node {
                start: s.address,
                end: s.address.saturating_add(s.size.max(1)),
                code: false,
            },
            Info {
                name: demangler.source_name(
                    &String::from_utf8_lossy(s.name),
                    turbonop_demangle::msvc::flags::NO_PTR64,
                    prefix,
                ),
                aliases: Vec::new(),
                kind: s.common.then_some(SymbolKind::Data),
                unlabeled: None,
            },
        ));
    }
    nodes
}

/// Where `r` refers to, in the nodes' addresses. (`starts`: where in
/// unlabeled data code refers to, by address.)
fn target_of(
    b: &Builder,
    starts: &[u64],
    placed: &AnyImage<'_>,
    r: &Reference,
    in_code: bool,
) -> Option<u64> {
    let even = |to: u64| {
        // (32-bit ARM's T32 code's address, its low bit set to say so.)
        let function = |n: u32| b.nodes()[n as usize].code;
        let thumb =
            placed.arch() == Arch::Arm && to & 1 == 1 && b.node_at(to).is_some_and(function);
        to - u64::from(thumb)
    };
    match (r.symbol, r.target) {
        // (An addend past the symbol's end is arithmetic, not another's.)
        (Some(symbol), Some(target)) if b.node_at(symbol) == b.node_at(target) => {
            Some(even(target))
        }
        (Some(symbol), _) => Some(even(symbol)),
        (None, Some(target)) => Some(even(target)),
        (None, None) => {
            let ReferenceKind::Distance(4) = r.kind else {
                return None;
            };
            // (Of an instruction's operand, its code says where it is.)
            if in_code {
                return None;
            }
            // A distance from the start of its table (a jump table's), or
            // from itself.
            let bytes = placed.bytes_at(r.address, 4)?.first_chunk::<4>()?;
            let distance = i64::from(match placed.endian() {
                turbonop_core::Endian::Big => i32::from_be_bytes(*bytes),
                turbonop_core::Endian::Little => i32::from_le_bytes(*bytes),
            });
            let node = b.nodes()[b.node_at(r.address)? as usize].start;
            let before = starts.partition_point(|&s| s <= r.address);
            let table = before.checked_sub(1).map_or(node, |i| starts[i].max(node));
            [table, r.address]
                .into_iter()
                .map(|from| from.wrapping_add_signed(distance))
                .find(|&to| b.node_at(to).is_some())
        }
    }
}

/// The entries of an object's own tables of addresses (64-bit PowerPC's
/// `.toc`, 32-bit PowerPC's `.got2`) and what each holds: code that names an
/// entry refers to that.
fn contents_entries(
    image: &AnyImage<'_>,
    placement: &Placement<'_>,
) -> rustc_hash::FxHashMap<u64, u64> {
    let mut out = rustc_hash::FxHashMap::default();
    for s in image.sections() {
        if s.name != b".toc" && s.name != b".got2" {
            continue;
        }
        let end = s.address.saturating_add(s.vm_size);
        let i = placement
            .references
            .partition_point(|r| r.address < s.address);
        for r in placement.references[i..]
            .iter()
            .take_while(|r| r.address < end)
        {
            if let Some(to) = r.target {
                out.insert(r.address, to);
            }
        }
    }
    out
}

/// The word before each of MSVC's vtables, which holds the address of its
/// type information: the vtable's.
fn type_information_slots(
    b: &Builder,
    infos: &[Info],
    width: u64,
) -> rustc_hash::FxHashMap<u64, u32> {
    let is_vtable = |n: &String| n.contains("`vftable'");
    infos
        .iter()
        .enumerate()
        .filter(|(_, i)| is_vtable(&i.name) || i.aliases.iter().any(is_vtable))
        .filter_map(|(i, _)| Some((b.nodes()[i].start.checked_sub(width)?, i as u32)))
        .collect()
}

/// How an index of functions' exception data is laid out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum IndexKind {
    /// Entries of so many bytes, the first word the function's: what the
    /// others name is its exception data.
    Entries(u64),
    /// `.eh_frame`'s: read for what it says ([`attach_exception_data`]).
    Frames,
}

/// An object's indexes of its functions' exception data: one for each
/// section of code, mostly.
struct ExceptionIndexes {
    /// (start, end, kind), by address.
    sections: Vec<(u64, u64, IndexKind)>,
}

impl ExceptionIndexes {
    fn of(image: &AnyImage<'_>) -> Self {
        let arch = image.arch();
        let wide = arch.pointer_size() == Some(8);
        let mut sections: Vec<(u64, u64, IndexKind)> = image
            .sections()
            .iter()
            .filter_map(|s| {
                let kind = match s.name {
                    // (x64's has where the function ends too.)
                    n if n == b".pdata" || n.starts_with(b".pdata$") => {
                        IndexKind::Entries(if arch == Arch::X64 { 12 } else { 8 })
                    }
                    n if n.starts_with(b".ARM.exidx") => IndexKind::Entries(8),
                    b"__compact_unwind" => IndexKind::Entries(if wide { 32 } else { 20 }),
                    b".eh_frame" | b"__eh_frame" => IndexKind::Frames,
                    _ => return None,
                };
                Some((s.address, s.address.saturating_add(s.vm_size), kind))
            })
            .collect();
        sections.sort_by_key(|s| s.0);
        Self { sections }
    }

    fn section_at(&self, address: u64) -> Option<(u64, IndexKind)> {
        let i = self
            .sections
            .partition_point(|s| s.0 <= address)
            .checked_sub(1)?;
        let (start, end, kind) = self.sections[i];
        (address < end).then_some((start, kind))
    }

    fn kind_at(&self, address: u64) -> Option<IndexKind> {
        self.section_at(address).map(|s| s.1)
    }

    /// Attaches to each function what its entry names, by way of the entry
    /// where a symbol names that.
    fn attach(&self, b: &mut Builder, placement: &Placement<'_>) {
        // (The entry being read: where it is, and its function.)
        let mut entry: Option<(u64, u32)> = None;
        for r in &placement.references {
            let Some((start, IndexKind::Entries(size))) = self.section_at(r.address) else {
                continue;
            };
            let offset = (r.address - start) % size;
            let at = r.address - offset;
            // (Where the function ends: no other's.)
            if (size, offset) == (12, 4) {
                continue;
            }
            let Some(node) = r.symbol.or(r.target).and_then(|to| b.node_at(to)) else {
                continue;
            };
            if r.address == at {
                entry = b.nodes()[node as usize].code.then_some((at, node));
                if let (Some((_, function)), Some(own)) = (entry, b.node_at(at)) {
                    b.edge(function, own, Edge::Attached);
                }
            } else if let Some((e, function)) = entry
                && e == at
                && node != function
            {
                let from = b.node_at(at).unwrap_or(function);
                b.edge(from, node, Edge::Attached);
            }
        }
    }
}
