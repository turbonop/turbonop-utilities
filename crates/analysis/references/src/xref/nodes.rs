//! The graph's nodes, before what refers to what: the symbols', and those
//! of code and data that nothing names.

use super::*;

/// What the graph says of each node, while it is built.
pub(super) struct Info {
    pub(super) name: String,
    pub(super) aliases: Vec<String>,
    pub(super) kind: Option<SymbolKind>,
    /// For unlabeled data, its section: it is split where referred
    /// to, and each piece named for its address.
    pub(super) unlabeled: Option<String>,
}

/// Nodes: one per address range of the symbols; folded names are aliases.
pub(super) fn symbol_nodes(
    symbols: &[Symbol],
    executable: &dyn Fn(u64) -> bool,
) -> Vec<(Node, Info)> {
    let mut nodes: Vec<(Node, Info)> = Vec::new();
    let mut sorted: Vec<&Symbol> = symbols.iter().collect();
    sorted.sort_by_key(|s| (s.addr, s.folded));
    for s in sorted {
        let size = s.size.vm.max(s.size.file);
        if let Some((n, info)) = nodes.last_mut()
            && n.start == s.addr
            && (s.folded || size == n.end - n.start)
        {
            info.aliases.push(s.name.clone());
            continue;
        }
        if s.folded || size == 0 {
            continue;
        }
        nodes.push((
            Node {
                start: s.addr,
                end: s.addr.saturating_add(size),
                code: executable(s.addr),
            },
            Info {
                name: s.name.clone(),
                aliases: Vec::new(),
                kind: Some(s.kind),
                unlabeled: None,
            },
        ));
    }
    nodes
}

/// Adds the functions no symbol gives the extent of that something refers
/// to ([`turbonop_program_model::inferred`]), so that what they refer to is reached through
/// them: each is named by the symbol there, if one is (without a size: an
/// assembler's, or a stripped PDB's), else by its address.
pub(super) fn unnamed_functions(
    b: &mut Builder,
    infos: &mut Vec<Info>,
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    symbols: &[Symbol],
    arch: Arch,
    literal: &(dyn Fn(u64) -> Option<u64> + Sync),
) {
    use turbonop_program_model::inferred::{How, Reference, Wanted};
    if image.kind() == turbonop_image::FileType::Object {
        return;
    }
    let references: Vec<Reference> = b
        .missed()
        .map(|r| Reference {
            to: r.to,
            how: match r.via {
                turbonop_xref::Via::Call => How::Call,
                turbonop_xref::Via::Jump => How::Jump,
                _ => How::Address,
            },
            from: r.from,
            t32: None,
        })
        .collect();
    let mut covered: Vec<(u64, u64)> = b.nodes().iter().map(|n| (n.start, n.end)).collect();
    covered.extend(b.forwards().map(|(at, _)| (at, at.saturating_add(1))));
    let named: Vec<(u64, &str)> = symbols
        .iter()
        .filter(|s| s.size.vm.max(s.size.file) == 0 && !s.folded)
        .map(|s| (s.addr, s.name.as_str()))
        .collect();
    let found = turbonop_program_model::inferred::functions(
        image,
        &model.sections,
        &covered,
        &named,
        Wanted::ReferredTo(&references),
    );
    let nodes: Vec<Node> = found
        .iter()
        .map(|f| Node {
            start: f.start,
            end: f.end,
            code: true,
        })
        .collect();
    let placed = b.insert(arch, &nodes);
    let added = found.into_iter().map(|f| Info {
        kind: Some(f.kind()),
        name: f.name,
        aliases: Vec::new(),
        unlabeled: None,
    });
    place(infos, &placed, added.collect());
    let sections = image.sections();
    let code: Vec<(u32, &[u8])> = placed
        .iter()
        .zip(&nodes)
        .map(|(&i, n)| (i, file_bytes_in(image, sections, n.start, n.end - n.start)))
        .collect();
    b.code_all(arch, &code, literal);
}

/// The jumps in code no symbol names, to functions one does: an
/// incremental link's table of them (`/INCREMENTAL`: every call and every
/// pointer goes to a function's jump there, so that the function can move
/// without them), as what refers to a jump means the function
/// ([`Builder::forward`]). Each is taken only if it goes to a function's
/// first byte.
pub(super) fn jumps<'d>(
    b: &mut Builder,
    model: &Model,
    arch: Arch,
    bytes: &dyn Fn(u64, u64) -> &'d [u8],
) {
    let mut found: Vec<(u64, u64)> = Vec::new();
    for s in model.sections.iter().filter(|s| s.code()) {
        let end = s.addr.saturating_add(s.size.vm.max(s.size.file));
        let mut at = s.addr;
        let first = b.nodes().partition_point(|n| n.start < s.addr);
        let nodes = b.nodes()[first..].iter().take_while(|n| n.start < end);
        for (start, past) in nodes.map(|n| (n.start, n.end)).chain([(end, end)]) {
            if start > at {
                jumps_in(b, arch, at, bytes(at, start), &mut found);
            }
            at = at.max(past);
        }
    }
    for (at, to) in found {
        b.forward(at, to);
    }
}

/// The jumps to functions in `code`, at `start`, in no function: (each
/// one's address, where it goes).
pub(super) fn jumps_in(
    b: &Builder,
    arch: Arch,
    start: u64,
    code: &[u8],
    out: &mut Vec<(u64, u64)>,
) {
    let function = |to: u64| {
        b.node_starting_at(to)
            .is_some_and(|n| b.nodes()[n as usize].code)
    };
    match arch {
        // `jmp rel32`, one after another, not aligned.
        Arch::X64 | Arch::X86 => {
            let mut i = 0;
            // (Where one may start: at the start, after padding, or after
            // another; not a function's last instruction.)
            let mut apart = true;
            while let Some(&[op, a, b, c, d]) = code.get(i..i + 5) {
                let next = start.wrapping_add(i as u64 + 5);
                let to = next.wrapping_add_signed(i64::from(i32::from_le_bytes([a, b, c, d])));
                if op == 0xE9 && apart && function(to) {
                    out.push((next.wrapping_sub(5), to));
                    i += 5;
                } else {
                    apart = op == 0xCC;
                    i += 1;
                }
            }
        }
        // `b`, or, farther, `adrp x16`, `add x16, x16`, `br x16`.
        Arch::Arm64 => {
            let skip = start.wrapping_neg() % 4;
            let words = code.get(skip as usize..).unwrap_or_default();
            let words: Vec<u32> = words
                .as_chunks::<4>()
                .0
                .iter()
                .map(|w| u32::from_le_bytes(*w))
                .collect();
            let mut apart = true;
            // (The rest of one just found.)
            let mut rest = 0;
            for (i, &w) in words.iter().enumerate() {
                if rest > 0 {
                    rest -= 1;
                    continue;
                }
                // (Padding: zeros, or `brk`.)
                let padding = w == 0 || w & 0xFFE0_001F == 0xD420_0000;
                let starts = std::mem::replace(&mut apart, padding);
                if !starts {
                    continue;
                }
                let pc = start.wrapping_add(skip + 4 * i as u64);
                let to = if w >> 26 == 0b00_0101 {
                    let words = (w << 6).cast_signed() >> 6;
                    pc.wrapping_add_signed(i64::from(words) * 4)
                } else if let Some(&[adrp, add, br]) = words.get(i..i + 3)
                    && adrp & 0x9F00_001F == 0x9000_0010
                    && add & 0xFFC0_03FF == 0x9100_0210
                    && br == 0xD61F_0200
                {
                    let pages = ((adrp >> 5 & 0x7_FFFF) << 2 | adrp >> 29 & 3) << 11;
                    let page = i64::from(pages.cast_signed() >> 11) << 12;
                    (pc & !0xFFF)
                        .wrapping_add_signed(page)
                        .wrapping_add(u64::from(add >> 10 & 0xFFF))
                } else {
                    continue;
                };
                if function(to) {
                    out.push((pc, to));
                    apart = true;
                    rest = if w >> 26 == 0b00_0101 { 0 } else { 2 };
                }
            }
        }
        _ => {}
    }
}

/// Data that holds pointers (at `slots`) but has no symbol (a Rust trait
/// object's vtable, a compiler's anonymous table): the range between its
/// neighbors in its section, as a node, so that what refers to it and
/// what it points to stay connected; split where it is referred to (an
/// object starts where code takes its address), so that one object
/// doesn't make the others in the range reached.
/// ([`Unnamed::All`]: every range no symbol names, whatever it holds.)
pub(super) fn unlabeled_data(
    nodes: &mut Vec<(Node, Info)>,
    slots: impl Iterator<Item = u64>,
    model: &Model,
    unnamed: Unnamed,
) {
    if unnamed == Unnamed::All {
        let covered = nodes.iter().map(|(n, _)| (n.start, n.end)).collect();
        nodes.extend(uncovered(covered, model, false));
        return;
    }
    let mut spans: Vec<(u64, u64)> = nodes.iter().map(|(n, _)| (n.start, n.end)).collect();
    spans.sort_unstable();
    let mut covered = Vec::with_capacity(spans.len());
    let mut end = 0;
    for s in &spans {
        end = end.max(s.1);
        covered.push(end);
    }
    let mut gaps = std::collections::BTreeMap::new();
    for slot in slots {
        let i = spans.partition_point(|s| s.0 <= slot);
        let before = if i == 0 { 0 } else { covered[i - 1] };
        if before > slot {
            continue;
        }
        let Some(sec) = model
            .sections
            .iter()
            .find(|s| slot >= s.addr && slot < s.addr.saturating_add(s.size.vm.max(s.size.file)))
            .filter(|s| !s.code())
        else {
            continue;
        };
        let lo = before.max(sec.addr);
        let hi = spans
            .get(i)
            .map_or(u64::MAX, |s| s.0)
            .min(sec.addr.saturating_add(sec.size.vm.max(sec.size.file)));
        gaps.entry(lo).or_insert((hi, sec.name.clone()));
    }
    for (lo, (hi, section)) in gaps {
        nodes.push(unlabeled(lo, hi, section));
    }
}

/// Unlabeled data at `[start, end)`, in `section`.
pub(super) fn unlabeled(start: u64, end: u64, section: String) -> (Node, Info) {
    (
        Node {
            start,
            end,
            code: false,
        },
        Info {
            name: String::new(),
            aliases: Vec::new(),
            kind: None,
            unlabeled: Some(section),
        },
    )
}

/// The ranges of `model`'s sections (those of code, or the others) that none
/// of `covered` (starts and ends) is in, as unlabeled data: in order, and
/// apart from one another.
pub(super) fn uncovered(
    mut covered: Vec<(u64, u64)>,
    model: &Model,
    code: bool,
) -> Vec<(Node, Info)> {
    covered.sort_unstable();
    let mut sections: Vec<_> = model.sections.iter().filter(|s| s.code() == code).collect();
    sections.sort_by_key(|s| s.addr);
    let mut out = Vec::new();
    let mut covered = covered.into_iter().peekable();
    // (Up to here is told of.)
    let mut at = 0u64;
    for s in sections {
        let end = s.addr.saturating_add(s.size.vm.max(s.size.file));
        at = at.max(s.addr);
        while let Some((from, to)) = covered.next_if(|c| c.0 < end) {
            if from > at {
                out.push(unlabeled(at, from, s.name.clone()));
            }
            at = at.max(to);
        }
        if end > at {
            out.push(unlabeled(at, end, s.name.clone()));
            at = end;
        }
    }
    out
}

/// Adds what no node is in of the code's sections (a function's tables after
/// it, say), as unlabeled data, once their functions are all found.
pub(super) fn unnamed_in_code(b: &mut Builder, infos: &mut Vec<Info>, model: &Model, arch: Arch) {
    let covered = b.nodes().iter().map(|n| (n.start, n.end)).collect();
    let (nodes, added): (Vec<Node>, Vec<Info>) =
        uncovered(covered, model, true).into_iter().unzip();
    let placed = b.insert_split(arch, &nodes);
    place(infos, &placed, added);
}

/// Puts `added`, whose nodes are `placed` among all the builder's, with the
/// others.
pub(super) fn place(infos: &mut Vec<Info>, placed: &[u32], added: Vec<Info>) {
    let count = infos.len() + added.len();
    let mut added = placed.iter().copied().zip(added).peekable();
    let mut old = std::mem::take(infos).into_iter();
    for i in 0..count as u32 {
        match added.next_if(|a| a.0 == i) {
            Some((_, info)) => infos.push(info),
            None => infos.extend(old.next()),
        }
    }
}

/// The builder of `nodes` (in its order: by start, outer first), with
/// their names along; unlabeled data split where referred to.
pub(super) fn builder(mut nodes: Vec<(Node, Info)>) -> (Builder, Vec<Info>) {
    nodes.sort_by_key(|(n, _)| (n.start, std::cmp::Reverse(n.end)));
    let (nodes, infos): (Vec<Node>, Vec<Info>) = nodes.into_iter().unzip();
    let mut b = Builder::new(nodes);
    for (i, info) in infos.iter().enumerate() {
        if info.unlabeled.is_some() {
            b.split(i as u32);
        }
    }
    debug_assert!(
        b.nodes()
            .windows(2)
            .all(|w| (w[0].start, std::cmp::Reverse(w[0].end))
                <= (w[1].start, std::cmp::Reverse(w[1].end)))
    );
    (b, infos)
}
