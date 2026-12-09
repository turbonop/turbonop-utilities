//! What exception handling costs each function ([`exceptions`]): its
//! unwind information (an ELF `.eh_frame` FDE, or 32-bit ARM's
//! `.ARM.exidx` entry and its `.ARM.extab` opcodes; a PE `.pdata` entry
//! and its unwind data), and its handlers' data (an ELF LSDA in
//! `.gcc_except_table`, or after its opcodes in `.ARM.extab`; MSVC's C++
//! EH tables, SEH scope tables): the cleanups and handlers it runs when an
//! exception passes through it.
//!
//! And which functions carry cleanups though nothing they reach can throw
//! ([`Exceptions::needless`]): their handlers' data is only there because
//! the compiler couldn't tell (what they call isn't `noexcept`). A function
//! may throw if it throws (`__cxa_throw`, `__cxa_rethrow`,
//! `_Unwind_RaiseException`, `_CxxThrowException`), calls through a pointer
//! (anything), calls an import of C++ (not C's: C doesn't throw), or calls
//! one that may.
//!
//! Mach-O's: each function's share of its compact unwind
//! (`__unwind_info`), its FDE in `__eh_frame` if it has one (the compact
//! encoding can't say how to unwind it), and the LSDA the compact unwind's
//! index names for it (in `__gcc_except_tab`).

use rustc_hash::{FxHashMap, FxHashSet};
use turbonop_image::ImageView;

use crate::symbols::{Symbol, SymbolKind};
use crate::xref::Xref;
use turbonop_xref::Edge;

/// What exception handling costs one function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FunctionEh {
    /// The function (a node of the graph).
    pub node: u32,
    /// Its unwind information's bytes.
    pub unwind: u64,
    /// Its handlers' data's bytes (cleanups, catches): none if it has none.
    pub handlers: u64,
}

/// An image's exception handling, by function.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exceptions {
    /// By function, most costly first.
    pub functions: Vec<FunctionEh>,
    /// The functions with handlers' data that nothing they reach can
    /// throw through (indexes into `functions`).
    pub needless: Vec<usize>,
}

impl Exceptions {
    /// Their unwind information's bytes, and their handlers' data's.
    pub fn totals(&self) -> (u64, u64) {
        self.functions
            .iter()
            .fold((0, 0), |(u, h), f| (u + f.unwind, h + f.handlers))
    }
}

/// The exception handling of the image of graph `x`.
pub fn exceptions(
    image: &turbonop_image::AnyImage<'_>,
    x: &Xref,
    symbols: &[Symbol],
) -> Exceptions {
    let mut costs: FxHashMap<u32, (u64, u64)> = FxHashMap::default();
    if image.elf().is_some() {
        elf_costs(image, x, &mut costs);
        arm_costs(image, x, &mut costs);
    } else if let Some(m) = image.macho() {
        macho_costs(image, m, x, &mut costs);
    } else if image.coff().is_some() {
        pe_costs(x, symbols, &mut costs);
    }
    let mut functions: Vec<FunctionEh> = costs
        .into_iter()
        .filter(|(_, (u, h))| u + h > 0)
        .map(|(node, (unwind, handlers))| FunctionEh {
            node,
            unwind,
            handlers,
        })
        .collect();
    functions.sort_by(|a, b| {
        (b.unwind + b.handlers)
            .cmp(&(a.unwind + a.handlers))
            .then_with(|| a.node.cmp(&b.node))
    });
    // (Only if something has handlers' data: which may throw is a pass
    // over all the code.)
    let throws = if functions.iter().any(|f| f.handlers > 0) {
        may_throw(image, x)
    } else {
        FxHashSet::default()
    };
    let needless = functions
        .iter()
        .enumerate()
        .filter(|(_, f)| {
            f.handlers > 0 && !throws.contains(&f.node) && !reaches_throw(x, f.node, &throws)
        })
        .map(|(i, _)| i)
        .collect();
    Exceptions {
        functions,
        needless,
    }
}

/// ELF: each function's FDE (its entry in `.eh_frame`, to the next), and
/// its LSDA (in `.gcc_except_table`, to the next LSDA or the section's
/// end).
fn elf_costs(
    image: &turbonop_image::AnyImage<'_>,
    x: &Xref,
    costs: &mut FxHashMap<u32, (u64, u64)>,
) {
    let sections = image.sections();
    let fdes: Vec<(u64, u64, Option<u64>)> = crate::frames::frames(image)
        .into_iter()
        .filter(|_| image.elf().is_some())
        .map(|f| (f.function, f.size, f.lsda))
        .collect();
    // The LSDAs, by address, each to the next (or its section's end).
    let tables: Vec<(u64, u64)> = sections
        .iter()
        .filter(|s| s.name == b".gcc_except_table")
        .map(|s| (s.address, s.address + s.vm_size))
        .collect();
    let mut lsdas: Vec<u64> = fdes.iter().filter_map(|f| f.2).collect();
    lsdas.sort_unstable();
    lsdas.dedup();
    let lsda_size = |at: u64| -> u64 {
        let end = tables
            .iter()
            .find(|t| (t.0..t.1).contains(&at))
            .map_or(at, |t| t.1);
        let i = lsdas.partition_point(|&l| l <= at);
        lsdas.get(i).copied().filter(|&n| n < end).unwrap_or(end) - at
    };
    for (pc, size, lsda) in fdes {
        let Some(n) = x.graph.node_at(pc) else {
            continue;
        };
        let e = costs.entry(n).or_default();
        e.0 += size;
        if let Some(l) = lsda {
            e.1 += lsda_size(l);
        }
    }
}

/// Mach-O: each function's share of `__unwind_info` (the section's bytes
/// over its entries), its `__eh_frame` FDE if it has one, and its LSDA (to
/// the next LSDA, or `__gcc_except_tab`'s end) as the compact unwind's
/// index names it.
fn macho_costs(
    image: &turbonop_image::AnyImage<'_>,
    m: &turbonop_macho::MachO<'_>,
    x: &Xref,
    costs: &mut FxHashMap<u32, (u64, u64)>,
) {
    use turbonop_macho_image::unwind_info::UnwindInfo;
    let sections = image.sections();
    let base = m
        .segments()
        .iter()
        .find(|s| s.fileoff == 0 && s.filesize > 0)
        .map_or(0, |s| s.vmaddr);
    // Each function's FDE.
    for f in crate::frames::frames(image) {
        if let Some(n) = x.graph.node_starting_at(f.function) {
            costs.entry(n).or_default().0 += f.size;
        }
    }
    let Some(s) = sections.iter().find(|s| s.name == b"__unwind_info") else {
        return;
    };
    let Some(data) = image.bytes_at(s.address, s.file_size.min(s.vm_size)) else {
        return;
    };
    let Some(info) = UnwindInfo::parse(data, image.endian()) else {
        return;
    };
    let entries = info.entries();
    let share = data.len() as u64 / entries.len().max(1) as u64;
    let lsdas: Vec<(u64, u64)> = entries
        .iter()
        .filter_map(|e| {
            let l = info.lsda(e.function)?;
            Some((base + u64::from(e.function), base + u64::from(l)))
        })
        .collect();
    let mut starts: Vec<u64> = lsdas.iter().map(|l| l.1).collect();
    starts.sort_unstable();
    starts.dedup();
    let table_end = sections
        .iter()
        .find(|s| s.name == b"__gcc_except_tab")
        .map(|s| s.address + s.vm_size);
    for e in &entries {
        if let Some(n) = x.graph.node_starting_at(base + u64::from(e.function)) {
            costs.entry(n).or_default().0 += share;
        }
    }
    for (function, lsda) in lsdas {
        let Some(n) = x.graph.node_starting_at(function) else {
            continue;
        };
        let next = starts.get(starts.partition_point(|&a| a <= lsda)).copied();
        let end = next.or(table_end).unwrap_or(lsda).max(lsda);
        costs.entry(n).or_default().1 += end - lsda;
    }
}

/// 32-bit ARM's (EHABI): each function's `.ARM.exidx` entry (8 bytes)
/// and, if its opcodes don't fit in it, its `.ARM.extab` entry: the words
/// of its opcodes are unwind information, and what follows them to the
/// next entry (a personality routine's data: GCC's LSDA) is its handlers'.
fn arm_costs(
    image: &turbonop_image::AnyImage<'_>,
    x: &Xref,
    costs: &mut FxHashMap<u32, (u64, u64)>,
) {
    use turbonop_elf::arm_exidx::Exidx;
    let sections = image.sections();
    let Some(exidx) = sections.iter().find(|s| s.name == b".ARM.exidx") else {
        return;
    };
    let Some(data) = image.bytes_at(exidx.address, exidx.file_size.min(exidx.vm_size)) else {
        return;
    };
    let index = Exidx {
        data,
        address: exidx.address,
        endian: image.endian(),
    };
    // (A table entry's words, from the image.)
    let big = image.endian() == turbonop_core::Endian::Big;
    let word = |a: u64| {
        let b: [u8; 4] = image.bytes_at(a, 4)?.try_into().ok()?;
        Some(if big {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    };
    let entries: Vec<_> = (0..index.len())
        .filter_map(|i| index.entry(i, &word))
        .collect();
    // The table entries, by address, each to the next (or its section's
    // end).
    let extab_end = sections
        .iter()
        .find(|s| s.name == b".ARM.extab")
        .map(|s| s.address + s.vm_size);
    let mut tables: Vec<u64> = entries.iter().filter_map(|e| e.table).collect();
    tables.sort_unstable();
    tables.dedup();
    for e in &entries {
        let Some(n) = x.graph.node_at(e.function & !1) else {
            continue;
        };
        let mut unwind = 8;
        let mut handlers = 0;
        if let Some(t) = e.table {
            let next = tables.get(tables.partition_point(|&a| a <= t)).copied();
            let end = next.or(extab_end).unwrap_or(t).max(t);
            let words = e.table_unwind_bytes();
            let size = end - t;
            unwind += words.min(size);
            handlers = size.saturating_sub(words);
        }
        let c = costs.entry(n).or_default();
        c.0 += unwind;
        c.1 += handlers;
    }
}

/// PE: the exception data attached to each function in the graph (its
/// `.pdata` entry, unwind data, and handlers' data), through at most two
/// owners (a function owns its `.pdata` entry, which owns its unwind data,
/// which owns its handlers').
fn pe_costs(x: &Xref, symbols: &[Symbol], costs: &mut FxHashMap<u32, (u64, u64)>) {
    let kinds: FxHashMap<u64, SymbolKind> = symbols.iter().map(|s| (s.addr, s.kind)).collect();
    let handlers = |k: SymbolKind| {
        matches!(
            k,
            SymbolKind::CppXdata
                | SymbolKind::StateUnwindMap
                | SymbolKind::TryMap
                | SymbolKind::HandlerMap
                | SymbolKind::IpToStateMap
                | SymbolKind::SegmentMap
        )
    };
    let unwind = |k: SymbolKind| {
        matches!(
            k,
            SymbolKind::Pdata
                | SymbolKind::PackedPdata
                | SymbolKind::ForwarderPdata
                | SymbolKind::Unwind
                | SymbolKind::ChainUnwind
        )
    };
    // (Each once, for the first function: a catch funclet shares its
    // parent's handlers' data.)
    let mut claimed: FxHashSet<u32> = FxHashSet::default();
    for f in x.ids().filter(|&n| x.graph.nodes()[n as usize].code) {
        let mut stack = vec![(f, 0u32)];
        let mut seen = FxHashSet::default();
        while let Some((n, depth)) = stack.pop() {
            for &(to, e) in x.graph.references(n) {
                if e != Edge::Attached || !seen.insert(to) || depth > 3 {
                    continue;
                }
                let node = x.graph.nodes()[to as usize];
                if let Some(&k) = kinds.get(&node.start)
                    && claimed.insert(to)
                {
                    let size = node.end - node.start;
                    let c = costs.entry(f).or_default();
                    if handlers(k) {
                        c.1 += size;
                    } else if unwind(k) {
                        c.0 += size;
                    }
                }
                stack.push((to, depth + 1));
            }
        }
    }
}

/// The names of what throws.
fn throws_by_name(name: &str) -> bool {
    let base = name
        .split('(')
        .next()
        .unwrap_or(name)
        .trim_start_matches('_');
    matches!(
        base,
        "cxa_throw" | "cxa_rethrow" | "Unwind_RaiseException" | "CxxThrowException"
    ) || name.starts_with("std::__throw_")
        || name.starts_with("std::rethrow_exception")
}

/// The functions of graph `x` that may throw: those that throw, call
/// through a pointer, or call (or tail-call) an import of C++'s, and those
/// that call them.
fn may_throw(image: &turbonop_image::AnyImage<'_>, x: &Xref) -> FxHashSet<u32> {
    let nodes = x.graph.nodes();
    let mut out: FxHashSet<u32> = FxHashSet::default();
    let mut code = Vec::new();
    for n in x.ids() {
        let name = x.names[n as usize].as_str();
        let node = nodes[n as usize];
        if throws_by_name(name) {
            out.insert(n);
            continue;
        }
        // An import, or what else the linker made (no compile unit's: a
        // PLT entry): C++'s may throw (a name with parameters, or mangled;
        // C's has neither).
        if node.code
            && x.contribution[n as usize].is_none()
            && (name.contains('(')
                || name.contains("::")
                || name.starts_with("_Z")
                || name.starts_with('?'))
        {
            out.insert(n);
            continue;
        }
        if node.code {
            code.push(n);
        }
    }
    // What calls what the graph doesn't know: decoded in parallel.
    let threads = std::thread::available_parallelism()
        .map_or(1, std::num::NonZero::get)
        .min(code.len().max(1));
    let chunk = code.len().div_ceil(threads).max(1);
    let unknown: Vec<u32> = std::thread::scope(|scope| {
        let handles: Vec<_> = code
            .chunks(chunk)
            .map(|part| {
                scope.spawn(move || {
                    part.iter()
                        .copied()
                        .filter(|&n| {
                            let node = nodes[n as usize];
                            calls_unknown(image, x, node.start, node.end)
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().unwrap_or_default())
            .collect()
    });
    out.extend(unknown);
    // And their callers, to a fixed point (backwards over calls).
    let mut work: Vec<u32> = out.iter().copied().collect();
    while let Some(n) = work.pop() {
        for &(from, e) in x.graph.referrers(n) {
            if matches!(e, Edge::Call | Edge::Jump) && out.insert(from) {
                work.push(from);
            }
        }
    }
    out
}

/// Whether `f` calls (or tail-calls) anything in `throws`.
fn reaches_throw(x: &Xref, f: u32, throws: &FxHashSet<u32>) -> bool {
    x.graph
        .references(f)
        .iter()
        .any(|&(to, e)| matches!(e, Edge::Call | Edge::Jump) && throws.contains(&to))
}

/// Whether the code `[start, end)` calls what the graph doesn't know: a
/// pointer (x86's `call` of a register or memory, an import's address
/// table entry among them; ARM64's `blr` and its authenticated forms), or
/// an address no function of `x` starts at (an unresolved symbol's).
fn calls_unknown(image: &turbonop_image::AnyImage<'_>, x: &Xref, start: u64, end: u64) -> bool {
    use turbonop_core::Arch;
    let arch = x.arch;
    let known = |to: u64| x.graph.node_starting_at(to).is_some();
    let Some(code) = image.bytes_at(start, end - start) else {
        return false;
    };
    match arch {
        Arch::X86 | Arch::X64 => {
            let mode = if arch == Arch::X86 {
                turbonop_x86::Mode::Bits32
            } else {
                turbonop_x86::Mode::Bits64
            };
            let mut at = 0usize;
            while at < code.len() {
                let pc = start + at as u64;
                let Ok(inst) = turbonop_x86::decode(&code[at..], mode) else {
                    return false;
                };
                if inst.mnemonic() == turbonop_x86::Mnemonic::Call
                    && inst.operands().iter().any(|o| match o {
                        turbonop_x86::Operand::Register(_) | turbonop_x86::Operand::Memory(_) => {
                            true
                        }
                        turbonop_x86::Operand::Relative(_) | turbonop_x86::Operand::Absolute(_) => {
                            inst.branch_target(pc).is_some_and(|to| !known(to))
                        }
                        _ => false,
                    })
                {
                    return true;
                }
                at += inst.len().max(1);
            }
            false
        }
        Arch::Arm64 => code.as_chunks::<4>().0.iter().enumerate().any(|(i, w)| {
            let word = u32::from_le_bytes(*w);
            // BL to what isn't a function's start.
            if word & 0xFC00_0000 == 0x9400_0000 {
                let imm = i64::from(((word & 0x03FF_FFFF) << 6).cast_signed() >> 6) * 4;
                let pc = start + i as u64 * 4;
                return !known(pc.wrapping_add_signed(imm));
            }
            // BLR, BLRAA/BLRAB/BLRAAZ/BLRABZ: the BLR group.
            word & 0xFFFF_FC1F == 0xD63F_0000 || word & 0xFEFF_F800 == 0xD63F_0800
        }),
        // (Thumb-2: a call through a register, or to what isn't a
        // function's start.)
        Arch::Arm => {
            let mut at = 0usize;
            while at < code.len() {
                let pc = start + at as u64;
                let Some(i) = turbonop_flow::decode_arm32(&code[at..], pc, true) else {
                    return false;
                };
                if i.flow == turbonop_flow::Flow::Call && i.target.is_none_or(|t| !known(t & !1)) {
                    return true;
                }
                at += usize::from(i.len).max(2);
            }
            false
        }
        _ => false,
    }
}
