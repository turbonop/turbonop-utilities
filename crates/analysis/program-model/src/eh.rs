//! Symbols for exception-handling data: `.pdata` entries, unwind data, and
//! the language-specific data of the handlers (C++ EH tables for
//! `__CxxFrameHandler3`/`4`, SEH scope tables, GS cookie data).
//!
//! Each is named for the function it describes (`[unwind] f(int)`). Data
//! shared by several functions (folded functions share their unwind data)
//! is listed once, for the first function, in `.pdata` order.

use turbonop_hash::{Map as HashMap, Set as HashSet};

use turbonop_coff::Machine;
use turbonop_core::Rva;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::exception::{RuntimeFunction, arm_xdata_extent};

use crate::Size;
use crate::symbols::{Symbol, SymbolKind};

/// Bounds the length of chains of chained unwind data (input is untrusted).
const MAX_CHAIN: u32 = 32;

/// What a handler's language-specific data is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handler {
    /// `__CxxFrameHandler`/`2`/`3`: the RVA of a `FuncInfo`.
    Cxx3,
    /// `__CxxFrameHandler4`: the RVA of a compressed `FuncInfo4`.
    Cxx4,
    /// `__C_specific_handler`: a scope table.
    Seh,
    /// `__GSHandlerCheck`: GS cookie data.
    Gs,
    /// `__GSHandlerCheck_EH`: a `FuncInfo` RVA, then GS data.
    GsCxx3,
    /// `__GSHandlerCheck_EH4`: a `FuncInfo4` RVA, then GS data.
    GsCxx4,
    /// `__GSHandlerCheck_SEH`: a scope table, then GS data.
    GsSeh,
    /// A handler with no language-specific data we know of.
    Other,
}

impl Handler {
    /// The handler a function's name says it is.
    pub fn from_name(name: &str) -> Self {
        // x86-style decoration does not reach these (x64 and ARM only), but
        // an import of one is `__imp_<name>`.
        let name = name.strip_prefix("__imp_").unwrap_or(name);
        match name {
            "__CxxFrameHandler" | "__CxxFrameHandler2" | "__CxxFrameHandler3" => Handler::Cxx3,
            "__CxxFrameHandler4" => Handler::Cxx4,
            "__C_specific_handler" | "__C_specific_handler_noexcept" => Handler::Seh,
            "__GSHandlerCheck" => Handler::Gs,
            "__GSHandlerCheck_EH" => Handler::GsCxx3,
            "__GSHandlerCheck_EH4" => Handler::GsCxx4,
            "__GSHandlerCheck_SEH" | "__GSHandlerCheck_SEH_noexcept" => Handler::GsSeh,
            _ => Handler::Other,
        }
    }
}

/// How many functions' data a handler is recognized by, at most.
const SAMPLES: usize = 64;

/// The handlers of an image with nothing to name them, by the data their
/// functions have for them: what each is, if all of its data (of the first
/// functions with it) reads as that handler's. One that checks a GS cookie
/// before it calls another reads as the other.
pub fn handlers_by_data(pe: &ImageFile<'_>) -> HashMap<u64, Handler> {
    let arm32 = pe.machine() == Machine::ARMNT;
    let mut data: HashMap<u64, Vec<u32>> = HashMap::default();
    for e in pe.runtime_functions().filter(|e| e.in_exception_directory) {
        let found = match e.function {
            RuntimeFunction::X64 { unwind, .. } if unwind.get() & 1 == 0 => {
                pe.x64_unwind_info(unwind).and_then(|info| {
                    let data = info.handler_data()?;
                    (info.chained().is_none()).then_some((info.handler()?.get(), data.get()))
                })
            }
            RuntimeFunction::Arm { unwind, .. } if unwind & 3 == 0 && unwind != 0 => {
                arm_xdata_extent(pe, Rva(unwind), arm32).and_then(|(size, handler)| {
                    let handler = handler?.get();
                    let handler = if arm32 { handler & !1 } else { handler };
                    Some((handler, unwind.saturating_add(size)))
                })
            }
            _ => None,
        };
        if let Some((handler, at)) = found {
            let of = data.entry(u64::from(handler)).or_default();
            if of.len() < SAMPLES {
                of.push(at);
            }
        }
    }
    let shapes = Shapes::new(pe);
    data.into_iter()
        .filter_map(|(handler, data)| Some((handler, shapes.handler(&data)?)))
        .collect()
}

/// Tells what handlers' data is by what it holds.
struct Shapes<'a, 'data> {
    pe: &'a ImageFile<'data>,
    /// Where the image's code is.
    code: Vec<(u32, u32)>,
}

impl<'a, 'data> Shapes<'a, 'data> {
    fn new(pe: &'a ImageFile<'data>) -> Self {
        let code = pe
            .sections()
            .iter()
            .filter(|s| {
                s.characteristics.get() & turbonop_coff::section_characteristics::MEM_EXECUTE != 0
            })
            .map(|s| {
                let start = s.virtual_address.get();
                (start, start.saturating_add(s.virtual_size.get()))
            })
            .collect();
        Self { pe, code }
    }

    /// The handler all of `data` is for.
    fn handler(&self, data: &[u32]) -> Option<Handler> {
        if data.iter().all(|&at| self.is_cxx3(at)) {
            Some(Handler::Cxx3)
        } else if data.iter().all(|&at| self.is_scope_table(at)) {
            Some(Handler::Seh)
        } else if data.iter().all(|&at| self.is_cxx4(at)) {
            Some(Handler::Cxx4)
        } else {
            None
        }
    }

    fn is_code(&self, rva: u32) -> bool {
        self.code.iter().any(|r| (r.0..r.1).contains(&rva))
    }

    fn is_cxx3(&self, at: u32) -> bool {
        let info = self.pe.u32_at_rva(Rva(at));
        info.is_some_and(|info| self.pe.func_info(Rva(info)).is_some())
    }

    fn is_scope_table(&self, at: u32) -> bool {
        let scopes = self.pe.scope_table(Rva(at));
        !scopes.is_empty()
            && scopes.iter().all(|s| {
                let (begin, end) = (s.begin.get(), s.end.get());
                let (handler, target) = (s.handler.get(), s.jump_target.get());
                begin <= end
                    && self.is_code(begin)
                    // (1: what `__except (1)` has for a filter.)
                    && (handler == 1 || self.is_code(handler))
                    && (target == 0 || self.is_code(target))
            })
    }

    fn is_cxx4(&self, at: u32) -> bool {
        let pe = self.pe;
        let Some(info) = pe
            .u32_at_rva(Rva(at))
            .and_then(|info| pe.func_info4(Rva(info)))
        else {
            return false;
        };
        // (Every such function has states to leave, or blocks to try.)
        let actions = info.unwind_map.map(|m| {
            pe.unwind_map4(m).is_some_and(|m| {
                let mut actions = m.entries.iter().filter_map(|e| e.action);
                actions.all(|a| self.is_code(a.get()))
            })
        });
        let catches = info.try_map.map(|m| {
            pe.try_map4(m).is_some_and(|m| {
                m.entries.iter().all(|block| {
                    pe.handler_map4(block.handlers)
                        .is_some_and(|h| h.entries.iter().all(|h| self.is_code(h.handler.get())))
                })
            })
        });
        let ip_map = if info.is_separated() {
            pe.segment_map4(info.ip_map).is_some()
        } else {
            pe.ip_to_state4(info.ip_map).is_some()
        };
        ip_map
            && actions != Some(false)
            && catches != Some(false)
            && (actions.is_some() || catches.is_some() || info.noexcept())
    }
}

/// What the builder needs to know about the image's other symbols.
pub trait Context {
    /// The name of the function (or other symbol) containing `addr`.
    fn target_name(&self, addr: u64) -> Option<String>;
    /// The handler whose code is at `addr`.
    fn handler(&self, addr: u64) -> Handler;
}

struct Builder<'a, 'data> {
    pe: &'a ImageFile<'data>,
    /// The handler whose code is at an address.
    handler: &'a dyn Fn(u64) -> Handler,
    seen: HashSet<u64>,
    out: Vec<Symbol>,
    /// Each of `out`'s symbols' target (they are named last, in
    /// parallel).
    targets: Vec<u64>,
    x64_gs_alignment: bool,
}

impl Builder<'_, '_> {
    fn name(context: &impl Context, kind: SymbolKind, target: u64) -> String {
        let prefix = kind.prefix().unwrap_or("");
        match context.target_name(target) {
            Some(n) => format!("{prefix} {n}"),
            None => format!("{prefix} <unnamed code at 0x{target:X}>"),
        }
    }

    /// Adds a symbol unless one is already at `addr`; returns whether it
    /// was added.
    fn add(&mut self, kind: SymbolKind, addr: u64, size: u64, target: u64) -> bool {
        if size == 0 || !self.seen.insert(addr) {
            return false;
        }
        self.targets.push(target);
        self.out.push(Symbol {
            addr,
            size: Size::new(size, size),
            kind,
            folded: false,
            name: String::new(),
            compiland: None,
            file_static: false,
        });
        true
    }

    fn u32(&self, rva: u32) -> Option<u32> {
        let b = self.pe.bytes_at_rva(Rva(rva), 4).ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    /// x64 unwind data at `rva`, for the function at `target`.
    fn x64_unwind(&mut self, target: u64, rva: u32, depth: u32) {
        if depth > MAX_CHAIN || self.seen.contains(&u64::from(rva)) {
            return;
        }
        let Some(info) = self.pe.x64_unwind_info(Rva(rva)) else {
            return;
        };
        // Version 0 with no flags: a stub (incremental linking leaves them).
        if info.version == 0 && info.flags == 0 {
            return;
        }
        let size = u64::from(info.size());
        if let Some(chained) = info.chained() {
            self.add(SymbolKind::ChainUnwind, u64::from(rva), size, target);
            if let RuntimeFunction::X64 { begin, unwind, .. } = chained {
                self.x64_unwind(u64::from(begin.get()), unwind.get(), depth + 1);
            }
            return;
        }
        let data = info.handler_data().map(turbonop_core::Rva::get);
        let extra = match (info.handler(), data) {
            (Some(handler), Some(data)) => {
                let kind = (self.handler)(u64::from(handler.get()));
                self.handler_data(target, kind, data)
            }
            _ => 0,
        };
        self.add(SymbolKind::Unwind, u64::from(rva), size + extra, target);
    }

    /// ARM or ARM64 `.xdata` at `rva`.
    fn arm_unwind(&mut self, target: u64, rva: u32, arm32: bool) {
        if self.seen.contains(&u64::from(rva)) {
            return;
        }
        let Some((size, handler)) = arm_xdata_extent(self.pe, Rva(rva), arm32) else {
            return;
        };
        let extra = match handler {
            Some(h) => {
                let h = if arm32 { h.get() & !1 } else { h.get() };
                let kind = (self.handler)(u64::from(h));
                self.handler_data(target, kind, rva.saturating_add(size))
            }
            None => 0,
        };
        self.add(
            SymbolKind::Unwind,
            u64::from(rva),
            u64::from(size) + extra,
            target,
        );
    }

    /// Adds the tables a handler's data at `data` points to, and returns
    /// the data's own size (which belongs to the unwind data).
    fn handler_data(&mut self, target: u64, kind: Handler, data: u32) -> u64 {
        let scope_table = |b: &Self| -> u64 { 4 + 16 * u64::from(b.u32(data).unwrap_or(0)) };
        let gs = |b: &Self, at: u32| -> u64 {
            let word = b.u32(at).unwrap_or(0);
            // On x64, aligned frames add the aligned base offset and the
            // alignment.
            if b.x64_gs_alignment && word & 4 != 0 {
                12
            } else {
                4
            }
        };
        match kind {
            Handler::Cxx3 | Handler::GsCxx3 => {
                if let Some(info) = self.u32(data) {
                    self.cxx3(target, info);
                }
                if kind == Handler::GsCxx3 {
                    4 + gs(self, data + 4)
                } else {
                    4
                }
            }
            Handler::Cxx4 | Handler::GsCxx4 => {
                if let Some(info) = self.u32(data) {
                    self.cxx4(target, info);
                }
                if kind == Handler::GsCxx4 {
                    4 + gs(self, data + 4)
                } else {
                    4
                }
            }
            Handler::Seh => scope_table(self),
            Handler::GsSeh => {
                let table = scope_table(self);
                table + gs(self, data + table as u32)
            }
            Handler::Gs => gs(self, data),
            Handler::Other => 0,
        }
    }

    /// `__CxxFrameHandler3` tables.
    fn cxx3(&mut self, target: u64, rva: u32) {
        let Some(info) = self.pe.func_info(Rva(rva)) else {
            return;
        };
        if !self.add(SymbolKind::CppXdata, u64::from(rva), 40, target) {
            return;
        }
        let max_state = u64::try_from(info.max_state.get()).unwrap_or(0);
        self.add(
            SymbolKind::StateUnwindMap,
            u64::from(info.unwind_map.get()),
            max_state * 8,
            target,
        );
        let try_map = u64::from(info.try_block_map.get());
        self.add(
            SymbolKind::TryMap,
            try_map,
            u64::from(info.try_blocks.get()) * 20,
            target,
        );
        for block in self.pe.try_block_map(info) {
            let catches = u64::try_from(block.catches.get()).unwrap_or(0);
            self.add(
                SymbolKind::HandlerMap,
                u64::from(block.handler_array.get()),
                catches * 20,
                target,
            );
        }
        self.add(
            SymbolKind::IpToStateMap,
            u64::from(info.ip_to_state_map.get()),
            u64::from(info.ip_map_entries.get()) * 8,
            target,
        );
    }

    /// `__CxxFrameHandler4` tables.
    fn cxx4(&mut self, target: u64, rva: u32) {
        let Some(info) = self.pe.func_info4(Rva(rva)) else {
            return;
        };
        if !self.add(
            SymbolKind::CppXdata,
            u64::from(rva),
            u64::from(info.size),
            target,
        ) {
            return;
        }
        if let Some(map) = info.unwind_map.and_then(|m| self.pe.unwind_map4(m)) {
            self.add(
                SymbolKind::StateUnwindMap,
                u64::from(map.rva.get()),
                u64::from(map.size),
                target,
            );
        }
        if let Some(map) = info.try_map.and_then(|m| self.pe.try_map4(m)) {
            self.add(
                SymbolKind::TryMap,
                u64::from(map.rva.get()),
                u64::from(map.size),
                target,
            );
            for block in &map.entries {
                if let Some(h) = self.pe.handler_map4(block.handlers) {
                    self.add(
                        SymbolKind::HandlerMap,
                        u64::from(h.rva.get()),
                        u64::from(h.size),
                        target,
                    );
                }
            }
        }
        if info.is_separated() {
            let Some(segments) = self.pe.segment_map4(info.ip_map) else {
                return;
            };
            self.add(
                SymbolKind::SegmentMap,
                u64::from(segments.rva.get()),
                u64::from(segments.size),
                target,
            );
            // Each segment's map is named for the code it starts.
            for s in &segments.entries {
                if let Some(map) = self.pe.ip_to_state4(s.ip_map) {
                    self.add(
                        SymbolKind::IpToStateMap,
                        u64::from(map.rva.get()),
                        u64::from(map.size),
                        u64::from(s.segment.get()),
                    );
                }
            }
        } else if let Some(map) = self.pe.ip_to_state4(info.ip_map) {
            self.add(
                SymbolKind::IpToStateMap,
                u64::from(map.rva.get()),
                u64::from(map.size),
                target,
            );
        }
    }
}

/// The exception-handling symbols of `pe`.
pub fn symbols(pe: &ImageFile<'_>, context: &(impl Context + Sync)) -> Vec<Symbol> {
    scan(pe, &|addr| context.handler(addr)).named(context)
}

/// The exception-handling symbols of `pe`, found (`handler`: the handler
/// at an address), to be named (see [`Scanned::named`]).
pub struct Scanned {
    out: Vec<Symbol>,
    targets: Vec<u64>,
}

/// [`symbols`], but for their names: what needs only the handlers.
pub fn scan(pe: &ImageFile<'_>, handler: &dyn Fn(u64) -> Handler) -> Scanned {
    let arm32 = pe.machine() == Machine::ARMNT;
    let mut b = Builder {
        pe,
        handler,
        seen: HashSet::default(),
        out: Vec::new(),
        targets: Vec::new(),
        x64_gs_alignment: !matches!(pe.machine(), Machine::ARMNT | Machine::ARM64),
    };
    let entries: Vec<_> = pe
        .runtime_functions()
        .filter(|e| e.in_exception_directory)
        .collect();
    for e in &entries {
        let addr = u64::from(e.rva.get());
        match e.function {
            RuntimeFunction::X64 { begin, end, unwind } => {
                if begin.get() == 0 && end.get() == 0 && unwind.get() == 0 {
                    continue;
                }
                b.add(SymbolKind::Pdata, addr, 12, u64::from(begin.get()));
            }
            RuntimeFunction::Arm { begin, unwind } => {
                if begin.get() == 0 && unwind == 0 {
                    continue;
                }
                let target = u64::from(if arm32 { begin.get() & !1 } else { begin.get() });
                let kind = match unwind & 3 {
                    0 => SymbolKind::Pdata,
                    3 => SymbolKind::ForwarderPdata,
                    _ => SymbolKind::PackedPdata,
                };
                b.add(kind, addr, 8, target);
            }
        }
    }
    // Unwind data in `.pdata` order (the first function to use shared data
    // names it).
    for e in &entries {
        match e.function {
            RuntimeFunction::X64 { begin, unwind, .. } => {
                // An odd unwind RVA marks an entry that points to another
                // entry (as BBT writes them), not to unwind data.
                if unwind.get() & 1 == 0 && unwind.get() != 0 {
                    b.x64_unwind(u64::from(begin.get()), unwind.get(), 0);
                }
            }
            RuntimeFunction::Arm { begin, unwind } if unwind & 3 == 0 && unwind != 0 => {
                let target = u64::from(if arm32 { begin.get() & !1 } else { begin.get() });
                b.arm_unwind(target, unwind, arm32);
            }
            RuntimeFunction::Arm { .. } => {}
        }
    }
    Scanned {
        out: b.out,
        targets: b.targets,
    }
}

impl Scanned {
    /// Each symbol's address, and that of what it describes.
    pub fn targets(&self) -> impl Iterator<Item = (u64, u64)> {
        self.out
            .iter()
            .map(|s| s.addr)
            .zip(self.targets.iter().copied())
    }

    /// The symbols, each named by what `context` says is at its target
    /// (on every core), by address.
    pub fn named(mut self, context: &(impl Context + Sync)) -> Vec<Symbol> {
        let mut named: Vec<(&mut Symbol, u64)> = self
            .out
            .iter_mut()
            .zip(self.targets.iter().copied())
            .collect();
        turbonop_par::for_each_chunk_mut(&mut named, 4096, |part| {
            for (s, target) in part {
                s.name = Builder::name(context, s.kind, *target);
            }
        });
        drop(named);
        self.out.sort_by_key(|s| s.addr);
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handlers_by_name() {
        assert_eq!(Handler::from_name("__CxxFrameHandler3"), Handler::Cxx3);
        assert_eq!(Handler::from_name("__CxxFrameHandler"), Handler::Cxx3);
        assert_eq!(Handler::from_name("__CxxFrameHandler4"), Handler::Cxx4);
        assert_eq!(
            Handler::from_name("__imp___CxxFrameHandler4"),
            Handler::Cxx4
        );
        assert_eq!(
            Handler::from_name("__C_specific_handler_noexcept"),
            Handler::Seh
        );
        assert_eq!(Handler::from_name("__GSHandlerCheck"), Handler::Gs);
        assert_eq!(Handler::from_name("__GSHandlerCheck_EH"), Handler::GsCxx3);
        assert_eq!(Handler::from_name("__GSHandlerCheck_EH4"), Handler::GsCxx4);
        assert_eq!(Handler::from_name("__GSHandlerCheck_SEH"), Handler::GsSeh);
        assert_eq!(Handler::from_name("RtlpExceptionHandler"), Handler::Other);
    }
}
