//! The symbols of what a PE image itself describes: its exception data
//! ([`crate::eh`]), its imports and directories ([`crate::pe_symbols`]), and
//! its resources ([`crate::rsrc`]), whatever names the rest: a PDB, DWARF, a
//! linker's map, or nothing.

use turbonop_hash::{Map as HashMap, Set as HashSet};
use turbonop_pe_image::{ImageFile, directory};

use crate::eh::{Context, Handler, Scanned};
use crate::symbols::{Symbol, SymbolKind};

/// The exception handlers among the functions `named` (each with its
/// address), by address; and those known by their data, if `by_data` (no
/// names say which they are).
pub(crate) fn handlers<'n>(
    pe: &ImageFile<'_>,
    named: impl Iterator<Item = (&'n str, u64)>,
    by_data: bool,
) -> HashMap<u64, Handler> {
    let mut handlers: HashMap<u64, Handler> = named
        .map(|(name, addr)| (addr, Handler::from_name(name)))
        .filter(|&(_, h)| h != Handler::Other)
        .collect();
    if by_data {
        for (addr, h) in crate::eh::handlers_by_data(pe) {
            handlers.entry(addr).or_insert(h);
        }
    }
    handlers
}

/// What an image describes, its exception data scanned.
pub(crate) struct Structures<'a, 'd> {
    pe: &'a ImageFile<'d>,
    scanned: Scanned,
    handlers: HashMap<u64, Handler>,
}

impl<'a, 'd> Structures<'a, 'd> {
    pub fn scan(pe: &'a ImageFile<'d>, handlers: HashMap<u64, Handler>) -> Self {
        let handler = |addr| handlers.get(&addr).copied().unwrap_or(Handler::Other);
        let scanned = crate::eh::scan(pe, &handler);
        Self {
            pe,
            scanned,
            handlers,
        }
    }

    /// The function each part of the exception data describes, by the part's
    /// address.
    pub fn described(&self) -> HashMap<u64, u64> {
        self.scanned.targets().collect()
    }

    /// The structures' symbols among `named` (sorted by address), which name
    /// the functions the exception data is of. Of those in `.pdata` and the
    /// resource directory none is kept (the entries and resources are), nor
    /// one at the address of one of the image's own structures.
    pub fn among(self, named: Vec<Symbol>) -> Vec<Symbol> {
        // Targets are named by the canonical (non-folded) symbol holding them.
        let canonical: Vec<&Symbol> = named.iter().filter(|s| !s.folded).collect();
        let exception_data = self.scanned.named(&Targets {
            symbols: &canonical,
            handlers: &self.handlers,
        });
        let tables = crate::pe_symbols::symbols(self.pe);
        let pdata = self.pe.data_directory(directory::EXCEPTION).map(|d| {
            let start = u64::from(d.virtual_address.get());
            (start, start + u64::from(d.size.get()))
        });
        let resources = crate::rsrc::resource_range(self.pe);
        let outside =
            |range: Option<(u64, u64)>, addr: u64| range.is_none_or(|(a, e)| addr < a || addr >= e);
        let at: HashSet<u64> = tables.iter().map(|s| s.addr).collect();
        let mut out: Vec<Symbol> = named
            .into_iter()
            .filter(|s| {
                outside(pdata, s.addr) && outside(resources, s.addr) && !at.contains(&s.addr)
            })
            .chain(exception_data)
            .chain(tables)
            .chain(crate::rsrc::symbols(self.pe))
            .collect();
        turbonop_par::sort_by(&mut out, |a, b| a.addr.cmp(&b.addr));
        out
    }
}

/// Names the exception data among `symbols` for the functions now found that
/// it describes: `described` has each one's, by its address.
pub(crate) fn name_exception_data(symbols: &mut [Symbol], described: &HashMap<u64, u64>) {
    let functions: HashMap<u64, String> = symbols
        .iter()
        .filter(|s| !s.folded && matches!(s.kind, SymbolKind::Inferred | SymbolKind::Public))
        .map(|s| (s.addr, s.name.clone()))
        .collect();
    for s in symbols {
        let target = s
            .kind
            .prefix()
            .and_then(|p| Some((p, described.get(&s.addr)?)));
        if let Some((prefix, target)) = target
            && let Some(name) = functions.get(target)
        {
            s.name = format!("{prefix} {name}");
        }
    }
}

/// Names targets by the debug information's symbols, and knows handlers by
/// their names.
struct Targets<'a> {
    /// The canonical symbols, sorted by address.
    symbols: &'a [&'a Symbol],
    handlers: &'a HashMap<u64, Handler>,
}

impl Context for Targets<'_> {
    fn target_name(&self, addr: u64) -> Option<String> {
        let i = self.symbols.partition_point(|s| s.addr <= addr);
        // (A few back, for symbols inside others: data in code, say.)
        let s = self.symbols[..i]
            .iter()
            .rev()
            .take(8)
            .find(|s| addr >= s.addr && addr - s.addr < s.size.vm.max(1))?;
        Some(s.name.clone())
    }

    fn handler(&self, addr: u64) -> Handler {
        self.handlers.get(&addr).copied().unwrap_or(Handler::Other)
    }
}
