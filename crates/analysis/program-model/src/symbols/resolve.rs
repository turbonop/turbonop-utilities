//! Which symbols of the debug information are shown: what each address's
//! say together, those folded there, and how much each takes.

use turbonop_debuginfo::{Symbol as DebugSymbol, SymbolKind as DebugKind};
use turbonop_hash::{Map as HashMap, Set as HashSet};

use super::literals::LITERAL;
use super::{Symbol, SymbolKind, string_literal_length};
use crate::{Model, Size};

/// What the name of a separated block of a function's code begins with: its
/// function's follows.
pub const BLOCK_OF: &str = "Block of code in ";

/// A candidate symbol at one address, before folding is resolved.
struct Candidate<'a> {
    kind: SymbolKind,
    size: u64,
    name: String,
    /// What makes two names at one address the same name.
    identity: (String, u32),
    debug: &'a DebugSymbol,
}

/// How a symbol is shown: from it, its kind, its size, and its name so far.
type Display<'a> = dyn FnMut(&DebugSymbol, SymbolKind, u64, String) -> String + 'a;

/// What the symbols say of each address.
struct Addresses<'a> {
    symbols: &'a [DebugSymbol],
    model: &'a Model,
    /// The sizes of functions and thunks.
    sized_at: HashMap<u64, u64>,
    /// Where publics are, in order; and each one's address, by name.
    public_addrs: Vec<u64>,
    public_by_name: HashMap<&'a str, u64>,
    /// Where labels are.
    labels: HashSet<u64>,
    /// The functions whose code is split.
    split: HashSet<u64>,
}

/// What one address's symbols resolved to: the names pushed (`len` of
/// them), the extent of the largest, and whether they are publics.
struct Resolved {
    addr: u64,
    end: u64,
    public: bool,
    len: usize,
}

/// In what order an address's names are considered: code and data, then
/// thunks, then publics.
fn rank(kind: SymbolKind) -> u8 {
    match kind {
        SymbolKind::Thunk => 1,
        SymbolKind::Public | SymbolKind::String => 2,
        _ => 0,
    }
}

/// How a symbol is taken, and its name so far. (`None`: it isn't shown.)
fn taken(s: &DebugSymbol, split: &HashSet<u64>) -> Option<(SymbolKind, String)> {
    let (kind, name) = match s.kind {
        // (The block a function starts with goes by its name.)
        DebugKind::Function if split.contains(&s.addr) => {
            (SymbolKind::PrimaryBlock, s.name.clone())
        }
        DebugKind::Function => (SymbolKind::Function, s.name.clone()),
        DebugKind::SeparatedBlock => (SymbolKind::SeparatedBlock, format!("{BLOCK_OF}{}", s.name)),
        DebugKind::Thunk => (SymbolKind::Thunk, s.name.clone()),
        // A thread-local's offset is in the TLS template, not an address
        // (it can land anywhere: in the import address table, say).
        DebugKind::Data if s.thread_local => return None,
        // Nameless data (ARM literal pools, jump tables) lies in
        // its function's code, which holds its bytes.
        DebugKind::Data if s.name.is_empty() || s.name.starts_with(" (in ") => return None,
        DebugKind::Data if s.name.starts_with(LITERAL) => (SymbolKind::String, s.name.clone()),
        DebugKind::Data => (SymbolKind::Data, s.name.clone()),
        DebugKind::Public if s.name.starts_with("??_C@") => (SymbolKind::String, s.name.clone()),
        DebugKind::Public => (SymbolKind::Public, s.name.clone()),
        // (Blocks and labels have no bytes of their own; nor do
        // kinds other debug formats will add, for now.)
        _ => return None,
    };
    // A marker the compiler puts at each function's unwind data (the
    // unwind data itself is described from the image), and unnamed
    // data (ARM32 literal pools).
    if name == "$xdatasym" || name.is_empty() {
        return None;
    }
    Some((kind, name))
}

/// Leaves out what is recorded twice.
fn once(candidates: &mut Vec<Candidate<'_>>) {
    // A function's static recorded both in the function and at file
    // scope (an inline function's, compiled in several modules) is one
    // variable, named for its function.
    let raw = |c: &Candidate<'_>| -> String {
        match &c.debug.function {
            Some(_) => c
                .debug
                .name
                .rsplit_once(" (in ")
                .map_or(&*c.debug.name, |r| r.0)
                .to_string(),
            None => c.debug.name.clone(),
        }
    };
    let scoped: Vec<(String, u64)> = candidates
        .iter()
        .filter(|c| c.kind == SymbolKind::Data && c.debug.function.is_some())
        .map(|c| (raw(c), c.size))
        .collect();
    if !scoped.is_empty() {
        candidates.retain(|c| {
            c.kind != SymbolKind::Data
                || c.debug.function.is_some()
                || !scoped
                    .iter()
                    .any(|(n, size)| *n == c.debug.name && *size == c.size)
        });
    }
}

impl<'a> Addresses<'a> {
    fn new(symbols: &'a [DebugSymbol], hidden: &[DebugSymbol], model: &'a Model) -> Self {
        // (Each made on its own core.)
        let sized_at = || {
            // A public at the same address as a sized symbol has that size.
            let mut sized_at: HashMap<u64, u64> = HashMap::default();
            for s in symbols.iter().chain(hidden) {
                if matches!(s.kind, DebugKind::Function | DebugKind::Thunk)
                    && let Some(size) = s.size
                {
                    sized_at.entry(s.addr).or_insert(size);
                }
            }
            sized_at
        };
        // Publics have no size of their own: they extend to the next public or
        // to the end of the contribution that holds them, whichever is first
        // (a vtable's public starts after the pointer to its complete object
        // locator, and the next vtable may follow in the same contribution).
        let public_addrs = || {
            let mut public_addrs: Vec<u64> = symbols
                .iter()
                .filter(|s| s.kind == DebugKind::Public)
                .map(|s| s.addr)
                .collect();
            public_addrs.dedup();
            public_addrs
        };
        // Data of a basic type takes no more than its public says: assembly
        // declares labels such as `Foo_End` as (say) 8-byte integers.
        let public_by_name = || -> HashMap<&str, u64> {
            symbols
                .iter()
                .filter(|s| s.kind == DebugKind::Public)
                .map(|s| (s.name.as_str(), s.addr))
                .collect()
        };
        // Labels: a public at one is an alternate entry point into code.
        let labels = || -> HashSet<u64> {
            symbols
                .iter()
                .filter(|s| s.kind == DebugKind::Label)
                .map(|s| s.addr)
                .collect()
        };
        // Functions whose code is split: their addresses.
        let split = || -> HashSet<u64> {
            symbols
                .iter()
                .filter(|s| s.kind == DebugKind::SeparatedBlock)
                .filter_map(|s| s.parent)
                .collect()
        };
        use turbonop_par::join;
        let ((sized_at, public_addrs), (public_by_name, (labels, split))) = join(
            || join(sized_at, public_addrs),
            || join(public_by_name, || join(labels, split)),
        );
        Addresses {
            symbols,
            model,
            sized_at,
            public_addrs,
            public_by_name,
            labels,
            split,
        }
    }

    /// A public's size. (One outside every contribution has 0.)
    fn public_size(&self, addr: u64) -> u64 {
        let i = self.model.pieces.partition_point(|p| p.range.addr <= addr);
        let Some(limit) = self.model.pieces[..i]
            .iter()
            .rev()
            .take(8)
            .find(|p| p.range.contains(addr))
            .map(|p| p.range.end())
        else {
            return 0;
        };
        let next = self.public_addrs.partition_point(|&a| a <= addr);
        self.public_addrs.get(next).map_or(limit, |&n| n.min(limit)) - addr
    }

    /// How large `s`, taken as `kind`, is.
    fn size(&self, s: &DebugSymbol, kind: SymbolKind) -> u64 {
        match kind {
            SymbolKind::String => {
                let length = string_literal_length(&s.name).or(s.size);
                length.unwrap_or_else(|| self.public_size(s.addr))
            }
            SymbolKind::Public => self
                .sized_at
                .get(&s.addr)
                .copied()
                .unwrap_or_else(|| self.public_size(s.addr)),
            // A vtable's type doesn't give its size; its public does.
            SymbolKind::Data
                if s.name.contains("`vftable'")
                    && self.public_addrs.binary_search(&s.addr).is_ok() =>
            {
                self.public_size(s.addr)
            }
            // A global of one of PDB's simple types (a basic type, or a
            // pointer to one) is no larger than its public says. (Only
            // PDBs have publics: for other formats this changes
            // nothing.)
            SymbolKind::Data
                if s.global
                    && turbonop_debuginfo::TypeRef(s.type_index)
                        .pdb_index()
                        .is_simple() =>
            {
                let size = s.size.unwrap_or(0);
                self.public_by_name
                    .get(s.name.as_str())
                    .map_or(size, |&a| size.min(self.public_size(a)))
            }
            _ => s.size.unwrap_or(0),
        }
    }

    /// The candidates among the symbols `here`, at one address, in the order
    /// names are considered.
    fn candidates(&self, here: &'a [DebugSymbol], display: &mut Display<'_>) -> Vec<Candidate<'a>> {
        let mut candidates: Vec<Candidate<'_>> = Vec::new();
        for s in here {
            let Some((kind, name)) = taken(s, &self.split) else {
                continue;
            };
            let size = self.size(s, kind);
            // Names as shown (publics undecorated, strings by their
            // contents) decide which name is canonical, and two symbols of
            // one name are one symbol (functions' names include their
            // signatures, so overloads stay apart).
            let name = display(s, kind, size, name);
            let identity = (name.clone(), 0);
            candidates.push(Candidate {
                kind,
                size,
                name,
                identity,
                debug: s,
            });
        }
        once(&mut candidates);
        candidates.sort_by_key(|c| rank(c.kind));
        candidates
    }

    /// Those of `candidates`, at `addr`, whose names are its: those folded
    /// there, or one. `next` is the next symbol's address.
    fn names<'c>(
        &self,
        addr: u64,
        next: Option<u64>,
        candidates: &'c [Candidate<'a>],
    ) -> Vec<&'c Candidate<'a>> {
        let Some(best_rank) = candidates.first().map(|c| rank(c.kind)) else {
            return Vec::new();
        };
        // Names considered for folding: publics only if nothing else is
        // here, thunks only if only thunks (and publics) are.
        // A name recorded more than once (a variable's definition and an
        // `extern` declaration of it, or one record per compiler that saw
        // it) counts once, at the largest size that fits within the public
        // of that name, if there is one (DIA instead picks one arbitrarily).
        // The next symbol's address bounds a variable here.
        let fits = |c: &Candidate<'_>| {
            c.kind != SymbolKind::Data
                || (next.is_none_or(|n| addr.saturating_add(c.size) <= n)
                    && self
                        .public_by_name
                        .get(c.name.as_str())
                        .is_none_or(|&a| a != addr || c.size <= self.public_size(a)))
        };
        let mut names: Vec<&Candidate<'_>> = Vec::new();
        // Index into `names` by identity (one address can have hundreds of
        // folded names); all thunks share one slot: folded thunks are
        // shown as one.
        let mut index: HashMap<&str, usize> = HashMap::default();
        let mut thunk: Option<usize> = None;
        for c in candidates {
            if rank(c.kind) != best_rank {
                continue;
            }
            let slot = if c.kind == SymbolKind::Thunk {
                &mut thunk
            } else {
                // A fresh slot per identity, through the index.
                let existing = index.get(c.identity.0.as_str()).copied();
                &mut { existing }
            };
            match *slot {
                Some(i) => {
                    let n = names[i];
                    let better = match (fits(c), fits(n)) {
                        (true, false) => true,
                        (false, true) => false,
                        _ => c.size > n.size,
                    };
                    if better {
                        names[i] = c;
                    }
                }
                None => {
                    if c.kind == SymbolKind::Thunk {
                        thunk = Some(names.len());
                    } else {
                        index.insert(c.identity.0.as_str(), names.len());
                    }
                    names.push(c);
                }
            }
        }
        names
    }

    /// Resolves the symbols `i..j`, which are at one address: pushes the
    /// names shown to `out`, and says what they cover.
    fn resolve(
        &self,
        (i, j): (usize, usize),
        display: &mut Display<'_>,
        out: &mut Vec<Symbol>,
    ) -> Option<Resolved> {
        let here = self.symbols.get(i..j)?;
        let addr = here.first()?.addr;
        let candidates = self.candidates(here, display);
        if candidates.is_empty() {
            return None;
        }
        let next = self.symbols.get(j).map(|s| s.addr);
        let names = self.names(addr, next, &candidates);

        // The primary symbol: the largest candidate. Skip everything here if
        // it lies within the previous symbol (labels and alternate entry
        // points inside a function, say).
        let primary_size = names.iter().map(|c| c.size).max().unwrap_or(0);
        let end = addr.saturating_add(primary_size.max(1));

        // The canonical name is the least; it carries the size.
        let canonical = names
            .iter()
            .enumerate()
            .min_by(|a, b| a.1.name.cmp(&b.1.name))
            .map_or(0, |(k, _)| k);
        for (k, c) in names.iter().enumerate() {
            let folded = k != canonical;
            let size = if folded {
                Size::default()
            } else {
                // (In no section, an object's: its sections aren't laid out.)
                let size = self.model.size_of(addr, c.size);
                size.unwrap_or(Size::new(c.size, c.size))
            };
            out.push(Symbol {
                addr,
                size,
                kind: c.kind,
                folded,
                name: c.name.clone(),
                compiland: c.debug.compiland,
                file_static: c.kind == SymbolKind::Data
                    && !c.debug.global
                    && c.debug.function.is_none()
                    && c.debug.compiland.is_some(),
            });
        }
        Some(Resolved {
            addr,
            end,
            public: names
                .first()
                .is_some_and(|c| rank(c.kind) == rank(SymbolKind::Public)),
            len: names.len(),
        })
    }
}

/// The symbols from the debug information's `symbols`; `hidden` symbols
/// are not shown but size the publics at their addresses.
/// `display` gives each candidate's shown name from the symbol, its kind,
/// its size, and its name so far.
pub fn from_debug_symbols<D>(
    symbols: &[DebugSymbol],
    hidden: &[DebugSymbol],
    model: &Model,
    make_display: &(impl Fn() -> D + Sync),
) -> Vec<Symbol>
where
    D: FnMut(&DebugSymbol, SymbolKind, u64, String) -> String,
{
    let addresses = Addresses::new(symbols, hidden, model);
    // Each address's symbols (`symbols[i..j]`), resolved on every core:
    // each pushes its names to `out` and says what it covers. Which of them
    // lie within the symbol before them is decided after, in order.
    let mut groups: Vec<(usize, usize)> = Vec::new();
    // (At 0 is what the linker dropped, but where something is laid out
    // there: a Mach-O object's first function.)
    let has_zero = model.pieces.first().is_some_and(|p| p.range.contains(0));
    let mut i = 0;
    while i < symbols.len() {
        let addr = symbols[i].addr;
        let mut j = i;
        while j < symbols.len() && symbols[j].addr == addr {
            j += 1;
        }
        if addr != 0 || has_zero {
            groups.push((i, j));
        }
        i = j;
    }
    let batches: Vec<&[(usize, usize)]> = groups.chunks(1024).collect();
    let parts = turbonop_par::map_balanced(&batches, 1, |part| {
        let mut display = make_display();
        let (mut heads, mut out) = (Vec::new(), Vec::new());
        for &group in *part {
            heads.extend(addresses.resolve(group, &mut display, &mut out));
        }
        (heads, out)
    });
    let mut out = Vec::with_capacity(parts.iter().map(|p| p.1.len()).sum());
    let mut previous_end: Option<(u64, u64)> = None; // (start, end) of the last non-folded symbol
    for (heads, symbols) in parts {
        let mut symbols = symbols.into_iter();
        for h in heads {
            let these = symbols.by_ref().take(h.len);
            // Everything at an address within the previous symbol is
            // skipped (labels and alternate entry points inside a
            // function, say). An alternate entry point (a public at a
            // label) that starts within the previous symbol is part of it,
            // even if the public seems to extend beyond it.
            let within = previous_end.is_some_and(|(start, prev_end)| {
                start <= h.addr
                    && (h.end <= prev_end
                        || (h.addr < prev_end && h.public && addresses.labels.contains(&h.addr)))
            });
            if within {
                these.for_each(drop);
                continue;
            }
            previous_end = Some((h.addr, h.end));
            out.extend(these);
        }
    }
    out
}
