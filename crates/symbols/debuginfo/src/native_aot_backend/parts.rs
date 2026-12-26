//! Which of the image's bytes are whose, and what is in them.

use turbonop_core::Result;
use turbonop_hash::Map;
use turbonop_native_aot::metadata::ScopeDefinition;
use turbonop_native_aot::{Element, NativeAot, TypeIdentity, mangled_type, section_name};

use super::names::{Named, Names, is_unwind};
use super::{Extents, Parts, TABLES};
use crate::clr_backend::GLOBAL_NAMESPACE;
use crate::{Compiland, Contribution, DebugInfo, Symbol, SymbolKind};

/// A range of the image that is one thing.
#[derive(Clone, Debug)]
struct Item {
    start: u64,
    end: u64,
    compiland: u32,
    /// `None` for what only the image's own structures name.
    name: Option<String>,
    is_code: bool,
}

/// Ranges, apart, by address.
#[derive(Default)]
struct Items {
    all: Vec<Item>,
}

impl Items {
    /// Adds what of each of `new` none has yet: the first of them has what
    /// two do.
    fn fill(&mut self, mut new: Vec<Item>) {
        new.sort_by_key(|i| i.start);
        let mut added = Vec::with_capacity(new.len());
        let mut done = 0;
        let mut next = 0;
        for item in new {
            let mut at = item.start.max(done);
            while self.all.get(next).is_some_and(|i| i.end <= at) {
                next += 1;
            }
            let mut i = next;
            while at < item.end {
                let known = self
                    .all
                    .get(i)
                    .map_or((u64::MAX, u64::MAX), |k| (k.start, k.end));
                let end = item.end.min(known.0);
                if at < end {
                    added.push(Item {
                        start: at,
                        end,
                        ..item.clone()
                    });
                }
                at = known.1.max(at);
                i += 1;
            }
            done = done.max(item.end);
        }
        self.all.append(&mut added);
        self.all.sort_by_key(|i| i.start);
    }

    /// [`Items::fill`], but for those of `new` that start in one: another
    /// name for part of it.
    fn add_new(&mut self, mut new: Vec<Item>) {
        new.retain(|n| {
            let known = self.all.get(self.after(n.start));
            known.is_none_or(|k| n.start < k.start)
        });
        self.fill(new);
    }

    /// The first that ends after `address`.
    fn after(&self, address: u64) -> usize {
        self.all.partition_point(|i| i.end <= address)
    }

    /// `contributions` as they are, but for what these items have, and
    /// theirs.
    fn contributions(&self, contributions: &[Contribution]) -> Vec<Contribution> {
        let mut out = Vec::with_capacity(contributions.len() + 2 * self.all.len());
        let mut characteristics = vec![0; self.all.len()];
        for c in contributions {
            let end = c.addr.saturating_add(c.size);
            let mut at = c.addr;
            let mut i = self.after(at);
            while let Some(item) = self.all.get(i).filter(|item| item.start < end) {
                if let Some(its) = characteristics.get_mut(i) {
                    *its = c.characteristics;
                }
                if at < item.start {
                    out.push(Contribution {
                        addr: at,
                        size: item.start - at,
                        ..*c
                    });
                }
                at = item.end;
                i += 1;
            }
            if at < end {
                out.push(Contribution {
                    addr: at,
                    size: end - at,
                    ..*c
                });
            }
        }
        for (item, characteristics) in self.all.iter().zip(characteristics) {
            out.push(Contribution {
                addr: item.start,
                size: item.end - item.start,
                compiland: item.compiland,
                characteristics,
            });
        }
        out.sort_by_key(|c| (c.addr, c.size, c.compiland));
        out
    }
}

/// The compilands, those of the types as they are met.
struct Compilands<'a, 'd> {
    program: &'a NativeAot<'d>,
    all: Vec<Compiland>,
    /// The file of each assembly, by its name.
    files: Map<String, String>,
    types: Map<TypeIdentity, u32>,
    /// The namespace of each compiland that isn't the debug information's.
    namespaces: Vec<String>,
    tables: u32,
}

impl<'a, 'd> Compilands<'a, 'd> {
    fn new(program: &'a NativeAot<'d>, mut all: Vec<Compiland>) -> Self {
        let mut files = Map::default();
        if let Some(metadata) = program.metadata() {
            for scope in metadata.scopes().unwrap_or_default() {
                let names = metadata.record(scope).and_then(|s: ScopeDefinition| {
                    Ok((metadata.text(s.name)?, metadata.text(s.module_name)?))
                });
                if let Ok((name, module)) = names
                    && !module.is_empty()
                {
                    files.insert(name.into_owned(), module.into_owned());
                }
            }
        }
        let tables = u32::try_from(all.len()).unwrap_or(u32::MAX);
        all.push(Compiland {
            name: TABLES.into(),
            library: TABLES.into(),
        });
        Self {
            program,
            all,
            files,
            types: Map::default(),
            namespaces: vec![TABLES.into()],
            tables,
        }
    }

    /// The type's; of one that nothing names, the tables'.
    fn of(&mut self, identity: Option<&TypeIdentity>) -> u32 {
        let Some(identity) = identity else {
            return self.tables;
        };
        if let Some(&known) = self.types.get(identity) {
            return known;
        }
        let new = u32::try_from(self.all.len()).unwrap_or(u32::MAX);
        let file = self.files.get(&identity.assembly);
        self.all.push(Compiland {
            name: identity.name.clone(),
            library: file.unwrap_or(&identity.assembly).clone(),
        });
        self.namespaces.push(if identity.namespace.is_empty() {
            GLOBAL_NAMESPACE.into()
        } else {
            identity.namespace.clone()
        });
        self.types.insert(identity.clone(), new);
        new
    }

    /// The functions, with where each ends as `sizes` or else the image
    /// says; and each one's names.
    fn functions(&mut self, extents: &Extents, sizes: &Map<u64, u64>) -> Vec<(Item, Vec<String>)> {
        let program = self.program;
        let ends: Map<u64, u64> = extents.functions.iter().map(|f| (f.start, f.end)).collect();
        let functions = program.functions().chunk_by(|a, b| a.address == b.address);
        let found = functions.filter_map(|same| {
            let mut names: Vec<_> = same
                .iter()
                .map(|f| (f.name.to_string(), f.owner.as_ref()))
                .collect();
            // (The first carries the size.)
            names.sort();
            let (name, owner) = names.first().cloned()?;
            let start = same.first()?.address;
            let recorded = sizes.get(&start).map(|&n| start.saturating_add(n));
            let end = recorded.or_else(|| ends.get(&start).copied())?;
            let item = Item {
                start,
                end,
                compiland: self.of(owner),
                name: Some(name),
                is_code: true,
            };
            (start < end).then(|| (item, names.into_iter().map(|n| n.0).collect()))
        });
        found.collect()
    }

    /// The method tables and the objects the compiler made.
    fn objects(&mut self) -> Vec<Item> {
        let program = self.program;
        let mut items: Vec<Item> = Vec::new();
        for t in program.types() {
            let name = t.name.as_deref().unwrap_or("of a type not known");
            items.push(Item {
                start: t.table.start,
                end: t.table.end,
                compiland: self.of(t.identity.as_ref()),
                name: Some(format!("[method table] {name}")),
                is_code: false,
            });
        }
        let word = u64::from(program.pointer_size());
        for o in program.frozen_objects() {
            let (compiland, name) = match program.string(&o) {
                Some(text) => (self.tables, format!("`string': {text}")),
                None => {
                    let ty = program.type_at(o.table);
                    let name = ty.and_then(|t| t.name.as_deref());
                    let name = name.unwrap_or("of a type not known");
                    let identity = ty.and_then(|t| t.identity.as_ref());
                    (self.of(identity), format!("[frozen object] {name}"))
                }
            };
            items.push(Item {
                start: o.start,
                // (What aligns the next is its own.)
                end: o.end.next_multiple_of(word),
                compiland,
                name: Some(name),
                is_code: false,
            });
        }
        items
    }

    /// The functions' unwind data: what the system reads of it, which the
    /// image's structures name, and what the runtime does.
    fn unwind(extents: &Extents, functions: &[(Item, Vec<String>)], tables: u32) -> Vec<Item> {
        let owner = |at: u64| {
            let i = functions.partition_point(|f| f.0.start <= at);
            let f = &functions.get(i.checked_sub(1)?)?.0;
            (at < f.end).then_some(f)
        };
        let mut unwind = extents.unwind.clone();
        unwind.sort_by_key(|u| (u.start, u.function));
        let mut items = Vec::new();
        for same in unwind.chunk_by(|a, b| a.start == b.start) {
            let Some((first, function)) = same.iter().find_map(|u| Some((u, owner(u.function)?)))
            else {
                continue;
            };
            // (Functions with the same share it.)
            let is_one = same
                .iter()
                .all(|u| owner(u.function).is_some_and(|f| f.start == function.start));
            let (compiland, name) = match &function.name {
                Some(name) if is_one => (function.compiland, format!("[GC information] {name}")),
                _ => (
                    tables,
                    "[Native AOT GC information of several methods]".into(),
                ),
            };
            items.push(Item {
                start: first.start,
                end: first.runtime,
                compiland,
                name: None,
                is_code: false,
            });
            items.push(Item {
                start: first.runtime,
                end: first.end,
                compiland,
                name: Some(name),
                is_code: false,
            });
        }
        items
    }

    /// The runtime's header and its sections.
    fn tables(&self) -> Vec<Item> {
        let header = self.program.header();
        let item = |start: u64, size: u64, name: String| Item {
            start,
            end: start.saturating_add(size),
            compiland: self.tables,
            name: Some(name),
            is_code: false,
        };
        let mut items = vec![item(
            header.address,
            header.size,
            "[Native AOT header]".into(),
        )];
        for s in &header.sections {
            let name = section_name(s.id).map_or_else(
                || format!("[Native AOT section {}]", s.id),
                |n| format!("[Native AOT {n}]"),
            );
            items.extend(s.size.map(|size| item(s.address, size, name)));
        }
        if let Some((start, end)) = self.program.hydrated() {
            let name = "[Native AOT data written at startup]".into();
            items.push(item(start, end - start, name));
        }
        items
    }

    /// What the compiler calls types and methods, from the symbols at them
    /// in the debug information, and the types' own names.
    fn names(&mut self, symbols: &[Symbol], functions: &[(Item, Vec<String>)]) -> Names {
        let mut names = Names::default();
        let program = self.program;
        for s in symbols {
            if let Ok(i) = functions.binary_search_by_key(&s.addr, |f| f.0.start)
                && let Some((Item { compiland, .. }, its)) = functions.get(i)
                && let [name] = &its[..]
            {
                let named = Named {
                    name: name.clone(),
                    compiland: *compiland,
                    is_code: true,
                };
                names.add(&s.name, named);
            } else if let Some(ty) = program.type_at(s.addr)
                && let Some(name) = &ty.name
                && let Some(mangled) = s.name.strip_prefix("??_7")
                && let Some(mangled) = mangled.strip_suffix("@@6B@")
            {
                let named = Named {
                    name: name.clone(),
                    compiland: self.of(ty.identity.as_ref()),
                    is_code: false,
                };
                names.add(mangled.strip_prefix("Boxed_").unwrap_or(mangled), named);
            }
        }
        if symbols.is_empty() {
            return names;
        }
        let mut declared = Names::default();
        if let Some(metadata) = program.metadata() {
            for scope in metadata.scopes().unwrap_or_default() {
                let Ok(scope) = metadata.record::<ScopeDefinition>(scope) else {
                    continue;
                };
                let _ = metadata.for_each_type(&scope, &mut |handle, _| {
                    if let Ok(Some(identity)) = metadata.identity(handle) {
                        let named = Named {
                            name: identity.name.clone(),
                            compiland: self.of(Some(&identity)),
                            is_code: false,
                        };
                        declared.add(&mangled_type(&identity), named);
                    }
                });
            }
        }
        names.or(declared);
        names
    }
}

/// How long each function of the debug information is.
fn sizes(symbols: &[Symbol]) -> Map<u64, u64> {
    let functions = symbols.iter().filter(|s| s.kind == SymbolKind::Function);
    functions
        .filter_map(|s| Some((s.addr, s.size.filter(|&n| n > 0)?)))
        .collect()
}

/// What the program is made of, with `debug`, its image's own debug
/// information.
pub(super) fn parts(
    debug: &DebugInfo<'_>,
    program: &NativeAot<'_>,
    extents: &Extents,
) -> Result<Parts> {
    let own = debug.compilands()?;
    let own_count = own.len();
    let mut contributions = debug.contributions()?;
    contributions.sort_by_key(|c| c.addr);
    let symbols = debug.symbols()?;
    let mut compilands = Compilands::new(program, own);
    let functions = compilands.functions(extents, &sizes(&symbols));
    let mut items = Items::default();
    items.fill(functions.iter().map(|f| f.0.clone()).collect());
    items.fill(compilands.objects());
    items.fill(Compilands::unwind(extents, &functions, compilands.tables));
    // What the debug information names besides.
    let names = compilands.names(&symbols, &functions);
    let named = named(&symbols, &names, &contributions);
    items.add_new(named);
    items.add_new(others(&symbols, &contributions, program));
    // What the runtime writes is in the file as it is written from.
    items.fill(dehydrated(program, &items));
    items.fill(compilands.tables());

    let at = |address: u64| {
        let item = items.all.get(items.after(address))?;
        (item.start <= address).then_some(item)
    };
    let mut out: Vec<Symbol> = Vec::with_capacity(symbols.len() + items.all.len());
    for s in symbols {
        let is_its = match s.kind {
            // (Those at a function's address name it only if nothing else
            // does.)
            SymbolKind::Function => functions
                .binary_search_by_key(&s.addr, |f| f.0.start)
                .is_ok(),
            SymbolKind::Public => is_unwind(&s.name),
            SymbolKind::Data => !s.thread_local && at(s.addr).is_some_and(|i| i.name.is_some()),
            _ => false,
        };
        if !is_its {
            out.push(s);
        }
    }
    let symbol = |kind: SymbolKind, item: &Item, name: String| Symbol {
        kind,
        addr: item.start,
        size: Some(item.end - item.start),
        name,
        compiland: Some(item.compiland),
        global: false,
        thread_local: false,
        parent: None,
        function: None,
        type_index: 0,
        flags: 0,
    };
    for item in &items.all {
        let function = functions.binary_search_by_key(&item.start, |f| f.0.start);
        if let Some((_, names)) = function.ok().and_then(|i| functions.get(i)) {
            let names = names.iter().cloned();
            out.extend(names.map(|n| symbol(SymbolKind::Function, item, n)));
        } else if let Some(name) = item.name.clone().filter(|n| !n.is_empty()) {
            let kind = if item.is_code {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            };
            out.push(symbol(kind, item, name));
        }
    }
    out.sort_by(|a, b| (a.addr, a.kind, &a.name).cmp(&(b.addr, b.kind, &b.name)));
    let contributions = items.contributions(&contributions);
    Ok(Parts {
        compilands: compilands.all,
        own: own_count,
        namespaces: compilands.namespaces,
        contributions,
        symbols: out,
        names,
        references: references(program),
    })
}

/// The classes and interfaces; and how large an object of each class is,
/// without the header before where a reference to it points.
fn references(program: &NativeAot<'_>) -> Map<String, Option<u64>> {
    let header = u64::from(program.pointer_size());
    let all = program.types().iter().filter_map(|t| {
        let size = match t.table.element {
            Element::Class => u64::from(t.table.base_size).checked_sub(header),
            Element::Interface => None,
            _ => return None,
        };
        Some((t.name.clone()?, size.filter(|&n| n > 0)))
    });
    all.collect()
}

/// Where each public symbol of `symbols` ends: at the next, or with its
/// contribution.
fn publics<'a>(
    symbols: &'a [Symbol],
    contributions: &'a [Contribution],
) -> impl Iterator<Item = (&'a Symbol, u64)> {
    let publics = symbols.iter().filter(|s| s.kind == SymbolKind::Public);
    let mut starts: Vec<u64> = publics.clone().map(|s| s.addr).collect();
    starts.dedup();
    publics.filter_map(move |s| {
        let i = contributions.partition_point(|c| c.addr <= s.addr);
        let c = contributions.get(i.checked_sub(1)?)?;
        let limit = c.addr.saturating_add(c.size);
        let next = starts.partition_point(|&a| a <= s.addr);
        let end = starts.get(next).map_or(limit, |&n| n.min(limit));
        (s.addr < end).then_some((s, end))
    })
}

/// What `symbols` names of the types and methods in `names`.
fn named(symbols: &[Symbol], names: &Names, contributions: &[Contribution]) -> Vec<Item> {
    let named = publics(symbols, contributions).filter_map(|(s, end)| {
        let its = names.of(&s.name)?;
        Some(Item {
            start: s.addr,
            end,
            compiland: its.compiland,
            name: Some(its.name),
            is_code: its.is_code,
        })
    });
    named.collect()
}

/// What `symbols` names besides in the memory that the runtime writes: as
/// they have it.
fn others(
    symbols: &[Symbol],
    contributions: &[Contribution],
    program: &NativeAot<'_>,
) -> Vec<Item> {
    let Some((start, end)) = program.hydrated() else {
        return Vec::new();
    };
    let compiland = |at: u64| {
        let i = contributions.partition_point(|c| c.addr <= at);
        let c = i.checked_sub(1).and_then(|i| contributions.get(i));
        c.map_or(0, |c| c.compiland)
    };
    publics(symbols, contributions)
        .filter(|(s, _)| (start..end).contains(&s.addr))
        .map(|(s, to)| Item {
            start: s.addr,
            end: to.min(end),
            compiland: compiland(s.addr),
            name: Some(s.name.clone()),
            is_code: false,
        })
        .collect()
}

/// Where in the file what `items` are in memory is written from.
fn dehydrated(program: &NativeAot<'_>, items: &Items) -> Vec<Item> {
    let Some((start, end)) = program.hydrated() else {
        return Vec::new();
    };
    let written = items
        .all
        .iter()
        .filter(|i| i.start >= start && i.end <= end);
    let found = written.filter_map(|item| {
        let (start, end) = program.dehydrated(item.start, item.end)?;
        let name = item.name.as_ref()?;
        Some(Item {
            start,
            end,
            compiland: item.compiland,
            name: Some(format!("[dehydrated] {name}")),
            is_code: false,
        })
    });
    found.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(start: u64, end: u64, compiland: u32) -> Item {
        Item {
            start,
            end,
            compiland,
            name: None,
            is_code: false,
        }
    }

    #[test]
    fn every_byte_is_in_one() {
        let mut items = Items::default();
        items.fill(vec![item(10, 20, 1), item(15, 25, 2), item(40, 50, 3)]);
        items.fill(vec![item(0, 60, 4), item(45, 70, 5)]);
        let all = items.all.iter().map(|i| (i.start, i.end, i.compiland));
        assert_eq!(
            all.collect::<Vec<_>>(),
            [
                (0, 10, 4),
                (10, 20, 1),
                (20, 25, 2),
                (25, 40, 4),
                (40, 50, 3),
                (50, 60, 4),
                (60, 70, 5)
            ]
        );
    }

    #[test]
    fn contributions_are_divided() {
        let mut items = Items::default();
        items.fill(vec![item(10, 20, 1), item(30, 40, 2), item(90, 95, 1)]);
        let whole = Contribution {
            addr: 5,
            size: 30,
            compiland: 0,
            characteristics: 7,
        };
        let all = items.contributions(&[whole]);
        let all: Vec<_> = all
            .iter()
            .map(|c| (c.addr, c.size, c.compiland, c.characteristics))
            .collect();
        let want = [
            (5, 5, 0, 7),
            (10, 10, 1, 7),
            (20, 10, 0, 7),
            (30, 10, 2, 7),
            (90, 5, 1, 0),
        ];
        assert_eq!(all, want);
    }
}
