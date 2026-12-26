//! A ReadyToRun image's native code and tables, as pieces of the image.

use turbonop_clr::Metadata;
use turbonop_clr::r2r::names::Namer;
use turbonop_clr::r2r::{self, debug, exceptions};
use turbonop_debuginfo::clr_backend::Names;
use turbonop_debuginfo::clr_native::{NativeCode, owner_of};
use turbonop_hash::Map as HashMap;

use super::pieces::{Builder, What};
use crate::symbols::SymbolKind;

/// What native code is of that no table says the type of.
const NO_TYPE: &str = "[ReadyToRun code of types not known]";
/// The compiland of the cells the runtime fills in.
const IMPORTS: &str = "[ReadyToRun imports]";

/// Native code, and whose it is.
pub(super) struct Native<'a, 'd> {
    code: &'a NativeCode<'d>,
    metadata: &'a Metadata<'d>,
    /// Each method's compiland.
    owners: Vec<u32>,
    /// The compilands that are no type of this assembly's: their names and
    /// libraries. The first is [`IMPORTS`].
    foreign: Vec<(String, String)>,
    /// The first of them.
    first_foreign: u32,
}

impl<'a, 'd> Native<'a, 'd> {
    pub(super) fn new(code: &'a NativeCode<'d>, metadata: &'a Metadata<'d>, names: &Names) -> Self {
        let image = code.image();
        let namer = Namer::new(image, Some(metadata));
        let types = names.types.len() as u32;
        let found = turbonop_par::map(image.methods(), 256, |m| {
            owner_of(&namer, Some(metadata), &m.method)
        });
        let mut foreign = vec![(IMPORTS.to_string(), super::CLR_LIBRARY.to_string())];
        let mut known: HashMap<String, u32> = HashMap::default();
        let owners = found
            .into_iter()
            .map(|owner| {
                let (name, library) = match owner {
                    Some(o) => match o.typedef.and_then(|t| t.checked_sub(1)) {
                        Some(own) if own < types => return own,
                        _ => (o.name, o.namespace),
                    },
                    None => (NO_TYPE.into(), super::CLR_LIBRARY.into()),
                };
                let next = types + foreign.len() as u32;
                *known.entry(name.clone()).or_insert_with(|| {
                    foreign.push((name, library));
                    next
                })
            })
            .collect();
        Self {
            code,
            metadata,
            owners,
            foreign,
            first_foreign: types,
        }
    }

    /// The compilands after this assembly's types.
    pub(super) fn foreign(&self) -> &[(String, String)] {
        &self.foreign
    }

    /// The pieces of the native code and its tables.
    pub(super) fn pieces(&self, b: &mut Builder) {
        let image = self.code.image();
        let directory = SymbolKind::PeDirectory;
        let header = image.header();
        b.add_structure(
            u64::from(image.header_rva()),
            16 + 12 * header.sections.len() as u64,
            "[ReadyToRun header]",
            directory,
        );
        let functions = image.functions();
        for i in 0..functions.len() {
            let range = self.code.range(i);
            let what = What::Native(i as u32);
            b.add(range.start, range.end - range.start, what);
        }
        self.unwind_pieces(b);
        for m in image.methods() {
            // (Damaged ones are no method's.)
            if let Ok(Some((at, size))) = exceptions::place(image, m) {
                let what = What::Clauses(m.functions.start);
                b.add(u64::from(at), u64::from(size), what);
            }
        }
        self.debug_pieces(b);
        if let Some(s) = header.section(r2r::section::RUNTIME_FUNCTIONS)
            && let Some(size) = u64::from(s.size).checked_div(functions.len() as u64)
        {
            for i in 0..functions.len() as u64 {
                b.add(u64::from(s.rva) + i * size, size, What::Entry(i as u32));
            }
        }
        // What the runtime fills in, and what says with what.
        let cells = self.code.cells(Some(self.metadata));
        for (i, (cell, _)) in cells.iter().enumerate() {
            let size = image
                .imports()
                .get(cell.section as usize)
                .map_or(0, |s| u64::from(s.cell_size));
            b.add(u64::from(cell.rva), size, What::Cell(i as u32));
        }
        for s in image.imports() {
            if s.signatures != 0 {
                b.fill(
                    u64::from(s.signatures),
                    u64::from(s.cells()) * 4,
                    "[ReadyToRun import signatures]",
                    directory,
                );
            }
        }
        let mut signatures: Vec<(u32, u32)> = cells
            .iter()
            .map(|(c, _)| (c.signature, c.signature_size))
            .collect();
        signatures.sort_unstable();
        signatures.dedup();
        for (at, size) in signatures {
            b.add_structure(
                u64::from(at),
                u64::from(size),
                "[ReadyToRun import signatures]",
                directory,
            );
        }
        for s in &header.sections {
            let name = r2r::section_name(s.ty).map_or_else(
                || format!("[ReadyToRun section {}]", s.ty),
                |n| format!("[ReadyToRun {n}]"),
            );
            b.fill(u64::from(s.rva), u64::from(s.size), &name, directory);
        }
    }

    /// Each method's debug information: of several with the same, it is all
    /// of theirs, and what refers each to it is its own.
    fn debug_pieces(&self, b: &mut Builder) {
        let image = self.code.image();
        let firsts: Vec<u32> = image.methods().iter().map(|m| m.functions.start).collect();
        let entries = turbonop_par::map(&firsts, 256, |&first| {
            // (A damaged one's is no method's.)
            Some((debug::entry(image, first).ok()??, first))
        });
        let mut of: Vec<((u32, u32), u32)> = Vec::new();
        for (entry, first) in entries.into_iter().flatten() {
            of.push((entry.at, first));
            if let Some((at, size)) = entry.reference {
                b.add(u64::from(at), u64::from(size), What::Debug(first));
            }
        }
        of.sort_unstable();
        for its in of.chunk_by(|x, y| x.0 == y.0) {
            let ((at, size), first) = its[0];
            let (at, size) = (u64::from(at), u64::from(size));
            if its.len() == 1 {
                b.add(at, size, What::Debug(first));
            } else {
                b.add_structure(
                    at,
                    size,
                    "[ReadyToRun debug information of several methods]",
                    SymbolKind::PeDirectory,
                );
            }
        }
    }

    /// Each function's unwind information, and what follows it: the garbage
    /// collection information, of which only what comes next says how far
    /// it goes. Of several functions with the same, it is all of theirs.
    fn unwind_pieces(&self, b: &mut Builder) {
        let image = self.code.image();
        let mut of: Vec<(u32, u32)> = (0u32..)
            .zip(image.functions())
            .map(|(i, f)| (f.unwind, i))
            .collect();
        of.sort_unstable();
        let mut next: Vec<u32> = of.iter().map(|o| o.0).collect();
        // (What comes next is another function's, or one of the tables, or
        // code.)
        next.extend(image.header().sections.iter().map(|s| s.rva));
        next.extend(image.functions().iter().map(|f| f.start));
        next.push(image.header_rva());
        for s in image.pe().sections() {
            let start = s.virtual_address.get();
            next.push(start.saturating_add(s.size_of_raw_data.get()));
        }
        next.sort_unstable();
        next.dedup();
        for its in of.chunk_by(|x, y| x.0 == y.0) {
            let (at, function) = its[0];
            let after = next.partition_point(|&n| n <= at);
            let Some(&end) = next.get(after) else {
                continue;
            };
            let (at, size) = (u64::from(at), u64::from(end - at));
            // (A method's own functions can have the same.)
            let method = |i: u32| self.code.functions().get(i as usize).map(|f| f.method);
            if its.iter().all(|o| method(o.1) == method(function)) {
                b.add(at, size, What::Unwind(function));
            } else {
                b.add_structure(
                    at,
                    size,
                    "[ReadyToRun unwind information of several methods]",
                    SymbolKind::Unwind,
                );
            }
        }
    }

    /// A piece's compiland, its kind, and its name.
    pub(super) fn describe(&self, what: What) -> Option<(u32, SymbolKind, String)> {
        let of = |i: u32, kind: SymbolKind| {
            let f = self.code.functions().get(i as usize)?;
            let owner = f.method.and_then(|m| self.owners.get(m as usize));
            // (A function no table says the method of: with the tables.)
            let owner = owner.copied().unwrap_or(self.first_foreign);
            let name = match kind.prefix() {
                Some(prefix) => format!("{prefix} {}", f.name),
                None => f.name.clone(),
            };
            Some((owner, kind, name))
        };
        match what {
            What::Native(i) => of(i, SymbolKind::NativeCode),
            What::Unwind(i) => of(i, SymbolKind::Unwind),
            What::Clauses(i) => {
                let (owner, kind, name) = of(i, SymbolKind::Unwind)?;
                Some((owner, kind, format!("{name} [exception clauses]")))
            }
            What::Debug(i) => {
                let (owner, kind, name) = of(i, SymbolKind::PeDirectory)?;
                Some((owner, kind, format!("[debug information] {name}")))
            }
            What::Entry(i) => of(i, SymbolKind::Pdata),
            What::Cell(i) => {
                let (_, name) = self.code.cells(Some(self.metadata)).get(i as usize)?;
                Some((self.first_foreign, SymbolKind::ImportThunk, name.clone()))
            }
            _ => None,
        }
    }
}
