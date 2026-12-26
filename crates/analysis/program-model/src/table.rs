//! An image's symbols as a table to query (see `turbonop_query`): one
//! row per symbol, with where it is and where it came from.

use std::borrow::Cow;

use turbonop_query::{Column, Kind, Table, Value};

use crate::Model;
use crate::range::{Lookup, Range};
use crate::symbols::Symbol;

/// The columns, in order.
pub const COLUMNS: [Column; 14] = [
    Column {
        name: "name",
        kind: Kind::Str,
        summable: false,
        doc: "the symbol's name, demangled",
    },
    Column {
        name: "kind",
        kind: Kind::Str,
        summable: false,
        doc: "function, data, public, inferred (of no name), string, thunk, primary-block, separated-block, pdata, unwind, import-thunk, resource-data, ...",
    },
    Column {
        name: "file",
        kind: Kind::Int,
        summable: true,
        doc: "its size in the file (0 for a folded name)",
    },
    Column {
        name: "vm",
        kind: Kind::Int,
        summable: true,
        doc: "its size in memory",
    },
    Column {
        name: "address",
        kind: Kind::Address,
        summable: false,
        doc: "its address, as the format's own tools show it (a PE image's, at its preferred base)",
    },
    Column {
        name: "rva",
        kind: Kind::Address,
        summable: false,
        doc: "its address, relative to the image's start",
    },
    Column {
        name: "section",
        kind: Kind::Str,
        summable: false,
        doc: "its section (.text, .rdata, ...)",
    },
    Column {
        name: "group",
        kind: Kind::Str,
        summable: false,
        doc: "its COFF group (.text$mn, .rdata$r, ...)",
    },
    Column {
        name: "compiland",
        kind: Kind::Str,
        summable: false,
        doc: "the object (or compile unit) whose debug information holds it",
    },
    Column {
        name: "library",
        kind: Kind::Str,
        summable: false,
        doc: "the library that object came from (a Rust unit's crate), if known",
    },
    Column {
        name: "folded",
        kind: Kind::Bool,
        summable: false,
        doc: "a name identical code folding merged into another",
    },
    Column {
        name: "static",
        kind: Kind::Bool,
        summable: false,
        doc: "a file-scope variable with internal linkage (a copy per compiland)",
    },
    Column {
        name: "source",
        kind: Kind::Str,
        summable: false,
        doc: "the source file its code starts in (from the line tables; code only)",
    },
    Column {
        name: "line",
        kind: Kind::Int,
        summable: false,
        doc: "the source line its code starts at",
    },
];

/// A name as a value: unknown if there is none, or it is empty.
fn text(name: Option<&str>) -> Value<'_> {
    match name {
        Some(n) if !n.is_empty() => Value::Str(Cow::Borrowed(n)),
        _ => Value::Null,
    }
}

/// An image's symbols, with the model they belong to and the debug
/// information's modules (which a symbol's compiland indexes).
pub struct SymbolTable<'a> {
    model: &'a Model,
    symbols: &'a [Symbol],
    modules: &'a [turbonop_debuginfo::Compiland],
    /// Each symbol's address as the format's own tools show it, if given.
    shown: &'a [u64],
    /// The model's pieces' ranges, and which hold an address.
    pieces: (Vec<Range>, Lookup),
    /// The line tables, if given.
    lines: Option<&'a turbonop_debuginfo::SourceLines>,
}

impl<'a> SymbolTable<'a> {
    pub fn new(
        model: &'a Model,
        symbols: &'a [Symbol],
        modules: &'a [turbonop_debuginfo::Compiland],
    ) -> Self {
        let ranges: Vec<Range> = model.pieces.iter().map(|p| p.range).collect();
        let lookup = Lookup::new(&ranges);
        SymbolTable {
            model,
            pieces: (ranges, lookup),
            symbols,
            modules,
            shown: &[],
            lines: None,
        }
    }

    /// With each symbol's address as the format's own tools show it, for
    /// the `address` column.
    pub fn with_addresses(mut self, shown: &'a [u64]) -> Self {
        self.shown = shown;
        self
    }

    /// With the line tables, for the `source` and `line` columns.
    pub fn with_lines(mut self, lines: &'a turbonop_debuginfo::SourceLines) -> Self {
        self.lines = Some(lines);
        self
    }

    /// The name of the section at `addr`.
    fn section_at(&self, addr: u64) -> Option<Cow<'a, str>> {
        let sections = &self.model.sections;
        let before = sections.partition_point(|s| s.addr <= addr);
        let s = sections[..before].last()?;
        let end = s.addr.saturating_add(s.size.vm.max(s.size.file));
        (addr < end).then_some(Cow::Borrowed(&s.name))
    }

    /// The name of the COFF group at `addr`.
    fn group_at(&self, addr: u64) -> Option<Cow<'a, str>> {
        let groups = &self.model.groups;
        let before = groups.partition_point(|g| g.addr <= addr);
        let g = groups[..before].last()?;
        let end = g.addr.saturating_add(g.extent());
        (addr < end).then_some(Cow::Borrowed(&g.name))
    }

    /// The line span `s` starts in: the first of its code with a line, if
    /// any has one. (What a compiler makes of a variable's initializer
    /// starts with line 0, of no file in particular: each unit that has a
    /// copy says its own.)
    fn line_of(&self, s: &Symbol) -> Option<&'a turbonop_debuginfo::LineSpan> {
        let spans = &self.lines?.spans;
        let past = spans.partition_point(|l| l.addr <= s.addr);
        let first = spans[..past]
            .last()
            .filter(|l| s.addr < l.addr.saturating_add(l.size))?;
        if first.line > 0 {
            return Some(first);
        }
        let end = s.addr.saturating_add(s.size.vm);
        let rest = spans[past..].iter().take_while(|l| l.addr < end);
        rest.into_iter().find(|l| l.line > 0).or(Some(first))
    }

    /// The compiland of the model whose contribution `addr` is in: the
    /// first linked, of several that say so. (A linker keeps the first copy
    /// of an inline function or variable, and GNU ld has the debug
    /// information of the others say it is theirs.)
    fn contributor(&self, addr: u64) -> Option<&'a crate::Compiland> {
        let (ranges, lookup) = &self.pieces;
        let of = lookup
            .all_containing(ranges, addr)
            .filter_map(|i| Some(self.model.pieces.get(i)?.compiland))
            .min()?;
        self.model.compilands.get(of as usize)
    }
}

impl Table for SymbolTable<'_> {
    fn columns(&self) -> &[Column] {
        &COLUMNS
    }

    fn rows(&self) -> usize {
        self.symbols.len()
    }

    fn cell(&self, row: usize, column: usize) -> Value<'_> {
        let s = &self.symbols[row];
        let compiland = s.compiland.and_then(|c| self.modules.get(c as usize));
        // (A PDB's global variables are in no module's symbols, and without
        // debug information a Mach-O image's debug map may say: whose
        // contribution it is in.)
        let mapped = || self.contributor(s.addr);
        match column {
            0 => Value::Str(Cow::Borrowed(&s.name)),
            1 => Value::Str(Cow::Borrowed(s.kind.label())),
            2 => Value::Int(s.size.file),
            3 => Value::Int(s.size.vm),
            4 => self
                .shown
                .get(row)
                .map_or(Value::Null, |a| Value::Address(*a)),
            5 => Value::Address(s.addr),
            6 => self.section_at(s.addr).map_or(Value::Null, Value::Str),
            7 => self.group_at(s.addr).map_or(Value::Null, Value::Str),
            8 => text(match compiland {
                Some(c) => Some(c.name.as_str()),
                None => mapped().map(|c| c.name.as_str()),
            }),
            9 => text(match compiland {
                Some(c) => Some(c.library.as_str()),
                None => mapped()
                    .and_then(|c| self.model.libraries.get(c.library as usize))
                    .map(|l| l.name.as_str()),
            }),
            10 => Value::Bool(s.folded),
            11 => Value::Bool(s.file_static),
            12 => text(
                self.line_of(s)
                    .and_then(|l| self.lines?.files.get(l.file as usize))
                    .map(String::as_str),
            ),
            _ => self
                .line_of(s)
                .map_or(Value::Null, |l| Value::Int(u64::from(l.line))),
        }
    }
}
