//! The pieces of a managed image: each range of it something is known of,
//! and what it is; and those of its metadata.

use turbonop_clr::CliImage;
use turbonop_clr::tables::{ColumnKind, TableId};
use turbonop_hash::Map as HashMap;

use super::owners::{Owner, Owners};
use crate::symbols::SymbolKind;

/// What a range is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum What {
    /// A method's IL body.
    Code(u32),
    /// A field's initial data.
    Data(u32),
    /// An owner's metadata.
    Meta(Owner),
    /// Native code: its function's index.
    Native(u32),
    /// The unwind and garbage collection information of a function.
    Unwind(u32),
    /// A method's exception clauses: its first function's index.
    Clauses(u32),
    /// A method's debug information: its first function's index.
    Debug(u32),
    /// A function's entry in the table of them.
    Entry(u32),
    /// A cell the runtime fills in: its index.
    Cell(u32),
    /// A structure no type owns: its index in the structure names, and
    /// its kind.
    Structure(u32, SymbolKind),
}

pub(super) struct Piece {
    pub(super) rva: u64,
    pub(super) len: u64,
    pub(super) what: What,
}

/// The NUL-terminated runs of `#Strings`: their starts, sorted.
fn string_runs(heap: &[u8]) -> Vec<u32> {
    let mut starts = Vec::new();
    let mut at = 0usize;
    while at < heap.len() {
        starts.push(at as u32);
        at += heap[at..]
            .iter()
            .position(|&b| b == 0)
            .map_or(heap.len() - at, |n| n + 1);
    }
    starts
}

fn blob_extent(heap: &[u8], at: u32) -> Option<u64> {
    let rest = heap.get(at as usize..)?;
    let (len, n) = turbonop_clr::reader::decode_compressed_u32(rest)?;
    let end = n as u64 + u64::from(len);
    (end <= rest.len() as u64).then_some(end)
}

#[derive(Default)]
pub(super) struct Builder {
    pub(super) pieces: Vec<Piece>,
    pub(super) structures: Vec<String>,
    structure_index: HashMap<String, u32>,
}

impl Builder {
    pub(super) fn structure(&mut self, name: &str) -> u32 {
        if let Some(&i) = self.structure_index.get(name) {
            return i;
        }
        let i = self.structures.len() as u32;
        self.structures.push(name.to_string());
        self.structure_index.insert(name.to_string(), i);
        i
    }

    pub(super) fn add(&mut self, rva: u64, len: u64, what: What) {
        if len > 0 {
            self.pieces.push(Piece { rva, len, what });
        }
    }

    pub(super) fn add_structure(&mut self, rva: u64, len: u64, name: &str, kind: SymbolKind) {
        let s = self.structure(name);
        self.add(rva, len, What::Structure(s, kind));
    }

    /// Labels what isn't yet labeled in `[rva, rva + len)` as `name`.
    pub(super) fn fill(&mut self, rva: u64, len: u64, name: &str, kind: SymbolKind) {
        let end = rva.saturating_add(len);
        let mut covered: Vec<(u64, u64)> = self
            .pieces
            .iter()
            .filter(|p| p.rva < end && p.rva + p.len > rva)
            .map(|p| (p.rva, p.rva + p.len))
            .collect();
        covered.sort_unstable();
        let mut at = rva;
        let mut gaps = Vec::new();
        for (s, e) in covered {
            if s > at {
                gaps.push((at, s));
            }
            at = at.max(e);
        }
        if at < end {
            gaps.push((at, end));
        }
        for (s, e) in gaps {
            self.add_structure(s, e - s, name, kind);
        }
    }
}

/// The metadata's pieces: every table's rows, and every heap's entries,
/// by owner.
pub(super) fn metadata_pieces(
    cli: &CliImage<'_>,
    owners: &Owners<'_, '_>,
    user_strings: &HashMap<u32, Owner>,
    b: &mut Builder,
) {
    let md = cli.metadata();
    let base = u64::from(cli.header().metadata.rva);
    let tables = md.tables();
    // Heap entries' owners, from every row that refers to them.
    let strings = md.strings().data();
    let runs = string_runs(strings);
    let mut string_owner: HashMap<u32, Owner> = HashMap::default();
    let mut blob_owner: HashMap<u32, Owner> = HashMap::default();
    if let Some(ts) = md.tables_stream() {
        let ts_at = base + u64::from(ts.offset);
        let first = TableId::ALL
            .iter()
            .map(|&t| tables.layout(t))
            .filter(|l| l.rows > 0)
            .map(|l| l.offset)
            .min()
            .unwrap_or(tables.end());
        b.add_structure(
            ts_at,
            u64::from(first),
            "[CLR metadata: tables header]",
            SymbolKind::ClrMetadata,
        );
        for &t in TableId::ALL {
            let l = *tables.layout(t);
            if l.rows == 0 {
                continue;
            }
            let shared = b.structure(&format!("[CLR metadata: {t}]"));
            let cols = t.columns();
            for rid in 1..=l.rows {
                let owner = owners.of_row(t, rid);
                let at = ts_at + u64::from(l.offset) + u64::from(rid - 1) * u64::from(l.row_size);
                let what = match owner {
                    Owner::Shared => What::Structure(shared, SymbolKind::ClrMetadata),
                    o => What::Meta(o),
                };
                b.add(at, u64::from(l.row_size), what);
                let Some(values) = tables.columns(t, rid) else {
                    continue;
                };
                for (c, col) in cols.iter().enumerate() {
                    let v = values[c];
                    match col.kind {
                        ColumnKind::Str if v != 0 => {
                            let i = runs.partition_point(|&s| s <= v);
                            if let Some(&start) = i.checked_sub(1).and_then(|i| runs.get(i)) {
                                let e = string_owner.entry(start).or_insert(owner);
                                *e = e.merge(owner);
                            }
                        }
                        ColumnKind::Blob if v != 0 => {
                            let e = blob_owner.entry(v).or_insert(owner);
                            *e = e.merge(owner);
                        }
                        _ => {}
                    }
                }
            }
        }
        b.fill(
            ts_at,
            u64::from(ts.size),
            "[CLR metadata: tables padding]",
            SymbolKind::ClrMetadata,
        );
    }
    let heap_at = |name: &[u8]| {
        md.stream(name)
            .map(|s| (base + u64::from(s.offset), u64::from(s.size)))
    };
    if let Some((at, size)) = heap_at(b"#Strings") {
        for (i, &start) in runs.iter().enumerate() {
            if let Some(&o) = string_owner.get(&start)
                && o != Owner::Shared
            {
                let end = runs
                    .get(i + 1)
                    .map_or(strings.len() as u64, |&n| u64::from(n));
                b.add(at + u64::from(start), end - u64::from(start), What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #Strings]", SymbolKind::ClrMetadata);
    }
    if let Some((at, size)) = heap_at(b"#Blob") {
        let heap = md.blobs().data();
        for (&offset, &o) in &blob_owner {
            if o != Owner::Shared
                && let Some(len) = blob_extent(heap, offset)
            {
                b.add(at + u64::from(offset), len, What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #Blob]", SymbolKind::ClrMetadata);
    }
    if let Some((at, size)) = heap_at(b"#US") {
        let heap = md.user_strings().data();
        for (&offset, &o) in user_strings {
            if o != Owner::Shared
                && let Some(len) = blob_extent(heap, offset)
            {
                b.add(at + u64::from(offset), len, What::Meta(o));
            }
        }
        b.fill(at, size, "[CLR heap: #US]", SymbolKind::ClrMetadata);
    }
    for s in md.streams() {
        let name = String::from_utf8_lossy(s.name);
        if !matches!(&*name, "#~" | "#-" | "#Strings" | "#Blob" | "#US") {
            b.fill(
                base + u64::from(s.offset),
                u64::from(s.size),
                &format!("[CLR heap: {name}]"),
                SymbolKind::ClrMetadata,
            );
        }
    }
    let size = u64::from(cli.header().metadata.size);
    b.fill(
        base,
        size,
        "[CLR metadata headers]",
        SymbolKind::ClrMetadata,
    );
}
