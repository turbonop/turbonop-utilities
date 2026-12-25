//! `-sizes`: where the file's bytes go.

use std::collections::HashMap;
use std::io::{self, Write};

use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::kind;
use turbonop_codeview::types::leaf;
use turbonop_pdb::Pdb;

use super::s;

/// The records of each kind: how many, and their bytes.
type Kinds = HashMap<u16, (u64, u64)>;

/// A row of `-sizes`: how many streams (or records), their bytes, and the
/// blocks they take.
#[derive(Default, Clone, Copy)]
struct Size {
    count: u64,
    bytes: u64,
    blocks: u64,
}

/// `-sizes`' rows, in the order first added.
#[derive(Default)]
struct Sizes {
    rows: Vec<(String, Size)>,
}

impl Sizes {
    fn add(&mut self, name: &str, count: u64, bytes: u64, blocks: u64) {
        let i = match self.rows.iter().position(|(n, _)| n == name) {
            Some(i) => i,
            None => {
                self.rows.push((name.to_string(), Size::default()));
                self.rows.len() - 1
            }
        };
        let r = &mut self.rows[i].1;
        r.count += count;
        r.bytes += bytes;
        r.blocks += blocks;
    }
}

/// Record kinds by the bytes they take, most first: (kind, count, bytes).
fn by_bytes(kinds: &Kinds) -> Vec<(u16, u64, u64)> {
    let mut v: Vec<_> = kinds.iter().map(|(&k, &(c, b))| (k, c, b)).collect();
    v.sort_by(|a, b| b.2.cmp(&a.2).then(a.0.cmp(&b.0)));
    v
}

/// The name a module's `S_OBJNAME` gives, if it is its first symbol.
fn obj_name<'s>(stream: &'s turbonop_pdb::ModuleStream<'_>) -> Option<&'s [u8]> {
    let r = stream.symbols().next()?;
    if r.kind != kind::S_OBJNAME || r.data.len() < 4 {
        return None;
    }
    let name = &r.data[4..];
    Some(&name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())])
}

/// The streams of a PDB being counted, each once, by its role.
struct Counter<'p, 'd> {
    pdb: &'p Pdb<'d>,
    msf: &'p turbonop_pdb::Msf<'d>,
    /// The streams counted so far.
    seen: Vec<bool>,
    rows: Sizes,
    /// The types' and the ids' records.
    type_kinds: [Kinds; 2],
    /// The modules' symbols, and those of turbonop-lib's members.
    symbol_kinds: [Kinds; 2],
}

/// `-sizes`: every stream by its role, with the modules of turbonop-lib's
/// synthesized members apart from the others.
pub(super) fn sizes(
    out: &mut dyn Write,
    pdb: &Pdb<'_>,
    dbi: &turbonop_pdb::DbiStream<'_>,
) -> io::Result<()> {
    let msf = pdb.msf();
    let count = u32::try_from(msf.stream_count()).unwrap_or(u32::MAX);
    let mut counter = Counter {
        pdb,
        msf,
        seen: vec![false; count as usize],
        rows: Sizes::default(),
        type_kinds: Default::default(),
        symbol_kinds: Default::default(),
    };
    counter.fixed();
    counter.types();
    counter.dbi(dbi);
    counter.symbol_streams(dbi);
    for m in dbi.modules() {
        counter.module(m);
    }
    counter.rest(count);
    counter.write(out)
}

impl Counter<'_, '_> {
    fn size(&self, i: u32) -> u64 {
        u64::from(self.msf.stream_size(i).unwrap_or(0))
    }

    fn blocks(&self, i: u32) -> u64 {
        self.msf.stream_blocks(i).map_or(0, |b| b.len() as u64)
    }

    /// Counts the stream `i` as `name`'s, unless it has been counted.
    fn whole(&mut self, name: &str, i: u32) {
        if (i as usize) < self.seen.len()
            && !self.seen[i as usize]
            && self.msf.stream_size(i).is_some()
        {
            self.seen[i as usize] = true;
            self.rows.add(name, 1, self.size(i), self.blocks(i));
        }
    }

    /// The streams whose places are fixed, the types' and the DBI aside.
    fn fixed(&mut self) {
        self.whole("PDB info", turbonop_pdb::stream::INFO);
        self.whole("old directory", turbonop_pdb::stream::OLD_DIRECTORY);
    }

    /// The type streams, and their hashes.
    fn types(&mut self) {
        for (n, (label, stream)) in [
            ("TPI", turbonop_pdb::stream::TPI),
            ("IPI", turbonop_pdb::stream::IPI),
        ]
        .into_iter()
        .enumerate()
        {
            let t = if n == 0 {
                self.pdb.types()
            } else {
                self.pdb.ids()
            };
            let Ok(t) = t else { continue };
            let records = u64::from(t.header().type_record_bytes.get());
            if (stream as usize) < self.seen.len() && self.msf.stream_size(stream).is_some() {
                self.seen[stream as usize] = true;
                self.rows.add(
                    &format!("{label} records"),
                    t.len() as u64,
                    records,
                    self.blocks(stream),
                );
                self.rows.add(
                    &format!("{label} header"),
                    1,
                    self.size(stream).saturating_sub(records),
                    0,
                );
            }
            for h in [
                t.header().hash_stream_index.get(),
                t.header().hash_aux_stream_index.get(),
            ] {
                self.whole(&format!("{label} hashes"), u32::from(h));
            }
            for (_, r) in t.iter() {
                let e = self.type_kinds[n].entry(r.kind).or_default();
                e.0 += 1;
                e.1 += r.data.len() as u64 + 4;
            }
        }
    }

    /// The DBI's substreams.
    fn dbi(&mut self, dbi: &turbonop_pdb::DbiStream<'_>) {
        if self.msf.stream_size(turbonop_pdb::stream::DBI).is_some() {
            self.seen[turbonop_pdb::stream::DBI as usize] = true;
            let h = dbi.header;
            let n = |v: i32| u64::try_from(v).unwrap_or(0);
            let parts = [
                ("DBI module info", n(h.mod_info_size.get())),
                (
                    "DBI section contributions",
                    n(h.section_contribution_size.get()),
                ),
                ("DBI section map", n(h.section_map_size.get())),
                ("DBI source files", n(h.source_info_size.get())),
                ("DBI type server map", n(h.type_server_map_size.get())),
                ("DBI EC names", n(h.ec_substream_size.get())),
                ("DBI debug header", n(h.optional_dbg_header_size.get())),
            ];
            let total = self.size(turbonop_pdb::stream::DBI);
            let sum: u64 = parts.iter().map(|p| p.1).sum();
            self.rows.add(
                "DBI header",
                1,
                total.saturating_sub(sum),
                self.blocks(turbonop_pdb::stream::DBI),
            );
            for (name, bytes) in parts {
                self.rows.add(name, 0, bytes, 0);
            }
            for which in 0..16 {
                if let Some(s) = dbi.debug_stream(which) {
                    self.whole("DBI debug streams", s);
                }
            }
        }
    }

    /// The symbols' streams, and those with names.
    fn symbol_streams(&mut self, dbi: &turbonop_pdb::DbiStream<'_>) {
        self.whole("globals hash", dbi.globals_stream());
        self.whole("publics hash", dbi.publics_stream());
        self.whole("global and public records", dbi.symbol_records_stream());
        for (name, index) in self.pdb.info().named_streams() {
            self.whole(&format!("named {}", s(name)), *index);
        }
    }

    /// A module's stream, by its parts: a synthesized member's apart from
    /// the others'.
    fn module(&mut self, m: &turbonop_pdb::Module<'_>) {
        let Some(i) = m.stream() else { return };
        if (i as usize) >= self.seen.len() || self.seen[i as usize] {
            return;
        }
        let Ok(Some(stream)) = self.pdb.module_stream(m) else {
            return;
        };
        self.seen[i as usize] = true;
        let t = usize::from(obj_name(&stream).is_some_and(|n| n.starts_with(b"turbonop-lib:")));
        let g = ["modules", "turbonop-lib modules"][t];
        let h = m.header;
        let total = self.size(i);
        let sym = u64::from(h.sym_byte_size.get());
        let c11 = u64::from(h.c11_byte_size.get());
        let c13 = u64::from(h.c13_byte_size.get());
        self.rows
            .add(&format!("{g}: streams (blocks)"), 1, 0, self.blocks(i));
        let b = self.blocks(i);
        let bucket = match b {
            0..=1 => "1 block",
            2 => "2 blocks",
            3..=4 => "3-4 blocks",
            5..=16 => "5-16 blocks",
            _ => "17+ blocks",
        };
        self.rows
            .add(&format!("{g}: streams of {bucket}"), 1, self.size(i), b);
        self.rows.add(&format!("{g}: symbols"), 0, sym, 0);
        if c11 != 0 {
            self.rows.add(&format!("{g}: C11 lines"), 0, c11, 0);
        }
        let mut sub = 0;
        for (kind, body) in stream.subsections() {
            let name = match kind {
                subsection::DEBUG_S_LINES => "lines",
                subsection::DEBUG_S_STRINGTABLE => "string table",
                subsection::DEBUG_S_FILECHKSMS => "file checksums",
                subsection::DEBUG_S_FRAMEDATA => "frame data",
                subsection::DEBUG_S_INLINEELINES => "inlinee lines",
                subsection::DEBUG_S_CROSSSCOPEIMPORTS => "cross-scope imports",
                subsection::DEBUG_S_CROSSSCOPEEXPORTS => "cross-scope exports",
                _ => "other C13",
            };
            let bytes = 8 + body.len().next_multiple_of(4) as u64;
            sub += bytes;
            self.rows.add(&format!("{g}: C13 {name}"), 1, bytes, 0);
        }
        if c13 > sub {
            self.rows.add(&format!("{g}: C13 other"), 0, c13 - sub, 0);
        }
        self.rows.add(
            &format!("{g}: global refs"),
            0,
            total.saturating_sub(sym + c11 + c13),
            0,
        );
        for r in stream.symbols() {
            let e = self.symbol_kinds[t].entry(r.kind).or_default();
            e.0 += 1;
            e.1 += r.data.len() as u64 + 4;
        }
    }

    /// The streams nothing else counted, and the container's own blocks.
    fn rest(&mut self, count: u32) {
        for i in 0..count {
            self.whole("other streams", i);
        }
        // (The streams by their blocks are counted once, as streams.)
        let used: u64 = self
            .rows
            .rows
            .iter()
            .filter(|r| !r.0.contains(": streams of "))
            .map(|r| r.1.blocks)
            .sum();
        let file = self.msf.file_len();
        self.rows.add(
            "MSF (superblock, free block maps, directory, free blocks)",
            0,
            0,
            file.div_ceil(u64::from(self.msf.block_size()))
                .saturating_sub(used),
        );
    }

    /// Writes the rows, then the records by kind.
    fn write(&self, out: &mut dyn Write) -> io::Result<()> {
        let file = self.msf.file_len();
        let bs = u64::from(self.msf.block_size());
        writeln!(out, "Sizes ({file} bytes, {bs}-byte blocks)")?;
        writeln!(
            out,
            "  {:<58} {:>9} {:>14} {:>14}",
            "", "count", "bytes", "in blocks"
        )?;
        for (name, r) in &self.rows.rows {
            let in_blocks = if r.blocks == 0 {
                String::new()
            } else {
                (r.blocks * bs).to_string()
            };
            writeln!(
                out,
                "  {name:<58} {:>9} {:>14} {in_blocks:>14}",
                r.count, r.bytes
            )?;
        }
        for (n, label) in ["TPI", "IPI"].iter().enumerate() {
            writeln!(out, "  {label} by kind:")?;
            for (k, c, b) in by_bytes(&self.type_kinds[n]) {
                writeln!(out, "    {:<56} {c:>9} {b:>14}", leaf::name(k))?;
            }
        }
        for (n, label) in ["modules", "turbonop-lib modules"].iter().enumerate() {
            if self.symbol_kinds[n].is_empty() {
                continue;
            }
            writeln!(out, "  {label}' symbols by kind:")?;
            for (k, c, b) in by_bytes(&self.symbol_kinds[n]) {
                writeln!(out, "    {:<56} {c:>9} {b:>14}", kind::name(k))?;
            }
        }
        writeln!(out)
    }
}
