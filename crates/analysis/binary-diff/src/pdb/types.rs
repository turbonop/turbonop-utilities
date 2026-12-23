//! Types and ids compared as records whose indices name records: each
//! one's canonical hash (see [`super`]).

use std::hash::{BuildHasher, Hasher};

use turbonop_codeview::types::{TypeIndex, TypeRecord, leaf};

use crate::{Options, Part};

/// A record's canonical hash.
pub(super) type Canon = u64;

/// The canonical hashes of a type or id stream's records, by index.
pub(super) struct Canonical {
    pub(super) begin: u32,
    pub(super) hashes: Vec<Canon>,
    /// Each record's hash as a reference to it hashes it: its own, but
    /// (comparing for equivalence) a named class's, structure's, union's
    /// or enum's is its kind and name. A forward declaration and the
    /// definition are one type, and so are two links' merges of it whose
    /// members refer to one or the other.
    pub(super) as_ref: Vec<Canon>,
    /// A short description of each (its name, or its kind).
    pub(super) names: Vec<String>,
}

impl Canonical {
    pub(super) fn get(&self, ti: u32) -> Option<Canon> {
        ti.checked_sub(self.begin)
            .and_then(|i| self.as_ref.get(i as usize))
            .copied()
    }
}

pub(super) fn hasher() -> turbonop_hash::Hash {
    turbonop_hash::State::default().build_hasher()
}

/// An index as canonical text: a simple type's own number, else its
/// record's hash.
pub(super) fn index_text(ti: u32, stream: Option<&Canonical>) -> String {
    if ti < TypeIndex::FIRST_NON_SIMPLE {
        return format!("T{ti:#x}");
    }
    match stream.and_then(|s| s.get(ti)) {
        Some(h) => format!("#{h:016x}"),
        None => format!("?{ti:#x}"),
    }
}

/// The canonical hashes of `records` (a TPI or IPI stream from `begin`),
/// whose id fields name `ids` (the IPI's records name TPI records as
/// types; `types` is then the TPI's canonical hashes).
pub(super) fn canonicalize<'r>(
    begin: u32,
    records: impl Iterator<Item = TypeRecord<'r>>,
    types: Option<&Canonical>,
    names: Option<&turbonop_pdb::StringTable<'_>>,
    modules: &[String],
    // Comparing for equivalence: an LF_UDT_MOD_SRC_LINE's module doesn't
    // count (which module's copy of a type a link names may differ, the
    // type's file and line the same), and a named UDT is referred to by
    // its name (see `Canonical::as_ref`).
    equivalent: bool,
) -> Canonical {
    let with_module = !equivalent;
    let mut c = Canonical {
        begin,
        hashes: Vec::new(),
        as_ref: Vec::new(),
        names: Vec::new(),
    };
    let mut refs = Vec::new();
    // (Comparing for equivalence: each LF_MODIFIER's modifiers, merged
    // with those of a modifier it modifies, and the type under them all,
    // as a reference hashes it: `const` of `__unaligned T` is `const
    // __unaligned T`.)
    let mut modifiers: turbonop_hash::Map<u32, (u16, Canon)> = turbonop_hash::Map::default();
    for (index, record) in (begin..).zip(records) {
        let mut h = hasher();
        h.write_u16(record.kind);
        refs.clear();
        let ok = turbonop_codeview::type_refs::refs(record.kind, record.data, &mut refs).is_ok();
        let mut at = 0usize;
        if ok {
            for r in &refs {
                let o = r.offset as usize;
                if o < at || o + 4 > record.data.len() {
                    continue;
                }
                h.write(&record.data[at..o]);
                let ti = u32::from_le_bytes([
                    record.data[o],
                    record.data[o + 1],
                    record.data[o + 2],
                    record.data[o + 3],
                ]);
                // A type field of an id record names the TPI; anything else
                // names this stream (earlier records only).
                let target = if r.id || types.is_none() {
                    c.get(ti)
                } else {
                    types.and_then(|t| t.get(ti))
                };
                match (ti < TypeIndex::FIRST_NON_SIMPLE, target) {
                    (true, _) => {
                        h.write_u8(0);
                        h.write_u32(ti);
                    }
                    (false, Some(t)) => {
                        h.write_u8(1);
                        h.write_u64(t);
                    }
                    (false, None) => {
                        h.write_u8(2);
                        h.write_u32(ti);
                    }
                }
                at = o + 4;
            }
        }
        // LF_UDT_MOD_SRC_LINE: (udt, source file, line, module); the file is
        // an offset into the PDB's string table, whose layout is the
        // PDB's own: hashed as the string.
        let rest = record.data.get(at..).unwrap_or(&[]);
        if record.kind == leaf::LF_UDT_MOD_SRC_LINE && rest.len() >= 4 {
            let off = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
            match names.and_then(|n| n.get(off)) {
                Some(s) => h.write(s),
                None => h.write_u32(off),
            }
            // (line, then the module: by its name, not its number)
            h.write(rest.get(4..8).unwrap_or(&[]));
            let m = rest
                .get(8..10)
                .map_or(u16::MAX, |b| u16::from_le_bytes([b[0], b[1]]));
            match modules
                .get(usize::from(m).wrapping_sub(1))
                .or_else(|| modules.get(usize::from(m)))
            {
                _ if !with_module => {}
                Some(name) => h.write(name.as_bytes()),
                None => h.write_u16(m),
            }
            h.write(rest.get(10..).unwrap_or(&[]));
        } else {
            h.write(rest);
        }
        let own = h.finish();
        c.hashes.push(own);
        if equivalent && record.kind == leaf::LF_MODIFIER && record.data.len() >= 6 {
            let d = record.data;
            let ti = u32::from_le_bytes([d[0], d[1], d[2], d[3]]);
            let flags = u16::from_le_bytes([d[4], d[5]]);
            let (flags, under) = match modifiers.get(&ti) {
                Some(&(f, u)) => (flags | f, u),
                None => (flags, c.get(ti).unwrap_or(u64::from(ti))),
            };
            modifiers.insert(index, (flags, under));
            let mut h = hasher();
            h.write_u16(leaf::LF_MODIFIER);
            h.write_u16(flags);
            h.write_u64(under);
            c.as_ref.push(h.finish());
        } else {
            c.as_ref.push(match record.udt().filter(|_| equivalent) {
                Some(u) => {
                    let name = u.unique_name.unwrap_or(u.name);
                    let anonymous = |n: &[u8]| {
                        n.windows(7).any(|w| w == b"unnamed")
                            || n.windows(9).any(|w| w == b"anonymous")
                    };
                    if name.is_empty() || anonymous(name) || anonymous(u.name) {
                        own
                    } else {
                        let mut h = hasher();
                        // (Its family: a class, structure and interface are
                        // one; a union; an enum.)
                        h.write_u8(match record.kind {
                            leaf::LF_UNION | leaf::LF_UNION2 => 1,
                            leaf::LF_ENUM => 2,
                            _ => 0,
                        });
                        h.write(name);
                        h.finish()
                    }
                }
                None => own,
            });
        }
        let name = if record.kind == leaf::LF_UDT_MOD_SRC_LINE && record.data.len() >= 14 {
            // (udt, file, line, module)
            let u32_at = |o: usize| {
                u32::from_le_bytes([
                    record.data[o],
                    record.data[o + 1],
                    record.data[o + 2],
                    record.data[o + 3],
                ])
            };
            let udt = types
                .and_then(|t| {
                    t.get(u32_at(0))
                        .and(t.names.get((u32_at(0).wrapping_sub(t.begin)) as usize))
                })
                .cloned()
                .unwrap_or_default();
            let file = names
                .and_then(|n| n.get(u32_at(4)))
                .map(|s| String::from_utf8_lossy(s).into_owned())
                .unwrap_or_default();
            format!(
                "{udt} at {file}:{} (module {})",
                u32_at(8),
                u16::from_le_bytes([record.data[12], record.data[13]])
            )
        } else {
            record
                .name()
                .map(|n| String::from_utf8_lossy(n).into_owned())
                .unwrap_or_default()
        };
        c.names.push(format!(
            "{} {}",
            turbonop_codeview::types::leaf::name(record.kind),
            name
        ));
    }
    c
}

pub(super) fn records(
    key: &'static str,
    title: &str,
    a: Option<&Canonical>,
    b: Option<&Canonical>,
    o: &Options,
) -> Part {
    let mut p = Part::new(key, title, o.rows);
    let (Some(a), Some(b)) = (a, b) else {
        if a.is_some() != b.is_some() {
            p.add(format!("present: {} | {}", a.is_some(), b.is_some()));
        }
        return p;
    };
    p.note(format!("{} | {} records", a.hashes.len(), b.hashes.len()));
    let mut count: turbonop_hash::Map<Canon, (usize, usize, usize, usize)> =
        turbonop_hash::Map::default();
    for (i, &h) in a.hashes.iter().enumerate() {
        let e = count.entry(h).or_insert((0, 0, i, usize::MAX));
        e.0 += 1;
    }
    for (i, &h) in b.hashes.iter().enumerate() {
        let e = count.entry(h).or_insert((0, 0, usize::MAX, i));
        e.1 += 1;
        if e.3 == usize::MAX {
            e.3 = i;
        }
    }
    let mut diffs: Vec<(usize, String)> = Vec::new();
    for (_, (x, y, ia, ib)) in count {
        // (Duplicates are differences only where the counts' presence
        // differs: a merger keeps one of each, so extra copies are noise
        // unless one side has none.)
        if (x == 0) == (y == 0) {
            continue;
        }
        if x > 0 {
            diffs.push((
                ia,
                format!("only in a: {:#x} {}", a.begin as usize + ia, a.names[ia]),
            ));
        } else {
            diffs.push((
                ib,
                format!("only in b: {:#x} {}", b.begin as usize + ib, b.names[ib]),
            ));
        }
    }
    diffs.sort();
    if !diffs.is_empty() && diffs.iter().all(|(_, d)| d.contains("LF_UDT_MOD_SRC_LINE")) {
        p.note(
            "only LF_UDT_MOD_SRC_LINE records differ: which module's copy of a type a link names (link.exe's vary from one link of the same inputs to the next)",
        );
    }
    for (_, d) in diffs {
        // (Comparing for equivalence, a note: link.exe names one module's
        // copy or another's, from one link to the next.)
        if o.equivalent && d.contains("LF_UDT_MOD_SRC_LINE") {
            p.note(d);
        } else {
            p.add(d);
        }
    }
    p
}
