//! Comparing two PDBs by what they say (see `diff`'s module
//! documentation).
//!
//! Types and ids are compared as records whose index fields name other
//! records: each record's canonical hash mixes its kind and bytes with the
//! canonical hashes of the records its index fields name (indices only
//! ever name earlier records), so the same records numbered differently
//! hash the same. Symbols are rendered with their type and id indices as
//! those hashes, and without what only says where they are (their
//! offsets, their parents' and ends' offsets).

use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};

use turbonop_codeview::symbols::kind;
use turbonop_codeview::types::{TypeIndex, TypeRecord, leaf};
use turbonop_codeview::{Symbol, SymbolIter, SymbolRecord};
use turbonop_pdb::Pdb;

use super::{Options, Part, Report};

/// A record's canonical hash.
type Canon = u64;

/// The canonical hashes of a type or id stream's records, by index.
struct Canonical {
    begin: u32,
    hashes: Vec<Canon>,
    /// Each record's hash as a reference to it hashes it: its own, but
    /// (comparing for equivalence) a named class's, structure's, union's
    /// or enum's is its kind and name. A forward declaration and the
    /// definition are one type, and so are two links' merges of it whose
    /// members refer to one or the other.
    as_ref: Vec<Canon>,
    /// A short description of each (its name, or its kind).
    names: Vec<String>,
}

impl Canonical {
    fn get(&self, ti: u32) -> Option<Canon> {
        ti.checked_sub(self.begin)
            .and_then(|i| self.as_ref.get(i as usize))
            .copied()
    }
}

fn hasher() -> turbonop_hash::Hash {
    turbonop_hash::State::default().build_hasher()
}

/// An index as canonical text: a simple type's own number, else its
/// record's hash.
fn index_text(ti: u32, stream: Option<&Canonical>) -> String {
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
fn canonicalize<'r>(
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

/// A symbol record as canonical text: its kind and fields, its indices as
/// canonical hashes, without its offsets in the stream.
fn symbol_text(
    rec: &SymbolRecord<'_>,
    types: Option<&Canonical>,
    ids: Option<&Canonical>,
    names: Option<&turbonop_pdb::names::StringTable<'_>>,
) -> String {
    let n = |s: &[u8]| String::from_utf8_lossy(s).into_owned();
    let t = |ti: TypeIndex| index_text(ti.0, types);
    let id = |ti: TypeIndex| index_text(ti.0, ids);
    let kind = turbonop_codeview::symbols::kind::name(rec.kind);
    match rec.parse() {
        Ok(Symbol::Procedure {
            global,
            id: is_id,
            len,
            debug_start,
            debug_end,
            ty,
            offset,
            segment,
            flags,
            name,
            ..
        }) => format!(
            "{kind} {} {} type={} at {segment}:{offset:#x} len={len:#x} debug={debug_start:#x}..{debug_end:#x} flags={flags:#x}",
            if global { "global" } else { "local" },
            n(name),
            if is_id { id(ty) } else { t(ty) },
        ),
        Ok(Symbol::Data {
            global,
            thread,
            ty,
            offset,
            segment,
            name,
        }) => format!(
            "{kind} {}{} {} type={} at {segment}:{offset:#x}",
            if global { "global" } else { "local" },
            if thread { " thread" } else { "" },
            n(name),
            t(ty)
        ),
        Ok(Symbol::Udt { ty, name }) => format!("{kind} {} type={}", n(name), t(ty)),
        Ok(Symbol::Constant { ty, value, name }) => {
            format!(
                "{kind} {} type={} value={:#x}",
                n(name),
                t(ty),
                value.as_u64()
            )
        }
        Ok(Symbol::RegisterRelative {
            offset,
            ty,
            register,
            name,
        }) => format!("{kind} {} type={} [r{register}{offset:+}]", n(name), t(ty)),
        Ok(Symbol::BpRelative { offset, ty, name }) => {
            format!("{kind} {} type={} [bp{offset:+}]", n(name), t(ty))
        }
        Ok(Symbol::Register { ty, register, name }) => {
            format!("{kind} {} type={} r{register}", n(name), t(ty))
        }
        Ok(Symbol::Local { ty, flags, name }) => {
            format!("{kind} {} type={} flags={flags:#x}", n(name), t(ty))
        }
        Ok(Symbol::Block {
            len,
            offset,
            segment,
            name,
            ..
        }) => format!("{kind} {} at {segment}:{offset:#x} len={len:#x}", n(name)),
        Ok(Symbol::Thunk {
            offset,
            segment,
            len,
            ordinal,
            name,
            ..
        }) => format!(
            "{kind} {} at {segment}:{offset:#x} len={len:#x} ordinal={ordinal}",
            n(name)
        ),
        Ok(Symbol::InlineSite {
            inlinee,
            annotations,
            ..
        }) => format!(
            "{kind} inlinee={} annotations={}",
            id(inlinee),
            annotations
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
        Ok(Symbol::SeparatedCode {
            len,
            flags,
            offset,
            parent_offset,
            segment,
            parent_segment,
            ..
        }) => format!(
            "{kind} at {segment}:{offset:#x} len={len:#x} flags={flags:#x} parent at {parent_segment}:{parent_offset:#x}"
        ),
        Ok(Symbol::BuildInfo { id: b }) => format!("{kind} {}", id(b)),
        Ok(Symbol::Reference {
            kind: k,
            module,
            name,
            ..
        }) => format!(
            "{} {} module={module}",
            turbonop_codeview::symbols::kind::name(k),
            n(name)
        ),
        Ok(Symbol::End { kind: k }) => turbonop_codeview::symbols::kind::name(k).to_owned(),
        Ok(Symbol::Other { kind: k, data }) => other_symbol(k, data, types, ids, names),
        Ok(Symbol::DefRange { kind: k, data }) => other_symbol(k, data, types, ids, names),
        Ok(Symbol::Label {
            offset,
            segment,
            flags,
            name,
        }) => format!(
            "{kind} {} at {segment}:{offset:#x} flags={flags:#x}",
            n(name)
        ),
        Ok(other) => format!("{kind} {other:?}"),
        Err(_) => format!(
            "{kind} (unreadable) {}",
            rec.data
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
    }
}

/// A symbol the decoder doesn't model, as canonical text: those that hold
/// type or id indices with them mapped (S_CALLEES, S_CALLERS, S_INLINEES:
/// a count and ids; S_HEAPALLOCSITE, S_CALLSITEINFO: an address and a
/// type; S_FILESTATIC: a type, and its module's file name, by the string
/// table's offset, as the name), the rest as bytes.
fn other_symbol(
    kind: u16,
    data: &[u8],
    types: Option<&Canonical>,
    ids: Option<&Canonical>,
    names: Option<&turbonop_pdb::names::StringTable<'_>>,
) -> String {
    let name = turbonop_codeview::symbols::kind::name(kind);
    let u32_at = |o: usize| {
        data.get(o..o + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    };
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    match kind {
        // S_CALLEES, S_CALLERS, S_INLINEES
        kind::S_CALLEES | kind::S_CALLERS | kind::S_INLINEES => {
            let n = u32_at(0).unwrap_or(0) as usize;
            let list: Vec<String> = (0..n.min(data.len() / 4))
                .filter_map(|i| u32_at(4 + 4 * i))
                .map(|ti| index_text(ti, ids))
                .collect();
            format!("{name} {}", list.join(" "))
        }
        // S_HEAPALLOCSITE (offset, section, length, type); S_CALLSITEINFO
        // (offset, section, padding, type)
        kind::S_HEAPALLOCSITE | kind::S_CALLSITEINFO if data.len() >= 12 => format!(
            "{name} at {}:{:#x} {} type={}",
            u16::from_le_bytes([data[4], data[5]]),
            u32_at(0).unwrap_or(0),
            hex(&data[6..8]),
            u32_at(8).map_or_else(String::new, |t| index_text(t, types))
        ),
        // S_STATICLOCAL (the static's offset, its function's, the static's
        // section, the function's)
        kind::S_STATICLOCAL if data.len() >= 12 => format!(
            "{name} at {}:{:#x} function at {}:{:#x}{}",
            u16::from_le_bytes([data[8], data[9]]),
            u32_at(0).unwrap_or(0),
            u16::from_le_bytes([data[10], data[11]]),
            u32_at(4).unwrap_or(0),
            hex(&data[12..])
        ),
        // The S_DEFRANGE kinds: what precedes the range (its length by
        // kind), the range (offset, section, length), and its gaps.
        kind::S_DEFRANGE..=kind::S_DEFRANGE_SUBFIELD_REGISTER | kind::S_DEFRANGE_REGISTER_REL => {
            let before = match kind {
                kind::S_DEFRANGE
                | kind::S_DEFRANGE_REGISTER
                | kind::S_DEFRANGE_FRAMEPOINTER_REL => 4,
                kind::S_DEFRANGE_SUBFIELD
                | kind::S_DEFRANGE_SUBFIELD_REGISTER
                | kind::S_DEFRANGE_REGISTER_REL => 8,
                _ => 0,
            };
            match data.get(before..before + 8) {
                Some(r) => format!(
                    "{name} {} at {}:{:#x} len={:#x} gaps={}",
                    hex(&data[..before]),
                    u16::from_le_bytes([r[4], r[5]]),
                    u32::from_le_bytes([r[0], r[1], r[2], r[3]]),
                    u16::from_le_bytes([r[6], r[7]]),
                    hex(&data[before + 8..])
                ),
                None => format!("{name} {}", hex(data)),
            }
        }
        // S_FILESTATIC (type, module's file name offset, flags, name)
        // S_FILESTATIC: type, the module file name's offset in the
        // string table (which each link lays out its own way), flags, name.
        kind::S_FILESTATIC if data.len() >= 10 => format!(
            "{name} type={} file={} flags={} {}",
            u32_at(0).map_or_else(String::new, |t| index_text(t, types)),
            u32_at(4).and_then(|o| names?.get(o)).map_or_else(
                || hex(&data[4..8]),
                |f| String::from_utf8_lossy(f).into_owned()
            ),
            hex(&data[8..10]),
            String::from_utf8_lossy(data[10..].split(|&b| b == 0).next().unwrap_or(&[]))
        ),
        _ => format!("{name} {}", hex(data)),
    }
}
/// Compares two lists as multisets: what one has more of than the other.
fn multiset_diff(p: &mut Part, what: &str, a: &[String], b: &[String]) {
    let mut count: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for x in a {
        count.entry(x).or_default().0 += 1;
    }
    for y in b {
        count.entry(y).or_default().1 += 1;
    }
    for (k, (x, y)) in count {
        if x != y {
            p.add_with(|| {
                let side = if x > y { "a" } else { "b" };
                let n = x.abs_diff(y);
                if n == 1 {
                    format!("{what} only in {side}: {k}")
                } else {
                    format!("{what} {n} more times in {side}: {k}")
                }
            });
        }
    }
}

/// Compares two sequences: as multisets, and if those agree, their order.
fn sequence_diff(p: &mut Part, what: &str, a: &[String], b: &[String]) {
    let before = p.differences;
    multiset_diff(p, what, a, b);
    if p.differences == before && a != b {
        let first = a.iter().zip(b).position(|(x, y)| x != y).unwrap_or(0);
        p.add(format!(
            "{what}: the same, in another order (first at {first}: {} | {})",
            a.get(first).map_or("", String::as_str),
            b.get(first).map_or("", String::as_str)
        ));
    }
}

/// What one PDB says, read for comparing.
struct Side<'d> {
    pdb: Pdb<'d>,
    types: Option<Canonical>,
    ids: Option<Canonical>,
    /// Comparing for equivalence: each section contribution (section,
    /// offset, size, key), sorted, but the linker's own (`* Linker *`: an
    /// incremental link's stubs and padding). The key is the module's name
    /// and the contribution's ordinal among its: alike in two links of the
    /// same inputs, however laid out.
    labels: Option<Vec<(u16, u32, u32, String)>>,
    /// Comparing for equivalence: the linker's own contributions (what it
    /// makes: `__volatile_metadata`, an incremental link's stubs), apart.
    linker: Vec<(u16, u32, u32)>,
    /// Comparing for equivalence: each module's key (see [`module_keys`]),
    /// for a reference's module (S_PROCREF's, 1-based), by name.
    modules: Vec<String>,
    /// Comparing for equivalence: the public symbols' names by address (the
    /// least, of names at one address), for what no contribution holds.
    publics_at: turbonop_hash::Map<(u16, u32), String>,
}

impl<'d> Side<'d> {
    fn open(data: &'d [u8], path: &std::path::Path, equivalent: bool) -> Result<Side<'d>, String> {
        let pdb = Pdb::parse(data).map_err(|e| format!("{}: {e}", path.display()))?;
        let names = pdb.names().ok();
        let modules = module_keys(&pdb, equivalent);
        let types = pdb.types().ok().map(|t| {
            canonicalize(
                t.begin().0,
                t.iter().map(|(_, r)| r),
                None,
                None,
                &[],
                equivalent,
            )
        });
        let ids = pdb.ids().ok().map(|t| {
            canonicalize(
                t.begin().0,
                t.iter().map(|(_, r)| r),
                types.as_ref(),
                names.as_ref(),
                &modules,
                equivalent,
            )
        });
        let (labels, linker) = if equivalent {
            let (l, k) = contribution_keys(&pdb);
            (Some(l), k)
        } else {
            (None, Vec::new())
        };
        let publics_at = if equivalent {
            public_names(&pdb)
        } else {
            turbonop_hash::Map::default()
        };
        let modules = if equivalent { modules } else { Vec::new() };
        Ok(Side {
            pdb,
            types,
            ids,
            labels,
            linker,
            modules,
            publics_at,
        })
    }

    /// `text` with each address in it (`section:0xoffset`) given as the
    /// contribution that holds it, comparing for equivalence: `[key]+0xoff`.
    fn norm(&self, text: String) -> String {
        let Some(labels) = &self.labels else {
            return text;
        };
        // (A reference's module by name: the modules' order is the link's.)
        let text = match text.rfind(" module=") {
            Some(i)
                if let Some(m) = text[i + 8..]
                    .parse::<usize>()
                    .ok()
                    .and_then(|m| self.modules.get(m.checked_sub(1)?)) =>
            {
                format!("{} module=[{m}]", &text[..i])
            }
            _ => text,
        };
        // (A thread-local's offset is in the TLS template, laid out apart
        // in each link: the images' code says where each is.)
        if text.starts_with("S_GTHREAD32") || text.starts_with("S_LTHREAD32") {
            return match text.rfind(" at ") {
                Some(i) => format!("{} at [tls]", &text[..i]),
                None => text,
            };
        }
        // (Sorted by section: the last's is the greatest.)
        let last = labels.last().map_or(0, |l| l.0);
        let b = text.as_bytes();
        let mut out = String::with_capacity(text.len());
        let mut i = 0;
        while i < b.len() {
            // A run of digits (not after a word character), ':0x', hex.
            if b[i].is_ascii_digit()
                && (i == 0 || !(b[i - 1].is_ascii_alphanumeric() || b[i - 1] == b'_'))
            {
                let d = i + b[i..].iter().take_while(|c| c.is_ascii_digit()).count();
                if text[d..].starts_with(":0x") {
                    let h = d + 3;
                    let e = h + b[h..].iter().take_while(|c| c.is_ascii_hexdigit()).count();
                    if e > h
                        && let (Ok(sec), Ok(off)) = (
                            text[i..d].parse::<u16>(),
                            u32::from_str_radix(&text[h..e], 16),
                        )
                    {
                        let k = labels.partition_point(|l| (l.0, l.1) <= (sec, off));
                        let before = k.checked_sub(1).map(|k| &labels[k]);
                        if let Some(l) = before
                            && l.0 == sec
                            && off < l.1.saturating_add(l.2)
                        {
                            out.push_str(&format!("[{}]+{:#x}", l.3, off - l.1));
                            i = e;
                            continue;
                        }
                        // (What no contribution holds: a public symbol's
                        // place, by its name; past every section,
                        // absolute.)
                        if let Some(n) = self.publics_at.get(&(sec, off)) {
                            out.push_str(&format!("[public {n}]"));
                            i = e;
                            continue;
                        }
                        // (... in what the linker made: as far into it.)
                        let k = self.linker.partition_point(|l| (l.0, l.1) <= (sec, off));
                        if let Some(l) = k.checked_sub(1).map(|k| &self.linker[k])
                            && l.0 == sec
                            && off < l.1.saturating_add(l.2)
                        {
                            out.push_str(&format!("[* Linker *]+{:#x}", off - l.1));
                            i = e;
                            continue;
                        }
                        if sec > last {
                            out.push_str(&format!("[absolute]+{off:#x}"));
                            i = e;
                            continue;
                        }
                        // (Last, a contribution's end: a label after a
                        // function's last instruction.)
                        if let Some(l) = before
                            && l.0 == sec
                            && off == l.1.saturating_add(l.2)
                        {
                            out.push_str(&format!("[{}]+{:#x}", l.3, off - l.1));
                            i = e;
                            continue;
                        }
                    }
                }
                out.push_str(&text[i..d]);
                i = d;
                continue;
            }
            let c = text[i..].chars().next().unwrap_or(' ');
            out.push(c);
            i += c.len_utf8();
        }
        out
    }
}

/// The public symbols' names of `pdb`, by address (see
/// [`Side::publics_at`]).
fn public_names(pdb: &Pdb<'_>) -> turbonop_hash::Map<(u16, u32), String> {
    let mut out: turbonop_hash::Map<(u16, u32), String> = turbonop_hash::Map::default();
    let Ok(p) = pdb.publics() else {
        return out;
    };
    let records = pdb.symbol_records();
    for r in p.hash.records() {
        let Some(off) = u32::try_from(r.offset.get())
            .ok()
            .and_then(|o| o.checked_sub(1))
        else {
            continue;
        };
        let Some(rec) = records
            .get(off as usize..)
            .and_then(|b| SymbolIter::new(b, off).next())
        else {
            continue;
        };
        if let Ok(Symbol::Public {
            offset,
            segment,
            name,
            ..
        }) = rec.parse()
        {
            let name = String::from_utf8_lossy(name).into_owned();
            out.entry((segment, offset))
                .and_modify(|n| {
                    if name < *n {
                        n.clone_from(&name);
                    }
                })
                .or_insert(name);
        }
    }
    out
}

/// The section contributions of `pdb` (see [`Side::labels`]).
/// (And, apart, the linker's own: (section, offset, size), sorted.)
#[allow(clippy::type_complexity, reason = "two lists of tuples")]
fn contribution_keys(pdb: &Pdb<'_>) -> (Vec<(u16, u32, u32, String)>, Vec<(u16, u32, u32)>) {
    let keys = module_keys(pdb, true);
    let Ok(dbi) = pdb.dbi() else {
        return Default::default();
    };
    let Ok(list) = dbi.section_contribs() else {
        return Default::default();
    };
    let ids = crate::symbols::contribution_ids(&list);
    let mut out = Vec::with_capacity(list.len());
    let mut linker = Vec::new();
    for (i, c) in list.iter().enumerate() {
        let m = c.module_index.get();
        let key = keys.get(usize::from(m)).map_or("?", String::as_str);
        let (Ok(off), Ok(size)) = (u32::try_from(c.offset.get()), u32::try_from(c.size.get()))
        else {
            continue;
        };
        if key.starts_with("* Linker *") {
            linker.push((c.section.get(), off, size));
            continue;
        }
        let id = &ids[i];
        out.push((c.section.get(), off, size, format!("{key}#{id}")));
    }
    out.sort_by_key(|l| (l.0, l.1));
    linker.sort_unstable();
    (out, linker)
}

fn info(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
    let mut p = Part::new("info", "PDB information", o.rows);
    let (ia, ib) = (a.pdb.info(), b.pdb.info());
    p.field("version", ia.version(), ib.version());
    let mut fa = ia.features.clone();
    let mut fb = ib.features.clone();
    fa.sort_unstable();
    fb.sort_unstable();
    if fa != fb {
        p.add(format!("features: {fa:x?} | {fb:x?}"));
    }
    let named = |i: &turbonop_pdb::InfoStream<'_>| {
        let mut v: Vec<String> = i
            .named_streams()
            .iter()
            .map(|(n, _)| String::from_utf8_lossy(n).into_owned())
            .collect();
        v.sort();
        v
    };
    let (na, nb) = (named(&ia), named(&ib));
    if na != nb {
        p.add(format!(
            "named streams: {} | {}",
            na.join(", "),
            nb.join(", ")
        ));
    }
    // (The GUID and age identify a build; they differ between any two.)
    let (ga, gb) = (ia.guid(), ib.guid());
    p.note(format!(
        "GUID {} age {} | GUID {} age {}{}",
        turbonop_pdb::info::format_guid(&ga),
        ia.age(),
        turbonop_pdb::info::format_guid(&gb),
        ib.age(),
        if ga == gb && ia.age() == ib.age() {
            " (the same)"
        } else {
            ""
        }
    ));
    p
}

fn records(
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

/// A module's key: its name and object name (and which copy of the pair).
///
/// Comparing for equivalence, the output's exports (the `.exp` the link
/// writes beside it, a module of its own named after the output) are
/// `[exports]`: two links' outputs are named apart.
fn module_keys(pdb: &Pdb<'_>, equivalent: bool) -> Vec<String> {
    let Ok(dbi) = pdb.dbi() else {
        return Vec::new();
    };
    let mut seen: turbonop_hash::Map<String, usize> = turbonop_hash::Map::default();
    dbi.modules()
        .iter()
        .map(|m| {
            let k = if equivalent
                && m.name == m.object_name
                && m.name.len() > 4
                && m.name[m.name.len() - 4..].eq_ignore_ascii_case(b".exp")
            {
                "[exports]".to_owned()
            } else {
                format!(
                    "{} ({})",
                    String::from_utf8_lossy(m.name),
                    String::from_utf8_lossy(m.object_name)
                )
            };
            let n = seen.entry(k.clone()).or_insert(0);
            *n += 1;
            if *n > 1 { format!("{k} #{n}") } else { k }
        })
        .collect()
}

fn modules(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
    let mut p = Part::new("modules", "Modules", o.rows);
    let (ka, kb) = (
        module_keys(&a.pdb, o.equivalent),
        module_keys(&b.pdb, o.equivalent),
    );
    p.note(format!("{} | {} modules", ka.len(), kb.len()));
    // (Comparing for equivalence, the modules' order is the link's: each
    // is compared with its namesake.)
    if o.equivalent {
        multiset_diff(&mut p, "module", &ka, &kb);
        if ka != kb && p.differences == 0 {
            p.note("modules: the same, in another order");
        }
    } else {
        sequence_diff(&mut p, "module", &ka, &kb);
    }
    if let (Ok(da), Ok(db)) = (a.pdb.dbi(), b.pdb.dbi()) {
        p.field(
            "machine",
            format!("{:#x}", da.machine()),
            format!("{:#x}", db.machine()),
        );
        // Each module's source files.
        let files =
            |d: &turbonop_pdb::DbiStream<'_>, keys: &[String]| -> BTreeMap<String, Vec<String>> {
                (0..d.modules().len())
                    .map(|i| {
                        (
                            keys.get(i).cloned().unwrap_or_default(),
                            d.module_files(i)
                                .unwrap_or_default()
                                .iter()
                                .map(|f| String::from_utf8_lossy(f).into_owned())
                                .collect(),
                        )
                    })
                    .collect()
            };
        let (fa, fb) = (files(&da, &ka), files(&db, &kb));
        for (k, x) in &fa {
            if let Some(y) = fb.get(k)
                && x != y
            {
                p.add(format!(
                    "{k}: source files {} | {}",
                    x.join(", "),
                    y.join(", ")
                ));
            }
        }
    }
    p
}

fn contributions(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
    let mut p = Part::new("contributions", "Section contributions", o.rows);
    let read = |s: &Side<'_>| -> Vec<String> {
        let keys = module_keys(&s.pdb, o.equivalent);
        let Ok(dbi) = s.pdb.dbi() else {
            return Vec::new();
        };
        let Ok(c) = dbi.section_contribs() else {
            return Vec::new();
        };
        let mut v: Vec<String> = c
            .iter()
            .filter(|e| {
                s.labels.is_none()
                    || !keys
                        .get(usize::from(e.module_index.get()))
                        .is_some_and(|k| k.starts_with("* Linker *"))
            })
            .map(|e| {
                s.norm(format!(
                    "{}:{:#x} size {:#x} chars {:#x} data crc {:#x} module {}",
                    e.section.get(),
                    e.offset.get(),
                    e.size.get(),
                    e.characteristics.get(),
                    e.data_crc.get(),
                    keys.get(usize::from(e.module_index.get()))
                        .map_or("?", String::as_str)
                ))
            })
            .collect();
        v.sort();
        v
    };
    let (ca, cb) = (read(a), read(b));
    p.note(format!("{} | {} contributions", ca.len(), cb.len()));
    multiset_diff(&mut p, "contribution", &ca, &cb);
    p
}

fn section_map(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
    let mut p = Part::new("sectionmap", "Section map", o.rows);
    let read = |s: &Side<'_>| -> Vec<String> {
        s.pdb
            .dbi()
            .ok()
            .and_then(|d| {
                d.section_map()
                    .ok()
                    .map(|m| m.iter().map(|e| format!("{e:?}")).collect())
            })
            .unwrap_or_default()
    };
    sequence_diff(&mut p, "section map entry", &read(a), &read(b));
    // And the image's section headers, from the debug header's stream.
    let sh = |s: &Side<'_>| {
        s.pdb
            .sections()
            .map(|v| v.iter().map(|x| format!("{x:?}")).collect::<Vec<_>>())
            .unwrap_or_default()
    };
    sequence_diff(&mut p, "section header", &sh(a), &sh(b));
    p
}

/// Where a procedure lies.
#[derive(Clone, Copy)]
struct Extent {
    segment: u16,
    offset: u32,
    len: u32,
}

impl Extent {
    /// How far into the procedure an address is, its end included (a label
    /// after its last instruction).
    fn offset_of(self, segment: u16, offset: u32) -> Option<u32> {
        let at = offset.checked_sub(self.offset)?;
        (segment == self.segment && at <= self.len).then_some(at)
    }
}

/// A label's place: in the procedure it's listed in, `own`, or else the
/// last of those before it that holds it.
fn label_place(
    own: Option<Extent>,
    before: &[(Extent, String)],
    segment: u16,
    offset: u32,
) -> Option<String> {
    if let Some(at) = own.and_then(|e| e.offset_of(segment, offset)) {
        return Some(format!("[procedure]+{at:#x}"));
    }
    before.iter().rev().find_map(|(e, name)| {
        let at = e.offset_of(segment, offset)?;
        Some(format!("[procedure {name}]+{at:#x}"))
    })
}

/// One module's symbols, lines, checksums, and inlinee lines, canonical.
#[derive(Default, PartialEq, Eq)]
struct ModuleText {
    symbols: Vec<String>,
    lines: Vec<String>,
    checksums: Vec<String>,
    inlinees: Vec<String>,
}

fn module_text(s: &Side<'_>, index: usize) -> ModuleText {
    let mut out = ModuleText::default();
    let Ok(dbi) = s.pdb.dbi() else { return out };
    let Some(m) = dbi.modules().get(index) else {
        return out;
    };
    let Ok(Some(stream)) = s.pdb.module_stream(m) else {
        return out;
    };
    let names = s.pdb.names().ok();
    // (Comparing for equivalence, a label as its procedure's start plus an
    // offset: a label at a function's end is where the next contribution
    // starts in a full link, and in padding in an incremental one. The
    // scopes open, each with its procedure, and every procedure so far: an
    // exception handler's or filter's has its parent's labels too.)
    let mut scopes: Vec<Option<Extent>> = Vec::new();
    let mut procedures: Vec<(Extent, String)> = Vec::new();
    for rec in stream.symbols() {
        let mut text = symbol_text(&rec, s.types.as_ref(), s.ids.as_ref(), names.as_ref());
        if s.labels.is_some() {
            match rec.parse() {
                Ok(Symbol::Procedure {
                    segment,
                    offset,
                    len,
                    name,
                    ..
                }) => {
                    let extent = Extent {
                        segment,
                        offset,
                        len,
                    };
                    scopes.push(Some(extent));
                    procedures.push((extent, String::from_utf8_lossy(name).into_owned()));
                }
                // S_THUNK32, S_BLOCK32, S_SEPCODE: within the procedure.
                _ if matches!(
                    rec.kind,
                    kind::S_THUNK32 | kind::S_BLOCK32 | kind::S_SEPCODE
                ) =>
                {
                    scopes.push(scopes.last().copied().flatten());
                }
                // S_END
                _ if rec.kind == 0x0006 => {
                    scopes.pop();
                }
                // (cvtres's object for the resources, named for a
                // temporary file of each link's own.)
                Ok(Symbol::ObjName { name, .. })
                    if name.windows(5).any(|w| w.eq_ignore_ascii_case(b"\\lnk{"))
                        && name.len() > 4
                        && name[name.len() - 4..].eq_ignore_ascii_case(b".tmp") =>
                {
                    text = "S_OBJNAME [the link's temporary resource object]".to_owned();
                }
                Ok(Symbol::Label {
                    offset,
                    segment,
                    flags,
                    name,
                }) => {
                    let own = scopes.last().copied().flatten();
                    if let Some(place) = label_place(own, &procedures, segment, offset) {
                        text = format!(
                            "{} {} at {place} flags={flags:#x}",
                            turbonop_codeview::symbols::kind::name(rec.kind),
                            String::from_utf8_lossy(name),
                        );
                    }
                }
                _ => {}
            }
        }
        out.symbols.push(text);
    }
    let file = |off: u32| -> String {
        stream
            .file_checksum(off)
            .and_then(|c| {
                names
                    .as_ref()?
                    .get(c.name)
                    .map(|n| String::from_utf8_lossy(n).into_owned())
            })
            .unwrap_or_else(|| format!("file {off:#x}"))
    };
    for b in stream.line_blocks() {
        let lines: Vec<String> = b
            .lines
            .iter()
            .map(|l| {
                format!(
                    "{:#x}:{}{}",
                    l.offset.get(),
                    l.line(),
                    if l.is_statement() { "" } else { "e" }
                )
            })
            .collect();
        out.lines.push(format!(
            "{}:{:#x} size {:#x} {}: {}",
            b.segment,
            b.offset,
            b.code_size,
            file(b.file),
            lines.join(" ")
        ));
    }
    for (kind, body) in stream.subsections() {
        match kind {
            // DEBUG_S_FILECHKSMS
            0xF4 => {
                let mut at = 0u32;
                while let Some(c) = turbonop_codeview::lines::file_checksum(body, at) {
                    let name = names
                        .as_ref()
                        .and_then(|n| n.get(c.name))
                        .map(|n| String::from_utf8_lossy(n).into_owned())
                        .unwrap_or_default();
                    out.checksums.push(format!(
                        "{name} kind {} {}",
                        c.kind,
                        c.checksum
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<String>()
                    ));
                    let len = 4 + 2 + u32::try_from(c.checksum.len()).unwrap_or(u32::MAX);
                    at = (at + len + 3) & !3;
                    if at as usize >= body.len() {
                        break;
                    }
                }
            }
            // DEBUG_S_INLINEELINES
            0xF6 => {
                for l in turbonop_codeview::lines::inlinee_lines(body) {
                    out.inlinees.push(format!(
                        "{} {}:{}",
                        index_text(l.inlinee, s.ids.as_ref()),
                        file(l.file),
                        l.line
                    ));
                }
            }
            _ => {}
        }
    }
    out.lines.sort();
    out.checksums.sort();
    out.inlinees.sort();
    for v in [
        &mut out.symbols,
        &mut out.lines,
        &mut out.checksums,
        &mut out.inlinees,
    ] {
        *v = std::mem::take(v).into_iter().map(|t| s.norm(t)).collect();
    }
    out
}

fn module_parts(a: &Side<'_>, b: &Side<'_>, o: &Options) -> (Part, Part) {
    let mut symbols = Part::new("symbols", "Modules' symbols", o.rows);
    let mut lines = Part::new(
        "lines",
        "Modules' lines, checksums, and inlinee lines",
        o.rows,
    );
    let (ka, kb) = (
        module_keys(&a.pdb, o.equivalent),
        module_keys(&b.pdb, o.equivalent),
    );
    let index_b: turbonop_hash::Map<&str, usize> = kb
        .iter()
        .enumerate()
        .map(|(i, k)| (k.as_str(), i))
        .collect();
    let pairs: Vec<(usize, usize)> = ka
        .iter()
        .enumerate()
        .filter_map(|(i, k)| index_b.get(k.as_str()).map(|&j| (i, j)))
        // (Comparing for equivalence, the linker's own module, which says
        // how the image is laid out, isn't compared: its trampolines (an
        // incremental link's stubs), COFF groups, and sections.)
        .filter(|&(i, _)| !(o.equivalent && ka[i].starts_with("* Linker *")))
        .collect();
    let texts =
        turbonop_par::map_balanced(&pairs, 4, |&(i, j)| (module_text(a, i), module_text(b, j)));
    let (mut sym_total, mut sym_same) = (0, 0);
    // (Comparing for equivalence, the modules' S_UDTs and S_CONSTANTs as
    // one set: link.exe keeps one module's copy of what many declare, which
    // module's varying from one link to the next.)
    let is_udt = |t: &String| t.starts_with("S_UDT ") || t.starts_with("S_CONSTANT ");
    let (mut udts_a, mut udts_b) = (BTreeSet::new(), BTreeSet::new());
    let texts: Vec<(ModuleText, ModuleText)> = if o.equivalent {
        texts
            .into_iter()
            .map(|(mut x, mut y)| {
                udts_a.extend(x.symbols.iter().filter(|t| is_udt(t)).cloned());
                udts_b.extend(y.symbols.iter().filter(|t| is_udt(t)).cloned());
                x.symbols.retain(|t| !is_udt(t));
                y.symbols.retain(|t| !is_udt(t));
                (x, y)
            })
            .collect()
    } else {
        texts
    };
    typedefs_by_name(&mut symbols, "typedef", &udts_a, &udts_b);
    for (&(i, _), (x, y)) in pairs.iter().zip(&texts) {
        sym_total += 1;
        let k = &ka[i];
        if x.symbols == y.symbols {
            sym_same += 1;
        } else if o.equivalent && k.starts_with("Import:") {
            // (Comparing for equivalence, an import library's thunks are in
            // the order the link laid them out: an incremental relink's new
            // import's last.)
            let before = symbols.differences;
            multiset_diff(
                &mut symbols,
                &format!("{k}: symbol"),
                &x.symbols,
                &y.symbols,
            );
            if symbols.differences == before {
                sym_same += 1;
            }
        } else {
            sequence_diff(
                &mut symbols,
                &format!("{k}: symbol"),
                &x.symbols,
                &y.symbols,
            );
        }
        if x.lines != y.lines {
            multiset_diff(&mut lines, &format!("{k}: lines"), &x.lines, &y.lines);
        }
        if x.checksums != y.checksums {
            multiset_diff(
                &mut lines,
                &format!("{k}: checksum"),
                &x.checksums,
                &y.checksums,
            );
        }
        if x.inlinees != y.inlinees {
            multiset_diff(
                &mut lines,
                &format!("{k}: inlinee line"),
                &x.inlinees,
                &y.inlinees,
            );
        }
    }
    symbols.note(format!(
        "{sym_same} of {sym_total} modules in both have the same symbols"
    ));
    (symbols, lines)
}

/// Compares typedefs and named constants (S_UDT and S_CONSTANT records'
/// text) by name, comparing for equivalence: one only one side has is a
/// difference; one both have, of another type or value, a note. (Objects
/// can declare a typedef differently, as the CRT's do `PUWSTR_C`, and
/// enumerators of different enums share names; a link keeps one, the first
/// it sees: which, varies.)
fn typedefs_by_name(p: &mut Part, what: &str, a: &BTreeSet<String>, b: &BTreeSet<String>) {
    let by_name = |s: &BTreeSet<String>| -> BTreeMap<String, Vec<String>> {
        let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for t in s {
            let name = t.rsplit_once(" type=").map_or(t.as_str(), |(n, _)| n);
            m.entry(name.to_owned()).or_default().push(t.clone());
        }
        m
    };
    let (na, nb) = (by_name(a), by_name(b));
    for (name, x) in &na {
        match nb.get(name) {
            None => p.add(format!("{what} only in a: {name}")),
            Some(y) if x != y => p.note(format!(
                "{what} {name}: another declaration ({} | {})",
                x.join(", "),
                y.join(", ")
            )),
            Some(_) => {}
        }
    }
    for name in nb.keys().filter(|n| !na.contains_key(*n)) {
        p.add(format!("{what} only in b: {name}"));
    }
}

/// The global symbols (the symbol records the globals' hash table holds).
fn globals_text(s: &Side<'_>) -> Vec<String> {
    let Ok(g) = s.pdb.globals() else {
        return Vec::new();
    };
    let records = s.pdb.symbol_records();
    let names = s.pdb.names().ok();
    let v: Vec<String> = g
        .records()
        .iter()
        .filter_map(|r| {
            let off = u32::try_from(r.offset.get()).ok()?.checked_sub(1)?;
            let rec = SymbolIter::new(records.get(off as usize..)?, off).next()?;
            Some(symbol_text(
                &rec,
                s.types.as_ref(),
                s.ids.as_ref(),
                names.as_ref(),
            ))
        })
        .collect();
    let mut v: Vec<String> = v.into_iter().map(|t| s.norm(t)).collect();
    v.sort();
    v
}

fn publics_text(s: &Side<'_>) -> Vec<String> {
    let Ok(p) = s.pdb.publics() else {
        return Vec::new();
    };
    let records = s.pdb.symbol_records();
    let v: Vec<String> = p
        .hash
        .records()
        .iter()
        .filter_map(|r| {
            let off = u32::try_from(r.offset.get()).ok()?.checked_sub(1)?;
            let rec = SymbolIter::new(records.get(off as usize..)?, off).next()?;
            match rec.parse().ok()? {
                Symbol::Public {
                    flags,
                    offset,
                    segment,
                    name,
                } => Some(format!(
                    "{} at {segment}:{offset:#x} flags {flags:#x}",
                    String::from_utf8_lossy(name)
                )),
                _ => Some(symbol_text(&rec, None, None, None)),
            }
        })
        .collect();
    let mut v: Vec<String> = v.into_iter().map(|t| s.norm(t)).collect();
    v.sort();
    v
}

fn names_text(s: &Side<'_>) -> Vec<String> {
    let mut v: Vec<String> = s
        .pdb
        .names()
        .map(|n| {
            n.iter()
                .map(|(_, s)| String::from_utf8_lossy(s).into_owned())
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v.dedup();
    v
}

/// Each address's place, by the PDB's own public symbols: the name of the
/// one at or before it, and the offset from it (`name+0x10`), so that
/// records of what moved but is the same compare the same.
struct Places {
    /// (RVA, name), sorted.
    at: Vec<(u32, String)>,
}

impl Places {
    fn of(pdb: &Pdb<'_>) -> Places {
        let mut at = Vec::new();
        if let (Ok(p), Ok(sections)) = (pdb.publics(), pdb.sections()) {
            let records = pdb.symbol_records();
            for r in p.hash.records() {
                let Some(off) = u32::try_from(r.offset.get())
                    .ok()
                    .and_then(|o| o.checked_sub(1))
                else {
                    continue;
                };
                let Some(rec) = records
                    .get(off as usize..)
                    .and_then(|d| SymbolIter::new(d, off).next())
                else {
                    continue;
                };
                if let Ok(Symbol::Public {
                    offset,
                    segment,
                    name,
                    ..
                }) = rec.parse()
                    && let Some(rva) = pdb.rva(&sections, segment, offset)
                {
                    at.push((rva, String::from_utf8_lossy(name).into_owned()));
                }
            }
            // (And the modules' procedures: statics have no publics.)
            if let Ok(dbi) = pdb.dbi() {
                for m in dbi.modules() {
                    let Ok(Some(stream)) = pdb.module_stream(m) else {
                        continue;
                    };
                    for rec in stream.symbols() {
                        if let Ok(Symbol::Procedure {
                            offset,
                            segment,
                            name,
                            ..
                        }) = rec.parse()
                            && let Some(rva) = pdb.rva(&sections, segment, offset)
                        {
                            at.push((rva, String::from_utf8_lossy(name).into_owned()));
                        }
                    }
                }
            }
        }
        // (A procedure's name and its public's at one address: one of them.)
        at.sort();
        at.dedup_by_key(|(rva, _)| *rva);
        Places { at }
    }

    /// `rva` as a name and an offset (its RVA if no public is before it).
    fn name(&self, rva: u32) -> String {
        let i = self.at.partition_point(|(a, _)| *a <= rva);
        match i.checked_sub(1).and_then(|i| self.at.get(i)) {
            Some((at, name)) if *at == rva => name.clone(),
            Some((at, name)) => format!("{name}+{:#x}", rva - at),
            None => format!("{rva:#x}"),
        }
    }
}

/// What each of the optional debug header's streams says: x86's frame
/// data (FPO and FrameData, by the functions they're for), OMAP, the
/// section headers (and the original ones, before OMAP), and the rest as
/// bytes; and `/LinkInfo`.
fn debug_texts(s: &Side<'_>) -> BTreeMap<&'static str, Vec<String>> {
    use turbonop_pdb::dbi::dbg_stream;
    let mut out = BTreeMap::new();
    let Ok(dbi) = s.pdb.dbi() else {
        return out;
    };
    let places = Places::of(&s.pdb);
    let names = s.pdb.names().ok();
    let stream = |which: usize| {
        let i = dbi.debug_stream(which)?;
        s.pdb.msf().stream(i).ok()
    };
    if let Some(d) = stream(dbg_stream::FPO) {
        let v = turbonop_pe_image::fpo::Fpo::parse(&d)
            .iter()
            .map(|f| {
                format!(
                    "{}: size {:#x}, locals {}, params {}, prolog {}, regs {}, seh {}, bp {}, frame {}",
                    places.name(f.start),
                    f.size,
                    f.locals,
                    f.params,
                    f.prolog,
                    f.regs,
                    f.has_seh,
                    f.uses_bp,
                    f.frame
                )
            })
            .collect();
        out.insert("FPO record", v);
    }
    if let Some(d) = stream(dbg_stream::NEW_FPO) {
        // (Whole records only: 32 bytes each, with no base.)
        let whole = &d[..d.len() / 32 * 32];
        let v = turbonop_codeview::c13::FrameData::parse(whole)
            .unwrap_or_default()
            .frames
            .iter()
            .map(|f| {
                let program = names
                    .as_ref()
                    .and_then(|n| n.get(f.frame_func))
                    .map_or_else(
                        || format!("#{}", f.frame_func),
                        |p| String::from_utf8_lossy(p).into_owned(),
                    );
                format!(
                    "{}: size {:#x}, locals {}, params {}, max stack {}, prolog {}, saved {}, seh {}, eh {}, start {}, {program:?}",
                    places.name(f.rva_start),
                    f.code_size,
                    f.locals_size,
                    f.params_size,
                    f.max_stack,
                    f.prolog_size,
                    f.saved_regs_size,
                    f.flags & 1 != 0,
                    f.flags & 2 != 0,
                    f.flags & 4 != 0
                )
            })
            .collect();
        out.insert("FrameData record", v);
    }
    for (which, what) in [
        (dbg_stream::OMAP_TO_SRC, "OMAP (to source) entry"),
        (dbg_stream::OMAP_FROM_SRC, "OMAP (from source) entry"),
    ] {
        if let Some(d) = stream(which) {
            let v = d
                .as_chunks::<8>()
                .0
                .iter()
                .map(|e| {
                    let w = |o: usize| u32::from_le_bytes([e[o], e[o + 1], e[o + 2], e[o + 3]]);
                    format!("{:#x} -> {:#x}", w(0), w(4))
                })
                .collect();
            out.insert(what, v);
        }
    }
    for (which, what) in [
        (dbg_stream::SECTION_HEADERS, "section header (debug stream)"),
        (dbg_stream::SECTION_HEADERS_ORIG, "original section header"),
    ] {
        if let Some(d) = stream(which) {
            let v = d
                .as_chunks::<40>()
                .0
                .iter()
                .map(|h| {
                    let w = |o: usize| u32::from_le_bytes([h[o], h[o + 1], h[o + 2], h[o + 3]]);
                    let name = String::from_utf8_lossy(&h[..8]).trim_end_matches('\0').to_string();
                    format!(
                        "{name}: virtual {:#x} at {:#x}, raw {:#x} at {:#x}, relocations at {:#x}, lines at {:#x}, {} relocations, {} lines, characteristics {:#x}",
                        w(8),
                        w(12),
                        w(16),
                        w(20),
                        w(24),
                        w(28),
                        u16::from_le_bytes([h[32], h[33]]),
                        u16::from_le_bytes([h[34], h[35]]),
                        w(36)
                    )
                })
                .collect();
            out.insert(what, v);
        }
    }
    // (The rest, as their bytes: the same or not.)
    for (which, what) in [
        (dbg_stream::EXCEPTION, "exception stream"),
        (dbg_stream::FIXUP, "fixup stream"),
        (dbg_stream::TOKEN_RID_MAP, "token/RID map"),
        (dbg_stream::XDATA, "xdata stream"),
        (dbg_stream::PDATA, "pdata stream"),
    ] {
        if let Some(d) = stream(which) {
            let mut h = hasher();
            h.write(&d);
            out.insert(
                what,
                vec![format!("{} bytes, hash {:016x}", d.len(), h.finish())],
            );
        }
    }
    if let Some(d) = s
        .pdb
        .info()
        .named_stream("/LinkInfo")
        .and_then(|i| s.pdb.msf().stream(i).ok())
    {
        let mut h = hasher();
        h.write(&d);
        out.insert(
            "/LinkInfo",
            vec![format!("{} bytes, hash {:016x}", d.len(), h.finish())],
        );
    }
    out
}

fn debug_streams(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
    let mut p = Part::new(
        "debug",
        "Debug streams (FPO, FrameData, OMAP, section headers, /LinkInfo)",
        o.rows,
    );
    let (ta, tb) = (debug_texts(a), debug_texts(b));
    let kinds: BTreeSet<&str> = ta.keys().chain(tb.keys()).copied().collect();
    for what in kinds {
        let (x, y) = (ta.get(what), tb.get(what));
        match (x, y) {
            (Some(x), Some(y)) => {
                if what.contains("section header") {
                    sequence_diff(&mut p, what, x, y);
                } else {
                    multiset_diff(&mut p, what, x, y);
                }
            }
            (Some(_), None) => p.add(format!("{what}: only in a")),
            (None, Some(_)) => p.add(format!("{what}: only in b")),
            (None, None) => {}
        }
    }
    p.note(format!("{} | {} of them", ta.len(), tb.len()));
    p
}

/// Compares the PDBs `a` and `b`.
pub(crate) fn compare(a: &[u8], b: &[u8], o: &Options) -> Result<Report, String> {
    let (sa, sb) = turbonop_par::join(
        || Side::open(a, &o.a, o.equivalent),
        || Side::open(b, &o.b, o.equivalent),
    );
    let (sa, sb) = (sa?, sb?);
    o.check_parts(&[
        "info",
        "types",
        "ids",
        "modules",
        "contributions",
        "sectionmap",
        "symbols",
        "lines",
        "globals",
        "publics",
        "names",
        "debug",
    ])?;
    let mut parts = Vec::new();
    if o.wants("info") {
        parts.push(info(&sa, &sb, o));
    }
    if o.wants("types") {
        parts.push(records(
            "types",
            "Types (TPI)",
            sa.types.as_ref(),
            sb.types.as_ref(),
            o,
        ));
    }
    if o.wants("ids") {
        parts.push(records(
            "ids",
            "Ids (IPI)",
            sa.ids.as_ref(),
            sb.ids.as_ref(),
            o,
        ));
    }
    if o.wants("modules") {
        parts.push(modules(&sa, &sb, o));
    }
    if o.wants("contributions") {
        parts.push(contributions(&sa, &sb, o));
    }
    // (Comparing for equivalence, the section map, which only says where
    // things are, isn't compared unless asked for.)
    if o.wants("sectionmap") && !(o.equivalent && o.only.is_none()) {
        parts.push(section_map(&sa, &sb, o));
    }
    if o.wants("symbols") || o.wants("lines") {
        let (s, l) = module_parts(&sa, &sb, o);
        if o.wants("symbols") {
            parts.push(s);
        }
        if o.wants("lines") {
            parts.push(l);
        }
    }
    if o.wants("globals") {
        let mut p = Part::new("globals", "Global symbols", o.rows);
        let (mut ga, mut gb) = (globals_text(&sa), globals_text(&sb));
        p.note(format!("{} | {} globals", ga.len(), gb.len()));
        // (Comparing for equivalence, typedefs by name: see
        // `typedefs_by_name`.)
        if o.equivalent {
            let udts = |v: &mut Vec<String>| -> BTreeSet<String> {
                let (u, rest): (Vec<String>, Vec<String>) = v
                    .drain(..)
                    .partition(|t| t.starts_with("S_UDT ") || t.starts_with("S_CONSTANT "));
                *v = rest;
                u.into_iter().collect()
            };
            let (ua, ub) = (udts(&mut ga), udts(&mut gb));
            typedefs_by_name(&mut p, "global typedef", &ua, &ub);
        }
        multiset_diff(&mut p, "global", &ga, &gb);
        parts.push(p);
    }
    if o.wants("publics") {
        let mut p = Part::new("publics", "Public symbols", o.rows);
        let (pa, pb) = (publics_text(&sa), publics_text(&sb));
        p.note(format!("{} | {} publics", pa.len(), pb.len()));
        multiset_diff(&mut p, "public", &pa, &pb);
        parts.push(p);
    }
    if o.wants("names") {
        let mut p = Part::new("names", "String table (/names)", o.rows);
        multiset_diff(&mut p, "string", &names_text(&sa), &names_text(&sb));
        parts.push(p);
    }
    // (Comparing for equivalence, the debug streams, which say where the
    // layout put things, aren't compared unless asked for.)
    if o.wants("debug") && !(o.equivalent && o.only.is_none()) {
        parts.push(debug_streams(&sa, &sb, o));
    }
    Ok(Report { kind: "pdb", parts })
}

/// What the unit tests reach.
#[cfg(test)]
pub(super) mod tests_api {
    use super::*;

    pub fn multiset(p: &mut Part, what: &str, a: &[String], b: &[String]) {
        multiset_diff(p, what, a, b);
    }

    pub fn sequence(p: &mut Part, what: &str, a: &[String], b: &[String]) {
        sequence_diff(p, what, a, b);
    }

    /// The canonical hashes of records (kind, body) numbered from 0x1000.
    pub fn hashes(records: &[(u16, &[u8])]) -> Vec<Canon> {
        canonicalize(
            0x1000,
            records
                .iter()
                .map(|&(kind, data)| TypeRecord { kind, data }),
            None,
            None,
            &[],
            false,
        )
        .hashes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A label listed in an exception filter is its parent's: named by the
    /// parent, its end included, whatever starts there.
    #[test]
    fn a_funclets_label_is_placed_in_its_parent() {
        let extent = |offset, len| Extent {
            segment: 1,
            offset,
            len,
        };
        let parent = (extent(0x100, 0x20), "parent".to_owned());
        let filter = extent(0x900, 0x10);
        let before = [parent, (filter, "filter".to_owned())];
        let place = |segment, offset| label_place(Some(filter), &before, segment, offset);
        assert_eq!(place(1, 0x904).as_deref(), Some("[procedure]+0x4"));
        assert_eq!(place(1, 0x120).as_deref(), Some("[procedure parent]+0x20"));
        assert_eq!(place(1, 0x121), None);
        assert_eq!(place(2, 0x110), None);
        assert_eq!(place(1, 0x911), None);
    }

    /// S_STATICLOCAL's two addresses are given as addresses, so that each
    /// is compared by what it is in.
    #[test]
    fn a_static_locals_addresses_are_addresses() {
        let data = [
            0x30, 0x17, 0, 0, 0x54, 0xEA, 1, 0, // the offsets
            3, 0, 1, 0, // the sections
        ];
        assert_eq!(
            other_symbol(0x1176, &data, None, None, None),
            "S_STATICLOCAL at 3:0x1730 function at 1:0x1ea54"
        );
    }
}
