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

use turbonop_codeview::{Symbol, SymbolIter};
use turbonop_pdb::Pdb;

mod streams;
mod symbols;
mod types;

use self::streams::*;
use self::symbols::*;
use self::types::*;
use crate::{Options, Part, Report};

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
    fn open(
        data: &'d [u8],
        path: &std::path::Path,
        equivalent: bool,
    ) -> Result<Side<'d>, turbonop_program::Error> {
        let pdb = Pdb::parse(data).map_err(turbonop_program::Error::format(path))?;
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
    let ids = crate::names::contribution_ids(&list);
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

/// Compares the PDBs `a` and `b`.
pub(crate) fn compare(a: &[u8], b: &[u8], o: &Options) -> Result<Report, crate::Error> {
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
    use turbonop_codeview::types::TypeRecord;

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
