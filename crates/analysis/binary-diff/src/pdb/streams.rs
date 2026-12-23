//! What else a PDB has: its information, modules, section contributions,
//! section map, string table, and the linker's debug streams, compared.

use std::collections::{BTreeMap, BTreeSet};
use std::hash::Hasher;

use turbonop_codeview::{Symbol, SymbolIter};
use turbonop_pdb::Pdb;

use super::*;
use crate::{Options, Part};

pub(super) fn info(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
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

pub(super) fn modules(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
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

pub(super) fn contributions(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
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

pub(super) fn section_map(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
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

pub(super) fn names_text(s: &Side<'_>) -> Vec<String> {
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
pub(super) struct Places {
    /// (RVA, name), sorted.
    pub(super) at: Vec<(u32, String)>,
}

impl Places {
    pub(super) fn of(pdb: &Pdb<'_>) -> Places {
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
    pub(super) fn name(&self, rva: u32) -> String {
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
pub(super) fn debug_texts(s: &Side<'_>) -> BTreeMap<&'static str, Vec<String>> {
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

pub(super) fn debug_streams(a: &Side<'_>, b: &Side<'_>, o: &Options) -> Part {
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
