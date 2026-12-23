//! A PDB's symbols, module by module, with their lines and checksums, and
//! the globals and the publics, as text to compare.

use std::collections::{BTreeMap, BTreeSet};

use turbonop_codeview::symbols::kind;
use turbonop_codeview::types::TypeIndex;
use turbonop_codeview::{Symbol, SymbolIter, SymbolRecord};

use super::*;
use crate::{Options, Part};

/// A symbol record as canonical text: its kind and fields, its indices as
/// canonical hashes, without its offsets in the stream.
pub(super) fn symbol_text(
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
pub(super) fn other_symbol(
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

/// Where a procedure lies.
#[derive(Clone, Copy)]
pub(super) struct Extent {
    pub(super) segment: u16,
    pub(super) offset: u32,
    pub(super) len: u32,
}

impl Extent {
    /// How far into the procedure an address is, its end included (a label
    /// after its last instruction).
    pub(super) fn offset_of(self, segment: u16, offset: u32) -> Option<u32> {
        let at = offset.checked_sub(self.offset)?;
        (segment == self.segment && at <= self.len).then_some(at)
    }
}

/// A label's place: in the procedure it's listed in, `own`, or else the
/// last of those before it that holds it.
pub(super) fn label_place(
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
pub(super) struct ModuleText {
    pub(super) symbols: Vec<String>,
    pub(super) lines: Vec<String>,
    pub(super) checksums: Vec<String>,
    pub(super) inlinees: Vec<String>,
}

pub(super) fn module_text(s: &Side<'_>, index: usize) -> ModuleText {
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

pub(super) fn module_parts(a: &Side<'_>, b: &Side<'_>, o: &Options) -> (Part, Part) {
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
pub(super) fn typedefs_by_name(
    p: &mut Part,
    what: &str,
    a: &BTreeSet<String>,
    b: &BTreeSet<String>,
) {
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
pub(super) fn globals_text(s: &Side<'_>) -> Vec<String> {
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

pub(super) fn publics_text(s: &Side<'_>) -> Vec<String> {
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
