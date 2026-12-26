//! A relink's globals and publics: the last PDB's, with what moved, was added, or
//! was removed.

use super::publics::{GsiModule, LONG_NAME, Public, is_override};
use crate::address::Rva;

/// How a relink's publics change from the last PDB's.
pub enum PublicsChange {
    /// What moved and what was added alone (see
    /// [`turbonop_pdb_write::gsi::publics_changed`]): each moved symbol's
    /// name, section and offset (a public's or not), and the publics added.
    Delta {
        moved: Vec<(Vec<u8>, u16, u32)>,
        added: Vec<Public>,
    },
    /// All of them (see [`publics_moved`]).
    Whole(Vec<Public>),
}

/// The symbols in `moved` (by name: each one's RVA) at their sections and
/// offsets (by `headers`, the image's section headers), those `added`
/// (with their flags) as publics: a relink's change to the publics, when
/// none were removed.
pub fn publics_delta(
    headers: &[u8],
    moved: &turbonop_hash::Map<Vec<u8>, Rva>,
    added: &turbonop_hash::Map<Vec<u8>, u32>,
) -> Result<PublicsChange, String> {
    let mut m = Vec::new();
    let mut a = Vec::new();
    // (Names added that are no public's: known by their addresses alone.)
    let mut unlisted = 0usize;
    for (name, &rva) in by_name(moved) {
        let (segment, offset) = place_in(headers, rva)?;
        match added.get(name) {
            Some(_) if is_override(name) => unlisted += 1,
            Some(_) if name.len() > LONG_NAME => {
                return Err("an added public with a very long name".to_owned());
            }
            Some(&flags) => a.push(Public {
                name: name.clone().into(),
                flags,
                segment,
                offset,
            }),
            None => m.push((name.clone(), segment, offset)),
        }
    }
    if a.len() + unlisted != added.len() {
        return Err("an added public without an address".to_owned());
    }
    Ok(PublicsChange::Delta { moved: m, added: a })
}

/// The names and what they map to, sorted: a map's own order is another in
/// each process, and the same link is to write the same PDB.
fn by_name<T: Ord>(names: &turbonop_hash::Map<Vec<u8>, T>) -> Vec<(&Vec<u8>, &T)> {
    let mut sorted: Vec<_> = names.iter().collect();
    sorted.sort_unstable();
    sorted
}

/// The section (1-based) and offset of `rva`, by `headers` (the image's
/// section headers).
fn place_in(headers: &[u8], rva: Rva) -> Result<(u16, u32), String> {
    headers
        .as_chunks::<40>()
        .0
        .iter()
        .enumerate()
        .find_map(|(i, h)| {
            let at = Rva::from_le_bytes(h[12..16].try_into().expect("4"));
            let size = u32::from_le_bytes(h[8..12].try_into().expect("4"));
            (rva >= at && rva < at + size.max(1)).then(|| (crate::n16(i + 1), rva - at))
        })
        .ok_or_else(|| "a moved public outside every section".to_owned())
}

/// The last PDB's (`last`'s) publics, those named in `moved` at their new
/// addresses (RVAs; their sections by `headers`, the image's section
/// headers); and those `added` names (with their flags), at theirs; but
/// those whose names' identities are `removed`.
pub fn publics_moved(
    last: &turbonop_pdb::Pdb<'_>,
    headers: &[u8],
    moved: &turbonop_hash::Map<Vec<u8>, Rva>,
    added: &turbonop_hash::Map<Vec<u8>, u32>,
    removed: &turbonop_hash::Set<crate::identity::NameHash>,
) -> Result<Vec<Public>, String> {
    use turbonop_codeview::symbols::Symbol;
    let publics = last.publics().map_err(|e| e.to_string())?;
    let records = last.symbol_records();
    let sections: Vec<(Rva, u32)> = headers
        .as_chunks::<40>()
        .0
        .iter()
        .map(|h| {
            (
                Rva::from_le_bytes(h[12..16].try_into().expect("4")),
                u32::from_le_bytes(h[8..12].try_into().expect("4")),
            )
        })
        .collect();
    let place_of = |rva: Rva| -> Result<(u16, u32), String> {
        let i = sections
            .iter()
            .position(|&(at, size)| rva >= at && rva < at + size.max(1))
            .ok_or("a moved public outside every section")?;
        Ok((crate::n16(i + 1), rva - sections[i].0))
    };
    let mut out = Vec::with_capacity(publics.address_map().len() + added.len());
    for (name, &flags) in by_name(added) {
        if is_override(name) {
            continue;
        }
        let rva = *moved
            .get(name)
            .ok_or("an added public without an address")?;
        let (segment, offset) = place_of(rva)?;
        if name.len() > LONG_NAME {
            return Err("an added public with a very long name".to_owned());
        }
        out.push(Public {
            name: name.clone().into(),
            flags,
            segment,
            offset,
        });
    }
    for off in publics.address_map() {
        let parsed = turbonop_pdb::gsi::symbol_at(records, off.get()).and_then(|r| r.parse().ok());
        let Some(Symbol::Public {
            flags,
            offset,
            segment,
            name,
        }) = parsed
        else {
            return Err("a public of the last PDB not read".to_owned());
        };
        if !removed.is_empty() && removed.contains(&crate::identity::NameHash::of(&[name])) {
            continue;
        }
        let (segment, offset) = match moved.get(name) {
            Some(&rva) => place_of(rva)?,
            None => (segment, offset),
        };
        out.push(Public {
            name: name.to_vec().into(),
            flags,
            segment,
            offset,
        });
    }
    Ok(out)
}

/// Why a state that contradicts itself, or the last PDB, isn't used.
const NOT_ITS_STATE: &str = "the GSI state isn't the last PDB's";

/// A state's count of bytes, `total`, with `gone` of them gone and `added`
/// more. (A damaged state's can be any.)
fn count(total: u64, gone: u32, added: u64) -> Result<u64, String> {
    let left = total.checked_sub(u64::from(gone));
    left.and_then(|l| l.checked_add(added))
        .ok_or_else(|| NOT_ITS_STATE.to_owned())
}

/// The globals and publics as changes to the last PDB's (`old`, whose GSI
/// state is `st`; see [`turbonop_pdb_write::GsiUpdate`]), and the state
/// after them. `modules` are this link's (see [`GsiModule`]); `globals`
/// their buffers.
pub fn update_gsi(
    mut st: crate::incremental::GsiState,
    publics: Option<PublicsChange>,
    whole: &dyn Fn() -> Result<Vec<Public>, String>,
    globals: &[Vec<u8>],
    modules: &[GsiModule],
    old: &[u8],
    timing: bool,
) -> Result<(turbonop_pdb_write::GsiUpdate, crate::incremental::GsiState), String> {
    use crate::incremental::{ModuleGsi, SharedRecord};
    use turbonop_pdb_write::gsi;
    let mut lap_at = std::time::Instant::now();
    let mut lap = |what: &str| {
        if timing {
            crate::tell(&format!(
                "pdb (patch):   GSI, {what}: {:.1} ms",
                lap_at.elapsed().as_secs_f64() * 1000.0
            ));
        }
        lap_at = std::time::Instant::now();
    };
    // (The writer's streams' numbers.)
    use turbonop_pdb_write::stream;
    let [globals_stream, records_stream, publics_stream] =
        [stream::GLOBALS, stream::RECORDS, stream::PUBLICS].map(crate::n32);
    let msf = turbonop_pdb::Msf::parse(old).map_err(|e| e.to_string())?;
    if msf.stream_size(records_stream) != Some(st.records_len) {
        return Err(NOT_ITS_STATE.to_owned());
    }
    let base = st.records_len;
    let mut tail: Vec<u8> = Vec::new();
    // (Where each record added starts in `tail`.)
    let mut added: Vec<u32> = Vec::new();
    let mut record_edits: Vec<(u32, Vec<u8>)> = Vec::new();
    // What changed alone, if that is all that is needed: those moved
    // rewritten in place, those added after the last records, each put in
    // its place in the stream (else, all of them, below).
    let mut publics = publics;
    let mut changed_stream = None;
    if let Some(PublicsChange::Delta { moved, added }) = &publics {
        let old_records = msf.stream(records_stream).map_err(|e| e.to_string())?;
        let old_stream = msf.stream(publics_stream).map_err(|e| e.to_string())?;
        let moved: Vec<(&[u8], u16, u32)> = moved
            .iter()
            .map(|(n, s, o)| (n.as_slice(), *s, *o))
            .collect();
        let changed = gsi::publics_changed(
            &old_stream,
            &old_records,
            base,
            &moved,
            added,
            u64::from(st.publics_bytes),
        );
        lap(&format!(
            "the publics changed ({} moved, {} added){}",
            changed.as_ref().map_or(0, |c| c.moved.len()),
            added.len(),
            if changed.is_some() {
                ""
            } else {
                ": made afresh"
            }
        ));
        if let Some(c) = changed {
            use crate::incremental::public_id;
            let mut hash = st.publics;
            for (was, now) in &c.moved {
                hash = hash.without(public_id(was)).with(public_id(now));
            }
            for p in added {
                hash = hash.with(public_id(p));
            }
            let r = c.reused;
            st.live = count(st.live, st.publics_bytes, r.bytes)?;
            st.publics_bytes = u32::try_from(r.bytes).unwrap_or(u32::MAX);
            st.publics = hash;
            tail.extend_from_slice(&r.records);
            record_edits = r.edits;
            changed_stream = Some(r.stream);
            publics = None;
        } else {
            publics = Some(PublicsChange::Whole(whole()?));
        }
    }
    // The publics: kept if they are the last link's (`None`: known to be,
    // a patch's); else made again, after the last records.
    let publics = publics
        .map(|p| match p {
            PublicsChange::Whole(p) => p,
            PublicsChange::Delta { .. } => unreachable!("a delta is made above"),
        })
        .map(|p| {
            let h = crate::incremental::publics_hash(&p);
            (p, h)
        })
        .filter(|&(_, h)| h != st.publics);
    lap("the publics hashed");
    // (Their records the last PDB's where they still are, moved ones' in
    // place; only those added after the last records, so the GSI isn't
    // left mostly dead: a public moved shouldn't make it all again.)
    let publics_stream = if changed_stream.is_some() {
        changed_stream
    } else if let Some((publics, hash)) = publics {
        let old_records = msf.stream(records_stream).map_err(|e| e.to_string())?;
        lap(&format!(
            "the records read ({} MB)",
            old_records.len() >> 20
        ));
        let old_publics = msf
            .stream(publics_stream)
            .ok()
            .and_then(|s| gsi::publics_of(&s, &old_records));
        match old_publics {
            Some(old_publics) => {
                lap(&format!("the old publics read ({})", old_publics.len()));
                let r = gsi::publics_reused(publics, base, &old_publics);
                lap(&format!(
                    "the publics' records reused ({} edits)",
                    r.edits.len()
                ));
                st.live = count(st.live, st.publics_bytes, r.bytes)?;
                st.publics_bytes = u32::try_from(r.bytes).unwrap_or(u32::MAX);
                st.publics = hash;
                tail.extend_from_slice(&r.records);
                record_edits = r.edits;
                Some(r.stream)
            }
            None => {
                let (records, stream) = gsi::publics_at(publics, base);
                st.live = count(st.live, st.publics_bytes, records.len() as u64)?;
                st.publics_bytes = crate::n32(records.len());
                st.publics = hash;
                tail.extend_from_slice(&records);
                Some(stream)
            }
        }
    } else {
        None
    };
    // The changed modules' records first (a record kept once that a
    // changed module still has stays where it is), then the old ones
    // dropped.
    let mut olds: Vec<ModuleGsi> = Vec::new();
    for (key, m, place) in modules {
        let Some(buffer) = place else { continue };
        let mut mine = ModuleGsi {
            index: *m,
            ..ModuleGsi::default()
        };
        for rec in buffer.iter().flat_map(|&i| gsi::records(&globals[i])) {
            let at = base + crate::n32(tail.len());
            let len = crate::n32(rec.len());
            if gsi::deduplicated(rec) {
                let h = crate::identity::ContentHash::of(&[rec]);
                if let Some(e) = st.shared.get_mut(&h) {
                    e.count = e.count.checked_add(1).ok_or(NOT_ITS_STATE)?;
                } else {
                    st.shared.insert(
                        h,
                        SharedRecord {
                            offset: at,
                            len,
                            count: 1,
                        },
                    );
                    tail.extend_from_slice(rec);
                    added.push(at - base);
                    st.live = count(st.live, 0, u64::from(len))?;
                }
                mine.shared.push(h);
            } else {
                tail.extend_from_slice(rec);
                added.push(at - base);
                mine.own.push((at, len));
                st.live = count(st.live, 0, u64::from(len))?;
            }
        }
        if let Some(old) = st.modules.insert(key.clone(), mine) {
            olds.push(old);
        }
    }
    lap("the publics, and the changed modules' records");
    let present: turbonop_hash::Set<&[u8]> = modules.iter().map(|m| m.0.as_slice()).collect();
    let gone: Vec<Vec<u8>> = st
        .modules
        .keys()
        .into_iter()
        .filter(|k| !present.contains(k.as_slice()))
        .collect();
    for k in gone {
        olds.extend(st.modules.remove(&k));
    }
    let mut removed: turbonop_hash::Set<u32> = turbonop_hash::Set::default();
    for old in olds {
        for (o, n) in old.own {
            removed.insert(o);
            st.live = count(st.live, n, 0)?;
        }
        for h in old.shared {
            if let Some(e) = st.shared.get_mut(&h) {
                e.count = e.count.checked_sub(1).ok_or(NOT_ITS_STATE)?;
                if e.count == 0 {
                    removed.insert(e.offset);
                    st.live = count(st.live, e.len, 0)?;
                    st.shared.remove(&h);
                }
            }
        }
    }
    lap("the old modules' records dropped");
    // The globals' table: the last one's, the records dropped and added.
    let stream = msf.stream(globals_stream).map_err(|e| e.to_string())?;
    let mut buckets =
        gsi::read_buckets(&stream).ok_or("the last PDB's globals table isn't one this reads")?;
    drop(stream);
    let whole = |data: &[u8]| -> usize {
        data.get(..2)
            .map_or(0, |l| 2 + usize::from(u16::from_le_bytes([l[0], l[1]])))
    };
    let names: Vec<(&[u8], u32)> = added
        .iter()
        .map(|&at| {
            let rec = &tail[at as usize..];
            (gsi::name_of(&rec[..whole(rec).min(rec.len())]), base + at)
        })
        .collect();
    let name_at = |o: u32| -> Option<Vec<u8>> {
        if o >= base {
            let rec = tail.get((o - base) as usize..)?;
            return Some(gsi::name_of(&rec[..whole(rec).min(rec.len())]).to_vec());
        }
        let head = msf.read(records_stream, u64::from(o), 2).ok()?;
        let n = whole(&head);
        let rec = msf.read(records_stream, u64::from(o), n as u64).ok()?;
        Some(gsi::name_of(&rec).to_vec())
    };
    gsi::update_buckets(&mut buckets, &removed, &names, &name_at);
    lap("the globals' table");
    st.records_len = base + crate::n32(tail.len());
    let globals_stream = gsi::hash_stream(&buckets);
    Ok((
        turbonop_pdb_write::GsiUpdate {
            records: tail,
            record_edits,
            globals: globals_stream,
            publics: publics_stream,
        },
        st,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A damaged state's counts, less than what goes or as many as there
    /// can be, are errors.
    #[test]
    fn counts_that_contradict() {
        assert_eq!(count(10, 4, 2), Ok(8));
        assert_eq!(count(3, 4, 2), Err(NOT_ITS_STATE.to_owned()));
        assert_eq!(count(u64::MAX, 0, 1), Err(NOT_ITS_STATE.to_owned()));
    }
}
