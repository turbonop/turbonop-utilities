//! The PDB rewritten for a lowered image (raising 8.6.3), checked.
//!
//! - **Identity:** lowered with nothing moved, the PDB rewritten reads as
//!   the original: every stream the same bytes, its identity too (the
//!   image keeps its GUID and age), but stream 0, the directory before
//!   last, emptied. A file with no dead blocks comes out the same bytes.
//! - **Moved:** lowered with bytes before every code piece
//!   ([`spread`](super::spread)), then:
//!   - `compare-images` (turbonop-verify) finds the original image and the
//!     lowered one, each with its PDB, equivalent (said, not required:
//!     see [`Moved::equivalent`]);
//!   - every public, procedure, and line of the original PDB is in the new
//!     one, at its moved address;
//!   - the new PDB's FIXUP stream raises the lowered image again, and
//!     that lowers to the same bytes;
//!   - the symbolizer (turbonop-symbolize) gives each line's address and
//!     each function's start in the lowered image the function and line
//!     it gave the original address;
//!   - x86's FPO and frame data records are at their moved addresses.

use turbonop_codeview::symbols::Symbol;
use turbonop_pdb::Pdb;
use turbonop_pdb::dbi::dbg_stream;
use turbonop_raise::pe::{self, Debug, Lowered, WithPdb};

/// What the identity check found.
pub struct Identity {
    /// The streams whose bytes differ (but stream 0, the directory before
    /// last: it is emptied).
    pub differing: Vec<u32>,
    /// The streams.
    pub streams: usize,
    /// None if the new file is the old one's bytes but for the PDB's
    /// identity; else what differs beyond it.
    pub file: Option<String>,
    /// The old file's size and the new one's.
    pub sizes: (usize, usize),
}

/// The identity's bytes in stream `stream` (`header_block`: the
/// `/src/headerblock` stream's number).
fn identity_bytes(stream: u32, header_block: Option<u32>) -> Option<std::ops::Range<usize>> {
    match stream {
        1 => Some(8..28),                             // the info stream's age and GUID
        3 => Some(8..12),                             // the DBI's age
        s if Some(s) == header_block => Some(16..20), // its age
        _ => None,
    }
}

/// What differs between the PDB files `old` and `new` beyond the
/// identity's bytes, if anything.
fn file_beyond_identity(old: &[u8], new: &[u8], header_block: Option<u32>) -> Option<String> {
    if old.len() != new.len() {
        return Some(format!("{} bytes against {}", new.len(), old.len()));
    }
    let pdb = Pdb::parse(new).ok()?;
    let msf = pdb.msf();
    let bs = msf.block_size() as usize;
    // Each block's stream and index in it.
    let mut owner = vec![None; new.len() / bs];
    for s in 0..u32::try_from(msf.stream_count()).unwrap() {
        for (k, b) in msf.stream_blocks(s).unwrap_or_default().iter().enumerate() {
            owner[b.get() as usize] = Some((s, k));
        }
    }
    let at = (0..new.len()).find(|&i| {
        old[i] != new[i]
            && !owner[i / bs].is_some_and(|(s, k)| {
                identity_bytes(s, header_block).is_some_and(|r| r.contains(&(k * bs + i % bs)))
            })
    })?;
    Some(match owner[at / bs] {
        Some((s, k)) => format!("byte {at:#x}, stream {s}'s byte {:#x}", k * bs + at % bs),
        None => format!("byte {at:#x}, in block {} (no stream's)", at / bs),
    })
}

/// The streams of the PDB `data`, by number.
fn streams(data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let pdb = Pdb::parse(data).map_err(|e| e.to_string())?;
    let msf = pdb.msf();
    (0..u32::try_from(msf.stream_count()).unwrap())
        .map(|i| {
            msf.stream_or_empty(i)
                .map(std::borrow::Cow::into_owned)
                .map_err(|e| e.to_string())
        })
        .collect()
}

/// Raises `data` with `debug` (its PDB's, `pdb`), lowers it as raised,
/// and rewrites the PDB for that: the module and the lowered image.
pub fn lowered<'d>(
    data: &'d [u8],
    debug: &Debug<'d>,
) -> Result<(turbonop_raise::Module<'d>, Lowered), String> {
    let module = pe::raise(data, debug).map_err(|e| format!("raise: {e}"))?;
    let lowered = pe::lower(&module).map_err(|e| format!("lower: {e}"))?;
    Ok((module, lowered))
}

/// The identity check: `data` (with its PDB, `pdb`, read as `debug`)
/// raised, lowered as raised, and its PDB rewritten.
pub fn identity(data: &[u8], pdb: &[u8], debug: &Debug<'_>) -> Result<Identity, String> {
    let (_, original) = lowered(data, debug)?;
    let fixups = debug.fixups.as_deref().ok_or("no FIXUP stream")?;
    let with = pe::with_pdb(&original, &original, pdb, fixups).map_err(|e| e.to_string())?;
    if with.fixups.added != 0 || with.fixups.dropped != 0 {
        return Err(format!("FIXUP records added or dropped: {:?}", with.fixups));
    }
    // The image: only its CodeView entry's GUID and age, and its checksum.
    let (old, new) = (streams(pdb)?, streams(&with.pdb)?);
    if old.len() != new.len() {
        return Err(format!("{} streams, not {}", new.len(), old.len()));
    }
    if !new[0].is_empty() {
        return Err("stream 0 isn't emptied".into());
    }
    let differing: Vec<u32> = (1..old.len())
        .filter(|&i| old[i] != new[i])
        .map(|i| u32::try_from(i).unwrap())
        .collect();
    // What may differ: the identity.
    let p = Pdb::parse(pdb).map_err(|e| e.to_string())?;
    let header_block = p.info().named_stream("/src/headerblock");
    for &i in &differing {
        let (a, b) = (&old[i as usize], &new[i as usize]);
        let allowed = identity_bytes(i, header_block);
        let outside = a.len() != b.len()
            || a.iter()
                .zip(b)
                .enumerate()
                .any(|(k, (x, y))| x != y && !allowed.as_ref().is_some_and(|r| r.contains(&k)));
        if outside {
            let k = a
                .iter()
                .zip(b)
                .position(|(x, y)| x != y)
                .unwrap_or(a.len().min(b.len()));
            return Err(format!(
                "stream {i} differs beyond the PDB's identity: {} bytes against {}, first at {k:#x}",
                b.len(),
                a.len()
            ));
        }
    }
    let new_pdb = Pdb::parse(&with.pdb).map_err(|e| e.to_string())?;
    let info = new_pdb.info();
    // (Nothing moved: the image, and so the PDB, keeps its identity.)
    if info.guid() != with.guid || info.guid() != p.info().guid() || info.age() != p.info().age() {
        return Err("the info stream doesn't hold the image's GUID and age".into());
    }
    Ok(Identity {
        file: file_beyond_identity(pdb, &with.pdb, header_block),
        differing,
        streams: old.len(),
        sizes: (pdb.len(), with.pdb.len()),
    })
}

/// What the move check checked.
pub struct Moved {
    /// The lowered image and its PDB.
    pub with: WithPdb,
    /// Whether `compare-images` found the two equivalent: if not, its
    /// report.
    pub equivalent: Result<(), String>,
    /// The publics found at their moved addresses.
    pub publics: usize,
    /// The procedures.
    pub procedures: usize,
    /// The line entries.
    pub lines: usize,
    /// The addresses the symbolizer gave the same function and line.
    pub symbolized: usize,
    /// The records of the FIXUP stream the image raised again from.
    pub fixups: usize,
    /// x86's FPO and frame data records found at their moved addresses.
    pub frames: usize,
}

/// The move check: `data` (with its PDB, `pdb`, read as `debug`)
/// lowered with `padding` bytes before every code piece, its PDB
/// rewritten, and both checked.
pub fn moved(data: &[u8], pdb: &[u8], debug: &Debug<'_>, padding: u32) -> Result<Moved, String> {
    let (module, original) = lowered(data, debug)?;
    let spread = super::spread::spread(&module, padding);
    let lowered = pe::lower(&spread).map_err(|e| format!("lower: {e}"))?;
    let fixups = debug.fixups.as_deref().ok_or("no FIXUP stream")?;
    let with = pe::with_pdb(&original, &lowered, pdb, fixups).map_err(|e| e.to_string())?;
    if with.fixups.added != 0 || with.fixups.dropped != 0 {
        return Err(format!("FIXUP records added or dropped: {:?}", with.fixups));
    }

    // Equivalent, by turbonop-verify.
    let report = turbonop_verify::coff::image::compare(
        turbonop_verify::coff::image::Program { image: data, pdb },
        turbonop_verify::coff::image::Program {
            image: &with.image,
            pdb: &with.pdb,
        },
    )?;
    let equivalent = if report.passed() {
        Ok(())
    } else {
        Err(report.text())
    };

    // Every public, procedure, and line at its moved address.
    let (old_pdb, new_pdb) = (
        Pdb::parse(pdb).map_err(|e| e.to_string())?,
        Pdb::parse(&with.pdb).map_err(|e| format!("the new PDB: {e}"))?,
    );
    let (old_sections, new_sections) = (
        old_pdb.sections().map_err(|e| e.to_string())?,
        new_pdb.sections().map_err(|e| e.to_string())?,
    );
    let rva = |sections: &[(u32, u32, [u8; 8])], segment: u16, offset: u32| -> u32 {
        match usize::from(segment)
            .checked_sub(1)
            .and_then(|k| sections.get(k))
        {
            Some(s) => s.0 + offset,
            None => offset,
        }
    };
    let moved = |segment: u16, offset: u32| -> u32 {
        if segment == 0 || usize::from(segment) > old_sections.len() {
            offset
        } else {
            with.map.point(rva(&old_sections, segment, offset))
        }
    };
    let publics = |p: &Pdb<'_>, sections: &[(u32, u32, [u8; 8])], old: bool| {
        let mut out: Vec<(Vec<u8>, u32)> = Vec::new();
        let records = p.symbol_records();
        for at in p.publics().unwrap().address_map() {
            if let Some(Ok(Symbol::Public {
                segment,
                offset,
                name,
                ..
            })) = turbonop_pdb::gsi::symbol_at(records, at.get()).map(|r| r.parse())
            {
                let a = if old {
                    moved(segment, offset)
                } else {
                    rva(sections, segment, offset)
                };
                out.push((name.to_vec(), a));
            }
        }
        out.sort();
        out
    };
    let (a, b) = (
        publics(&old_pdb, &old_sections, true),
        publics(&new_pdb, &new_sections, false),
    );
    if a != b {
        let k = a.iter().zip(&b).position(|(x, y)| x != y).unwrap_or(0);
        return Err(format!(
            "the publics differ: {:?} moved, {:?} in the new PDB",
            a.get(k)
                .map(|p| (String::from_utf8_lossy(&p.0).into_owned(), p.1)),
            b.get(k)
                .map(|p| (String::from_utf8_lossy(&p.0).into_owned(), p.1)),
        ));
    }
    let n_publics = a.len();

    let (old_dbi, new_dbi) = (
        old_pdb.dbi().map_err(|e| e.to_string())?,
        new_pdb.dbi().map_err(|e| e.to_string())?,
    );
    let (mut n_procedures, mut n_lines, mut frames) = (0, 0, 0);
    let mut line_addresses: Vec<u32> = Vec::new();
    for (m, n) in old_dbi.modules().iter().zip(new_dbi.modules()) {
        let (Ok(Some(ms)), Ok(Some(ns))) = (old_pdb.module_stream(m), new_pdb.module_stream(n))
        else {
            continue;
        };
        let procedures = |s: &turbonop_pdb::ModuleStream<'_>, old: bool| {
            s.symbols()
                .filter_map(|r| match r.parse().ok()? {
                    Symbol::Procedure {
                        segment,
                        offset,
                        len,
                        name,
                        ..
                    } => Some((
                        name.to_vec(),
                        if old {
                            moved(segment, offset)
                        } else {
                            rva(&new_sections, segment, offset)
                        },
                        len,
                    )),
                    _ => None,
                })
                .collect::<Vec<_>>()
        };
        let (a, b) = (procedures(&ms, true), procedures(&ns, false));
        if a != b {
            return Err(format!("module {}: the procedures differ", m.index));
        }
        n_procedures += a.len();
        let lines = |s: &turbonop_pdb::ModuleStream<'_>, old: bool| {
            let mut out = Vec::new();
            for block in s.line_blocks() {
                for l in block.lines {
                    let at = if old {
                        moved(block.segment, block.offset + l.offset.get())
                    } else {
                        rva(&new_sections, block.segment, block.offset + l.offset.get())
                    };
                    out.push((at, block.file, l.line()));
                }
            }
            out.sort_unstable();
            out
        };
        let (a, b) = (lines(&ms, true), lines(&ns, false));
        if a != b {
            return Err(format!("module {}: the lines differ", m.index));
        }
        for block in ms.line_blocks() {
            for l in block.lines {
                line_addresses.push(rva(
                    &old_sections,
                    block.segment,
                    block.offset + l.offset.get(),
                ));
            }
        }
        n_lines += a.len();
    }

    // x86's FPO and frame data: every record at its start's moved
    // address, the same otherwise (the functions moved whole).
    for (slot, stride) in [(dbg_stream::FPO, 16), (dbg_stream::NEW_FPO, 32)] {
        let records = |p: &Pdb<'_>, dbi: &turbonop_pdb::dbi::DbiStream<'_>, old: bool| {
            let Some(s) = dbi.debug_stream(slot) else {
                return Ok(Vec::new());
            };
            let data = p.msf().stream(s).map_err(|e| e.to_string())?;
            let mut out: Vec<Vec<u8>> = data
                .chunks_exact(stride)
                .map(|r| {
                    let mut r = r.to_vec();
                    if old {
                        let start = u32::from_le_bytes(r[..4].try_into().unwrap());
                        r[..4].copy_from_slice(&with.map.point(start).to_le_bytes());
                    }
                    r
                })
                .collect();
            out.sort();
            Ok::<_, String>(out)
        };
        let (a, b) = (
            records(&old_pdb, &old_dbi, true)?,
            records(&new_pdb, &new_dbi, false)?,
        );
        if a != b {
            return Err(format!("the frame records (debug stream {slot}) differ"));
        }
        frames += a.len();
    }

    // Raised again from the new FIXUP stream, and lowered to the same.
    let again_debug = Debug::read(&new_pdb).map_err(|e| e.to_string())?;
    let again = pe::raise(&with.image, &again_debug).map_err(|e| format!("raised again: {e}"))?;
    let again_lowered = pe::lower(&again).map_err(|e| format!("lowered again: {e}"))?;
    if again_lowered.image != with.image {
        let first = again_lowered
            .image
            .iter()
            .zip(&with.image)
            .position(|(x, y)| x != y);
        return Err(format!(
            "raised again, the lowered image lowers differently: {} bytes against {}, first at {first:x?}",
            again_lowered.image.len(),
            with.image.len()
        ));
    }
    let n_fixups = again_debug.fixups.as_ref().map_or(0, Vec::len);

    // The symbolizer: the same function and line at each moved address.
    let (old_table, new_table) = (
        turbonop_symbolize::FunctionTable::from_pdb(pdb).map_err(|e| e.to_string())?,
        turbonop_symbolize::FunctionTable::from_pdb(&with.pdb).map_err(|e| e.to_string())?,
    );
    // (Each function's start, and each line's address: a public runs to
    // the next function, and its end may be past padding that moved.)
    let mut addresses: Vec<u32> = line_addresses;
    for (start, _, _) in old_table.iter() {
        if let Ok(start) = u32::try_from(start) {
            addresses.push(start);
        }
    }
    addresses.sort_unstable();
    addresses.dedup();
    let mut symbolized = 0;
    for at in addresses {
        let to = u64::from(with.map.point(at));
        let at = u64::from(at);
        let f = |t: &turbonop_symbolize::FunctionTable, a: u64| {
            (
                t.function(a).map(|(o, n)| (a - o, n.to_owned())),
                t.line(a).map(|(f, l)| (f.to_owned(), l)),
            )
        };
        let (x, y) = (f(&old_table, at), f(&new_table, to));
        if x != y {
            return Err(format!(
                "the symbolizer: {at:#x} is {x:?}, but its moved address {to:#x} is {y:?}"
            ));
        }
        symbolized += 1;
    }

    Ok(Moved {
        with,
        equivalent,
        publics: n_publics,
        procedures: n_procedures,
        lines: n_lines,
        symbolized,
        fixups: n_fixups,
        frames,
    })
}
