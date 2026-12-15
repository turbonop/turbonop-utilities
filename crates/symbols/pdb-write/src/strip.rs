//! A PDB without its private symbols ([`strip`]): what link.exe's
//! `/PDBSTRIPPED` writes beside the PDB, to be given to others.

use crate::dbi::ModuleId;
use crate::dbi::{self, Contrib, ModuleInfo};
use crate::gsi::Public;
use crate::merge::MergedIndex;
use crate::module::ModuleStream;
use crate::{Input, StringTable, Written};
use turbonop_codeview::symbols::Symbol;
use turbonop_codeview::symbols::kind::{S_END, S_LPROC32};
use turbonop_coff::raw::SectionHeader;
use turbonop_core::U32Le;
use turbonop_pdb::Pdb;
use turbonop_pdb::dbi::{FRAME_DATA_PROGRAM, FRAME_DATA_RECORD_SIZE};

/// `S_END`, whole: its length (its kind's), and its kind.
const END: [u8; 4] = {
    let kind = S_END.to_le_bytes();
    [2, 0, kind[0], kind[1]]
};

/// Where an `S_LPROC32`'s type is in its record.
const PROC_TYPE: std::ops::Range<usize> = 28..32;

/// A frame's size (`FRAMEDATA`), and where its program is in it (an offset
/// in `/names`).
const FRAME_BYTES: usize = FRAME_DATA_RECORD_SIZE;
const FRAME_PROGRAM: std::ops::Range<usize> = FRAME_DATA_PROGRAM..FRAME_DATA_PROGRAM + 4;

/// The stripped PDB of `pdb`, as link.exe 14.52's `/PDBSTRIPPED` makes it,
/// with `pdb`'s GUID, signature and age, so that either is found for the
/// image:
///
/// - the public symbols;
/// - the modules, with their names, but without source files or lines, and
///   of their symbols only the local functions (`S_LPROC32`: their names
///   and places, for stack traces) without types, with their references
///   among the global symbols. (The other functions are among the publics.)
/// - the section contributions, without checksums;
/// - the section headers, and what unwinding needs: the frames (`FPO`,
///   `FRAMEDATA` and the names they use) and the copies of the function
///   table and unwind information.
///
/// No types, and nothing else: no source link, no injected sources, no map.
///
/// It is in blocks of the first of `block_sizes` it fits in.
///
/// # Errors
///
/// If `pdb` can't be read, or its symbols are too large for a PDB.
pub fn strip(pdb: &Pdb<'_>, block_sizes: &[u32]) -> Result<Written, String> {
    use dbi::debug_stream::{FPO, NEW_FPO, PDATA, SECTION_HEADERS, XDATA};
    let text = |e: turbonop_core::Error| e.to_string();
    let dbi = pdb.dbi().map_err(text)?;
    let debug_stream = |slot: usize| -> Result<Vec<u8>, String> {
        match dbi.debug_stream(slot) {
            Some(s) => Ok(pdb.msf().stream(s).map_err(text)?.to_vec()),
            None => Ok(Vec::new()),
        }
    };
    let without_checksums = |c: &turbonop_pdb::dbi::SectionContrib| Contrib {
        data_crc: 0,
        reloc_crc: 0,
        ..Contrib::from(c)
    };
    let stripped: Vec<Result<(ModuleInfo, ModuleStream), String>> =
        turbonop_par::map(dbi.modules(), 8, |m| {
            let mut stream = ModuleStream::default();
            if let Some(full) = pdb.module_stream(m).map_err(text)? {
                let functions = local_functions(full.symbol_bytes());
                if !functions.is_empty() {
                    let module = ModuleId::new(m.index);
                    stream.add_symbols(
                        &functions,
                        &|_, _| MergedIndex::NONE,
                        &|_| MergedIndex::NONE,
                        module,
                    );
                }
            }
            let info = ModuleInfo {
                name: m.name.to_vec(),
                obj: m.object_name.to_vec(),
                first: without_checksums(&m.header.section_contrib),
                ..ModuleInfo::default()
            };
            Ok((info, stream))
        });
    let mut modules = Vec::with_capacity(stripped.len());
    let mut globals = Vec::new();
    for module in stripped {
        let (mut info, mut stream) = module?;
        if stream.is_empty() {
            modules.push((info, None));
            continue;
        }
        globals.push(std::mem::take(&mut stream.globals));
        info.sym_bytes = stream.sym_bytes();
        modules.push((info, Some(stream.finish().into())));
    }
    let section_headers = debug_stream(SECTION_HEADERS)?;
    let u32_at =
        |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().expect("four bytes"));
    let sections = section_headers
        .as_chunks::<{ size_of::<SectionHeader>() }>()
        .0
        .iter()
        .filter_map(|h| turbonop_core::from_bytes::<SectionHeader>(h))
        .map(|h| (h.characteristics.get(), h.virtual_size.get()))
        .collect();
    let mut names = StringTable::default();
    let mut new_fpo = debug_stream(NEW_FPO)?;
    if !new_fpo.is_empty() {
        let full = pdb.names().map_err(text)?;
        for frame in new_fpo.as_chunks_mut::<FRAME_BYTES>().0 {
            let program = full
                .get(u32_at(frame, FRAME_PROGRAM.start))
                .ok_or("a frame's program isn't among the names")?;
            frame[FRAME_PROGRAM].copy_from_slice(&names.insert(program).to_le_bytes());
        }
    }
    let mut debug_streams = Vec::new();
    for slot in [FPO, XDATA, PDATA] {
        let bytes = debug_stream(slot)?;
        if !bytes.is_empty() {
            debug_streams.push((slot, bytes));
        }
    }
    let info = pdb.info();
    let input = Input {
        machine: dbi.machine(),
        age: info.age(),
        signature: info.header.signature.get(),
        stripped: true,
        merged: crate::merge::Merged::default(),
        modules,
        contribs: dbi
            .section_contribs()
            .map_err(text)?
            .iter()
            .map(without_checksums)
            .collect(),
        sections,
        section_headers,
        publics: publics(pdb)?,
        gsi_built: None,
        globals,
        names,
        ec_names: StringTable::default(),
        new_fpo,
        debug_streams,
        named_streams: Vec::new(),
        gsi_update: None,
        file_info: None,
        ahead: None,
    };
    let mut written = crate::write_in(input, block_sizes).map_err(|e| e.0)?;
    written.set_guid(info.guid());
    Ok(written)
}

/// The local functions among a module's `symbols`: each one's `S_LPROC32`,
/// its type none, and an `S_END`. (Not a deferred procedure call's
/// (`S_LPROC32_DPC`), which link.exe leaves out.)
fn local_functions(symbols: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    for record in crate::gsi::records(symbols) {
        if record.len() >= PROC_TYPE.end && record[2..4] == S_LPROC32.to_le_bytes() {
            let start = out.len();
            out.extend_from_slice(record);
            out[start..][PROC_TYPE].fill(0);
            out.extend_from_slice(&END);
        }
    }
    out
}

/// `pdb`'s public symbols.
fn publics(pdb: &Pdb<'_>) -> Result<Vec<Public<'static>>, String> {
    let records = pdb.symbol_records();
    let publics = pdb.publics().map_err(|e| e.to_string())?;
    let public = |at: &U32Le| match turbonop_pdb::gsi::symbol_at(records, at.get())
        .and_then(|r| r.parse().ok())
    {
        Some(Symbol::Public {
            flags,
            offset,
            segment,
            name,
        }) => Ok(Public {
            name: name.to_vec().into(),
            flags,
            segment,
            offset,
        }),
        _ => Err("a public symbol isn't one this reads".to_owned()),
    };
    turbonop_par::map(publics.address_map(), 4096, public)
        .into_iter()
        .collect()
}
