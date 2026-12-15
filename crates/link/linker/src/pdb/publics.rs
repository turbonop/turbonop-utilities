//! The publics, and where the globals and publics are, for the next link.

use crate::address::Rva;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::{FileId, GlobalId, List};
use crate::layout::{ChunkKind, Layout};
use crate::object::SymbolKind;
use crate::resolve::{Def, FileKind, Resolved};
use crate::write::Image;
use std::sync::atomic::{AtomicBool, Ordering};
use turbonop_pdb_write::dbi::ModuleId;

/// A public, its name borrowed from the (lasting) inputs where it can be.
pub type Public = turbonop_pdb_write::gsi::Public<'static>;

/// Whether `name` is a function override's (`memcpy_$fo$`) or its
/// default's (`memcpy_$fo_default$`): link.exe lists neither in the PDB.
pub fn is_override(name: &[u8]) -> bool {
    name.ends_with(b"_$fo$") || name.ends_with(b"_$fo_default$")
}

/// The flags (`CV_PUBSYMFLAGS`) of a public whose symbol has type `ty`:
/// whether it's a function's. (There's a flag for code too, which link.exe
/// never sets.)
pub fn public_flags(ty: u16) -> u32 {
    function_flag(is_function_type(ty))
}

/// Whether a symbol's type is a function's.
fn is_function_type(ty: u16) -> bool {
    turbonop_coff::symbol_type::is_function(ty)
}

fn function_flag(function: bool) -> u32 {
    if function { 2 } else { 0 }
}

/// A public's name longer than this is warned about, as link.exe does.
pub const LONG_NAME: usize = 0xF000;

/// How much of such a name is shown.
const LONG_NAME_SHOWN: usize = 64;

/// The publics: every external definition in the image, the thunks, and the import address table's entries.
/// `None` if a name is too long for a PDB (which `warnings` then say).
pub fn image_publics(
    r: &Resolved,
    l: &Layout,
    image: &Image<'_>,
    warnings: &mut Vec<Diagnostic>,
) -> Option<Vec<Public>> {
    // 7. Publics: every external definition in the image, the thunks,
    // and the import address table's entries.
    // (Which globals an object's symbol says are functions, by its type: a
    // label in an assembler's code isn't one, and link.exe gives it no
    // flag, not that for code.)
    let functions: List<GlobalId, AtomicBool> =
        r.globals.iter().map(|_| AtomicBool::new(false)).collect();
    // (Each file's, on every core, in the files' order.)
    // (And those with a very long name, seldom any: said after.)
    let long_names: std::sync::Mutex<Vec<(Option<FileId>, Vec<u8>)>> = std::sync::Mutex::default();
    let note_length = |f: Option<FileId>, name: &[u8]| {
        if name.len() > LONG_NAME {
            long_names
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push((f, name.to_vec()));
        }
    };
    let files: Vec<FileId> = r.files.places().collect();
    let per_file: Vec<Vec<Public>> = turbonop_par::map_balanced(&files, 16, |&f| {
        let file = &r.files[f];
        let mut publics = Vec::new();
        match &file.kind {
            FileKind::Object {
                object,
                globals: gl,
                ..
            } => {
                for (i, s) in object.symbols.enumerate() {
                    let Some(g) = gl[i] else { continue };
                    let function = is_function_type(s.ty);
                    let SymbolKind::Defined { section, value } = s.kind else {
                        if function
                            && matches!(s.kind, SymbolKind::Common(_) | SymbolKind::Absolute(_))
                        {
                            functions[g].store(true, Ordering::Relaxed);
                        }
                        continue;
                    };
                    let mine = matches!(r.globals[g].def, Def::Section { file, section: sec, value: v } if file == f && sec == section && v == value);
                    if !mine {
                        continue;
                    }
                    if function {
                        functions[g].store(true, Ordering::Relaxed);
                    }
                    if is_override(s.name(object)) {
                        continue;
                    }
                    let Some(rva) = image.rva_of(g) else { continue };
                    let (segment, offset) = image.section_offset(rva);
                    note_length(Some(f), s.name(object));
                    publics.push(Public {
                        name: s.name(object).into(),
                        flags: function_flag(function),
                        segment,
                        offset,
                    });
                }
            }
            FileKind::Import { address, thunk, .. } => {
                for (g, flags) in [(Some(*address), 0), (*thunk, 2)] {
                    let Some(g) = g else { continue };
                    if let Some(rva) = image.rva_of(g) {
                        let (segment, offset) = image.section_offset(rva);
                        note_length(Some(f), r.globals[g].name);
                        publics.push(Public {
                            name: r.globals[g].name.into(),
                            flags,
                            segment,
                            offset,
                        });
                    }
                }
            }
        }
        publics
    });
    // (Moved, not cloned as `concat` would.)
    let mut publics: Vec<Public> = Vec::with_capacity(per_file.iter().map(Vec::len).sum());
    for list in per_file {
        publics.extend(list);
    }
    // Commons; names that are aliases (`/ALTERNATENAME`, weak externals),
    // at their targets'; absolute symbols, in the section after the last
    // (as link.exe lists them), an object's or the linker's own (the
    // `/GUARD` tables' counts, and the addresses of those there aren't).
    let absolute = u16::try_from(l.sections.len() + 1).unwrap_or(u16::MAX);
    // link.exe's own absolute zero.
    let absolute_zero = r.config.symbol(b"__AbsoluteZero");
    if !r.names.contains_key(&absolute_zero[..])
        && r.names
            .get(&r.config.symbol(b"_load_config_used")[..])
            .is_some_and(|g| image.rva_of(g).is_some())
    {
        publics.push(Public {
            name: absolute_zero.into(),
            flags: 0,
            segment: absolute,
            offset: 0,
        });
    }
    // (An alias is a function if what it names is.)
    let is_function = |g: GlobalId| {
        let g = r.definition(g);
        functions[g].load(Ordering::Relaxed) || matches!(r.globals[g].def, Def::ImportThunk(_))
    };
    // (Each stretch of the globals' on every core, in order.)
    const STRETCH: usize = 1 << 16;
    let stretches: Vec<Vec<Public>> =
        turbonop_par::map_range(r.globals.len().div_ceil(STRETCH), 1, |k| {
            let mut publics = Vec::new();
            let end = ((k + 1) * STRETCH).min(r.globals.len());
            for (g, global) in r.globals.enumerate().take(end).skip(k * STRETCH) {
                let listed = match global.def {
                    Def::Common { .. } | Def::Alias(_) | Def::LocalImport(_) | Def::Absolute(_) => {
                        !is_override(global.name)
                    }
                    Def::Synthetic(s) => {
                        s != crate::resolve::Synthetic::ImageBase && global.referenced_by.is_some()
                    }
                    _ => false,
                };
                if !listed {
                    continue;
                }
                let (segment, offset) = match (image.global_place(g).0, &global.def) {
                    (crate::layout::Target::Rva(rva), _) => image.section_offset(rva),
                    // (Not an alias of one.)
                    (crate::layout::Target::Absolute(v), Def::Absolute(_) | Def::Synthetic(_)) => {
                        (absolute, u32::try_from(v).unwrap_or(u32::MAX))
                    }
                    _ => continue,
                };
                // (By an object that names it, if one does.)
                note_length(global.referenced_by.of_file(), global.name);
                publics.push(Public {
                    name: global.name.into(),
                    flags: function_flag(is_function(g)),
                    segment,
                    offset,
                });
            }
            publics
        });
    for s in stretches {
        publics.extend(s);
    }
    // The import descriptors' symbols, as an import library's descriptor
    // objects define them: each DLL's directory entry, the null entry, and
    // each DLL's address table's last (null) entry.
    if let Some(dir) = l
        .chunks
        .iter()
        .find(|c| c.kind == ChunkKind::ImportDirectory)
    {
        let mut push = |name: Vec<u8>, rva: Rva| {
            let (segment, offset) = image.section_offset(rva);
            note_length(None, &name);
            publics.push(Public {
                name: name.into(),
                flags: 0,
                segment,
                offset,
            });
        };
        for (slot, &d) in l.directory_order.iter().enumerate() {
            let dll = &l.dlls[d];
            let stem = match dll.name.iter().rposition(|&b| b == b'.') {
                Some(p) => &dll.name[..p],
                None => dll.name,
            };
            push(
                [b"__IMPORT_DESCRIPTOR_".as_slice(), stem].concat(),
                dir.rva + 20 * crate::n32(slot),
            );
            if let Some(iat) = l
                .chunks
                .iter()
                .find(|c| c.kind == ChunkKind::ImportAddresses(d))
            {
                push(
                    [b"\x7f".as_slice(), stem, b"_NULL_THUNK_DATA"].concat(),
                    iat.rva + l.pointer * crate::n32(dll.imports.len()),
                );
            }
        }
        if let Some(null) = l
            .chunks
            .iter()
            .find(|c| c.kind == ChunkKind::NullImportDescriptor)
        {
            push(b"__NULL_IMPORT_DESCRIPTOR".to_vec(), null.rva);
        }
    }
    let mut long_names = long_names
        .into_inner()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // (Those no file has, last.)
    long_names.sort_by(|a, b| (a.0.is_none(), a).cmp(&(b.0.is_none(), b)));
    for (f, name) in long_names {
        let shown = format!("{}...", String::from_utf8_lossy(&name[..LONG_NAME_SHOWN]));
        let length = name.len();
        let about = |e: Diagnostic| match f.and_then(|f| r.files.get(f)) {
            Some(file) => e.about(&file.name),
            None => e,
        };
        warnings.push(about(Diagnostic::warning(
            Code::LONG_NAME,
            format!("'{shown}' is a name of {length} bytes: some debuggers can't read it"),
        )));
        if length > turbonop_pdb_write::gsi::LONGEST_NAME {
            warnings.push(about(Diagnostic::error(
                Code::NAME_TOO_LONG,
                format!("'{shown}' is a name of {length} bytes: too long for a PDB"),
            )));
            return None;
        }
    }
    Some(publics)
}

/// A module's globals for the GSI: its key, its number, and where its
/// globals are: `None`, where they are in the last PDB; else the buffer of
/// the link's globals that holds them, if any.
pub type GsiModule = (Vec<u8>, ModuleId, Option<Option<usize>>);

/// The GSI state of globals and publics made afresh: where each module's
/// globals landed (`offsets`, each record's, in `buffers`' order), after
/// the publics' records (`publics_bytes` of them; their hash `publics`).
pub fn gsi_state_of(
    offsets: &[u32],
    publics_bytes: u32,
    buffers: &[Vec<u8>],
    modules: &[GsiModule],
    publics: crate::identity::ContentHash,
) -> crate::incremental::GsiState {
    use crate::incremental::{GsiState, ModuleGsi, SharedRecord};
    use turbonop_pdb_write::gsi;
    // (Each buffer's first record's place among the offsets.)
    let mut first = Vec::with_capacity(buffers.len());
    let mut n = 0usize;
    for b in buffers {
        first.push(n);
        n += gsi::records(b).count();
    }
    let mut st = GsiState {
        records_len: publics_bytes,
        live: u64::from(publics_bytes),
        publics,
        publics_bytes,
        ..GsiState::default()
    };
    let mut end = publics_bytes;
    for (key, m, place) in modules {
        let mut mine = ModuleGsi {
            index: *m,
            ..ModuleGsi::default()
        };
        if let Some(Some(b)) = place {
            for (k, rec) in gsi::records(&buffers[*b]).enumerate() {
                let at = offsets[first[*b] + k];
                let len = crate::n32(rec.len());
                end = end.max(at + len);
                if gsi::deduplicated(rec) {
                    let h = crate::identity::ContentHash::of(&[rec]);
                    st.shared.add_one(
                        h,
                        SharedRecord {
                            offset: at,
                            len,
                            count: 0,
                        },
                    );
                    mine.shared.push(h);
                } else {
                    mine.own.push((at, len));
                }
            }
        }
        st.modules.insert(key.clone(), mine);
    }
    st.live += st
        .modules
        .all()
        .iter()
        .flat_map(|m| &m.1.own)
        .map(|&(_, n)| u64::from(n))
        .sum::<u64>()
        + st.shared.lens().map(u64::from).sum::<u64>();
    st.records_len = end;
    st
}
