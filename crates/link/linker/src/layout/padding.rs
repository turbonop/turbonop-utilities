//! The padding before functions: `/FUNCTIONPADMIN`'s and `/EXPORTPADMIN`'s.

use super::chunk::{Chunk, ChunkKind};
use super::inputs::Inputs;
use crate::object::{SymbolKind, scn};
use crate::resolve::{Def, FileKind, Resolved};
use turbonop_hash::{Map, Set};

/// The chunks `/FUNCTIONPADMIN` pads, as link.exe pads them: code with a
/// function in it (a symbol, external or static, whose type is a function's;
/// an assembler's code has none), and the linker's own.
pub(super) fn padded_chunks(r: &Resolved, chunks: &[Chunk]) -> Set<u32> {
    let mut functions = Set::<(u32, u32)>::default();
    for (f, file) in r.files.iter().enumerate() {
        if let FileKind::Object { object, .. } = &file.kind {
            for s in &object.symbols {
                if let SymbolKind::Defined { section, value: 0 }
                | SymbolKind::Local { section, value: 0 } = s.kind
                    && (s.ty >> 4) & 3 == 2
                {
                    functions.insert((crate::n32(f), section));
                }
            }
        }
    }
    let mut padded = Set::default();
    for (i, c) in chunks.iter().enumerate() {
        let pad = match c.kind {
            ChunkKind::Input(f, s) => match &r.files[f as usize].kind {
                FileKind::Object { object, .. } => {
                    object.sections[s as usize].characteristics & scn::MEM_EXECUTE != 0
                        && functions.contains(&(f, s))
                }
                FileKind::Import { .. } => false,
            },
            ChunkKind::Thunk(_) | ChunkKind::DelayThunk(_) | ChunkKind::TailMerge(_) => true,
            _ => false,
        };
        if pad {
            padded.insert(crate::n32(i));
        }
    }
    padded
}

/// `/EXPORTPADMIN`: the padding before each exported function's code (`n`
/// bytes; 6 on x64 without a number, as `/FUNCTIONPADMIN`'s), then its
/// alignment; by the code's chunk.
pub(super) fn export_pads(r: &Resolved, inputs: &Inputs, n: u32) -> Map<u32, u32> {
    let config = &r.config;
    let pad = match n {
        0 if config.target_machine().is_64() => 6,
        0 => 5,
        n => n,
    };
    let mut pads = Map::default();
    for e in config.exports.iter().filter(|e| !e.data) {
        if let Some(g) = r.names.get(crate::exports::target(e).as_bytes())
            && let Def::Section { file, section, .. } = r.globals[g as usize].def
            && let FileKind::Object { object, .. } = &r.files[file as usize].kind
            && let Some(s) = object.sections.get(section as usize)
            && s.characteristics & scn::MEM_EXECUTE != 0
        {
            let c = inputs.chunk_of(file, section);
            if c != u32::MAX {
                pads.insert(c, pad);
            }
        }
    }
    pads
}
