//! One image shuffled: raised from its PDB's FIXUP stream (tier A), its
//! code raised to functions of blocks, each function's blocks in a seeded
//! random order (as an object's: the same function shuffles the same way),
//! lowered with its metadata regenerated, and written with its PDB
//! rewritten for the new layout.

use std::time::{Duration, Instant};

use turbonop_pdb::Pdb;
use turbonop_raise::pe::{self, Debug, ImageFunctions};

use crate::shuffle::{Move, moves, orders, procedure_name};

/// An image shuffled.
pub struct ShuffledImage {
    /// The new image and its PDB.
    pub image: Vec<u8>,
    pub pdb: Vec<u8>,
    /// Functions, and those whose blocks moved.
    pub functions: u64,
    pub moved: u64,
    /// The functions kept in their original order, by reason.
    pub kept: Vec<(String, String)>,
    /// Lexical blocks widened.
    pub widenings: u64,
    /// Where each moved function's code went.
    pub moves: Vec<Move>,
    /// How long each step took.
    pub times: Vec<(&'static str, Duration)>,
    /// Whether the image was signed, so its certificate was dropped.
    pub certificate_dropped: bool,
}

/// `data` (with its PDB, `pdb`) shuffled with `seed` (0: every function in
/// its order, which gives the same image).
pub fn image(data: &[u8], pdb: &[u8], seed: u64) -> Result<ShuffledImage, String> {
    let mut times = Vec::new();
    let mut clock = Instant::now();
    let mut lap = |what: &'static str| {
        let now = Instant::now();
        times.push((what, now - clock));
        clock = now;
    };
    let parsed = Pdb::parse(pdb).map_err(|e| format!("the PDB: {e}"))?;
    let debug = Debug::read(&parsed).map_err(|e| format!("the PDB: {e}"))?;
    let fixups = debug
        .fixups
        .clone()
        .ok_or("the PDB has no FIXUP stream (link with /DEBUGTYPE:CV,FIXUP)")?;
    let modules = pe::read_modules(&parsed).map_err(|e| format!("the PDB: {e}"))?;
    lap("read the PDB");
    let module = pe::raise(data, &debug).map_err(|e| format!("doesn't raise: {e}"))?;
    lap("raise");
    let names = match &module.format {
        turbonop_raise::FormatData::Pe(f) => f.modules.clone(),
        turbonop_raise::FormatData::Coff(_) => Vec::new(),
    };
    let functions = ImageFunctions::new(module, &modules)
        .map_err(|e| format!("doesn't raise to functions: {e}"))?;
    lap("raise to functions");
    let original = functions
        .lower_original()
        .map_err(|e| format!("doesn't lower: {e}"))?;
    lap("lower as raised");
    let fm = &functions.functions;
    let orders = orders(fm, seed)?;
    lap("shuffle");
    let lowered = functions
        .lower(&orders)
        .map_err(|e| format!("doesn't lower: {e}"))?;
    lap("lower functions");
    let image = pe::lower(&lowered.lowered.module).map_err(|e| format!("doesn't lower: {e}"))?;
    lap("lower the image");
    let with = pe::with_pdb_functions(&original, &image, pdb, &fixups, &lowered.procedures)
        .map_err(|e| format!("its PDB: {e}"))?;
    lap("rewrite the PDB");

    // Names: a function's procedure's, else its symbol's; its module's.
    let name = |f: usize| {
        let function = &fm.functions[f];
        function
            .debug
            .procedures
            .first()
            .and_then(|p| procedure_name(&fm.module, p.section, p.start))
            .or_else(|| {
                function
                    .symbols
                    .iter()
                    .map(|s| &fm.module.symbols[s.0 as usize].name)
                    .find(|n| !n.is_empty())
                    .map(|n| String::from_utf8_lossy(n).into_owned())
            })
            .unwrap_or_else(|| format!("function {f}"))
    };
    let module_of = |f: usize| -> Option<String> {
        let p = fm.functions[f].debug.procedures.first()?;
        let k = (p.section.0 as usize).checked_sub(functions.pieces)?;
        let m = modules.get(k)?;
        let n = names.get(usize::from(m.module))?;
        Some(crate::base_name(&String::from_utf8_lossy(n)).to_string())
    };
    let l = &lowered.lowered;
    let kept = l
        .kept
        .iter()
        .map(|k| (name(k.function), k.reason.to_string()))
        .collect();
    let moves = moves(fm, &l.maps, &l.procedures, &name, &module_of);
    Ok(ShuffledImage {
        image: with.image,
        pdb: with.pdb,
        functions: fm.functions.len() as u64,
        moved: l.maps.iter().filter(|m| m.is_some()).count() as u64,
        kept,
        widenings: l.widenings.len() as u64,
        moves,
        times,
        certificate_dropped: image.certificate_dropped,
    })
}
