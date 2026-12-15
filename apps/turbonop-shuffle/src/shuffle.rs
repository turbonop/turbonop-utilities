//! One object shuffled: raised to functions of blocks, each function's
//! blocks in a seeded random order (the entry first, prologs and epilogs
//! whole), lowered with its metadata regenerated, and written.

use turbonop_isa::SectionId;
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Item};
use turbonop_raise::function::{self, FunctionModule, item_offsets, shuffle_placed};
use turbonop_raise::{Contents, RaiseError, coff};

/// What became of one object.
#[derive(Clone, Debug, Default)]
pub struct Shuffled {
    /// The new object; `None` if it is the input, unchanged (it doesn't
    /// raise, or isn't COFF).
    pub bytes: Option<Vec<u8>>,
    /// Why it wasn't shuffled, if it wasn't.
    pub skipped: Option<String>,
    /// Functions, and those whose blocks moved.
    pub functions: u64,
    pub moved: u64,
    /// The functions kept in their original order, by reason.
    pub kept: Vec<(String, String)>,
    /// Lexical blocks widened.
    pub widenings: u64,
    /// Where each moved function's code went.
    pub moves: Vec<Move>,
}

/// A moved function: how to find it, and where its code went.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Move {
    /// Its module (an image's PDB module's name), if not the object's.
    pub module: Option<String>,
    /// Its first procedure record's name (`S_*PROC32`), and how many
    /// procedures of that name come before it in the object; empty if it
    /// has none.
    pub procedure: String,
    pub occurrence: u32,
    /// Its symbol's name, if it has one.
    pub symbol: String,
    pub old_len: u32,
    pub new_len: u32,
    /// Its pieces: old start, new start, length.
    pub pieces: Vec<(u32, u32, u32)>,
    /// Each instruction's old offset.
    pub instructions: Vec<u32>,
    /// The function, by index in its module's functions.
    pub function: usize,
    /// Its offset in its section (an image's piece).
    pub start: u32,
    /// An image's function: its old RVA and its new one (the moves file
    /// says them, so that `check` finds functions without a PDB).
    pub rvas: Option<(u32, u32)>,
}

/// Each function's order for `seed`: its blocks shuffled by its own seed
/// ([`function_seed`]), keeping what its metadata needs
/// ([`FunctionModule::placements`]); for seed 0, the original orders.
pub fn orders(fm: &FunctionModule<'_>, seed: u64) -> Result<Vec<Vec<usize>>, String> {
    if seed == 0 {
        return Ok(fm.identity());
    }
    orders_and_units(fm, seed).map(|(orders, _)| orders)
}

/// [`orders`] for a seed other than 0, and each function's
/// [`movable_units`](function::movable_units): with fewer than 2, its
/// order can't change.
pub fn orders_and_units(
    fm: &FunctionModule<'_>,
    seed: u64,
) -> Result<(Vec<Vec<usize>>, Vec<usize>), String> {
    let placements = fm.placements().map_err(|e| e.to_string())?;
    let keys = function_keys(fm);
    let orders = fm
        .functions
        .iter()
        .zip(&placements)
        .zip(&keys)
        .map(|((f, p), &key)| shuffle_placed(f, p, function_seed(seed, key)))
        .collect();
    let units = fm
        .functions
        .iter()
        .zip(&placements)
        .map(|(f, p)| function::movable_units(f, p))
        .collect();
    Ok((orders, units))
}

/// A function's own seed: `seed` and the function's `key` mixed. A
/// function's key is its contents', not its place's, so the same function
/// shuffles the same way wherever it is raised from: from its object, or
/// from an image linked from it (two roads, one image).
pub fn function_seed(seed: u64, key: u64) -> u64 {
    mix(seed ^ mix(key))
}

/// Each function's key: a hash of its blocks, each block's length in
/// bytes, its instructions and data items (not its labels, which raising
/// an image binds more of), and its terminator. Identical functions get
/// the same key, and so the same order: a link that folds them folds them
/// still.
pub fn function_keys(fm: &FunctionModule<'_>) -> Vec<u64> {
    let Some(isa) = fm.module.isa.as_ref() else {
        return vec![0; fm.functions.len()];
    };
    let indexes: Vec<usize> = (0..fm.module.sections.len()).collect();
    let layouts: Vec<Option<(Vec<u64>, Vec<bool>)>> =
        turbonop_par::map_balanced(&indexes, 16, |&i| match &fm.module.sections[i].contents {
            Contents::Code(code) => u32::try_from(i)
                .ok()
                .and_then(|i| item_offsets(isa, code, SectionId(i)).ok())
                .map(|(offsets, _)| (offsets, turbonop_isa_code::any::visit(isa, Labels(code)))),
            _ => None,
        });
    turbonop_par::map(&fm.functions, 256, |f| {
        let Some(Some((offsets, labels))) = layouts.get(f.section.0 as usize) else {
            return 0;
        };
        let at = |k: usize| offsets.get(k).copied().unwrap_or(0);
        let mut h = mix(f.blocks.len() as u64);
        for b in &f.blocks {
            let items = b
                .items
                .clone()
                .filter(|&k| !labels.get(k).copied().unwrap_or(true));
            let end = at(b.items.end);
            h = mix(h ^ (end - at(b.items.start)));
            h = mix(h ^ items.count() as u64);
            h = mix(h ^ b.terminator as u64);
        }
        h
    })
}

/// Which items are labels.
struct Labels<'a>(&'a AnyCode);

impl VisitCode for Labels<'_> {
    type Output = Vec<bool>;
    fn visit<I: AnyEncode>(self, _: &I) -> Vec<bool> {
        I::code(self.0).map_or_else(Vec::new, |c| {
            c.items
                .iter()
                .map(|i| matches!(i, Item::Label(_)))
                .collect()
        })
    }
}

/// SplitMix64's step.
fn mix(x: u64) -> u64 {
    let mut z = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// `data` shuffled with `seed` (0: every function in its order, which must
/// give the same bytes).
pub fn object(data: &[u8], seed: u64) -> Shuffled {
    let module = match coff::raise(data) {
        Ok(m) => m,
        Err(e @ (RaiseError::Opaque(_) | RaiseError::Read(_))) => {
            return Shuffled {
                skipped: Some(e.to_string()),
                ..Shuffled::default()
            };
        }
        Err(e) => {
            return Shuffled {
                skipped: Some(format!("doesn't raise: {e}")),
                ..Shuffled::default()
            };
        }
    };
    let fm = match function::raise(module) {
        Ok(fm) => fm,
        Err(e) => {
            return Shuffled {
                skipped: Some(format!("doesn't raise to functions: {e}")),
                ..Shuffled::default()
            };
        }
    };
    let skipped = |why: String| Shuffled {
        skipped: Some(why),
        functions: fm.functions.len() as u64,
        ..Shuffled::default()
    };
    let orders = match orders(&fm, seed) {
        Ok(o) => o,
        Err(e) => return skipped(format!("doesn't lay out: {e}")),
    };
    let lowered = match fm.lower_with_metadata(&orders) {
        Ok(l) => l,
        Err(e) => return skipped(format!("doesn't lower: {e}")),
    };
    let bytes = match coff::lower(&lowered.module) {
        Ok(b) => b,
        Err(e) => return skipped(format!("doesn't write: {e}")),
    };
    if seed == 0 && bytes != data {
        return skipped("in its order, isn't the same bytes".to_string());
    }
    // (Its procedure's name, if it has one: its first symbol may be its
    // section's.)
    let name = |f: usize| {
        let function = &fm.functions[f];
        function
            .debug
            .procedures
            .first()
            .and_then(|p| procedure_name(&fm.module, p.section, p.start))
            .or_else(|| {
                function.symbols.first().map(|s| {
                    String::from_utf8_lossy(&fm.module.symbols[s.0 as usize].name).into_owned()
                })
            })
            .unwrap_or_else(|| format!("function {f}"))
    };
    let kept = lowered
        .kept
        .iter()
        .map(|k| (name(k.function), k.reason.to_string()))
        .collect();
    let moves = moves(&fm, &lowered.maps, &lowered.procedures, &name, &|_| None);
    Shuffled {
        bytes: Some(bytes),
        skipped: None,
        functions: fm.functions.len() as u64,
        moved: lowered.maps.iter().filter(|m| m.is_some()).count() as u64,
        kept,
        widenings: lowered.widenings.len() as u64,
        moves,
    }
}

/// Each moved function's [`Move`]. `module(f)` names the module whose
/// procedures function `f`'s is counted among (an image's PDB module), if
/// not the object's.
pub fn moves(
    fm: &FunctionModule<'_>,
    maps: &[Option<turbonop_codeview::rebuild::CodeMap>],
    procedures: &[function::ProcedureMap],
    name: &dyn Fn(usize) -> String,
    module: &dyn Fn(usize) -> Option<String>,
) -> Vec<Move> {
    let Some(isa) = fm.module.isa.as_ref() else {
        return Vec::new();
    };
    // Each code section's item offsets and which are instructions.
    let mut layouts: Vec<Option<(Vec<u64>, Vec<bool>)>> = Vec::new();
    for (i, s) in fm.module.sections.iter().enumerate() {
        layouts.push(match &s.contents {
            Contents::Code(code) => u32::try_from(i)
                .ok()
                .and_then(|i| item_offsets(isa, code, SectionId(i)).ok())
                .map(|(offsets, _)| {
                    (
                        offsets,
                        turbonop_isa_code::any::visit(isa, Instructions(code)),
                    )
                }),
            _ => None,
        });
    }
    let mut seen: std::collections::HashMap<(Option<String>, String), u32> =
        std::collections::HashMap::new();
    let mut out = Vec::new();
    for (f, function) in fm.functions.iter().enumerate() {
        let procedure = function
            .debug
            .procedures
            .first()
            .and_then(|p| procedure_name(&fm.module, p.section, p.start))
            .unwrap_or_default();
        let module = module(f);
        let occurrence = if procedure.is_empty() {
            0
        } else {
            let n = seen.entry((module.clone(), procedure.clone())).or_default();
            *n += 1;
            *n - 1
        };
        // A procedure over several functions (a parent and its funclets)
        // is one move, under its first function.
        let joined = procedures.iter().find(|p| p.functions.contains(&f));
        let (map, functions) = match joined {
            Some(p) if p.functions[0] == f => (&p.map, &p.functions[..]),
            Some(_) => continue,
            None => match maps.get(f) {
                Some(Some(map)) => (map, core::slice::from_ref(&f)),
                _ => continue,
            },
        };
        let Some(Some((offsets, instructions))) = layouts.get(function.section.0 as usize) else {
            continue;
        };
        let Some(&start) = offsets.get(function.items.start) else {
            continue;
        };
        out.push(Move {
            function: f,
            start: u32::try_from(start).unwrap_or(u32::MAX),
            rvas: None,
            module,
            procedure,
            occurrence,
            symbol: name(f),
            old_len: map.old_len(),
            new_len: map.new_len(),
            pieces: map
                .pieces()
                .iter()
                .map(|p| (p.old_start, p.new_start, p.len))
                .collect(),
            instructions: functions
                .iter()
                .flat_map(|&g| fm.functions[g].items.clone())
                .filter(|&k| instructions.get(k).copied().unwrap_or(false))
                .filter_map(|k| {
                    offsets
                        .get(k)
                        .and_then(|&o| u32::try_from(o.checked_sub(start)?).ok())
                })
                .collect(),
        });
    }
    out
}

/// Which items are instructions.
struct Instructions<'a>(&'a AnyCode);

impl VisitCode for Instructions<'_> {
    type Output = Vec<bool>;
    fn visit<I: AnyEncode>(self, _: &I) -> Vec<bool> {
        I::code(self.0).map_or_else(Vec::new, |c| {
            c.items
                .iter()
                .map(|i| matches!(i, Item::Instruction(_)))
                .collect()
        })
    }
}

/// The name of the procedure record at `at` in a `.debug$S`.
pub fn procedure_name(
    module: &turbonop_raise::Module<'_>,
    section: SectionId,
    at: u32,
) -> Option<String> {
    let Contents::Data(d) = &module.sections.get(section.0 as usize)?.contents else {
        return None;
    };
    let length = usize::from(u16::from_le_bytes(
        d.bytes.get(at as usize..at as usize + 2)?.try_into().ok()?,
    ));
    let record = d.bytes.get(at as usize..at as usize + 2 + length)?;
    let name = record.get(39..)?;
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Some(String::from_utf8_lossy(&name[..end]).into_owned())
}

impl Move {
    /// One tab-separated line.
    pub fn line(&self, original: &str, shuffled: &str) -> String {
        let pieces: Vec<String> = self
            .pieces
            .iter()
            .map(|(o, n, l)| format!("{o:x}:{n:x}:{l:x}"))
            .collect();
        let instructions: Vec<String> =
            self.instructions.iter().map(|o| format!("{o:x}")).collect();
        let mut line = format!(
            "{original}\t{shuffled}\t{}\t{}\t{}\t{:x}\t{:x}\t{}\t{}",
            self.procedure,
            self.occurrence,
            self.symbol,
            self.old_len,
            self.new_len,
            pieces.join(","),
            instructions.join(",")
        );
        if let Some((old, new)) = self.rvas {
            line.push_str(&format!("\t{old:x}\t{new:x}"));
        }
        line
    }
}
