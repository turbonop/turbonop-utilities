//! One image shuffled: raised from its PDB's FIXUP stream (tier A), or,
//! without one, from references inferred from the image and its PDB (tier
//! B) or from the image alone (tier C), with what the inference can't
//! account for pinned; its code raised to functions of blocks, each
//! function's blocks in a seeded random order (as an object's: the same
//! function shuffles the same way), lowered with its metadata regenerated
//! and its pinned pieces in their places, and written with its PDB
//! rewritten for the new layout (tiers A and B).

use std::time::{Duration, Instant};

use turbonop_process::{Collector, Counters};

use turbonop_pdb::Pdb;
use turbonop_raise::pe::{
    self, Debug, Freedom, ImageFunctions, ImageKeep, PinReason, Pinning, Trust,
};

use crate::shuffle::{Move, moves, orders_and_units, procedure_name};

/// How an image is raised.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// From its PDB's FIXUP stream.
    A,
    /// Inferred, with its PDB (whose FIXUP stream, if any, isn't read).
    B,
    /// Inferred from the image alone.
    C,
}

impl Tier {
    /// `A`, `B`, or `C`.
    pub fn parse(s: &str) -> Option<Tier> {
        match s {
            "A" | "a" => Some(Tier::A),
            "B" | "b" => Some(Tier::B),
            "C" | "c" => Some(Tier::C),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Tier::A => "A",
            Tier::B => "B",
            Tier::C => "C",
        }
    }
}

/// An image shuffled.
pub struct ShuffledImage {
    /// The tier it was raised in.
    pub tier: Tier,
    /// The new image, and its PDB (none in tier C).
    pub image: Vec<u8>,
    pub pdb: Option<Vec<u8>>,
    /// Functions, and those whose blocks moved.
    pub functions: u64,
    pub moved: u64,
    /// Tiers B and C: pieces of code, and how many are pinned for each
    /// reason.
    pub pinned: Option<(usize, Vec<(PinReason, usize)>)>,
    /// The functions kept in their original order, by reason.
    pub kept: Vec<(String, String)>,
    /// Lexical blocks widened.
    pub widenings: u64,
    /// How free the code was to move (none for seed 0).
    pub freedom: Option<Freedom>,
    /// Where each moved function's code went.
    pub moves: Vec<Move>,
    /// Each step: how long it took, and (measured) what it cost.
    pub times: Vec<Step>,
    /// How many times the functions were lowered.
    pub passes: usize,
    /// Whether the image was signed, so its certificate was dropped.
    pub certificate_dropped: bool,
}

/// `data` (with its PDB, `pdb`, if it has one) shuffled with `seed` (0:
/// every function in its order, which gives the same image), raised in
/// `tier` (by default A if the PDB has a FIXUP stream, else B if there is
/// a PDB, else C), moving code on the inferred references `trust` says.
#[allow(clippy::too_many_lines)]
pub fn image(
    data: &[u8],
    pdb: Option<&[u8]>,
    seed: u64,
    tier: Option<Tier>,
    trust: Trust,
    measure: bool,
) -> Result<ShuffledImage, String> {
    let mut meter = Meter::new(measure);
    let mut times = Vec::new();
    let mut lap = |what: &'static str| times.push(meter.lap(what));
    let pdb = if tier == Some(Tier::C) { None } else { pdb };
    let parsed = pdb
        .map(|p| Pdb::parse(p).map_err(|e| format!("the PDB: {e}")))
        .transpose()?;
    let debug = parsed
        .as_ref()
        .map(|p| Debug::read(p).map_err(|e| format!("the PDB: {e}")))
        .transpose()?;
    let tier = match (tier, &debug) {
        (Some(Tier::A | Tier::B), None) => {
            return Err("tiers A and B need the image's PDB (--pdb)".into());
        }
        (Some(Tier::A), Some(d)) if d.fixups.is_none() => {
            return Err("the PDB has no FIXUP stream (link with /DEBUGTYPE:CV,FIXUP)".into());
        }
        (Some(t), _) => t,
        (None, Some(d)) if d.fixups.is_some() => Tier::A,
        (None, Some(_)) => Tier::B,
        (None, None) => Tier::C,
    };
    let modules = match &parsed {
        Some(p) => pe::read_modules(p).map_err(|e| format!("the PDB: {e}"))?,
        None => Vec::new(),
    };
    lap("read the PDB");
    let (functions, pinning, names) = if tier == Tier::A {
        let debug = debug.as_ref().ok_or("no PDB")?;
        let module = pe::raise(data, debug).map_err(|e| format!("doesn't raise: {e}"))?;
        lap("raise");
        let names = module_names(&module);
        let functions = ImageFunctions::new(module, &modules)
            .map_err(|e| format!("doesn't raise to functions: {e}"))?;
        (functions, None, names)
    } else {
        let mut inference = pe::infer(data, debug.as_ref().filter(|_| tier == Tier::B))
            .map_err(|e| format!("doesn't infer: {e}"))?;
        lap("infer");
        let (functions, pinning) = pe::raise_for_moving(data, &mut inference, &modules, trust)
            .map_err(|e| e.to_string())?;
        let names = module_names(&functions.functions.module);
        (functions, Some(pinning), names)
    };
    lap("raise to functions");
    let original = functions
        .lower_original()
        .map_err(|e| format!("doesn't lower: {e}"))?;
    lap("lower as raised");
    let fm = &functions.functions;
    let (orders, units) = if seed == 0 {
        (fm.identity(), Vec::new())
    } else {
        orders_and_units(fm, seed)?
    };
    lap("shuffle");
    let lowered = functions
        .lower_pinned(&orders, &original, tier != Tier::A)
        .map_err(|e| format!("doesn't lower: {e}"))?;
    lap("lower functions and the image");
    // (Seed 0 moves nothing: there is nothing to measure.)
    let freedom = (seed != 0).then(|| pe::freedom(&functions, &lowered, &units));
    let image = &lowered.image;
    let (image_bytes, pdb_out, map) = match pdb {
        Some(pdb) => {
            let fixups = debug.as_ref().and_then(|d| d.fixups.as_deref());
            let with = pe::with_pdb_functions(
                &original,
                image,
                pdb,
                fixups.filter(|_| tier == Tier::A),
                &lowered.functions.procedures,
            )
            .map_err(|e| format!("its PDB: {e}"))?;
            (with.image, Some(with.pdb), with.map)
        }
        None => {
            let map =
                pe::address_map(&original, image).map_err(|e| format!("the address map: {e:?}"))?;
            let mut bytes = image.image.clone();
            if bytes != original.image {
                // (A new identity, as a rewritten PDB's would be: the old
                // one names another layout.)
                let _ = pe::identify(&mut bytes);
            }
            (bytes, None, map)
        }
    };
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
    let l = &lowered.functions.lowered;
    let mut kept: Vec<(String, String)> = l
        .kept
        .iter()
        .map(|k| (name(k.function), k.reason.to_string()))
        .collect();
    kept.extend(lowered.kept.iter().map(|&(f, why)| {
        let reason = match (why, &pinning) {
            (ImageKeep::Pinned, Some(p)) => {
                let r = p
                    .reasons
                    .get(fm.functions[f].section.0 as usize)
                    .copied()
                    .flatten();
                match r {
                    Some(r) => format!("{why}: {r}"),
                    None => why.to_string(),
                }
            }
            _ => why.to_string(),
        };
        (name(f), reason)
    }));
    let piece_rvas: Vec<Option<u32>> = fm
        .functions
        .iter()
        .map(
            |function| match &fm.module.sections[function.section.0 as usize].format {
                turbonop_raise::SectionFormat::Pe(p) => Some(p.rva),
                _ => None,
            },
        )
        .collect();
    let mut moves = moves(fm, &l.maps, &l.procedures, &name, &module_of);
    for m in &mut moves {
        // (Each function's place, old and new, so that `check` needs no
        // PDB.)
        if let Some(Some(piece)) = piece_rvas.get(m.function)
            && let Some(old) = piece.checked_add(m.start)
        {
            m.rvas = Some((old, map.point(old)));
        }
    }
    Ok(ShuffledImage {
        tier,
        image: image_bytes,
        pdb: pdb_out,
        functions: fm.functions.len() as u64,
        moved: l.maps.iter().filter(|m| m.is_some()).count() as u64,
        pinned: pinning.as_ref().map(counts),
        kept,
        widenings: l.widenings.len() as u64,
        freedom,
        moves,
        times,
        passes: lowered.passes,
        certificate_dropped: image.certificate_dropped,
    })
}

/// The PDB's modules' names, as the raise kept them.
fn module_names<'a>(module: &turbonop_raise::Module<'a>) -> Vec<std::borrow::Cow<'a, [u8]>> {
    match &module.format {
        turbonop_raise::FormatData::Pe(f) => f.modules.clone(),
        turbonop_raise::FormatData::Coff(_) => Vec::new(),
    }
}

/// Pieces of code, and how many are pinned for each reason.
fn counts(p: &Pinning) -> (usize, Vec<(PinReason, usize)>) {
    let (n, by) = p.code_counts();
    (n, by.into_iter().collect())
}

/// A step of a shuffle: how long it took; measured, the CPU time it took,
/// the page faults it took, and the process's working set and peak
/// working set after it.
#[derive(Clone, Copy, Debug)]
pub struct Step {
    pub what: &'static str,
    pub wall: Duration,
    pub cost: Option<Cost>,
}

/// What a step cost the process.
#[derive(Clone, Copy, Debug)]
pub struct Cost {
    pub cpu: Duration,
    pub faults: u64,
    pub resident: u64,
    pub peak_resident: Option<u64>,
}

impl core::fmt::Display for Step {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let wall = self.wall.as_secs_f64();
        write!(f, "{}: {wall:.3} s", self.what)?;
        if let Some(c) = &self.cost {
            let cpu = c.cpu.as_secs_f64();
            let mb = |b: u64| b as f64 / f64::from(1u32 << 20);
            write!(
                f,
                "; CPU {cpu:.3} s ({:.1} cores); {} page faults ({:.0}/s); working set {:.0} MB",
                cpu / wall.max(1e-9),
                c.faults,
                c.faults as f64 / wall.max(1e-9),
                mb(c.resident),
            )?;
            if let Some(p) = c.peak_resident {
                write!(f, ", peak {:.0} MB", mb(p))?;
            }
        }
        Ok(())
    }
}

/// Times steps, and where asked, reads the process's counters after each.
struct Meter {
    clock: Instant,
    collector: Option<Collector>,
    last: Option<Counters>,
}

impl Meter {
    fn new(measure: bool) -> Meter {
        let mut collector = measure.then(Collector::new).and_then(Result::ok);
        let last = collector.as_mut().and_then(own_counters);
        Meter {
            clock: Instant::now(),
            collector,
            last,
        }
    }

    fn lap(&mut self, what: &'static str) -> Step {
        let counters = self.collector.as_mut().and_then(own_counters);
        let now = Instant::now();
        let cost = match (&self.last, &counters) {
            (Some(a), Some(b)) => Some(Cost {
                cpu: Duration::from_nanos(b.cpu_ns.saturating_sub(a.cpu_ns)),
                faults: b.page_faults.saturating_sub(a.page_faults),
                resident: b.resident,
                peak_resident: b.peak_resident,
            }),
            _ => None,
        };
        let step = Step {
            what,
            wall: now - self.clock,
            cost,
        };
        self.last = counters;
        // (The snapshot's own time isn't the next step's.)
        self.clock = Instant::now();
        step
    }
}

/// This process's counters, now.
fn own_counters(collector: &mut Collector) -> Option<Counters> {
    let snapshot = collector.snapshot().ok()?;
    let pid = std::process::id();
    snapshot
        .processes
        .iter()
        .find(|p| p.key.pid == pid)
        .map(|p| p.counters)
}
