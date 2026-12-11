//! The shuffle check: an object raised to functions of blocks, each
//! function's blocks shuffled, lowered, written, and raised again; then,
//! decoding the result:
//!
//! - every original instruction is there once, at the place lowering
//!   gave it, and means the same: encoded where it now is, its references
//!   (to labels, and to code by symbol plus addend) at the new places of
//!   what they referred to, it is the bytes and relocations the new object
//!   has there;
//! - every reference in data in code (jump tables) refers to the new
//!   place of what it referred to;
//! - every jump lowering added is an unconditional jump to where its
//!   block fell through to;
//! - every edge of the original control-flow graph is there: each
//!   branch's by the above, each fall-through straight on or through an
//!   added jump;
//! - the new object assembles: raised again, it lowers to its own bytes.
//!
//! Shared by the tests and `examples/roundtrip.rs` (`--blocks`).

#![allow(
    dead_code,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap
)]

use std::collections::HashMap;

use turbonop_isa::{Fixup, Label, Reference, Referent, Resolver, SectionId};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, Item};
use turbonop_raise::function::{self, FunctionModule, item_offsets, shuffle};
use turbonop_raise::{Contents, Definition, Module, coff};

/// What a check saw.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Functions, and those whose blocks moved.
    pub functions: u64,
    pub moved: u64,
    /// Blocks.
    pub blocks: u64,
    /// Instructions checked, and jumps added.
    pub instructions: u64,
    pub jumps: u64,
    /// References in code's data checked.
    pub data: u64,
    /// Fall-throughs checked.
    pub fall_throughs: u64,
}

impl Stats {
    pub fn add(&mut self, o: &Stats) {
        self.functions += o.functions;
        self.moved += o.moved;
        self.blocks += o.blocks;
        self.instructions += o.instructions;
        self.jumps += o.jumps;
        self.data += o.data;
        self.fall_throughs += o.fall_throughs;
    }
}

/// A code section's layout: each item's offset and kind, each label's
/// offset, its size.
struct Layout {
    offsets: Vec<u64>,
    kinds: Vec<Kind>,
    size: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Label,
    Instruction,
    Data,
}

/// Where each label is, module-wide: (section, offset).
type Places = Vec<Option<(u32, u64)>>;

fn layouts(module: &Module<'_>) -> Result<(Vec<Option<Layout>>, Places), String> {
    let isa = module.isa.as_ref();
    let mut out = Vec::new();
    let mut places: Places = vec![None; module.labels as usize];
    for (i, s) in module.sections.iter().enumerate() {
        let id = SectionId(i as u32);
        match &s.contents {
            Contents::Code(code) => {
                let isa = isa.ok_or("code, no isa")?;
                let (offsets, size) = item_offsets(isa, code, id).map_err(|e| e.to_string())?;
                let (kinds, labels) = turbonop_isa_code::any::visit(
                    isa,
                    Kinds {
                        code,
                        offsets: &offsets,
                    },
                );
                for (l, o) in labels {
                    if let Some(p) = places.get_mut(l.0 as usize) {
                        *p = Some((i as u32, o));
                    }
                }
                out.push(Some(Layout {
                    offsets,
                    kinds,
                    size,
                }));
            }
            Contents::Data(d) => {
                for &(l, o) in &d.labels {
                    if let Some(p) = places.get_mut(l.0 as usize) {
                        *p = Some((i as u32, u64::from(o)));
                    }
                }
                out.push(None);
            }
            Contents::Uninitialized(u) => {
                for &(l, o) in &u.labels {
                    if let Some(p) = places.get_mut(l.0 as usize) {
                        *p = Some((i as u32, o));
                    }
                }
                out.push(None);
            }
        }
    }
    Ok((out, places))
}

struct Kinds<'a> {
    code: &'a AnyCode,
    offsets: &'a [u64],
}

impl VisitCode for Kinds<'_> {
    type Output = (Vec<Kind>, Vec<(Label, u64)>);
    fn visit<I: AnyEncode>(self, _: &I) -> Self::Output {
        let code = I::code(self.code).unwrap();
        let mut labels = Vec::new();
        let mut kinds = Vec::new();
        for (k, item) in code.items.iter().enumerate() {
            let at = self.offsets[k];
            kinds.push(match item {
                Item::Label(l) => {
                    labels.push((*l, at));
                    Kind::Label
                }
                Item::Instruction(_) => Kind::Instruction,
                Item::Data(d) => {
                    for &(l, o) in &d.labels {
                        labels.push((l, at + u64::from(o)));
                    }
                    Kind::Data
                }
                Item::Bytes(_) | Item::Align(_) => Kind::Data,
            });
        }
        (kinds, labels)
    }
}

/// Where each symbol is.
fn symbol_places(module: &Module<'_>, places: &Places) -> Vec<Option<(u32, u64)>> {
    module
        .symbols
        .iter()
        .map(|s| match s.definition {
            Definition::Label { label, .. } => places.get(label.0 as usize).copied().flatten(),
            _ => None,
        })
        .collect()
}

/// A section's items' offsets before and after, and old item → new item.
struct Remap<'a> {
    before: &'a Layout,
    after: &'a Layout,
    to: Vec<usize>,
}

impl Remap<'_> {
    /// Where what was at `p` is now: the item holding it, moved.
    fn place(&self, p: u64) -> Option<u64> {
        let b = self.before;
        let k = b.offsets.partition_point(|&o| o <= p);
        let size = |j: usize| {
            b.offsets
                .get(j + 1)
                .copied()
                .unwrap_or(b.size)
                .saturating_sub(b.offsets[j])
        };
        // (The last item with bytes starting at or before it.)
        match (0..k)
            .rev()
            .find(|&j| size(j) > 0 && b.kinds[j] != Kind::Label)
        {
            Some(j) if b.offsets[j] + size(j) > p => {
                let n = *self.to.get(j)?;
                Some(self.after.offsets.get(n)? + (p - b.offsets[j]))
            }
            _ if p >= b.size => Some(self.after.size + (p - b.size)),
            _ => None,
        }
    }
}

/// A reference, as what it refers to: code by its (new) place, anything
/// else as itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Canonical {
    Code(u32, u64),
    Other(Referent, i64),
}

/// The side of a check: the original module (its references' places
/// remapped) or the new one (as they are).
struct Side<'a> {
    labels: &'a Places,
    symbols: &'a [Option<(u32, u64)>],
    /// Each section's remap, on the original side.
    remaps: Option<&'a [Option<Remap<'a>>]>,
    /// The sections whose code is laid out anew.
    moving: &'a [bool],
    section: u32,
}

impl Side<'_> {
    fn place(&self, section: u32, p: u64) -> Option<u64> {
        match self.remaps {
            Some(r) => r.get(section as usize)?.as_ref()?.place(p),
            None => Some(p),
        }
    }

    fn canonical(&self, r: &Reference) -> Option<Canonical> {
        let at = match r.referent {
            Referent::Label(l) => self.labels.get(l.0 as usize).copied().flatten(),
            Referent::Symbol(s) => self.symbols.get(s.0 as usize).copied().flatten(),
            Referent::Section(s) => Some((s.0, 0)),
            _ => None,
        };
        match at {
            Some((s, o)) if self.moving.get(s as usize).copied().unwrap_or(false) => {
                let p = o.checked_add_signed(r.addend)?;
                Some(Canonical::Code(s, self.place(s, p)?))
            }
            _ => Some(Canonical::Other(r.referent, r.addend)),
        }
    }
}

impl Resolver for Side<'_> {
    fn value(&self, r: &Reference) -> Option<i64> {
        match self.canonical(r)? {
            Canonical::Code(s, p) if s == self.section => Some(p as i64),
            _ => None,
        }
    }
}

/// An instruction encoded at `place` as a side resolves it: its bytes, and
/// its fixups' fields and canonical references.
type Encoded<F> = (
    Vec<u8>,
    Vec<(u32, F, Option<Canonical>, turbonop_isa::Relation)>,
);

fn encode<I: AnyEncode>(
    isa: &I,
    m: &I::MachineInstruction,
    place: u64,
    side: &Side<'_>,
) -> Option<Encoded<I::Field>> {
    let cx = I::Context::default();
    let mut scratch = vec![0u8; 64];
    let mut fixups: Vec<Fixup<I::Field>> = Vec::new();
    let e = isa
        .encode(&cx, m, place, side, &mut scratch, |f| fixups.push(f))
        .ok()?;
    let len = I::len(&e);
    let fixups = fixups
        .iter()
        .map(|f| {
            (
                f.offset,
                f.field,
                side.canonical(&f.reference),
                f.reference.relation,
            )
        })
        .collect();
    Some((scratch[..len].to_vec(), fixups))
}

/// Compares one section's instructions and data, before and after.
struct Compare<'a> {
    before: &'a AnyCode,
    lowered: &'a AnyCode,
    after: &'a AnyCode,
    b: &'a Layout,
    l: &'a Layout,
    a: &'a Layout,
    from: &'a [Option<usize>],
    to: &'a [usize],
    original: Side<'a>,
    lowered_side: Side<'a>,
    new: Side<'a>,
}

impl VisitCode for Compare<'_> {
    type Output = Result<(u64, u64, u64), String>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let before = I::code(self.before).unwrap();
        let lowered = I::code(self.lowered).unwrap();
        let after = I::code(self.after).unwrap();
        let at_after = |o: u64| -> Option<usize> {
            let k = self.a.offsets.partition_point(|&x| x < o);
            (k..self.a.offsets.len())
                .take_while(|&j| self.a.offsets[j] == o)
                .find(|&j| self.a.kinds[j] != Kind::Label)
        };
        let (mut instructions, mut jumps, mut data) = (0, 0, 0);
        for (k, item) in before.items.iter().enumerate() {
            let n = self.to[k];
            let o = self.l.offsets[n];
            match item {
                Item::Instruction(m0) => {
                    let j = at_after(o).ok_or_else(|| format!("item {k}: nothing at {o:#x}"))?;
                    let Item::Instruction(m1) = &after.items[j] else {
                        return Err(format!("item {k}: not an instruction at {o:#x}"));
                    };
                    let e0 = encode(isa, m0, o, &self.original);
                    let e1 = encode(isa, m1, o, &self.new);
                    if e0.is_none() || e0 != e1 {
                        return Err(format!(
                            "item {k} at {o:#x} (was {:#x}): differs: {m0:?} / {m1:?}: {e0:?} / {e1:?}",
                            self.b.offsets[k]
                        ));
                    }
                    instructions += 1;
                }
                Item::Data(d0) => {
                    for r in &d0.references {
                        let field = o + u64::from(r.offset);
                        // (The new object's reference there: in data, or
                        // an instruction kept as data.)
                        let found = after.items.iter().enumerate().find_map(|(j, it)| match it {
                            Item::Data(d1) => {
                                let base = self.a.offsets[j];
                                d1.references
                                    .iter()
                                    .find(|x| base + u64::from(x.offset) == field)
                            }
                            _ => None,
                        });
                        let Some(r1) = found else {
                            return Err(format!("item {k}: no reference at {field:#x}"));
                        };
                        let c0 = self.original.canonical(&r.reference);
                        let c1 = self.new.canonical(&r1.reference);
                        if c0 != c1 || r.field != r1.field {
                            return Err(format!(
                                "item {k}: data reference at {field:#x}: {c0:?} / {c1:?}"
                            ));
                        }
                        data += 1;
                    }
                }
                _ => {}
            }
        }
        // The jumps lowering added.
        for (n, origin) in self.from.iter().enumerate() {
            if origin.is_some() {
                continue;
            }
            let Item::Instruction(m2) = &lowered.items[n] else {
                continue;
            };
            let o = self.l.offsets[n];
            let j = at_after(o).ok_or_else(|| format!("added jump: nothing at {o:#x}"))?;
            let Item::Instruction(m1) = &after.items[j] else {
                return Err(format!("added jump at {o:#x}: not an instruction"));
            };
            let e2 = encode(isa, m2, o, &self.lowered_side);
            let e1 = encode(isa, m1, o, &self.new);
            if e2.is_none() || e2 != e1 {
                return Err(format!("added jump at {o:#x}: differs"));
            }
            let cx = I::Context::default();
            let bytes = &e1.unwrap().0;
            let i = isa
                .decode(&cx, bytes, o)
                .map_err(|_| "added jump: no decode")?;
            let flow = isa.flow(&cx, &i, o);
            if flow.kind != turbonop_isa::FlowKind::Jump
                || flow.conditional
                || flow.direct_target().is_none()
            {
                return Err(format!("added jump at {o:#x}: not a direct jump"));
            }
            jumps += 1;
        }
        Ok((instructions, jumps, data))
    }
}

/// Raises `data` to functions, and checks each seed's shuffle.
pub fn check(data: &[u8], seeds: &[u64]) -> Result<Stats, String> {
    let module = coff::raise(data).map_err(|e| format!("raise: {e}"))?;
    let fm = function::raise(module).map_err(|e| format!("functions: {e}"))?;
    check_module(&fm, data, seeds)
}

/// [`check`], of a module raised to functions (from `data`).
#[allow(clippy::too_many_lines)]
pub fn check_module(fm: &FunctionModule<'_>, data: &[u8], seeds: &[u64]) -> Result<Stats, String> {
    let mut stats = Stats::default();
    let Some(isa) = fm.module.isa.clone() else {
        return Ok(stats);
    };
    let (before, places0) = layouts(&fm.module)?;
    let symbols0 = symbol_places(&fm.module, &places0);
    // In order: the same bytes.
    let same = fm
        .lower(&fm.identity())
        .map_err(|e| format!("identity: {e}"))?;
    let out = coff::lower(&same.module).map_err(|e| format!("identity: {e}"))?;
    if out != data {
        return Err("identity: differs".into());
    }
    for &seed in seeds {
        let orders: Vec<Vec<usize>> = fm
            .functions
            .iter()
            .enumerate()
            .map(|(i, f)| shuffle(f, seed ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)))
            .collect();
        let lowered = fm
            .lower(&orders)
            .map_err(|e| format!("seed {seed}: lower: {e}"))?;
        let bytes =
            coff::lower(&lowered.module).map_err(|e| format!("seed {seed}: to COFF: {e}"))?;
        let again = coff::raise(&bytes).map_err(|e| format!("seed {seed}: raise again: {e}"))?;
        let round = coff::lower(&again).map_err(|e| format!("seed {seed}: lower again: {e}"))?;
        if round != bytes {
            return Err(format!("seed {seed}: the new object doesn't round-trip"));
        }
        let (middle, places2) = layouts(&lowered.module)?;
        let (after, places1) = layouts(&again)?;
        let symbols1 = symbol_places(&again, &places1);
        let symbols2 = symbol_places(&lowered.module, &places2);
        // Each section's remap.
        let mut remaps: Vec<Option<Remap<'_>>> =
            (0..fm.module.sections.len()).map(|_| None).collect();
        let mut tos: HashMap<u32, Vec<usize>> = HashMap::new();
        for (layout, from) in fm.sections.iter().zip(&lowered.origins) {
            let s = layout.section.0 as usize;
            let n = before[s].as_ref().map_or(0, |b| b.offsets.len());
            let mut to = vec![usize::MAX; n];
            for (new, old) in from.iter().enumerate() {
                if let Some(old) = old {
                    to[*old] = new;
                }
            }
            if to.contains(&usize::MAX) {
                return Err(format!("seed {seed}: section {s}: an item lost"));
            }
            tos.insert(s as u32, to.clone());
            remaps[s] = Some(Remap {
                before: before[s].as_ref().unwrap(),
                after: middle[s].as_ref().unwrap(),
                to,
            });
        }
        let moving: Vec<bool> = remaps.iter().map(Option::is_some).collect();
        for (layout, from) in fm.sections.iter().zip(&lowered.origins) {
            let s = layout.section.0 as usize;
            let (Contents::Code(c0), Contents::Code(c2), Contents::Code(c1)) = (
                &fm.module.sections[s].contents,
                &lowered.module.sections[s].contents,
                &again.sections[s].contents,
            ) else {
                return Err(format!("seed {seed}: section {s}: not code"));
            };
            let to = &tos[&(s as u32)];
            let (b, l, a) = (
                before[s].as_ref().unwrap(),
                middle[s].as_ref().unwrap(),
                after[s].as_ref().ok_or("new section not code")?,
            );
            let (instructions, jumps, data) = turbonop_isa_code::any::visit(
                &isa,
                Compare {
                    before: c0,
                    lowered: c2,
                    after: c1,
                    b,
                    l,
                    a,
                    from,
                    to,
                    original: Side {
                        labels: &places0,
                        symbols: &symbols0,
                        remaps: Some(&remaps),
                        moving: &moving,
                        section: s as u32,
                    },
                    lowered_side: Side {
                        labels: &places2,
                        symbols: &symbols2,
                        remaps: None,
                        moving: &moving,
                        section: s as u32,
                    },
                    new: Side {
                        labels: &places1,
                        symbols: &symbols1,
                        remaps: None,
                        moving: &moving,
                        section: s as u32,
                    },
                },
            )
            .map_err(|e| format!("seed {seed}: section {}: {e}", s + 1))?;
            stats.instructions += instructions;
            stats.jumps += jumps;
            stats.data += data;
        }
        // Data sections' references to code (`.pdata`, `.xdata`, debug
        // records, jump tables in `.rdata`): to the new places.
        for (s, (x, y)) in fm.module.sections.iter().zip(&again.sections).enumerate() {
            let (Contents::Data(d0), Contents::Data(d1)) = (&x.contents, &y.contents) else {
                continue;
            };
            if d0.references.len() != d1.references.len() {
                return Err(format!("seed {seed}: section {}: references differ", s + 1));
            }
            let side = |labels, symbols, remaps| Side {
                labels,
                symbols,
                remaps,
                moving: &moving,
                section: u32::MAX,
            };
            let original = side(&places0, &symbols0, Some(&remaps));
            let new = side(&places1, &symbols1, None);
            for (r0, r1) in d0.references.iter().zip(&d1.references) {
                let (c0, c1) = (
                    original.canonical(&r0.reference),
                    new.canonical(&r1.reference),
                );
                if r0.offset != r1.offset || c0 != c1 {
                    return Err(format!(
                        "seed {seed}: section {} at {:#x}: {c0:?} / {c1:?}",
                        s + 1,
                        r0.offset
                    ));
                }
                if matches!(c0, Some(Canonical::Code(..))) {
                    stats.data += 1;
                }
            }
        }
        // Each fall-through: straight on, or through the jump added.
        for (fi, f) in fm.functions.iter().enumerate() {
            let s = f.section.0 as usize;
            let (b, l) = (before[s].as_ref().unwrap(), middle[s].as_ref().unwrap());
            let remap = remaps[s].as_ref().unwrap();
            let to = &remap.to;
            let label_new = |label: Label| -> Option<u64> {
                remap.place(places0.get(label.0 as usize).copied().flatten()?.1)
            };
            stats.functions += 1;
            stats.blocks += f.blocks.len() as u64;
            if orders[fi].iter().enumerate().any(|(k, &x)| k != x) {
                stats.moved += 1;
            }
            for block in &f.blocks {
                let Some(target) = block.fall_through else {
                    continue;
                };
                let Some(last) = block
                    .items
                    .clone()
                    .rev()
                    .find(|&k| b.kinds[k] == Kind::Instruction)
                else {
                    continue;
                };
                let n = to[last];
                let end = l.offsets.get(n + 1).copied().unwrap_or(l.size);
                let want = label_new(target).ok_or("fall-through target unplaced")?;
                let jumped = lowered.origins[fm
                    .sections
                    .iter()
                    .position(|x| x.section == f.section)
                    .unwrap()]
                .get(n + 1)
                .is_some_and(Option::is_none)
                    && l.kinds.get(n + 1) == Some(&Kind::Instruction);
                if jumped {
                    // (The jump goes to the target's label: as placed.)
                    let place = places2
                        .get(target.0 as usize)
                        .copied()
                        .flatten()
                        .ok_or("added jump's label unplaced")?
                        .1;
                    if place != want {
                        return Err(format!(
                            "seed {seed}: function {fi}: a jump to {place:#x}, not {want:#x}"
                        ));
                    }
                } else if end != want {
                    return Err(format!(
                        "seed {seed}: function {fi}: falls to {end:#x}, not {want:#x}"
                    ));
                }
                stats.fall_throughs += 1;
            }
        }
    }
    Ok(stats)
}
