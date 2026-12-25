//! The functions and data, by name: which are the same, which differ only
//! where they refer to what moved, which really differ, which are folded,
//! or named, differently, and which one image lacks.

use std::collections::BTreeSet;

use turbonop_core::Arch;
use turbonop_debuginfo::bytecode_backend::BytecodeInfo;

use turbonop_references::clr::Compared as Il;

use crate::code::refers_elsewhere;
use crate::fields::{self, Same};
use crate::layout::hex;
use crate::masked::{self, Wasm};
use crate::names::{Named, Names};
use crate::places;
use crate::side::{Side, same_place};
use crate::{Options, Part, code};

pub(crate) fn functions(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    by_name(a, b, o, true)
}

pub(crate) fn data(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options) -> Part {
    by_name(a, b, o, false)
}

/// Two things of one name, one of each image: where each is, and its size.
#[derive(Clone, Copy, Debug)]
struct Pair {
    at: [u64; 2],
    size: [u64; 2],
}

impl Pair {
    fn new(x: &Named, y: &Named) -> Pair {
        Pair {
            at: [x.address, y.address],
            size: [x.size, y.size],
        }
    }
}

/// What two copies that differ only in that refer to.
enum Elsewhere {
    /// The place each refers to.
    Places(u64, u64),
    /// What each's IL names.
    Names([String; 2]),
}

/// How the two of a [`Pair`] compare.
struct Compared {
    same: Same,
    /// As long as each is found to be.
    size: [u64; 2],
    /// Where they differ, for one that does: the bytes there, and what they
    /// refer to there, if that is why.
    first: Option<(usize, String, String, Option<String>)>,
}

/// The two images, and what reading their code takes.
struct Images<'s, 'p, 'd, 'q, 'e> {
    a: &'s Side<'p, 'd>,
    b: &'s Side<'q, 'e>,
    wasm: (Option<Wasm<'d>>, Option<Wasm<'e>>),
    /// Whether what is compared is code.
    code: bool,
}

/// Whether what `s` names at `address` is a function, not data.
fn is_code(s: &Side<'_, '_>, address: u64) -> bool {
    let data = s.assembly.as_ref().is_some_and(|a| a.is_data(address));
    s.in_code(address) && !data
}

/// Whether `s` has code (or, not `code`, data) of its own at `address`: not
/// what an object only refers to, nor its lists of functions for control-flow
/// guard, whose numbers are places in its symbol table.
fn has(s: &Side<'_, '_>, address: u64, code: bool) -> bool {
    const LISTS: [&str; 4] = [".gfids", ".giats", ".gljmp", ".gehcont"];
    let listed = s.image.placement().is_some()
        && s.section_at(address)
            .is_some_and(|x| LISTS.iter().any(|l| x.name.starts_with(l)));
    !listed && !s.is_outside(address) && is_code(s, address) == code
}

fn by_name(a: &Side<'_, '_>, b: &Side<'_, '_>, o: &Options, code: bool) -> Part {
    let mut p = if code {
        Part::new("functions", "Functions, by name", o.rows)
    } else {
        Part::new("data", "Data, by name", o.rows)
    };
    if let Some(why) = nothing_to_compare(a, b) {
        p.not_compared = Some(why);
        return p;
    }
    p.note(format!("names from: {} | {}", a.all.source, b.all.source));
    let images = Images {
        a,
        b,
        wasm: (masked::module(a), masked::module(b)),
        code,
    };
    let (ma, mb) = (a.names.by_name(), b.names.by_name());
    let mut names: Vec<&str> = ma
        .iter()
        .filter(|(name, x)| {
            !is_structure(name)
                && mb.contains_key(*name)
                && x.first().is_some_and(|x| has(a, x.address, code))
        })
        .map(|(name, _)| *name)
        .collect();
    names.sort_unstable();
    let objects = [&a.all, &b.all].map(|n| n.objects.iter().map(String::as_str).collect());
    // Which of one image's places of a name is which of the other's.
    let paired = turbonop_par::map(&names, 256, |name| match (&ma[name][..], &mb[name][..]) {
        // (Comparing for equivalence, the first of each: every place must
        // be told the same, and several aren't told apart.)
        ([x, ..], [y, ..]) if o.equivalent => (vec![Pair::new(x, y)], Vec::new()),
        ([x], [y]) => (vec![Pair::new(x, y)], Vec::new()),
        (x, y) => images.assign(x, y, &objects),
    });
    let mut common: Vec<(&str, Pair)> = Vec::new();
    let mut only: Vec<String> = Vec::new();
    let mut lone = [0usize; 2];
    for (&name, (pairs, extra)) in names.iter().zip(&paired) {
        common.extend(pairs.iter().map(|&p| (name, p)));
        for &(side, n) in extra {
            lone[side] += 1;
            let (all, which) = if side == 0 {
                (&a.all, "a")
            } else {
                (&b.all, "b")
            };
            let object = all.object(n);
            only.push(format!(
                "{name}: {} | {} of that name; one ({}{}) only in {which}",
                ma[name].len(),
                mb[name].len(),
                object.map_or_else(String::new, |o| format!("{o}'s, ")),
                bytes(n.size)
            ));
        }
    }
    let folded = folded_apart(&mut p, &common, o);
    common.retain(|c| !folded.contains(c.0));
    // Names one has and the other doesn't (a map's statics, or what one
    // linker kept and the other didn't).
    let (fa, fb) = (a.all.by_name(), b.all.by_name());
    let (mut in_a, mut in_b) = (
        named_alone(a, &fa, &fb, o, code),
        named_alone(b, &fb, &fa, o, code),
    );
    let renames = if o.equivalent {
        Vec::new()
    } else {
        take_renamed(&images, &mut in_a, &mut in_b)
    };
    for (side, which, v) in [(0, "a", &in_a), (1, "b", &in_b)] {
        lone[side] += v.len();
        for n in v {
            only.push(if o.equivalent {
                format!("{}: only in {which}", n.name)
            } else {
                let size = if side == 0 {
                    a.extent(n.address, n.size)
                } else {
                    b.extent(n.address, n.size)
                };
                format!("{}: only in {which} ({})", n.name, bytes(size))
            });
        }
    }
    only.sort();
    let results = turbonop_par::map_balanced(&common, 64, |(name, p)| images.compare(name, p, o));
    let (mut identical, mut moved, mut padding, mut different, mut unnamed) =
        (0usize, 0usize, 0usize, 0usize, 0usize);
    for ((name, pair), r) in common.iter().zip(&results) {
        match r.same {
            Same::Identical => identical += 1,
            Same::Moved => moved += 1,
            Same::Padding => padding += 1,
            Same::Unnamed => unnamed += 1,
            Same::Different(_) => {
                different += 1;
                p.add_with(|| difference([&a.all, &b.all], name, [&ma[name], &mb[name]], pair, r));
            }
        }
    }
    if padding > 0 {
        p.add(format!(
            "{padding} differ only in the padding after them (int3, 0xCC, or zeros)"
        ));
    }
    let renamed = renames.len();
    for (x, y) in renames {
        p.add_with(|| format!("{x} | {y}: renamed"));
    }
    // Last, what one has and the other doesn't.
    for line in only {
        p.add(line);
    }
    let renamed = if renamed > 0 {
        format!("{renamed} renamed, ")
    } else {
        String::new()
    };
    let [only_a, only_b] = lone;
    p.note(format!(
        "{} names in both: {identical} identical, {moved} differ only where they refer to what moved, {padding} only in their padding, {unnamed} where they refer to what only one image names, {different} differ; {renamed}{only_a} only in a, {only_b} only in b",
        common.len()
    ));
    p
}

/// Why the two images' functions and data can't be compared by name, if they
/// can't.
fn nothing_to_compare(a: &Side<'_, '_>, b: &Side<'_, '_>) -> Option<String> {
    let which = match (a.all.list.is_empty(), b.all.list.is_empty()) {
        (true, true) => "neither image, nor anything given with it, names any",
        (true, false) => "a, and what was given with it, names none",
        (false, true) => "b, and what was given with it, names none",
        (false, false) if a.holds_code() && b.holds_code() => return None,
        (false, false) => {
            return Some(
                "a file of debug information, apart from its image, doesn't hold them".into(),
            );
        }
    };
    Some(format!(
        "{which} (--debug and --base-debug, or --map and --base-map, give names)"
    ))
}

/// Whether a name is the debug information's for one of the image's own
/// structures ("[PE Directory] Debug" and the like): other parts compare
/// those. Or for a function's entry in an object's exception table: it says
/// where the function is, and its unwind data, compared themselves.
fn is_structure(name: &str) -> bool {
    name.starts_with('[') || name.starts_with("function table entry of ")
}

/// What `s` alone names, of `mine` and the other image's names.
fn named_alone(
    s: &Side<'_, '_>,
    mine: &turbonop_hash::Map<&str, Vec<&Named>>,
    other: &turbonop_hash::Map<&str, Vec<&Named>>,
    o: &Options,
    code: bool,
) -> Vec<Named> {
    let mut v: Vec<Named> = mine
        .iter()
        .filter(|(name, x)| {
            !is_structure(name)
                && !other.contains_key(*name)
                && x.first().is_some_and(|x| has(s, x.address, code))
        })
        .flat_map(|(_, x)| if o.equivalent { &x[..1] } else { &x[..] })
        .map(|x| (*x).clone())
        .collect();
    v.sort_by(|x, y| (&x.name, x.address).cmp(&(&y.name, y.address)));
    v
}

/// Takes out of what each image alone names what has only been renamed: its
/// two names, sorted.
fn take_renamed(
    images: &Images<'_, '_, '_, '_, '_>,
    in_a: &mut Vec<Named>,
    in_b: &mut Vec<Named>,
) -> Vec<(String, String)> {
    let renamed = images.renamed(in_a, in_b);
    let name = |v: &[Named], at: u64| {
        v.iter()
            .filter(|n| n.address == at)
            .map(|n| n.name.as_str())
            .collect::<Vec<_>>()
            .join(" = ")
    };
    let mut renames: Vec<(String, String)> = renamed
        .iter()
        .map(|&(x, y)| (name(in_a, x), name(in_b, y)))
        .collect();
    renames.sort();
    let taken: [BTreeSet<u64>; 2] = [
        renamed.iter().map(|r| r.0).collect(),
        renamed.iter().map(|r| r.1).collect(),
    ];
    in_a.retain(|n| !taken[0].contains(&n.address));
    in_b.retain(|n| !taken[1].contains(&n.address));
    renames
}

/// A line of how the two copies of `name` at `pair` differ, `all` being each
/// image's places of that name.
fn difference(
    named: [&Names; 2],
    name: &str,
    all: [&[&Named]; 2],
    pair: &Pair,
    r: &Compared,
) -> String {
    let ([sa, sb], [ra, rb]) = (r.size, pair.at);
    // (Of several of one name, whose this one is.)
    let several = all.iter().any(|x| x.len() > 1);
    let object = |side: usize| {
        let n = all[side].iter().find(|n| n.address == pair.at[side])?;
        named[side].object(n)
    };
    let whose = match (several, object(0), object(1)) {
        (true, Some(x), Some(y)) if x == y => format!(" ({x})"),
        (true, Some(x), Some(y)) => format!(" ({x} | {y})"),
        _ => String::new(),
    };
    match &r.first {
        Some((at, x, y, refers)) if sa == sb => {
            let refers = refers
                .as_ref()
                .map_or_else(String::new, |r| format!("; {r}"));
            format!(
                "{name}{whose}: contents differ ({sa:#x} bytes at {ra:#x} | {rb:#x}; from +{at:#x}: {x} | {y}{refers})"
            )
        }
        _ => format!("{name}{whose}: size {sa:#x} | {sb:#x}"),
    }
}

fn bytes(n: u64) -> String {
    format!("{n} byte{}", if n == 1 { "" } else { "s" })
}

/// Folding: names one image keeps at one address and the other apart, said
/// in `p` (it explains much of the rest), and returned: they aren't
/// compared copy by copy.
fn folded_apart<'n>(
    p: &mut Part,
    common: &[(&'n str, Pair)],
    o: &Options,
) -> turbonop_hash::Set<&'n str> {
    // (A name of several places isn't folded by its being at each.)
    let mut places: turbonop_hash::Map<&str, usize> = turbonop_hash::Map::default();
    for (name, _) in common {
        *places.entry(name).or_default() += 1;
    }
    let mut by_address = [
        turbonop_hash::Map::<u64, Vec<&'n str>>::default(),
        turbonop_hash::Map::default(),
    ];
    for &(name, pair) in common.iter().filter(|c| places[c.0] == 1) {
        for (of, at) in by_address.iter_mut().zip(pair.at) {
            of.entry(at).or_default().push(name);
        }
    }
    let mut folded = turbonop_hash::Set::default();
    for (side, which) in [(0usize, "a"), (1, "b")] {
        let mut groups: Vec<&Vec<&'n str>> =
            by_address[side].values().filter(|g| g.len() > 1).collect();
        groups.sort();
        let place: turbonop_hash::Map<&str, u64> = by_address[1 - side]
            .iter()
            .flat_map(|(&at, names)| names.iter().map(move |n| (*n, at)))
            .collect();
        for g in groups {
            let apart: BTreeSet<u64> = g.iter().filter_map(|n| place.get(n).copied()).collect();
            if apart.len() < 2 {
                continue;
            }
            folded.extend(g.iter().copied());
            p.add_with(|| {
                // (All of them where every difference is asked for.)
                let shown = if o.rows == usize::MAX { g.len() } else { 3 };
                format!(
                    "folded in {which} only: {}{} ({} names, at {} places in the other)",
                    g.iter()
                        .take(shown)
                        .copied()
                        .collect::<Vec<_>>()
                        .join(" = "),
                    if g.len() > shown { " = ..." } else { "" },
                    g.len(),
                    apart.len()
                )
            });
        }
    }
    folded
}

/// The most places of one name told apart by their contents.
const MOST_ALIKE: usize = 32;

impl Images<'_, '_, '_, '_, '_> {
    /// Which of a name's places in one image, `x`, is which of its places in
    /// the other, `y`: those of one object, then those with the same
    /// contents, then the rest in order (each link's, by address); and those
    /// left over, each with its side. `objects`: each image's.
    fn assign<'n>(
        &self,
        x: &[&'n Named],
        y: &[&'n Named],
        objects: &[turbonop_hash::Set<&str>; 2],
    ) -> (Vec<Pair>, Vec<(usize, &'n Named)>) {
        let mut pairs = Vec::new();
        let mut left: Vec<&Named> = Vec::new();
        let mut free: Vec<&Named> = y.to_vec();
        // (An object of this name alone, on both sides, and with one of the
        // name each.)
        type ByObject<'o, 'n> = turbonop_hash::Map<&'o str, Vec<&'n Named>>;
        fn by_object<'o, 'n>(s: &'o Side<'_, '_>, list: &[&'n Named]) -> ByObject<'o, 'n> {
            let mut of = ByObject::default();
            for &n in list {
                if let Some(object) = s.all.object(n) {
                    of.entry(object).or_default().push(n);
                }
            }
            of
        }
        let (of_x, of_y) = (by_object(self.a, x), by_object(self.b, y));
        let its = |p: &Named| {
            let object = self.a.all.object(p)?;
            match (&of_x[object][..], &of_y.get(object)?[..]) {
                ([_], [q]) => Some(q.address),
                _ => None,
            }
        };
        let mut rest: Vec<&Named> = Vec::new();
        for &p in x {
            match its(p).and_then(|at| free.iter().position(|q| q.address == at)) {
                Some(i) => pairs.push(Pair::new(p, free.remove(i))),
                None => rest.push(p),
            }
        }
        for p in rest {
            let same = |q: &&Named| {
                matches!(
                    self.alike(p.name.as_str(), &Pair::new(p, q)).0,
                    Same::Identical | Same::Moved
                )
            };
            let found = (x.len() <= MOST_ALIKE && y.len() <= MOST_ALIKE)
                .then(|| free.iter().position(same))
                .flatten();
            match found {
                Some(i) => pairs.push(Pair::new(p, free.remove(i))),
                None => left.push(p),
            }
        }
        // One whose object the other image has too, without it, isn't
        // another object's.
        let (lone_x, left): (Vec<&Named>, Vec<&Named>) = left.into_iter().partition(|p| {
            let object = self.a.all.object(p);
            object.is_some_and(|o| objects[1].contains(o) && !of_y.contains_key(o))
        });
        let (lone_y, free): (Vec<&Named>, Vec<&Named>) = free.into_iter().partition(|q| {
            let object = self.b.all.object(q);
            object.is_some_and(|o| objects[0].contains(o) && !of_x.contains_key(o))
        });
        let n = left.len().min(free.len());
        pairs.extend(left.iter().zip(&free).map(|(p, q)| Pair::new(p, q)));
        let extra = left[n..]
            .iter()
            .map(|&p| (0, p))
            .chain(free[n..].iter().map(|&q| (1, q)))
            .chain(lone_x.into_iter().map(|p| (0, p)))
            .chain(lone_y.into_iter().map(|q| (1, q)))
            .collect();
        (pairs, extra)
    }

    /// Which of `x`, names only `a` has, are the same as which of `y`, names
    /// only `b` has, but for their names: where each is. Only where one is
    /// like one other alone, and long enough for that to tell; of data, only
    /// constants (two variables aren't one for starting alike).
    fn renamed(&self, x: &[Named], y: &[Named]) -> Vec<(u64, u64)> {
        type Key = (u64, u64);
        let places = |s: &Side<'_, '_>, wasm: Option<&Wasm<'_>>, v: &[Named]| {
            let mut at: Vec<(u64, u64)> = v
                .iter()
                .map(|n| (n.address, s.extent(n.address, n.size)))
                .filter(|&(at, size)| size >= 8 && (self.code || s.is_constant(at)))
                .collect();
            at.sort_unstable();
            at.dedup_by_key(|n| n.0);
            let keys = turbonop_par::map_balanced(&at, 64, |&(at, size)| -> Option<Key> {
                let bytes = s.bytes(at, size);
                let own = if self.code {
                    match s.assembly.as_ref().and_then(|a| a.own(at)) {
                        Some(own) => own,
                        None => masked::own(s, wasm, at, &bytes),
                    }
                } else {
                    let mut own = bytes.into_owned();
                    let slots = blank(s, at, &mut own);
                    // (Nothing but zeros tells nothing.)
                    if slots == 0 && own.iter().all(|&c| c == 0) {
                        return None;
                    }
                    turbonop_fingerprint::data(&own, size, &[]).local
                };
                // (A WebAssembly function's size is its references' too.)
                Some((if wasm.is_some() { 0 } else { size }, own))
            });
            let mut of: turbonop_hash::Map<Key, Vec<Named>> = turbonop_hash::Map::default();
            for (&(address, size), key) in at.iter().zip(keys) {
                if let Some(key) = key {
                    of.entry(key).or_default().push(Named {
                        address,
                        size,
                        name: String::new(),
                        sized: true,
                        object: None,
                    });
                }
            }
            of
        };
        let in_a = places(self.a, self.wasm.0.as_ref(), x);
        let in_b = places(self.b, self.wasm.1.as_ref(), y);
        let mut out = Vec::new();
        for (key, xs) in &in_a {
            let Some(ys) = in_b.get(key) else { continue };
            if xs.len() > MOST_ALIKE || ys.len() > MOST_ALIKE {
                continue;
            }
            // (Each one's others.)
            let mut like = vec![Vec::new(); xs.len()];
            let mut liked = vec![0usize; ys.len()];
            for (i, p) in xs.iter().enumerate() {
                for (j, q) in ys.iter().enumerate() {
                    let same = self.alike("", &Pair::new(p, q)).0;
                    if matches!(same, Same::Identical | Same::Moved) {
                        like[i].push(j);
                        liked[j] += 1;
                    }
                }
            }
            for (i, js) in like.iter().enumerate() {
                if let [j] = js[..]
                    && liked[j] == 1
                {
                    out.push((xs[i].address, ys[j].address));
                }
            }
        }
        out.sort_unstable();
        out
    }

    /// Compares the two of `name`.
    fn compare(&self, name: &str, pair: &Pair, o: &Options) -> Compared {
        let (same, size, elsewhere) = self.alike(name, pair);
        let Same::Different(i) = same else {
            return Compared {
                same,
                size,
                first: None,
            };
        };
        let ([sa, sb], [ra, rb]) = (size, pair.at);
        let n = sa.min(sb);
        let (x, y) = (self.a.bytes(ra, n), self.b.bytes(rb, n));
        let shown = |v: &[u8]| hex(v.get(i..(i + 8).min(v.len())).unwrap_or(&[]));
        let refers = match elsewhere {
            Some(Elsewhere::Places(p, q)) => Some(format!(
                "refers to {} | {}",
                self.a.describe(p),
                self.b.describe(q)
            )),
            Some(Elsewhere::Names([p, q])) => Some(format!("names {p} | {q}")),
            None => o
                .equivalent
                .then(|| fields::refers_to(self.a, ra, &x, self.b, rb, &y, i))
                .flatten(),
        };
        Compared {
            same,
            size,
            first: Some((i, shown(&x), shown(&y), refers)),
        }
    }

    /// How the IL of two .NET assemblies' methods compares, by what its
    /// tokens name; none, if the two aren't that.
    fn il_alike(&self, pair: &Pair, size: [u64; 2]) -> Option<(Same, Option<Elsewhere>)> {
        let (a, b) = (self.a, self.b);
        let [ra, rb] = pair.at;
        let found = a.assembly.as_ref()?.compare(ra, b.assembly.as_ref()?, rb)?;
        Some(match found {
            Il::Same { named: false } => (Same::Unnamed, None),
            Il::Same { named: true } if a.bytes(ra, size[0]) == b.bytes(rb, size[1]) => {
                (Same::Identical, None)
            }
            Il::Same { named: true } => (Same::Moved, None),
            Il::Different { offset, names } => {
                (Same::Different(offset), names.map(Elsewhere::Names))
            }
        })
    }

    /// How the two of a pair named `name` compare, their sizes, and, if they
    /// differ only in what the same bytes refer to, where each refers.
    fn alike(&self, name: &str, pair: &Pair) -> (Same, [u64; 2], Option<Elsewhere>) {
        let (a, b) = (self.a, self.b);
        let [ra, rb] = pair.at;
        // A function's length from the unwind data, where it has one;
        // else no further than the next thing either image starts.
        let size = [a.extent(ra, pair.size[0]), b.extent(rb, pair.size[1])];
        let [sa, sb] = size;
        if self.code
            && let Some((same, elsewhere)) = self.il_alike(pair, size)
        {
            return (same, size, elsewhere);
        }
        let equivalent = a.through_stubs;
        let masked = |x: &[u8], y: &[u8]| {
            masked::compare(
                (a, self.wasm.0.as_ref()),
                ra,
                x,
                (b, self.wasm.1.as_ref()),
                rb,
                y,
            )
        };
        let found = |compared: Result<Same, masked::Difference>| match compared {
            Ok(same) => (same, None),
            Err(d) => (
                Same::Different(d.offset),
                d.places.map(|(p, q)| Elsewhere::Places(p, q)),
            ),
        };
        if self.code && a.image.wasm().is_some() {
            // (What moved may take more bytes to name.)
            let (x, y) = (a.bytes(ra, sa), b.bytes(rb, sb));
            let (same, elsewhere) = found(masked(&x, &y));
            return (same, size, elsewhere);
        }
        if let Some(same) = alike_by_name(self.code, a, ra, b, rb) {
            let (x, y) = (a.bytes(ra, sa), b.bytes(rb, sb));
            let same = match same {
                true if x == y => Same::Identical,
                true => Same::Moved,
                false => Same::Different(first(&x, &y)),
            };
            return (same, size, None);
        }
        // (Comparing for equivalence, a copy longer only by padding, an
        // extent found from the next name past an incremental link's
        // slack, is as long as the other.)
        let is_padding = |v: &[u8]| v.iter().all(|&c| c == 0xCC || c == 0);
        let padded_longer = equivalent
            && if sa > sb {
                is_padding(&a.bytes(ra + sb, sa - sb))
            } else {
                sb > sa && is_padding(&b.bytes(rb + sa, sb - sa))
            };
        if sa != sb && sa != 0 && sb != 0 && !padded_longer {
            return (Same::Different(0), size, None);
        }
        // (Past what either file has are zeros in both, a large variable's or
        // a damaged section's: the same, and nothing to decode.)
        let in_files = a.bytes_in_file(ra, sa).max(b.bytes_in_file(rb, sb));
        let n = sa.min(sb).min(in_files);
        let (x, y) = (a.bytes(ra, n), b.bytes(rb, n));
        let (x, y) = (&x[..], &y[..]);
        if equivalent {
            let same = if x == y {
                Same::Identical
            } else {
                by_instructions_and_fields(a, ra, x, b, rb, y)
            };
            return (same, size, None);
        }
        if !self.code {
            return (data_alike(name, a, ra, x, b, rb, y), size, None);
        }
        if x == y {
            return match refers_elsewhere(a, ra, b, rb, x) {
                Some((at, p, q)) => (Same::Different(at), size, Some(Elsewhere::Places(p, q))),
                None => (Same::Identical, size, None),
            };
        }
        let same = if matches!(a.arch(), Arch::X64 | Arch::Arm64) {
            if a.is_pe() {
                by_instructions_and_fields(a, ra, x, b, rb, y)
            } else {
                code::compare(a, ra, x, b, rb, y).unwrap_or(Same::Different(first(x, y)))
            }
        } else {
            // (IL holds no addresses: a number in it that looks like one isn't.)
            let by_fields =
                (a.is_pe() && a.arch() != Arch::Msil).then(|| fields::compare(a, ra, x, b, rb, y));
            match by_fields {
                Some(same) if !matches!(same, Same::Different(_)) => same,
                _ => {
                    let (same, elsewhere) = found(masked(x, y));
                    return (same, size, elsewhere);
                }
            }
        };
        (same, size, None)
    }
}

/// Whether two methods, or fields, of files of bytecode, or functions or
/// variables of LLVM bitcode, are the same: by what their instructions name,
/// or what they are declared to be, not by its number in each file's tables.
/// `None`, of anything else.
fn alike_by_name(code: bool, a: &Side<'_, '_>, ra: u64, b: &Side<'_, '_>, rb: u64) -> Option<bool> {
    if let (Some(x), Some(y)) = (&a.bitcode, &b.bitcode) {
        return Some(x.get(&ra)?.local == y.get(&rb)?.local);
    }
    let (x, y) = (a.bytecode?, b.bytecode?);
    if code {
        let of = |info, at| turbonop_references::bytecode::code(info, at);
        return Some(of(x, ra)?.local == of(y, rb)?.local);
    }
    let field = |info: &BytecodeInfo<'_>, at: u64| {
        let all = &info.contents().fields;
        let i = all.binary_search_by_key(&at, |f| f.addr).ok()?;
        Some((all[i].descriptor.clone(), all[i].access))
    };
    Some(field(x, ra)? == field(y, rb)?)
}

/// Where two copies first differ.
fn first(x: &[u8], y: &[u8]) -> usize {
    x.iter().zip(y).position(|(p, q)| p != q).unwrap_or(0)
}

/// Compares two copies whose bytes differ by their instructions where they
/// decode; else by bytes. (Where the instructions differ, the fields may
/// still explain it: a switch's table after its code holds the RVAs of the
/// function's own labels, which don't decode as instructions.)
fn by_instructions_and_fields(
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
) -> Same {
    match code::compare(a, ra, x, b, rb, y) {
        // (The instructions explained up to `i`; the fields may explain the
        // rest (a switch's table after the code), or the whole. Neither:
        // from the later place, past what one or the other explained.)
        Some(Same::Different(i)) => {
            // (From a little before, as wide as a field: where the
            // instructions stop may be inside a table's entry, its start
            // decoded as an instruction.)
            let from = i.saturating_sub(7);
            let k = from as u64;
            match fields::compare(a, ra + k, &x[from..], b, rb + k, &y[from..]) {
                Same::Different(_) => match fields::compare(a, ra, x, b, rb, y) {
                    Same::Different(j) => Same::Different(i.max(j)),
                    explained => explained,
                },
                Same::Identical => Same::Moved,
                explained => explained,
            }
        }
        Some(same) => same,
        None => fields::compare(a, ra, x, b, rb, y),
    }
}

/// Zeroes the addresses the loader writes in `bytes`, `s`'s at `at`, and
/// says how many there are.
fn blank(s: &Side<'_, '_>, at: u64, bytes: &mut [u8]) -> usize {
    let slots = s.slots_in(at, bytes.len() as u64);
    for p in slots {
        let start = usize::try_from(p.address - at).unwrap_or(usize::MAX);
        let end = start.saturating_add(usize::from(p.width)).min(bytes.len());
        if let Some(field) = bytes.get_mut(start..end) {
            field.fill(0);
        }
    }
    slots.len()
}

/// Compares two copies of a datum: the addresses the loader writes there by
/// what they are the addresses of, and the rest by its bytes.
fn data_alike(
    name: &str,
    a: &Side<'_, '_>,
    ra: u64,
    x: &[u8],
    b: &Side<'_, '_>,
    rb: u64,
    y: &[u8],
) -> Same {
    let n = x.len().min(y.len()) as u64;
    let (sx, sy) = (a.slots_in(ra, n), b.slots_in(rb, n));
    if sx.is_empty() && sy.is_empty() {
        let vtable = a.image.wasm().is_some() && name.starts_with("vtable");
        return if vtable {
            fields::compare_table(a, ra, x, b, rb, y)
        } else {
            fields::compare(a, ra, x, b, rb, y)
        };
    }
    let into = |at: u64, from: u64| usize::try_from(at - from).unwrap_or(0);
    let mut unnamed = false;
    for i in 0..sx.len().max(sy.len()) {
        let (p, q) = match (sx.get(i), sy.get(i)) {
            (Some(p), Some(q)) if p.address - ra == q.address - rb => (p, q),
            // (An address in one alone.)
            (Some(p), Some(q)) => {
                return Same::Different(into(p.address, ra).min(into(q.address, rb)));
            }
            (Some(p), None) => return Same::Different(into(p.address, ra)),
            (None, Some(q)) => return Same::Different(into(q.address, rb)),
            (None, None) => break,
        };
        let same = same_place(&a.slot_place(p), &b.slot_place(q))
            .or_else(|| places::alike(a, p.target?, b, q.target?, 1));
        match same {
            Some(true) => {}
            Some(false) => return Same::Different(into(p.address, ra)),
            None => unnamed = true,
        }
    }
    let (mut kx, mut ky) = (x.to_vec(), y.to_vec());
    blank(a, ra, &mut kx);
    blank(b, rb, &mut ky);
    match fields::compare(a, ra, &kx, b, rb, &ky) {
        Same::Identical | Same::Moved | Same::Unnamed if unnamed => Same::Unnamed,
        Same::Identical if x != y => Same::Moved,
        same => same,
    }
}
