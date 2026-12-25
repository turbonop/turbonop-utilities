//! Comparing two copies of a function whatever its instruction set: its
//! instructions with what they refer to left out (`turbonop_fingerprint`),
//! and then, place by place, what they refer to.

use std::cell::RefCell;

use turbonop_fingerprint::{Item, Resolve, Step};
use turbonop_image::WASM_MEMORY;
use turbonop_references::wasm_fingerprint;

use crate::fields::Same;
use crate::places;
use crate::side::{Side, same_place};

/// The places a function refers to, in the order it does.
#[derive(Default)]
struct Referred(RefCell<Vec<u64>>);

impl Referred {
    fn add(&self, address: u64) -> Option<u32> {
        let mut all = self.0.borrow_mut();
        let n = u32::try_from(all.len()).ok()?;
        all.push(address);
        Some(n)
    }
}

impl Resolve for Referred {
    fn node_at(&self, address: u64) -> Option<u32> {
        self.add(address)
    }

    fn node_starting_at(&self, address: u64) -> Option<u32> {
        self.add(address)
    }
}

/// The same, of a WebAssembly function: its numbers may be addresses.
struct Numbers<'s, 'p, 'd> {
    side: &'s Side<'p, 'd>,
    referred: Referred,
}

impl wasm_fingerprint::Places for Numbers<'_, '_, '_> {
    fn function(&self, address: u64) -> Option<u32> {
        self.referred.add(address)
    }

    fn data(&self, address: u64) -> Option<(u32, u64)> {
        // (In a data segment, or in what a name says is a variable.)
        let there = self.side.section_at(address).is_some() || self.side.all.at(address).is_some();
        there
            .then(|| self.referred.add(address))
            .flatten()
            .map(|n| (n, 0))
    }
}

/// A module's functions, as [`compare`] reads them.
pub(crate) type Wasm<'d> = wasm_fingerprint::Module<'d>;

/// What `s`'s WebAssembly functions are read with, of a module.
pub(crate) fn module<'d>(s: &Side<'_, 'd>) -> Option<Wasm<'d>> {
    s.image.wasm().map(wasm_fingerprint::Module::new)
}

/// The function at `at` whose bytes are `code`: its fingerprint, and the
/// places it refers to.
fn read(s: &Side<'_, '_>, wasm: Option<&Wasm<'_>>, at: u64, code: &[u8]) -> (Item, Vec<u64>) {
    if let Some(m) = wasm {
        let names = Numbers {
            side: s,
            referred: Referred::default(),
        };
        let item = m.code_at(at, code, &names);
        return (item, names.referred.0.into_inner());
    }
    read_code(s, at, code, turbonop_fingerprint::code)
}

/// The function's instructions one by one, as [`read`] reads them.
fn steps(s: &Side<'_, '_>, at: u64, code: &[u8]) -> Vec<Step> {
    read_code(s, at, code, turbonop_fingerprint::steps).0
}

/// How `turbonop_fingerprint` reads code: [`turbonop_fingerprint::code`],
/// or [`turbonop_fingerprint::steps`].
type Reader<T> = fn(
    turbonop_xref::Arch,
    turbonop_xref::Mode,
    &[u8],
    u64,
    Option<u64>,
    u64,
    &[(u64, u64)],
    &turbonop_xref::Memory<'_>,
    &Referred,
) -> T;

/// What `reader` makes of the function at `at`, and the places it refers to.
fn read_code<T>(s: &Side<'_, '_>, at: u64, code: &[u8], reader: Reader<T>) -> (T, Vec<u64>) {
    let absolute: Vec<(u64, u64)> = s
        .slots_in(at, code.len() as u64)
        .iter()
        .filter_map(|p| Some((p.address, p.target?)))
        .collect();
    let referred = Referred::default();
    let base = s.is_pe().then_some(0);
    let read = reader(
        s.arch(),
        s.mode(),
        code,
        s.code_entry(at),
        base,
        s.code_bias(),
        &absolute,
        &turbonop_xref::Memory {
            got: &|slot| s.got_entry(slot),
            literal: &|_| None,
        },
        &referred,
    );
    (read, referred.0.into_inner())
}

/// What the function at `at` does, whatever it refers to: a hash.
pub(crate) fn own(s: &Side<'_, '_>, wasm: Option<&Wasm<'_>>, at: u64, code: &[u8]) -> u64 {
    let of_bytecode = s
        .bytecode
        .and_then(|info| turbonop_references::bytecode::code(info, at));
    let of_bitcode = || s.bitcode.as_ref()?.get(&at).cloned();
    match of_bytecode.or_else(of_bitcode) {
        Some(item) => item.local,
        None => read(s, wasm, at, code).0.local,
    }
}

/// Where two copies of a function first differ: how far into them, and, if
/// they differ in what the same instruction refers to, the place in each.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Difference {
    pub offset: usize,
    pub places: Option<(u64, u64)>,
}

/// The first byte `x` and `y` differ in.
fn different_byte(x: &[u8], y: &[u8]) -> usize {
    x.iter().zip(y).position(|(p, q)| p != q).unwrap_or(0)
}

/// Where the instruction that refers to a function's `i`th place starts.
fn of_reference(steps: &[Step], i: usize) -> usize {
    let after = steps.partition_point(|s| s.refs <= i);
    steps[..after].last().map_or(0, |s| s.start)
}

/// The first instruction in which copies whose instructions differ do: not
/// one that only refers to what moved, whose bytes may differ too.
fn first(a: &Side<'_, '_>, ra: u64, x: &[u8], b: &Side<'_, '_>, rb: u64, y: &[u8]) -> Difference {
    let offset = match (a.image.wasm(), b.image.wasm()) {
        (None, None) => {
            let (sx, sy) = (steps(a, ra, x), steps(b, rb, y));
            let alike = sx.iter().zip(&sy).take_while(|(p, q)| p == q).count();
            // (The step whose `before` is another's: the one before it is
            // where they differ. Both of one length and alike to the last:
            // that one.)
            sx[..alike].last().map(|s| s.start)
        }
        _ => None,
    };
    Difference {
        offset: offset.unwrap_or_else(|| different_byte(x, y)),
        places: None,
    }
}

/// Compares the copies `x` (in `a`, at `ra`) and `y` (in `b`, at `rb`) of a
/// function: an error, where they first differ, if their instructions differ
/// in more than what they refer to, or those are certainly different places.
pub(crate) fn compare(
    (a, ma): (&Side<'_, '_>, Option<&Wasm<'_>>),
    ra: u64,
    x: &[u8],
    (b, mb): (&Side<'_, '_>, Option<&Wasm<'_>>),
    rb: u64,
    y: &[u8],
) -> Result<Same, Difference> {
    let (ix, px) = read(a, ma, ra, x);
    let (iy, py) = read(b, mb, rb, y);
    if ix.local != iy.local || px.len() != py.len() {
        return Err(first(a, ra, x, b, rb, y));
    }
    let mut unnamed = false;
    for (i, (&p, &q)) in px.iter().zip(&py).enumerate() {
        // (In the instruction that refers to its `i`th place.)
        let elsewhere = || Difference {
            offset: match ma {
                Some(_) => different_byte(x, y),
                None => of_reference(&steps(a, ra, x), i),
            },
            places: Some((p, q)),
        };
        // (What a WebAssembly function adds an address to may be a number:
        // the same one, then, if it is no address.)
        let number = p == q && p >= WASM_MEMORY && a.image.wasm().is_some();
        let (np, nq) = (a.named(p), b.named(q));
        // (Outside both images, the same address: a weak function's that
        // nothing defines.)
        let outside = p == q && np.is_none() && nq.is_none() && !number;
        match same_place(&np, &nq) {
            Some(true) => {}
            Some(false) if outside => {}
            Some(false) if number => unnamed = true,
            Some(false) => return Err(elsewhere()),
            None => match places::alike(a, p, b, q, 1) {
                Some(true) => {}
                Some(false) if !number => return Err(elsewhere()),
                _ => unnamed = true,
            },
        }
    }
    Ok(if x == y && !unnamed {
        Same::Identical
    } else if unnamed {
        Same::Unnamed
    } else {
        Same::Moved
    })
}
