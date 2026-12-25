//! Comparing two copies of a function whatever its instruction set: its
//! instructions with what they refer to left out (`turbonop_fingerprint`),
//! and then, place by place, what they refer to.

use std::cell::RefCell;

use turbonop_fingerprint::{Item, Resolve};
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
    let absolute: Vec<(u64, u64)> = s
        .slots_in(at, code.len() as u64)
        .iter()
        .filter_map(|p| Some((p.address, p.target?)))
        .collect();
    let referred = Referred::default();
    let base = s.is_pe().then_some(0);
    let item = turbonop_fingerprint::code(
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
    (item, referred.0.into_inner())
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

/// Compares the copies `x` (in `a`, at `ra`) and `y` (in `b`, at `rb`) of a
/// function: `None` if their instructions differ in more than what they
/// refer to, or those are certainly different places.
pub(crate) fn compare(
    (a, ma): (&Side<'_, '_>, Option<&Wasm<'_>>),
    ra: u64,
    x: &[u8],
    (b, mb): (&Side<'_, '_>, Option<&Wasm<'_>>),
    rb: u64,
    y: &[u8],
) -> Option<Same> {
    let (ix, px) = read(a, ma, ra, x);
    let (iy, py) = read(b, mb, rb, y);
    if ix.local != iy.local || px.len() != py.len() {
        return None;
    }
    let mut unnamed = false;
    for (&p, &q) in px.iter().zip(&py) {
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
            Some(false) => return None,
            None => match places::alike(a, p, b, q, 1) {
                Some(true) => {}
                Some(false) if !number => return None,
                _ => unnamed = true,
            },
        }
    }
    Some(if x == y && !unnamed {
        Same::Identical
    } else if unnamed {
        Same::Unnamed
    } else {
        Same::Moved
    })
}
