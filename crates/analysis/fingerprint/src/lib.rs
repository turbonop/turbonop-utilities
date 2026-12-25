//! Fingerprints: for each function and datum of an image, a value that is
//! the same for two that do the same thing and refer to things that are
//! the same, wherever each is.
//!
//! Each node starts from a local hash ([`code`], [`data`], [`named`]) and
//! the ordered list of nodes it refers to. Code's local hash is of its
//! instructions with every address masked out: a branch within the
//! function counts as its offset from the function's start; anything else
//! it refers to (a call's target, the data an operand reaches) is a
//! reference, in the order the code makes them (RISC-V's `AUIPC`, and
//! the `LUI` an address is built on, count by their registers alone).
//! Data's is of its bytes with
//! its pointers masked out, which are its references. What is known by its
//! name (an import) is its name.
//!
//! [`refine`] then gives each node a class: its local hash and its
//! references' classes, in order, rehashed until the classes stop
//! splitting. Two functions identical but for their callees get different
//! classes unless the callees' classes are the same; cycles (recursion)
//! need no special case. This is how linkers fold identical code (lld's
//! ICF), and it makes the classes comparable across images: nothing in
//! them depends on an address.

#![warn(missing_docs)]

mod generic;

#[cfg(test)]
use turbonop_global_alloc as _;

use std::hash::Hasher;

use rustc_hash::FxHasher;
use turbonop_xref::{Arch, CodeRef};

/// A node's local hash and what it refers to (node indexes, in order).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Item {
    /// The hash of its own bytes (references masked out).
    pub local: u64,
    /// The nodes it refers to, in order.
    pub refs: Vec<u32>,
}

/// Where an address is, for [`code`] and [`data`]: in another node, or in
/// none known.
pub trait Resolve {
    /// The node `address` is in (an address code computes or accesses).
    fn node_at(&self, address: u64) -> Option<u32>;
    /// The node starting at `address` (a call's or branch's target).
    fn node_starting_at(&self, address: u64) -> Option<u32>;
}

/// An instruction of a function, as [`steps`] reads them (or data among
/// them): where it is, and what comes before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Its offset in the function.
    pub start: usize,
    /// The hash of everything before it, as [`Item::local`] is of it all:
    /// two copies whose instructions are alike up to here have the same.
    pub before: u64,
    /// How many of [`Item::refs`] are of what comes before it.
    pub refs: usize,
}

fn hasher(tag: u8) -> FxHasher {
    let mut h = FxHasher::default();
    h.write_u8(tag);
    h
}

/// A datum known by its name (an imported function's address table entry,
/// say): its name alone.
pub fn named(name: &str) -> Item {
    let mut h = hasher(b'n');
    h.write(name.as_bytes());
    h.write_usize(name.len());
    Item {
        local: h.finish(),
        refs: Vec::new(),
    }
}

/// Data: its bytes (`bytes`, of a node `size` long; past `bytes`, zero),
/// with its pointers masked out: `pointers` are each pointer's offset,
/// width, and the node it points to (if any), in order.
pub fn data(bytes: &[u8], size: u64, pointers: &[(u64, u32, Option<u32>)]) -> Item {
    let mut h = hasher(b'd');
    h.write_u64(size);
    let mut at = 0usize;
    let mut refs = Vec::new();
    for &(offset, width, to) in pointers {
        let Ok(start) = usize::try_from(offset) else {
            break;
        };
        if start < at || start > bytes.len() {
            continue;
        }
        h.write(&bytes[at..start]);
        h.write_u8(0xFE);
        h.write_u32(width);
        match to {
            Some(n) => refs.push(n),
            None => h.write_u8(0xFD),
        }
        at = (start + width as usize).min(bytes.len());
    }
    h.write(&bytes[at.min(bytes.len())..]);
    Item {
        local: h.finish(),
        refs,
    }
}

/// Code: the function `[start, start + code.len())` in `arch` (32-bit
/// ARM's T32 code: `start`'s low bit set, as symbols say), with
/// `image_base` as for [`turbonop_xref::scan_image`], `bias` what the
/// absolute addresses 32-bit ARM's code builds are more than its image's
/// ([`turbonop_xref::scan_absolute`]'s), and `absolute` the addresses its
/// instructions hold that relocations name (32-bit x86: each one's slot
/// and the address there), sorted by slot. `memory`: what the image's GOT
/// entries hold (see [`turbonop_xref::scan_with`]): code that loads one uses
/// what it points to.
#[allow(clippy::too_many_arguments)]
pub fn code(
    arch: Arch,
    mode: turbonop_isa_code::Mode,
    code: &[u8],
    start: u64,
    image_base: Option<u64>,
    bias: u64,
    absolute: &[(u64, u64)],
    memory: &turbonop_xref::Memory<'_>,
    resolve: &impl Resolve,
) -> Item {
    read(
        arch, mode, code, start, image_base, bias, absolute, memory, resolve, None,
    )
}

/// [`code`]'s instructions one by one: where two copies of a function first
/// differ is where their steps do. Nothing for code no decoder here reads.
#[allow(clippy::too_many_arguments)]
pub fn steps(
    arch: Arch,
    mode: turbonop_isa_code::Mode,
    code: &[u8],
    start: u64,
    image_base: Option<u64>,
    bias: u64,
    absolute: &[(u64, u64)],
    memory: &turbonop_xref::Memory<'_>,
    resolve: &impl Resolve,
) -> Vec<Step> {
    let mut out = Vec::new();
    let steps = Some(&mut out);
    read(
        arch, mode, code, start, image_base, bias, absolute, memory, resolve, steps,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn read(
    arch: Arch,
    mode: turbonop_isa_code::Mode,
    code: &[u8],
    start: u64,
    image_base: Option<u64>,
    bias: u64,
    absolute: &[(u64, u64)],
    memory: &turbonop_xref::Memory<'_>,
    resolve: &impl Resolve,
    steps: Option<&mut Vec<Step>>,
) -> Item {
    // (Every instruction set with every capability: once, over its traits;
    // with the instructions that hold an address's parts.)
    if let Some(isa) = turbonop_isa_code::isa(arch, mode, start) {
        let (mut refs, mut parts) = (Vec::new(), Vec::new());
        turbonop_xref::scan_parts(
            arch,
            mode,
            code,
            start,
            image_base,
            if arch == Arch::Arm { bias } else { 0 },
            memory,
            &mut refs,
            &mut parts,
        );
        if let Some(item) = isa.visit(generic::Code {
            code: &turbonop_isa_code::little_endian(arch, mode, code, start),
            start: if arch == Arch::Arm { start & !1 } else { start },
            refs: &refs,
            parts: &parts,
            absolute,
            // (Read as the instructions are: see `little_endian`.)
            words: (bias, mode.big && !mode.arm_big_code),
            resolve,
            steps,
        }) {
            return item;
        }
    }
    // (Code no decoder reads so: its bytes, as they are.)
    let mut h = hasher(b'c');
    h.write(code);
    h.write_usize(code.len());
    Item {
        local: h.finish(),
        refs: Vec::new(),
    }
}

/// The references at `pc`, advancing `r` past them (`refs` is in
/// instruction order).
fn take_refs<'a>(refs: &'a [CodeRef], r: &mut usize, pc: u64) -> &'a [CodeRef] {
    while *r < refs.len() && refs[*r].from < pc {
        *r += 1;
    }
    let first = *r;
    while *r < refs.len() && refs[*r].from == pc {
        *r += 1;
    }
    &refs[first..*r]
}

/// A function's shape: its instructions with what makes one instantiation
/// of a template differ from another left out (every constant and
/// displacement, operand widths and scales, and what it refers to), so
/// that two of one shape differ only in constants, the sizes of what they
/// work on, or what they call: where the code is doesn't matter. `None`
/// for code no decoder here reads.
///
/// - x86: each instruction's operation (prefixes aside) and its operands'
///   kinds, with their registers' numbers but not their widths (`eax` and
///   `rax` alike, `xmm0` and `ymm0` alike).
/// - ARM64: each instruction's encoding less its width (`ADD_64_addsub_imm`
///   and `ADD_32_addsub_imm` alike), and its first two register fields.
/// - 32-bit ARM (A32 and T32): each instruction's operation (`adds` and
///   `adds.w` alike, 16 bits wide or 32), and its registers; the literals
///   and jump tables among them left out.
/// - RISC-V: each instruction's operation (a compressed one's full form's:
///   `c.addi` and `addi` alike) and its registers.
///
/// `start`: where the code is, which says only how 32-bit ARM's is read
/// (T32, if it's odd).
pub fn shape(arch: Arch, mode: turbonop_isa_code::Mode, code: &[u8], start: u64) -> Option<u64> {
    let start = if arch == Arch::Arm { start & 1 } else { 0 };
    let (shape, count) = turbonop_isa_code::isa(arch, mode, start)?.visit(generic::Shape {
        code: &turbonop_isa_code::little_endian(arch, mode, code, start),
    })?;
    let mut h = hasher(b's');
    h.write_u64(shape);
    h.write_usize(count);
    Some(h.finish())
}

/// The class of each item: its local hash and its references' classes,
/// rehashed until the number of classes stops growing (at most `rounds`
/// times). Each round's class includes the last's, so classes only split.
pub fn refine(items: &[Item], rounds: usize) -> Vec<u64> {
    let mut classes: Vec<u64> = items.iter().map(|i| i.local).collect();
    let mut count = distinct(&classes);
    for _ in 0..rounds {
        // (Each item's next class from this round's: on every core.)
        let next: Vec<u64> = turbonop_par::map_range(items.len(), 16 * 1024, |i| {
            let item = &items[i];
            let mut h = hasher(b'r');
            h.write_u64(classes[i]);
            h.write_usize(item.refs.len());
            for &r in &item.refs {
                h.write_u64(classes.get(r as usize).copied().unwrap_or(0));
            }
            h.finish()
        });
        let n = distinct(&next);
        classes = next;
        if n == count {
            break;
        }
        count = n;
    }
    classes
}

fn distinct(v: &[u64]) -> usize {
    let mut s: Vec<u64> = v.to_vec();
    turbonop_par::sort_by(&mut s, u64::cmp);
    s.dedup();
    s.len()
}

#[cfg(test)]
mod tests;
