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
use turbonop_xref::{Arch, CodeRef, Via};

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

/// Code: the function `[start, start + code.len())` in `arch`, with
/// `image_base` as for [`turbonop_xref::scan_image`], and `absolute`
/// the addresses its instructions hold that relocations name (32-bit x86:
/// each one's slot and the address there), sorted by slot.
pub fn code(
    arch: Arch,
    mode: turbonop_isa_code::Mode,
    code: &[u8],
    start: u64,
    image_base: Option<u64>,
    absolute: &[(u64, u64)],
    resolve: &impl Resolve,
) -> Item {
    let mut refs = Vec::new();
    // (Every instruction set on the interface: once, over its traits; with
    // the instructions that hold an address's parts.)
    if let Some(isa) = turbonop_isa_code::isa(arch, mode, start) {
        let mut parts = Vec::new();
        turbonop_xref::scan_parts(
            arch,
            mode,
            code,
            start,
            image_base,
            0,
            &turbonop_xref::Memory::NONE,
            &mut refs,
            &mut parts,
        );
        // (`None`: an instruction set without every capability, which
        // the generic scan doesn't read either.)
        if let Some(item) = isa.visit(generic::Code {
            code,
            start,
            refs: &refs,
            parts: &parts,
            absolute,
            resolve,
        }) {
            return item;
        }
    }
    turbonop_xref::scan_image(arch, mode, code, start, image_base, &mut refs);
    let end = start.saturating_add(code.len() as u64);
    let mut item = Item::default();
    let mut h = hasher(b'c');
    // What an address the code uses is: a place in the function, or a
    // reference to another node.
    let target = |h: &mut FxHasher, to: u64, via: Via, item: &mut Item| {
        if (start..end).contains(&to) {
            h.write_u8(1);
            h.write_u64(to - start);
            return;
        }
        let node = match via {
            Via::Call | Via::Jump => resolve.node_starting_at(to),
            // (An address used any other way: where it falls.)
            _ => resolve.node_at(to),
        };
        match node {
            Some(n) => {
                h.write_u8(2);
                item.refs.push(n);
            }
            None => h.write_u8(3),
        }
    };
    let mut r = 0;
    match arch {
        Arch::Arm => {
            let mut at = 0usize;
            for (off, inst) in thumb(code) {
                at = off + usize::from(inst.size());
                let pc = start.saturating_add(off as u64);
                let mine = take_refs(&refs, &mut r, pc);
                // (What holds an address, PC-relative or built, is left
                // out: its encoding and registers are the instruction.)
                if addresses(&inst) || !mine.is_empty() {
                    h.write(inst.encoding().name().as_bytes());
                    arm32_registers(&mut h, &inst);
                } else {
                    h.write_u32(inst.word());
                }
                for c in mine {
                    target(&mut h, c.to, c.via, &mut item);
                }
            }
            // (Then what isn't code: a literal pool, as it is.)
            h.write(code.get(at..).unwrap_or_default());
        }
        // (Code no decoder reads: its bytes, as they are.)
        _ => h.write(code),
    }
    h.write_usize(code.len());
    item.local = h.finish();
    item
}

/// 32-bit ARM Thumb-2 code's instructions, with their offsets, to the
/// first that doesn't decode.
fn thumb(code: &[u8]) -> impl Iterator<Item = (usize, turbonop_arm32::EncodedInstruction)> + '_ {
    let half = |at: usize| {
        code.get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
    };
    let mut at = 0usize;
    std::iter::from_fn(move || {
        let first = half(at)?;
        let second = if turbonop_arm32::is_t32_wide(first) {
            Some(half(at + 2)?)
        } else {
            None
        };
        let i = turbonop_arm32::decode_t32(first, second)?;
        let off = at;
        at += usize::from(i.size());
        Some((off, i))
    })
}

/// Whether a 32-bit ARM instruction holds (part of) an address: a
/// branch's or literal's offset, `ADR`'s, or `MOVW`'s and `MOVT`'s halves.
fn addresses(i: &turbonop_arm32::EncodedInstruction) -> bool {
    let n = i.encoding().name();
    n.starts_with("B_")
        || n.starts_with("BL_i")
        || n.starts_with("CBZ")
        || n.starts_with("CBNZ")
        || n.starts_with("LDR_l")
        || n.starts_with("ADR")
        || n == "MOV_i_T3"
        || n.starts_with("MOVT")
}

/// A 32-bit ARM instruction's registers (its `Rd`, `Rn`, `Rt`, and `Rm`
/// fields), into `h`.
fn arm32_registers(h: &mut FxHasher, i: &turbonop_arm32::EncodedInstruction) {
    for name in ["Rd", "Rdn", "Rn", "Rt", "Rm"] {
        h.write_u32(i.field(name).unwrap_or(u32::MAX));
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
/// - 32-bit ARM (Thumb-2): each instruction's operation (its encoding less
///   the encoding's number: `ADD_i_T1` and `ADD_i_T3` alike, 16 bits wide
///   or 32), and its registers.
/// - RISC-V: each instruction's operation (a compressed one's full form's:
///   `c.addi` and `addi` alike) and its registers.
pub fn shape(arch: Arch, mode: turbonop_isa_code::Mode, code: &[u8]) -> Option<u64> {
    if let Some(isa) = turbonop_isa_code::isa(arch, mode, 0)
        && let Some((shape, count)) = isa.visit(generic::Shape { code })
    {
        let mut h = hasher(b's');
        h.write_u64(shape);
        h.write_usize(count);
        return Some(h.finish());
    }
    if arch != Arch::Arm {
        return None;
    }
    let mut h = hasher(b's');
    let mut count = 0usize;
    for (_, inst) in thumb(code) {
        let n = inst.encoding().name();
        // (`ADD_i_T3`: `ADD_i`.)
        let op = n.rsplit_once('_').map_or(n, |(op, _)| op);
        h.write(op.as_bytes());
        arm32_registers(&mut h, &inst);
        count += 1;
    }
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
