//! Code's local hash and shape, for every instruction set on
//! [`turbonop_isa`]'s interface: once, over its traits.
//!
//! An instruction is its opcode and its operands in the common form; what
//! depends on where the code is, or on what it refers to, is left out: a
//! branch's target (its offset in the function, or a reference), an
//! address (a reference), and the bits of an instruction that hold an
//! address's part (an upper part, its completion, a GOT entry's load: as
//! [`turbonop_xref::scan_parts`] finds them), whose immediates and
//! displacements aren't hashed.

use std::hash::Hasher;

use rustc_hash::FxHasher;
use turbonop_isa::{Base, Operand, Register};
use turbonop_isa_any::{Capabilities, Visit};
use turbonop_xref::{CodeRef, Via};

use crate::{Item, Resolve, Step};

/// A register: its storage and the bits of it.
fn register<R: Register>(h: &mut FxHasher, r: R) {
    h.write_u16(r.storage().unwrap_or(u16::MAX));
    let bits = r.bits();
    h.write_u8(u8::try_from(bits.offset).unwrap_or(u8::MAX));
    h.write_u8(u8::try_from(bits.width).unwrap_or(u8::MAX));
}

/// An operand; if `masked` (its instruction holds part of an address),
/// without its immediates and displacements.
fn operand<R: Register>(h: &mut FxHasher, o: Operand<R>, masked: bool, function: (u64, u64)) {
    match o {
        Operand::Register(r, access) => {
            h.write_u8(b'r');
            register(h, r);
            h.write_u8(
                u8::from(access.reads())
                    | u8::from(access.writes()) << 1
                    | u8::from(access.may_read()) << 2
                    | u8::from(access.may_write()) << 3,
            );
        }
        Operand::Immediate(i) => {
            h.write_u8(b'i');
            if !masked {
                h.write_i64(i.value);
            }
        }
        // (A target in the function: its offset; elsewhere, a reference.)
        Operand::Target(t) => {
            h.write_u8(b't');
            if (function.0..function.1).contains(&t) {
                h.write_u64(t - function.0);
            }
        }
        Operand::Address(_) => h.write_u8(b'a'),
        Operand::Memory(m) => {
            h.write_u8(b'm');
            match m.base {
                Base::Register(r) => register(h, r),
                Base::Pc => h.write_u8(b'p'),
                Base::None => h.write_u8(b'n'),
                Base::Stack(k) => h.write_u8(k),
                Base::Unknown => h.write_u8(b'?'),
            }
            if let Some(x) = m.index {
                register(h, x.register);
                h.write_u8(x.shift);
            }
            if !masked && m.base != Base::Pc {
                h.write_i64(m.displacement);
            }
            h.write_u32(m.size.unwrap_or(0));
        }
        _ => h.write_u8(b'o'),
    }
}

/// Code's local hash (see [`crate::code`]), as one instruction set reads
/// it: its references `refs` (in order) and the instructions holding an
/// address's parts `parts` (sorted); `absolute`, the addresses
/// relocations name in it (each one's slot, and its address).
pub(crate) struct Code<'a, N> {
    pub code: &'a [u8],
    pub start: u64,
    pub refs: &'a [CodeRef],
    pub parts: &'a [turbonop_xref::Part],
    pub absolute: &'a [(u64, u64)],
    /// What the words among the code (32-bit ARM's jump tables') are more
    /// than addresses here, if they are one's; and whether they're
    /// big-endian.
    pub words: (u64, bool),
    pub resolve: &'a N,
    /// What was read so far, after each instruction, if that is wanted.
    pub steps: Option<&'a mut Vec<Step>>,
}

impl<N: Resolve> Visit for Code<'_, N> {
    type Output = Item;

    fn visit<I: Capabilities>(self, isa: &I) -> Item {
        let Code {
            code,
            start,
            refs,
            parts,
            absolute,
            words: (bias, big),
            resolve,
            mut steps,
        } = self;
        let end = start.saturating_add(code.len() as u64);
        let mut item = Item::default();
        let mut h = crate::hasher(b'c');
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
        let cx = isa.context(code, start);
        let (mut r, mut a) = (0, 0);
        let mut at = 0usize;
        // The words in it that hold (part of) an address.
        let mut words: Vec<u64> = Vec::new();
        while at < code.len() {
            if let Some(steps) = &mut steps {
                steps.push(Step {
                    start: at,
                    before: h.clone().finish(),
                    refs: item.refs.len(),
                });
            }
            let pc = start.saturating_add(at as u64);
            // (32-bit ARM's literals and jump tables: as they are, but for
            // the words that hold an address, or the way to one.)
            if let Some(end) = isa.data_end(&cx, pc) {
                let size = usize::try_from(end.wrapping_sub(pc)).unwrap_or(usize::MAX);
                let size = size.clamp(1, code.len() - at);
                h.write_u8(0xFE);
                for (k, w) in code[at..at + size].chunks(4).enumerate() {
                    // (A jump table's word, a place in the function.)
                    let within = w.first_chunk::<4>().and_then(|&w| {
                        let w = if big {
                            u32::from_be_bytes(w)
                        } else {
                            u32::from_le_bytes(w)
                        };
                        let offset = u64::from(w).checked_sub(bias)?.checked_sub(start)?;
                        (offset < code.len() as u64).then_some(offset)
                    });
                    if words.contains(&(pc + 4 * k as u64)) {
                        h.write_u8(0xFD);
                    } else if let Some(offset) = within {
                        h.write_u8(0xFC);
                        h.write_u64(offset);
                    } else {
                        h.write(w);
                    }
                }
                at += size;
                continue;
            }
            let Ok(i) = isa.decode(&cx, &code[at..], pc) else {
                // (What isn't code: a literal pool, as it is.)
                h.write_u8(0xFF);
                h.write(&code[at..]);
                break;
            };
            let next = pc + I::len(&i) as u64;
            let mine = crate::take_refs(refs, &mut r, pc);
            let first = a;
            while a < absolute.len() && absolute[a].0 < next {
                a += 1;
            }
            let abs = &absolute[first..a];
            // (A reference to nothing, from an instruction with nothing
            // PC-relative, is a constant (x86-64's `mov rax, imm64` taken
            // for an absolute address): hashed as it is.)
            let pc_relative = isa.operands(&cx, &i, pc).any(|o| {
                matches!(o, Operand::Target(_) | Operand::Address(_))
                    || matches!(o, Operand::Memory(m) if m.base == Base::Pc)
            });
            let resolves = |c: &CodeRef| {
                (start..end).contains(&c.to)
                    || match c.via {
                        Via::Call | Via::Jump => resolve.node_starting_at(c.to).is_some(),
                        _ => resolve.node_at(c.to).is_some(),
                    }
            };
            let mine = if pc_relative || mine.iter().any(resolves) {
                mine
            } else {
                &[]
            };
            // (Its bits hold part of an address: from the PC or the
            // function's, or one that refers to something.)
            let part = {
                let k = parts.partition_point(|p| p.instruction < pc);
                parts[k..]
                    .iter()
                    .take_while(|p| p.instruction == pc)
                    .any(|p| {
                        p.relative
                            || (start..end).contains(&p.to)
                            || resolve.node_at(p.to).is_some()
                    })
            };
            let masked = !mine.is_empty() || !abs.is_empty() || part;
            if part {
                words.extend(isa.memory_accesses(&cx, &i, pc).filter_map(|m| {
                    let at = m.displacement.cast_unsigned();
                    let own = m.base == Base::Pc && m.index.is_none() && m.size == Some(4);
                    (own && (start..end).contains(&at)).then_some(at)
                }));
            }
            h.write_u32(turbonop_isa::Opcode::index(I::opcode(&i)));
            for o in isa.operands(&cx, &i, pc) {
                operand(&mut h, o, masked, (start, end));
            }
            for c in mine {
                target(&mut h, c.to, c.via, &mut item);
            }
            for &(_, to) in abs {
                target(&mut h, to, Via::Address, &mut item);
            }
            at += I::len(&i).max(1);
        }
        h.write_usize(code.len());
        item.local = h.finish();
        item
    }
}

/// Code's shape (see [`crate::shape`]), as one instruction set reads it:
/// each instruction's mnemonic (its operation, whatever its widths) and its
/// operands' kinds and registers (by storage); no constant,
/// displacement, size, or address.
pub(crate) struct Shape<'a> {
    pub code: &'a [u8],
}

impl Visit for Shape<'_> {
    type Output = (u64, usize);

    fn visit<I: Capabilities>(self, isa: &I) -> (u64, usize) {
        let code = self.code;
        let mut h = crate::hasher(b's');
        let cx = isa.context(code, 0);
        let mut count = 0;
        let mut at = 0usize;
        while at < code.len() {
            if let Some(end) = isa.data_end(&cx, at as u64) {
                at = usize::try_from(end).unwrap_or(usize::MAX).max(at + 1);
                continue;
            }
            let Ok(i) = isa.decode(&cx, &code[at..], at as u64) else {
                h.write_u8(0xFF);
                break;
            };
            h.write(turbonop_isa::Opcode::mnemonic(I::opcode(&i)).as_bytes());
            for o in isa.operands(&cx, &i, at as u64) {
                match o {
                    Operand::Register(r, _) => {
                        h.write_u8(b'r');
                        h.write_u16(r.storage().unwrap_or(u16::MAX));
                    }
                    Operand::Immediate(_) => h.write_u8(b'i'),
                    Operand::Memory(m) => {
                        h.write_u8(b'm');
                        if let Base::Register(r) = m.base {
                            h.write_u16(r.storage().unwrap_or(u16::MAX));
                        }
                        if let Some(x) = m.index {
                            h.write_u16(x.register.storage().unwrap_or(u16::MAX));
                        }
                    }
                    // (A branch's target, an address: one kind.)
                    Operand::Target(_) | Operand::Address(_) => h.write_u8(b'l'),
                    _ => h.write_u8(b'?'),
                }
            }
            count += 1;
            at += I::len(&i).max(1);
        }
        (h.finish(), count)
    }
}
