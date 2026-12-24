//! A method's code.

use std::io::Write as _;

use super::{S, descriptor, string};
use crate::debug::DebugInfoItem;
use crate::{CodeItem, Dex, EncodedMethod, insn, text};

/// dexdump's `descriptorToDot`: `Ljava/lang/String;` as
/// `java.lang.String`, `[I` as `int[]`.
fn descriptor_to_dot(d: &[u8]) -> Vec<u8> {
    let mut len = d.len();
    let mut off = 0;
    while len > 1 && d[off] == b'[' {
        off += 1;
        len -= 1;
    }
    let depth = off;
    let mut out: Vec<u8>;
    if len == 1 {
        out = match d[off] {
            b'B' => "byte",
            b'C' => "char",
            b'D' => "double",
            b'F' => "float",
            b'I' => "int",
            b'J' => "long",
            b'S' => "short",
            b'V' => "void",
            b'Z' => "boolean",
            _ => "UNKNOWN",
        }
        .as_bytes()
        .to_vec();
    } else {
        if len >= 2 && d[off] == b'L' && d[off + len - 1] == b';' {
            len -= 2;
            off += 1;
        }
        out = d[off..off + len]
            .iter()
            .map(|&c| if c == b'/' { b'.' } else { c })
            .collect();
    }
    for _ in 0..depth {
        out.extend_from_slice(b"[]");
    }
    out
}

/// `item`, the code of `m`; its instructions, if `disassembly`.
pub(super) fn code(
    dex: &Dex<'_>,
    m: &EncodedMethod,
    item: &CodeItem<'_>,
    disassembly: bool,
    out: &mut Vec<u8>,
) {
    let _ = writeln!(out, "      registers     : {}", item.registers_size);
    let _ = writeln!(out, "      ins           : {}", item.ins_size);
    let _ = writeln!(out, "      outs          : {}", item.outs_size);
    let _ = writeln!(
        out,
        "      insns size    : {} 16-bit code units",
        item.insns_size()
    );
    if disassembly {
        instructions(dex, m, item, out);
    }
    catches(dex, item, out);
    debug_information(dex, m, item, out);
}

fn instructions(dex: &Dex<'_>, m: &EncodedMethod, item: &CodeItem<'_>, out: &mut Vec<u8>) {
    let id = dex.method(m.method_idx).ok();
    let base = item.offset;
    let _ = write!(
        out,
        "{base:06x}:                                        |[{base:06x}] "
    );
    if let Some(id) = id {
        out.extend_from_slice(&descriptor_to_dot(&descriptor(
            dex,
            u32::from(id.class_idx),
        )));
        out.push(b'.');
        out.extend_from_slice(&string(dex, id.name_idx));
        out.push(b':');
        text::proto_signature(dex, u32::from(id.proto_idx), S, out);
    }
    out.push(b'\n');
    for insn in insn::decode(item.insns) {
        let Ok(insn) = insn else {
            break;
        };
        let _ = write!(out, "{:06x}:", item.insns_offset() + insn.address * 2);
        for i in 0..8 {
            if i < insn.width {
                if i == 7 {
                    out.extend_from_slice(b" ... ");
                } else {
                    let at = (insn.address + i) as usize * 2;
                    let unit = item.insns.get(at..).and_then(|b| b.first_chunk::<2>());
                    let [low, high] = unit.copied().unwrap_or_default();
                    let _ = write!(out, " {low:02x}{high:02x}");
                }
            } else {
                out.extend_from_slice(b"     ");
            }
        }
        let _ = write!(out, "|{:04x}: ", insn.address);
        out.extend_from_slice(&text::instruction(dex, &insn, S));
        out.push(b'\n');
    }
}

fn catches(dex: &Dex<'_>, item: &CodeItem<'_>, out: &mut Vec<u8>) {
    if item.tries.is_empty() {
        out.extend_from_slice(b"      catches       : (none)\n");
    } else {
        let _ = writeln!(out, "      catches       : {}", item.tries.len());
        for t in &item.tries {
            let _ = writeln!(
                out,
                "        0x{:04x} - 0x{:04x}",
                t.start_addr,
                t.start_addr.wrapping_add(u32::from(t.insn_count))
            );
            if let Some(h) = item.handler(t.handler_off) {
                for &(ty, addr) in &h.handlers {
                    out.extend_from_slice(b"          ");
                    out.extend_from_slice(&descriptor(dex, ty));
                    let _ = writeln!(out, " -> 0x{addr:04x}");
                }
                if let Some(addr) = h.catch_all {
                    let _ = writeln!(out, "          <any> -> 0x{addr:04x}");
                }
            }
        }
    }
}

fn debug_information(dex: &Dex<'_>, m: &EncodedMethod, item: &CodeItem<'_>, out: &mut Vec<u8>) {
    out.extend_from_slice(b"      positions     :\n");
    let debug = (item.debug_info_off != 0)
        .then(|| DebugInfoItem::parse(dex.data(), item.debug_info_off).ok())
        .flatten();
    if let Some(d) = &debug {
        for p in d.positions() {
            let _ = writeln!(
                out,
                "        0x{:04x} line={}",
                p.address,
                p.line.cast_signed()
            );
        }
    }
    out.extend_from_slice(b"      locals        :\n");
    if let Some(d) = &debug {
        let is_static = m.access_flags & crate::names::acc::STATIC != 0;
        let (locals, _) = d.locals(
            dex,
            m.method_idx,
            is_static,
            item.registers_size,
            item.ins_size,
            item.insns_size(),
        );
        for l in locals {
            let _ = write!(
                out,
                "        0x{:04x} - 0x{:04x} reg={} ",
                l.start, l.end, l.reg
            );
            if l.is_this {
                out.extend_from_slice(b"this");
            } else {
                match l.name_idx {
                    Some(n) => out.extend_from_slice(&string(dex, n)),
                    None => out.extend_from_slice(b"(null)"),
                }
            }
            out.push(b' ');
            match l.type_idx {
                Some(t) => out.extend_from_slice(&descriptor(dex, t)),
                None => out.extend_from_slice(b"(null)"),
            }
            if let Some(s) = l.signature_idx {
                out.push(b' ');
                out.extend_from_slice(&string(dex, s));
            }
            out.push(b'\n');
        }
    }
}
