//! ARM64 unwind data for `/unwindinfo`, as dumpbin shows it: each unwind
//! code as the instruction it describes, next to the instruction actually
//! at that address, with a note where the two differ; packed records as the
//! prolog and epilog they stand for; and the exception handler's data.

mod codes;
mod handler_data;
mod packed;

use std::io::{self, Write};

use turbonop_core::Rva;
use turbonop_pe_image::ImageFile;
use turbonop_pe_image::exception::{Arm64PackedUnwind, Arm64UnwindCode as Code, Arm64Xdata};

use codes::{Op, ops};

struct Listing<'a, 'data> {
    file: &'a ImageFile<'data>,
    begin: u32,
    base: u64,
    symbols: Option<&'a crate::symbols::SymbolMap>,
}

impl Listing<'_, '_> {
    /// The instruction word at `offset` from the function start.
    fn word(&self, offset: u32) -> Option<u32> {
        let b = self
            .file
            .bytes_at_rva(Rva(self.begin.wrapping_add(offset)), 4)
            .ok()?;
        Some(u32::from_le_bytes(b.try_into().ok()?))
    }

    fn actual(&self, offset: u32) -> (Option<u32>, String) {
        let Some(word) = self.word(offset) else {
            return (None, String::new());
        };
        let address = (self.base)
            .wrapping_add(u64::from(self.begin))
            .wrapping_add(u64::from(offset));
        let text = turbonop_arm64::decode(word).map_or_else(
            |_| String::new(),
            |i| match self.symbols {
                Some(s) => turbonop_arm64::format_with(&i, address, s),
                None => turbonop_arm64::format(&i, address),
            },
        );
        (Some(word), text.trim_end().to_string())
    }

    /// Writes a code's line, and if the instruction there is not what the
    /// code describes, a note saying so.
    fn line(
        &self,
        out: &mut dyn Write,
        prefix: &str,
        offset: u32,
        op: &Op,
        active: bool,
        // For a 16-byte allocation: "push" (prolog) or "pop" (epilog), for
        // the GS cookie code that is likely there instead.
        cookie: Option<&str>,
    ) -> io::Result<()> {
        if !active || !op.instruction {
            return writeln!(out, "{prefix} +{offset:04X} {:<25}", op.text);
        }
        let (word, text) = self.actual(offset);
        writeln!(out, "{prefix} +{offset:04X} {:<25}; Actual={text}", op.text)?;
        // dumpbin does not check zero words.
        let Some(word) = word.filter(|&w| w != 0) else {
            return Ok(());
        };
        if op.expected.is_empty() || op.expected.iter().any(|&(e, m)| word & m == e & m) {
            return Ok(());
        }
        let expected = op
            .expected
            .iter()
            .map(|(e, _)| format!("{e:X}"))
            .collect::<Vec<_>>()
            .join(" or ");
        if let Some(which) = cookie {
            writeln!(
                out,
                "#### Mismatched opcode, but likely __security_{which}_cookie. Expected opcode {expected}, got {word:X}"
            )
        } else {
            writeln!(out, "**** Expected opcode {expected}, got {word:X}")
        }
    }
}

/// The code bytes column: the code's bytes, padded with dots.
fn code_bytes(codes: &[u8], index: usize, len: usize) -> String {
    let mut s: String = codes
        .get(index..index.saturating_add(len))
        .unwrap_or(&[])
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect();
    while s.len() < 8 {
        s.push('.');
    }
    s
}

/// The codes from `index` through the next `end`, with their lengths.
fn sequence(codes: &[u8], index: usize) -> Vec<(usize, Code, usize)> {
    let mut out = Vec::new();
    let mut i = index;
    while let Some((code, len)) = codes.get(i..).and_then(Code::decode) {
        out.push((i, code, len));
        i += len;
        if code == Code::End {
            break;
        }
    }
    out
}

pub fn unwind(
    out: &mut dyn Write,
    file: &ImageFile<'_>,
    begin: Rva,
    word: u32,
    symbols: Option<&crate::symbols::SymbolMap>,
) -> io::Result<()> {
    let base = file.optional_header().image_base().get();
    // dumpbin shows the low 32 bits of these VAs.
    let va = |rva: u32| base.wrapping_add(u64::from(rva)) & 0xFFFF_FFFF;
    let listing = Listing {
        file,
        begin: begin.get(),
        base,
        symbols,
    };
    if let Some(p) = Arm64PackedUnwind::decode(word) {
        writeln!(
            out,
            "   Start={:X}  Flag={}  FuncLen={:X}  RegF={}  RegI={}  H={}  CR={}  FrameSize=0x{:X}",
            va(begin.get()),
            p.flag,
            p.function_length,
            p.reg_f,
            p.reg_i,
            u8::from(p.h),
            p.cr,
            p.frame_size
        )?;
        writeln!(out, "      [RawPdata={:08X} {word:08X}]", begin.get())?;
        return packed::packed(out, &listing, &p);
    }
    let Some(x) = Arm64Xdata::parse(file, Rva(word)) else {
        return Ok(());
    };
    writeln!(out, "   Start={:X}  Xdata={:X}", va(begin.get()), va(word))?;
    writeln!(out, "      [RawPdata={:08X} {word:08X}]", begin.get())?;
    writeln!(
        out,
        "   FuncLen={:X}  Vers={}  X={}  E={}  Epilogs={}  CodeWords={}",
        x.function_length,
        x.version,
        u8::from(x.x),
        u8::from(x.e),
        if x.e { 1 } else { x.epilog_count },
        x.code_words
    )?;

    prolog(out, &listing, &x)?;
    epilogs(out, &listing, &x)?;

    if let Some(h) = x.handler {
        writeln!(
            out,
            "   Exception Handler={:X}",
            base.wrapping_add(u64::from(h.get()))
        )?;
    }
    raw_xdata(out, file, word, x.size)?;
    if x.handler.is_some() {
        writeln!(out)?;
        handler_data::handler_data(out, file, Rva(word.wrapping_add(x.size)), &va)?;
    }
    Ok(())
}

/// The prolog: the codes up to the first `end`, in reverse. Codes after
/// an `end_c` belong to the prolog of the function this fragment
/// continues, so they are not here.
fn prolog(out: &mut dyn Write, listing: &Listing<'_, '_>, x: &Arm64Xdata<'_>) -> io::Result<()> {
    writeln!(out, "   Prolog unwind:")?;
    let seq: Vec<_> = sequence(x.codes, 0)
        .into_iter()
        .filter(|(_, c, _)| *c != Code::End)
        .collect();
    let list: Vec<(usize, Code)> = seq.iter().map(|&(i, c, _)| (i, c)).collect();
    let described = ops(&list, false);
    let end_c = seq.iter().position(|(_, c, _)| *c == Code::EndC);
    let mut offset = 0u32;
    for (k, &(index, code, len)) in seq.iter().enumerate().rev() {
        let (op, error) = &described[k];
        let active = end_c.is_none_or(|e| k < e);
        let prefix = format!("      {index:02X}: {}", code_bytes(x.codes, index, len));
        let cookie = (code == Code::AllocS { size: 16 }).then_some("push");
        listing.line(out, &prefix, offset, op, active, cookie)?;
        if let Some(e) = error {
            writeln!(out, "{e}")?;
        }
        if active && op.instruction {
            offset = offset.wrapping_add(4);
        }
    }
    if !seq.is_empty() {
        writeln!(out, "                   +{offset:04X} (end sequence)")?;
    }
    Ok(())
}

/// The epilogs: each from its first code through `end`.
fn epilogs(out: &mut dyn Write, listing: &Listing<'_, '_>, x: &Arm64Xdata<'_>) -> io::Result<()> {
    let scopes: Vec<(Option<u32>, usize)> = if x.e {
        vec![(None, usize::from(x.epilog_count))]
    } else {
        x.epilog_scopes()
            .map(|s| (Some(s.start_offset), usize::from(s.start_index)))
            .collect()
    };
    for (n, (start, index)) in scopes.into_iter().enumerate() {
        let seq = sequence(x.codes, index);
        let list: Vec<(usize, Code)> = seq.iter().map(|&(i, c, _)| (i, c)).collect();
        let described = ops(&list, true);
        let mut offset = match start {
            Some(o) => {
                writeln!(
                    out,
                    "   Epilog #{} unwind:  (Offset={o:X}  Index={index})",
                    n + 1
                )?;
                o
            }
            None => {
                writeln!(
                    out,
                    "   Epilog #{} unwind:  (Offset=auto  Index={index})",
                    n + 1
                )?;
                let count =
                    u32::try_from(described.iter().filter(|(op, _)| op.instruction).count())
                        .unwrap_or(0);
                x.function_length.wrapping_sub(4 * count)
            }
        };
        let mut active = true;
        for (k, &(i, code, len)) in seq.iter().enumerate() {
            let (op, error) = &described[k];
            if code == Code::EndC {
                active = false;
            }
            let prefix = format!("      {i:02X}: {}", code_bytes(x.codes, i, len));
            let cookie = (code == Code::AllocS { size: 16 }).then_some("pop");
            listing.line(out, &prefix, offset, op, active, cookie)?;
            if let Some(e) = error {
                writeln!(out, "{e}")?;
            }
            if active && op.instruction {
                offset = offset.wrapping_add(4);
            }
        }
        // Codes that run out without an `end` have no end.
        if seq.last().is_some_and(|&(_, c, _)| c == Code::End) {
            writeln!(
                out,
                "                   +{:04X} (end sequence)",
                offset.wrapping_add(4)
            )?;
        }
    }
    Ok(())
}

fn raw_xdata(out: &mut dyn Write, file: &ImageFile<'_>, rva: u32, size: u32) -> io::Result<()> {
    let words: Vec<String> = file
        .bytes_at_rva(Rva(rva), size)
        .unwrap_or(&[])
        .as_chunks::<4>()
        .0
        .iter()
        .map(|c| format!("{:08X}", u32::from_le_bytes(*c)))
        .collect();
    for (i, chunk) in words.chunks(8).enumerate() {
        let lead = if i == 0 {
            "   [RawXdata="
        } else {
            "            ["
        };
        writeln!(out, "{lead}{}]", chunk.join(" "))?;
    }
    Ok(())
}
