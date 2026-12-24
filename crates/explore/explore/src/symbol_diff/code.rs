//! A function's code in two builds.

use serde::{Serialize, Serializer};
use std::borrow::Cow;
use turbonop_image::{AnyImage, Arch, ImageView as _, SymbolKind as ImageSymbolKind};
use turbonop_listing::disasm::{self, Function, Labels};
use turbonop_listing::linediff::{self, Line};
use turbonop_program::Program;
use turbonop_program::data::AddressNames;
use turbonop_program_model::symbols::Symbol;
use turbonop_references::fingerprint::{Fingerprints, Mode};
use turbonop_references::xref::Xref;

use crate::{Error, Session};

/// How a function's code compares: the instructions, without the addresses
/// in them, and in order, what those are the addresses of.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CodeDiff {
    /// Whether the instructions are the same, but for the addresses in
    /// them.
    pub same_instructions: bool,
    /// What they refer to that has another name now, if they are the same.
    /// (What it refers to can itself have changed.)
    pub references: Vec<Reference>,
    /// The references, in either build, to what no symbol names (a jump
    /// table, say): not compared.
    pub unnamed_count: usize,
    /// The listings compared, if the instructions differ.
    pub listing: Option<LinesDiff>,
    /// Why there are no listings, if they can't be made.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unlisted: Option<String>,
}

/// What an instruction refers to, in each build.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Reference {
    /// In the old one.
    pub old: String,
    /// In the new one.
    pub new: String,
}

/// Two listings compared.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct LinesDiff {
    /// How many lines the old one has.
    pub old_line_count: usize,
    /// How many the new one has.
    pub new_line_count: usize,
    /// The share of lines alike, in thousandths. (Serialized as a number
    /// from 0 to 1, as every likeness is.)
    #[serde(serialize_with = "crate::thousandths")]
    pub similarity: u16,
    /// The lines of both, in order.
    pub lines: Vec<LineDiff>,
}

/// A line of either listing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct LineDiff {
    /// ` `, in both; `-`, only in the old one; `+`, only in the new one.
    #[serde(rename = "in", serialize_with = "whose")]
    pub mark: char,
    /// The instruction, without its address.
    pub text: String,
}

/// `both`, `old`, or `new`.
#[allow(clippy::trivially_copy_pass_by_ref)] // (as serde calls it)
fn whose<S: Serializer>(mark: &char, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(match mark {
        '-' => "old",
        '+' => "new",
        _ => "both",
    })
}

/// `was` and `is`: the function's blocks, the main one first.
pub(super) fn compare(
    session: &Session,
    (old, was): (&Program<'_>, &[&Symbol]),
    (new, is): (&Program<'_>, &[&Symbol]),
) -> Result<CodeDiff, Error> {
    let (x, y) = (old.references()?, new.references()?);
    session.check()?;
    let (f, g) = (old.fingerprints(Mode::Same)?, new.fingerprints(Mode::Same)?);
    session.check()?;
    let nodes = |x: &Xref, blocks: &[&Symbol]| -> Option<Vec<u32>> {
        let node = |s: &&Symbol| x.graph.node_starting_at(s.addr);
        blocks.iter().map(node).collect()
    };
    let pairs: Option<Vec<(u32, u32)>> = nodes(x, was)
        .zip(nodes(y, is))
        .filter(|(a, b)| a.len() == b.len())
        .map(|(a, b)| a.into_iter().zip(b).collect());
    // (A hash of them all, and the count of what they refer to.)
    let alike = |&(a, b): &(u32, u32)| {
        let (a, b) = (&f.items[a as usize], &g.items[b as usize]);
        a.local == b.local && a.refs.len() == b.refs.len()
    };
    let same_instructions = pairs.as_ref().is_some_and(|p| p.iter().all(alike));
    let mut out = CodeDiff {
        same_instructions,
        references: Vec::new(),
        unnamed_count: unnamed(old, x, was)?.max(unnamed(new, y, is)?),
        listing: None,
        unlisted: None,
    };
    if same_instructions {
        out.references = references(&f, &g, &pairs.unwrap_or_default());
        return Ok(out);
    }
    match (listing(old, x, was)?, listing(new, y, is)?) {
        (Ok(a), Ok(b)) => out.listing = Some(lines(&a, &b)),
        (Err(why), _) | (_, Err(why)) => out.unlisted = Some(why),
    }
    Ok(out)
}

/// What `pairs` (the nodes of a function's blocks, alike) refer to that
/// isn't what it was, by name.
fn references(f: &Fingerprints, g: &Fingerprints, pairs: &[(u32, u32)]) -> Vec<Reference> {
    let mut out = Vec::new();
    for &(a, b) in pairs {
        let (a, b) = (&f.items[a as usize].refs, &g.items[b as usize].refs);
        for (&a, &b) in a.iter().zip(b) {
            let (before, after) = (&f.identities[a as usize], &g.identities[b as usize]);
            // (Those are counted: `CodeDiff::unnamed`.)
            let unnamed = is_unnamed(before) && is_unnamed(after);
            if before != after && !unnamed {
                out.push(Reference {
                    old: before.clone(),
                    new: after.clone(),
                });
            }
        }
    }
    // (Each once, however often it is referred to.)
    out.sort();
    out.dedup();
    out
}

/// Whether a node's name says only where it is: no symbol names it.
fn is_unnamed(node: &str) -> bool {
    node.starts_with("[unnamed data in ")
}

fn lines(a: &[String], b: &[String]) -> LinesDiff {
    let (a, b): (Vec<&str>, Vec<&str>) = (
        a.iter().map(String::as_str).collect(),
        b.iter().map(String::as_str).collect(),
    );
    let compared = linediff::diff(&a, &b);
    let similarity = linediff::similarity(&compared);
    let line = |l: &Line<'_>| {
        let (mark, text) = match l {
            Line::Same(t) => (' ', t),
            Line::Removed(t) => ('-', t),
            Line::Added(t) => ('+', t),
        };
        LineDiff {
            mark,
            text: (*text).to_string(),
        }
    };
    LinesDiff {
        old_line_count: a.len(),
        new_line_count: b.len(),
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // (0 to 1,000.)
        similarity: (similarity * 1000.0).round() as u16,
        lines: compared.iter().map(line).collect(),
    }
}

/// A block's code: what its section has in the file of it.
fn code_of<'p>(program: &'p Program<'_>, s: &Symbol) -> &'p [u8] {
    program.image.bytes_at(s.addr, s.size.file).unwrap_or(&[])
}

/// The instruction set of `s`'s code.
fn arch_of(x: &Xref, s: &Symbol) -> Arch {
    let node = x.graph.node_starting_at(s.addr);
    node.map_or(x.arch, |n| x.arch_of(n))
}

/// Each instruction of a block that holds (part of) an address, or uses
/// one, and that address: both relative to the image's start.
fn addresses(program: &Program<'_>, x: &Xref, s: &Symbol) -> Vec<(u64, u64)> {
    let arch = arch_of(x, s);
    let (mut refs, mut parts) = (Vec::new(), Vec::new());
    turbonop_xref::scan_parts(
        arch,
        x.mode,
        code_of(program, s),
        x.code_entry(s.addr),
        (arch == Arch::X64).then_some(0),
        if arch == Arch::Arm {
            program.image.pointer_base()
        } else {
            0
        },
        &turbonop_xref::Memory {
            got: &|slot| x.graph.through(slot),
            literal: &|_| None,
        },
        &mut refs,
        &mut parts,
    );
    let mut out: Vec<(u64, u64)> = parts
        .iter()
        .filter(|p| p.relative)
        .map(|p| (p.instruction, p.to))
        .collect();
    // (Those of no part: a page's address, say, is on the way to one.)
    let part = |at| parts.iter().any(|p| p.relative && p.instruction == at);
    let whole = refs.iter().filter(|r| !part(r.from));
    out.extend(whole.map(|r| (r.from, r.to)));
    out.sort_unstable();
    out.dedup();
    out
}

/// How many places `blocks` refer to, in the image, that are in no symbol.
fn unnamed(program: &Program<'_>, x: &Xref, blocks: &[&Symbol]) -> Result<usize, Error> {
    let sections = &program.model()?.sections;
    let mapped = |at: u64| {
        let within = |s: &turbonop_program_model::Section| {
            at >= s.addr && at - s.addr < s.size.vm.max(s.size.file)
        };
        sections.iter().any(within)
    };
    let mut places: Vec<u64> = blocks
        .iter()
        .flat_map(|s| addresses(program, x, s))
        .map(|(_, to)| to)
        .filter(|&to| match x.graph.node_at(to) {
            Some(node) => is_unnamed(&x.names[node as usize]),
            None => mapped(to),
        })
        .collect();
    places.sort_unstable();
    places.dedup();
    Ok(places.len())
}

/// The lines of `blocks`' listings, one after another, their addresses
/// left out and those they refer to named; or why there are none.
fn listing(
    program: &Program<'_>,
    x: &Xref,
    blocks: &[&Symbol],
) -> Result<Result<Vec<String>, String>, Error> {
    let data = program.image.data();
    let whole = |text: Result<String, String>| {
        Ok(text.map(|t| t.lines().skip(1).map(|l| unnumbered(bare(l))).collect()))
    };
    if program.image.wasm().is_some() {
        let name = raw_name(&program.image, blocks[0].addr);
        let name = name.unwrap_or_else(|| blocks[0].name.clone());
        return whole(turbonop_size::wasm::listing(data, &name));
    }
    if program.debug.bytecode().is_some() {
        let name = &blocks[0].name;
        return whole(crate::disasm::bytecode::unplaced(&program.debug, name));
    }
    if program.debug.bitcode().is_some() {
        let name = &blocks[0].name;
        let text = crate::disasm::bitcode::unplaced(&program.debug, name);
        return Ok(text.map(|t| t.lines().skip(1).map(str::to_string).collect()));
    }
    let arch = arch_of(x, blocks[0]);
    if turbonop_program_model::clr::is_managed(data) && arch == Arch::Msil {
        return whole(crate::disasm::clr::unplaced(data, &blocks[0].name));
    }
    if !turbonop_isa_code::decodes(arch) {
        return Ok(Err(format!("no disassembler for {}", arch.name())));
    }
    let base = program.image.image_base();
    let names = AddressNames::new(0, program.symbols()?);
    let mut symbols: Vec<(u64, Cow<'_, str>)> = program
        .symbols()?
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (base.wrapping_add(s.addr), Cow::from(s.name.as_str())))
        .collect();
    symbols.sort_by_key(|s| s.0);
    symbols.dedup_by_key(|s| s.0);
    let elf = program.image.elf();
    let mut out = Vec::new();
    for (i, s) in blocks.iter().enumerate() {
        if i > 0 {
            out.push(format!("(separated block {i})"));
        }
        let mut f = Function {
            name: s.name.clone(),
            isa: arch,
            // (What the image says, where no symbol of its own does.)
            thumb: x.is_thumb(s.addr),
            data: None,
            address: base.wrapping_add(s.addr),
            code: code_of(program, s),
            symbols: std::mem::take(&mut symbols),
            riscv_arch: elf.and_then(|e| e.riscv_arch().map(str::to_string)),
            big_endian: program.image.endian() == turbonop_core::Endian::Big,
            mips_flags: elf
                .filter(|_| matches!(arch, Arch::Mips | Arch::Mips64))
                .map_or(0, |e| e.header().flags),
        };
        // (What only the image's own symbols and headers say.)
        if program.image.elf().is_some()
            && let Some(name) = raw_name(&program.image, s.addr)
            && let Ok(known) = turbonop_size::elf::function(data, &name)
            && known.address == f.address
        {
            f.thumb = known.thumb;
            f.data = known.data;
            f.riscv_arch = known.riscv_arch;
            f.big_endian = known.big_endian;
            f.mips_flags = known.mips_flags;
        }
        let held = addresses(program, x, s);
        let l = disasm::decode(&f, Labels::Bloaty);
        for line in &l.lines {
            let at = line.address.wrapping_sub(base);
            let from = held.partition_point(|h| h.0 < at);
            let to = held.get(from).filter(|h| h.0 == at).map(|h| h.1);
            // (Its own labels name places in it.)
            let to = to.filter(|&to| !(s.addr..s.addr.saturating_add(s.size.file)).contains(&to));
            let text = match to {
                Some(to) => named(&line.text, base.wrapping_add(to), names.name(to)),
                None => line.text.clone(),
            };
            let label = line
                .label
                .map_or_else(String::new, |n| format!("{}:", l.label_name(n)));
            out.push(format!("{label:<4}{text}"));
        }
        if let Some((_, bytes)) = &l.rest {
            let bytes: Vec<String> = bytes.iter().map(|b| format!("{b:02x}")).collect();
            out.push(format!("    (not instructions) {}", bytes.join(" ")));
        }
        symbols = f.symbols;
    }
    Ok(Ok(out))
}

/// `text`, an instruction that holds (part of) the address `to`, with
/// `name` for the number: addresses differ between builds, whatever is
/// there.
fn named(text: &str, to: u64, name: Option<String>) -> String {
    let name = name.unwrap_or_else(|| "(unnamed)".into());
    // (A page's address, which can be some other symbol's by chance.)
    if let Some((before, _)) = text.rsplit_once(',')
        && text.starts_with("adrp ")
    {
        return format!("{before},{name}");
    }
    // The numbers in it: `0x4000`, `4000h`, or (an ARM64 page's offset)
    // `#0x2B4`, `#8`.
    let (mut last, mut whole) = (None, false);
    let mut at = 0;
    while at < text.len() {
        let rest = &text[at..];
        let len = rest
            .find(|c: char| !(c.is_ascii_alphanumeric() || c == '#' || c == '_'))
            .unwrap_or(rest.len());
        if len == 0 {
            at += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        }
        let word = &rest[..len];
        let digits = word.trim_start_matches('#');
        let hex = digits
            .strip_prefix("0x")
            .or_else(|| digits.strip_suffix('h'))
            .or(word.starts_with('#').then_some(digits));
        if let Some(value) = hex.and_then(|h| u64::from_str_radix(h, 16).ok()) {
            last = Some((at, len));
            if value == to {
                whole = true;
                break;
            }
        }
        at += len;
    }
    match last {
        // (Else the name may be there already.)
        Some((at, len)) if whole || !text.contains(&name) => {
            format!("{}{name}{}", &text[..at], &text[at + len..])
        }
        _ => text.to_string(),
    }
}

/// A listing's line without its address.
fn bare(line: &str) -> &str {
    let line = line.trim_start();
    match line.split_once(' ') {
        Some((address, rest))
            if address.len() >= 2 && address.bytes().all(|c| c.is_ascii_hexdigit()) =>
        {
            rest.trim_start()
        }
        _ => line,
    }
}

/// A WebAssembly instruction without the index of the function it names
/// (`call 9 <f>`): one function more renumbers those after it.
fn unnumbered(line: &str) -> String {
    if let Some((before, name)) = line.split_once(" <")
        && let Some((operation, index)) = before.rsplit_once(' ')
        && index.bytes().all(|c| c.is_ascii_digit())
    {
        return format!("{operation} <{name}");
    }
    line.to_string()
}

/// The name that the image's own symbols have for the function at
/// `address`, mangled.
pub fn raw_name(image: &AnyImage<'_>, address: u64) -> Option<String> {
    image
        .symbols()
        .iter()
        .find(|s| s.address == address && s.kind == ImageSymbolKind::Function)
        .map(|s| String::from_utf8_lossy(s.name).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_is_named() {
        let x = || Some("datum".to_string());
        for (text, to, want) in [
            ("lea         rcx,[3160h]", 0x3160, "lea         rcx,[datum]"),
            (
                "imul        esi,dword ptr [42B4h],3E8h",
                0x42B4,
                "imul        esi,dword ptr [datum],3E8h",
            ),
            (
                "adrp        x8,0x100004000",
                0x1_0000_42B4,
                "adrp        x8,datum",
            ),
            (
                "add         x8,x8,#0x2B4",
                0x1_0000_42B4,
                "add         x8,x8,datum",
            ),
            ("call        y", 0x10, "call        y"),
            ("\u{e9}", 0x10, "\u{e9}"),
        ] {
            assert_eq!(named(text, to, x()), want);
        }
        assert_eq!(named("adrp        x8,page", 1, x()), "adrp        x8,datum");
        let named_already = "add         x8,x8,x+0x8";
        assert_eq!(
            named(named_already, 0x108, Some("x+0x8".into())),
            named_already
        );
        assert_eq!(unnumbered("call 9 <f(int)>"), "call <f(int)>");
        assert_eq!(unnumbered("i32.const 9"), "i32.const 9");
        assert_eq!(named("jmp 10h", 0x10, None), "jmp (unnamed)");
    }
}
