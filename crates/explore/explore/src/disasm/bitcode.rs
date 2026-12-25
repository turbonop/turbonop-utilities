//! A function's LLVM IR, as a listing.

use std::fmt::Write as _;

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::bitcode_backend::{BitcodeInfo, Object};
use turbonop_flow::{Block, Edge};
use turbonop_image::ImageView as _;
use turbonop_isa_code::Flow;
use turbonop_listing::disasm::{Labels, Line, Listing};
use turbonop_llvm_ir::text::{LineKind, ModuleText, Style, join};
use turbonop_llvm_module::{Bitcode, FunctionBody, Module, Opcode, ValueRef};
use turbonop_program::data::address_of;
use turbonop_program_model::bitcode::function_named;

use super::{Body, Code, Disassembly, Request, Sources, of_file};
use crate::{Error, Session};

/// The function `request` names.
pub(super) fn disassembly(
    session: &Session,
    request: &Request<'_>,
    sources: bool,
) -> Result<Disassembly, Error> {
    let path = request.image;
    let wrong = |why: String| of_file(path)(why);
    let opened = session.open(path, request.debug)?;
    let program = opened.program()?;
    let info = program
        .debug
        .bitcode()
        .ok_or_else(|| wrong("it isn't read as LLVM bitcode".into()))?;
    let object = match address_of(request.function) {
        Some(at) => info
            .object_at(at)
            .filter(|o| info.body(o).is_some())
            .ok_or_else(|| wrong(format!("no function's IR is at {at:#x}")))?,
        None => function_named(info, request.function).map_err(wrong)?,
    };
    let isa = program.image.arch().name();
    let unread = || wrong(format!("{} can't be read", object.name));
    let (text, function) = text_of(info, object, Style::Assembly).ok_or_else(unread)?;
    let whole = join(&text.function(function));
    let Some((m, body)) = info.body(object) else {
        let body = Body::Text { text: whole };
        return Ok(Disassembly::plain(object.name.clone(), isa, body));
    };
    let (heading, listing) = listing(info, object, &text, function, body);
    let places = sources.then(|| places_of(info, m, body));
    let code = Code {
        heading,
        address: object.addr,
        size: usize::try_from(object.size).unwrap_or(usize::MAX),
        sources: places,
        variables: sources.then(|| program.variables(None, object.addr, program.image.arch())),
        text: Some(whole),
        listing,
        il: Vec::new(),
        callees: Vec::new(),
    };
    let body = Body::Code(Box::new(code));
    Ok(Disassembly::plain(object.name.clone(), isa, body))
}

/// The text of `object`'s module, and which of its functions it is.
fn text_of<'i, 'd>(
    info: &'i BitcodeInfo<'d>,
    object: &Object,
    style: Style,
) -> Option<(ModuleText<'i, 'd>, usize)> {
    let bitcode: &Bitcode<'d> = info.bitcode();
    let module = object.module as usize;
    let ValueRef::Function(f) = bitcode.modules.get(module)?.value(object.value)? else {
        return None;
    };
    Some((ModuleText::new(bitcode, module, style)?, f))
}

/// The definition of the variable, alias, or ifunc at `address`, a line of
/// IR.
pub(crate) fn definition(info: &BitcodeInfo<'_>, address: u64) -> Option<String> {
    let object = info.object_at(address)?;
    let text = ModuleText::new(info.bitcode(), object.module as usize, Style::Assembly)?;
    text.global(object.value)
}

/// The function `name`'s IR by what it names, without the numbers of its
/// values and blocks: what two builds' are compared by.
pub(crate) fn unplaced(debug: &DebugInfo<'_>, name: &str) -> Result<String, String> {
    let info = debug.bitcode().ok_or("not a file of LLVM bitcode")?;
    let object = function_named(info, name)?;
    let (text, function) = text_of(info, object, Style::Names).ok_or("it can't be read")?;
    let mut out = format!("{}:\n", object.name);
    for line in text.function(function) {
        if matches!(line.kind, LineKind::Label(_)) {
            continue;
        }
        let mut rest = line.text.as_str();
        while let Some((before, after)) = rest.split_once('%') {
            out.push_str(before);
            let number = after.bytes().take_while(u8::is_ascii_digit).count();
            out.push_str(if number > 0 { "%_" } else { "%" });
            rest = &after[number..];
        }
        let _ = writeln!(out, "{rest}");
    }
    Ok(out)
}

/// `object`'s listing, a line an instruction, and what comes before it.
fn listing(
    info: &BitcodeInfo<'_>,
    object: &Object,
    text: &ModuleText<'_, '_>,
    function: usize,
    body: &FunctionBody<'_>,
) -> (Vec<String>, Listing) {
    let data = info.bitcode().data;
    let ranges = info.instruction_ranges(object, body);
    // Each block's first instruction.
    let mut blocks: Vec<Block> = Vec::new();
    for (n, i) in body.instructions.iter().enumerate() {
        while blocks.len() <= i.block as usize {
            blocks.push(Block {
                first: n,
                count: 0,
                successors: Vec::new(),
            });
        }
        let Some(b) = blocks.get_mut(i.block as usize) else {
            continue;
        };
        b.count += 1;
        let to: Vec<usize> = body.successors(n).map(|b| b as usize).collect();
        let is_conditional = i.opcode == Opcode::Br && to.len() == 2;
        for (at, to) in to.iter().enumerate() {
            let edge = match (is_conditional, at, to) {
                (true, 0, _) => Edge::Taken,
                (true, ..) => Edge::NotTaken,
                _ if i.opcode == Opcode::Br => Edge::Jump,
                _ => Edge::Taken,
            };
            b.successors.push((*to, edge));
        }
    }
    let count = blocks.len();
    for b in &mut blocks {
        b.successors.retain(|(to, _)| *to < count);
    }
    let address_of_block = |b: usize| Some(ranges.get(blocks.get(b)?.first)?.start);
    let mut heading = Vec::new();
    let mut lines = Vec::new();
    for line in text.listing(function) {
        let n = match line.kind {
            LineKind::Instruction(n) => n as usize,
            LineKind::Signature => {
                let signature = line.text.strip_suffix(" {").unwrap_or(&line.text);
                heading.push(signature.to_string());
                continue;
            }
            LineKind::Comment => {
                heading.push(line.text.trim_start_matches("; ").to_string());
                continue;
            }
            _ => continue,
        };
        let (Some(i), Some(range)) = (body.instructions.get(n), ranges.get(n)) else {
            continue;
        };
        let to: Vec<usize> = body.successors(n).map(|b| b as usize).collect();
        let flow = match i.opcode {
            Opcode::Br if to.len() == 2 => Flow::Branch,
            Opcode::Br => Flow::Jump,
            Opcode::Ret => Flow::Return,
            Opcode::Switch | Opcode::IndirectBr => Flow::Jump,
            Opcode::Unreachable | Opcode::Resume => Flow::Stop,
            o if o.is_call() => Flow::Call,
            o if o.is_terminator() && !to.is_empty() => Flow::Jump,
            o if o.is_terminator() => Flow::Stop,
            _ => Flow::Next,
        };
        let is_first = blocks
            .get(i.block as usize)
            .is_some_and(|b| b.first == n && i.block > 0);
        lines.push(Line {
            address: range.start,
            bytes: usize::try_from(range.start)
                .ok()
                .zip(usize::try_from(range.end).ok())
                .and_then(|(start, end)| data.get(start..end))
                .unwrap_or_default()
                .to_vec(),
            text: line.text.trim_start().to_string(),
            label: is_first.then_some(i.block as usize),
            flow,
            target: match i.opcode {
                Opcode::Br => to.first().and_then(|&b| address_of_block(b)),
                _ => None,
            },
        });
    }
    // (A text too long is cut short, and its blocks with it.)
    let written = lines.len();
    blocks.retain(|b| b.first + b.count <= written);
    let count = blocks.len();
    for b in &mut blocks {
        b.successors.retain(|(to, _)| *to < count);
    }
    let listing = Listing {
        name: object.name.clone(),
        lines,
        blocks,
        rest: None,
        labels: Labels::Blocks,
    };
    (heading, listing)
}

/// Each instruction's place in the source.
fn places_of(info: &BitcodeInfo<'_>, m: &Module<'_>, body: &FunctionBody<'_>) -> Sources {
    let mut sources = Sources::default();
    for place in info.places(m, body) {
        let place = place.map(|(file, line)| {
            let index = sources.files.iter().position(|f| *f == file);
            let index = index.unwrap_or_else(|| {
                sources.files.push(file);
                sources.files.len() - 1
            });
            (index, line)
        });
        sources.lines.push(place);
    }
    sources
}
