//! A method's bytecode, Java's or Android's, as a listing.

use std::collections::HashMap;
use std::fmt::Write as _;

use turbonop_debuginfo::DebugInfo;
use turbonop_debuginfo::bytecode_backend::{self, BytecodeInfo, Control, Instruction, Method};
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_isa_code::{Flow, InstructionFlow};
use turbonop_listing::disasm::{Labels, Line, Listing};
use turbonop_program::data::address_of;
use turbonop_program_model::bytecode::method_named;

use super::{Body, Code, Disassembly, Request, Sources, of_file};
use crate::{Error, Session, bodiless};

const UNREAD: &str = "its bytecode can't be read";

/// The method `request` names.
pub(super) fn disassembly(
    session: &Session,
    request: &Request<'_>,
    labels: Labels,
    sources: bool,
) -> Result<Disassembly, Error> {
    let path = request.image;
    let wrong = |why: String| of_file(path)(why);
    let opened = session.open(path, request.debug)?;
    let program = opened.program()?;
    let info = program
        .debug
        .bytecode()
        .ok_or_else(|| wrong("it isn't read as bytecode".into()))?;
    let method = match address_of(request.function) {
        Some(at) => info
            .method_at(at)
            .ok_or_else(|| wrong(format!("no method's bytecode is at {at:#x}")))?,
        None => method_named(info, request.function).map_err(wrong)?,
    };
    let name = method.name.clone();
    let isa = program.image.arch().name();
    let Some(body) = info.body(method) else {
        let why = match method.has_code {
            true => UNREAD.to_string(),
            false => bodiless::explained(path, info, method).reason,
        };
        let text = format!("{name}:\n  // {why}\n");
        return Ok(Disassembly::plain(name, isa, Body::Text { text }));
    };
    let listing = listing(&body, name.clone(), body.start);
    // (Its class file's or DEX file's, if that is in an archive.)
    let of = if info.is_of_dex(method) {
        "DEX file"
    } else {
        "class file"
    };
    let moved = (body.start != method.code)
        .then(|| format!("addresses are in its {of}, not in the archive that holds it"));
    let mut variables = None;
    let mut places = None;
    if sources {
        places = Some(places_of(info, method, &body, &listing));
        let mut all = program.variables(None, method.addr, program.image.arch());
        // (Where each lives is in the listing's addresses.)
        for (v, l) in all.iter_mut().zip(&body.locals) {
            for at in &mut v.locations {
                at.start = body.start.saturating_add(u64::from(l.start));
                at.end = body.start.saturating_add(u64::from(l.end));
            }
        }
        variables = Some(all);
    }
    let calls: HashMap<u32, &str> = info
        .calls(method)
        .into_iter()
        .map(|(offset, callee)| (offset, callee.name.as_str()))
        .collect();
    let callee = |i: &Instruction| calls.get(&i.offset).map(ToString::to_string);
    let callees = body.instructions.iter().map(callee).collect();
    let text = (labels != Labels::Blocks)
        .then(|| text(info.is_of_dex(method), &body, &name, places.as_ref()));
    let code = Code {
        heading: heading(&body, &listing, moved),
        sources: places,
        variables,
        text,
        callees,
        ..Code::of(listing, body.start, body.bytes.len())
    };
    Ok(Disassembly::plain(name, isa, Body::Code(Box::new(code))))
}

/// The method `name`'s listing as text, without where its instructions are
/// or the numbers of what they name: what two builds' are compared by.
pub(crate) fn unplaced(debug: &DebugInfo<'_>, name: &str) -> Result<String, String> {
    let info = debug.bytecode().ok_or("not a file of bytecode")?;
    let method = method_named(info, name)?;
    let name = method.name.clone();
    if !method.has_code {
        return Ok(format!("{name}:\n  // {}\n", bodiless::declared(method)));
    }
    let mut body = info.body(method).ok_or(UNREAD)?;
    for i in &mut body.instructions {
        i.text = info.unnumbered(method, &i.text).to_string();
    }
    Ok(turbonop_listing::disasm::text(&listing(&body, name, 0)))
}

/// `i` with where it goes, as `label` calls that.
fn whole(i: &Instruction, label: &dyn Fn(u32) -> String) -> String {
    let Control::Switch { falls } = i.control else {
        let mut out = i.text.clone();
        for t in &i.targets {
            out.push_str(if out.contains(' ') { ", " } else { " " });
            out.push_str(&label(*t));
        }
        return out;
    };
    // (Its default is first, if it has one.)
    let (default, cases) = match i.targets.split_first() {
        Some((first, rest)) if !falls => (Some(*first), rest),
        _ => (None, &i.targets[..]),
    };
    let mut to: Vec<String> = i
        .keys
        .iter()
        .zip(cases)
        .map(|(k, &t)| format!("{k}: {}", label(t)))
        .collect();
    to.extend(default.map(|t| format!("default: {}", label(t))));
    format!("{} ({})", i.text, to.join(", "))
}

/// `body`, whose first instruction is at `address`, in blocks: a handler
/// starts one.
fn listing(body: &bytecode_backend::Body, name: String, address: u64) -> Listing {
    let at = |offset: u32| address.saturating_add(u64::from(offset));
    let mut tables: Vec<(u64, Vec<u64>)> = Vec::new();
    let flows: Vec<InstructionFlow> = body
        .instructions
        .iter()
        .map(|i| {
            let flow = match i.control {
                Control::Next => Flow::Next,
                Control::Call => Flow::Call,
                Control::Jump => Flow::Jump,
                Control::Branch => Flow::Branch,
                Control::Switch { falls } => {
                    tables.push((at(i.offset), i.targets.iter().map(|&t| at(t)).collect()));
                    if falls { Flow::Branch } else { Flow::Jump }
                }
                Control::Return => Flow::Return,
                Control::Throw | Control::Data => Flow::Stop,
            };
            let is_direct = matches!(i.control, Control::Jump | Control::Branch);
            InstructionFlow {
                address: at(i.offset),
                // (Only a switch's, or a table's, is more; nothing here asks
                // its end.)
                len: u8::try_from(i.size).unwrap_or(u8::MAX),
                flow,
                target: i.targets.first().filter(|_| is_direct).map(|&t| at(t)),
            }
        })
        .collect();
    let handlers: Vec<u64> = body.handlers.iter().map(|h| at(h.handler)).collect();
    let blocks = turbonop_flow::blocks_with(&flows, &handlers, &tables);
    let is_branched = turbonop_flow::branch_targets(&flows).contains(&address)
        || tables.iter().any(|t| t.1.contains(&address));
    // Each block's label, but the first's if nothing branches to it.
    let labels: Vec<u64> = blocks
        .iter()
        .map(|b| flows[b.first].address)
        .filter(|&a| a != address || is_branched)
        .collect();
    let number = |a: u64| labels.binary_search(&a).ok().map(|n| n + 1);
    let label = |t: u32| number(at(t)).map_or_else(|| format!("{:#x}", at(t)), |n| format!("L{n}"));
    let lines = flows
        .iter()
        .zip(&body.instructions)
        .map(|(f, i)| {
            let end = i.offset.saturating_add(i.size) as usize;
            Line {
                address: f.address,
                bytes: body
                    .bytes
                    .get(i.offset as usize..end)
                    .unwrap_or_default()
                    .to_vec(),
                text: whole(i, &label),
                label: number(f.address),
                flow: f.flow,
                target: f.target,
            }
        })
        .collect();
    let decoded = body.instructions.last();
    let decoded = decoded.map_or(0, |i| i.offset.saturating_add(i.size));
    let rest = body.bytes.get(decoded as usize..).unwrap_or_default();
    Listing {
        name,
        lines,
        blocks,
        rest: (!rest.is_empty()).then(|| (at(decoded), rest.to_vec())),
        labels: Labels::Blocks,
    }
}

/// What there is to say of `body` besides its instructions.
fn heading(body: &bytecode_backend::Body, listing: &Listing, moved: Option<String>) -> Vec<String> {
    let mut out = vec![body.frame.clone()];
    out.extend(moved);
    let at = |offset: u32| body.start.saturating_add(u64::from(offset));
    for h in &body.handlers {
        let handler = at(h.handler);
        let line = listing.lines.iter().find(|l| l.address == handler);
        let to = line.and_then(|l| l.label).map_or_else(
            || format!("{handler:#x}"),
            |n| format!("{} ({handler:#x})", listing.label_name(n)),
        );
        out.push(format!(
            "try {:#x} to {:#x}, catch {}: {to}",
            at(h.start),
            at(h.end),
            h.catches.as_deref().unwrap_or("any"),
        ));
    }
    out
}

/// Each line's place in the source.
fn places_of(
    info: &BytecodeInfo<'_>,
    method: &Method,
    body: &bytecode_backend::Body,
    listing: &Listing,
) -> Sources {
    let own = info
        .contents()
        .classes
        .get(method.class as usize)
        .and_then(|c| c.source.as_deref());
    let mut sources = Sources::default();
    let mut place = |address: u64| -> Option<(usize, u32)> {
        let offset = u32::try_from(address.checked_sub(body.start)?).ok()?;
        let i = body.lines.partition_point(|l| l.offset <= offset);
        let line = &body.lines[i.checked_sub(1)?];
        if offset - line.offset >= line.size {
            return None;
        }
        let file = line.file.as_deref().or(own)?;
        let index = sources.files.iter().position(|f| f == file);
        let index = index.unwrap_or_else(|| {
            sources.files.push(file.to_string());
            sources.files.len() - 1
        });
        Some((index, line.line))
    };
    let lines = listing.lines.iter().map(|l| place(l.address)).collect();
    sources.lines = lines;
    sources
}

/// `body` as text: each instruction's offset as its format's own tools write
/// them (Android's in 16-bit units, in hexadecimal; Java's in bytes).
fn text(
    is_dex: bool,
    body: &bytecode_backend::Body,
    name: &str,
    sources: Option<&Sources>,
) -> String {
    let label = |offset: u32| match is_dex {
        true => format!("{:04x}", offset / 2),
        false => offset.to_string(),
    };
    let mut out = format!("{name}:\n  // {}\n", body.frame);
    for h in &body.handlers {
        let _ = writeln!(
            out,
            "  // try {} to {}, catch {}: {}",
            label(h.start),
            label(h.end),
            h.catches.as_deref().unwrap_or("any"),
            label(h.handler),
        );
    }
    let mut before = None;
    for (n, i) in body.instructions.iter().enumerate() {
        if let Some(sources) = sources
            && let Some(&Some((file, line))) = sources.lines.get(n)
            && before != Some((file, line))
        {
            before = Some((file, line));
            let file = sources.files.get(file).map_or("", String::as_str);
            let _ = writeln!(out, "  // {file}:{line}");
        }
        let _ = writeln!(out, "  {:>4}: {}", label(i.offset), whole(i, &label));
    }
    let decoded = body.instructions.last();
    let decoded = decoded.map_or(0, |i| i.offset.saturating_add(i.size));
    let rest = body.bytes.len().saturating_sub(decoded as usize);
    if rest > 0 {
        let _ = writeln!(
            out,
            "  {:>4}: ({rest} bytes that don't decode)",
            label(decoded)
        );
    }
    out
}

/// Whether `data` is a file of bytecode.
pub(super) fn is_bytecode(data: &[u8]) -> bool {
    AnyImage::parse(data).is_ok_and(|image| image.bytecode().is_some())
}
