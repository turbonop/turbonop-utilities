//! A .NET method's IL, as a listing.

use turbonop_clr::CliImage;
use turbonop_clr::body::{ClauseKind, MethodBody};
use turbonop_debuginfo::clr_backend::{ClrInfo, Names};
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_isa::{Format as _, Isa as _};
use turbonop_isa_code::{Flow, InstructionFlow};
use turbonop_listing::disasm::{Labels, Line, Listing};
use turbonop_msil::{MetadataNames, Msil, Operand, Syntax};
use turbonop_program::data::address_of;
use turbonop_program_model::clr;

use super::clr_native::{self, Listed};
use super::{Body, Code, Disassembly, Request, of_file, place_sources};
use crate::{Error, Session};

/// All of the name of the method that `function` names, in the file whose
/// bytes are `data`, if it is a .NET assembly with one such method.
pub(super) fn method_name(session: &Session, data: &[u8], function: &str) -> Option<String> {
    let image = AnyImage::parse_with(data, session.slice()).ok()?;
    let info = ClrInfo::of_image(image.pe()?).ok()?;
    let (_, name) = clr::method_named(info.names(), function).ok()?;
    Some(name)
}

/// Whether `function`, a name or an address in the file whose bytes are
/// `data`, is a method's of a .NET assembly: of a mixed one, a method with IL
/// (its native code is any PE image's).
pub(super) fn is_il(session: &Session, data: &[u8], function: &str) -> bool {
    let Ok(image) = AnyImage::parse_with(data, session.slice()) else {
        return false;
    };
    let Some(info) = image.pe().and_then(|pe| ClrInfo::of_image(pe).ok()) else {
        return false;
    };
    let Some(cli) = info.image().filter(|cli| cli.is_mixed()) else {
        return true;
    };
    let method = match address_of(function) {
        Some(at) => {
            let rva = at.checked_sub(image.image_base());
            rva.and_then(|rva| clr::method_at(cli.metadata(), info.names(), rva))
        }
        None => clr::method_named(info.names(), function).ok(),
    };
    method.is_some_and(|(m, _)| matches!(cli.method_body(m), Ok(Some(_))))
}

/// The method `request` names, by its metadata: its IL, with the native code
/// compiled from it, if the image has any; or that native code alone, if it
/// is what is named (`[native] Ns.Type::Name(int32)`).
pub(super) fn disassembly(
    session: &Session,
    request: &Request<'_>,
    data: &[u8],
    labels: Labels,
    sources: bool,
) -> Result<Disassembly, Error> {
    let path = request.image;
    let wrong = |why: String| of_file(path)(why);
    let image = AnyImage::parse_with(data, session.slice()).map_err(|e| wrong(e.to_string()))?;
    let pe = image.pe().ok_or_else(|| wrong("not a PE image".into()))?;
    let info = ClrInfo::of_image(pe).map_err(|e| wrong(e.to_string()))?;
    let cli = info
        .image()
        .ok_or_else(|| wrong("not a .NET image".into()))?;
    let at = address_of(request.function).and_then(|at| at.checked_sub(image.image_base()));
    let listed = Listed {
        session,
        request,
        info: &info,
        labels,
        sources,
    };
    if let Some(index) = clr_native::named(&info, request.function, at).map_err(wrong)? {
        return listed.native(index);
    }
    let names = info.names();
    let (method, name) = match address_of(request.function) {
        // (Where it begins: see `disassembly` of any format.)
        Some(address) => at
            .and_then(|rva| clr::method_at(cli.metadata(), names, rva))
            .ok_or_else(|| wrong(format!("no method's IL is at {address:#x}")))?,
        None => clr::method_named(names, request.function).map_err(|why| wrong(why.to_string()))?,
    };
    let body = cli.method_body(method).map_err(|e| wrong(e.to_string()))?;
    let row: Option<turbonop_clr::tables::MethodDefRow> = cli.metadata().row(method);
    let text = |said: &[String]| {
        clr::listing_of(cli, method, &name, said).map_err(|why| wrong(why.to_string()))
    };
    let mut found = match body.zip(row) {
        None => {
            let text = text(&[])?;
            Disassembly::plain(name, "msil", Body::Text { text })
        }
        Some((body, row)) => {
            let address = image.shown_address(u64::from(row.rva));
            let start = address.saturating_add(u64::from(body.header_size));
            let listing = listing(cli, &body, name.clone(), start);
            let mut code = Code {
                heading: clr::heading(cli, names, method, &body),
                ..Code::of(listing, address, body.size as usize)
            };
            if sources {
                let opened = session.open(path, request.debug)?;
                let program = opened.managed_program()?;
                place_sources(&mut code, &program, None)?;
                let at = u64::from(row.rva);
                code.variables = Some(program.variables(None, at, image.arch()));
                if let Some(pdb) = program.debug.clr().and_then(ClrInfo::pdb) {
                    // (Before the clauses, which are last.)
                    let clause = code.heading.iter().position(|l| l.starts_with(clr::CLAUSE));
                    let at = clause.unwrap_or(code.heading.len());
                    let said = clr::lexical(cli.metadata(), pdb, method);
                    code.heading.splice(at..at, said);
                }
            }
            // (By block, it is as any other's.)
            if labels != Labels::Blocks {
                code.text = Some(text(&code.heading)?);
            }
            Disassembly::plain(name, "msil", Body::Code(Box::new(code)))
        }
    };
    listed.beside(&mut found, method)?;
    Ok(found)
}

/// The method `name`'s listing as text, without where its instructions are
/// (its branches' targets are labels): what two builds' are compared by.
pub(crate) fn unplaced(data: &[u8], name: &str) -> Result<String, String> {
    let cli = CliImage::parse_bytes(data)
        .map_err(|e| e.to_string())?
        .ok_or("not a .NET image")?;
    let names = Names::of(cli.metadata());
    let (method, name) = clr::method_named(&names, name).map_err(|why| why.to_string())?;
    let body = cli.method_body(method).map_err(|e| e.to_string())?;
    Ok(match body {
        Some(body) => turbonop_listing::disasm::text(&listing(&cli, &body, name, 0)),
        None => format!("{name}:\n  // {}\n", clr::NO_BODY),
    })
}

/// The IL of `body`, whose first instruction is at `address`, in blocks: a
/// handler, and a filter, starts one.
fn listing(cli: &CliImage<'_>, body: &MethodBody<'_>, name: String, address: u64) -> Listing {
    let context = Msil.context(body.code, address);
    let mut flows: Vec<InstructionFlow> = Vec::new();
    let mut decoded = Vec::new();
    let mut tables: Vec<(u64, Vec<u64>)> = Vec::new();
    let mut rest = 0usize;
    for i in turbonop_msil::instructions(body.code) {
        // (What isn't an instruction ends the listing: what is after it is
        // shown as bytes.)
        let Ok((offset, i)) = i else { break };
        let at = address.saturating_add(u64::from(offset));
        let flow = Msil.flow(&context, &i, at);
        let kind = match i.opcode().mnemonic() {
            // (A debugger's breakpoint: the method goes on.)
            "break" => Flow::Next,
            _ => Flow::of(flow),
        };
        if let Operand::Switch(_) = i.operand() {
            let mut to = Vec::new();
            Msil.table_targets(&context, &i, at, &mut |t| to.push(t));
            tables.push((at, to));
        }
        rest = offset as usize + i.len() as usize;
        flows.push(InstructionFlow {
            address: at,
            // (Only a switch's is more; nothing here asks its end.)
            len: u8::try_from(i.len()).unwrap_or(u8::MAX),
            flow: kind,
            target: flow.direct_target(),
        });
        decoded.push((offset as usize, i));
    }
    let handlers: Vec<u64> = body
        .clauses
        .iter()
        .flat_map(|c| {
            let filter = match c.kind {
                ClauseKind::Filter(at) => Some(at),
                _ => None,
            };
            [Some(c.handler_offset), filter]
        })
        .flatten()
        .map(|at| address.saturating_add(u64::from(at)))
        .collect();
    let blocks = turbonop_flow::blocks_with(&flows, &handlers, &tables);
    let branched = turbonop_flow::branch_targets(&flows).contains(&address)
        || tables.iter().any(|t| t.1.contains(&address));
    // Each block's label, but the first's if nothing branches to it.
    let labels: Vec<u64> = blocks
        .iter()
        .map(|b| flows[b.first].address)
        .filter(|&a| a != address || branched)
        .collect();
    let number = |a: u64| labels.binary_search(&a).ok().map(|n| n + 1);
    let label = |a: u64| {
        number(a).map_or_else(
            || turbonop_msil::label(a.wrapping_sub(address).cast_signed()),
            |n| format!("L{n}"),
        )
    };
    let tokens = MetadataNames(cli.metadata());
    let lines = flows
        .iter()
        .zip(&decoded)
        .map(|(f, (offset, i))| {
            let mnemonic = i.opcode().mnemonic();
            let text = match (i.operand(), f.target) {
                (Operand::Branch(_), Some(to)) => format!("{mnemonic} {}", label(to)),
                (Operand::Switch(_), _) => {
                    let table = tables.binary_search_by_key(&f.address, |t| t.0);
                    let to = table.map_or(&[][..], |t| &tables[t].1);
                    let to: Vec<String> = to.iter().map(|&a| label(a)).collect();
                    format!("{mnemonic} ({})", to.join(", "))
                }
                _ => {
                    let mut out = String::new();
                    Msil.format(&context, i, f.address, Syntax::Il, &tokens, &mut out);
                    out
                }
            };
            let end = offset.saturating_add(i.len() as usize);
            Line {
                address: f.address,
                bytes: body.code.get(*offset..end).unwrap_or_default().to_vec(),
                text,
                label: number(f.address),
                flow: f.flow,
                target: f.target,
            }
        })
        .collect();
    Listing {
        name,
        lines,
        blocks,
        rest: (rest < body.code.len()).then(|| {
            (
                address.saturating_add(rest as u64),
                body.code[rest..].to_vec(),
            )
        }),
        labels: Labels::Blocks,
    }
}
