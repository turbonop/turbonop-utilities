//! The native code of a ReadyToRun image's method, as a listing, with the IL
//! each piece of it is of.

use std::borrow::Cow;
use std::fmt::Write as _;

use turbonop_clr::r2r::debug::{Source, bounds};
use turbonop_clr::r2r::exceptions::{self, Kind};
use turbonop_clr::r2r::names::Namer;
use turbonop_coff::Machine;
use turbonop_debuginfo::clr_backend::ClrInfo;
use turbonop_debuginfo::clr_native::{NATIVE, NativeCode, definition};
use turbonop_image::ImageView as _;
use turbonop_isa::{Format as _, Isa as _};
use turbonop_listing::disasm::{Arch, Function, Labels, Listing};
use turbonop_msil::{MetadataNames, Msil, Syntax};
use turbonop_program_model::clr::CLAUSE;
use turbonop_program_model::lookup::Lookup;

use super::{Body, Disassembly, Instance, Request, add_sources, decoded, of_file};
use crate::{Address, Error, Session};

/// The native function `name` is, or whose code is at `at`: none, if it is
/// no name of one, or the image has none.
pub(super) fn named(
    info: &ClrInfo<'_>,
    name: &str,
    at: Option<u64>,
) -> Result<Option<usize>, String> {
    let Some(native) = info.native() else {
        return Ok(None);
    };
    if let Some(at) = at {
        let index = native.function_at(at);
        return Ok(index.filter(|_| info.method_at(at).is_none()));
    }
    let Some(asked) = name.strip_prefix(NATIVE).map(str::trim_start) else {
        return Ok(None);
    };
    let functions = native.functions();
    if let Some(index) = functions.iter().position(|f| f.name == name) {
        return Ok(Some(index));
    }
    let bodies: Vec<(usize, &str)> = functions
        .iter()
        .enumerate()
        .filter(|(_, f)| f.part == 0)
        .filter_map(|(i, f)| Some((i, f.name.strip_prefix(NATIVE)?.trim_start())))
        .collect();
    let mut alone = Lookup::new(asked);
    alone.offer_all(&bodies, |b| (b.0 as u64, b.1), |i| bodies[i].0);
    alone
        .take()
        .map(Some)
        .map_err(|e| e.describe("native method"))
}

/// What is asked of a managed image, and how.
pub(super) struct Listed<'a, 'd> {
    pub(super) session: &'a Session,
    pub(super) request: &'a Request<'a>,
    pub(super) info: &'a ClrInfo<'d>,
    pub(super) labels: Labels,
    pub(super) sources: bool,
}

impl Listed<'_, '_> {
    /// Adds to `found`, the IL of the method whose row is `method`, the
    /// native code compiled from it.
    pub(super) fn beside(&self, found: &mut Disassembly, method: u32) -> Result<(), Error> {
        let (Some(native), Some(cli)) = (self.info.native(), self.info.image()) else {
            return Ok(());
        };
        let base = cli.pe().optional_header().image_base().get();
        for index in native.functions_from(method) {
            found.native.push(self.native(index)?);
        }
        let instances = native.instances_of(cli.metadata(), method).into_iter();
        found.instances = instances
            .filter_map(|index| {
                let range = native.range(index);
                Some(Instance {
                    name: native.functions().get(index)?.name.clone(),
                    address: Address(base.saturating_add(range.start)),
                    size: range.end - range.start,
                })
            })
            .collect();
        Ok(())
    }

    /// The listing of native function `index`.
    pub(super) fn native(&self, index: usize) -> Result<Disassembly, Error> {
        let wrong = |why: String| of_file(self.request.image)(why);
        let (Some(native), Some(cli)) = (self.info.native(), self.info.image()) else {
            return Err(wrong("not a ReadyToRun image".into()));
        };
        let (machine, _) = native.image().target();
        let isa = match machine {
            Machine::AMD64 => Arch::X64,
            Machine::I386 => Arch::X86,
            Machine::ARM64 => Arch::Arm64,
            Machine::ARMNT => Arch::Arm,
            m => return Err(wrong(format!("no disassembler for machine {m:#06x}"))),
        };
        let range = native.range(index);
        let name = &native.functions()[index].name;
        let place = u32::try_from(range.start).ok();
        let place = place.zip(u32::try_from(range.end - range.start).ok());
        let (rva, size) = place.ok_or_else(|| wrong(format!("{name}: bad address")))?;
        let bytes = cli
            .pe()
            .bytes_at_rva(turbonop_core::Rva(rva), size)
            .map_err(|e| wrong(format!("{name}: {e}")))?;
        let opened = self
            .session
            .open_or_infer(self.request.image, self.request.debug)?;
        let program = opened.program()?;
        let base = program.image.image_base();
        let mut names: Vec<(u64, Cow<'_, str>)> = program
            .symbols()?
            .iter()
            .filter(|s| !s.folded)
            .map(|s| (base.wrapping_add(s.addr), Cow::from(s.name.as_str())))
            .collect();
        names.sort_by_key(|n| n.0);
        names.dedup_by_key(|n| n.0);
        let f = Function {
            name: name.clone(),
            isa,
            // (The runtime's code for ARM is Thumb.)
            thumb: isa == Arch::Arm,
            data: None,
            address: base.wrapping_add(range.start),
            code: bytes,
            symbols: names,
            riscv_arch: None,
            big_endian: false,
            mips_flags: 0,
        };
        let mut found = decoded(&f, self.labels);
        if self.sources {
            add_sources(&mut found, &program, isa, None)?;
        }
        if let Body::Code(code) = &mut found.body {
            code.il = il_lines(self.info, native, index, &code.listing, code.address);
            code.heading = heading(self.info, native, index);
            if self.labels != Labels::Blocks {
                code.text = Some(text(&code.listing, &code.heading, &code.il));
            }
        }
        Ok(found)
    }
}

/// What there is to say of function `index` besides its instructions.
fn heading(info: &ClrInfo<'_>, native: &NativeCode<'_>, index: usize) -> Vec<String> {
    let range = native.range(index);
    let mut out = vec![format!(
        "RVA {:#x}: {} bytes of native code",
        range.start,
        range.end - range.start
    )];
    let (Some(m), Some(cli)) = (native.method_of(index), info.image()) else {
        out.push("no table says which method it is of".into());
        return out;
    };
    let md = cli.metadata();
    let namer = Namer::new(native.image(), Some(md));
    match definition(md, &m.method) {
        Some(token) => {
            let name = info.names().method(token.rid()).unwrap_or("?");
            out.push(format!("compiled from the IL of {name}"));
        }
        None => {
            let assembly = namer.assembly(m.method.token.module);
            // (A MemberRef's own type says its assembly.)
            let of = assembly.filter(|_| m.method.token.module.0 != 0);
            let of = of.map_or("another assembly's".into(), |a| format!("{a}'s"));
            out.push(format!("compiled from IL that isn't here: {of}"));
        }
    }
    if native.functions()[index].part == 0 {
        match native.image().fixups(m) {
            Ok(fixups) => out.extend(fixups.into_iter().filter_map(|(section, cell)| {
                let s = native.image().imports().get(section as usize)?;
                let rva = cell
                    .checked_mul(u32::from(s.cell_size))
                    .and_then(|at| s.rva.checked_add(at))?;
                let cells = native.cells(Some(md));
                let i = cells.binary_search_by_key(&rva, |c| c.0.rva).ok()?;
                let what = cells[i].1.trim_start_matches("[import] ");
                Some(format!("needs, before it first runs: {what}"))
            })),
            Err(_) => out.push("what it needs before it first runs can't be read".into()),
        }
    }
    match exceptions::clauses(native.image(), m) {
        Ok(clauses) => {
            // (Their places are from the start of the method's code.)
            let start = native.range(m.functions.start as usize).start;
            let base = cli.pe().optional_header().image_base().get();
            let at = |place: u32| start + u64::from(place);
            let clauses = clauses.iter().filter(|c| {
                let is_its = |place: u32| range.contains(&at(place));
                is_its(c.block.start) || is_its(c.handler.start)
            });
            out.extend(clauses.map(|c| {
                let place = |place: u32| Address(base.saturating_add(at(place)));
                if c.is_copy() {
                    return format!(
                        "copy of a finally, run where nothing is thrown: {} to {}",
                        place(c.handler.start),
                        place(c.handler.end)
                    );
                }
                let what = match c.kind {
                    Kind::Filter(filter) => format!("filter {}", place(filter)),
                    kind => namer.handled(&m.method, kind),
                };
                format!(
                    "{CLAUSE}{} to {}, handler {} to {}: {what}",
                    place(c.block.start),
                    place(c.block.end),
                    place(c.handler.start),
                    place(c.handler.end)
                )
            }));
        }
        Err(_) => out.push("its exception handlers can't be read".into()),
    }
    out
}

/// The IL each line of `listing`, function `index`'s, starts the code of.
fn il_lines(
    info: &ClrInfo<'_>,
    native: &NativeCode<'_>,
    index: usize,
    listing: &Listing,
    address: u64,
) -> Vec<Vec<String>> {
    let found = || {
        let cli = info.image()?;
        let md = cli.metadata();
        let m = native.method_of(index)?;
        let token = definition(md, &m.method)?;
        let body = cli.method_body(token.rid()).ok()??;
        // Each piece of the IL ends where the next begins.
        let mut starts: Vec<u32> = bounds(native.image(), m.functions.start)
            .ok()?
            .into_iter()
            .filter(|b| !b.call)
            .filter_map(|b| match b.source {
                Source::Il(at) => Some(at),
                _ => None,
            })
            .collect();
        starts.sort_unstable();
        starts.dedup();
        let context = Msil.context(body.code, 0);
        let tokens = MetadataNames(md);
        let il: Vec<(u32, String)> = turbonop_msil::instructions(body.code)
            .flatten()
            .map(|(at, i)| {
                let mut text = format!("IL_{at:04x}: ");
                Msil.format(&context, &i, u64::from(at), Syntax::Il, &tokens, &mut text);
                (at, text)
            })
            .collect();
        let mut lines = vec![Vec::new(); listing.lines.len()];
        for (at, _, from) in native.il_of(index) {
            let to = starts.get(starts.partition_point(|&s| s <= from));
            let to = to.copied().unwrap_or(u32::MAX);
            // (The code starts at an instruction, or within what couldn't be
            // read.)
            let line = listing
                .lines
                .binary_search_by_key(&(address + at), |l| l.address);
            if let Ok(line) = line {
                let first = il.partition_point(|i| i.0 < from);
                let end = il.partition_point(|i| i.0 < to);
                let its = il.get(first..end).unwrap_or_default();
                lines[line].extend(its.iter().map(|i| i.1.clone()));
            }
        }
        Some(lines)
    };
    found().unwrap_or_default()
}

/// The listing as text, its IL before the code that is of it.
fn text(listing: &Listing, heading: &[String], il: &[Vec<String>]) -> String {
    let mut out = String::new();
    let whole = turbonop_listing::disasm::text(listing);
    let mut lines = whole.lines();
    let _ = writeln!(out, "{}", lines.next().unwrap_or_default());
    for said in heading {
        let _ = writeln!(out, "  // {said}");
    }
    for (i, line) in lines.enumerate() {
        for l in il.get(i).into_iter().flatten() {
            let _ = writeln!(out, "  // {l}");
        }
        let _ = writeln!(out, "{line}");
    }
    out
}
