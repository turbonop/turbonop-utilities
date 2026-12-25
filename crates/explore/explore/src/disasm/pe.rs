//! A function by the program's symbols, to disassemble: a PE image's, a COFF
//! object's, or a static library's.

use std::borrow::Cow;

use turbonop_image::{AnyImage, ImageView as _};
use turbonop_listing::disasm::{Arch, Function, Labels};
use turbonop_program_model::lookup::Lookup;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

use super::{Disassembly, Request, add_sources, decoded, of_file};
use crate::{Error, Session};

/// The function from its PDB's symbols (by the name they give it, or one
/// that answers to it), its code from the image, and every symbol's address
/// for its calls' names.
pub(super) fn disassembly(
    session: &Session,
    request: &Request<'_>,
    data: &[u8],
    labels: Labels,
    sources: bool,
) -> Result<Disassembly, Error> {
    let (path, function) = (request.image, request.function);
    let wrong = |why: String| of_file(path)(why);
    let image = AnyImage::parse_with(data, session.slice()).map_err(|e| wrong(e.to_string()))?;
    let isa = image.arch();
    if let (Arch::Unknown, Some(coff)) = (isa, image.coff()) {
        let machine = coff.machine();
        return Err(wrong(format!("no disassembler for machine {machine:#06x}")));
    }
    let opened = session.open_or_infer(path, request.debug)?;
    let program = opened.program()?;
    let syms = program.symbols()?;
    // (Without debug information, a name the image gives is a public's.)
    let public = program.debug.is_none();
    let executable = |at: u64| {
        image
            .sections()
            .iter()
            .any(|s| s.contains(at) && s.flags.contains(turbonop_image::SectionFlags::CODE))
    };
    let code = |k: SymbolKind| {
        matches!(
            k,
            SymbolKind::Function
                | SymbolKind::Inferred
                | SymbolKind::PrimaryBlock
                | SymbolKind::SeparatedBlock
                | SymbolKind::Thunk
        )
    };
    let candidates: Vec<&Symbol> = syms
        .iter()
        .filter(|s| code(s.kind) || (public && s.kind == SymbolKind::Public && executable(s.addr)))
        .filter(|s| !s.folded && s.size.file > 0)
        .collect();
    // The name as given, else the one that answers to it.
    let start = turbonop_program::data::address_of(function)
        .and_then(|a| a.checked_sub(image.image_base()));
    let mut named = candidates
        .iter()
        .filter(|s| s.name == function || start == Some(s.addr));
    let target = match (named.next(), named.next()) {
        (Some(t), None) => *t,
        // (Several at one address are one.)
        (Some(t), Some(_)) if start == Some(t.addr) => *t,
        _ => {
            let mut alone = Lookup::new(function);
            alone.offer_all(
                &candidates,
                |s| (s.addr, s.name.as_str()),
                |i| candidates[i],
            );
            let base = image.image_base();
            alone
                .take()
                .map_err(|e| wrong(e.told_apart(base).describe("function")))?
        }
    };
    let bytes = image
        .bytes_at(target.addr, target.size.file)
        .ok_or_else(|| wrong(format!("{}: its code isn't in the file", target.name)))?;
    let base = image.image_base();
    let mut names: Vec<(u64, Cow<'_, str>)> = syms
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (base.wrapping_add(s.addr), Cow::from(s.name.as_str())))
        .collect();
    names.sort_by_key(|a| a.0);
    names.dedup_by_key(|n| n.0);
    let f = Function {
        name: target.name.clone(),
        isa,
        // (Windows on ARM: Thumb code only.)
        thumb: image.is_thumb(),
        data: None,
        address: base.wrapping_add(target.addr),
        code: bytes,
        symbols: names,
        riscv_arch: None,
        big_endian: image.endian() == turbonop_core::Endian::Big,
        mips_flags: 0,
    };
    let mut found = decoded(&f, labels);
    if sources {
        add_sources(&mut found, &program, isa, target.compiland)?;
    }
    Ok(found)
}
