//! A PE image's function, to disassemble.

use std::borrow::Cow;

use turbonop_image::{AnyImage, ImageView as _};
use turbonop_listing::disasm::{Arch, Function, Labels};

use super::{Disassembly, Request, add_sources, decoded, function_symbol, of_file};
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
    let target = function_symbol(&program, syms, function).map_err(wrong)?;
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
        big_endian: false,
        mips_flags: 0,
    };
    let mut found = decoded(&f, labels);
    if sources {
        add_sources(&mut found, &program, isa, target.compiland)?;
    }
    Ok(found)
}
