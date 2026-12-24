//! A PE image's function, to disassemble.

use std::borrow::Cow;

use turbonop_coff::Machine;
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
    let file = image.pe().ok_or_else(|| wrong("not a PE image".into()))?;
    let isa = match file.machine() {
        Machine::AMD64 => Arch::X64,
        Machine::I386 | Machine::CHPE_X86 => Arch::X86,
        Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X => Arch::Arm64,
        Machine::ARMNT | Machine::THUMB => Arch::Arm,
        m => {
            return Err(wrong(format!("no disassembler for machine {m:#06x}")));
        }
    };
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
    let target = candidates
        .iter()
        .find(|s| s.name == function || start == Some(s.addr))
        .copied();
    let target = match target {
        Some(t) => t,
        None => {
            let mut alone = Lookup::new(function);
            alone.offer_all(
                &candidates,
                |s| (s.addr, s.name.as_str()),
                |i| candidates[i],
            );
            alone.take().map_err(|e| wrong(e.describe("function")))?
        }
    };
    let rva = u32::try_from(target.addr).map_err(|_| wrong("bad address".into()))?;
    let size = u32::try_from(target.size.file).map_err(|_| wrong("bad size".into()))?;
    let bytes = file
        .bytes_at_rva(turbonop_core::Rva(rva), size)
        .map_err(|e| wrong(format!("{}: {e}", target.name)))?;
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
        thumb: isa == Arch::Arm,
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
