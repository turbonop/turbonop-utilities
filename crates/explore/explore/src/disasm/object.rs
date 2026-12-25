//! An object's function, or a static library's, to disassemble: as it would be
//! once linked, each
//! operand a relocation fills in naming its symbol
//! ([`turbonop_image::AnyImage::placed_in`]), at its address in the object as
//! laid out, which every other command gives.

use std::borrow::Cow;

use turbonop_core::Endian;
use turbonop_image::{AnyImage, ImageView as _};
use turbonop_listing::disasm::{self, Arch, Function, Labels};
use turbonop_program::Program;

use super::{Disassembly, Request, add_sources, decoded, function_symbol, of_file, wasm_decoded};
use crate::{Error, Session};

/// The function from the object's symbols and its debug information's.
pub(super) fn disassembly(
    session: &Session,
    request: &Request<'_>,
    labels: Labels,
    sources: bool,
) -> Result<Disassembly, Error> {
    let wrong = of_file(request.image);
    let opened = session.open_or_infer(request.image, request.debug)?;
    let program = opened.program()?;
    let image = &program.image;
    let isa = image.arch();
    if !turbonop_isa_code::decodes(isa) {
        return Err(wrong(format!("no disassembler for {}", isa.name())));
    }
    let symbols = program.symbols()?;
    // (By the name its symbol table has too, mangled or with its prefix.)
    let raw = || {
        let all = image.symbols();
        let mut named = all.iter().filter(|s| s.name == request.function.as_bytes());
        let raw = named.next()?;
        // (Several objects of a library may have one each.)
        if named.any(|s| s.address != raw.address) {
            return None;
        }
        symbols
            .iter()
            .find(|s| s.addr == raw.address && !s.folded && s.size.file > 0)
    };
    let target = function_symbol(&program, symbols, request.function)
        .or_else(|why| raw().ok_or(why))
        .map_err(&wrong)?;
    // (A WebAssembly object's own reader, of the one that has it.)
    if let Some(library) = image.static_library()
        && let Some(member) = library
            .member_at(target.addr)
            .and_then(|i| library.members().get(i))
        && member.image.wasm().is_some()
    {
        let start = format!("{:#x}", target.addr.saturating_sub(member.base));
        let f = turbonop_size::wasm::function(member.image_data(), &start).map_err(&wrong)?;
        let mut found = wasm_decoded(&f.at_base(member.base), labels).map_err(&wrong)?;
        if sources {
            add_sources(&mut found, &program, isa, target.compiland)?;
        }
        return Ok(found);
    }
    let code = image
        .bytes_at(target.addr, target.size.file)
        .ok_or_else(|| wrong(format!("{}: outside its section", target.name)))?;
    let mode = disasm::code_mode(image);
    let thumb = isa == Arch::Arm && turbonop_image::ThumbCode::of(image).at(target.addr);
    // (Big-endian ARM's instructions are too, until a linker turns them.)
    let code: Cow<'_, [u8]> = if mode.arm_big_code {
        let mut code = code.to_vec();
        for unit in code.chunks_exact_mut(if thumb { 2 } else { 4 }) {
            unit.reverse();
        }
        code.into()
    } else {
        code.into()
    };
    let f = Function {
        name: target.name.clone(),
        isa,
        thumb,
        data: literals(image, target.addr, code.len() as u64),
        address: target.addr,
        code: &code,
        symbols: names(&program)?,
        riscv_arch: image
            .representative()
            .elf()
            .and_then(|e| e.riscv_arch().map(str::to_string)),
        big_endian: image.endian() == Endian::Big,
        mips_flags: mode.mips_flags.unwrap_or(0),
    };
    let mut found = decoded(&f, labels);
    if sources {
        add_sources(&mut found, &program, isa, target.compiland)?;
    }
    Ok(found)
}

/// The name of each address: its symbols', and what it doesn't define's.
fn names<'p>(program: &'p Program<'_>) -> Result<Vec<(u64, Cow<'p, str>)>, Error> {
    let mut names: Vec<(u64, Cow<'_, str>)> = program
        .symbols()?
        .iter()
        .filter(|s| !s.folded)
        .map(|s| (s.addr, Cow::from(s.name.as_str())))
        .collect();
    let mut demangler = turbonop_demangle::Demangler::new();
    let prefix = program.image.symbol_prefix();
    for s in program
        .image
        .placement()
        .into_iter()
        .flat_map(|p| &p.symbols)
    {
        let name = demangler.source_name(
            &String::from_utf8_lossy(s.name),
            turbonop_demangle::msvc::flags::NO_PTR64,
            prefix,
        );
        names.push((s.address, name.into()));
    }
    names.sort_by_key(|n| n.0);
    names.dedup_by_key(|n| n.0);
    Ok(names)
}

/// Where the code of the function of `size` bytes at `start` gives way to
/// data: an ARM function's literal pool, from its `$d` mapping symbol.
fn literals(image: &AnyImage<'_>, start: u64, size: u64) -> Option<u64> {
    if let Some(library) = image.static_library() {
        let member = library.members().get(library.member_at(start)?)?;
        let start = start.checked_sub(member.base)?;
        return literals(&member.image, start, size)?.checked_add(member.base);
    }
    let AnyImage::ElfObject(object) = image else {
        return None;
    };
    if image.arch() != Arch::Arm {
        return None;
    }
    let elf = object.file().elf();
    let tables = elf.sections().iter();
    let tables = tables.filter(|s| s.kind == turbonop_elf::SectionType::SYMTAB);
    tables
        .flat_map(|t| elf.symbols_in(t))
        .filter(|s| s.name == b"$d" || s.name.starts_with(b"$d."))
        .filter_map(|s| {
            let section = object.section_addresses().get(s.shndx as usize)?;
            section.checked_add(s.value)
        })
        .filter(|&at| at > start && at - start < size)
        .min()
}
