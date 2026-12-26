//! ELF images' references.

use super::*;

/// The cross-reference graph of an ELF image (an executable or shared
/// object), from its symbols, code, and pointers:
///
/// - Pointers: the slots its dynamic relocations (and packed relative
///   ones) fill. An executable with none (not position-independent: the
///   linker resolved every address in place) has its data's aligned words
///   that are the start of a symbol taken as pointers to it.
/// - Roots: the entry point, the exported (dynamic) symbols, the
///   initializers and finalizers the loader calls (`.preinit_array`,
///   `.init_array`, `.fini_array`, `.ctors`, `.dtors`, `DT_INIT`,
///   `DT_FINI`), and thread-local data.
///
/// - Exception data: a function's LSDA (its catch clauses and cleanups, in
///   `.gcc_except_table`, with the type information they name) and its
///   personality routine are attached to it, as its `.eh_frame` FDE says.
///
/// Contributions are compile units', whose input sections
/// DWARF doesn't record: each is taken as one the linker could drop alone
/// (as `-ffunction-sections` and `--gc-sections` make them).
pub fn elf(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    let file = image.elf().ok_or(Error::Format)?;
    let arch = image.arch();
    if !matches!(
        arch,
        Arch::X64
            | Arch::X86
            | Arch::Arm64
            | Arch::Arm
            | Arch::RiscV32
            | Arch::RiscV64
            | Arch::LoongArch32
            | Arch::LoongArch64
            | Arch::PowerPc
            | Arch::PowerPc64
            | Arch::Mips
            | Arch::Mips64
    ) {
        return Err(Error::Machine(arch.name().to_string()));
    }
    let given = Given {
        slots: &image.pointer_slots(),
        in_place: Some(&Some),
        ..Given::default()
    };
    let (mut b, infos) = common(image, model, symbols, arch, given, unnamed);
    native_aot::edges(&mut b, debug);

    attach_exception_data(&mut b, image);

    // Roots.
    let mut roots: Vec<(u32, Root)> = Vec::new();
    if let Some(n) = code_at(&b, file.header().entry) {
        roots.push((n, Root::EntryPoint));
    }
    for sym in file
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::DYNSYM)
        .flat_map(|t| file.symbols_in(t))
    {
        let exported = sym.shndx != section_index::UNDEF
            && matches!(sym.bind, SymbolBinding::GLOBAL | SymbolBinding::WEAK)
            && matches!(
                sym.visibility,
                SymbolVisibility::DEFAULT | SymbolVisibility::PROTECTED
            );
        if exported
            && !sym.name.is_empty()
            && let Some(n) = b.node_at(sym.value)
        {
            roots.push((
                n,
                Root::Export(String::from_utf8_lossy(sym.name).into_owned()),
            ));
        }
    }
    // The loader's initializers and finalizers: arrays of them, and the
    // dynamic table's single ones.
    loader_roots(&b, image, &mut roots);
    // Thread-local data: code reaches it by offsets from the thread's
    // block, which no relocation or address shows.
    for p in image
        .elf_image()
        .iter()
        .flat_map(|i| i.segments())
        .filter(|p| p.kind == SegmentType::TLS)
    {
        for n in within(&b, p.vaddr, p.vaddr.saturating_add(p.memsz)) {
            roots.push((n, Root::LoaderData("thread-local data")));
        }
    }
    // What the linker makes, or keeps, for the loader and the unwinder,
    // which nothing in the image need refer to: `_DYNAMIC`, a note
    // (`__abi_tag`), the global offset table, `__FRAME_END__`.
    for s in file.sections().iter().filter(|s| s.is_alloc()) {
        let what = match (s.kind, s.name) {
            (SectionType::DYNAMIC, _) => "the dynamic table",
            (SectionType::NOTE, _) => "a note",
            (SectionType::PROGBITS, b".got" | b".got.plt") => "the global offset table",
            (_, b".eh_frame" | b".eh_frame_hdr") => "unwind data",
            _ => continue,
        };
        for n in within(&b, s.addr, s.addr.saturating_add(s.size)) {
            roots.push((n, Root::LoaderData(what)));
        }
    }
    // What --gc-sections keeps whatever reaches it: sections named as C
    // identifiers that `__start_` and `__stop_` symbols enumerate (lld's
    // and GNU ld's default; -z start-stop-gc collects them instead). (Not
    // by SHF_GNU_RETAIN, `__attribute__((retain))`: the linker marks the
    // whole output section, `.text` say, if one input section had it.)
    let starts_of: std::collections::HashSet<Vec<u8>> = file
        .sections()
        .iter()
        .filter(|s| s.kind == SectionType::SYMTAB || s.kind == SectionType::DYNSYM)
        .flat_map(|t| file.symbols_in(t))
        .filter_map(|s| s.name.strip_prefix(b"__start_").map(<[u8]>::to_vec))
        .collect();
    for s in file
        .sections()
        .iter()
        .filter(|s| s.is_alloc() && s.size > 0)
    {
        let name = String::from_utf8_lossy(s.name).into_owned();
        if !starts_of.contains(s.name) {
            continue;
        }
        let why = format!("in {name}, which __start_{name} and __stop_{name} enumerate");
        for n in within(&b, s.addr, s.addr.saturating_add(s.size)) {
            roots.push((n, Root::Kept(why.clone())));
        }
    }
    // A function's code is a section of its own, which the linker can drop
    // alone, unless its object was compiled without -ffunction-sections
    // (as recorded): then the object's code is one section, kept whole.
    let compiled = crate::compiled::Compiled::of(debug);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |c| {
        compiled.function_sections(c.compiland) != Some(false)
    })?;
    units_of_data(&mut x, symbols, |c| {
        compiled.data_sections(c) != Some(false)
    });
    Ok(x)
}
