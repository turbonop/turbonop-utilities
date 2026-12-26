//! PE images' references.

use super::*;

/// The graph of a PE image, with its debug information and the model and
/// symbols built from it.
pub fn pe(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    let coff = image.coff().ok_or(Error::Format)?;
    let file = image.pe();
    // (A hybrid's, ARM64EC's say, is its native one.)
    let arch = coff.machine().of_dotnet().0.arch();
    if !matches!(arch, Arch::X64 | Arch::X86 | Arch::Arm64 | Arch::Arm) {
        return Err(Error::Machine(coff.machine().short_name().to_string()));
    }
    let code = Loaded::of(model.sections.iter().filter(|s| s.code()));
    let executable = |addr: u64| code.holds(addr);

    let mut nodes = symbol_nodes(symbols, &executable);
    let names = symbols.iter().map(|s| (s.name.as_str(), s.addr));
    let lists = crate::initializer_lists::of(model, names);
    for g in &lists {
        nodes.push((
            Node {
                start: g.start,
                end: g.end,
                code: false,
            },
            Info {
                name: format!("[{}]", g.name),
                aliases: Vec::new(),
                kind: None,
                unlabeled: None,
            },
        ));
    }
    let relocs = pointer_relocations(file);
    // Linked /FIXED (no base relocations): its data's words that are its
    // addresses, as an ELF executable's without relocations are.
    let pointer_size = pointer_size(file);
    let base = file.map_or(0, |f| f.optional_header().image_base().get());
    let words = if relocs.is_empty() {
        data_words(image, &model.sections, pointer_size, |v| {
            v.checked_sub(base)
        })
    } else {
        Vec::new()
    };
    let slots = relocs.iter().map(|r| r.0);
    let slots = slots.chain(word_slots(&words, &nodes));
    unlabeled_data(
        &mut nodes,
        slots.collect::<Vec<u64>>().into_iter(),
        model,
        unnamed,
    );
    let (mut b, mut infos) = builder(nodes);
    // Nodes are at RVAs: the image starts at 0, and an absolute address
    // code builds (32-bit ARM's) is its preferred base more.
    b.image_base(0);
    b.absolute_bias(base);
    b.mode(turbonop_isa_code::Mode {
        x86_absolute: relocs.is_empty(),
        ..turbonop_listing::disasm::code_mode(image)
    });
    let bytes = |start: u64, end: u64| -> &[u8] { file_bytes(image, start, end - start) };
    jumps(&mut b, model, arch, &bytes);

    // Code (scanned on every core).
    let code = code_nodes(&b, &infos, file);
    b.code_all(arch, &code, &|_| None);
    unnamed_functions(&mut b, &mut infos, image, model, symbols, arch, &|_| None);
    if unnamed == Unnamed::All {
        unnamed_in_code(&mut b, &mut infos, model, arch);
    }

    // A mixed image's IL.
    let has_il = infos.iter().any(|i| i.kind == Some(SymbolKind::IlCode));
    let managed_entry = has_il.then(|| super::clr::mixed(&mut b, image, symbols));

    relocation_edges(&mut b, &infos, image, &relocs);
    word_edges(&mut b, &infos, &words);
    native_aot::edges(&mut b, debug);

    // Without debug information: what a function runs on into, and what
    // data no name tells the use of holds by image-relative address.
    let mut held: Vec<u32> = Vec::new();
    if debug.is_none() {
        if arch == Arch::Arm64 {
            runs_on(&mut b, &bytes);
        }
        if pointer_size == 8 {
            held = held_by_rva(&b, &infos, image, model);
        }
    }

    exception_edges(&mut b, file);
    let delay_data = delay_load_data(&b, file);
    rva_table_edges(&mut b, &infos, file);

    // (The runtime calls a mixed program's entry point.)
    let mut roots = image_roots(&b, file, managed_entry.flatten());
    roots.extend(held.into_iter().map(|n| {
        let why = "data with no name to tell its use holds its address";
        (n, Root::Kept(why.to_string()))
    }));
    roots.extend(
        delay_data
            .into_iter()
            .map(|n| (n, Root::LoaderData("a delay-load import"))),
    );
    for (i, info) in infos.iter().enumerate() {
        if let Some(what) = info.kind.and_then(loader_data) {
            roots.push((i as u32, Root::LoaderData(what)));
        }
    }
    for g in &lists {
        for n in within(&b, g.start, g.end) {
            roots.push((n, Root::Initializers(g.name.clone())));
        }
    }

    if turbonop_program_model::toolchain::Toolchain::of(image, Some(debug))
        == turbonop_program_model::toolchain::Toolchain::Msvc
    {
        return finish(b, &infos, roots, debug, arch, Linker::Msvc, |c| {
            c.characteristics & LNK_COMDAT != 0
        });
    }
    // With DWARF, MinGW's linkers (GNU ld, and lld's MinGW driver) link
    // as ELF linkers do: a function's code is a section of its own if its
    // object was compiled with -ffunction-sections, dropped by
    // --gc-sections when nothing refers to it.
    let compiled = crate::compiled::Compiled::of(debug);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::Elf, |c| {
        compiled.function_sections(c.compiland) != Some(false)
    })?;
    units_of_data(&mut x, symbols, |c| {
        compiled.data_sections(c) != Some(false)
    });
    Ok(x)
}

/// The bytes at an RVA, if the file has them.
fn rva_bytes<'d>(file: Option<&ImageFile<'d>>, rva: u32, len: u32) -> Option<&'d [u8]> {
    file?.bytes_at_rva(Rva(rva), len).ok()
}

/// How many bytes a pointer is.
fn pointer_size(file: Option<&ImageFile<'_>>) -> u64 {
    if file.is_some_and(|f| f.optional_header().is_64()) {
        8
    } else {
        4
    }
}

/// A pointer at each of `relocs` (its RVA and width), the base relocations.
fn relocation_edges(
    b: &mut Builder,
    infos: &[Info],
    image: &turbonop_image::AnyImage<'_>,
    relocs: &[(u64, u32)],
) {
    let file = image.pe();
    let base = file.map_or(0, |f| f.optional_header().image_base().get());
    // Each vtable's RTTI slot: the pointer just before it.
    let mut rtti_slots = rustc_hash::FxHashMap::default();
    for (i, info) in infos.iter().enumerate() {
        if info.name.contains("`vftable'") || info.aliases.iter().any(|a| a.contains("`vftable'")) {
            let start = b.nodes()[i].start;
            if let Some(slot) = start.checked_sub(pointer_size(file)) {
                rtti_slots.insert(slot, i as u32);
            }
        }
    }

    // Pointers, from the base relocations.
    for &(slot, width) in relocs {
        let Some(bytes) = rva_bytes(file, slot as u32, width) else {
            continue;
        };
        let value = if width == 8 {
            u64::from_le_bytes(bytes.try_into().unwrap_or_default())
        } else {
            u64::from(u32::from_le_bytes(bytes.try_into().unwrap_or_default()))
        };
        let Some(to) = value.checked_sub(base) else {
            continue;
        };
        // (Only if it is one: without RTTI, the slot is the last of the
        // vtable before.)
        if let Some(&vtable) = rtti_slots.get(&slot)
            && let Some(t) = b.node_at(to)
            && infos[t as usize]
                .name
                .contains("`RTTI Complete Object Locator'")
        {
            b.edge(vtable, t, Edge::Attached);
            continue;
        }
        let in_code = b.node_at(slot).is_some_and(|f| b.nodes()[f as usize].code);
        b.edge_at(
            slot,
            to,
            if in_code {
                Edge::Address
            } else {
                Edge::Pointer
            },
        );
    }
}

/// The functions that data no name tells the use of (a throw's copy
/// constructors) holds by image-relative address.
fn held_by_rva(
    b: &Builder,
    infos: &[Info],
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
) -> Vec<u32> {
    let file = image.pe();
    let mut held: Vec<u32> = Vec::new();
    let pdata = file
        .and_then(|f| f.data_directory(directory::EXCEPTION))
        .map_or(0..0, |d| {
            let start = u64::from(d.virtual_address.get());
            start..start + u64::from(d.size.get())
        });
    for (slot, to) in data_words(image, &model.sections, 4, Some) {
        let known = pdata.contains(&slot)
            || b.node_at(slot).is_some_and(|n| {
                let info = &infos[n as usize];
                info.kind.is_some_and(|k| is_rva_table(k, &info.name))
            });
        if !known
            && let Some(n) = b.node_starting_at(to)
            && b.nodes()[n as usize].code
        {
            held.push(n);
        }
    }
    held.sort_unstable();
    held.dedup();
    held
}

/// Exception data: functions own their .pdata entries, which own their
/// unwind data.
fn exception_edges(b: &mut Builder, file: Option<&ImageFile<'_>>) {
    for e in file.into_iter().flat_map(ImageFile::runtime_functions) {
        let entry = u64::from(e.rva.0);
        let (Some(func), Some(pdata)) =
            (b.node_at(u64::from(e.function.begin().0)), b.node_at(entry))
        else {
            continue;
        };
        b.edge(func, pdata, Edge::Attached);
        let unwind = match e.function {
            RuntimeFunction::X64 { unwind, .. } => Some(unwind.0),
            RuntimeFunction::Arm { unwind, .. } => (unwind & 3 == 0).then_some(unwind),
        };
        if let Some(u) = unwind.and_then(|u| b.node_at(u64::from(u))) {
            b.edge(pdata, u, Edge::Attached);
        }
    }
}

/// What delay-load descriptors name by RVA (the module handle, and each
/// table's entries up to and including the zero that ends it): the
/// delay-load helper reads it, as the loader reads imports.
fn delay_load_data(b: &Builder, file: Option<&ImageFile<'_>>) -> Vec<u32> {
    let mut delay_data: Vec<u32> = Vec::new();
    for dll in file.into_iter().flat_map(ImageFile::delay_imports) {
        let d = dll.descriptor;
        if let Some(h) = dll.rva(d.module_handle.get())
            && let Some(n) = b.node_at(u64::from(h.0))
        {
            delay_data.push(n);
        }
        for table in [
            d.import_address_table.get(),
            d.import_name_table.get(),
            d.bound_import_address_table.get(),
            d.unload_information_table.get(),
        ] {
            let Some(start) = dll.rva(table) else {
                continue;
            };
            for i in 0..1 << 16 {
                let at = u64::from(start.0) + i * pointer_size(file);
                // (An RVA is 32 bits: a table that runs past them ends.)
                let Ok(rva) = u32::try_from(at) else {
                    break;
                };
                let Some(entry) = rva_bytes(file, rva, pointer_size(file) as u32) else {
                    break;
                };
                if let Some(n) = b.node_at(at) {
                    delay_data.push(n);
                }
                if entry.iter().all(|&x| x == 0) {
                    break;
                }
            }
        }
    }
    delay_data.sort_unstable();
    delay_data.dedup();
    delay_data
}

/// RVA tables: values that are the start of code or of another table.
fn rva_table_edges(b: &mut Builder, infos: &[Info], file: Option<&ImageFile<'_>>) {
    let tables: Vec<u32> = (0..infos.len() as u32)
        .filter(|&i| {
            infos[i as usize]
                .kind
                .is_some_and(|k| is_rva_table(k, &infos[i as usize].name))
        })
        .collect();
    let mut targets = rustc_hash::FxHashMap::default();
    for (i, n) in b.nodes().iter().enumerate() {
        let table = tables.binary_search(&(i as u32)).is_ok();
        if n.code || table {
            targets.entry(n.start).or_insert((i as u32, table));
        }
    }
    for (at, to) in b.forwards() {
        if let Some(n) = b.node_starting_at(to) {
            targets.entry(at).or_insert((n, false));
        }
    }
    for &t in &tables {
        let n = b.nodes()[t as usize];
        let (Ok(rva), Ok(len)) = (u32::try_from(n.start), u32::try_from(n.end - n.start)) else {
            continue;
        };
        let Some(bytes) = rva_bytes(file, rva, len) else {
            continue;
        };
        for w in bytes.windows(4) {
            let v = u64::from(u32::from_le_bytes([w[0], w[1], w[2], w[3]]));
            if let Some(&(to, table)) = targets.get(&v) {
                b.edge(t, to, if table { Edge::Attached } else { Edge::Pointer });
            }
        }
    }
}

/// The roots an image's headers and directories say: its entry point (and
/// `managed_entry`, a mixed program's own), exports, what each directory
/// holds, and its thread-local data.
fn image_roots(
    b: &Builder,
    file: Option<&ImageFile<'_>>,
    managed_entry: Option<u32>,
) -> Vec<(u32, Root)> {
    let base = file.map_or(0, |f| f.optional_header().image_base().get());
    let mut roots: Vec<(u32, Root)> = Vec::new();
    if let Some(h) = file.map(ImageFile::optional_header)
        && let Some(n) = code_at(b, u64::from(h.address_of_entry_point()))
    {
        roots.push((n, Root::EntryPoint));
    }
    // (The runtime calls a mixed program's.)
    if let Some(n) = managed_entry {
        roots.push((n, Root::EntryPoint));
    }
    if let Some(exports) = file.and_then(ImageFile::exports) {
        for e in exports.iter() {
            if let turbonop_pe_image::exports::ExportTarget::Rva(rva) = e.target
                && let Some(n) = b.node_at(u64::from(rva.0))
            {
                let name = e.name.map_or_else(
                    || format!("#{}", e.ordinal),
                    |n| String::from_utf8_lossy(n).into_owned(),
                );
                roots.push((n, Root::Export(name)));
            }
        }
    }
    for (index, name) in [
        (directory::LOAD_CONFIG, "load config"),
        (directory::TLS, "TLS"),
        (directory::IMPORT, "import"),
        (directory::IAT, "import address table"),
        (directory::RESOURCE, "resource"),
        (directory::DEBUG, "debug"),
        (directory::DELAY_IMPORT, "delay-load import"),
    ] {
        if let Some(d) = file.and_then(|f| f.data_directory(index)) {
            let start = u64::from(d.virtual_address.get());
            let end = start + u64::from(d.size.get());
            let mut inside = within(b, start, end);
            if inside.is_empty()
                && let Some(n) = b.node_at(start)
            {
                inside.push(n);
            }
            roots.extend(inside.into_iter().map(|n| (n, Root::Directory(name))));
        }
    }
    // Thread-local data: code reaches it by offsets from the thread's
    // block, which no relocation or address shows.
    if let Some(t) = file.and_then(ImageFile::tls) {
        let start = t.start_of_raw_data.get().wrapping_sub(base);
        let end = t.end_of_raw_data.get().wrapping_sub(base) + u64::from(t.size_of_zero_fill);
        if start < end {
            for n in within(b, start, end) {
                roots.push((n, Root::LoaderData("thread-local data")));
            }
        }
    }
    roots
}

/// Each function of its machine's code, and its bytes.
fn code_nodes<'d>(
    b: &Builder,
    infos: &[Info],
    file: Option<&ImageFile<'d>>,
) -> Vec<(u32, &'d [u8])> {
    let mut code: Vec<(u32, &'d [u8])> = Vec::new();
    for i in 0..b.nodes().len() as u32 {
        let n = b.nodes()[i as usize];
        // (IL is none of its machine's.)
        if !n.code || infos[i as usize].kind == Some(SymbolKind::IlCode) {
            continue;
        }
        let len = u32::try_from(n.end - n.start).unwrap_or(u32::MAX);
        let Ok(rva) = u32::try_from(n.start) else {
            continue;
        };
        if let Some(bytes) = rva_bytes(file, rva, len).or_else(|| {
            // A function's last bytes can lie past its section's file data.
            rva_bytes(file, rva, 0).map(|_| &[][..])
        }) {
            code.push((i, bytes));
        }
    }
    code
}

/// The base relocations of whole pointers: the RVA and width of each.
fn pointer_relocations(file: Option<&ImageFile<'_>>) -> Vec<(u64, u32)> {
    file.into_iter()
        .flat_map(ImageFile::base_relocations)
        .filter_map(|r| match r.kind {
            base_relocation_type::DIR64 => Some((u64::from(r.rva.0), 8)),
            base_relocation_type::HIGHLOW => Some((u64::from(r.rva.0), 4)),
            _ => None,
        })
        .collect()
}

/// ARM64 code that runs on into the code right after it: a function whose
/// unwind data is in pieces, each found as a function where none is named.
/// (Code that ends in a call which doesn't return reads as this too: what
/// follows it isn't called unreachable for it.)
fn runs_on<'d>(b: &mut Builder, bytes: &dyn Fn(u64, u64) -> &'d [u8]) {
    let mut on: Vec<(u64, u64)> = Vec::new();
    for pair in b.nodes().windows(2) {
        let (from, to) = (pair[0], pair[1]);
        if !from.code || !to.code || from.end != to.start || from.end - from.start < 4 {
            continue;
        }
        let Ok(last) = <[u8; 4]>::try_from(bytes(from.end - 4, from.end)) else {
            continue;
        };
        let last = u32::from_le_bytes(last);
        let ends = last >> 26 == 0b00_0101 // b
            || last >> 25 == 0b110_1011 && last >> 21 & 0b11 != 1 // br, ret (not blr)
            || last >> 21 == 0b110_1010_0001 // brk
            || last == 0xD503_201F // nop: padding
            || last >> 16 == 0; // udf, zeros: padding
        if !ends {
            on.push((from.end - 4, to.start));
        }
    }
    for (at, to) in on {
        b.edge_at(at, to, Edge::Jump);
    }
}
