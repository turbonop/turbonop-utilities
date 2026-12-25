//! Targets that call the format crates' APIs directly, rather than through
//! `hexcavator`: each model's reader and its writer's round trip (read,
//! write, read again, compare), the images' readers, the object view, the
//! archive writers, and module-definition files.
//!
//! A round trip that doesn't hold panics, so that the supervisor saves
//! the input as a finding.

use std::borrow::Cow;

/// The first offset at which `a` and `b` differ.
fn first_difference(a: &[u8], b: &[u8]) -> Option<usize> {
    a.iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .or_else(|| (a.len() != b.len()).then(|| a.len().min(b.len())))
}

/// Panics, naming where, unless `a` and `b` are the same bytes.
fn same_bytes(what: &str, a: &[u8], b: &[u8]) {
    if let Some(at) = first_difference(a, b) {
        panic!("{what}: differ at {at} ({} and {} bytes)", a.len(), b.len());
    }
}

/// A universal file's image for `arch`, if it lies within the file.
fn fat_member<'d>(data: &'d [u8], arch: &turbonop_macho::FatArch) -> Option<&'d [u8]> {
    let start = usize::try_from(arch.offset).ok()?;
    let end = start.checked_add(usize::try_from(arch.size).ok()?)?;
    data.get(start..end)
}

// ------------------------------------------------------------ COFF

/// Whether two COFF objects hold the same thing (their layouts aside, and
/// the relocation-overflow flag, which a fresh layout sets as needed): the
/// roundtrip example's rule.
fn same_coff(a: &turbonop_coff_object::Object<'_>, b: &turbonop_coff_object::Object<'_>) -> bool {
    use turbonop_coff::section_characteristics as scn;
    a.format == b.format
        && a.machine == b.machine
        && a.time_date_stamp == b.time_date_stamp
        && a.characteristics == b.characteristics
        && a.optional_header == b.optional_header
        && a.symbols == b.symbols
        && a.sections.len() == b.sections.len()
        && a.sections.iter().zip(&b.sections).all(|(x, y)| {
            x.name == y.name
                && x.virtual_size == y.virtual_size
                && x.virtual_address == y.virtual_address
                && x.characteristics & !scn::LNK_NRELOC_OVFL
                    == y.characteristics & !scn::LNK_NRELOC_OVFL
                && x.data == y.data
                && x.relocations == y.relocations
                && x.line_numbers == y.line_numbers
        })
}

/// COFF objects raised into a module: never a panic; and one that
/// raises, lowered, the bytes it was. Raised on to functions of blocks:
/// never a panic; lowered in the original order, the bytes it was; and
/// shuffled, it lowers or says why.
pub(crate) fn raise(data: &[u8], _: &crate::Scratch) {
    let Ok(module) = turbonop_raise::coff::raise(data) else {
        return;
    };
    match turbonop_raise::coff::lower(&module) {
        Ok(out) => same_bytes("raised and lowered", &out, data),
        Err(e) => panic!("raised, but didn't lower: {e}"),
    }
    let Ok(functions) = turbonop_raise::function::raise(module) else {
        return;
    };
    match functions.lower(&functions.identity()) {
        Ok(lowered) => match turbonop_raise::coff::lower(&lowered.module) {
            Ok(out) => same_bytes("raised to blocks and lowered in order", &out, data),
            Err(e) => panic!("raised to blocks, but didn't lower: {e}"),
        },
        Err(e) => panic!("raised to blocks, but didn't lower in order: {e}"),
    }
    let orders: Vec<Vec<usize>> = functions
        .functions
        .iter()
        .enumerate()
        .map(|(i, f)| turbonop_raise::function::shuffle(f, i as u64))
        .collect();
    if let Ok(lowered) = functions.lower(&orders) {
        let _ = turbonop_raise::coff::lower(&lowered.module);
    }
}

/// COFF objects into the model: written back unchanged, the same bytes;
/// as a skeleton, the same bytes; laid out afresh, read back the same,
/// and written again the same; to the other header and back, what the
/// fresh layout wrote. Import objects: read, written, read back the same.
pub(crate) fn coff_model(data: &[u8], _: &crate::Scratch) {
    use turbonop_coff_object::import_object::ImportObject;
    use turbonop_coff_object::{File, Format, Object};
    if ImportObject::is_import_object(data) {
        if let Ok(i) = ImportObject::parse(data)
            && let Ok(bytes) = i.to_vec()
        {
            let back = ImportObject::parse(&bytes).expect("an import object written reads");
            fn fields<'d>(i: &ImportObject<'d>) -> impl PartialEq + core::fmt::Debug + use<'d> {
                (
                    i.version,
                    i.machine,
                    i.time_date_stamp,
                    i.ordinal_or_hint,
                    i.kind,
                    i.name_type,
                    i.reserved,
                    i.symbol,
                    i.dll,
                    i.export_name,
                )
            }
            assert_eq!(fields(&i), fields(&back), "import object round trip");
            same_bytes(
                "import object written twice",
                &back.to_vec().expect("written again"),
                &bytes,
            );
        }
        return;
    }
    let object = match File::parse(data) {
        Ok(File::Object(o)) => o,
        Ok(opaque @ File::Opaque { .. }) => {
            same_bytes("an opaque object", &opaque.write().expect("written"), data);
            return;
        }
        Err(_) => return,
    };
    let Ok(out) = object.write() else {
        return;
    };
    if object.has_recorded_layout() {
        // (Every part kept its size: nothing changed.)
        same_bytes("written back unchanged", &out, data);
    }
    if let Ok(s) = object.write_skeleton(64) {
        same_bytes("the skeleton, gathered", &s.to_file(), &out);
    }
    let again = Object::parse(&out).expect("what the model wrote reads");
    assert!(same_coff(&again, &object), "written, read back differently");
    let mut fresh = object.clone();
    fresh.forget_layout();
    let Ok(fresh_bytes) = fresh.write() else {
        return;
    };
    let back = Object::parse(&fresh_bytes).expect("a fresh layout reads");
    assert!(
        same_coff(&back, &object),
        "laid out afresh, read back differently"
    );
    same_bytes(
        "a fresh layout read and written again",
        &back.write().expect("written again"),
        &fresh_bytes,
    );
    let other = match object.format {
        Format::Regular => Format::BigObj,
        Format::BigObj => Format::Regular,
    };
    let mut converted = object.clone();
    if converted.set_format(other).is_ok()
        && let Ok(bytes) = converted.write()
    {
        let mut back = Object::parse(&bytes)
            .expect("a converted object reads")
            .into_owned();
        back.set_format(object.format)
            .expect("converted back to its header");
        // (The style is a guess from the layout read, which the other
        // header's fresh layout needn't suggest.)
        back.style = object.style;
        same_bytes(
            "to the other header and back",
            &back.write().expect("written"),
            &fresh_bytes,
        );
    }
}

// ------------------------------------------------------------ ELF

/// Whether two ELF models hold the same values (string tables aside, which
/// a fresh layout writes its own way, and offsets): the roundtrip example's
/// rule.
fn same_elf(
    a: &turbonop_elf_object::Object<'_>,
    b: &turbonop_elf_object::Object<'_>,
) -> Result<(), String> {
    use turbonop_elf_object::Data;
    if a.header != b.header || a.sections.len() != b.sections.len() {
        return Err("header or section count".into());
    }
    for (i, (x, y)) in a.sections.iter().zip(&b.sections).enumerate() {
        let header = |s: &turbonop_elf_object::Section<'_>| {
            (
                s.name.to_vec(),
                s.kind,
                s.flags,
                s.addr,
                s.link,
                s.info,
                s.addralign,
                s.entsize,
            )
        };
        if header(x) != header(y) {
            return Err(format!("section {i}'s header"));
        }
        match (&x.data, &y.data) {
            (Data::Symbols(p), Data::Symbols(q)) => {
                if p.len() != q.len()
                    || p.iter().zip(q).any(|(s, t)| {
                        (&s.name, s.value, s.size, s.info, s.other, s.shndx, s.xindex)
                            != (&t.name, t.value, t.size, t.info, t.other, t.shndx, t.xindex)
                    })
                {
                    return Err(format!("section {i}'s symbols"));
                }
            }
            (Data::Bytes(_), Data::Bytes(_)) if x.kind == turbonop_elf::SectionType::STRTAB => {}
            (p, q) if p != q => return Err(format!("section {i}'s contents")),
            _ => {}
        }
    }
    Ok(())
}

/// ELF objects into the model: written back unchanged, the same bytes, as
/// parts too; their relocations decoded and encoded again, the same bytes;
/// laid out afresh, read back the same, and written again the same.
pub(crate) fn elf_model(data: &[u8], _: &crate::Scratch) {
    use turbonop_elf_object::{Data, Object};
    let Ok(object) = Object::parse(data) else {
        return;
    };
    let Ok(out) = object.write() else {
        return;
    };
    if object.keeps_layout() {
        same_bytes("written back unchanged", &out, data);
    }
    let parts = object.write_parts().expect("written as parts, as whole");
    assert_eq!(parts.size, out.len() as u64, "the parts' size");
    same_bytes("the parts, gathered", &parts.parts.concat(), &out);
    let mut decoded = object.clone();
    for s in &mut decoded.sections {
        if let Data::Relocations(r) = &mut s.data {
            r.values_mut();
        }
    }
    if let Ok(bytes) = decoded.write() {
        same_bytes("relocations encoded again", &bytes, &out);
    }
    // (A fresh layout pads each section to its alignment: one of more than
    // 16 MiB asks for a file past the harness's cap, which is no fault.)
    if object.sections.iter().any(|s| s.addralign > 1 << 24) {
        return;
    }
    let mut fresh = object.clone();
    fresh.forget_layout();
    let Ok(fresh_bytes) = fresh.write() else {
        return;
    };
    let back = Object::parse(&fresh_bytes).expect("a fresh layout reads");
    if let Err(e) = same_elf(&object, &back) {
        panic!("laid out afresh, read back differently: {e}");
    }
    same_bytes(
        "a fresh layout read and written again",
        &back.write().expect("written again"),
        &fresh_bytes,
    );
}

// ------------------------------------------------------------ Mach-O

/// Whether two Mach-O models hold the same values (offsets and the string
/// table aside): the roundtrip example's rule.
fn same_macho(
    a: &turbonop_macho_object::Object<'_>,
    b: &turbonop_macho_object::Object<'_>,
) -> Result<(), String> {
    if a.header != b.header {
        return Err("the header".into());
    }
    if a.commands.len() != b.commands.len() {
        return Err("the command count".into());
    }
    for (i, (x, y)) in a.commands.iter().zip(&b.commands).enumerate() {
        if x != y {
            return Err(format!("command {i} ({:#x})", x.cmd().0));
        }
    }
    if a.symbols.len() != b.symbols.len() {
        return Err("the symbol count".into());
    }
    for (i, (s, t)) in a.symbols.iter().zip(&b.symbols).enumerate() {
        let value =
            |s: &turbonop_macho_object::Symbol<'_>| s.indirect.is_none().then_some(s.n_value);
        if (&s.name, s.n_type, s.n_sect, s.n_desc, value(s), &s.indirect)
            != (&t.name, t.n_type, t.n_sect, t.n_desc, value(t), &t.indirect)
        {
            return Err(format!("symbol {i}"));
        }
    }
    if a.indirect_symbols != b.indirect_symbols {
        return Err("the indirect symbols".into());
    }
    Ok(())
}

/// Mach-O objects into the model: written back unchanged, the same bytes;
/// laid out afresh, read back the same, and written again the same; given
/// LLVM's addresses, written and read.
pub(crate) fn macho_model(data: &[u8], _: &crate::Scratch) {
    use turbonop_macho_object::Object;
    // (A universal file's objects, each.)
    if turbonop_macho::is_fat(data) {
        if let Some(archs) = turbonop_macho::fat_archs(data) {
            for a in archs.iter().take(8) {
                if let Some(slice) = fat_member(data, a) {
                    macho_object(slice);
                }
            }
        }
        return;
    }
    let _ = Object::parse;
    macho_object(data);
}

fn macho_object(data: &[u8]) {
    use turbonop_macho_object::Object;
    let Ok(object) = Object::parse(data) else {
        return;
    };
    let Ok(out) = object.write() else {
        return;
    };
    if object.keeps_layout() {
        same_bytes("written back unchanged", &out, data);
    }
    let mut fresh = object.clone();
    fresh.forget_layout();
    let Ok(fresh_bytes) = fresh.write() else {
        return;
    };
    let back = Object::parse(&fresh_bytes).expect("a fresh layout reads");
    if let Err(e) = same_macho(&object, &back) {
        panic!("laid out afresh, read back differently: {e}");
    }
    same_bytes(
        "a fresh layout read and written again",
        &back.write().expect("written again"),
        &fresh_bytes,
    );
    let mut moved = object.clone();
    let _ = moved.assign_addresses();
    moved.forget_layout();
    if let Ok(bytes) = moved.write() {
        let _ = Object::parse(&bytes).expect("an object given LLVM's addresses reads");
    }
}

// ------------------------------------------------------------ the object view

/// The view of `a`, a model, says what the view of `b`, the object read in
/// place, says (object-any's tests' rule): the same sections (the contents
/// of those the model holds as bytes), symbols, relocations, and groups.
fn same_view<'m, 'd>(
    a: &impl turbonop_object::ObjectView<'m>,
    b: &impl turbonop_object::ObjectView<'d>,
    decoded: impl Fn(turbonop_object::SectionNumber) -> bool,
) {
    use turbonop_object::{ObjectSection, ObjectSymbol};
    assert_eq!(
        (
            a.format(),
            a.machine(),
            a.arch(),
            a.endian(),
            a.section_count()
        ),
        (
            b.format(),
            b.machine(),
            b.arch(),
            b.endian(),
            b.section_count()
        ),
        "the views' headers"
    );
    for (x, y) in a.sections().zip(b.sections()) {
        let fields = |s: &ObjectSection<'_>| {
            (
                s.number,
                s.name.to_vec(),
                s.segment.to_vec(),
                s.alignment,
                s.kind,
                s.flags,
            )
        };
        assert_eq!(fields(&x), fields(&y), "{:?}: a section", a.format());
        if !decoded(x.number) {
            assert_eq!(x.size, y.size, "{:?}: a section's size", a.format());
            assert_eq!(
                x.contents.unwrap_or_default(),
                y.contents.unwrap_or_default(),
                "{:?}: a section's contents",
                a.format()
            );
        }
        assert_eq!(
            a.relocations(x.number),
            b.relocations(y.number),
            "{:?}: a section's relocations",
            a.format()
        );
    }
    let symbols = |s: ObjectSymbol<'_>| {
        (
            s.index,
            s.name.to_vec(),
            s.binding,
            s.definition,
            s.kind,
            s.value,
            s.size,
            s.hidden,
            s.weak_external,
            s.format_specific,
        )
    };
    let (x, y): (Vec<_>, Vec<_>) = (
        a.symbols().map(symbols).collect(),
        b.symbols().map(symbols).collect(),
    );
    if let Some(k) = (0..x.len().max(y.len())).find(|&k| x.get(k) != y.get(k)) {
        panic!(
            "{:?}: the symbols: {k}: the model's {:?}, the file's {:?}",
            a.format(),
            x.get(k),
            y.get(k)
        );
    }
    let groups = |g: turbonop_object::Group<'_>| (g.signature.to_vec(), g.members, g.selection);
    assert!(
        a.groups()
            .into_iter()
            .map(groups)
            .eq(b.groups().into_iter().map(groups)),
        "{:?}: the groups",
        a.format()
    );
}

/// Everything the view says of an object.
struct Walk;

impl<'d> turbonop_object_any::Visit<'d> for Walk {
    type Output = ();
    fn visit<O: turbonop_object::ObjectView<'d>>(self, o: &O) {
        let _ = (
            o.format(),
            o.machine(),
            o.arch(),
            o.endian(),
            o.section_count(),
        );
        for s in o.sections().take(1 << 16) {
            let _ = o.relocations(s.number);
            let _ = o.section(s.number);
        }
        let _ = o.symbols().count();
        let _ = o.external_symbols().count();
        let _ = o.groups();
        let _ = o.lto_symbols();
    }
}

/// Objects on the common view, read in place (every ELF and Mach-O file as
/// one, as LLVM's `ObjectFile` reads them) and as models, which must say
/// what the files say; and the models written through `AnyModel`.
pub(crate) fn object_view(data: &[u8], _: &crate::Scratch) {
    use turbonop_object_any::{AnyModel, AnyObject};
    // Its relocations applied, as every analysis reads it.
    if let Ok(image) = turbonop_image::AnyImage::parse(data)
        && let Some(file) = image.placed_file()
        && let Ok(placed) = image.placed_in(&file)
    {
        use turbonop_image::ImageView as _;
        let _ = (placed.pointer_slots(), placed.import_slots());
    }
    if let Ok(o) = AnyObject::parse_any(data) {
        o.visit(Walk);
    }
    let Ok(file) = AnyObject::parse(data) else {
        return;
    };
    file.visit(Walk);
    match &file {
        AnyObject::Coff(f) => {
            if let Ok(model) = turbonop_coff_object::Object::parse(data) {
                same_view(&&model, f, |_| false);
            }
        }
        AnyObject::Elf(f) => {
            if let Ok(model) = turbonop_elf_object::Object::parse(data) {
                let decoded = |i: turbonop_object::SectionNumber| {
                    !matches!(
                        model.sections.get(i.0 as usize).map(|s| &s.data),
                        Some(
                            turbonop_elf_object::Data::Bytes(_) | turbonop_elf_object::Data::NoBits
                        )
                    )
                };
                same_view(&&model, f, decoded);
            }
        }
        AnyObject::MachO(f) => {
            if let Ok(model) = turbonop_macho_object::Object::parse(data) {
                same_view(&&model, f, |_| false);
            }
        }
        AnyObject::Bitcode(_) => {}
    }
    if let Ok(model) = AnyModel::parse(data) {
        model.visit(Walk);
        let _ = model.write();
    }
}

// ------------------------------------------------------------ images

/// PE, ELF, and Mach-O images and WebAssembly modules, read by their own
/// crates' readers: every table they read on demand.
pub(crate) fn images(data: &[u8], _: &crate::Scratch) {
    pe_image(data);
    elf_image(data);
    if turbonop_macho::is_fat(data) {
        if let Some(archs) = turbonop_macho::fat_archs(data) {
            for a in archs.iter().take(8) {
                if let Some(slice) = fat_member(data, a) {
                    macho_image(slice);
                }
            }
        }
    } else {
        macho_image(data);
    }
    wasm_module(data);
}

fn pe_image(data: &[u8]) {
    use turbonop_pe_image::ImageFile;
    let Ok(pe) = ImageFile::parse(data) else {
        return;
    };
    let _ = (
        pe.machine(),
        pe.is_dll(),
        pe.data_directories(),
        pe.symbols(),
    );
    let _ = (
        pe.section_addresses(),
        pe.debug_directories(),
        pe.is_reproducible(),
    );
    for s in pe.sections() {
        let _ = (pe.section_name(s), pe.section_data(s));
        let _ = pe.bytes_at_rva(turbonop_core::Rva(s.virtual_address.get()), 16);
    }
    for i in 0..pe.data_directories().len() {
        let _ = pe.checksum_and_directory_offsets(i);
    }
    let _ = (pe.debug_entries().count(), pe.codeview());
    for f in pe.runtime_functions().take(1 << 12) {
        if let turbonop_pe_image::exception::RuntimeFunction::X64 { unwind, .. } = f.function {
            let _ = pe.x64_unwind_info(unwind);
        }
    }
    if let Some(e) = pe.exports() {
        let _ = (
            e.dll_name(),
            e.ordinal_base(),
            e.names().count(),
            e.iter().count(),
        );
    }
    let _ = (
        pe.rich(),
        pe.certificates(),
        pe.bound_imports(),
        pe.clr(),
        pe.overlay(),
    );
    for dll in pe.imports().take(1 << 10) {
        let _ = dll.thunks().take(1 << 12).count();
    }
    for dll in pe.delay_imports().take(1 << 10) {
        let _ = dll.thunks().take(1 << 12).count();
    }
    if let Some(lc) = pe.load_config() {
        let _ = (
            lc.guard_cf_functions(),
            lc.safe_seh_handlers(),
            lc.hybrid_metadata(),
        );
        let _ = (lc.guard_eh_continuations(), lc.volatile_metadata());
    }
    let _ = pe.is_arm64ec();
    let _ = pe.base_relocation_blocks().take(1 << 12).count();
    let _ = pe.base_relocations().take(1 << 16).count();
    if let Some(root) = pe.resource_root() {
        let _ = root.iter().take(1 << 10).count();
    }
    let _ = (
        pe.tls(),
        pe.tls_callbacks().take(1 << 10).count(),
        pe.version_info(),
    );
}

fn elf_image(data: &[u8]) {
    use turbonop_elf_image::ImageFile;
    let Ok(elf) = ImageFile::parse(data) else {
        return;
    };
    let _ = (
        elf.symbols(),
        elf.section_addresses(),
        elf.segments(),
        elf.build_id(),
    );
    for s in elf.sections() {
        let _ = elf.section_data(s);
        let _ = (elf.symbols_in(s), elf.relocations_in(s), elf.relr(s));
        let _ = elf.notes_in(elf.section_data(s));
        let _ = (elf.eh_frame(s), elf.eh_frame_hdr(s));
    }
    let dynamic = elf.dynamic();
    for d in dynamic.iter().take(1 << 10) {
        let _ = elf.dynamic_string(&dynamic, d.value);
    }
    let _ = elf.needed();
    for g in elf.segments() {
        let _ = (elf.word_at_address(g.vaddr), elf.address_to_offset(g.vaddr));
    }
    let _ = (
        elf.version_definitions(),
        elf.version_needs(),
        elf.symbol_versions(),
    );
    for name in [&b"main"[..], b"_start", b"printf"] {
        let _ = (
            elf.lookup(name),
            elf.gnu_lookup(name),
            elf.sysv_lookup(name),
        );
    }
}

fn macho_image(data: &[u8]) {
    use turbonop_macho_image::ImageFile;
    let Ok(m) = ImageFile::parse(data) else {
        return;
    };
    let _ = (m.symbols(), m.segments(), m.image_base(), m.debug_map());
    for s in m.sections() {
        let _ = m.section_data(s);
        let _ = m.bytes_at_address(s.addr, s.size.min(1 << 20));
    }
    for lc in m.load_commands() {
        let _ = (m.linkedit_data(lc), m.dyld_info(lc));
    }
    let _ = (m.dylibs(), m.install_name(), m.rpaths());
    let _ = (m.fixups(), m.entry(), m.export_trie(), m.exports());
    let _ = (m.function_starts(), m.code_signature(), m.objc());
    if let Some(u) = m.unwind_info() {
        let _ = u.functions(m.image_base());
    }
}

fn wasm_module(data: &[u8]) {
    let Ok(m) = turbonop_wasm::Module::parse(data) else {
        return;
    };
    let _ = (m.sections(), m.imported(), m.needed(), m.exports());
    let _ = (
        m.element_functions(),
        m.start_function(),
        m.data_segment_details(),
    );
    let _ = (m.globals(), m.functions(), m.data_segments());
    let _ = (
        m.source_mapping_url(),
        m.build_id(),
        m.external_debug_info(),
    );
    let _ = (
        m.imports(),
        m.linking_symbols(),
        m.segment_info(),
        m.relocations(),
    );
}

// ------------------------------------------------------------ archives

/// A cursor over a fuzzed input, read as a recipe.
struct Recipe<'a> {
    data: &'a [u8],
}

impl<'a> Recipe<'a> {
    fn byte(&mut self) -> u8 {
        let (&b, rest) = self.data.split_first().unwrap_or((&0, &[]));
        self.data = rest;
        b
    }

    fn bytes(&mut self, n: usize) -> &'a [u8] {
        let (a, b) = self.data.split_at(n.min(self.data.len()));
        self.data = b;
        a
    }

    fn is_empty(&self) -> bool {
        self.data.is_empty()
    }
}

/// The bytes a member's name may hold, as the tools store them: each
/// dialect reads them back (`/` aside, which GNU `ar` stores as is).
const NAME_BYTES: &[u8] = b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-+";

/// A member's name from the recipe: 1 to 40 of [`NAME_BYTES`].
fn name(r: &mut Recipe<'_>) -> Vec<u8> {
    let len = 1 + usize::from(r.byte()) % 40;
    (0..len)
        .map(|_| NAME_BYTES[usize::from(r.byte()) % NAME_BYTES.len()])
        .collect()
}

/// A symbol's name: 0 to 63 bytes, any but NUL.
fn symbol(r: &mut Recipe<'_>) -> Vec<u8> {
    let len = usize::from(r.byte()) % 64;
    r.bytes(len).iter().map(|&b| b.max(1)).collect()
}

/// The members of a recipe: each one's name, header fields, and data, and
/// each one's symbols.
struct Members {
    names: Vec<Vec<u8>>,
    fields: Vec<turbonop_archive::Fields>,
    data: Vec<Vec<u8>>,
    symbols: Vec<Vec<Vec<u8>>>,
}

fn members(r: &mut Recipe<'_>) -> Members {
    let mut m = Members {
        names: Vec::new(),
        fields: Vec::new(),
        data: Vec::new(),
        symbols: Vec::new(),
    };
    while !r.is_empty() && m.names.len() < 64 {
        m.names.push(name(r));
        let date = u64::from(r.byte()) * 0x0101_0101;
        let mode = [0o644, 0o100_644, 0o100_666, 0][usize::from(r.byte() % 4)];
        m.fields.push(turbonop_archive::Fields::dated(date, mode));
        let len = usize::from(u16::from_le_bytes([r.byte(), r.byte()])) % 2048;
        m.data.push(r.bytes(len).to_vec());
        let count = usize::from(r.byte() % 8);
        m.symbols.push((0..count).map(|_| symbol(r)).collect());
    }
    m
}

/// An archive taken apart and written again by each Unix archiver: what
/// it writes reads back the same, and is written the same again.
fn unix_again(data: &[u8]) {
    use turbonop_archive::Archive;
    use turbonop_archive::unix::{Archiver, Contents};
    let Ok(a) = Archive::parse(data) else {
        return;
    };
    let Ok(contents) = Contents::read(&a) else {
        return;
    };
    for archiver in [Archiver::GnuAr, Archiver::LlvmAr] {
        let Ok(out) = contents.write(archiver) else {
            continue;
        };
        let again = Archive::parse(&out).expect("a written archive parses");
        let back = Contents::read(&again).expect("a written archive is taken apart");
        same_bytes(
            "an archive written, read, and written again",
            &back.write(archiver).expect("written again"),
            &out,
        );
    }
}

/// A Microsoft archive taken apart and written again: the same bytes, read
/// back the same.
fn coff_again(data: &[u8]) {
    use turbonop_archive::Archive;
    use turbonop_archive::coff::{Contents, SizeLimit};
    let Ok(a) = Archive::parse(data) else {
        return;
    };
    let Ok(contents) = Contents::read(&a) else {
        return;
    };
    let Ok(out) = contents.write(SizeLimit::Offsets) else {
        return;
    };
    let again = Archive::parse(&out).expect("a written archive parses");
    let back = Contents::read(&again).expect("a written archive is taken apart");
    assert_eq!(back.members, contents.members, "the members, read back");
    assert_eq!(
        back.index.symbols, contents.index.symbols,
        "the index, read back"
    );
    assert_eq!(
        back.index.member_list, contents.index.member_list,
        "the member list, read back"
    );
    // (`/<ECSYMBOLS>/`'s are written sorted, whatever order they were in.)
    let sorted = |s: &Option<Vec<turbonop_archive::IndexSymbol<'_>>>| {
        s.as_ref().map(|v| {
            let mut v: Vec<_> = v.iter().map(|s| (s.name.to_vec(), s.member)).collect();
            v.sort();
            v
        })
    };
    assert_eq!(
        sorted(&back.index.ec_symbols),
        sorted(&contents.index.ec_symbols),
        "/<ECSYMBOLS>/, read back"
    );
    same_bytes(
        "an archive written, read, and written again",
        &back.write(SizeLimit::Offsets).expect("written again"),
        &out,
    );
}

/// The archive writers: an archive read and written again (each dialect's
/// `Contents`), and archives built from a recipe, by every Unix dialect
/// and archiver (thin, with and without an index) and by the Microsoft
/// writer in each tool's style, read back to the same members and index.
pub(crate) fn archive_write(data: &[u8], _: &crate::Scratch) {
    if turbonop_archive::Archive::is_archive(data) {
        unix_again(data);
        coff_again(data);
        return;
    }
    let mut r = Recipe { data };
    let how = r.byte();
    let m = members(&mut r);
    if how & 0x80 == 0 {
        unix_recipe(how, &m);
    } else {
        coff_recipe(how, &m);
    }
}

fn unix_recipe(how: u8, m: &Members) {
    use turbonop_archive::unix::{Archiver, Contents, Dialect, Entry, NewMember, Options};
    use turbonop_archive::{Archive, IndexSymbol};
    let dialect =
        [Dialect::Gnu, Dialect::Bsd, Dialect::Darwin, Dialect::Coff][usize::from(how & 3)];
    let archiver = if how & 4 == 0 {
        Archiver::GnuAr
    } else {
        Archiver::LlvmAr
    };
    let mut options = Options::new(archiver, dialect);
    options.thin = how & 8 != 0;
    options.index = how & 16 == 0;
    options.deterministic = how & 32 == 0;
    options.now = 1_700_000_000;
    let members: Vec<NewMember<'_>> = (0..m.names.len())
        .map(|i| NewMember {
            entry: Entry {
                name: &m.names[i],
                origin: None,
                fields: m.fields[i],
                size: m.data[i].len() as u64,
            },
            data: if options.thin { &[] } else { &m.data[i] },
        })
        .collect();
    // (Positions fit: at most 64 members.)
    #[allow(clippy::cast_possible_truncation)]
    let symbols: Vec<IndexSymbol<'_>> = m
        .symbols
        .iter()
        .enumerate()
        .flat_map(|(i, s)| {
            s.iter().map(move |name| IndexSymbol {
                name: Cow::Borrowed(&name[..]),
                member: i as u32,
            })
        })
        .collect();
    let given = (how & 64 == 0).then_some(&symbols[..]);
    let Ok(out) = turbonop_archive::unix::write(&members, given, &options) else {
        return;
    };
    let a = Archive::parse(&out).expect("a written archive parses");
    if dialect == Dialect::Coff {
        // (Its index is the Microsoft writer's: see coff_recipe.)
        let _ = turbonop_archive::coff::Contents::read(&a);
        return;
    }
    let back = Contents::read(&a).expect("a written archive is taken apart");
    assert_eq!(back.members.len(), members.len(), "the member count");
    for (x, y) in back.members.iter().zip(&members) {
        assert_eq!(x.entry.name, y.entry.name, "a member's name");
        // (Darwin's members are padded to 8 bytes with newlines, inside
        // their size.)
        let (size, data) = if dialect == Dialect::Darwin {
            let padding = turbonop_archive::darwin::member_padding(y.entry.size);
            let mut data = y.data.to_vec();
            // (Less than 8.)
            data.resize(data.len() + usize::try_from(padding).unwrap_or(0), b'\n');
            (y.entry.size + padding, data)
        } else {
            (y.entry.size, y.data.to_vec())
        };
        assert_eq!(x.entry.size, size, "a member's size");
        assert_eq!(
            x.entry.fields.uid(),
            y.entry.fields.uid(),
            "a member's owner"
        );
        assert_eq!(
            x.entry.fields.gid(),
            y.entry.fields.gid(),
            "a member's group"
        );
        assert_eq!(
            x.entry.fields.mode(),
            y.entry.fields.mode(),
            "a member's mode"
        );
        if dialect != Dialect::Darwin || !options.deterministic {
            assert_eq!(
                x.entry.fields.date(),
                y.entry.fields.date(),
                "a member's date"
            );
        }
        assert_eq!(x.data, &data[..], "a member's data");
    }
    if options.index {
        let read = back.symbols.as_deref().unwrap_or_default();
        let read: Vec<_> = read.iter().map(|s| (s.name.to_vec(), s.member)).collect();
        let written: Vec<_> = given
            .unwrap_or_default()
            .iter()
            .map(|s| (s.name.to_vec(), s.member))
            .collect();
        assert_eq!(read, written, "the index");
    } else {
        assert!(back.symbols.is_none(), "an index where none was written");
    }
    same_bytes(
        "an archive written, read, and written again",
        &back.write(archiver).expect("written again"),
        &out,
    );
}

fn coff_recipe(how: u8, m: &Members) {
    use turbonop_archive::Archive;
    use turbonop_archive::coff::{
        Contents, Index, MemberSymbol, MemberSymbols, NewMember, SizeLimit, Style, Tool,
    };
    let style = [
        Style::LibExe {
            time: 1_700_000_000,
        },
        Style::LibExeBrepro,
        Style::LlvmLib,
    ][usize::from(how % 3)];
    let tool = if how & 4 == 0 {
        Tool::LibExe
    } else {
        Tool::LlvmLib
    };
    let ec = how & 8 != 0;
    // (Positions fit: at most 64 members.)
    #[allow(clippy::cast_possible_truncation)]
    let index = Index::build(
        m.symbols.iter().enumerate().map(|(i, s)| {
            let symbols: Vec<MemberSymbol<'_>> = s
                .iter()
                .map(|n| MemberSymbol {
                    name: Cow::Borrowed(&n[..]),
                    definer: match n.first() {
                        Some(b'C') => turbonop_archive::coff::Definer::Common,
                        Some(b'A') => turbonop_archive::coff::Definer::Alias,
                        _ => turbonop_archive::coff::Definer::Defined,
                    },
                })
                .collect();
            let ec_symbols = if ec {
                symbols
                    .iter()
                    .filter(|s| s.name.len() % 2 == 0)
                    .cloned()
                    .collect()
            } else {
                Vec::new()
            };
            (
                i as u32,
                MemberSymbols {
                    symbols,
                    ec_symbols,
                },
            )
        }),
        tool,
        ec,
    );
    let members: Vec<NewMember<'_>> = (0..m.names.len())
        .map(|i| NewMember {
            name: &m.names[i],
            fields: m.fields[i],
            data: &m.data[i],
        })
        .collect();
    let Ok(out) = turbonop_archive::coff::write(&members, &index, style, SizeLimit::FourGiB) else {
        return;
    };
    let a = Archive::parse(&out).expect("a written archive parses");
    let back = Contents::read(&a).expect("a written archive is taken apart");
    assert_eq!(back.members, members, "the members, read back");
    assert_eq!(back.index.symbols, index.symbols, "the index, read back");
    let sorted = |s: &Option<Vec<turbonop_archive::IndexSymbol<'_>>>| {
        s.as_ref().map(|v| {
            let mut v: Vec<_> = v.iter().map(|s| (s.name.to_vec(), s.member)).collect();
            v.sort();
            v
        })
    };
    assert_eq!(
        sorted(&back.index.ec_symbols),
        sorted(&index.ec_symbols),
        "/<ECSYMBOLS>/, read back"
    );
    same_bytes(
        "an archive written, read, and written again",
        &back.write(SizeLimit::FourGiB).expect("written again"),
        &out,
    );
}

// ------------------------------------------------------------ module definitions

/// Module-definition files, read by `lib.exe`'s grammar and by
/// `llvm-lib`'s; the import libraries each tool makes of them, read back:
/// each import object the definition's import, the index what the members
/// define; and the export file `lib /DEF` writes.
pub(crate) fn moduledef(data: &[u8], _: &crate::Scratch) {
    use turbonop_coff::Machine;
    use turbonop_moduledef::descriptors::Stamp;
    use turbonop_moduledef::imports::ImportLibrary;
    let machines = [
        Machine::AMD64,
        Machine::I386,
        Machine::ARM64,
        Machine::ARM64EC,
    ];
    if let Ok(def) = turbonop_moduledef::parse(data) {
        let _ = (def.exports(), def.file_name(b"fuzz"));
        for machine in machines {
            let library = ImportLibrary::lib_exe(&def, machine, b"fuzz");
            let members = library.members(Stamp::Time(0));
            for (style, tool) in [
                (
                    turbonop_archive::coff::Style::LibExeBrepro,
                    turbonop_archive::coff::Tool::LibExe,
                ),
                (
                    turbonop_archive::coff::Style::LlvmLib,
                    turbonop_archive::coff::Tool::LlvmLib,
                ),
            ] {
                if let Ok(bytes) = members.write(style, tool) {
                    import_library(&bytes, &library, machine);
                }
            }
            export_file(&def, machine);
        }
        let library = ImportLibrary::lib_exe_arm64x(&def, &def, b"fuzz");
        let _ = library.members(Stamp::Brepro).write(
            turbonop_archive::coff::Style::LibExeBrepro,
            turbonop_archive::coff::Tool::LibExe,
        );
    }
    for machine in machines {
        if let Ok(def) = turbonop_moduledef::llvm::parse(data, machine) {
            let output = if def.output_file.is_empty() {
                b"fuzz.dll".to_vec()
            } else {
                def.output_file.clone()
            };
            let insertion = |name: &[u8]| turbonop_coff::arm64ec::insertion(name);
            if let Ok(members) =
                turbonop_moduledef::llvm::members(&output, &def.exports, machine, &[], &insertion)
                && let Ok(bytes) = members.write(
                    turbonop_archive::coff::Style::LlvmLib,
                    turbonop_archive::coff::Tool::LlvmLib,
                )
            {
                let a = turbonop_archive::Archive::parse(&bytes).expect("an import library parses");
                let back = turbonop_archive::coff::Contents::read(&a)
                    .expect("an import library is taken apart");
                assert_eq!(back.members.len(), members.data.len(), "the member count");
                for (x, y) in back.members.iter().zip(&members.data) {
                    assert_eq!(x.data, &y[..], "a member's data");
                }
            }
        }
    }
}

/// The import library `library` wrote, read back: its members are the
/// descriptor objects, then the imports in archive order, each import
/// object the import it was made of; its index lists only what a member
/// defines.
fn import_library(
    bytes: &[u8],
    library: &turbonop_moduledef::imports::ImportLibrary<'_>,
    machine: turbonop_coff::Machine,
) {
    use turbonop_coff_object::import_object::ImportObject;
    let a = turbonop_archive::Archive::parse(bytes).expect("an import library parses");
    let back =
        turbonop_archive::coff::Contents::read(&a).expect("an import library is taken apart");
    let order = library.archive_order();
    assert_eq!(back.members.len(), 3 + order.len(), "the member count");
    let mut defined: Vec<Vec<Vec<u8>>> = Vec::with_capacity(back.members.len());
    for m in &back.members[..3] {
        assert_eq!(m.name, &library.dll[..], "a descriptor's name");
        let o = turbonop_coff_object::Object::parse(m.data).expect("a descriptor object reads");
        defined.push(
            o.symbols
                .iter()
                .filter(|s| s.is_external())
                .map(|s| s.name.data().into_owned())
                .collect(),
        );
    }
    for (m, &k) in back.members[3..].iter().zip(&order) {
        let import = &library.imports[k];
        let o = ImportObject::parse(m.data).expect("an import object reads");
        assert_eq!(o.symbol, &import.symbol[..], "an import's symbol");
        assert_eq!(o.dll, &library.dll[..], "an import's DLL");
        assert_eq!(o.machine, machine, "an import's machine");
        assert_eq!(
            (o.kind, o.name_type),
            (import.kind, import.name_type),
            "an import's type"
        );
        assert_eq!(
            o.ordinal_or_hint, import.ordinal_or_hint,
            "an import's ordinal or hint"
        );
        assert_eq!(
            o.export_name,
            import.export_name.as_deref(),
            "an import's export name"
        );
        let mut imp = b"__imp_".to_vec();
        imp.extend_from_slice(o.symbol);
        defined.push(vec![o.symbol.to_vec(), imp]);
    }
    for s in &back.index.symbols {
        let names = &defined[s.member as usize];
        // (ARM64EC's imports define their mangled names too.)
        if machine != turbonop_coff::Machine::ARM64EC {
            assert!(
                names.iter().any(|n| n[..] == s.name[..]),
                "the index lists a symbol its member doesn't define"
            );
        }
    }
}

/// The export file `lib /DEF` writes of `def`, written.
fn export_file(def: &turbonop_moduledef::ModuleDefinition<'_>, machine: turbonop_coff::Machine) {
    use turbonop_moduledef::exp::{DefFile, ExportFile, directives};
    use turbonop_moduledef::exports::{Origin, resolve};
    let given: Vec<_> = def
        .exports()
        .into_iter()
        .map(|e| (e, Origin::Definition))
        .collect();
    let Ok(resolved) = resolve(&given, machine, None) else {
        return;
    };
    let drectve = directives(def, b"fuzz");
    let file = ExportFile {
        machine,
        dll: b"fuzz.dll",
        exports: &resolved,
        directives: &drectve,
        name: b"fuzz.exp",
        cwd: b"C:\\fuzz",
        exe: b"link.exe",
        def: Some(DefFile {
            path: b"C:\\fuzz\\fuzz.def",
            contents: b"",
        }),
        time: None,
        reserved: None,
        slots: 0,
    };
    let bytes = file.write();
    let _ = turbonop_coff_object::Object::parse(&bytes).expect("an export file reads");
}

/// x64 images raised into a module, from a PDB made of the image itself:
/// each section one contribution, each base relocation an `ADDR64`
/// FIXUP record to what it holds. Never a panic; and one that raises
/// lowers, or says why.
pub(crate) fn image_raise(data: &[u8], _: &crate::Scratch) {
    use turbonop_pdb::fixup::Fixup;
    use turbonop_raise::pe::{Contribution, Debug};
    let Ok(file) = turbonop_pe_image::ImageFile::parse(data) else {
        return;
    };
    let base = file.optional_header().image_base().0;
    let contributions = file
        .sections()
        .iter()
        .enumerate()
        .map(|(k, s)| Contribution {
            section: u16::try_from(k + 1).unwrap_or(u16::MAX),
            offset: 0,
            size: s.virtual_size.get(),
            characteristics: s.characteristics.get(),
            module: 0,
        })
        .collect();
    let fixups = file
        .base_relocations()
        .filter(|r| r.kind == 10)
        .filter_map(|r| {
            let at = file.bytes_at_rva(r.rva, 8).ok()?;
            let value = u64::from_le_bytes(at.try_into().ok()?);
            Some(Fixup {
                kind: 1,
                flags: 0,
                site: r.rva.0,
                target: u32::try_from(value.checked_sub(base)?).ok()?,
            })
        })
        .take(1 << 16)
        .collect();
    let debug = Debug {
        fixups: Some(fixups),
        contributions,
        modules: vec![std::borrow::Cow::Borrowed(&b"fuzz.obj"[..])],
        symbols: Vec::new(),
        lines: Vec::new(),
        machine: 0,
    };
    let Ok(module) = turbonop_raise::pe::raise(data, &debug) else {
        return;
    };
    let _ = turbonop_raise::pe::lower(&module);
}

/// Images raised from the image alone (tier C): references inferred,
/// unprovable data pinned. Never a panic; and one that raises lowers, or
/// says why.
pub(crate) fn image_infer(data: &[u8], _: &crate::Scratch) {
    let Ok(inference) = turbonop_raise::pe::infer(data, None) else {
        return;
    };
    let Ok(module) = turbonop_raise::pe::raise_inferred(data, &inference) else {
        return;
    };
    let _ = turbonop_raise::pe::lower(&module);
}

/// The editable PE image: written back unchanged, the same bytes; laid
/// out afresh, read back, written the same again, and laid out again
/// unchanged.
pub(crate) fn pe_model(data: &[u8], _: &crate::Scratch) {
    use turbonop_pe_image::model::Image;
    let Ok(image) = Image::parse(data) else {
        return;
    };
    same_bytes("written back", &image.write().unwrap(), data);
    // (Not where laying out would write gigabytes of headers.)
    if image.headers.size_of_headers > 1 << 20 {
        return;
    }
    let mut laid_out = image;
    if laid_out.lay_out().is_err() {
        return;
    }
    let Ok(written) = laid_out.write() else {
        return;
    };
    let again = Image::parse(&written).expect("a laid-out image reads back");
    same_bytes("laid out, written back", &again.write().unwrap(), &written);
    let mut twice = again;
    twice.lay_out().unwrap();
    same_bytes("laid out twice", &twice.write().unwrap(), &written);
}
