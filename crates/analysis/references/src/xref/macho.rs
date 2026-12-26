//! Mach-O images' references.

use super::*;

/// The cross-reference graph of a Mach-O image (an executable, dylib, or
/// bundle), from its symbols, code, and fixups (rebases; binds are
/// imports'). Roots: the entry point (`LC_MAIN`), a dylib's or bundle's
/// exports (its exports trie), the initializers and terminators dyld calls
/// (`S_MOD_INIT_FUNC_POINTERS`, `S_MOD_TERM_FUNC_POINTERS`,
/// `S_INIT_FUNC_OFFSETS`), and thread-local data (an executable's exports
/// aren't: `-dead_strip` drops them). Contributions are
/// compile units', taken as atoms `-dead_strip` could drop alone.
pub fn macho(
    image: &turbonop_image::AnyImage<'_>,
    debug: &turbonop_debuginfo::DebugInfo<'_>,
    model: &Model,
    symbols: &[Symbol],
    unnamed: Unnamed,
) -> Result<Xref, Error> {
    use turbonop_macho::{FileType, SectionType};
    let m = image.macho().ok_or(Error::Format)?;
    let arch = image.arch();
    if !matches!(arch, Arch::X64 | Arch::X86 | Arch::Arm64 | Arch::Arm) {
        return Err(Error::Machine(arch.name().to_string()));
    }
    let slots = image.pointer_slots();
    let given = Given {
        slots: &slots,
        ..Given::default()
    };
    let (mut b, infos) = common(image, model, symbols, arch, given, unnamed);
    native_aot::edges(&mut b, debug);
    attach_exception_data(&mut b, image);

    let mut roots: Vec<(u32, Root)> = Vec::new();
    let mi = image.macho_image();
    if let Some(n) = mi
        .and_then(turbonop_macho_image::ImageFile::entry)
        .and_then(|e| code_at(&b, e))
    {
        roots.push((n, Root::EntryPoint));
    }
    // An executable exports its global symbols, but they aren't roots:
    // -dead_strip drops what nothing reaches of them (unless linked with
    // -export_dynamic, which the image doesn't record). A dylib's or a
    // bundle's are.
    if m.header().filetype != FileType::EXECUTE {
        for e in mi
            .map(turbonop_macho_image::ImageFile::exports)
            .unwrap_or_default()
        {
            if let Some(n) = e.address.and_then(|a| b.node_at(a)) {
                roots.push((
                    n,
                    Root::Export(String::from_utf8_lossy(&e.name).into_owned()),
                ));
            }
        }
    }
    for s in m.sections() {
        let name = format!(
            "{},{}",
            String::from_utf8_lossy(s.segname),
            String::from_utf8_lossy(s.sectname)
        );
        let (start, end) = (s.addr, s.addr.saturating_add(s.size));
        // What -dead_strip keeps whatever reaches it: a section marked
        // so, and the lists the Objective-C and Swift runtimes read (and
        // what they point to).
        if let Some(why) = macho_kept(s.sectname, s.flags) {
            let why = format!("{why} ({name})");
            for n in within(&b, start, end) {
                roots.push((n, Root::Kept(why.clone())));
            }
            if s.sectname.starts_with(b"__objc_") {
                let i = slots.partition_point(|p| p.address < start);
                for p in slots[i..].iter().take_while(|p| p.address < end) {
                    if let Some(n) = p.target.and_then(|t| b.node_at(t)) {
                        roots.push((n, Root::Kept(why.clone())));
                    }
                }
            } else if s.sectname.starts_with(b"__swift5_") {
                // (Arrays of 32-bit offsets from each entry, the low bits
                // of a type's its kind.)
                let bytes = file_bytes(image, start, s.size);
                for (i, w) in bytes.as_chunks::<4>().0.iter().enumerate().take(1 << 20) {
                    let off = i64::from(i32::from_le_bytes(*w));
                    let at = start.saturating_add(4 * i as u64);
                    let to = at.wrapping_add_signed(off) & !3;
                    if let Some(n) = b.node_at(to) {
                        roots.push((n, Root::Kept(why.clone())));
                    }
                }
            }
            continue;
        }
        match s.kind() {
            SectionType::THREAD_LOCAL_REGULAR
            | SectionType::THREAD_LOCAL_ZEROFILL
            | SectionType::THREAD_LOCAL_VARIABLES
            | SectionType::THREAD_LOCAL_VARIABLE_POINTERS => {
                for n in within(&b, start, end) {
                    roots.push((n, Root::LoaderData("thread-local data")));
                }
            }
            _ => continue,
        }
        for n in within(&b, start, end) {
            roots.push((n, Root::Initializers(name.clone())));
        }
    }
    // dyld's initializers and terminators.
    loader_roots(&b, image, &mut roots);
    let mut x = finish(b, &infos, roots, debug, arch, Linker::MachO, |_| true)?;
    units_of_data(&mut x, symbols, |_| true);
    Ok(x)
}

/// Why ld64 keeps a Mach-O section whatever reaches it, if it does: it's
/// marked `S_ATTR_NO_DEAD_STRIP`, or the Objective-C runtime enumerates
/// it (its classes, categories, and protocols), or Swift's (its types,
/// protocols, conformances, and dynamic replacements).
fn macho_kept(sectname: &[u8], flags: u32) -> Option<&'static str> {
    use turbonop_macho::section_flags::S_ATTR_NO_DEAD_STRIP;
    let kept = match sectname {
        b"__objc_classlist" | b"__objc_nlclslist" => {
            Some("an Objective-C class, which the runtime registers from its list")
        }
        b"__objc_catlist" | b"__objc_catlist2" | b"__objc_nlcatlist" => {
            Some("an Objective-C category, which the runtime attaches from its list")
        }
        b"__objc_protolist" => Some("an Objective-C protocol, which the runtime registers"),
        b"__swift5_types" | b"__swift5_types2" => {
            Some("a Swift type, which the runtime finds by its list")
        }
        b"__swift5_protos" => Some("a Swift protocol, which the runtime finds by its list"),
        b"__swift5_proto" => Some("a Swift conformance, which the runtime finds by its list"),
        b"__swift5_replace" | b"__swift5_replac2" => {
            Some("a Swift dynamic replacement, which the runtime applies")
        }
        b"__swift5_acfuncs" => Some("a Swift accessible function, which the runtime finds"),
        _ => None,
    };
    kept.or_else(|| {
        (flags & S_ATTR_NO_DEAD_STRIP != 0)
            .then_some("in a section -dead_strip keeps (S_ATTR_NO_DEAD_STRIP)")
    })
}
