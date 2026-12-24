//! What an image's own structures say: a format's smaller ways to record
//! the same.

use super::*;

/// What the image's own structure says could be smaller, by format, each
/// measured from it (at least [`MIN_SAVING`] bytes):
///
/// - ELF: relative relocations as RELR (`-z pack-relative-relocs`): the
///   `.rela.dyn` entries that would become a RELR table, less that table
///   (encoded here, as the linker would); and `.hash` beside `.gnu.hash`
///   (`--hash-style=gnu`).
/// - WebAssembly: custom sections a module doesn't need to run (names,
///   producers, DWARF, source map links): a module is downloaded whole.
/// - Mach-O: rebase and bind opcodes where chained fixups would be
///   smaller (`-fixup_chains`).
pub fn structural(image: &turbonop_image::AnyImage<'_>) -> Vec<Recommendation> {
    let mut out = Vec::new();
    if let Some(elf) = image.elf() {
        elf_relr(elf, &mut out);
        elf_hash(elf, &mut out);
    }
    if let Some(m) = image.wasm() {
        wasm_custom(m, &mut out);
    }
    if let Some(m) = image.macho_image() {
        macho_chained(m, &mut out);
    }
    out.retain(|r| r.saving >= MIN_SAVING);
    out
}

/// Mach-O's rebase and bind opcodes (`LC_DYLD_INFO`), where chained fixups
/// (`LC_DYLD_CHAINED_FIXUPS`, `-fixup_chains`) would be smaller: the
/// opcodes' bytes (and `__stub_helper`'s, which lazy binding needs and
/// chained fixups don't), less the chained fixups' (see
/// [`chained_fixups_size`]). Only for x86-64 and ARM64 images whose
/// fixups are all word-aligned (a chain links words).
pub(super) fn macho_chained(
    m: &turbonop_macho_image::ImageFile<'_>,
    out: &mut Vec<Recommendation>,
) {
    use turbonop_macho::{CpuType, LoadCommandType};
    let cpu = m.header().cputype;
    if !(cpu == CpuType::ARM64 || cpu == CpuType::X86_64) {
        return;
    }
    let commands = m.load_commands();
    if commands
        .iter()
        .any(|c| c.cmd == LoadCommandType::DYLD_CHAINED_FIXUPS)
    {
        return;
    }
    let Some(info) = commands
        .iter()
        .find(|c| c.cmd == LoadCommandType::DYLD_INFO || c.cmd == LoadCommandType::DYLD_INFO_ONLY)
        .and_then(|c| m.dyld_info(c))
    else {
        return;
    };
    let opcodes = u64::from(info.rebase.1)
        + u64::from(info.bind.1)
        + u64::from(info.weak_bind.1)
        + u64::from(info.lazy_bind.1);
    let fixups = m.fixups();
    if fixups.is_empty()
        || fixups
            .iter()
            .any(|f| f.address % u64::from(f.width.max(1)) != 0)
    {
        return;
    }
    let page = if cpu == CpuType::ARM64 {
        0x4000
    } else {
        0x1000
    };
    let chained = chained_fixups_size(m.segments(), &fixups, page);
    let helper: u64 = if info.lazy_bind.1 > 0 {
        m.sections()
            .iter()
            .filter(|s| s.sectname == b"__stub_helper")
            .map(|s| s.size)
            .sum()
    } else {
        0
    };
    let saving = (opcodes + helper).saturating_sub(chained);
    if saving == 0 {
        return;
    }
    out.push(Recommendation {
        kind: "chained-fixups",
        advice: format!(
            "link with -Wl,-fixup_chains (a deployment target of macOS 11, iOS 13.4, or later; Apple's ld does by default for macOS 12 and iOS 15): its {} fixups' rebase and bind opcodes ({} bytes{}) become {} bytes of chained fixups, each pointer holding the next's offset",
            num(fixups.len()),
            num(opcodes),
            if helper > 0 {
                format!(", and {} of __stub_helper", num(helper))
            } else {
                String::new()
            },
            num(chained)
        ),
        saving,
        examples: Vec::new(),
    });
}

/// The size of the chained fixups (`LC_DYLD_CHAINED_FIXUPS`'s data) that
/// would hold `fixups` (an image's rebases and binds, as its opcodes
/// have them), as ld64.lld lays them out, each part aligned to 8 bytes:
/// the header (28 bytes); the image's starts (a count, and an offset for
/// each of `segments`); each segment with fixups, its starts (22 bytes,
/// and 2 for each of its pages of `page` bytes); the imports, 4 bytes each
/// (8 if any has an addend, 16 if one needs more than 32 bits), one for
/// each symbol bound (by library, name, and weakness); and their names.
pub fn chained_fixups_size(
    segments: &[turbonop_macho::Segment<'_>],
    fixups: &[turbonop_macho_image::Fixup<'_>],
    page: u64,
) -> u64 {
    use turbonop_macho_image::FixupKind;
    let align8 = |n: u64| n.next_multiple_of(8);
    let mut size = align8(28) + align8(4 + 4 * segments.len() as u64);
    for s in segments {
        let has = fixups
            .iter()
            .any(|f| f.address >= s.vmaddr && f.address - s.vmaddr < s.vmsize);
        if has {
            let pages = s.vmsize.div_ceil(page.max(1));
            size += align8(22 + 2 * pages);
        }
    }
    let mut imports: Vec<(i32, &[u8], bool)> = Vec::new();
    let mut addend = 0u64;
    for f in fixups {
        if let FixupKind::Bind {
            symbol,
            library,
            addend: a,
            weak,
        } = f.kind
        {
            imports.push((library, symbol, weak));
            addend = addend.max(a.unsigned_abs());
        }
    }
    imports.sort_unstable();
    imports.dedup();
    let entry = match addend {
        0 => 4,
        a if a <= u64::from(u32::MAX >> 1) => 8,
        _ => 16,
    };
    size += entry * imports.len() as u64;
    // (Each name once.)
    let mut names: Vec<&[u8]> = imports.iter().map(|i| i.1).collect();
    names.sort_unstable();
    names.dedup();
    size += names.iter().map(|n| n.len() as u64 + 1).sum::<u64>();
    align8(size)
}

pub(super) fn elf_relr(elf: &turbonop_elf::Elf<'_>, out: &mut Vec<Recommendation>) {
    let Some(relative) = turbonop_size::relocations::relative_type(elf.header().machine) else {
        return;
    };
    let sections = elf.sections();
    if elf.is_object()
        || sections
            .iter()
            .any(|s| s.kind == SectionType::RELR || s.kind == SectionType::ANDROID_RELR)
    {
        return;
    }
    let word: u64 = if elf.class() == turbonop_elf::Class::Elf64 {
        8
    } else {
        4
    };
    let mut offsets = Vec::new();
    let mut bytes = 0u64;
    for s in sections
        .iter()
        .filter(|s| (s.kind == SectionType::RELA || s.kind == SectionType::REL) && s.is_alloc())
    {
        let entry = if s.entsize != 0 {
            s.entsize
        } else if s.kind == SectionType::RELA {
            3 * word
        } else {
            2 * word
        };
        for r in elf.relocations_in(s) {
            // (Only word-aligned ones: RELR encodes words.)
            if r.kind == relative && r.offset % word == 0 {
                offsets.push(r.offset);
                bytes += entry;
            }
        }
    }
    if offsets.is_empty() {
        return;
    }
    offsets.sort_unstable();
    offsets.dedup();
    let relr = relr_size(&offsets, word);
    out.push(Recommendation {
        kind: "relr",
        advice: format!(
            "link with -z pack-relative-relocs (lld; GNU ld 2.38 and later): its {} relative relocations ({} bytes) become a {}-byte RELR table",
            num(offsets.len()),
            num(bytes),
            num(relr)
        ),
        saving: bytes.saturating_sub(relr),
        examples: Vec::new(),
    });
}

/// The size of a RELR table holding `offsets` (sorted), `word` bytes a
/// word, as linkers encode it: an address, then bitmaps of the words
/// after it.
pub fn relr_size(offsets: &[u64], word: u64) -> u64 {
    let bits = word * 8 - 1;
    let mut entries = 0u64;
    let mut i = 0;
    while i < offsets.len() {
        // An address entry, for the first offset not yet covered.
        let base = offsets[i];
        entries += 1;
        i += 1;
        let mut next = base + word;
        loop {
            // A bitmap entry for the next `bits` words, if any offset falls
            // there.
            let end = next + bits * word;
            let mut any = false;
            while i < offsets.len() && offsets[i] < end {
                any = true;
                i += 1;
            }
            if !any {
                break;
            }
            entries += 1;
            next = end;
        }
    }
    entries * word
}

pub(super) fn elf_hash(elf: &turbonop_elf::Elf<'_>, out: &mut Vec<Recommendation>) {
    let sections = elf.sections();
    let (Some(hash), true) = (
        sections.iter().find(|s| s.kind == SectionType::HASH),
        sections.iter().any(|s| s.kind == SectionType::GNU_HASH),
    ) else {
        return;
    };
    out.push(Recommendation {
        kind: "hash-style",
        advice: "link with --hash-style=gnu: .hash only repeats what .gnu.hash says (for loaders older than 2006)".into(),
        saving: hash.size,
        examples: vec![(".hash".into(), hash.size)],
    });
}

pub(super) fn wasm_custom(m: &turbonop_wasm::Module<'_>, out: &mut Vec<Recommendation>) {
    let strippable = |name: &[u8]| {
        name == b"name"
            || name == b"producers"
            || name == b"sourceMappingURL"
            || name == b"external_debug_info"
            || name == b"build_id"
            || name.starts_with(b".debug_")
    };
    let mut examples: Vec<(String, u64)> = m
        .sections()
        .iter()
        .filter(|s| s.id == turbonop_wasm::SECTION_CUSTOM && strippable(s.name))
        .map(|s| (String::from_utf8_lossy(s.name).into_owned(), s.size))
        .collect();
    if examples.is_empty() || m.is_object() {
        return;
    }
    examples.sort_by_key(|e| std::cmp::Reverse(e.1));
    let saving = examples.iter().map(|e| e.1).sum();
    out.push(Recommendation {
        kind: "strip",
        advice: "strip its custom sections a module doesn't need to run (wasm-opt --strip-debug --strip-producers, or wasm-strip; keep a copy for debugging): names, producers, DWARF".into(),
        saving,
        examples,
    });
}
