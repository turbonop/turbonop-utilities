//! Where things are in an image of any format but PE (see [`crate::pe`]), or
//! in an object: its loaded sections, and what in them describes functions.
//! No such image has groups.

use turbonop_hash::Map as HashMap;

use turbonop_core::Result;
use turbonop_debuginfo::DebugInfo;
use turbonop_image::{AnyImage, FileType, ImageView, SectionFlags};

use crate::builder::{Description, Layout};
use crate::range::Range;
use crate::{NO_GROUP, Section, Size};

/// The layout of `image`: its loaded sections, and the exception data of each
/// function. (`debug` says where a
/// WebAssembly module's zeroed data is, which the module doesn't.)
///
/// # Errors
///
/// If the debug information is damaged.
pub fn layout(image: &AnyImage<'_>, debug: &DebugInfo<'_>) -> Result<Layout> {
    let names = section_names(image);
    let linked = image.kind() != FileType::Object;
    // (An object's sections at 0 aren't laid out, but a WebAssembly
    // object's code is at its offsets, from 0, as a module's is; and all of
    // a bitcode file is.)
    let wasm = image.wasm().is_some();
    let linked = linked || image.format() == turbonop_image::Format::Bitcode;
    let mut sections: Vec<Section> = image
        .sections()
        .iter()
        .zip(names)
        .filter(|(s, _)| {
            s.vm_size > 0
                && !s.flags.contains(SectionFlags::NOT_LOADED)
                && (linked || s.address != 0 || (wasm && s.flags.contains(SectionFlags::CODE)))
        })
        .map(|(s, name)| Section {
            name,
            addr: s.address,
            size: Size::new(s.file_size.min(s.vm_size), s.vm_size),
            vm_padding: 0,
            characteristics: s.raw_flags,
            flags: s.flags,
        })
        .collect();
    // A WebAssembly module's zeroed data (`.bss`), without shared memory,
    // is in no segment (memory starts zeroed), and only its debug
    // information's variables say where.
    if wasm
        && linked
        && !sections.iter().any(|s| s.name.starts_with(".bss"))
        && let Some(bss) = wasm_bss(&sections, debug)?
    {
        sections.push(bss);
    }
    sections.sort_by_key(|s| s.addr);
    let descriptions = crate::frames::descriptions(image);
    let descriptions = descriptions.iter().filter_map(|d| {
        let section = crate::section_at(&sections, d.address)?;
        Some(Description {
            range: Range::new(d.address, d.size, false),
            of: d.function,
            section: section as u32,
            group: NO_GROUP,
        })
    });
    Ok(Layout {
        arch: Some(image.arch()),
        descriptions: descriptions.collect(),
        sections,
        ..Layout::default()
    })
}

/// The sections' names: a Mach-O section's with its segment's
/// (`__TEXT,__text`, as bloaty and Apple's tools name them), others' as
/// they are; duplicates numbered.
fn section_names(image: &AnyImage<'_>) -> Vec<String> {
    let macho = image.format() == turbonop_image::Format::MachO;
    let mut names: Vec<String> = image
        .sections()
        .iter()
        .map(|s| {
            if macho {
                format!(
                    "{},{}",
                    String::from_utf8_lossy(s.segment),
                    String::from_utf8_lossy(s.name)
                )
            } else {
                String::from_utf8_lossy(s.name).into_owned()
            }
        })
        .collect();
    let mut seen: HashMap<String, u32> = HashMap::default();
    for n in &mut names {
        let count = seen.entry(n.clone()).or_insert(0);
        *count += 1;
        if *count > 1 {
            *n = format!("{n} ({count})");
        }
    }
    names
}

/// A WebAssembly module's `.bss`: from the first variable in its memory
/// (at [`turbonop_image::WASM_MEMORY`]) that is in no section to past
/// the last, if there are any, and none of `sections` overlaps them.
fn wasm_bss(sections: &[Section], debug: &DebugInfo<'_>) -> Result<Option<Section>> {
    use turbonop_debuginfo::SymbolKind as DebugKind;
    let within = |a: u64| {
        sections
            .iter()
            .any(|s| a >= s.addr && a - s.addr < s.size.vm)
    };
    let mut range: Option<(u64, u64)> = None;
    for s in debug.symbols()? {
        if s.kind != DebugKind::Data
            || s.thread_local
            || s.addr < turbonop_image::WASM_MEMORY
            || within(s.addr)
        {
            continue;
        }
        let end = s.addr.saturating_add(s.size.unwrap_or(0).max(1));
        range = Some(range.map_or((s.addr, end), |(a, b)| (a.min(s.addr), b.max(end))));
    }
    let Some((start, end)) = range else {
        return Ok(None);
    };
    if sections
        .iter()
        .any(|s| s.addr < end && start < s.addr.saturating_add(s.size.vm))
    {
        return Ok(None);
    }
    Ok(Some(Section {
        name: ".bss".to_string(),
        addr: start,
        size: Size::new(0, end - start),
        vm_padding: 0,
        characteristics: 11,
        flags: SectionFlags(
            SectionFlags::READ | SectionFlags::WRITE | SectionFlags::DATA | SectionFlags::ZERO_FILL,
        ),
    }))
}
