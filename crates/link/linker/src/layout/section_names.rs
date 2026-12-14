//! Output sections' names: which input sections go where, and what a name says
//! of its section.

use crate::config::{Config, SectionAlign};
use crate::object::scn;

/// An input section's name without its `$` suffix.
pub(super) fn base_name(name: &[u8]) -> &[u8] {
    match name.iter().position(|&b| b == b'$') {
        Some(p) => &name[..p],
        None => name,
    }
}

/// The output section an input section's name goes to: the name without
/// its `$` suffix, through the `/MERGE`s (and the defaults
/// `link.exe` has: `.idata`, `.didat`, `.edata`, `.xdata`, `.00cfg` to
/// `.rdata`; `.bss` to `.data`).
pub(super) fn output_name(name: &[u8], merges: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut out = base_name(name).to_vec();
    // Merges chain (a=b, b=c); a cycle stops after as many steps as
    // there are merges.
    for _ in 0..=merges.len() {
        match merges.iter().find(|(from, _)| *from == out) {
            Some((_, to)) => out.clone_from(to),
            None => break,
        }
    }
    out
}

/// The output section an input section named `name` goes to in a link
/// with `config`.
pub fn output_section(name: &[u8], config: &Config) -> Vec<u8> {
    output_name(name, &crate::merge::usual(config))
}

/// Whether a section is one of `/GUARD`'s tables, as objects have them.
pub(super) fn is_guard_table(name: &[u8]) -> bool {
    matches!(
        name,
        b".gfids$y" | b".gfids$x" | b".giats$y" | b".gljmp$y" | b".gehcont$y"
    )
}

/// Whether the objects' `/GUARD` tables are left in the image: with
/// `/GUARD:MEMCPY` alone, when nothing reads them. (link.exe 14.52's
/// omission: they tell the program nothing.)
pub(super) fn guard_tables_left_in(config: &Config) -> bool {
    config.guard_memcpy && !config.guard_tables()
}

/// Sections that are never in the image: `/GUARD`'s tables, which the link
/// reads instead (unless they are left in), and the objects' debug
/// information: `.debug`, `.debug$S`...; DWARF's `.debug_info` and the like
/// are in it.
pub(super) fn dropped(config: &Config, name: &[u8]) -> bool {
    matches!(name, b".chks64" | b".debug")
        || name.starts_with(b".debug$")
        || (is_guard_table(name) && !guard_tables_left_in(config))
}

/// An overflow section's name, by its characteristics: where a relink puts
/// what no longer fits its place.
pub(super) fn overflow_name(chars: u32) -> &'static [u8] {
    if chars & scn::MEM_EXECUTE != 0 {
        b".ovtext"
    } else if chars & scn::CNT_UNINITIALIZED_DATA != 0 {
        b".ovbss"
    } else if chars & scn::MEM_WRITE != 0 {
        b".ovdata"
    } else {
        b".ovrdata"
    }
}

/// Whether section `name` (of characteristics `chars`, as its inputs
/// have them) is discardable in the image: by its inputs, `/SECTION`'s
/// `D` (or `!D`), or, a driver's `INIT`.
pub(super) fn discardable_section(config: &crate::config::Config, name: &[u8], chars: u32) -> bool {
    if config.driver.is_some() && name == b"INIT" {
        return true;
    }
    let mut discardable = chars & scn::MEM_DISCARDABLE != 0;
    for a in config.sections.iter().filter(|a| a.name.as_bytes() == name) {
        if a.set & scn::MEM_DISCARDABLE != 0 {
            discardable = true;
        }
        if a.clear & scn::MEM_DISCARDABLE != 0 {
            discardable = false;
        }
    }
    discardable
}

/// The sections `/SECTION` aligns to more than the others.
pub(super) fn aligned_sections(config: &Config, section_align: u32) -> Vec<(Vec<u8>, u32)> {
    let mut aligned = Vec::new();
    for s in &config.sections {
        if let Some(SectionAlign::To(align)) = s.align
            && align > section_align
        {
            aligned.push((s.name.clone().into_bytes(), align));
        }
    }
    aligned
}

/// Whether section `name` is never paged: `/SECTION` gives it `!P`, or it
/// is a driver's, but for those named `PAGE...` (in that case) and the
/// export directory.
pub(super) fn kept_in_memory(config: &crate::config::Config, name: &[u8]) -> bool {
    config
        .sections
        .iter()
        .any(|a| a.not_paged && a.name.as_bytes() == name)
        || config.driver.is_some() && !name.starts_with(b"PAGE") && name != b".edata"
}
