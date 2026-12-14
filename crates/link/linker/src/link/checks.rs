//! The checks of a link's options against its inputs, before the layout, and
//! against the image, once it is laid out: in link.exe's order, and said as
//! it says them.

use super::{Outcome, Stage, Stopped};
use crate::config::{PAGE, SectionAlign};
use crate::diagnostic::{Code, Diagnostic};
use crate::layout::{self, ChunkKind, Layout};
use crate::merge;
use crate::object::scn;
use crate::output_paths::output_path;
use crate::resolve::{self, Resolved};
use std::path::Path;

/// What the options and the inputs rule out before anything is laid out.
/// `/MERGE`'s plan, which is the first of it.
pub(super) fn before_layout(
    resolved: &Resolved,
    path: &Path,
    pdb_path: &Path,
    out: &mut Outcome,
) -> Stage<merge::Plan> {
    // (A file of the PDB's name that is something else isn't written over.)
    if resolved.config.debug != crate::config::Debug::None
        && !crate::output::may_write_over(pdb_path)
    {
        out.diagnostics
            .push(crate::output::cannot_write_pdb(pdb_path));
        return Err(Stopped);
    }
    // `/MERGE`, carried out as link.exe does, with its diagnostics.
    let merges = merge::plan(resolved);
    out.diagnostics.extend(merges.diagnostics.iter().cloned());
    if merges.fatal {
        return Err(Stopped);
    }
    // (A library's member may ask for it, read since it was first checked.)
    if let Some(e) = crate::hot_patch::refused(&resolved.config) {
        out.diagnostics.push(e);
        return Err(Stopped);
    }
    // The options that say how the image is loaded, and its base, as
    // link.exe checks them.
    let mut said = crate::loading::check(&resolved.config, path);
    if said.last().is_none_or(|e| !e.is_error()) {
        said.extend(crate::base_address::check(&resolved.config));
    }
    let refused = said.last().is_some_and(Diagnostic::is_error);
    out.diagnostics.extend(said);
    if refused {
        return Err(Stopped);
    }
    check_alignment(resolved, out)?;
    if let Some(e) = crate::load_config::refused(resolved) {
        out.diagnostics.push(e);
        return Err(Stopped);
    }
    Ok(merges)
}

/// `/ALIGN` below a section's alignment: link.exe's LNK1164 about the
/// first such section in the image, by the inputs' order (its number in
/// its object).
fn check_alignment(resolved: &Resolved, out: &mut Outcome) -> Stage {
    let align = resolved.config.align.unwrap_or(PAGE);
    for file in &resolved.files {
        let resolve::FileKind::Object { object, .. } = &file.kind else {
            continue;
        };
        if object.largest_alignment <= align {
            continue;
        }
        if let Some((k, s)) = object
            .sections
            .iter()
            .enumerate()
            .find(|(_, s)| s.is_image(object) && s.alignment() > align)
        {
            out.diagnostics.push(
                Diagnostic::error(
                    Code::SECTION_ALIGNMENT_TOO_LARGE,
                    format!(
                        "section 0x{:X} is aligned to {}, more than /ALIGN allows",
                        k + 1,
                        s.alignment()
                    ),
                )
                .about(&file.name),
            );
            return Err(Stopped);
        }
    }
    Ok(())
}

/// `/SAFESEH` (x86): an object not compatible with it, LNK2026 each (in
/// the order they were loaded), then LNK1281, as link.exe says them.
pub(super) fn safe_seh(resolved: &Resolved, out: &mut Outcome) -> Stage {
    if resolved.config.safe_seh == Some(true) && resolved.config.target_machine().is_x86() {
        let unsafe_objects: Vec<Diagnostic> = resolved
            .files
            .iter()
            .filter(|f| f.idata.is_none())
            .filter(|f| match &f.kind {
                resolve::FileKind::Object { object, .. } => !layout::safe_seh_compatible(object),
                resolve::FileKind::Import { .. } => false,
            })
            .map(|f| {
                Diagnostic::error(
                    Code::NO_SAFE_SEH,
                    "has no list of safe exception handlers, which /SAFESEH needs",
                )
                .about(&f.name)
            })
            .collect();
        if !unsafe_objects.is_empty() {
            out.diagnostics.extend(unsafe_objects);
            let e = Diagnostic::error(
                Code::NO_SAFE_SEH_IMAGE,
                "no image made: /SAFESEH can't be honored",
            );
            let about = output_path(&resolved.config).map(|p| p.display().to_string());
            out.diagnostics.push(e.about_maybe(about));
            return Err(Stopped);
        }
    }
    Ok(())
}

/// What is said of the image once all of it is laid out, and what ends the
/// link then.
pub(super) fn after_layout(
    resolved: &Resolved,
    layout: &Layout,
    merges: &merge::Plan,
    path: &Path,
    out: &mut Outcome,
) -> Stage {
    if let Some(e) = crate::base_address::check_extent(&resolved.config, layout.image_size) {
        out.diagnostics.push(e);
        return Err(Stopped);
    }
    let many_sections = crate::base_address::many_sections(layout.sections.len());
    out.diagnostics
        .extend(many_sections.map(|d| d.about(&path.to_string_lossy())));
    crt_section(resolved, layout, out);
    let lacks_load_config = lacks_load_config(resolved);
    if lacks_load_config && resolved.config.dependent_load_flag.is_some_and(|f| f != 0) {
        out.diagnostics.push(no_load_config("/DEPENDENTLOADFLAG"));
    }
    section_attributes(resolved, layout, merges, out)?;
    // (Said only if there is a function for the table.)
    if lacks_load_config && resolved.config.guard_tables() && !layout.guard.functions.is_empty() {
        out.diagnostics.push(no_load_config("/GUARD"));
    }
    // Guarded, with the import addresses in a `.rdata` that is more than
    // read (`/SECTION:.rdata,RW`): LNK4274, as link.exe 14.52 says it, of no
    // other section.
    if resolved.config.guard_tables()
        && layout.sections.iter().any(|s| {
            s.name == b".rdata"
                && s.characteristics & (scn::MEM_WRITE | scn::MEM_EXECUTE) != 0
                && s.chunks.iter().any(|&c| {
                    matches!(
                        layout.chunks[c as usize].kind,
                        ChunkKind::ImportAddresses(_)
                    )
                })
        })
    {
        out.diagnostics.push(Diagnostic::warning(
            Code::WRITABLE_IMPORT_ADDRESSES,
            "section '.rdata' holds the import addresses and isn't read-only, which weakens /GUARD",
        ));
    }
    // A shared, writable section with base relocations (each process would
    // relocate the one copy): LNK4092.
    for section in &layout.sections {
        if section.characteristics & (scn::MEM_SHARED | scn::MEM_WRITE)
            == scn::MEM_SHARED | scn::MEM_WRITE
            && layout.has_base_relocations(section)
        {
            out.diagnostics.push(Diagnostic::warning(Code::SHARED_SECTION_WITH_FIXUPS,
                format!(
                    "section '{}' is shared and writable, but has addresses to relocate: processes loading the image at different bases would break each other's",
                    String::from_utf8_lossy(&section.name)
                ),
            ));
        }
    }
    // `/BASE`'s size: the image larger is link.exe's LNK4013.
    if let Some(max) = resolved.config.base_max
        && u64::from(layout.image_size) > max
    {
        out.diagnostics.push(Diagnostic::warning(
            Code::IMAGE_ABOVE_SIZE,
            format!(
                "the image takes 0x{:X} bytes, more than /BASE allows: 0x{max:X}",
                layout.image_size
            ),
        ));
    }
    out.diagnostics
        .extend(continuation_diagnostics(resolved, &layout.guard));
    out.diagnostics.extend(
        layout
            .safe_seh_refused
            .map(|file| no_handlers_diagnostic(resolved, file)),
    );
    Ok(())
}

/// A .CRT section in the image (not merged into .rdata, as the CRT's
/// directives merge it): LNK4210, about each object in it, in the
/// order of its contributions (its groups by name), as link.exe's.
fn crt_section(resolved: &Resolved, layout: &Layout, out: &mut Outcome) {
    if let Some(crt) = layout.sections.iter().find(|s| s.name == b".CRT") {
        let mut said: Vec<u32> = Vec::new();
        for &c in &crt.chunks {
            if let ChunkKind::Input(f, _) = layout.chunks[c as usize].kind
                && !said.contains(&f)
            {
                said.push(f);
                out.diagnostics.push(Diagnostic::warning(Code::CRT_SECTION_STAYS, "has a .CRT section that stays in the image: its static constructors or destructors may never run").about(&resolved.files[f as usize].name));
            }
        }
    }
}

/// Whether `/DEPENDENTLOADFLAG`, or `/GUARD`'s tables, have no load
/// configuration to hold them: LNK4266 (the image is made, its tables
/// unreachable), but of an image Windows doesn't load.
fn lacks_load_config(resolved: &Resolved) -> bool {
    let has_load_config = resolved
        .names
        .get(&resolved.config.symbol(b"_load_config_used")[..])
        .is_some_and(|g| resolved.globals[g as usize].def != resolve::Def::Undefined);
    !has_load_config && resolved.config.is_for_windows()
}

fn no_load_config(option: &str) -> Diagnostic {
    Diagnostic::warning(
        Code::NO_LOAD_CONFIGURATION,
        format!("no _load_config_used is defined, so Windows won't see the effect of {option}"),
    )
}

/// `/SECTION` naming a section the image hasn't: LNK4039. One the image
/// has, given a letter or an alignment link.exe doesn't take: LNK1137, the
/// link ends; aligned, but not a driver's: LNK4108; to more than a page:
/// LNK4226; SHARED without WRITE: LNK4223.
fn section_attributes(
    resolved: &Resolved,
    layout: &Layout,
    merges: &merge::Plan,
    out: &mut Outcome,
) -> Stage {
    let mut shared_imports = false;
    for attributes in &resolved.config.sections {
        let name = attributes.name.as_bytes();
        // (Merged into another, as if it weren't.)
        let section = merge::section_spoken_of(merges, name)
            .map(|c| merge::attributes_given(&resolved.config, name, c))
            .or_else(|| {
                let in_image = layout.sections.iter().find(|s| s.name == name);
                in_image
                    .filter(|_| name != b".reloc")
                    .map(|s| s.characteristics)
            });
        if let Some(characteristics) = section {
            let align = attributes.align;
            if align.is_some() && resolved.config.driver.is_none() {
                out.diagnostics.push(Diagnostic::warning(Code::ALIGNMENT_WITHOUT_DRIVER,
                    "/SECTION sets an alignment, but this isn't a /DRIVER link: Windows may refuse to load the image",
                ));
            }
            // (Against `/ALIGN`'s, though an EFI ROM image's isn't that.)
            let least = resolved.config.align.unwrap_or(PAGE);
            if attributes.invalid || align.is_some_and(|a| !a.is_valid(least)) {
                out.diagnostics.push(Diagnostic::error(
                    Code::BAD_SECTION_ATTRIBUTE,
                    format!("/SECTION doesn't take '{}'", attributes.given),
                ));
                return Err(Stopped);
            }
            if let Some(SectionAlign::To(align)) = align
                && align > PAGE
            {
                let message = crate::config::alignment_past_a_page(align);
                out.diagnostics
                    .push(Diagnostic::warning(Code::ALIGNMENT_ABOVE_PAGE, message));
            }
            if attributes.set & scn::MEM_SHARED == 0 {
                // (Nothing to say of it.)
            } else if characteristics & scn::MEM_WRITE != 0 {
                shared_imports |= name == b".idata";
            } else {
                out.diagnostics.push(Diagnostic::warning(Code::SHARED_SECTION_READ_ONLY, format!(
                        "section '{}' is to be shared (S) but not writable (W), so sharing it changes nothing",
                        attributes.name
                    )));
            }
        }
        if section.is_none() {
            out.diagnostics.push(Diagnostic::warning(
                Code::SECTION_NOT_FOUND,
                format!(
                    "/SECTION names '{}', which the image doesn't have",
                    attributes.name
                ),
            ));
        }
    }
    // The imports' section shared and writable (said though the image has
    // none of its own, or no imports): LNK4238.
    if shared_imports {
        out.diagnostics.push(Diagnostic::warning(Code::SHARED_IMPORTS,
            "/SECTION makes the imports' section shared and writable: processes would overwrite each other's import addresses",
        ));
    }
    Ok(())
}

/// What is said of `file`'s load configuration when the image has
/// exception handlers and it doesn't refer to their table: LNK4239, or with
/// `/SAFESEH` LNK1280, as then no image is made.
fn no_handlers_diagnostic(resolved: &Resolved, file: u32) -> Diagnostic {
    let what = "its _load_config_used doesn't refer to __safe_se_handler_table and __safe_se_handler_count";
    let e = if resolved.config.safe_seh == Some(true) {
        Diagnostic::error(
            Code::SAFE_SEH_REFUSED,
            format!("{what}, which /SAFESEH needs"),
        )
    } else {
        Diagnostic::warning(
            Code::NO_SAFE_HANDLER_LIST,
            format!("{what}, so the image has no list of safe exception handlers"),
        )
    };
    e.about(&resolved.files[file as usize].name)
}

/// What `/GUARD:EHCONT` says of the objects not compiled for it: LNK4291 of
/// each whose table the linker makes out of its unwind information, LNK2047
/// of each it can't, for which no image is made (LNK1386), or with
/// `/FORCE:GUARDEHCONT` one whose table lacks them (LNK4088).
fn continuation_diagnostics(resolved: &Resolved, tables: &crate::guard::Tables) -> Vec<Diagnostic> {
    let of = |f: &u32, mut e: Diagnostic| {
        e.source = Some(resolved.files[*f as usize].name.clone());
        e
    };
    let mut out: Vec<Diagnostic> = tables
        .eh_perhaps
        .iter()
        .map(|f| {
            let message = "its `__except` blocks weren't compiled with /guard:ehcont, so every code address in their tables is allowed as an exception's continuation";
            of(f, Diagnostic::warning(Code::EH_CONTINUATION_UNKNOWN, message.to_owned()))
        })
        .collect();
    if tables.eh_unknown.is_empty() {
        return out;
    }
    let forced = resolved.config.force_guard_ehcont;
    out.extend(tables.eh_unknown.iter().map(|f| {
        let message = "its exception handling wasn't compiled with /guard:ehcont, and where its exceptions continue can't be told".to_owned();
        let e = Diagnostic::error(Code::NO_EH_CONTINUATION, message);
        of(f, e.forced_if(forced))
    }));
    let mut last = if forced {
        Diagnostic::warning(
            Code::FORCED_IMAGE,
            "the image is made in spite of the errors, as /FORCE asks; it may not work",
        )
    } else {
        Diagnostic::error(
            Code::NO_EH_CONTINUATION_IMAGE,
            "no image made, as the objects above need compiling with /guard:ehcont (or /FORCE:GUARDEHCONT here, and their exceptions may end the program)",
        )
    };
    last.source = output_path(&resolved.config).map(|p| p.display().to_string());
    out.push(last);
    out
}
