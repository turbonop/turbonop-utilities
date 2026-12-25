//! What Android's linker refuses a file for that it finds, as
//! docs/loader-questions.md (16) has it.

use turbonop_elf::{DynamicTag, SectionType, SegmentType, dynamic_flags, segment_flags};
use turbonop_elf_image::ImageFile;

use crate::Severity;

/// The API level whose applications have no text relocations.
const NO_TEXT_RELOCATIONS: u32 = 23;
/// The one whose applications have no segment both written and run.
const NO_WRITTEN_CODE: u32 = 26;

/// Why it refuses `image`, in a process made for the API level `target` (a
/// program of the system's: `None`, the system's own); a warning, where only
/// some versions of Android do.
pub(crate) fn refusals(image: &ImageFile<'_>, target: Option<u32>) -> Vec<(Severity, String)> {
    let is_before = |level: u32| target.is_some_and(|t| t < level);
    let mut out = Vec::new();
    let dynamic = image.dynamic();
    let relocates_text = dynamic.iter().any(|d| {
        d.tag == DynamicTag::TEXTREL
            || (d.tag == DynamicTag::FLAGS && d.value & dynamic_flags::TEXTREL != 0)
    });
    if relocates_text {
        let wide = image.header().class == turbonop_elf::Class::Elf64;
        out.push(if wide || !is_before(NO_TEXT_RELOCATIONS) {
            (
                Severity::Error,
                "its code has relocations (DT_TEXTREL), which Android's linker refuses".into(),
            )
        } else {
            (
                Severity::Warning,
                format!(
                    "its code has relocations (DT_TEXTREL), which Android's linker refuses from \
                     Android 17 on, whatever the application is made for (before, from API level \
                     {NO_TEXT_RELOCATIONS})"
                ),
            )
        });
    }
    // (Without any, those given are only guesses.)
    let sections = image.sections();
    if image.sections_inferred() || !sections.iter().any(|s| s.kind == SectionType::DYNAMIC) {
        out.push((
            Severity::Error,
            "it has no section header for its dynamic section, and Android's linker refuses it"
                .into(),
        ));
    }
    let is_written_code = image.segments().iter().any(|s| {
        s.kind == SegmentType::LOAD
            && s.flags & segment_flags::W != 0
            && s.flags & segment_flags::X != 0
    });
    if is_written_code && !is_before(NO_WRITTEN_CODE) {
        out.push((
            Severity::Error,
            "it has a segment that can be both written and run, which Android's linker refuses"
                .into(),
        ));
    }
    out
}
