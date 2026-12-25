//! Which of a file's images a macOS process takes: by its processor, and,
//! of arm64 and arm64e, by whether the process authenticates pointers.
//!
//! As today's macOS has it (26; docs/loader-questions.md, 1): an arm64e
//! process takes arm64e images alone, and an arm64 one takes arm64e before
//! arm64. In macOS 11, and from 13.0 to 14.3, an arm64 process took no
//! arm64e library but Apple's.

use turbonop_macho::{CpuSubtype, CpuType, FileType};
use turbonop_macho_image::ImageFile;
use turbonop_macho_image::info::code_flags;

use super::NO_VALIDATION;

/// How a process takes images of its processor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Process {
    /// It authenticates pointers: an arm64e program's.
    Authenticated,
    /// It doesn't.
    Plain,
    /// It is a library's, whose program isn't known.
    Unknown,
}

/// The identifiers of Apple's programs that load others' code: their
/// processes don't authenticate pointers.
const INTERPRETERS: [&str; 11] = [
    "com.apple.perl5",
    "com.apple.perl",
    "org.python.python",
    "com.apple.expect",
    "com.tcltk.wish",
    "com.tcltk.tclsh",
    "com.apple.ruby",
    "com.apple.bash",
    "com.apple.zsh",
    "com.apple.ksh",
    "com.apple.sh",
];

/// The process that `image` is the program of, or is loaded into.
pub(crate) fn process(image: Option<&ImageFile<'_>>) -> Process {
    let Some(image) = image.filter(|i| i.header().filetype == FileType::EXECUTE) else {
        return Process::Unknown;
    };
    let header = image.header();
    let arm64e = header.cputype == CpuType::ARM64
        && header.cpusubtype.without_capabilities() == CpuSubtype::ARM64E;
    if arm64e && !loads_others(image) {
        Process::Authenticated
    } else {
        Process::Plain
    }
}

/// Whether an arm64e program is one of Apple's that loads others' code, as
/// far as its signature says: not signed ad hoc, for no team, and an
/// identifier that Apple's have, or library validation turned off.
fn loads_others(image: &ImageFile<'_>) -> bool {
    let signature = image.code_signature();
    let Some(directory) = signature.as_ref().and_then(|s| s.directory.as_ref()) else {
        return false;
    };
    if directory.flags & code_flags::ADHOC != 0 || directory.team.is_some() {
        return false;
    }
    INTERPRETERS
        .iter()
        .any(|i| directory.identifier.starts_with(i.as_bytes()))
        || super::has_entitlement(image, NO_VALIDATION)
}

/// How well an `image` of this processor does for a process of `own` (0 is
/// best); none, if the process doesn't load it.
pub(crate) fn rank(
    process: Process,
    own: (CpuType, CpuSubtype),
    image: (CpuType, CpuSubtype),
) -> Option<u8> {
    if own.0 != image.0 {
        return None;
    }
    let other = u8::from(own.0.arch_name(own.1) != image.0.arch_name(image.1));
    if own.0 != CpuType::ARM64 {
        // (An x86-64 process on a processor that has them takes x86_64h
        // images first: which processor, isn't known.)
        return Some(other);
    }
    let subtype = image.1.without_capabilities();
    // (arm64e's highest byte has its ABI: 0x80, which every arm64e process
    // takes; 0x81, a newer one's; anything else, one no system takes now.)
    let arm64e = subtype == CpuSubtype::ARM64E;
    let abi = image.1.capabilities();
    let arm64 = matches!(subtype, CpuSubtype::ARM64_ALL | CpuSubtype::ARM64_V8);
    match process {
        Process::Authenticated => (arm64e && abi == 0x80).then_some(0),
        Process::Plain | Process::Unknown if arm64e && !matches!(abi, 0x80 | 0x81) => None,
        Process::Plain if arm64e => Some(0),
        Process::Plain => arm64.then_some(1),
        Process::Unknown => (arm64e || arm64).then_some(other),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_a_process_takes() {
        let arm64 = (CpuType::ARM64, CpuSubtype::ARM64_ALL);
        let e = |abi: u32| (CpuType::ARM64, CpuSubtype(abi << 24 | 2));
        let intel = (CpuType::X86_64, CpuSubtype::X86_64_ALL);
        let haswell = (CpuType::X86_64, CpuSubtype::X86_64_H);
        for (process, own, image, expected) in [
            (Process::Authenticated, e(0x80), e(0x80), Some(0)),
            (Process::Authenticated, e(0x80), e(0x81), None),
            (Process::Authenticated, e(0x80), arm64, None),
            (Process::Plain, arm64, e(0x80), Some(0)),
            (Process::Plain, arm64, e(0x81), Some(0)),
            (Process::Plain, arm64, arm64, Some(1)),
            // (An arm64e program that doesn't authenticate.)
            (Process::Plain, e(0x80), arm64, Some(1)),
            (Process::Plain, arm64, e(0), None),
            (Process::Unknown, arm64, arm64, Some(0)),
            (Process::Unknown, arm64, e(0x80), Some(1)),
            (Process::Plain, arm64, intel, None),
            (Process::Plain, intel, haswell, Some(1)),
            (Process::Plain, intel, intel, Some(0)),
        ] {
            assert_eq!(
                rank(process, own, image),
                expected,
                "{process:?} {own:?} {image:?}"
            );
        }
    }
}
