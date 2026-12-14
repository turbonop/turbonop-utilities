//! Where the image may be based, and the options that say how it is loaded,
//! checked against the machine as link.exe checks them.

use crate::config::{Config, Machine};
use crate::diagnostic::{Code, Diagnostic};
use crate::layout::{LARGEST_IMAGE, Layout};

/// A base address is on a 64 KB boundary (the system's allocation
/// granularity).
const GRANULARITY: u64 = 0x1_0000;
const FOUR_GB: u64 = 1 << 32;
/// The end of the addresses of a program that isn't large address aware.
const TWO_GB: u64 = 1 << 31;
/// The end of those link.exe lets an x86 image have that is.
const X86_LARGE_ADDRESSES: u64 = 3 << 30;

/// `/BASE:@file,key`: the base (and the largest size) the file gives the
/// key; the default base if it has none (LNK4198). Whether the link goes
/// on: not if the file can't be read (LNK1104). Once for a link: the
/// command line's as it starts, a directive's once the objects are read.
pub(crate) fn read_file(config: &mut Config, diagnostics: &mut Vec<Diagnostic>) -> bool {
    let Some((file, key)) = config.base_file.clone() else {
        return true;
    };
    if std::mem::replace(&mut config.found.base_file_read, true) {
        return true;
    }
    let Ok(text) = std::fs::read(&file) else {
        let message = format!("cannot open file '{}'", file.display());
        diagnostics.push(Diagnostic::error(Code::CANNOT_OPEN_FILE, message));
        return false;
    };
    match base_of(&String::from_utf8_lossy(&text), &key) {
        Some((base, max)) => {
            config.base = Some(base);
            config.base_max = max.or(config.base_max);
        }
        None => {
            let message =
                format!("no line for '{key}' in the base address file; using the default base");
            let warning = Diagnostic::warning(Code::NO_BASE_FOR_KEY, message);
            diagnostics.push(warning.about_as_given(&file.display().to_string()));
        }
    }
    true
}

/// The base a file of bases (`/BASE:@file,key`) gives `key`: its first
/// line `key address [size]` (`;` starts a comment; the key in any case;
/// numbers as `strtoul` reads them), the address and the size.
fn base_of(text: &str, key: &str) -> Option<(u64, Option<u64>)> {
    text.lines().find_map(|line| {
        let line = line.split(';').next().unwrap_or_default();
        let mut words = line.split_whitespace();
        if !words.next()?.eq_ignore_ascii_case(key) {
            return None;
        }
        let base = crate::config::parse_number(words.next()?)?;
        Some((base, words.next().and_then(crate::config::parse_number)))
    })
}

/// The image's base, once the link is resolved: link.exe's messages about
/// it, the last of them fatal if it can't be the base.
pub(crate) fn check(c: &Config) -> Vec<Diagnostic> {
    let machine = c.target_machine();
    let mut said = Vec::new();
    let base = c.image_base();
    if machine.is_arm64() && base < FOUR_GB {
        said.push(Diagnostic::error(
            Code::IMAGE_BASE_TOO_LOW,
            format!(
                "the base address 0x{base:X} is too low: an ARM64 image's must be at least 4 GB"
            ),
        ));
        return said;
    }
    let small_x64 = machine == Machine::X64 && c.small_addresses();
    if machine == Machine::X64 && !small_x64 && base < FOUR_GB {
        said.push(Diagnostic::warning(Code::LOW_IMAGE_BASE,
            format!(
                "the base address 0x{base:X} is below 4 GB, which leaves an x64 image little room for address randomization"
            ),
        ));
    }
    if !base.is_multiple_of(GRANULARITY)
        || small_x64 && base >= TWO_GB
        || machine.is_x86() && base >= FOUR_GB
    {
        said.push(Diagnostic::error(
            Code::BAD_IMAGE_BASE,
            format!("not a usable image base: 0x{base:X}"),
        ));
    }
    said
}

/// Why there can be no image laid out as `layout` is, if there can't:
/// LNK1248, or it has more sections than there are numbers for (where
/// link.exe numbers them from 0 again).
pub(crate) fn impossible(layout: &Layout) -> Option<Diagnostic> {
    // (The number after the last section's is an absolute symbol's.)
    const MOST_SECTIONS: usize = 65_534;
    let sections = layout.sections.len();
    if sections > MOST_SECTIONS {
        return Some(Diagnostic::error(
            None,
            format!("the image would have {sections} sections: {MOST_SECTIONS} is the most"),
        ));
    }
    layout.is_too_large().then(|| {
        let size = match layout.image_size {
            u32::MAX => "be larger than 4 GB".to_owned(),
            size => format!("take 0x{size:X} bytes"),
        };
        Diagnostic::error(
            Code::IMAGE_TOO_LARGE,
            format!("the image would {size}: 2 GB (0x{LARGEST_IMAGE:X}) is the most"),
        )
    })
}

/// LNK4072, if the image has more `sections` than Windows may load.
pub(crate) fn many_sections(sections: usize) -> Option<Diagnostic> {
    const MOST_LOADED: usize = 96;
    (sections > MOST_LOADED).then(|| {
        Diagnostic::warning(
            Code::MANY_SECTIONS,
            format!("the image has {sections} sections, and Windows may refuse to load one of more than {MOST_LOADED}"),
        )
    })
}

/// LNK1249, if an image of `size` bytes doesn't fit at its base: an x86
/// image below 2 GB (3 GB if it is large address aware), an x64 image that
/// isn't below 2 GB, another in 64 bits.
pub(crate) fn check_extent(c: &Config, size: u32) -> Option<Diagnostic> {
    let machine = c.target_machine();
    let large = c.large_addresses();
    let end = match (machine.is_x86(), large) {
        (true, true) => X86_LARGE_ADDRESSES,
        (_, false) => TWO_GB,
        (false, true) => u64::MAX,
    };
    let base = c.image_base();
    let fits = base
        .checked_add(u64::from(size))
        .is_some_and(|last| last <= end);
    (!fits).then(|| {
        Diagnostic::error(
            Code::IMAGE_PAST_ADDRESS_SPACE,
            format!(
                "the image doesn't fit in the address space from base {base:X} with size 0x{size:X}"
            ),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(machine: Machine, base: u64, large: Option<bool>) -> Config {
        let mut c = Config::default();
        (c.machine, c.base, c.large_address_aware) = (Some(machine), Some(base), large);
        c
    }

    fn codes(machine: Machine, base: u64, large: Option<bool>) -> Vec<u32> {
        check(&config(machine, base, large))
            .iter()
            .map(Diagnostic::number)
            .collect()
    }

    /// The base file is read once: the command line's base stands, or the
    /// default one (LNK4198 once), when it is asked for again once the
    /// objects are read.
    #[test]
    fn a_base_file_is_read_once() {
        let path = std::env::temp_dir().join(format!("turbonop-bases-{}.txt", std::process::id()));
        std::fs::write(&path, "; bases\nOne 0x160000000 0x2000\n").unwrap();
        for (key, base, warnings) in [
            ("one", (Some(0x1_6000_0000), Some(0x2000)), 0),
            ("two", (None, None), 1),
        ] {
            let mut c = Config::default();
            c.base_file = Some((path.clone(), key.to_owned()));
            let mut said = Vec::new();
            for _ in 0..2 {
                assert!(read_file(&mut c, &mut said));
                assert_eq!(
                    ((c.base, c.base_max), said.len()),
                    (base, warnings),
                    "{key}"
                );
            }
        }
        std::fs::remove_file(&path).unwrap();
        let mut c = Config::default();
        c.base_file = Some((path, "one".to_owned()));
        let mut said = Vec::new();
        assert!(!read_file(&mut c, &mut said));
        assert!(said[0].is_error());
    }

    #[test]
    fn a_base_is_checked_by_machine() {
        use Machine::{Arm64, X64, X86};
        assert_eq!(codes(X64, 0x1_4000_0000, None), []);
        assert_eq!(codes(X64, 0x1000_0000, None), [4281]);
        assert_eq!(codes(X64, 0x1000_0100, None), [4281, 1224]);
        assert_eq!(codes(X64, 0x7FFF_0000, Some(false)), []);
        assert_eq!(codes(X64, 0x8000_0000, Some(false)), [1224]);
        assert_eq!(codes(X86, 0x8000_0000, None), []);
        assert_eq!(codes(X86, 0x1_0000_0000, None), [1224]);
        assert_eq!(codes(Arm64, 0x1000_0000, None), [1355]);
        assert_eq!(codes(Arm64, 0x1_4000_0000, None), []);
    }

    #[test]
    fn an_image_fits_at_its_base_or_not() {
        use Machine::{X64, X86};
        let fits = |machine, base, large, size| {
            check_extent(&config(machine, base, large), size).is_none()
        };
        assert!(fits(X86, 0x7FFF_0000, None, 0x1_0000));
        assert!(!fits(X86, 0x7FFF_0000, None, 0x1_1000));
        assert!(fits(X86, 0xBFFF_0000, Some(true), 0x1_0000));
        assert!(!fits(X86, 0xC000_0000, Some(true), 0x3000));
        assert!(fits(X64, 0x7FFF_0000, Some(false), 0x1_0000));
        assert!(!fits(X64, 0x7FFF_0000, Some(false), 0x10_3000));
        assert!(fits(X64, 0xFFFF_0000, None, 0x10_3000));
        assert!(fits(X64, 0xFFFF_FFFF_FFFF_0000, None, 0xF000));
        assert!(!fits(X64, 0xFFFF_FFFF_FFFF_0000, None, 0x1_0000));
    }

    #[test]
    fn arm64_rules_out_a_fixed_image() {
        let mut c = config(Machine::Arm64, 0x1_4000_0000, None);
        assert!(crate::loading::refused_option(&c).is_none());
        c.dynamic_base = Some(false);
        let said = |c: &Config| {
            crate::loading::refused_option(c)
                .map(|e| e.message)
                .unwrap_or_default()
        };
        assert!(said(&c).starts_with("'/DYNAMICBASE:NO' can't be used with ARM64"));
        c.fixed = Some(true);
        assert!(said(&c).starts_with("'/FIXED' can't be used with ARM64"));
    }
}
