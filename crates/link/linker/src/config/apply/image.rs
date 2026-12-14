//! The options of the image's headers and its layout.

use super::super::Config;
use super::super::machine::Machine;
use super::super::problem::OptionProblem;
use super::super::subsystem::Subsystem;
use super::super::values::{parse_image_version, parse_number, parse_sizes, parse_version};
use super::given::Given;
use crate::diagnostic::Code;
use crate::options::LinkOption;
use std::path::PathBuf;

/// `/MACHINE`. (After a `,`, the rest ignored: LNK4056, after the value's own
/// warning.)
pub(super) fn machine(c: &mut Config, given: &mut Given<'_>) {
    let (v, more) = given.first();
    match Machine::parse(v) {
        Some(m) => c.machine = Some(m),
        None if v.eq_ignore_ascii_case("arm") => given.push(OptionProblem::error(
            Code::MACHINE_NOT_SUPPORTED,
            "/MACHINE:ARM is for 32-bit ARM images, which are no longer made",
        )),
        None if ["arm64ec", "arm64x", "ebc"]
            .iter()
            .any(|m| v.eq_ignore_ascii_case(m)) =>
        {
            given.push(OptionProblem::NotYet(format!("/MACHINE:{v}")));
        }
        // (link.exe's: a warning, the option ignored.)
        None => given.push(OptionProblem::warning(
            Code::UNKNOWN_MACHINE,
            format!(
                "invalid value '{v}', not a machine known here (ARM64, ARM64X, EBC, X64, X86), \
                 so the option is skipped"
            ),
        )),
    }
    if more {
        given.extra();
    }
}

/// `/SUBSYSTEM`.
pub(super) fn subsystem(c: &mut Config, given: &mut Given<'_>) {
    let Some(v) = given.need() else { return };
    let (s, ver) = match v.split_once(',') {
        Some((s, ver)) => (s, Some(ver)),
        None => (v.as_str(), None),
    };
    let Some(s) = Subsystem::parse(s) else {
        return given.bad();
    };
    c.subsystem = Some(s);
    // (A checksum, which the kernel and firmware check, and an EFI
    // image a DLL: as link.exe, whatever `/SUBSYSTEM` follows.)
    c.release |= s == Subsystem::Native || s.is_before_windows();
    c.dll |= s.is_efi();
    if let Some(ver) = ver {
        match parse_version(ver) {
            Some(v) => {
                c.subsystem_version = Some(v);
                c.subsystem_version_text = Some(ver.to_owned());
            }
            None => given.bad(),
        }
    }
}

/// `/VERSION` and `/OSVERSION`.
pub(super) fn version(c: &mut Config, given: &mut Given<'_>) {
    match parse_image_version(given.value.unwrap_or_default()) {
        Ok((v, more)) => {
            if more {
                given.extra();
            }
            if given.option == LinkOption::Version {
                c.version = v;
            } else {
                c.os_version = Some(v);
            }
        }
        Err(Code::BAD_NUMBER) => given.bad_number(),
        Err(_) => given.bad(),
    }
}

/// `/BASE:address[,size]`, or `/BASE:@file,key` (a key is needed: LNK1146
/// without one, as link.exe).
pub(super) fn base(c: &mut Config, given: &mut Given<'_>) {
    let Some(v) = given.need() else { return };
    if let Some(file) = v.strip_prefix('@') {
        match file.rsplit_once(',') {
            Some((f, key)) if !f.is_empty() && !key.is_empty() => {
                c.base_file = Some((PathBuf::from(f), key.to_owned()));
            }
            _ => given.missing(),
        }
        return;
    }
    // (Numbers link.exe can't read: LNK1147; a third part, LNK1111.)
    let mut parts = v.split(',');
    let base = parts.next().and_then(parse_number);
    // (The size not negative.)
    let size = parts
        .next()
        .map(|s| parse_number(s).filter(|_| !s.trim_start().starts_with('-')));
    if parts.next().is_some() {
        return given.push(OptionProblem::error(
            Code::BAD_BASE,
            format!("/BASE can't be '{v}'"),
        ));
    }
    match (base, size) {
        (Some(b), None) => c.base = Some(b),
        (Some(b), Some(Some(s))) => {
            c.base = Some(b);
            c.base_max = Some(s);
        }
        _ => given.bad_number(),
    }
}

/// `/GUARD`.
pub(super) fn guard(c: &mut Config, given: &mut Given<'_>) {
    for p in given.need().unwrap_or_default().split(',') {
        match p.to_ascii_lowercase().as_str() {
            "cf" => (c.guard_cf, c.guard_longjmp) = (true, true),
            "no" => {
                (c.guard_cf, c.guard_ehcont) = (false, false);
                (c.guard_longjmp, c.guard_memcpy) = (false, false);
            }
            "ehcont" => c.guard_ehcont = true,
            "noehcont" => c.guard_ehcont = false,
            "longjmp" => c.guard_longjmp = true,
            "nolongjmp" => c.guard_longjmp = false,
            "memcpy" => c.guard_memcpy = true,
            "nomemcpy" => c.guard_memcpy = false,
            // (Its image is /GUARD:CF's: link.exe 14.52 changes
            // nothing for it, delay loading or not.)
            "delayloadsignret" => {}
            // Kernel-mode retpoline (a dynamic value relocation
            // table) and XFG.
            "retpoline" | "xfg" => {
                given.push(OptionProblem::NotYet(format!("/GUARD:{p}")));
            }
            _ => given.bad(),
        }
    }
}

/// `/STACK` and `/HEAP`. (A commit larger than the reserve: LNK1229, as
/// link.exe's.)
pub(super) fn reserve_and_commit(c: &mut Config, given: &mut Given<'_>) {
    let Some((reserve, commit, more)) = given.value.and_then(parse_sizes) else {
        return given.bad_number();
    };
    if more {
        given.extra();
    }
    let (sizes, is_given) = if given.option == LinkOption::Stack {
        (&mut c.stack, &mut c.stack_given)
    } else {
        (&mut c.heap, &mut c.heap_given)
    };
    *is_given = true;
    let reserve = reserve.unwrap_or(sizes.0);
    if commit.is_some_and(|commit| commit > reserve) {
        return given.push(OptionProblem::error(
            Code::COMMIT_ABOVE_RESERVE,
            format!("more memory committed than reserved by '/{}'", given.name()),
        ));
    }
    *sizes = (reserve, commit);
}

/// `/ALIGN` and `/FILEALIGN`. (A number in 32 bits that wrap, link.exe's;
/// after a `,`, the rest ignored.)
pub(super) fn alignment(c: &mut Config, given: &mut Given<'_>) {
    let (v, more) = given.first();
    let Some(n) = parse_number(v) else {
        return given.bad_number();
    };
    if more {
        given.extra();
    }
    #[allow(clippy::cast_possible_truncation)]
    let n = n as u32;
    if !n.is_power_of_two() {
        // (link.exe's warning, the default kept.)
        given.push(OptionProblem::warning(
            Code::NOT_A_POWER_OF_TWO,
            format!(
                "{n} isn't a power of 2, so '/{}' keeps its default",
                given.name()
            ),
        ));
    } else if given.option == LinkOption::Align {
        c.align = Some(n);
    } else {
        c.file_align = Some(n);
    }
}

/// `/EXPORTPADMIN` and `/FUNCTIONPADMIN`. (A number wrapping to 32 bits, `-1`
/// taken; after a `,`, the rest ignored: LNK4056.)
pub(super) fn padding(c: &mut Config, given: &mut Given<'_>) {
    let (v, more) = match given.value {
        Some(_) => given.first(),
        None => ("0", false),
    };
    let Some(n) = parse_number(v) else {
        return given.bad_number();
    };
    #[allow(clippy::cast_possible_truncation)]
    let n = Some(n as u32);
    if given.option == LinkOption::ExportPadMin {
        c.export_pad_min = n;
    } else {
        c.function_pad_min = n;
    }
    if more {
        given.extra();
    }
}

/// `/DRIVER[:WDM][,UPONLY]`, in either order, either case; another value,
/// LNK1117. Given again, the flags add up.
pub(super) fn driver(c: &mut Config, given: &mut Given<'_>) {
    let mut driver = c.driver.unwrap_or_default();
    for p in given.value.into_iter().flat_map(|v| v.split(',')) {
        if p.eq_ignore_ascii_case("wdm") {
            driver.wdm = true;
        } else if p.eq_ignore_ascii_case("uponly") {
            driver.up_only = true;
        } else {
            return given.bad();
        }
    }
    c.driver = Some(driver);
}
