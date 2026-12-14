//! What the options say together: those that don't go with others.

use super::problem::{OptionProblem, alignment_past_a_page};
use super::subsystem::Subsystem;
use super::{Config, Entry, Manifest, PAGE};
use crate::args::Arg;
use crate::diagnostic::Code;
use crate::options::LinkOption;

/// Whether `/DELAYLOAD` refuses DLL `dll` (case aside; its extension
/// included, as `/DELAYLOAD` names DLLs): the system's and the C run-time
/// libraries a program is loaded with, as link.exe 14.52 has them. (Its list
/// has no `msvcr100.dll`, nor `ucrtbase.dll` and `vcruntime140.dll`.)
fn never_delay_loaded(dll: &str) -> bool {
    const DLLS: [&str; 17] = [
        "kernel32.dll",
        "kernelbase.dll",
        "ntdll.dll",
        "msvcrt.dll",
        "msvcrtd.dll",
        "msvcr70.dll",
        "msvcr70d.dll",
        "msvcr71.dll",
        "msvcr71d.dll",
        "msvcr80.dll",
        "msvcr80d.dll",
        "msvcr90.dll",
        "msvcr90d.dll",
        "msvcr110.dll",
        "msvcr110d.dll",
        "msvcr120.dll",
        "msvcr120d.dll",
    ];
    DLLS.iter().any(|d| d.eq_ignore_ascii_case(dll))
}

/// Settles the options of `c`, as `args` give them, that rule each other out
/// or have no effect together, and appends to `diags` what to report: in
/// link.exe's order.
pub(super) fn settle(c: &mut Config, args: &[Arg], diags: &mut Vec<OptionProblem>) {
    relinking_and_moving(c, diags);
    alignment(c, diags);
    // (A patch keeps neither an image mapped whole, its file laid out as
    // memory is, nor sections aligned to their own; and `/DEBUGTYPE:FIXUP`
    // lists the relocations of an image whose code doesn't move: as
    // link.exe's, not incremental.)
    if c.debug_fixup
        || c.align.is_some_and(|a| a < PAGE)
        || c.sections.iter().any(|s| s.align.is_some())
    {
        c.turbonop.incremental = false;
    }
    // `/NOENTRY` is for DLLs (LNK1325); `/MANIFEST` not for drivers
    // (LNK1295).
    if c.entry == Entry::None && !c.dll {
        diags.push(OptionProblem::error(
            Code::NO_ENTRY_IS_FOR_DLLS,
            "/NOENTRY is for DLLs; remove it, or add /DLL",
        ));
    }
    if c.driver.is_some() && c.manifest != Manifest::No {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/MANIFEST' can't be combined with '/DRIVER'; remove '/MANIFEST'",
        ));
    }
    delay_loading(c, diags);
    assemblies(c, args, diags);
}

/// `/INCREMENTAL` and `/FIXED`, and what rules them out.
fn relinking_and_moving(c: &Config, diags: &mut Vec<OptionProblem>) {
    // `/INCREMENTAL` given, and an option that rules it out: link.exe's
    // LNK4075, naming one (in this order: /LTCG, /PROFILE, /FORCE,
    // /OPT:ICF, /OPT:REF, /ORDER, /RELEASE), but /OPT:LBR, which only the
    // first four come before, is its LNK1295. (/DEBUG's implied
    // /INCREMENTAL goes without a word.)
    let mut incremental_lbr = false;
    let incremental_kernel = c.kernel && c.incremental == Some(true);
    if c.incremental == Some(true) && !c.kernel {
        const LBR: &str = "/OPT:LBR";
        let reason = [
            (c.ltcg, "/LTCG"),
            (c.profile, "/PROFILE"),
            (c.force_multiple || c.force_unresolved, "/FORCE"),
            (c.opt_icf == Some(true), "/OPT:ICF"),
            (c.opt_lbr == Some(true), LBR),
            (c.opt_ref == Some(true), "/OPT:REF"),
            (c.order.is_some(), "/ORDER"),
            (c.release || c.driver.is_some(), "/RELEASE"),
        ]
        .into_iter()
        .find_map(|(given, name)| given.then_some(name));
        incremental_lbr = reason == Some(LBR);
        if let Some(name) = reason.filter(|_| !incremental_lbr) {
            diags.push(OptionProblem::warning(
                Code::OPTION_WITHOUT_EFFECT,
                format!("'/INCREMENTAL' has no effect together with '{name}'"),
            ));
        }
    }
    // `/FIXED` and `/DYNAMICBASE` both given (as they last are): link.exe's
    // LNK1295, even with `/PROFILE`. Else `/PROFILE` keeps the relocations,
    // LNK4075 if `/FIXED` was given.
    if c.fixed == Some(true) && c.dynamic_base == Some(true) {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/FIXED' can't be combined with '/DYNAMICBASE'; remove '/FIXED'",
        ));
    } else if incremental_kernel {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/INCREMENTAL' can't be combined with '/KERNEL'; remove '/INCREMENTAL'",
        ));
    } else if incremental_lbr {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/INCREMENTAL' can't be combined with '/OPT:LBR'; remove '/INCREMENTAL'",
        ));
    } else if c.fixed == Some(true) && c.profile {
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            "'/FIXED' has no effect together with '/PROFILE'",
        ));
    }
}

/// `/ALIGN` is for drivers: link.exe's warning, after the options. (Of
/// `/SECTION`'s `ALIGN=`, when the section is there.)
fn alignment(c: &Config, diags: &mut Vec<OptionProblem>) {
    if c.align.is_some() && c.driver.is_none() {
        diags.push(OptionProblem::warning(
            Code::ALIGNMENT_WITHOUT_DRIVER,
            "/ALIGN is meant for /DRIVER links: Windows may refuse to load the image",
        ));
    }
    if let Some(align) = c.align.filter(|&a| a > PAGE && c.driver.is_some()) {
        diags.push(OptionProblem::warning(
            Code::ALIGNMENT_ABOVE_PAGE,
            alignment_past_a_page(align),
        ));
    }
    if c.align.is_some() && c.subsystem == Some(Subsystem::EfiRom) {
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            "'/ALIGN' has no effect together with '/SUBSYSTEM:EFI_ROM'",
        ));
    }
}

/// `/DELAYLOAD`. A DLL the delay-load helper itself needs stays an ordinary
/// import: link.exe's LNK4194, once for each DLL.
fn delay_loading(c: &mut Config, diags: &mut Vec<OptionProblem>) {
    let mut refused: Vec<String> = Vec::new();
    c.delay_load.retain(|dll| {
        if !never_delay_loaded(dll) {
            return true;
        }
        if !refused.iter().any(|r| r.eq_ignore_ascii_case(dll)) {
            refused.push(dll.clone());
        }
        false
    });
    for dll in refused {
        diags.push(OptionProblem::warning(
            Code::CANNOT_DELAY_LOAD,
            format!("{dll} can't be delay-loaded; it is loaded with the program"),
        ));
    }
    if !c.delay_load.is_empty()
        && let Some(reason) = match (c.driver, c.subsystem) {
            (Some(_), _) => Some("/DRIVER"),
            (None, Some(Subsystem::Native)) => Some("/SUBSYSTEM:NATIVE"),
            _ => None,
        }
    {
        c.delay_load.clear();
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            format!("'/DELAYLOAD' has no effect together with '{reason}'"),
        ));
    }
}

/// Options of managed assemblies that a DLL, or a program, rules out
/// (LNK1295, the link ends), and `/DELAYSIGN` with no key (LNK1220):
/// link.exe's, after the options are read.
fn assemblies(c: &Config, args: &[Arg], diags: &mut Vec<OptionProblem>) {
    let given = |option: LinkOption| {
        args.iter().any(|a| {
            matches!(a, Arg::Option { name, value, .. }
                if *name == option && value.as_deref().is_none_or(|v| !v.eq_ignore_ascii_case("no")))
        })
    };
    let given_at_all = |option: LinkOption| {
        args.iter()
            .any(|a| matches!(a, Arg::Option { name, .. } if *name == option))
    };
    if c.dll && given_at_all(LinkOption::AllowIsolation) {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/ALLOWISOLATION' can't be combined with '/DLL'; remove '/ALLOWISOLATION'",
        ));
    }
    if !c.dll && given_at_all(LinkOption::NoAssembly) {
        diags.push(OptionProblem::error(
            Code::NEEDS_OTHER_OPTION,
            "/NOASSEMBLY is for a DLL: give /DLL too",
        ));
    } else if given(LinkOption::DelaySign)
        && !given_at_all(LinkOption::KeyFile)
        && !given_at_all(LinkOption::KeyContainer)
    {
        diags.push(OptionProblem::error(
            Code::NEEDS_OTHER_OPTION,
            "/DELAYSIGN needs a key: give /KEYFILE or /KEYCONTAINER",
        ));
    }
}
