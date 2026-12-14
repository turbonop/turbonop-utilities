//! What each option does to the configuration.

use super::export::Export;
use super::machine::Machine;
use super::problem::{OptionProblem, alignment_past_a_page};
use super::section_attributes::SectionAttributes;
use super::subsystem::Subsystem;
use super::values::{
    one_of, pair, pair_of, parse_image_version, parse_number, parse_sizes, parse_version,
    warning_numbers, with_default_extension, words, yes_no,
};
use super::{
    Config, Debug, Entry, Manifest, Merge, NoDefaultLib, PAGE, PdbSource, PdbSourceKind,
    StrippedPdb,
};
use crate::args::Arg;
use crate::diagnostic::{Code, Diagnostic};
use crate::options::{LinkOption, ValueRule};
use std::path::PathBuf;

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

/// `/VERBOSE`'s values link.exe 14.52 takes (another, LNK1117).
const VERBOSE_VALUES: &[&str] = &[
    "clr",
    "icf",
    "incr",
    "lib",
    "ref",
    "safeseh",
    "telemetry",
    "unuseddelayload",
    "unusedlibs",
];

/// Reads `args` (and appends to `diags` what to report).
pub fn parse(args: &[Arg], diags: &mut Vec<OptionProblem>) -> Config {
    let mut c = Config {
        words: args.iter().map(ToString::to_string).collect(),
        ..Config::default()
    };
    for a in args {
        match a {
            // (A name of no extension is an object's, as link.exe takes
            // it: `x` is `x.obj`; `x.` is `x`.)
            Arg::Input(path) => c.inputs.push(with_default_extension(path)),
            Arg::Option { name, value, .. } => match name.known() {
                Some(o) if o.on_command_line() => {
                    apply(&mut c, o, value.as_deref(), a, diags);
                }
                // (Unknown, or a directive's only, which link.exe doesn't
                // know here, LNK4044; an empty value, LNK1146.)
                _ if value.as_deref() == Some("") => {
                    diags.push(OptionProblem::Missing(a.to_string()));
                }
                _ => diags.push(OptionProblem::Unknown(a.to_string())),
            },
        }
    }
    // (Its options' words, as the command line has them: its inputs apart,
    // in `inputs`.)
    c.command = crate::identity::stable_id(&[args
        .iter()
        .filter(|a| !matches!(a, Arg::Input(_)))
        .map(|a| {
            format!(
                "{a:?}
"
            )
        })
        .collect::<String>()
        .as_bytes()]);
    c.found.option_exports = c.exports.len();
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
    // (`/DEBUGTYPE:FIXUP` lists the relocations of an image whose code
    // doesn't move: as link.exe's, not incremental.)
    if c.debug_fixup {
        c.turbonop.incremental = false;
    }
    // (`/ALIGN` is for drivers: link.exe's warning, after the options. Of
    // `/SECTION`'s `ALIGN=`, when the section is there.)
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
    // (A patch keeps neither an image mapped whole, its file laid out as
    // memory is, nor sections aligned to their own.)
    if c.align.is_some_and(|a| a < PAGE) || c.sections.iter().any(|s| s.align.is_some()) {
        c.turbonop.incremental = false;
    }
    // Options a DLL ignores (LNK4075) or rules out (LNK1295, the link
    // ends), and `/DELAYSIGN` with no key (LNK1220): link.exe's, after the
    // options are read.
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
    // A DLL the delay-load helper itself needs stays an ordinary import:
    // link.exe's LNK4194, once for each DLL.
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
    c
}

pub fn apply(
    c: &mut Config,
    option: LinkOption,
    value: Option<&str>,
    arg: &Arg,
    d: &mut Vec<OptionProblem>,
) {
    use LinkOption as O;
    let name = option.name();
    let rule = option.value_rule();
    // link.exe's checks of a value by the option's kind, before the
    // option's own: none where one is wanted, or an empty one (`/X:`),
    // LNK1146; one where none is taken, LNK4056, the option taken.
    let missing = match value {
        None => matches!(rule, ValueRule::Needed | ValueRule::NeededUnused),
        Some(v) => v.is_empty() && rule != ValueRule::MayBeEmpty,
    };
    if missing {
        d.push(OptionProblem::Missing(arg.to_string()));
        return;
    }
    let value = match value {
        Some(_) if matches!(rule, ValueRule::Never | ValueRule::NeededUnused) => {
            d.push(OptionProblem::warning(
                Code::EXTRA_VALUES,
                format!("more values than needed, the rest unused, for option '{arg}'"),
            ));
            None
        }
        v => v,
    };
    if let Some(v) = value
        && rule == ValueRule::OnlyNo
        && !v.eq_ignore_ascii_case("no")
    {
        d.push(OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!(
                "syntax error in option '{}'",
                arg.to_string().trim_start_matches(['/', '-'])
            ),
        ));
        return;
    }
    // (A value link.exe can't read: LNK1117, the option as given without
    // its `/`; a number: LNK1147, with it. Written only when wanted.)
    let given = || arg.to_string();
    let bad = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!(
                "syntax error in option '{}'",
                given().trim_start_matches(['/', '-'])
            ),
        ));
    };
    let bad_number = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::error(
            Code::BAD_NUMBER,
            format!("not a number this option can take: '{}'", given()),
        ));
    };
    let extra = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::warning(
            Code::EXTRA_VALUES,
            format!(
                "more values than needed, the rest unused, for option '{}'",
                given()
            ),
        ));
    };
    // (A value an option takes none of: LNK4056, the value ignored.)
    let no_value = |d: &mut Vec<OptionProblem>| {
        if value.is_some() {
            d.push(OptionProblem::warning(
                Code::EXTRA_VALUES,
                format!(
                    "more values than needed, the rest unused, for option '{}'",
                    given()
                ),
            ));
        }
    };
    let need = |d: &mut Vec<OptionProblem>| -> Option<String> {
        match value {
            Some(v) if !v.is_empty() => Some(v.to_owned()),
            _ => {
                d.push(OptionProblem::Missing(arg.to_string()));
                None
            }
        }
    };
    macro_rules! flag {
        ($field:expr) => {
            match yes_no(value) {
                Some(b) => $field = b.into(),
                None => bad(d),
            }
        };
    }
    if option == O::Manifest {
        c.manifest_given = true;
    }
    match option {
        O::Out => c.out = need(d).map(PathBuf::from),
        // (After a `,`, the rest ignored: LNK4056, after the value's own
        // warning.)
        O::Machine => {
            let v = value.unwrap_or_default();
            let (v, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            match Machine::parse(v) {
                Some(m) => c.machine = Some(m),
                None if v.eq_ignore_ascii_case("arm") => d.push(OptionProblem::error(Code::MACHINE_NOT_SUPPORTED,
                    "/MACHINE:ARM is for 32-bit ARM images, which are no longer made",
                )),
                None if ["arm64ec", "arm64x", "ebc"]
                    .iter()
                    .any(|m| v.eq_ignore_ascii_case(m)) =>
                {
                    d.push(OptionProblem::NotYet(format!("/MACHINE:{v}")));
                }
                // (link.exe's: a warning, the option ignored.)
                None => d.push(OptionProblem::warning(Code::UNKNOWN_MACHINE,
                    format!(
                        "invalid value '{v}', not a machine known here (ARM64, ARM64X, EBC, X64, X86), so the option is skipped"
                    ),
                )),
            }
            if more {
                extra(d);
            }
        }
        // (`/DLL` takes no value: `/DLL:YES` is LNK1117.)
        O::Dll if value.is_some() => bad(d),
        O::Dll => c.dll = true,
        // (Either undoes the other: the last given counts.)
        O::Entry => {
            if let Some(name) = need(d) {
                c.entry = Entry::Named(name);
            }
        }
        O::NoEntry => c.entry = Entry::None,
        O::Subsystem => {
            let Some(v) = need(d) else { return };
            let (s, ver) = match v.split_once(',') {
                Some((s, ver)) => (s, Some(ver)),
                None => (v.as_str(), None),
            };
            let Some(s) = Subsystem::parse(s) else {
                return bad(d);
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
                    None => bad(d),
                }
            }
        }
        O::OsVersion | O::Version => match parse_image_version(value.unwrap_or_default()) {
            Ok((v, more)) => {
                if more {
                    extra(d);
                }
                if option == O::Version {
                    c.version = v;
                } else {
                    c.os_version = Some(v);
                }
            }
            Err(Code::BAD_NUMBER) => bad_number(d),
            Err(_) => bad(d),
        },
        O::Base => {
            // `/BASE:address[,size]`, or `/BASE:@file,key` (a key is
            // needed: LNK1146 without one, as link.exe).
            let Some(v) = need(d) else { return };
            if let Some(file) = v.strip_prefix('@') {
                match file.rsplit_once(',') {
                    Some((f, key)) if !f.is_empty() && !key.is_empty() => {
                        c.base_file = Some((PathBuf::from(f), key.to_owned()));
                    }
                    _ => d.push(OptionProblem::Missing(arg.to_string())),
                }
                return;
            }
            // (Numbers link.exe can't read: LNK1147; a third part,
            // LNK1111.)
            let mut parts = v.split(',');
            let base = parts.next().and_then(parse_number);
            // (The size not negative.)
            let size = parts
                .next()
                .map(|s| parse_number(s).filter(|_| !s.trim_start().starts_with('-')));
            if parts.next().is_some() {
                return d.push(OptionProblem::error(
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
                _ => bad_number(d),
            }
        }
        O::Fixed => flag!(c.fixed),
        O::DynamicBase => flag!(c.dynamic_base),
        O::NxCompat => match yes_no(value) {
            Some(b) => c.nx_compat = Some(b),
            None => bad(d),
        },
        O::HighEntropyVa => match yes_no(value) {
            Some(b) => c.high_entropy_va = Some(b),
            None => bad(d),
        },
        O::LargeAddressAware => match yes_no(value) {
            Some(b) => c.large_address_aware = Some(b),
            None => bad(d),
        },
        O::TsAware => match yes_no(value) {
            Some(b) => c.ts_aware = Some(b),
            None => bad(d),
        },
        O::AppContainer => flag!(c.app_container),
        O::HotPatchCompatible => flag!(c.hot_patch_compatible),
        O::CetCompat => flag!(c.cet_compat),
        O::CetCompatStrict => flag!(c.cet_compat_strict),
        O::CetDynamicApisInProc => flag!(c.cet_dynamic_apis_in_proc),
        O::CetIpValidationRelaxed => flag!(c.cet_ip_validation_relaxed),
        O::AllowBind => flag!(c.allow_bind),
        O::AllowIsolation => flag!(c.allow_isolation),
        O::IntegrityCheck => flag!(c.integrity_check),
        O::Guard => {
            for p in need(d).unwrap_or_default().split(',') {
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
                        d.push(OptionProblem::NotYet(format!("/GUARD:{p}")));
                    }
                    _ => bad(d),
                }
            }
        }
        // (A commit larger than the reserve: LNK1229, as link.exe's.)
        O::Stack | O::Heap => {
            let Some((reserve, commit, more)) = value.and_then(parse_sizes) else {
                return bad_number(d);
            };
            if more {
                extra(d);
            }
            let (sizes, given) = if option == O::Stack {
                (&mut c.stack, &mut c.stack_given)
            } else {
                (&mut c.heap, &mut c.heap_given)
            };
            *given = true;
            let reserve = reserve.unwrap_or(sizes.0);
            if commit.is_some_and(|commit| commit > reserve) {
                return d.push(OptionProblem::error(
                    Code::COMMIT_ABOVE_RESERVE,
                    format!(
                        "more memory committed than reserved by '/{}'",
                        name.to_ascii_uppercase()
                    ),
                ));
            }
            *sizes = (reserve, commit);
        }
        // (A number in 32 bits that wrap, link.exe's; after a `,`, the
        // rest ignored.)
        O::Align | O::FileAlign => {
            let v = value.unwrap_or_default();
            let (v, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            let Some(n) = parse_number(v) else {
                return bad_number(d);
            };
            if more {
                extra(d);
            }
            #[allow(clippy::cast_possible_truncation)]
            match Some(n as u32) {
                Some(n) if n.is_power_of_two() && option == O::Align => c.align = Some(n),
                Some(n) if n.is_power_of_two() => c.file_align = Some(n),
                // (Not a power of 2: link.exe's warning, the default kept.)
                Some(n) => d.push(OptionProblem::warning(
                    Code::NOT_A_POWER_OF_TWO,
                    format!(
                        "{n} isn't a power of 2, so '/{}' keeps its default",
                        name.to_ascii_uppercase()
                    ),
                )),
                None => {}
            }
        }
        // (No value: nothing, as link.exe.)
        O::LibPath => {
            if let Some(v) = value {
                c.lib_paths.push(v.into());
            }
        }
        O::DefaultLib => {
            if let Some(v) = need(d) {
                c.default_libs.push(v);
            }
        }
        O::NoDefaultLib | O::NoD => match value {
            None | Some("") => c.no_default_lib = NoDefaultLib::All,
            Some(v) => match &mut c.no_default_lib {
                NoDefaultLib::All => {}
                NoDefaultLib::These(list) => list.push(v.to_ascii_lowercase()),
                n @ NoDefaultLib::None => {
                    *n = NoDefaultLib::These(vec![v.to_ascii_lowercase()]);
                }
            },
        },
        O::Include => {
            if let Some(v) = need(d) {
                c.includes.push(v);
            }
        }
        O::AlternateName if value.is_some_and(|v| v.contains(',')) => bad(d),
        O::AlternateName => match value.and_then(pair_of) {
            Some((from, to)) => c.add_alternate_name(from, to),
            None => bad(d),
        },
        O::Merge => match value.and_then(pair) {
            Some((from, into)) => c.merges.push(Merge {
                from,
                into,
                by: None,
            }),
            None => bad(d),
        },
        // (`/SECTION:name,attributes`: no attributes, or ones it can't
        // read, LNK1117.)
        O::Section => match value
            .filter(|v| v.contains(','))
            .map(SectionAttributes::parse)
        {
            Some(Ok(s)) => c.sections.push(s),
            Some(Err(_)) | None => bad(d),
        },
        // (link.exe's LNK1161 and LNK1119 are fatal; LNK4051 for each
        // value with an extra delimiter; said in the exports pass.)
        O::Export => {
            if let Some(v) = need(d) {
                if Export::extra_delimiter(&v) {
                    c.unsaid.exports.push(Diagnostic::warning(
                        Code::EXTRA_COMMA,
                        "/EXPORT has a comma too many",
                    ));
                }
                match Export::parse_spec(&v) {
                    Ok(e) => c.exports.push(e),
                    Err(e) => c.unsaid.exports.push(e),
                }
            }
        }
        O::Def => c.def = need(d).map(PathBuf::from),
        // (After /NOIMPLIB, it asks for the library again.)
        O::ImpLib => {
            c.implib = need(d).map(PathBuf::from);
            c.no_implib = false;
        }
        O::NoImpLib => c.no_implib = true,
        O::NoExp => c.no_exp = true,
        O::Opt => {
            // (`ICF`'s iterations: `ICF=n`, what follows ignored, or the
            // next word.)
            let words = words(need(d).as_deref());
            let mut words = words.iter().map(String::as_str).peekable();
            while let Some(p) = words.next() {
                match p {
                    "ref" => c.opt_ref = Some(true),
                    "noref" => c.opt_ref = Some(false),
                    "icf" => {
                        c.opt_icf = Some(true);
                        if let Some(n) = words.peek().and_then(|w| parse_number(w)) {
                            c.icf_iterations = Some(n);
                            words.next();
                        }
                    }
                    "noicf" => c.opt_icf = Some(false),
                    "lbr" => c.opt_lbr = Some(true),
                    "nolbr" => c.opt_lbr = Some(false),
                    // Windows 98's alignment; nothing now.
                    "win98" | "nowin98" => {}
                    _ => match p.strip_prefix("icf=").and_then(parse_number) {
                        Some(n) => {
                            c.opt_icf = Some(true);
                            c.icf_iterations = Some(n);
                            if words.next().is_some() {
                                extra(d);
                            }
                            return;
                        }
                        None => return bad(d),
                    },
                }
            }
        }
        O::Debug => match value.map(str::to_ascii_lowercase).as_deref() {
            None | Some("full") => c.debug = Debug::Full,
            Some("fastlink") => {
                c.debug = Debug::FastLink;
                d.push(OptionProblem::warning(
                    Code::NO_FASTLINK,
                    "/DEBUG:FASTLINK isn't available; linking with /DEBUG:FULL",
                ));
            }
            Some("none") => c.debug = Debug::None,
            Some("ctypes" | "pdbmap") => d.push(OptionProblem::Ignored(arg.to_string())),
            Some(_) => bad(d),
        },
        O::DebugType => {
            for p in need(d).unwrap_or_default().split(',') {
                match p.to_ascii_lowercase().as_str() {
                    "cv" => {}
                    "pdata" => c.debug_pdata = true,
                    "fixup" => c.debug_fixup = true,
                    _ => bad(d),
                }
            }
        }
        O::Pdb => c.pdb = need(d).map(PathBuf::from),
        O::Ilk => c.ilk = need(d).map(PathBuf::from),
        O::PdbAltPath => c.pdb_alt_path = need(d),
        O::PdbStripped => {
            c.pdb_stripped = Some(match value {
                Some(path) => StrippedPdb::At(path.into()),
                None => StrippedPdb::BesidePdb,
            });
        }
        O::Natvis | O::SourceLink => {
            if let Some(v) = need(d) {
                c.pdb_sources.push(PdbSource {
                    kind: if option == O::Natvis {
                        PdbSourceKind::Natvis
                    } else {
                        PdbSourceKind::SourceLink
                    },
                    path: v.into(),
                });
            }
        }
        O::Map => c.map = Some(value.filter(|v| !v.is_empty()).map(PathBuf::from)),
        // (Not older link.exes' `LINES` and `FIXUPS`.)
        O::MapInfo => {
            for word in words(value) {
                match word.as_str() {
                    "exports" => c.map_exports = true,
                    "pdata" => c.map_pdata = true,
                    _ => return bad(d),
                }
            }
        }
        O::Order => match value.and_then(|v| v.strip_prefix('@')) {
            Some(f) if !f.is_empty() => c.order = Some(f.into()),
            _ => bad(d),
        },
        O::DelayLoad => {
            if let Some(v) = need(d) {
                c.delay_load.push(v);
            }
        }
        O::Delay => {
            for word in words(value) {
                match word.as_str() {
                    "unload" => c.delay_unload = true,
                    "nobind" => c.delay_nobind = true,
                    _ => return bad(d),
                }
            }
        }
        // (A list: LNK1117; a number not 16 bits, LNK1147.)
        O::DependentLoadFlag => match value {
            Some(v) if v.contains(',') => bad(d),
            v => match v.and_then(parse_number).and_then(|n| u16::try_from(n).ok()) {
                Some(n) => c.dependent_load_flag = Some(n),
                None => bad_number(d),
            },
        },
        // (A number wrapping to 32 bits, `-1` taken; after a `,`, the
        // rest ignored: LNK4056.)
        O::ExportPadMin | O::FunctionPadMin => {
            let (v, more) = match value {
                Some(v) => v.split_once(',').map_or((v, false), |(v, _)| (v, true)),
                None => ("0", false),
            };
            let Some(n) = parse_number(v) else {
                return bad_number(d);
            };
            #[allow(clippy::cast_possible_truncation)]
            let n = Some(n as u32);
            if option == O::ExportPadMin {
                c.export_pad_min = n;
            } else {
                c.function_pad_min = n;
            }
            if more {
                extra(d);
            }
        }
        O::EmitVolatileMetadata => flag!(c.emit_volatile_metadata),
        O::EmitToolVersionInfo => flag!(c.tool_version_info),
        O::EmitPogoPhaseInfo | O::NoCoffGrpInfo => c.coff_group_info = false,
        O::NoVcFeature => c.vc_feature = false,
        O::FastFail => flag!(c.fast_fail),
        // (Its one value: MAPFILE.)
        O::PdbInject => match value {
            Some(v) if v.eq_ignore_ascii_case("mapfile") => c.pdb_inject_map = true,
            _ => bad(d),
        },
        O::SafeSeh => match yes_no(value) {
            Some(b) => c.safe_seh = Some(b),
            None => bad(d),
        },
        O::Stub => c.stub = need(d).map(PathBuf::from),
        O::SwapRun => {
            for word in words(value) {
                match word.as_str() {
                    "cd" => c.swap_run_cd = true,
                    "net" => c.swap_run_net = true,
                    _ => return bad(d),
                }
            }
        }
        O::Release => {
            no_value(d);
            c.release = true;
        }
        O::Brepro => c.repro = true,
        // (A `,` in the name: LNK1117.)
        O::WholeArchive if value.is_some_and(|v| v.contains(',')) => bad(d),
        O::WholeArchive => c.whole_archive.push(value.map(str::to_owned)),
        O::Force if value.is_none() => {
            c.force_multiple = true;
            c.force_unresolved = true;
        }
        O::Force => {
            for word in words(value) {
                match word.as_str() {
                    "multiple" => c.force_multiple = true,
                    "unresolved" => c.force_unresolved = true,
                    // (Not a plain /FORCE's: link.exe 14.52's.)
                    "guardehcont" => c.force_guard_ehcont = true,
                    "pgorepro" => d.push(OptionProblem::Ignored(arg.to_string())),
                    _ => return bad(d),
                }
            }
        }
        // (Nothing is ever sent.)
        O::ErrorReport if value.is_none() => {}
        O::ErrorReport => {
            let known = ["none", "prompt", "queue", "send"];
            if !words(value).iter().all(|w| known.contains(&w.as_str())) {
                bad(d);
            }
        }
        O::Manifest => match value.map(str::to_ascii_lowercase).as_deref() {
            None => c.manifest = Manifest::SideBySide,
            Some("no") => c.manifest = Manifest::No,
            Some(v) => {
                let mut parts = v.split(',');
                if parts.next() != Some("embed") {
                    return bad(d);
                }
                let mut id = None;
                for p in parts {
                    match p
                        .strip_prefix("id=")
                        .and_then(parse_number)
                        .and_then(|n| u16::try_from(n).ok())
                    {
                        Some(n) if id.is_none() => id = Some(n),
                        _ => return bad(d),
                    }
                }
                c.manifest = Manifest::Embed { id };
            }
        },
        O::ManifestUac => match value {
            None => c.manifest_uac = Some(Some(String::new())),
            Some(v) if v.eq_ignore_ascii_case("no") => c.manifest_uac = Some(None),
            Some(v) => c.manifest_uac = Some(Some(v.to_owned())),
        },
        O::ManifestDependency => {
            if let Some(v) = need(d) {
                c.manifest_dependencies.push(v);
            }
        }
        O::ManifestFile => c.manifest_file = need(d).map(PathBuf::from),
        // (A list: LNK1117.)
        O::ManifestInput => match need(d) {
            Some(v) if v.contains(',') => bad(d),
            Some(v) => c.manifest_inputs.push(v.into()),
            None => {}
        },
        O::FailIfMismatch => match value.and_then(pair) {
            Some(p) => c.fail_if_mismatch.push(p),
            None => bad(d),
        },
        O::Wx | O::Ignore if value.is_some_and(|v| v.contains('=')) => bad(d),
        O::Wx => match value {
            None => c.warnings_as_errors = Some(Vec::new()),
            Some(v) if v.eq_ignore_ascii_case("no") => c.warnings_as_errors = None,
            Some(v) => match warning_numbers(v) {
                Ok(list) => c.warnings_as_errors = Some(list),
                Err(missing) => {
                    if missing {
                        d.push(OptionProblem::Missing(arg.to_string()));
                    } else {
                        bad_number(d);
                    }
                }
            },
        },
        O::Ignore => match warning_numbers(value.unwrap_or_default()) {
            Ok(list) => c.ignore_warnings.extend(list),
            Err(true) => d.push(OptionProblem::Missing(arg.to_string())),
            Err(false) => bad_number(d),
        },
        O::NoLogo => {
            no_value(d);
            c.no_logo = true;
        }
        // (Its values link.exe takes, each of a list; another, LNK1117.)
        O::Verbose => {
            let known = |w: &str| VERBOSE_VALUES.contains(&w.to_ascii_lowercase().as_str());
            if value.is_some_and(|v| !v.split(',').all(known)) {
                return bad(d);
            }
            c.verbose = true;
        }
        O::Time => c.time = value.is_none(),
        O::TimeDetail => {
            c.time = true;
            c.time_detail = true;
        }
        O::Turbonop => match value.map(|v| c.turbonop.apply(v)) {
            Some(Ok(())) => {}
            _ => bad(d),
        },
        O::Ltcg | O::LtcgOut | O::UseProfile | O::GenProfile | O::FastGenProfile => {
            let v = value.map(str::to_ascii_lowercase);
            // (`/LTCG`'s values; another, LNK1117.)
            let known = matches!(
                v.as_deref(),
                None | Some(
                    "off"
                        | "status"
                        | "nostatus"
                        | "incremental"
                        | "pginstrument"
                        | "pgoptimize"
                        | "pgupdate"
                )
            );
            if option == O::Ltcg && !known {
                return bad(d);
            }
            c.ltcg = option != O::Ltcg || v.as_deref() != Some("off");
            // (Plain LTCG is done; incremental LTCG, PGO, and each object's
            // code by itself, as `OFF` has it, aren't yet.)
            let plain =
                option == O::Ltcg && matches!(v.as_deref(), None | Some("status" | "nostatus"));
            if !plain {
                c.unsaid.ltcg.push(arg.to_string());
            }
        }
        // (The back end writes it beside the objects' sources' names: in the
        // current directory.)
        O::LtcgAsmList if value.is_none() => c.back_end_switches.push("-FAa".to_owned()),
        O::LtcgAsmList => bad(d),
        // (The link is incremental all the same.)
        O::Incremental if one_of(value, &["yes"]) => {
            c.incremental = Some(true);
            d.push(OptionProblem::warning(
                Code::OLD_OPTION,
                "'/INCREMENTAL:YES' is out of date: '/INCREMENTAL' says the same",
            ));
        }
        O::Incremental => match yes_no(value) {
            Some(b) => c.incremental = Some(b),
            None => bad(d),
        },
        // (`/DRIVER[:WDM][,UPONLY]`, in either order, either case; another
        // value, LNK1117. Given again, the flags add up.)
        O::Driver => {
            let mut driver = c.driver.unwrap_or_default();
            for p in value
                .map(|v| v.split(',').collect::<Vec<_>>())
                .unwrap_or_default()
            {
                if p.eq_ignore_ascii_case("wdm") {
                    driver.wdm = true;
                } else if p.eq_ignore_ascii_case("uponly") {
                    driver.up_only = true;
                } else {
                    return bad(d);
                }
            }
            c.driver = Some(driver);
        }
        O::Kernel => {
            c.kernel = true;
        }
        // (Ignored for a native image, but their values checked: LNK1117.)
        O::ClrThreadAttribute if !one_of(value, &["mta", "sta", "none"]) => bad(d),
        O::ClrLoaderOptimization if !one_of(value, &["sd", "md", "mdh", "none"]) => bad(d),
        O::ClrSupportLastError if value.is_some() && !one_of(value, &["no", "systemdll"]) => bad(d),
        // (What a native image isn't, refused once the inputs are read.)
        O::ClrImageType => match value {
            Some(v) if one_of(value, &["pure", "safe", "safe32bitpreferred"]) => {
                c.managed_image = Some(v.to_owned());
            }
            _ if one_of(value, &["ijw"]) => c.managed_image = None,
            _ => bad(d),
        },
        O::ThrowingNew => c.throwing_new = true,
        O::ClrNetCore => c.clr_net_core = true,
        // (No value: an option link.exe doesn't know, LNK4044. An empty
        // one: `/LINKREPRO`'s LNK4046, the option ignored;
        // `/LINKREPROTARGET`'s, nothing; `/LINKREPROFULLPATHRSP`'s, the
        // current directory to write to, LNK1104.)
        O::LinkRepro | O::LinkReproTarget | O::LinkReproFullPathRsp if value.is_none() => {
            d.push(OptionProblem::Unknown(arg.to_string()));
        }
        O::LinkRepro if value == Some("") => d.push(OptionProblem::warning(
            Code::EMPTY_REPRO_VARIABLE,
            "LINK_REPRO is empty, so no repro case is made",
        )),
        O::LinkReproTarget if value == Some("") => {}
        O::LinkReproFullPathRsp if value == Some("") => {
            let here = std::env::current_dir().unwrap_or_default();
            d.push(OptionProblem::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}'", here.display()),
            ));
        }
        O::LinkRepro => c.link_repro = need(d).map(PathBuf::from),
        O::LinkReproTarget => c.link_repro_target = need(d),
        O::LinkReproFullPathRsp => c.link_repro_full_path_rsp = need(d).map(PathBuf::from),
        O::NoLinkRepro => c.no_link_repro = true,
        // (What link.exe adds to the command line it links again with to
        // make `/ONFAILREPRO`'s case.)
        O::NoOnFailRepro => c.no_on_fail_repro = true,
        O::OnFailRepro => match value {
            Some(v) if !v.is_empty() => c.on_fail_repro = Some(PathBuf::from(v)),
            _ => d.push(OptionProblem::error(
                Code::MISSING_VALUE,
                format!(
                    "a value is missing for option '/{}'",
                    name.to_ascii_uppercase()
                ),
            )),
        },
        O::PdbMap => match value.and_then(|v| v.split_once('=')) {
            Some((from, to)) if !from.is_empty() && !to.is_empty() => {
                c.pdb_maps.push((from.to_owned(), PathBuf::from(to)));
            }
            _ => bad(d),
        },
        O::Profile => {
            // Keeps relocations and a full PDB for profilers: /FIXED:NO
            // (see `Config::fixed`), /DEBUG, /INCREMENTAL:NO, and /OPT:REF
            // and /OPT:NOICF unless given otherwise.
            if c.debug == Debug::None {
                c.debug = Debug::Full;
            }
            c.profile = true;
        }
        // Directives that only check or note (handled by the link: kept
        // for it to see).
        O::DisallowLib => {
            if let Some(v) = need(d) {
                c.disallow_libs.push(v);
            }
        }
        // (`name,S`: link.exe takes no other letter, LNK1117.)
        O::GuardSym => match value.map(|v| v.rsplit_once(',')) {
            Some(Some((symbol, "S"))) if !symbol.is_empty() => {
                c.guard_symbols.push(symbol.to_owned());
            }
            Some(_) => d.push(OptionProblem::Bad(format!(
                "syntax error in option '{}'",
                arg.to_string().trim_start_matches(['/', '-'])
            ))),
            None => {}
        },
        O::InferAsanLibs => {}
        // (`:NO`, the default: nothing to do. `/WINMD` and `/WINMD:ONLY`
        // aren't done; another value, LNK1117.)
        O::Winmd | O::WinmdDelaySign if value.is_some_and(|v| v.eq_ignore_ascii_case("no")) => {}
        O::Winmd if value.is_some_and(|v| !v.eq_ignore_ascii_case("only")) => bad(d),
        // (Options otherwise ignored whose values link.exe checks; and
        // `/PDBPAGESIZE`.)
        O::TlbId | O::CgThreads | O::PdbPageSize | O::PdbThreads => {
            let v = value.unwrap_or_default();
            let (first, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            let Some(n) = parse_number(first) else {
                return bad_number(d);
            };
            #[allow(clippy::cast_possible_truncation)]
            let n32 = n as u32;
            match option {
                O::TlbId if !(1..=65535).contains(&n32) => d.push(OptionProblem::warning(
                    Code::BAD_TLB_ID,
                    format!("/TLBID can't be {n32}; using the default"),
                )),
                O::CgThreads if !(1..=64).contains(&n32) => d.push(OptionProblem::warning(
                    Code::BAD_THREAD_COUNT,
                    format!("/CGTHREADS takes 1 to 64 threads, not {n32}; using 4"),
                )),
                O::CgThreads => c.back_end_switches.push(format!("-cgthreads{n32}")),
                O::PdbPageSize if ![4096, 8192, 16384, 32768].contains(&n32) => {
                    return d.push(OptionProblem::error(
                        Code::BAD_PDB_PAGE_SIZE,
                        format!(
                            "/PDBPAGESIZE can't be 0x{n32:08X}: choose 4096, 8192, 16384 or 32768"
                        ),
                    ));
                }
                O::PdbPageSize if more => extra(d),
                O::PdbPageSize => {
                    c.pdb_page_size = n32;
                    return;
                }
                _ => {}
            }
            d.push(OptionProblem::Ignored(arg.to_string()));
        }
        O::D2 => (c.back_end_switches).extend(
            value
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned),
        ),
        // (Nothing to a native user-mode image: managed code, link.exe's
        // own machinery, its tools' switches.)
        O::AssemblyDebug
        | O::AssemblyLinkResource
        | O::AssemblyModule
        | O::AssemblyResource
        | O::ClrLoaderOptimization
        | O::ClrSupportLastError
        | O::ClrThreadAttribute
        | O::ClrUnmanagedCodeCheck
        | O::DelaySign
        | O::EditAndContinue
        | O::Experimental
        | O::IdlOut
        | O::IgnoreIdl
        | O::IltcgWarningOff
        | O::KeyContainer
        | O::KeyFile
        | O::LowMemory
        | O::Midl
        | O::NoAssembly
        | O::TlbOut => d.push(OptionProblem::Ignored(arg.to_string())),
        // (Their number checked: LNK1147.)
        O::Arm64XFunctionPadMinX64
        | O::EncPadSize
        | O::ExpectedOutputSize
        | O::ImpThunkAlign
        | O::LayoutPageSize
        | O::MaxIlkSize
        | O::MinPdbPathLen
            if value.is_some_and(|v| {
                parse_number(v.split(',').next().unwrap_or_default()).is_none()
            }) =>
        {
            bad_number(d);
        }
        O::Arm64XFunctionPadMinX64
        | O::EncPadSize
        | O::ExpectedOutputSize
        | O::ImpThunkAlign
        | O::LayoutPageSize
        | O::MaxIlkSize
        | O::MinPdbPathLen
        | O::AllowImageSizeOver2Gb
        | O::AllPdata
        | O::AltSourceFiles
        | O::Arm64HazardExist
        | O::Arm64HazardFree
        | O::Arm64XAggressiveRwDataFold
        | O::Arm64XCrossDebug
        | O::Arm64XCrossResolve
        | O::Arm64XEmulatorBuild
        | O::Arm64XFastForward
        | O::Arm64XFoldRwData
        | O::Arm64XHack
        | O::Arm64XNewChameleonLibFmt
        | O::Arm64XNoMergeImports
        | O::Arm64XNoReorderObjs
        | O::Arm64XSameAddress
        | O::Arm64XUseLegacyFfs
        | O::AssemblyModuleMap
        | O::BaseRelocClustering
        | O::ClrHeader
        | O::ClrRvaEntry
        | O::ClrSignHash
        | O::ClrSupportLastErrorDll
        | O::CoffSectToPdbStrm
        | O::CrashOnDiag
        | O::CvtRes
        | O::CxxModuleStrongOwnership
        | O::Db
        | O::DecisionDir
        | O::DefArm64Native
        | O::DidatOwnSection
        | O::DiscardTrack
        | O::DllRename
        | O::DynamicDeopt
        | O::DynamicDeoptAllowIcf
        | O::DynamicDeoptDeoptLink
        | O::DynamicValueFixupSym
        | O::EmitAsX64Image
        | O::Enclave
        | O::Etm
        | O::ExportArm64Native
        | O::Fe
        | O::ForceWinmdVersion12
        | O::FullBuild
        | O::FuncOverride
        | O::FuncOverrideDisableFunc
        | O::FuncOverrideEmitCand
        | O::FuncOverrideOnCallSites
        | O::GenPdbFromScratch
        | O::HybridDefUpgrade
        | O::HybridExportThunks
        | O::HybridUseGuestMachine
        | O::IcfSection
        | O::IncludeCoffSection
        | O::Last
        | O::MidlExe
        | O::Mt
        | O::NoComEntry
        | O::NoFunctionPadSection
        | O::NoILinkCoffGrpPad
        | O::NoOptGids
        | O::NoOptIdata
        | O::NoOptRefBeforeLtcg
        | O::NoOptTls
        | O::NoXdataMerge
        | O::ObjMap
        | O::Odr
        | O::OdrIgnoreSameSize
        | O::OptIcfByteComp
        | O::PchMap
        | O::PdbRpc
        | O::PreprocessAllModules
        | O::ReportNonComdatGuardFunc
        | O::RetryOnFileOpenFailure
        | O::Winmd
        | O::WinmdDelaySign
        | O::WinmdFile
        | O::WinmdKeyContainer
        | O::WinmdKeyFile
        | O::WowA64 => d.push(OptionProblem::NotYet(arg.to_string())),
    }
}
