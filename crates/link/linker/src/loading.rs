//! The options that say how the image is loaded, checked against each other
//! once the link is resolved, as link.exe 14.52 checks them: which one another
//! rules out (LNK1295), which has no effect beside another (LNK4075), which
//! the machine can't have (LNK1246).

use crate::diagnostic::{Code, Diagnostic};
use std::path::Path;

use crate::config::{Config, Machine, Subsystem};

/// What link.exe says of `c`'s options for the image at `out`, the last of it
/// fatal if two can't be combined. ([`Config`] answers for an option that has
/// no effect as if it weren't given.)
pub(crate) fn check(c: &Config, out: &Path) -> Vec<Diagnostic> {
    if let Some(e) = refused_by_machine(c) {
        return vec![e];
    }
    if let Some(kind) = &c.managed_image {
        return vec![Diagnostic::error(
            Code::NOT_MANAGED,
            format!(
                "/CLRIMAGETYPE:{kind} is for managed code alone, and the objects here are native"
            ),
        )];
    }
    if c.driver.is_some_and(|d| d.wdm) && c.subsystem.is_some_and(|s| s != Subsystem::Native) {
        return vec![Diagnostic::error(
            Code::NEEDS_OTHER_OPTION,
            "/DRIVER:WDM makes a native image: give /SUBSYSTEM:NATIVE",
        )];
    }
    if let Some((option, other)) = refused_together(c) {
        return vec![
            Diagnostic::error(
                Code::OPTIONS_CONFLICT,
                format!("'{option}' can't be combined with '{other}'; remove '{option}'"),
            )
            .about_as_given(&out.display().to_string()),
        ];
    }
    let mut said = Vec::new();
    let mut no_effect = |option: &str, other: &str| {
        said.push(Diagnostic::warning(
            Code::OPTION_WITHOUT_EFFECT,
            format!("'{option}' has no effect together with '{other}'"),
        ));
    };
    if c.ts_aware == Some(true)
        && let Some(other) = rules_out_ts_aware(c)
    {
        no_effect("/TSAWARE", &other);
    }
    if c.large_address_aware == Some(false)
        && let Some(other) = rules_out_small_addresses(c)
    {
        no_effect("/LARGEADDRESSAWARE:NO", other);
    }
    said
}

/// LNK1294, if the image exports anything but firmware or the boot loader
/// loads it.
pub(crate) fn refused_exports(c: &Config) -> Option<Diagnostic> {
    let subsystem = c.subsystem.filter(|s| s.is_before_windows())?;
    (!c.exports.is_empty()).then(|| {
        Diagnostic::error(
            Code::SUBSYSTEM_CANNOT_EXPORT,
            format!(
                "an image of /SUBSYSTEM:{} can't export anything",
                subsystem.name()
            ),
        )
    })
}

/// An option the machine rules out, of those link.exe refuses only now.
fn refused_by_machine(c: &Config) -> Option<Diagnostic> {
    let machine = c.target_machine();
    let refused = if machine.is_x86() && c.high_entropy_va.is_some() {
        "/HIGHENTROPYVA"
    } else if machine.is_x86() && c.guard_ehcont {
        "/GUARD:EHCONT"
    } else if machine.is_x86() && c.guard_memcpy {
        "/GUARD:MEMCPY"
    } else if machine.is_arm64() && c.cet_compat {
        "/CETCOMPAT"
    } else {
        return None;
    };
    Some(crate::loading::not_for_machine(refused, machine))
}

/// The first option given that another rules out, and that other, in the
/// order link.exe looks for them.
fn refused_together(c: &Config) -> Option<(&'static str, String)> {
    let first = |options: &[(bool, &'static str)], other: String| {
        let &(_, option) = options.iter().find(|(given, _)| *given)?;
        Some((option, other))
    };
    let (dynamic, nx, entropy) = (c.dynamic_base, c.nx_compat, c.high_entropy_va);
    let subsystem = c.subsystem.map(|s| (s, format!("/SUBSYSTEM:{}", s.name())));
    let mut found = None;
    if c.driver.is_some() && !c.subsystem.is_some_and(Subsystem::is_before_windows) {
        let options = [
            (dynamic == Some(false), "/DYNAMICBASE:NO"),
            (nx == Some(false), "/NXCOMPAT:NO"),
            (entropy == Some(false), "/HIGHENTROPYVA:NO"),
        ];
        found = first(&options, "/DRIVER".to_owned());
    }
    if let Some((s, name)) = subsystem.filter(|_| found.is_none()) {
        let early = s.is_before_windows();
        let options = [
            (early && dynamic == Some(true), "/DYNAMICBASE"),
            (early && nx == Some(true), "/NXCOMPAT"),
            (
                (early || s == Subsystem::Native) && c.app_container,
                "/APPCONTAINER",
            ),
            (early && entropy == Some(true), "/HIGHENTROPYVA"),
        ];
        found = first(&options, name);
    }
    if c.app_container && found.is_none() {
        let options = [
            (dynamic == Some(false), "/DYNAMICBASE:NO"),
            (nx == Some(false), "/NXCOMPAT:NO"),
            (c.fixed == Some(true), "/FIXED"),
        ];
        found = first(&options, "/APPCONTAINER".to_owned());
    }
    if found.is_none() && c.small_addresses() && entropy == Some(true) {
        found = Some(("/LARGEADDRESSAWARE:NO", "/HIGHENTROPYVA".to_owned()));
    }
    found
}

/// What leaves `/TSAWARE` no effect, if anything does.
pub(crate) fn rules_out_ts_aware(c: &Config) -> Option<String> {
    if c.dll {
        Some("/DLL".to_owned())
    } else if c.driver.is_some() {
        Some("/DRIVER".to_owned())
    } else {
        c.subsystem
            .filter(|s| !matches!(s, Subsystem::Console | Subsystem::Windows))
            .map(|s| format!("/SUBSYSTEM:{}", s.name()))
    }
}

/// What leaves `/LARGEADDRESSAWARE:NO` no effect, if anything does: a 64-bit
/// DLL or driver, one with guard tables, and any ARM64 image use all of the
/// address space.
pub(crate) fn rules_out_small_addresses(c: &Config) -> Option<&'static str> {
    let machine = c.target_machine();
    if machine.is_x86() {
        None
    } else if c.dll {
        Some("/DLL")
    } else if c.driver.is_some() {
        Some("/DRIVER")
    } else if c.guarded() {
        Some("/GUARD")
    } else {
        machine.is_arm64().then_some("/ARM64")
    }
}

/// The first option the machine rules out (LNK1246), of those link.exe
/// refuses as soon as it knows the machine: before an input after that
/// one that can't be opened, and without resolving anything.
pub(crate) fn refused_option(c: &Config) -> Option<Diagnostic> {
    let machine = c.target_machine();
    if c.safe_seh == Some(true) && !machine.is_x86() {
        return Some(not_for_machine("/SAFESEH", machine));
    }
    if !machine.is_arm64() {
        return None;
    }
    // (Windows on ARM64 loads every image anywhere.)
    if c.fixed == Some(true) {
        Some(not_for_machine("/FIXED", machine))
    } else if c.dynamic_base == Some(false) {
        Some(not_for_machine("/DYNAMICBASE:NO", machine))
    } else {
        None
    }
}

pub(crate) fn not_for_machine(option: &str, machine: Machine) -> Diagnostic {
    let machine = crate::config::machine_name(machine.coff());
    Diagnostic::error(
        Code::OPTION_NOT_FOR_MACHINE,
        format!("'{option}' can't be used with {machine}; remove '{option}'"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Machine;

    /// What is said of options `line` for `machine` (LNK numbers), and the
    /// configuration then.
    fn checked(machine: Machine, line: &str) -> (Config, Vec<(u32, String)>) {
        let words = line.split_whitespace().map(str::to_owned);
        let args = crate::args::command_line(words, None, None, &|p| std::fs::read(p)).unwrap();
        let mut c = crate::config::parse(&args, &mut Vec::new());
        c.machine = Some(machine);
        let said = check(&c, Path::new("a.exe"));
        let said = said.into_iter().map(|e| (e.number(), e.message)).collect();
        (c, said)
    }

    /// The option refused or without effect, and the other.
    fn pair((code, message): &(u32, String)) -> (u32, &str, &str) {
        let mut options = message.split('\'').filter(|part| part.starts_with('/'));
        (*code, options.next().unwrap(), options.next().unwrap())
    }

    /// Each as link.exe 14.52 answers it.
    #[test]
    fn options_that_cannot_be_combined_are_refused() {
        let refused = [
            (
                "/DRIVER /DYNAMICBASE:NO /NXCOMPAT:NO",
                "/DYNAMICBASE:NO",
                "/DRIVER",
            ),
            (
                "/DRIVER /HIGHENTROPYVA:NO /NXCOMPAT:NO",
                "/NXCOMPAT:NO",
                "/DRIVER",
            ),
            (
                "/DRIVER /HIGHENTROPYVA:NO /APPCONTAINER",
                "/HIGHENTROPYVA:NO",
                "/DRIVER",
            ),
            (
                "/SUBSYSTEM:NATIVE /APPCONTAINER",
                "/APPCONTAINER",
                "/SUBSYSTEM:NATIVE",
            ),
            (
                "/APPCONTAINER /FIXED /NXCOMPAT:NO",
                "/NXCOMPAT:NO",
                "/APPCONTAINER",
            ),
            ("/APPCONTAINER /FIXED", "/FIXED", "/APPCONTAINER"),
            (
                "/SUBSYSTEM:EFI_ROM /NXCOMPAT /DYNAMICBASE",
                "/DYNAMICBASE",
                "/SUBSYSTEM:EFI_ROM",
            ),
            (
                "/SUBSYSTEM:BOOT_APPLICATION /HIGHENTROPYVA /APPCONTAINER",
                "/APPCONTAINER",
                "/SUBSYSTEM:BOOT_APPLICATION",
            ),
            (
                "/LARGEADDRESSAWARE:NO /HIGHENTROPYVA",
                "/LARGEADDRESSAWARE:NO",
                "/HIGHENTROPYVA",
            ),
        ];
        for (line, option, other) in refused {
            let (_, said) = checked(Machine::X64, line);
            let said: Vec<_> = said.iter().map(pair).collect();
            assert_eq!(said, [(1295, option, other)], "{line}");
        }
        for line in [
            "/SUBSYSTEM:NATIVE /NXCOMPAT:NO /DYNAMICBASE:NO",
            "/DRIVER /FIXED",
            "/DRIVER /SUBSYSTEM:EFI_APPLICATION /NXCOMPAT:NO",
            "/SUBSYSTEM:EFI_APPLICATION /DYNAMICBASE:NO /HIGHENTROPYVA:NO",
            "/DRIVER:WDM /SUBSYSTEM:NATIVE",
        ] {
            assert_eq!(checked(Machine::X64, line).1, [], "{line}");
        }
        let wdm = checked(Machine::X64, "/DRIVER:WDM /SUBSYSTEM:CONSOLE").1;
        assert_eq!(wdm.len(), 1);
        assert_eq!(wdm[0].0, 1220);
    }

    #[test]
    fn options_without_effect_are_taken_back() {
        const SMALL: &str = "/LARGEADDRESSAWARE:NO";
        let cases = [
            (Machine::X64, "/DLL", "/TSAWARE", "/DLL"),
            (Machine::X64, "/DRIVER", "/TSAWARE", "/DRIVER"),
            (Machine::X86, "/DRIVER", "/TSAWARE", "/DRIVER"),
            (
                Machine::X64,
                "/SUBSYSTEM:NATIVE",
                "/TSAWARE",
                "/SUBSYSTEM:NATIVE",
            ),
            (Machine::X64, "/SUBSYSTEM:EFI_ROM", "/TSAWARE", "/DLL"),
            (Machine::X64, "/DLL /HIGHENTROPYVA", SMALL, "/DLL"),
            (Machine::X64, "/DRIVER /GUARD:CF", SMALL, "/DRIVER"),
            (Machine::X64, "/GUARD:EHCONT", SMALL, "/GUARD"),
            (Machine::Arm64, "/HIGHENTROPYVA", SMALL, "/ARM64"),
        ];
        for (machine, line, option, other) in cases {
            let (c, said) = checked(machine, &format!("{line} {option}"));
            let said: Vec<_> = said.iter().map(pair).collect();
            assert_eq!(said, [(4075, option, other)], "{line} {option}");
            // (As if it weren't given.)
            let without = checked(machine, line).0;
            let settings = |c: &Config| {
                (
                    c.ts_aware(),
                    c.large_addresses(),
                    c.high_entropy_va(),
                    c.image_base(),
                )
            };
            assert_eq!(settings(&c), settings(&without), "{line}");
        }
        // (An x86 image is small unless it says otherwise.)
        assert_eq!(checked(Machine::X86, "/DLL /LARGEADDRESSAWARE:NO").1, []);
    }

    #[test]
    fn only_windows_images_export() {
        let refused = |line| refused_exports(&checked(Machine::X64, line).0).map(|e| e.number());
        assert_eq!(refused("/SUBSYSTEM:EFI_ROM /EXPORT:f"), Some(1294));
        assert_eq!(refused("/SUBSYSTEM:BOOT_APPLICATION /EXPORT:f"), Some(1294));
        assert_eq!(refused("/SUBSYSTEM:EFI_ROM"), None);
        assert_eq!(refused("/SUBSYSTEM:NATIVE /EXPORT:f"), None);
    }

    #[test]
    fn a_machine_rules_options_out() {
        let code = |machine, line| checked(machine, line).1.first().map(|s| s.0);
        assert_eq!(code(Machine::X86, "/HIGHENTROPYVA:NO"), Some(1246));
        assert_eq!(code(Machine::X86, "/GUARD:EHCONT"), Some(1246));
        assert_eq!(code(Machine::X86, "/GUARD:CF,MEMCPY"), Some(1246));
        assert_eq!(code(Machine::Arm64, "/CETCOMPAT"), Some(1246));
        // (And managed code alone is for no machine's native objects.)
        assert_eq!(code(Machine::X64, "/CLRIMAGETYPE:PURE"), Some(1309));
        assert_eq!(code(Machine::X64, "/CLRIMAGETYPE:IJW"), None);
        assert_eq!(code(Machine::Arm64, "/CETCOMPAT:NO"), None);
        assert_eq!(code(Machine::X86, "/CETCOMPAT"), None);
    }

    /// Firmware and the boot loader get an image with a checksum and none of
    /// Windows' characteristics; firmware's is a DLL. The checksum and the DLL
    /// stay if another `/SUBSYSTEM` follows.
    #[test]
    fn images_not_loaded_by_windows() {
        let shown = |line: &str| {
            let c = checked(Machine::X64, line).0;
            let windows = [c.dynamic_base(), c.nx_compat(), c.high_entropy_va()];
            (c.dll, c.needs_checksum(), windows, c.ts_aware(), c.fixed())
        };
        let (none, all) = ([false; 3], [true; 3]);
        assert_eq!(
            shown("/SUBSYSTEM:EFI_APPLICATION"),
            (true, true, none, false, false)
        );
        assert_eq!(
            shown("/SUBSYSTEM:BOOT_APPLICATION"),
            (false, true, none, false, false)
        );
        assert_eq!(
            shown("/SUBSYSTEM:EFI_ROM /SUBSYSTEM:CONSOLE"),
            (true, true, all, false, false)
        );
        assert_eq!(
            shown("/SUBSYSTEM:NATIVE /SUBSYSTEM:CONSOLE"),
            (false, true, all, true, false)
        );
        assert_eq!(
            shown("/SUBSYSTEM:CONSOLE"),
            (false, false, all, true, false)
        );
    }
}
