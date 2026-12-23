//! A PE image's.

use super::{Check, State, c, on_off};

pub(super) fn pe_checks(pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<Check> {
    use turbonop_coff::file_characteristics as fc;
    use turbonop_pe_image::dll_characteristics as dc;
    use turbonop_pe_image::load_config::{field, guard_flags as gf};
    let mut out = Vec::new();
    let h = pe.optional_header();
    let dll = h.dll_characteristics();
    let file = pe.file_header().characteristics.get();
    let is64 = h.is_64();
    let machine = pe.machine();
    let x86 = machine == turbonop_coff::Machine::I386;
    let relocs = pe
        .data_directory(turbonop_pe_image::directory::BASERELOC)
        .is_some_and(|d| d.size.get() != 0);
    let dynamic = dll & dc::DYNAMIC_BASE != 0;
    out.push(match (dynamic, file & fc::RELOCS_STRIPPED != 0) {
        (true, false) if relocs => c("ASLR", State::On, "/DYNAMICBASE, with base relocations"),
        (true, false) => c("ASLR", State::On, "/DYNAMICBASE, with nothing to relocate"),
        (true, true) => c(
            "ASLR",
            State::Partial,
            "/DYNAMICBASE, but its base relocations were stripped: loaded at its preferred base",
        ),
        (false, _) => c("ASLR", State::Off, "no /DYNAMICBASE"),
    });
    out.push(if is64 {
        c(
            "High-entropy ASLR",
            on_off(dll & dc::HIGH_ENTROPY_VA != 0 && dynamic),
            if dll & dc::HIGH_ENTROPY_VA != 0 {
                "/HIGHENTROPYVA"
            } else {
                "no /HIGHENTROPYVA"
            },
        )
    } else {
        c("High-entropy ASLR", State::NotApplicable, "32-bit")
    });
    out.push(c(
        "DEP (NX)",
        on_off(dll & dc::NX_COMPAT != 0),
        if dll & dc::NX_COMPAT != 0 {
            "/NXCOMPAT"
        } else {
            "no /NXCOMPAT"
        },
    ));
    let lc = pe.load_config();
    let flags = lc
        .as_ref()
        .map_or(0, turbonop_pe_image::load_config::LoadConfig::guard_flags);
    let cfg = dll & dc::GUARD_CF != 0 && flags & gf::CF_INSTRUMENTED != 0;
    out.push(c(
        "Control Flow Guard",
        on_off(cfg),
        match (dll & dc::GUARD_CF != 0, flags & gf::CF_INSTRUMENTED != 0) {
            (true, true) => format!(
                "/guard:cf, {} functions in its table",
                lc.as_ref().map_or(0, |l| l.guard_cf_functions().len())
            ),
            (true, false) => "the header asks for CFG, but no code is instrumented".into(),
            (false, true) => "instrumented code, but the header doesn't ask for CFG".into(),
            (false, false) => "no /guard:cf".into(),
        },
    ));
    out.push(c(
        "XFG",
        if flags & gf::XFG_ENABLED != 0 {
            State::On
        } else {
            State::Off
        },
        if flags & gf::XFG_ENABLED != 0 {
            "/guard:xfg"
        } else {
            "no /guard:xfg"
        },
    ));
    // CET: the extended DLL characteristics in the debug directory.
    let ex = pe
        .debug_entries()
        .find_map(|e| e.ex_dll_characteristics())
        .unwrap_or(0);
    out.push(if x86 || is64 {
        c(
            "CET shadow stack",
            on_off(ex & 1 != 0),
            if ex & 1 != 0 {
                "/CETCOMPAT"
            } else {
                "no /CETCOMPAT"
            },
        )
    } else {
        c("CET shadow stack", State::NotApplicable, "not x86")
    });
    let ehcont = flags & gf::EH_CONTINUATION_TABLE_PRESENT != 0;
    out.push(c(
        "EH continuation",
        on_off(ehcont),
        if ehcont {
            "/guard:ehcont"
        } else {
            "no /guard:ehcont"
        },
    ));
    // SafeSEH: x86 only; NO_SEH (no handlers at all) is safe too.
    out.push(if x86 {
        let n = lc
            .as_ref()
            .and_then(|l| l.get(field::SE_HANDLER_COUNT))
            .unwrap_or(0);
        if dll & dc::NO_SEH != 0 {
            c("SafeSEH", State::On, "/NOSEH: no exception handlers")
        } else {
            c(
                "SafeSEH",
                on_off(n > 0),
                if n > 0 {
                    format!("{n} registered handlers")
                } else {
                    "no handler table".into()
                },
            )
        }
    } else {
        c(
            "SafeSEH",
            State::NotApplicable,
            "table-based exception handling",
        )
    });
    let cookie = lc
        .as_ref()
        .and_then(|l| l.get(field::SECURITY_COOKIE))
        .unwrap_or(0);
    out.push(c(
        "Stack cookies (/GS)",
        on_off(cookie != 0),
        if cookie != 0 {
            "a security cookie in its load configuration"
        } else {
            "no security cookie"
        },
    ));
    if flags & gf::RETPOLINE_PRESENT != 0 {
        out.push(c(
            "Retpoline",
            State::Info,
            "dynamic value relocations for retpoline",
        ));
    }
    out.push(c(
        "Force integrity",
        if dll & dc::FORCE_INTEGRITY != 0 {
            State::On
        } else {
            State::Info
        },
        if dll & dc::FORCE_INTEGRITY != 0 {
            "/INTEGRITYCHECK: loads only signed"
        } else {
            "not required to be signed"
        },
    ));
    if dll & dc::APPCONTAINER != 0 {
        out.push(c("AppContainer", State::Info, "/APPCONTAINER"));
    }
    let signed = !pe.certificates().is_empty();
    out.push(c(
        "Authenticode",
        if signed { State::On } else { State::Off },
        if signed {
            "a signature (not validated)"
        } else {
            "unsigned"
        },
    ));
    // Writable and executable sections.
    let wx: Vec<String> = pe
        .sections()
        .iter()
        .filter(|s| {
            let ch = s.characteristics.get();
            use turbonop_coff::section_characteristics::{MEM_EXECUTE, MEM_WRITE};
            ch & MEM_EXECUTE != 0 && ch & MEM_WRITE != 0
        })
        .map(|s| {
            String::from_utf8_lossy(s.name.split(|&b| b == 0).next().unwrap_or(&[])).into_owned()
        })
        .collect();
    out.push(if wx.is_empty() {
        c(
            "No W+X sections",
            State::On,
            "no section is both writable and executable",
        )
    } else {
        c(
            "No W+X sections",
            State::Off,
            format!("writable and executable: {}", wx.join(", ")),
        )
    });
    out
}
