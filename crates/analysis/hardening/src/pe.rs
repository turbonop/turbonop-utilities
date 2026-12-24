//! A PE image's.

use turbonop_image::{AnyImage, ImageView as _, SymbolSource};

use super::evidence::{self, Names};
use super::{Check, State, c, on_off};

pub(super) fn pe_checks(image: &AnyImage<'_>, pe: &turbonop_pe_image::ImageFile<'_>) -> Vec<Check> {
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
    // (An x64 image's for ARM64 processes too, ARM64X, is ARM64's here.)
    out.push(if x86 || machine == turbonop_coff::Machine::AMD64 {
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
    out.push(if x86 {
        c(
            "EH continuation",
            State::NotApplicable,
            "32-bit: SafeSEH's to check",
        )
    } else {
        c(
            "EH continuation",
            on_off(ehcont),
            if ehcont {
                "/guard:ehcont"
            } else {
                "no /guard:ehcont"
            },
        )
    });
    if machine == turbonop_coff::Machine::ARM64 {
        let n = evidence::signed_returns(&evidence::code(image));
        out.push(c(
            "PAC",
            on_off(n > 0),
            if n > 0 {
                format!("return addresses are signed in {n} places")
            } else {
                "no code signs its return address".into()
            },
        ));
    }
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
    let symbols = image.symbols();
    let mut names = Names {
        imported: Names::of_imports(image),
        ..Names::default()
    };
    // (Of its symbol table, as MinGW's linkers write one: a PE image's
    // exports alone aren't all of its names.)
    let table = |s: &&turbonop_image::ImageSymbol<'_>| s.source == SymbolSource::SymbolTable;
    names.defined = symbols.iter().filter(table).map(|s| s.name).collect();
    names.every = !names.defined.is_empty();
    let counts = pe.debug_entries().find_map(|e| {
        let n = e.vc_feature()?;
        Some((n.get(1)?.get(), n.get(2)?.get()))
    });
    out.push(cookies(&Cookies {
        registered: cookie != 0,
        counts,
        by_microsoft: pe.rich().is_some(),
        managed: pe
            .data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
            .is_some_and(|d| d.size.get() != 0),
        rust: evidence::is_rust(image),
        names: &names,
    }));
    let load = lc
        .as_ref()
        .and_then(|l| l.get(field::DEPENDENT_LOAD_FLAGS))
        .unwrap_or(0);
    out.push(if load == 0 {
        c(
            "Dependent load flags",
            State::Info,
            "none: its libraries are looked for in its own directory first",
        )
    } else {
        // LOAD_LIBRARY_SEARCH_SYSTEM32.
        const SYSTEM32: u64 = 0x800;
        c(
            "Dependent load flags",
            if load == SYSTEM32 {
                State::On
            } else {
                State::Info
            },
            format!(
                "/DEPENDENTLOADFLAG:{load:#x}{}",
                if load == SYSTEM32 {
                    ": its libraries are looked for only in System32"
                } else {
                    ""
                }
            ),
        )
    });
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
    use turbonop_coff::section_characteristics::{MEM_EXECUTE, MEM_SHARED, MEM_WRITE};
    let sections_of = |all: u32| -> Vec<String> {
        pe.sections()
            .iter()
            .filter(|s| s.characteristics.get() & all == all)
            .map(|s| {
                let name = s.name.split(|&b| b == 0).next().unwrap_or(&[]);
                String::from_utf8_lossy(name).into_owned()
            })
            .collect()
    };
    let wx = sections_of(MEM_EXECUTE | MEM_WRITE);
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
    let shared = sections_of(MEM_SHARED | MEM_WRITE);
    if !shared.is_empty() {
        out.push(c(
            "No shared writable sections",
            State::Off,
            format!(
                "every process that loads it writes the same {}",
                shared.join(", ")
            ),
        ));
    }
    out
}

/// What shows whether a PE image's functions check their stacks.
struct Cookies<'a> {
    /// Its load configuration has a security cookie.
    registered: bool,
    /// How many C and C++ objects were linked in it, and how many of them
    /// were built with /GS, as link.exe records.
    counts: Option<(u32, u32)>,
    /// Microsoft's linker made it.
    by_microsoft: bool,
    /// It has managed code.
    managed: bool,
    /// It has Rust code.
    rust: bool,
    names: &'a Names<'a>,
}

fn cookies(of: &Cookies<'_>) -> Check {
    let name = "Stack cookies (/GS)";
    // (GCC's and Clang's for MinGW: a function of libssp's.)
    let fails = ["__stack_chk_fail", "___stack_chk_fail"];
    if let Some(n) = fails.iter().find(|n| of.names.has(n)) {
        return c(name, State::On, format!("its code uses {n}"));
    }
    let counted = of
        .counts
        .filter(|(all, _)| *all > 0)
        .map(|(all, with)| format!("{with} of its {all} C and C++ objects were built with /GS"));
    if of.registered {
        let Some((all, with)) = of.counts.filter(|(all, _)| *all > 0) else {
            return if of.rust {
                c(
                    name,
                    State::Partial,
                    "a security cookie in its load configuration, for the C and C++ code in it \
                     (its run-time library's): Rust's has none",
                )
            } else {
                c(
                    name,
                    State::On,
                    "a security cookie in its load configuration, which its run-time library's \
                     code uses at least (--audit: what each object was built with)",
                )
            };
        };
        let state = if of.rust || with < all {
            State::Partial
        } else {
            State::On
        };
        let rust = if of.rust { "; Rust code has none" } else { "" };
        let detail = counted.unwrap_or_default();
        return c(name, state, format!("a security cookie; {detail}{rust}"));
    }
    if let (Some((_, 1..)), Some(counted)) = (of.counts, &counted) {
        return c(
            name,
            State::Partial,
            format!(
                "{counted}, but its load configuration has no security cookie: Windows doesn't \
                 give it a random one"
            ),
        );
    }
    if of.managed {
        return c(
            name,
            State::NotApplicable,
            "managed code, with no security cookie for any native code",
        );
    }
    if of.names.every || of.by_microsoft {
        return c(name, State::Off, "no security cookie");
    }
    c(
        name,
        State::Unknown,
        "no security cookie; but if MinGW's compilers made it, their checks have no trace in it \
         without its symbols",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_as_far_as_they_are_shown() {
        let none = Names::default();
        let state = |change: &dyn Fn(&mut Cookies<'_>)| {
            let mut of = Cookies {
                registered: false,
                counts: None,
                by_microsoft: false,
                managed: false,
                rust: false,
                names: &none,
            };
            change(&mut of);
            cookies(&of).state
        };
        // None registered: none, if Microsoft's linker made it.
        assert_eq!(state(&|c| c.by_microsoft = true), State::Off);
        assert_eq!(state(&|_| {}), State::Unknown);
        assert_eq!(state(&|c| c.managed = true), State::NotApplicable);
        assert_eq!(state(&|c| c.registered = true), State::On);
        // A Rust program's is its C run-time library's.
        assert_eq!(
            state(&|c| (c.registered, c.rust) = (true, true)),
            State::Partial
        );
        // As the linker counted its objects.
        let counted = |counts| state(&|c| (c.registered, c.counts) = (true, Some(counts)));
        assert_eq!(counted((40, 40)), State::On);
        assert_eq!(counted((40, 12)), State::Partial);
        assert_eq!(counted((0, 0)), State::On);
        // Counted, but with no cookie registered.
        let counted = |counts| state(&|c| (c.by_microsoft, c.counts) = (true, Some(counts)));
        assert_eq!(counted((40, 40)), State::Partial);
        assert_eq!(counted((40, 0)), State::Off);
    }

    #[test]
    fn mingw_s_checks_by_name() {
        let state = |names: Names<'_>| {
            cookies(&Cookies {
                registered: false,
                counts: None,
                by_microsoft: false,
                managed: false,
                rust: false,
                names: &names,
            })
            .state
        };
        let name = |n: &'static str| [n.as_bytes()].into();
        let imported = Names {
            imported: name("__stack_chk_fail"),
            ..Names::default()
        };
        assert_eq!(state(imported), State::On);
        let with = |defined: &'static str| Names {
            defined: name(defined),
            every: true,
            ..Names::default()
        };
        assert_eq!(state(with("__stack_chk_fail")), State::On);
        assert_eq!(state(with("main")), State::Off);
    }
}
