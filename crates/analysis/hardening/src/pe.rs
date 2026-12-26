//! A PE image's.

use turbonop_coff::{file_characteristics as fc, section_characteristics as sc};
use turbonop_image::{AnyImage, ImageView as _, SymbolSource};
use turbonop_pe_image::dll_characteristics as dc;
use turbonop_pe_image::load_config::{LoadConfig, field, guard_flags as gf};

use super::evidence::{self, Names};
use super::{Check, State, c, on_off};

/// A PE image, and what its checks read of it.
struct Pe<'f, 'a> {
    image: &'f AnyImage<'a>,
    pe: &'f turbonop_pe_image::ImageFile<'a>,
    /// Its DLL characteristics.
    dll: u16,
    load_config: Option<LoadConfig<'a>>,
    /// Its load configuration's guard flags.
    guard: u32,
}

/// A PE image's checks.
pub(super) fn pe_checks<'a>(
    image: &AnyImage<'a>,
    pe: &turbonop_pe_image::ImageFile<'a>,
) -> Vec<Check> {
    let load_config = pe.load_config();
    let of = Pe {
        image,
        pe,
        dll: pe.optional_header().dll_characteristics(),
        guard: load_config.as_ref().map_or(0, LoadConfig::guard_flags),
        load_config,
    };
    let mut out = vec![
        of.aslr(),
        of.high_entropy_aslr(),
        of.dep(),
        of.control_flow_guard(),
        of.xfg(),
        of.shadow_stack(),
        of.eh_continuation(),
    ];
    out.extend(of.pac());
    out.push(of.safe_seh());
    out.push(of.stack_cookies());
    out.push(of.dependent_load_flags());
    if of.guard & gf::RETPOLINE_PRESENT != 0 {
        out.push(c(
            "Retpoline",
            State::Info,
            "dynamic value relocations for retpoline",
        ));
    }
    out.push(of.force_integrity());
    if of.dll & dc::APPCONTAINER != 0 {
        out.push(c("AppContainer", State::Info, "/APPCONTAINER"));
    }
    out.push(of.authenticode());
    out.push(of.no_writable_code());
    out.extend(of.shared_writable_sections());
    out
}

impl Pe<'_, '_> {
    /// Whether it is 32-bit x86, whose exceptions aren't found by tables.
    fn x86(&self) -> bool {
        self.pe.machine() == turbonop_coff::Machine::I386
    }

    /// Whether it asks to be loaded anywhere.
    fn dynamic_base(&self) -> bool {
        self.dll & dc::DYNAMIC_BASE != 0
    }

    /// The names of its sections with all of these characteristics.
    fn sections_of(&self, all: u32) -> Vec<String> {
        self.pe
            .sections()
            .iter()
            .filter(|s| s.characteristics.get() & all == all)
            .map(|s| {
                let name = s.name.split(|&b| b == 0).next().unwrap_or(&[]);
                String::from_utf8_lossy(name).into_owned()
            })
            .collect()
    }

    /// Whether it is loaded anywhere.
    fn aslr(&self) -> Check {
        let stripped = self.pe.file_header().characteristics.get() & fc::RELOCS_STRIPPED != 0;
        let relocs = self
            .pe
            .data_directory(turbonop_pe_image::directory::BASERELOC)
            .is_some_and(|d| d.size.get() != 0);
        match (self.dynamic_base(), stripped) {
            (true, false) if relocs => c("ASLR", State::On, "/DYNAMICBASE, with base relocations"),
            (true, false) => c("ASLR", State::On, "/DYNAMICBASE, with nothing to relocate"),
            (true, true) => c(
                "ASLR",
                State::Partial,
                "/DYNAMICBASE, but its base relocations were stripped: loaded at its preferred base",
            ),
            (false, _) => c("ASLR", State::Off, "no /DYNAMICBASE"),
        }
    }

    /// Whether that is anywhere in 64 bits.
    fn high_entropy_aslr(&self) -> Check {
        if self.pe.optional_header().is_64() {
            c(
                "High-entropy ASLR",
                on_off(self.dll & dc::HIGH_ENTROPY_VA != 0 && self.dynamic_base()),
                if self.dll & dc::HIGH_ENTROPY_VA != 0 {
                    "/HIGHENTROPYVA"
                } else {
                    "no /HIGHENTROPYVA"
                },
            )
        } else {
            c("High-entropy ASLR", State::NotApplicable, "32-bit")
        }
    }

    /// Whether its data can't be executed.
    fn dep(&self) -> Check {
        c(
            "DEP (NX)",
            on_off(self.dll & dc::NX_COMPAT != 0),
            if self.dll & dc::NX_COMPAT != 0 {
                "/NXCOMPAT"
            } else {
                "no /NXCOMPAT"
            },
        )
    }

    /// Whether its indirect calls go only to functions.
    fn control_flow_guard(&self) -> Check {
        let cfg = self.dll & dc::GUARD_CF != 0 && self.guard & gf::CF_INSTRUMENTED != 0;
        c(
            "Control Flow Guard",
            on_off(cfg),
            match (
                self.dll & dc::GUARD_CF != 0,
                self.guard & gf::CF_INSTRUMENTED != 0,
            ) {
                (true, true) => format!(
                    "/guard:cf, {} functions in its table",
                    self.load_config
                        .as_ref()
                        .map_or(0, |l| l.guard_cf_functions().len())
                ),
                (true, false) => "the header asks for CFG, but no code is instrumented".into(),
                (false, true) => "instrumented code, but the header doesn't ask for CFG".into(),
                (false, false) => "no /guard:cf".into(),
            },
        )
    }

    /// Whether they go only to functions of the type called.
    fn xfg(&self) -> Check {
        c(
            "XFG",
            if self.guard & gf::XFG_ENABLED != 0 {
                State::On
            } else {
                State::Off
            },
            if self.guard & gf::XFG_ENABLED != 0 {
                "/guard:xfg"
            } else {
                "no /guard:xfg"
            },
        )
    }

    /// Whether it asks for CET's shadow stack, by the extended DLL
    /// characteristics in its debug directory.
    fn shadow_stack(&self) -> Check {
        let ex = self
            .pe
            .debug_entries()
            .find_map(|e| e.ex_dll_characteristics())
            .unwrap_or(0);
        // (An x64 image's for ARM64 processes too, ARM64X, is ARM64's here.)
        if self.x86() || self.pe.machine() == turbonop_coff::Machine::AMD64 {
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
        }
    }

    /// Whether exceptions continue only where its table says.
    fn eh_continuation(&self) -> Check {
        let ehcont = self.guard & gf::EH_CONTINUATION_TABLE_PRESENT != 0;
        if self.x86() {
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
        }
    }

    /// Whether ARM64 code signs its return addresses.
    fn pac(&self) -> Option<Check> {
        if self.pe.machine() != turbonop_coff::Machine::ARM64 {
            return None;
        }
        let n = evidence::signed_returns(&evidence::code(self.image));
        Some(c(
            "PAC",
            on_off(n > 0),
            if n > 0 {
                format!("return addresses are signed in {n} places")
            } else {
                "no code signs its return address".into()
            },
        ))
    }

    /// Whether its exception handlers are registered: x86 only, and `NO_SEH`
    /// (no handlers at all) is safe too.
    fn safe_seh(&self) -> Check {
        if self.x86() {
            let n = self
                .load_config
                .as_ref()
                .and_then(|l| l.get(field::SE_HANDLER_COUNT))
                .unwrap_or(0);
            if self.dll & dc::NO_SEH != 0 {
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
        }
    }

    /// Whether its functions check their stacks.
    fn stack_cookies(&self) -> Check {
        let cookie = self
            .load_config
            .as_ref()
            .and_then(|l| l.get(field::SECURITY_COOKIE))
            .unwrap_or(0);
        let symbols = self.image.symbols();
        let mut names = Names {
            imported: Names::of_imports(self.image),
            ..Names::default()
        };
        // (Of its symbol table, as MinGW's linkers write one: a PE image's
        // exports alone aren't all of its names.)
        let table = |s: &&turbonop_image::ImageSymbol<'_>| s.source == SymbolSource::SymbolTable;
        names.defined = symbols.iter().filter(table).map(|s| s.name).collect();
        names.every = !names.defined.is_empty();
        let counts = self.pe.debug_entries().find_map(|e| {
            let n = e.vc_feature()?;
            Some((n.get(1)?.get(), n.get(2)?.get()))
        });
        cookies(&Cookies {
            registered: cookie != 0,
            counts,
            by_microsoft: self.pe.rich().is_some(),
            managed: self
                .pe
                .data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
                .is_some_and(|d| d.size.get() != 0),
            rust: evidence::is_rust(self.image),
            names: &names,
        })
    }

    /// Where its libraries are looked for.
    fn dependent_load_flags(&self) -> Check {
        let load = self
            .load_config
            .as_ref()
            .and_then(|l| l.get(field::DEPENDENT_LOAD_FLAGS))
            .unwrap_or(0);
        if load == 0 {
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
        }
    }

    /// Whether it is loaded only if it is signed.
    fn force_integrity(&self) -> Check {
        c(
            "Force integrity",
            if self.dll & dc::FORCE_INTEGRITY != 0 {
                State::On
            } else {
                State::Info
            },
            if self.dll & dc::FORCE_INTEGRITY != 0 {
                "/INTEGRITYCHECK: loads only signed"
            } else {
                "not required to be signed"
            },
        )
    }

    /// Whether it has a signature.
    fn authenticode(&self) -> Check {
        let signed = !self.pe.certificates().is_empty();
        c(
            "Authenticode",
            if signed { State::On } else { State::Off },
            if signed {
                "a signature (not validated)"
            } else {
                "unsigned"
            },
        )
    }

    /// Whether a section is both writable and executable.
    fn no_writable_code(&self) -> Check {
        let wx = self.sections_of(sc::MEM_EXECUTE | sc::MEM_WRITE);
        if wx.is_empty() {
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
        }
    }

    /// The writable sections that every process shares, if there are any.
    fn shared_writable_sections(&self) -> Option<Check> {
        let shared = self.sections_of(sc::MEM_SHARED | sc::MEM_WRITE);
        (!shared.is_empty()).then(|| {
            c(
                "No shared writable sections",
                State::Off,
                format!(
                    "every process that loads it writes the same {}",
                    shared.join(", ")
                ),
            )
        })
    }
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
