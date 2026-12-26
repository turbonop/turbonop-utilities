//! An ELF image's.

use turbonop_elf::{
    DynamicTag, FileType, Machine, SectionType, SegmentType, gnu_property, segment_flags,
};

use turbonop_image::AnyImage;

use super::evidence::{self, Fortify, Guard, Names};
use super::{Check, State, c, on_off};

/// An ELF file, and what its checks read of it.
struct Elf<'f, 'a> {
    file: &'f AnyImage<'a>,
    elf: &'f turbonop_elf::Elf<'a>,
    /// None for an object, which has no segments or dynamic section.
    image: Option<&'f turbonop_elf_image::ImageFile<'a>>,
    segments: &'f [turbonop_elf_image::Segment],
    dynamic: Vec<turbonop_elf_image::Dynamic>,
    /// Its `DT_FLAGS` and `DT_FLAGS_1`.
    flags: u64,
    flags1: u64,
}

/// An ELF file's checks: an image's (`image`), or an object's (`None`: it
/// has no segments or dynamic section).
pub(super) fn elf_checks<'a>(
    file: &AnyImage<'a>,
    elf: &turbonop_elf::Elf<'a>,
    image: Option<&turbonop_elf_image::ImageFile<'a>>,
) -> Vec<Check> {
    let mut of = Elf {
        file,
        elf,
        image,
        segments: image.map_or(&[], |i| i.segments()),
        dynamic: image
            .map(turbonop_elf_image::ImageFile::dynamic)
            .unwrap_or_default(),
        flags: 0,
        flags1: 0,
    };
    of.flags = of.value(DynamicTag::FLAGS).unwrap_or(0);
    of.flags1 = of.value(DynamicTag::FLAGS_1).unwrap_or(0);
    let mut out = Vec::new();
    if elf.is_object() {
        out.push(c("image", State::Info, "a relocatable object, not linked"));
    }
    out.push(of.pie());
    out.push(of.relro());
    out.push(of.stack());
    out.push(of.no_writable_code());
    out.extend(of.separate_code());
    let names = names(elf, image);
    out.push(of.canaries(&names));
    out.push(of.fortify(&names));
    out.extend(cpp_checks(&names));
    out.extend(clang_checks(&names));
    out.extend(of.control_flow());
    out.push(of.no_text_relocations());
    out.extend(of.search_paths());
    out.push(of.symbols());
    out
}

impl Elf<'_, '_> {
    /// The value of its first dynamic entry of `tag`.
    fn value(&self, tag: DynamicTag) -> Option<u64> {
        let entry = self.dynamic.iter().find(|d| d.tag == tag)?;
        Some(entry.value)
    }

    /// Whether it names its loader, as an executable does.
    fn interpreted(&self) -> bool {
        self.segments.iter().any(|s| s.kind == SegmentType::INTERP)
    }

    /// Whether it is a shared object: a library, or an executable that can be
    /// loaded anywhere.
    fn shared(&self) -> bool {
        self.elf.header().kind == FileType::SharedObject
    }

    /// Whether it is loaded anywhere: a shared object that is an executable
    /// (`DF_1_PIE`, or an interpreter), or a library (always
    /// position-independent).
    fn pie(&self) -> Check {
        if !self.shared() {
            c(
                "PIE",
                if self.elf.header().kind == FileType::Executable {
                    State::Off
                } else {
                    State::NotApplicable
                },
                if self.elf.is_object() {
                    "an object: its link decides"
                } else if self.elf.header().kind == FileType::Executable {
                    "a fixed-address executable (ET_EXEC)"
                } else {
                    "not an executable"
                },
            )
        } else if self.flags1 & 0x0800_0000 != 0 || self.interpreted() {
            c("PIE", State::On, "a position-independent executable")
        } else {
            c(
                "PIE",
                State::NotApplicable,
                "a shared library (position-independent)",
            )
        }
    }

    /// Whether what the loader fills is read-only after.
    fn relro(&self) -> Check {
        let relro = self
            .segments
            .iter()
            .any(|s| s.kind == SegmentType::GNU_RELRO);
        let now = self.flags & 0x8 != 0
            || self.flags1 & 0x1 != 0
            || self.value(DynamicTag::BIND_NOW).is_some();
        match (relro, now || self.dynamic.is_empty()) {
            (true, true) if self.dynamic.is_empty() => c(
                "RELRO",
                State::On,
                "PT_GNU_RELRO, and static: nothing is bound at run time",
            ),
            (true, true) => c(
                "RELRO",
                State::On,
                "full: PT_GNU_RELRO, and bound now (-z now)",
            ),
            (true, false) if self.value(DynamicTag::JMPREL).is_none() => c(
                "RELRO",
                State::On,
                "full: PT_GNU_RELRO, and there is nothing to bind lazily (no PLT relocations)",
            ),
            (true, false) => c(
                "RELRO",
                State::Partial,
                "partial: PT_GNU_RELRO, but bound lazily (the GOT's PLT part stays writable)",
            ),
            (false, _) => c(
                "RELRO",
                if self.dynamic.is_empty() {
                    State::NotApplicable
                } else {
                    State::Off
                },
                if self.elf.is_object() {
                    "an object: its link decides"
                } else {
                    "no PT_GNU_RELRO"
                },
            ),
        }
    }

    /// Whether its stack is executable.
    fn stack(&self) -> Check {
        match self
            .segments
            .iter()
            .find(|s| s.kind == SegmentType::GNU_STACK)
        {
            Some(s) => c(
                "NX stack",
                on_off(s.flags & segment_flags::X == 0),
                if s.flags & segment_flags::X == 0 {
                    "PT_GNU_STACK not executable"
                } else {
                    "PT_GNU_STACK executable"
                },
            ),
            // (What its absence means is the machine's: seen on Linux, x86's
            // stack is executable, x86-64's isn't, though glibc takes a library
            // without one to want it.)
            None => {
                let (state, detail) = match self.elf.header().machine {
                    _ if self.elf.is_object() => object_stack(self.elf),
                    _ if self.segments.is_empty() => (State::NotApplicable, "no segments"),
                    Machine::I386 => (
                        State::Off,
                        "no PT_GNU_STACK: the stack is executable by default",
                    ),
                    Machine::X86_64 if self.interpreted() || !self.shared() => (
                        State::On,
                        "no PT_GNU_STACK: not executable by default on x86-64",
                    ),
                    Machine::X86_64 => (
                        State::Off,
                        "no PT_GNU_STACK: glibc gives a program that loads it an executable stack",
                    ),
                    _ => (
                        State::Info,
                        "no PT_GNU_STACK: the system's default for the machine",
                    ),
                };
                c("NX stack", state, detail)
            }
        }
    }

    /// Whether a segment is both writable and executable.
    fn no_writable_code(&self) -> Check {
        let wx: Vec<String> = self
            .segments
            .iter()
            .filter(|s| {
                s.kind == SegmentType::LOAD
                    && s.flags & segment_flags::W != 0
                    && s.flags & segment_flags::X != 0
            })
            .map(|s| format!("{:#x}", s.vaddr))
            .collect();
        if self.segments.is_empty() {
            c("No W+X segments", State::NotApplicable, "no segments")
        } else if wx.is_empty() {
            c(
                "No W+X segments",
                State::On,
                "no loadable segment is both writable and executable",
            )
        } else {
            c(
                "No W+X segments",
                State::Off,
                format!("writable and executable segments at {}", wx.join(", ")),
            )
        }
    }

    /// Whether its code is apart from what else it loads.
    fn separate_code(&self) -> Option<Check> {
        let first = self
            .segments
            .iter()
            .find(|s| s.kind == SegmentType::LOAD && s.offset == 0 && s.filesz > 0)?;
        let apart = first.flags & segment_flags::X == 0;
        Some(c(
            "Separate code",
            on_off(apart),
            if apart {
                "its headers are in no executable segment"
            } else {
                "its headers, and what data is beside them, are executable (-z noseparate-code)"
            },
        ))
    }

    /// Whether its functions check their stacks.
    fn canaries(&self, names: &Names<'_>) -> Check {
        let reads = match self.elf.header().machine {
            Machine::X86_64 => evidence::canary_reads(&evidence::code(self.file), true),
            Machine::I386 => evidence::canary_reads(&evidence::code(self.file), false),
            _ => 0,
        };
        evidence::canaries(names, &GUARD, reads)
    }

    /// Whether it calls the C library's checked functions.
    fn fortify(&self, names: &Names<'_>) -> Check {
        let musl = self
            .segments
            .iter()
            .filter(|s| s.kind == SegmentType::INTERP)
            .filter_map(|s| self.image?.segment_data(s))
            .chain(self.image.iter().flat_map(|i| i.needed()))
            .any(|n| memchr::memmem::find(n, b"ld-musl").is_some() || n.starts_with(b"libc.musl"));
        evidence::fortify(
            names,
            &Fortify {
                prefix: "",
                functions: FORTIFIABLE,
                rust: evidence::is_rust(self.file),
                none: musl,
            },
        )
    }

    /// What the processor checks of its indirect branches and returns, as its
    /// GNU properties mark it: x86's IBT and SHSTK, AArch64's BTI and PAC.
    fn control_flow(&self) -> Vec<Check> {
        let marked = self.image.map_or_else(
            || self.elf.gnu_properties(),
            turbonop_elf_image::ImageFile::gnu_properties,
        );
        match self.elf.header().machine {
            Machine::X86_64 | Machine::I386 => cet(&marked),
            Machine::AARCH64 => self.arm64_control_flow(&marked),
            _ => Vec::new(),
        }
    }

    /// AArch64's BTI and PAC.
    fn arm64_control_flow(&self, marked: &turbonop_elf::GnuProperties) -> Vec<Check> {
        let mut out = Vec::new();
        out.push(c(
            "BTI",
            on_off(marked.has(gnu_property::AARCH64_FEATURE_BTI)),
            if marked.has(gnu_property::AARCH64_FEATURE_BTI) {
                "GNU_PROPERTY_AARCH64_FEATURE_1_BTI"
            } else {
                "not marked BTI (every object must be)"
            },
        ));
        // (Code signs its return addresses whether or not all of it does,
        // which is what is marked.)
        let pac = match evidence::signed_returns(&evidence::code(self.file)) {
            _ if marked.has(gnu_property::AARCH64_FEATURE_PAC) => {
                (State::On, "GNU_PROPERTY_AARCH64_FEATURE_1_PAC".to_string())
            }
            0 => (State::Off, "no code signs its return address".into()),
            n => (
                State::Partial,
                format!("not marked PAC, but return addresses are signed in {n} places"),
            ),
        };
        out.push(c("PAC", pac.0, pac.1));
        out
    }

    /// Whether the loader must write to its code.
    fn no_text_relocations(&self) -> Check {
        let text_rel = self.value(DynamicTag::TEXTREL).is_some() || self.flags & 0x4 != 0;
        c(
            "No text relocations",
            if self.elf.is_object() {
                State::NotApplicable
            } else {
                on_off(!text_rel)
            },
            if self.elf.is_object() {
                "an object: its link decides"
            } else if text_rel {
                "DT_TEXTREL: the loader writes to code"
            } else {
                "none"
            },
        )
    }

    /// Where it says its libraries are.
    fn search_paths(&self) -> Vec<Check> {
        let mut out = Vec::new();
        let strtab = self
            .value(DynamicTag::STRTAB)
            .and_then(|a| self.image?.address_to_offset(a));
        let dstr = |off: u64| -> String {
            let Some(base) = strtab else {
                return String::new();
            };
            let data = self.elf.data();
            let Ok(start) = usize::try_from(base.saturating_add(off)) else {
                return String::new();
            };
            let Some(rest) = data.get(start..) else {
                return String::new();
            };
            let end = rest.iter().position(|&b| b == 0).unwrap_or(rest.len());
            String::from_utf8_lossy(&rest[..end]).into_owned()
        };
        for (tag, name) in [
            (DynamicTag::RPATH, "RPATH"),
            (DynamicTag::RUNPATH, "RUNPATH"),
        ] {
            if let Some(v) = self.value(tag) {
                let p = dstr(v);
                let risky = p.split(':').any(|e| {
                    !["/", "$ORIGIN", "${ORIGIN}"]
                        .iter()
                        .any(|from| e.starts_with(from))
                });
                out.push(c(
                    if tag == DynamicTag::RPATH {
                        "RPATH"
                    } else {
                        "RUNPATH"
                    },
                    if risky { State::Off } else { State::Info },
                    format!(
                        "{name} {p}{}",
                        if risky {
                            " (relative: found from the current directory)"
                        } else {
                            ""
                        }
                    ),
                ));
            }
        }
        out
    }

    /// Whether it has a symbol table.
    fn symbols(&self) -> Check {
        let stripped = !self
            .elf
            .sections()
            .iter()
            .any(|s| s.kind == SectionType::SYMTAB);
        c(
            "Symbols",
            State::Info,
            if stripped { "stripped" } else { "not stripped" },
        )
    }
}

/// x86's CET: indirect branch tracking, and the shadow stack.
fn cet(marked: &turbonop_elf::GnuProperties) -> Vec<Check> {
    vec![
        c(
            "CET IBT",
            on_off(marked.has(gnu_property::X86_FEATURE_IBT)),
            if marked.has(gnu_property::X86_FEATURE_IBT) {
                "GNU_PROPERTY_X86_FEATURE_1_IBT"
            } else {
                "not marked IBT (every object must be)"
            },
        ),
        c(
            "CET shadow stack",
            on_off(marked.has(gnu_property::X86_FEATURE_SHSTK)),
            if marked.has(gnu_property::X86_FEATURE_SHSTK) {
                "GNU_PROPERTY_X86_FEATURE_1_SHSTK"
            } else {
                "not marked SHSTK (every object must be)"
            },
        ),
    ]
}

/// Whether an object asks for a stack that isn't executable.
fn object_stack(elf: &turbonop_elf::Elf<'_>) -> (State, &'static str) {
    /// `SHF_EXECINSTR`.
    const EXECUTABLE: u64 = 4;
    match elf.section_by_name(b".note.GNU-stack") {
        Some(s) if s.flags & EXECUTABLE != 0 => (
            State::Off,
            ".note.GNU-stack asks for an executable stack: what links it has one",
        ),
        Some(_) => (
            State::On,
            ".note.GNU-stack doesn't ask for an executable one",
        ),
        None => (
            State::Unknown,
            "no .note.GNU-stack: some linkers make the stack executable for that",
        ),
    }
}

/// How GCC and Clang check a function's stack.
const GUARD: Guard = Guard {
    fails: "__stack_chk_fail",
    others: &["__stack_chk_guard", "__stack_chk_fail_local"],
};

/// What has a checked variant in glibc or Bionic.
const FORTIFIABLE: &[&str] = &[
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
    "printf",
    "fprintf",
    "gets",
    "read",
    "fgets",
    "realpath",
    "stpcpy",
];

/// What `elf` names: in its symbol table and its loader's.
fn names<'a>(
    elf: &turbonop_elf::Elf<'a>,
    image: Option<&turbonop_elf_image::ImageFile<'a>>,
) -> Names<'a> {
    let mut out = Names::default();
    for table in elf.sections() {
        if !matches!(table.kind, SectionType::SYMTAB | SectionType::DYNSYM) {
            continue;
        }
        let symbols = elf.symbols_in(table);
        out.every |= table.kind == SectionType::SYMTAB && symbols.len() > 1;
        for s in symbols.into_iter().filter(|s| !s.name.is_empty()) {
            if s.shndx == turbonop_elf::section_index::UNDEF {
                out.imported.insert(s.name);
            } else {
                out.defined.insert(s.name);
            }
        }
    }
    out.imports = elf.is_object()
        || !out.imported.is_empty()
        || image.is_some_and(|i| !i.needed().is_empty());
    out
}

/// The checks of the C++ library's own use, as its calls show them.
fn cpp_checks(names: &Names<'_>) -> Option<Check> {
    let name = "C++ library checks";
    // (libstdc++'s: a function of its own, or, before GCC 12's, one in each
    // program.)
    let libstdcpp = [
        "_ZSt21__glibcxx_assert_failPKciS0_S0_",
        "_ZSt20__replacement_assertPKciS0_S0_",
    ];
    if libstdcpp.iter().any(|n| names.has(n)) {
        return Some(c(
            name,
            State::On,
            "_GLIBCXX_ASSERTIONS: its code fails libstdc++'s assertions",
        ));
    }
    let libcpp = "_ZNSt3__122__libcpp_verbose_abortEPKcz";
    if names.uses(libcpp) {
        return Some(c(
            name,
            State::Unknown,
            "it uses __libcpp_verbose_abort, as libc++'s hardening does, and code built \
             without exceptions",
        ));
    }
    None
}

/// Clang's control-flow integrity and SafeStack, if its names show them.
/// (Without them, they can't be told, and few programs have them: nothing
/// is said.)
fn clang_checks(names: &Names<'_>) -> Vec<Check> {
    let mut out = Vec::new();
    let mut found = |name, of: &[&str]| {
        if let Some(n) = of.iter().find(|n| names.has(n)) {
            out.push(c(name, State::On, format!("it has {n}")));
        }
    };
    found(
        "Clang CFI",
        &["__cfi_check", "__cfi_slowpath", "__cfi_slowpath_diag"],
    );
    found(
        "SafeStack",
        &["__safestack_init", "__safestack_unsafe_stack_ptr"],
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(of: &'static str) -> Names<'static> {
        Names {
            imported: [of.as_bytes()].into(),
            ..Names::default()
        }
    }

    #[test]
    fn the_cpp_library_s_and_clang_s_checks() {
        let state = |of| cpp_checks(&names(of)).map(|c| c.state);
        let failed = "_ZSt21__glibcxx_assert_failPKciS0_S0_";
        assert_eq!(state(failed), Some(State::On));
        // Hardening's, and that of code without exceptions.
        let abort = "_ZNSt3__122__libcpp_verbose_abortEPKcz";
        assert_eq!(state(abort), Some(State::Unknown));
        assert_eq!(state("_ZSt4cout"), None);
        let found = clang_checks(&names("__cfi_slowpath"));
        assert_eq!(found.len(), 1);
        assert_eq!((found[0].name, found[0].state), ("Clang CFI", State::On));
        assert!(clang_checks(&names("puts")).is_empty());
    }
}
