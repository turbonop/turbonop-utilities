//! An ELF image's.

use turbonop_elf::{
    DynamicTag, FileType, Machine, SectionType, SegmentType, gnu_property, segment_flags,
};

use turbonop_image::AnyImage;

use super::evidence::{self, Fortify, Guard, Names};
use super::{Check, State, c, on_off};

/// An ELF file's checks: an image's (`image`), or an object's (`None`: it
/// has no segments or dynamic section).
pub(super) fn elf_checks(
    file: &AnyImage<'_>,
    elf: &turbonop_elf::Elf<'_>,
    image: Option<&turbonop_elf_image::ImageFile<'_>>,
) -> Vec<Check> {
    let mut out = Vec::new();
    if elf.is_object() {
        out.push(c("image", State::Info, "a relocatable object, not linked"));
    }
    let segs: Vec<_> = image.iter().flat_map(|i| i.segments()).collect();
    let dynamic = image
        .map(turbonop_elf_image::ImageFile::dynamic)
        .unwrap_or_default();
    let has = |tag: DynamicTag| dynamic.iter().find(|d| d.tag == tag).map(|d| d.value);
    let flags = has(DynamicTag::FLAGS).unwrap_or(0);
    let flags1 = has(DynamicTag::FLAGS_1).unwrap_or(0);
    let interp = segs.iter().any(|s| s.kind == SegmentType::INTERP);
    let dyn_type = elf.header().kind == FileType::SharedObject;
    // PIE: a shared object that is an executable (DF_1_PIE, or an
    // interpreter), or a library (always position-independent).
    out.push(if !dyn_type {
        c(
            "PIE",
            if elf.header().kind == FileType::Executable {
                State::Off
            } else {
                State::NotApplicable
            },
            if elf.is_object() {
                "an object: its link decides"
            } else if elf.header().kind == FileType::Executable {
                "a fixed-address executable (ET_EXEC)"
            } else {
                "not an executable"
            },
        )
    } else if flags1 & 0x0800_0000 != 0 || interp {
        c("PIE", State::On, "a position-independent executable")
    } else {
        c(
            "PIE",
            State::NotApplicable,
            "a shared library (position-independent)",
        )
    });
    let relro = segs.iter().any(|s| s.kind == SegmentType::GNU_RELRO);
    let now = flags & 0x8 != 0 || flags1 & 0x1 != 0 || has(DynamicTag::BIND_NOW).is_some();
    out.push(match (relro, now || dynamic.is_empty()) {
        (true, true) if dynamic.is_empty() => c(
            "RELRO",
            State::On,
            "PT_GNU_RELRO, and static: nothing is bound at run time",
        ),
        (true, true) => c(
            "RELRO",
            State::On,
            "full: PT_GNU_RELRO, and bound now (-z now)",
        ),
        (true, false) if has(DynamicTag::JMPREL).is_none() => c(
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
            if dynamic.is_empty() {
                State::NotApplicable
            } else {
                State::Off
            },
            if elf.is_object() {
                "an object: its link decides"
            } else {
                "no PT_GNU_RELRO"
            },
        ),
    });
    match segs.iter().find(|s| s.kind == SegmentType::GNU_STACK) {
        Some(s) => out.push(c(
            "NX stack",
            on_off(s.flags & segment_flags::X == 0),
            if s.flags & segment_flags::X == 0 {
                "PT_GNU_STACK not executable"
            } else {
                "PT_GNU_STACK executable"
            },
        )),
        // (What its absence means is the machine's: seen on Linux, x86's
        // stack is executable, x86-64's isn't, though glibc takes a library
        // without one to want it.)
        None => {
            let (state, detail) = match elf.header().machine {
                _ if elf.is_object() => object_stack(elf),
                _ if segs.is_empty() => (State::NotApplicable, "no segments"),
                Machine::I386 => (
                    State::Off,
                    "no PT_GNU_STACK: the stack is executable by default",
                ),
                Machine::X86_64 if interp || !dyn_type => (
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
            out.push(c("NX stack", state, detail));
        }
    }
    let wx: Vec<String> = segs
        .iter()
        .filter(|s| {
            s.kind == SegmentType::LOAD
                && s.flags & segment_flags::W != 0
                && s.flags & segment_flags::X != 0
        })
        .map(|s| format!("{:#x}", s.vaddr))
        .collect();
    out.push(if segs.is_empty() {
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
    });
    // Its code apart from what else it loads.
    if let Some(first) = segs
        .iter()
        .find(|s| s.kind == SegmentType::LOAD && s.offset == 0 && s.filesz > 0)
    {
        let apart = first.flags & segment_flags::X == 0;
        out.push(c(
            "Separate code",
            on_off(apart),
            if apart {
                "its headers are in no executable segment"
            } else {
                "its headers, and what data is beside them, are executable (-z noseparate-code)"
            },
        ));
    }
    let names = names(elf, image);
    let reads = match elf.header().machine {
        Machine::X86_64 => evidence::canary_reads(&evidence::code(file), true),
        Machine::I386 => evidence::canary_reads(&evidence::code(file), false),
        _ => 0,
    };
    out.push(evidence::canaries(&names, &GUARD, reads));
    let musl = segs
        .iter()
        .filter(|s| s.kind == SegmentType::INTERP)
        .filter_map(|s| image?.segment_data(s))
        .chain(image.iter().flat_map(|i| i.needed()))
        .any(|n| memchr::memmem::find(n, b"ld-musl").is_some() || n.starts_with(b"libc.musl"));
    out.push(evidence::fortify(
        &names,
        &Fortify {
            prefix: "",
            functions: FORTIFIABLE,
            rust: evidence::is_rust(file),
            none: musl,
        },
    ));
    out.extend(cpp_checks(&names));
    out.extend(clang_checks(&names));
    // GNU properties: x86's IBT and SHSTK, AArch64's BTI and PAC.
    let marked = image.map_or_else(
        || elf.gnu_properties(),
        turbonop_elf_image::ImageFile::gnu_properties,
    );
    let machine = elf.header().machine;
    if machine == Machine::X86_64 || machine == Machine::I386 {
        out.push(c(
            "CET IBT",
            on_off(marked.has(gnu_property::X86_FEATURE_IBT)),
            if marked.has(gnu_property::X86_FEATURE_IBT) {
                "GNU_PROPERTY_X86_FEATURE_1_IBT"
            } else {
                "not marked IBT (every object must be)"
            },
        ));
        out.push(c(
            "CET shadow stack",
            on_off(marked.has(gnu_property::X86_FEATURE_SHSTK)),
            if marked.has(gnu_property::X86_FEATURE_SHSTK) {
                "GNU_PROPERTY_X86_FEATURE_1_SHSTK"
            } else {
                "not marked SHSTK (every object must be)"
            },
        ));
    } else if machine == Machine::AARCH64 {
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
        let pac = match evidence::signed_returns(&evidence::code(file)) {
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
    }
    let text_rel = has(DynamicTag::TEXTREL).is_some() || flags & 0x4 != 0;
    out.push(c(
        "No text relocations",
        if elf.is_object() {
            State::NotApplicable
        } else {
            on_off(!text_rel)
        },
        if elf.is_object() {
            "an object: its link decides"
        } else if text_rel {
            "DT_TEXTREL: the loader writes to code"
        } else {
            "none"
        },
    ));
    let strtab = has(DynamicTag::STRTAB).and_then(|a| image?.address_to_offset(a));
    let dstr = |off: u64| -> String {
        let Some(base) = strtab else {
            return String::new();
        };
        let data = elf.data();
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
        if let Some(v) = has(tag) {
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
    let stripped = !elf.sections().iter().any(|s| s.kind == SectionType::SYMTAB);
    out.push(c(
        "Symbols",
        State::Info,
        if stripped { "stripped" } else { "not stripped" },
    ));
    out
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
