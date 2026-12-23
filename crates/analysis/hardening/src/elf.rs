//! An ELF image's.

use turbonop_elf::{
    DynamicTag, FileType, Machine, SectionType, SegmentType, gnu_property, segment_flags,
};

use super::{Check, State, c, on_off};

/// An ELF file's checks: an image's (`image`), or an object's (`None`: it
/// has no segments or dynamic section).
pub(super) fn elf_checks(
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
            "a fixed-address executable (ET_EXEC)",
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
            "no PT_GNU_RELRO",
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
    out.push(if wx.is_empty() {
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
    // Symbols: the canary's and FORTIFY's (dynamic, and the symbol table's).
    let names: Vec<&[u8]> = elf.symbols().iter().map(|s| s.name).collect();
    let named = |n: &[u8]| names.contains(&n);
    let canary = named(b"__stack_chk_fail")
        || named(b"__stack_chk_guard")
        || named(b"__stack_chk_fail_local");
    out.push(c(
        "Stack canaries",
        on_off(canary),
        if canary {
            "calls __stack_chk_fail"
        } else {
            "no __stack_chk_fail"
        },
    ));
    let fortified: Vec<String> = {
        let mut v: Vec<String> = names
            .iter()
            .filter(|n| {
                n.starts_with(b"__") && n.ends_with(b"_chk") && !n.starts_with(b"__stack_chk")
            })
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .collect();
        v.sort();
        v.dedup();
        v
    };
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
    // (Imported: a definition of its own, a static program's C library's,
    // says nothing of who calls it.)
    let imported: Vec<&[u8]> = elf
        .symbols()
        .iter()
        .filter(|s| s.shndx == turbonop_elf::section_index::UNDEF)
        .map(|s| s.name)
        .collect();
    let plain: Vec<&str> = FORTIFIABLE
        .iter()
        .copied()
        .filter(|f| imported.contains(&f.as_bytes()))
        .collect();
    out.push(match (fortified.is_empty(), plain.is_empty()) {
        (false, _) => c(
            "FORTIFY_SOURCE",
            if plain.is_empty() {
                State::On
            } else {
                State::Partial
            },
            format!(
                "{} checked calls ({}){}",
                fortified.len(),
                fortified.join(", "),
                if plain.is_empty() {
                    String::new()
                } else {
                    format!("; unchecked: {}", plain.join(", "))
                }
            ),
        ),
        (true, false) => c(
            "FORTIFY_SOURCE",
            State::Off,
            format!("unchecked calls: {}", plain.join(", ")),
        ),
        (true, true) => c(
            "FORTIFY_SOURCE",
            State::NotApplicable,
            "no fortifiable calls",
        ),
    });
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
        out.push(c(
            "PAC",
            on_off(marked.has(gnu_property::AARCH64_FEATURE_PAC)),
            if marked.has(gnu_property::AARCH64_FEATURE_PAC) {
                "GNU_PROPERTY_AARCH64_FEATURE_1_PAC"
            } else {
                "not marked PAC"
            },
        ));
    }
    let text_rel = has(DynamicTag::TEXTREL).is_some() || flags & 0x4 != 0;
    out.push(c(
        "No text relocations",
        on_off(!text_rel),
        if text_rel {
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
                e.is_empty() || e == "." || !e.starts_with('/') && !e.starts_with("$ORIGIN")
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
