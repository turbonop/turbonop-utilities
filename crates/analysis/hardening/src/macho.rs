//! A Mach-O image's.

use turbonop_image::AnyImage;

use super::evidence::{self, Fortify, Guard, Names};
use super::{Check, State, c, on_off};

pub(super) fn macho_checks<'a>(
    file: &AnyImage<'a>,
    m: &turbonop_macho::MachO<'a>,
    image: Option<&turbonop_macho_image::ImageFile<'a>>,
) -> Vec<Check> {
    use turbonop_macho::{CpuSubtype, CpuType, FileType, LoadCommandType, header_flags};
    use turbonop_macho_image::info::code_flags;
    let mut out = Vec::new();
    let h = m.header();
    let exec = h.filetype == FileType::EXECUTE;
    out.push(if exec {
        c(
            "PIE",
            on_off(h.flags & header_flags::MH_PIE != 0),
            if h.flags & header_flags::MH_PIE != 0 {
                "MH_PIE"
            } else {
                "not MH_PIE: loaded at a fixed address"
            },
        )
    } else {
        c("PIE", State::NotApplicable, "not an executable")
    });
    out.push(if exec {
        c(
            "NX stack",
            on_off(h.flags & header_flags::MH_ALLOW_STACK_EXECUTION == 0),
            if h.flags & header_flags::MH_ALLOW_STACK_EXECUTION != 0 {
                "MH_ALLOW_STACK_EXECUTION"
            } else {
                "the stack is not executable"
            },
        )
    } else {
        c("NX stack", State::NotApplicable, "not an executable")
    });
    if exec && h.flags & header_flags::MH_NO_HEAP_EXECUTION != 0 {
        out.push(c("NX heap", State::On, "MH_NO_HEAP_EXECUTION"));
    }
    let names = names(file, m, image);
    out.push(evidence::canaries(&names, &GUARD, 0));
    out.push(evidence::fortify(
        &names,
        &Fortify {
            prefix: "_",
            functions: FORTIFIABLE,
            rust: evidence::is_rust(file),
            none: false,
        },
    ));
    let classes = image.map(|i| i.objc().classes).unwrap_or_default();
    let own = classes.iter().filter(|c| !c.swift);
    out.extend(arc(&own.map(|c| c.flags).collect::<Vec<u32>>(), &names));
    let arm64 = h.cputype == CpuType::ARM64;
    out.push(if arm64 {
        let e = h.cpusubtype.without_capabilities() == CpuSubtype::ARM64E;
        c(
            "Pointer authentication",
            on_off(e),
            if e { "arm64e" } else { "arm64, not arm64e" },
        )
    } else {
        c("Pointer authentication", State::NotApplicable, "not ARM64")
    });
    // (An object has no code signature.)
    match image.and_then(turbonop_macho_image::ImageFile::code_signature) {
        Some(sig) => {
            let flags = sig.directory.as_ref().map_or(0, |d| d.flags);
            let adhoc = flags & code_flags::ADHOC != 0;
            out.push(c(
                "Code signature",
                if adhoc { State::Partial } else { State::On },
                if adhoc {
                    "ad hoc (no identity)".to_string()
                } else {
                    format!(
                        "signed{}",
                        sig.directory
                            .as_ref()
                            .and_then(|d| d.team)
                            .map(|t| format!(", team {}", String::from_utf8_lossy(t)))
                            .unwrap_or_default()
                    )
                },
            ));
            out.push(c(
                "Hardened runtime",
                if exec {
                    on_off(flags & code_flags::RUNTIME != 0)
                } else {
                    State::NotApplicable
                },
                if !exec {
                    "the program that loads it decides"
                } else if flags & code_flags::RUNTIME != 0 {
                    "CS_RUNTIME"
                } else {
                    "no CS_RUNTIME"
                },
            ));
            if flags & code_flags::REQUIRE_LV != 0 {
                out.push(c("Library validation", State::On, "CS_REQUIRE_LV"));
            }
            let ents = image
                .and_then(turbonop_macho_image::ImageFile::entitlements)
                .map(String::from_utf8_lossy)
                .unwrap_or_default();
            if entitled(&ents, "com.apple.security.get-task-allow") {
                out.push(c(
                    "No get-task-allow",
                    State::Off,
                    "com.apple.security.get-task-allow: debuggers may attach",
                ));
            }
            // (macOS 26's hardened processes: a hardened heap, and more.)
            for on in entitlements(&ents) {
                if let Some(what) = on.strip_prefix("com.apple.security.hardened-process") {
                    let what = what.trim_start_matches('.');
                    out.push(c(
                        "Hardened process",
                        State::On,
                        if what.is_empty() {
                            on.to_string()
                        } else {
                            what.to_string()
                        },
                    ));
                }
            }
            for risky in [
                "com.apple.security.cs.disable-library-validation",
                "com.apple.security.cs.allow-unsigned-executable-memory",
                "com.apple.security.cs.allow-dyld-environment-variables",
                "com.apple.security.cs.disable-executable-page-protection",
            ] {
                if entitled(&ents, risky) {
                    out.push(c("Entitlement", State::Off, risky));
                }
            }
        }
        None if image.is_none() => out.push(c(
            "Code signature",
            State::NotApplicable,
            "an object: what is linked is signed",
        )),
        None => {
            out.push(c("Code signature", State::Off, "unsigned"));
            if exec {
                out.push(c("Hardened runtime", State::Off, "unsigned"));
            }
        }
    }
    let lcs = m.load_commands();
    if let Some(enc) = lcs.iter().find(|l| {
        l.cmd == LoadCommandType::ENCRYPTION_INFO || l.cmd == LoadCommandType::ENCRYPTION_INFO_64
    }) {
        let id = enc
            .data
            .get(16..20)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap_or([0; 4])));
        out.push(c(
            "Encrypted",
            State::Info,
            if id != 0 {
                "yes (FairPlay)"
            } else {
                "no (cryptid 0)"
            },
        ));
    }
    let segs = m.segments();
    if exec {
        let zero = segs.iter().any(|s| s.name == b"__PAGEZERO");
        out.push(c(
            "__PAGEZERO",
            on_off(zero),
            if zero {
                "null page reserved"
            } else {
                "no __PAGEZERO"
            },
        ));
    }
    if segs.iter().any(|s| s.name == b"__RESTRICT") {
        out.push(c(
            "__RESTRICT",
            State::Info,
            "restricted: DYLD_ environment variables ignored",
        ));
    }
    let writable = |s: &&turbonop_macho::Segment<'_>| {
        use turbonop_macho::vm_protection::{VM_PROT_EXECUTE, VM_PROT_WRITE};
        s.initprot & VM_PROT_WRITE != 0 && s.initprot & VM_PROT_EXECUTE != 0
    };
    if let Some(i) = image {
        let wx: Vec<String> = segs
            .iter()
            .filter(writable)
            .map(|s| String::from_utf8_lossy(s.name).into_owned())
            .collect();
        out.push(if wx.is_empty() {
            c(
                "No W+X segments",
                State::On,
                "no segment is both writable and executable",
            )
        } else {
            c(
                "No W+X segments",
                State::Off,
                format!("writable and executable: {}", wx.join(", ")),
            )
        });
        let named = |name: &[u8]| segs.iter().any(|s| s.name == name && s.vmsize > 0);
        out.push(if named(b"__DATA_CONST") {
            c(
                "Read-only pointers",
                State::On,
                "__DATA_CONST: read-only once dyld has filled it",
            )
        } else if named(b"__DATA") {
            c(
                "Read-only pointers",
                State::Off,
                "no __DATA_CONST: what dyld fills stays writable",
            )
        } else {
            c("Read-only pointers", State::NotApplicable, "no data")
        });
        for path in i.rpaths() {
            let path = String::from_utf8_lossy(path);
            if !path.starts_with(['/', '@']) {
                out.push(c(
                    "RPATH",
                    State::Off,
                    format!("{path} (relative: found from the current directory)"),
                ));
            }
        }
    }
    let chained = lcs
        .iter()
        .any(|l| l.cmd == LoadCommandType::DYLD_CHAINED_FIXUPS);
    if image.is_some() {
        out.push(c(
            "Chained fixups",
            State::Info,
            if chained {
                "LC_DYLD_CHAINED_FIXUPS"
            } else {
                "no: dyld opcodes, if any"
            },
        ));
    }
    out
}

/// How Clang checks a function's stack.
const GUARD: Guard = Guard {
    fails: "___stack_chk_fail",
    others: &["___stack_chk_guard"],
};

/// What has a checked variant in Apple's C library.
const FORTIFIABLE: &[&str] = &[
    "memcpy",
    "memmove",
    "memset",
    "strcpy",
    "strncpy",
    "strcat",
    "strncat",
    "stpcpy",
    "stpncpy",
    "strlcpy",
    "strlcat",
    "sprintf",
    "snprintf",
    "vsprintf",
    "vsnprintf",
];

/// What `m` names: in its symbol table, and what dyld binds.
fn names<'a>(
    file: &AnyImage<'a>,
    m: &turbonop_macho::MachO<'a>,
    image: Option<&turbonop_macho_image::ImageFile<'a>>,
) -> Names<'a> {
    let mut out = Names {
        imported: Names::of_imports(file),
        ..Names::default()
    };
    for s in m.symbols() {
        if s.is_stab() || s.name.is_empty() {
            continue;
        }
        if s.symbol_type() == turbonop_macho::SymbolType::UNDF && s.n_value == 0 {
            out.imported.insert(s.name);
        } else {
            out.defined.insert(s.name);
            // (strip leaves an image's exports, and nothing else it defines.)
            let export = s.n_type & turbonop_macho::nlist::N_EXT != 0;
            out.every |= !export && s.is_section_defined();
        }
    }
    out.every |= image.is_none();
    out.imports = image.is_none() || !out.imported.is_empty();
    out
}

/// The entitlements that `plist` (a property list's text) says are true.
fn entitlements(plist: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for rest in plist.split("<key>").skip(1) {
        if let Some((name, value)) = rest.split_once("</key>") {
            let value = value.trim_start();
            if value.starts_with("<true/>") || value.starts_with("<true />") {
                out.push(name.trim());
            }
        }
    }
    out
}

fn entitled(plist: &str, name: &str) -> bool {
    entitlements(plist).contains(&name)
}

/// Whether Objective-C code was compiled with automatic reference counting:
/// `flags`, those of each class it defines (but Swift's); else, what it
/// calls. None, if it has no Objective-C.
fn arc(flags: &[u32], names: &Names<'_>) -> Option<Check> {
    /// `class_ro_t`'s flag of a class compiled with it.
    const ARC: u32 = 0x80;
    let name = "ARC";
    let with = flags.iter().filter(|&f| f & ARC != 0).count();
    let all = flags.len();
    if all > 0 {
        let state = match with {
            0 => State::Off,
            n if n == all => State::On,
            _ => State::Partial,
        };
        let detail = format!("{with} of its {all} Objective-C classes were compiled with it");
        return Some(c(name, state, detail));
    }
    if names.uses("_objc_storeStrong") {
        return Some(c(
            name,
            State::On,
            "calls objc_storeStrong, as only code compiled with it does",
        ));
    }
    let used = |n: &&[u8]| n.starts_with(b"_objc_");
    names.imported.iter().any(used).then(|| {
        c(
            name,
            State::Unknown,
            "it defines no Objective-C class, and calls nothing that only code compiled with it \
             does (objc_retain and objc_release are called without it too)",
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arc_by_classes_then_calls() {
        let none = Names::default();
        let state = |flags: &[u32], names: &Names<'_>| arc(flags, names).map(|c| c.state);
        assert_eq!(state(&[], &none), None);
        assert_eq!(state(&[0x80, 0x82], &none), Some(State::On));
        assert_eq!(state(&[0x80, 0x2], &none), Some(State::Partial));
        assert_eq!(state(&[0x2], &none), Some(State::Off));
        let calls = |n: &'static str| Names {
            imported: [n.as_bytes()].into(),
            imports: true,
            ..Names::default()
        };
        assert_eq!(state(&[], &calls("_objc_storeStrong")), Some(State::On));
        // (Clang calls these for [x release], too.)
        for name in ["_objc_release", "_objc_retain", "_objc_msgSend"] {
            assert_eq!(state(&[], &calls(name)), Some(State::Unknown), "{name}");
        }
        // What the classes say is so, whatever is called.
        assert_eq!(state(&[0], &calls("_objc_release")), Some(State::Off));
    }

    #[test]
    fn only_entitlements_that_are_true() {
        let plist = "<dict>\n<key>com.apple.security.get-task-allow</key>\n\t<false/>\n\
                     <key>com.apple.security.cs.allow-jit</key><true/>\n\
                     <key>name</key><string>com.apple.security.other</string></dict>";
        assert_eq!(entitlements(plist), ["com.apple.security.cs.allow-jit"]);
        assert!(!entitled(plist, "com.apple.security.get-task-allow"));
        assert!(entitlements("").is_empty() && entitlements("<key>x").is_empty());
    }
}
