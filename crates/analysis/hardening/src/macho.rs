//! A Mach-O image's.

use super::{Check, State, c, on_off};

pub(super) fn macho_checks(
    m: &turbonop_macho::MachO<'_>,
    image: Option<&turbonop_macho_image::ImageFile<'_>>,
) -> Vec<Check> {
    use turbonop_macho::{CpuSubtype, CpuType, FileType, LoadCommandType, header_flags};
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
    let syms = m.symbols();
    let named = |n: &[u8]| syms.iter().any(|s| s.name == n);
    let canary = named(b"___stack_chk_fail") || named(b"___stack_chk_guard");
    out.push(c(
        "Stack canaries",
        on_off(canary),
        if canary {
            "uses ___stack_chk_guard"
        } else {
            "no ___stack_chk_fail"
        },
    ));
    let objc = syms.iter().any(|s| s.name.starts_with(b"_objc_"));
    if objc {
        let arc = named(b"_objc_release") || named(b"_objc_retain") || named(b"_objc_storeStrong");
        out.push(c(
            "ARC",
            on_off(arc),
            if arc {
                "calls objc_release"
            } else {
                "Objective-C without ARC"
            },
        ));
    }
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
            let adhoc = flags & 0x2 != 0;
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
                on_off(flags & 0x0001_0000 != 0),
                if flags & 0x0001_0000 != 0 {
                    "CS_RUNTIME"
                } else {
                    "no CS_RUNTIME"
                },
            ));
            if flags & 0x2000 != 0 {
                out.push(c("Library validation", State::On, "CS_REQUIRE_LV"));
            }
            let ents = image.map(entitlements).unwrap_or_default();
            if ents.contains("get-task-allow") {
                out.push(c(
                    "No get-task-allow",
                    State::Off,
                    "com.apple.security.get-task-allow: debuggers may attach",
                ));
            }
            for risky in [
                "com.apple.security.cs.disable-library-validation",
                "com.apple.security.cs.allow-unsigned-executable-memory",
                "com.apple.security.cs.allow-dyld-environment-variables",
                "com.apple.security.cs.disable-executable-page-protection",
            ] {
                if ents.contains(risky) {
                    out.push(c("Entitlement", State::Off, risky));
                }
            }
        }
        None => out.push(c("Code signature", State::Off, "unsigned")),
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
    let chained = lcs
        .iter()
        .any(|l| l.cmd == LoadCommandType::DYLD_CHAINED_FIXUPS);
    out.push(c(
        "Chained fixups",
        State::Info,
        if chained {
            "LC_DYLD_CHAINED_FIXUPS"
        } else {
            "dyld opcodes"
        },
    ));
    out
}

/// The entitlements in a Mach-O image's code signature, as text.
fn entitlements(m: &turbonop_macho_image::ImageFile<'_>) -> String {
    let Some(sig) = m.code_signature() else {
        return String::new();
    };
    let Some(lc) = m
        .load_commands()
        .iter()
        .find(|l| l.cmd == turbonop_macho::LoadCommandType::CODE_SIGNATURE)
    else {
        return String::new();
    };
    let Some((off, size)) = m.linkedit_data(lc) else {
        return String::new();
    };
    let data = m.data();
    let Some(blob) = data.get(off as usize..(off as usize).saturating_add(size as usize)) else {
        return String::new();
    };
    for b in &sig.blobs {
        if b.magic == turbonop_macho_image::info::CSMAGIC_EMBEDDED_ENTITLEMENTS {
            let s = b.offset as usize + 8;
            let e = (b.offset as usize)
                .saturating_add(b.length as usize)
                .min(blob.len());
            if let Some(x) = blob.get(s..e) {
                return String::from_utf8_lossy(x).into_owned();
            }
        }
    }
    String::new()
}
