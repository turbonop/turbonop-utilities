//! A Mach-O image's.

use turbonop_image::AnyImage;
use turbonop_macho::{CpuSubtype, CpuType, FileType, LoadCommandType, header_flags};
use turbonop_macho_image::info::code_flags;

use super::evidence::{self, Fortify, Guard, Names};
use super::{Check, State, c, on_off};

/// A Mach-O file, and what its checks read of it.
struct MachO<'f, 'a> {
    file: &'f AnyImage<'a>,
    macho: &'f turbonop_macho::MachO<'a>,
    /// None for an object.
    image: Option<&'f turbonop_macho_image::ImageFile<'a>>,
}

/// A Mach-O file's checks: an image's (`image`), or an object's (`None`).
pub(super) fn macho_checks<'a>(
    file: &AnyImage<'a>,
    macho: &turbonop_macho::MachO<'a>,
    image: Option<&turbonop_macho_image::ImageFile<'a>>,
) -> Vec<Check> {
    let of = MachO { file, macho, image };
    let mut out = vec![of.pie(), of.stack()];
    if of.exec() && of.header().flags & header_flags::MH_NO_HEAP_EXECUTION != 0 {
        out.push(c("NX heap", State::On, "MH_NO_HEAP_EXECUTION"));
    }
    let names = names(file, macho, image);
    out.push(evidence::canaries(&names, &GUARD, 0));
    out.push(of.fortify(&names));
    let classes = image.map(|i| i.objc().classes).unwrap_or_default();
    let own = classes.iter().filter(|c| !c.swift);
    out.extend(arc(&own.map(|c| c.flags).collect::<Vec<u32>>(), &names));
    out.push(of.pointer_authentication());
    out.extend(of.code_signing());
    out.extend(of.encrypted());
    if of.exec() {
        out.push(of.page_zero());
    }
    if of.macho.segments().iter().any(|s| s.name == b"__RESTRICT") {
        out.push(c(
            "__RESTRICT",
            State::Info,
            "restricted: DYLD_ environment variables ignored",
        ));
    }
    if let Some(image) = image {
        out.push(of.no_writable_code());
        out.push(of.read_only_pointers());
        out.extend(relative_rpaths(image));
        out.push(of.chained_fixups());
    }
    out
}

impl MachO<'_, '_> {
    /// Its header.
    fn header(&self) -> &turbonop_macho::Header {
        self.macho.header()
    }

    /// Whether it is an executable.
    fn exec(&self) -> bool {
        self.header().filetype == FileType::EXECUTE
    }

    /// Whether it is loaded anywhere.
    fn pie(&self) -> Check {
        if self.exec() {
            c(
                "PIE",
                on_off(self.header().flags & header_flags::MH_PIE != 0),
                if self.header().flags & header_flags::MH_PIE != 0 {
                    "MH_PIE"
                } else {
                    "not MH_PIE: loaded at a fixed address"
                },
            )
        } else {
            c("PIE", State::NotApplicable, "not an executable")
        }
    }

    /// Whether its stack is executable.
    fn stack(&self) -> Check {
        if self.exec() {
            c(
                "NX stack",
                on_off(self.header().flags & header_flags::MH_ALLOW_STACK_EXECUTION == 0),
                if self.header().flags & header_flags::MH_ALLOW_STACK_EXECUTION != 0 {
                    "MH_ALLOW_STACK_EXECUTION"
                } else {
                    "the stack is not executable"
                },
            )
        } else {
            c("NX stack", State::NotApplicable, "not an executable")
        }
    }

    /// Whether it calls the C library's checked functions.
    fn fortify(&self, names: &Names<'_>) -> Check {
        evidence::fortify(
            names,
            &Fortify {
                prefix: "_",
                functions: FORTIFIABLE,
                rust: evidence::is_rust(self.file),
                none: false,
            },
        )
    }

    /// Whether its pointers are signed.
    fn pointer_authentication(&self) -> Check {
        let arm64 = self.header().cputype == CpuType::ARM64;
        if arm64 {
            let e = self.header().cpusubtype.without_capabilities() == CpuSubtype::ARM64E;
            c(
                "Pointer authentication",
                on_off(e),
                if e { "arm64e" } else { "arm64, not arm64e" },
            )
        } else {
            c("Pointer authentication", State::NotApplicable, "not ARM64")
        }
    }

    /// Its code signature, and what that asks of the system.
    fn code_signing(&self) -> Vec<Check> {
        let mut out = Vec::new();
        // (An object has no code signature.)
        match self
            .image
            .and_then(turbonop_macho_image::ImageFile::code_signature)
        {
            Some(signature) => {
                out.extend(self.signature(&signature));
                out.extend(self.entitlements());
            }
            None if self.image.is_none() => out.push(c(
                "Code signature",
                State::NotApplicable,
                "an object: what is linked is signed",
            )),
            None => {
                out.push(c("Code signature", State::Off, "unsigned"));
                if self.exec() {
                    out.push(c("Hardened runtime", State::Off, "unsigned"));
                }
            }
        }
        out
    }

    /// What its code signature says, but its entitlements.
    fn signature(&self, signature: &turbonop_macho_image::info::CodeSignature<'_>) -> Vec<Check> {
        let mut out = Vec::new();
        let flags = signature.directory.as_ref().map_or(0, |d| d.flags);
        let adhoc = flags & code_flags::ADHOC != 0;
        out.push(c(
            "Code signature",
            if adhoc { State::Partial } else { State::On },
            if adhoc {
                "ad hoc (no identity)".to_string()
            } else {
                format!(
                    "signed{}",
                    signature
                        .directory
                        .as_ref()
                        .and_then(|d| d.team)
                        .map(|t| format!(", team {}", String::from_utf8_lossy(t)))
                        .unwrap_or_default()
                )
            },
        ));
        out.push(c(
            "Hardened runtime",
            if self.exec() {
                on_off(flags & code_flags::RUNTIME != 0)
            } else {
                State::NotApplicable
            },
            if !self.exec() {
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
        out
    }

    /// The entitlements that harden it, or that weaken it.
    fn entitlements(&self) -> Vec<Check> {
        let mut out = Vec::new();
        let ents = self
            .image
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
        out
    }

    /// Whether its code is encrypted (as the App Store's is).
    fn encrypted(&self) -> Option<Check> {
        let enc = self.macho.load_commands().iter().find(|l| {
            l.cmd == LoadCommandType::ENCRYPTION_INFO
                || l.cmd == LoadCommandType::ENCRYPTION_INFO_64
        })?;
        let id = enc
            .data
            .get(16..20)
            .map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap_or([0; 4])));
        Some(c(
            "Encrypted",
            State::Info,
            if id != 0 {
                "yes (FairPlay)"
            } else {
                "no (cryptid 0)"
            },
        ))
    }

    /// Whether its first page is kept from being used.
    fn page_zero(&self) -> Check {
        let zero = self
            .macho
            .segments()
            .iter()
            .any(|s| s.name == b"__PAGEZERO");
        c(
            "__PAGEZERO",
            on_off(zero),
            if zero {
                "null page reserved"
            } else {
                "no __PAGEZERO"
            },
        )
    }

    /// Whether a segment is both writable and executable.
    fn no_writable_code(&self) -> Check {
        let writable = |s: &&turbonop_macho::Segment<'_>| {
            use turbonop_macho::vm_protection::{VM_PROT_EXECUTE, VM_PROT_WRITE};
            s.initprot & VM_PROT_WRITE != 0 && s.initprot & VM_PROT_EXECUTE != 0
        };
        let wx: Vec<String> = self
            .macho
            .segments()
            .iter()
            .filter(writable)
            .map(|s| String::from_utf8_lossy(s.name).into_owned())
            .collect();
        if wx.is_empty() {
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
        }
    }

    /// Whether the pointers that dyld fills are read-only after.
    fn read_only_pointers(&self) -> Check {
        let named = |name: &[u8]| {
            self.macho
                .segments()
                .iter()
                .any(|s| s.name == name && s.vmsize > 0)
        };
        if named(b"__DATA_CONST") {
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
        }
    }

    /// How dyld is told what to fill.
    fn chained_fixups(&self) -> Check {
        let chained = self
            .macho
            .load_commands()
            .iter()
            .any(|l| l.cmd == LoadCommandType::DYLD_CHAINED_FIXUPS);
        c(
            "Chained fixups",
            State::Info,
            if chained {
                "LC_DYLD_CHAINED_FIXUPS"
            } else {
                "no: dyld opcodes, if any"
            },
        )
    }
}

/// Its paths to libraries that are found from the current directory.
fn relative_rpaths(image: &turbonop_macho_image::ImageFile<'_>) -> Vec<Check> {
    let mut out = Vec::new();
    for path in image.rpaths() {
        let path = String::from_utf8_lossy(path);
        if !path.starts_with(['/', '@']) {
            out.push(c(
                "RPATH",
                State::Off,
                format!("{path} (relative: found from the current directory)"),
            ));
        }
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
