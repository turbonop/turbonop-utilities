//! What is said of each format's images, built with mitigations and
//! without (testdata/hardening: see tools/hardening/build.cmd), and with
//! what says so taken out of them.

use std::collections::BTreeSet;
use std::path::Path;

use turbonop_image::AnyImage;

use super::evidence::{self, Fortify, Guard, Names};
use super::{Check, State, check};

fn read(file: &str) -> Vec<u8> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata");
    std::fs::read(root.join(file)).unwrap()
}

/// All that is said of the image in `data`.
fn all(data: &[u8]) -> Vec<Check> {
    check(&AnyImage::parse(data).unwrap()).1
}

/// What `checks` say of `name`; none if they don't.
fn said(checks: &[Check], name: &str) -> Option<State> {
    let mut of = checks.iter().filter(|c| c.name == name);
    let one = of.next().map(|c| c.state);
    assert!(of.next().is_none(), "{name} twice: {checks:?}");
    one
}

/// Fails unless `file`'s checks are as `expected`.
fn expect(file: &str, expected: &[(&str, State)]) {
    let checks = all(&read(file));
    for (name, state) in expected {
        assert_eq!(said(&checks, name), Some(*state), "{file}: {name}");
    }
}

/// `data` with each `from` in it made `to`: at least one is.
fn with(mut data: Vec<u8>, from: &[u8], to: &[u8]) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let places: Vec<usize> = memchr::memmem::find_iter(&data, from).collect();
    assert!(!places.is_empty());
    for at in places {
        data[at..at + to.len()].copy_from_slice(to);
    }
    data
}

fn u32_at(data: &[u8], at: usize) -> usize {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize
}

const CANARIES: &str = "Stack canaries";
const COOKIES: &str = "Stack cookies (/GS)";
const FORTIFIED: &str = "FORTIFY_SOURCE";
const OVERFLOW: &str = "Rust overflow checks";
const STACK_FIRST: &str = "Stack before data";

#[test]
fn elf_stripped() {
    use State::{Off, On, Unknown};
    expect(
        "hardening/guarded.so",
        &[
            (CANARIES, On),
            (FORTIFIED, On),
            ("NX stack", On),
            ("Separate code", On),
            ("RELRO", On),
        ],
    );
    expect(
        "hardening/plain.so",
        &[
            (CANARIES, Off),
            (FORTIFIED, Off),
            ("NX stack", Off),
            ("Separate code", Off),
            ("RUNPATH", Off),
        ],
    );
    // A static program's code shows its canaries; without them, nothing
    // says that it has none.
    expect(
        "hardening/guarded-static",
        &[(CANARIES, On), (FORTIFIED, Unknown)],
    );
    expect("elf/program-stripped", &[(CANARIES, Unknown)]);
    // Not stripped: its names say so.
    expect("elf/program-x86_64-linux-gnu", &[(CANARIES, Off)]);
    // Its canary routine is its own: that it is called isn't recorded.
    expect("elf/hardened-aarch64-linux-gnu", &[(CANARIES, Unknown)]);
}

#[test]
fn elf_objects() {
    use State::{NotApplicable, Off, On, Unknown};
    let object = "elf/program-x86_64-linux-gnu.o";
    expect(
        object,
        &[
            ("PIE", NotApplicable),
            ("RELRO", NotApplicable),
            ("No W+X segments", NotApplicable),
            ("No text relocations", NotApplicable),
            ("NX stack", On),
            (CANARIES, Off),
        ],
    );
    let unsaid = with(read(object), b".note.GNU-stack", b".note.GNU-other");
    assert_eq!(said(&all(&unsaid), "NX stack"), Some(Unknown));
}

/// Return addresses that are signed, in code not all of which is marked.
#[test]
fn pac_unmarked() {
    let marked = read("elf/hardened-aarch64-linux-gnu");
    assert_eq!(said(&all(&marked), "PAC"), Some(State::On));
    // GNU_PROPERTY_AARCH64_FEATURE_1_AND, 4 bytes: BTI, PAC, and GCS, made
    // BTI.
    let property = |bits| [0, 0, 0, 0xC0, 4, 0, 0, 0, bits, 0, 0, 0];
    let unmarked = with(marked, &property(7), &property(1));
    assert_eq!(said(&all(&unmarked), "PAC"), Some(State::Partial));
    let mut unsigned = unmarked;
    for sign in [[0x3F, 0x23, 0x03, 0xD5], [0x7F, 0x23, 0x03, 0xD5]] {
        for at in memchr::memmem::find_iter(&unsigned.clone(), &sign) {
            // nop
            unsigned[at..at + 4].copy_from_slice(&[0x1F, 0x20, 0x03, 0xD5]);
        }
    }
    assert_eq!(said(&all(&unsigned), "PAC"), Some(State::Off));
}

#[test]
fn macho_stripped() {
    use State::{NotApplicable, Off, On, Unknown};
    expect(
        "hardening/guarded.dylib",
        &[
            (CANARIES, On),
            (FORTIFIED, On),
            ("Hardened runtime", NotApplicable),
            ("Read-only pointers", On),
            ("No W+X segments", On),
        ],
    );
    expect(
        "hardening/plain.dylib",
        &[(CANARIES, Off), (FORTIFIED, Off), ("RPATH", Off)],
    );
    expect("four-formats/shop.macho", &[("Hardened runtime", Off)]);
    // It imports nothing, and only its exports have names.
    expect("macho/libsecond-arm64.dylib", &[(CANARIES, Unknown)]);
    // Its own functions have names too.
    expect("macho/program-arm64", &[(CANARIES, Off)]);
    expect(
        "macho/program-arm64.o",
        &[(CANARIES, Off), ("Code signature", NotApplicable)],
    );
}

#[test]
fn arc_by_its_classes() {
    let arc = |file: &str| said(&all(&read(file)), "ARC");
    assert_eq!(arc("hardening/counted.dylib"), Some(State::On));
    assert_eq!(arc("hardening/uncounted.dylib"), Some(State::Off));
    // No Objective-C.
    assert_eq!(arc("hardening/guarded.dylib"), None);
}

#[test]
fn pe_cookies() {
    // MinGW's, by what it imports.
    let mingw = read("hardening/guarded.dll");
    assert_eq!(said(&all(&mingw), COOKIES), Some(State::On));
    let other = with(mingw, b"__stack_chk_fail", b"__other_function");
    assert_eq!(said(&all(&other), COOKIES), Some(State::Unknown));
    // By its symbols, if it has them (PointerToSymbolTable and its count).
    let mut named = read("mingw/program.exe");
    assert_eq!(said(&all(&named), COOKIES), Some(State::Off));
    let header = u32_at(&named, 60);
    named[header + 12..header + 20].fill(0);
    assert_eq!(said(&all(&named), COOKIES), Some(State::Unknown));
    // Managed code.
    expect("clr/Hello.exe", &[(COOKIES, State::NotApplicable)]);
}

/// A PE image's load configuration's fields, and a section that is shared.
#[test]
fn pe_load_configuration_and_sections() {
    use turbonop_pe_image::directory::LOAD_CONFIG;
    const LOAD_FLAGS: &str = "Dependent load flags";
    const SHARED: &str = "No shared writable sections";
    let data = read("xref/xref-x64.exe");
    let checks = all(&data);
    assert_eq!(said(&checks, COOKIES), Some(State::On));
    assert_eq!(said(&checks, LOAD_FLAGS), Some(State::Info));
    assert_eq!(said(&checks, SHARED), None);
    let at = match AnyImage::parse(&data).unwrap() {
        AnyImage::Pe(pe) => {
            let directory = pe.file().data_directory(LOAD_CONFIG).unwrap();
            let rva = turbonop_core::Rva(directory.virtual_address.get());
            let at = pe.file().rva_to_offset(rva).unwrap();
            usize::try_from(at).unwrap()
        }
        _ => unreachable!("a PE image"),
    };
    let changed = |at: usize, to: &[u8]| {
        let mut data = data.clone();
        data[at..at + to.len()].copy_from_slice(to);
        all(&data)
    };
    // DependentLoadFlags: LOAD_LIBRARY_SEARCH_SYSTEM32, and another.
    let flags = |to: u16| said(&changed(at + 78, &to.to_le_bytes()), LOAD_FLAGS);
    assert_eq!(flags(0x800), Some(State::On));
    assert_eq!(flags(0x200), Some(State::Info));
    // SecurityCookie: none, though the linker counted objects with /GS.
    let none = changed(at + 88, &[0; 8]);
    assert_eq!(said(&none, COOKIES), Some(State::Partial));
    // .data's Characteristics: initialized data, read, write; and shared.
    let section = memchr::memmem::find(&data, b".data\0\0\0").unwrap();
    let shared = changed(section + 36, &0xD000_0040u32.to_le_bytes());
    assert_eq!(said(&shared, SHARED), Some(State::Off));
}

/// What only one machine has is said only of it.
#[test]
fn pe_for_arm64() {
    let data = read("mingw/program-arm64.exe");
    let checks = all(&data);
    assert_eq!(
        said(&checks, "CET shadow stack"),
        Some(State::NotApplicable)
    );
    assert_eq!(said(&checks, "PAC"), Some(State::Off));
    expect("xref/xref-x64.exe", &[("CET shadow stack", State::Off)]);
    assert_eq!(said(&all(&read("xref/xref-x64.exe")), "PAC"), None);
}

#[test]
fn wasm() {
    use State::{Off, On, Unknown};
    expect(
        "hardening/guarded.wasm",
        &[(CANARIES, On), (STACK_FIRST, On)],
    );
    expect(
        "hardening/plain.wasm",
        &[(CANARIES, Off), (STACK_FIRST, Off)],
    );
    expect(
        "hardening/unnamed.wasm",
        &[(CANARIES, Unknown), (STACK_FIRST, Unknown)],
    );
}

#[test]
fn rust_overflow_checks() {
    expect("hardening/checked.wasm", &[(OVERFLOW, State::On)]);
    expect("hardening/unchecked.wasm", &[(OVERFLOW, State::Off)]);
    // Rust, but with no panic's message.
    expect("rust/shop-x86_64-linux", &[(OVERFLOW, State::Unknown)]);
    // C.
    let c = all(&read("hardening/guarded.wasm"));
    assert_eq!(said(&c, OVERFLOW), None);
}

fn set(names: &[&'static str]) -> BTreeSet<&'static [u8]> {
    names.iter().map(|n| n.as_bytes()).collect()
}

const GUARD: Guard = Guard {
    fails: "__stack_chk_fail",
    others: &["__stack_chk_guard"],
};

#[test]
fn canaries_as_names_show_them() {
    let state = |imported: &[&'static str], defined: &[&'static str], every, imports, reads| {
        let names = Names {
            imported: set(imported),
            defined: set(defined),
            every,
            imports,
        };
        evidence::canaries(&names, &GUARD, reads).state
    };
    // It imports what only checked code calls.
    assert_eq!(state(&["__stack_chk_fail"], &[], false, true, 0), State::On);
    assert_eq!(
        state(&["__stack_chk_guard"], &[], false, true, 0),
        State::On
    );
    // It would.
    assert_eq!(state(&["puts"], &[], false, true, 0), State::Off);
    assert_eq!(state(&[], &["main"], true, false, 0), State::Off);
    // Nothing tells, or only that there is a routine.
    assert_eq!(state(&[], &["main"], false, false, 0), State::Unknown);
    assert_eq!(
        state(&[], &["__stack_chk_fail"], true, false, 0),
        State::Unknown
    );
    // Its code does.
    assert_eq!(state(&[], &[], false, false, 3), State::On);
}

#[test]
fn fortify_as_calls_show_it() {
    let how = |rust, none| Fortify {
        prefix: "_",
        functions: &["memcpy", "strcpy"],
        rust,
        none,
    };
    let state = |imported: &[&'static str], how: &Fortify<'_>| {
        let names = Names {
            imported: set(imported),
            imports: true,
            ..Names::default()
        };
        evidence::fortify(&names, how).state
    };
    let c = how(false, false);
    assert_eq!(state(&["___memcpy_chk"], &c), State::On);
    assert_eq!(state(&["___memcpy_chk", "_strcpy"], &c), State::Partial);
    assert_eq!(state(&["_memcpy"], &c), State::Off);
    assert_eq!(state(&["_puts"], &c), State::NotApplicable);
    // (The canary's routine isn't a checked call.)
    assert_eq!(state(&["___stack_chk_fail"], &c), State::NotApplicable);
    // Rust's calls have no checked variants: they say nothing of C's.
    assert_eq!(state(&["_memcpy"], &how(true, false)), State::Unknown);
    // Nor has musl.
    assert_eq!(state(&["_memcpy"], &how(false, true)), State::NotApplicable);
    // Nothing imported, and nothing named.
    let none = Names::default();
    assert_eq!(evidence::fortify(&none, &c).state, State::Unknown);
}

#[test]
fn code_that_reads_the_canary() {
    let reads = |code: &[u8], is_64| evidence::canary_reads(&[code], is_64);
    // mov rax, fs:[0x28]; sub rdx, fs:[0x28]
    let load = [0x64, 0x48, 0x8B, 0x04, 0x25, 0x28, 0, 0, 0];
    let check = [0x64, 0x48, 0x2B, 0x14, 0x25, 0x28, 0, 0, 0];
    assert_eq!(reads(&[load, check].concat(), true), 2);
    // fs:[0x30]; the same without fs; a write; cut short.
    assert_eq!(
        reads(&[0x64, 0x48, 0x8B, 0x04, 0x25, 0x30, 0, 0, 0], true),
        0
    );
    assert_eq!(reads(&load[1..], true), 0);
    assert_eq!(
        reads(&[0x64, 0x48, 0x89, 0x04, 0x25, 0x28, 0, 0, 0], true),
        0
    );
    assert_eq!(reads(&load[..8], true), 0);
    // mov eax, gs:[0x14]; mov ecx, gs:[0x14]; and mov eax, [0x14].
    assert_eq!(reads(&[0x65, 0xA1, 0x14, 0, 0, 0], false), 1);
    assert_eq!(reads(&[0x65, 0x8B, 0x0D, 0x14, 0, 0, 0], false), 1);
    assert_eq!(reads(&[0xA1, 0x14, 0, 0, 0], false), 0);
}

#[test]
fn code_that_signs_its_return_addresses() {
    let paciasp = [0x3F, 0x23, 0x03, 0xD5];
    let pacibsp = [0x7F, 0x23, 0x03, 0xD5];
    let nop = [0x1F, 0x20, 0x03, 0xD5];
    let code = [paciasp, nop, pacibsp].concat();
    assert_eq!(evidence::signed_returns(&[&code]), 2);
    assert_eq!(evidence::signed_returns(&[&nop, &[]]), 0);
    // (Only whole instructions, where they begin.)
    assert_eq!(
        evidence::signed_returns(&[&[&[0], &paciasp[..]].concat()]),
        0
    );
}

/// Each state's words, in a table and in JSON.
#[test]
fn not_known_is_said() {
    assert_eq!(State::Unknown.word(), "unknown");
    let json = serde_json::to_value(State::Unknown);
    assert_eq!(json.unwrap(), "not-known");
}
