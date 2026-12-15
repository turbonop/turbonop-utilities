//! ARM64EC's names: how a function's symbol for ARM64EC code differs from
//! its plain name, and which machines' code is ARM64EC's side of an ARM64X
//! file.
//!
//! An ARM64EC function's symbol is *mangled*: a C name gets `#` in front
//! (`#f`), a C++ function's name `$$h` after its qualified name
//! (`?f@@$$hYAXXZ`). The plain name is the one x64 code and the import
//! libraries' thunks know it by.
//!
//! Two sets of rules: [`mangle`] and [`demangle`] as `lib.exe` 14.52 applies
//! them (measured on the import libraries `lib /DEF` makes and archives
//! again: a name already mangled is left as it is), and [`llvm_mangle`] and
//! [`llvm_demangle`], LLVM's (which refuse a name already in the form they
//! make).
//!
//! # Provenance
//!
//! [`llvm_mangle`] and [`llvm_demangle`] port LLVM 24's
//! `getArm64ECMangledFunctionName` and `getArm64ECDemangledFunctionName`
//! (llvm-project `c74b358f44c3`, `llvm/lib/IR/Mangler.cpp`), Apache License
//! 2.0 with LLVM Exceptions: see LICENSE-LLVM.

use alloc::borrow::Cow;
use alloc::vec::Vec;

use crate::Machine;

/// Whether code of `machine` is ARM64EC's side of an ARM64X file: ARM64EC
/// code, and the x64 code it runs beside. (In an ARM64EC or ARM64X archive,
/// such members' symbols are indexed in `/<ECSYMBOLS>/`, not the linker
/// members.)
pub fn is_ec_machine(machine: Machine) -> bool {
    machine == Machine::ARM64EC || machine == Machine::AMD64
}

/// Where `$$h` goes in a C++ function's name: after its qualified name
/// (the first `@@`), when a function's type follows (an upper-case letter);
/// `None` for a name that isn't a function's. (A guess at what a demangler
/// would say; LLVM asks its demangler.)
pub fn insertion(name: &[u8]) -> Option<usize> {
    let at = name.windows(2).position(|w| w == b"@@")? + 2;
    name.get(at)?.is_ascii_uppercase().then_some(at)
}

/// A symbol's plain name: without the `#` in front, or a C++ name without
/// its `$$h`. Others are unchanged.
pub fn demangle(name: &[u8]) -> Cow<'_, [u8]> {
    if let Some(rest) = name.strip_prefix(b"#") {
        return Cow::Borrowed(rest);
    }
    if name.first() == Some(&b'?')
        && let Some(at) = name.windows(3).position(|w| w == b"$$h")
    {
        let mut plain = name[..at].to_vec();
        plain.extend_from_slice(&name[at + 3..]);
        return Cow::Owned(plain);
    }
    Cow::Borrowed(name)
}

/// A function's mangled name: `#` in front, or for a C++ function's name,
/// `$$h` at its [`insertion`]. A name already mangled is unchanged; `None`
/// for a C++ name that isn't a function's.
pub fn mangle(name: &[u8]) -> Option<Cow<'_, [u8]>> {
    match name.first() {
        Some(b'#') => Some(Cow::Borrowed(name)),
        Some(b'?') => {
            if name.windows(3).any(|w| w == b"$$h") {
                return Some(Cow::Borrowed(name));
            }
            let at = insertion(name)?;
            Some(Cow::Owned([&name[..at], b"$$h", &name[at..]].concat()))
        }
        _ => {
            let mut mangled = Vec::with_capacity(1 + name.len());
            mangled.push(b'#');
            mangled.extend_from_slice(name);
            Some(Cow::Owned(mangled))
        }
    }
}

/// LLVM's `getArm64ECMangledFunctionName`, with `insertion` finding where
/// `$$h` goes in a C++ name (LLVM asks its demangler; [`insertion`] is a
/// stand-in). `None` for a name already mangled, or a C++ name `insertion`
/// finds no place in.
pub fn llvm_mangle(name: &[u8], insertion: &dyn Fn(&[u8]) -> Option<usize>) -> Option<Vec<u8>> {
    if name.first() != Some(&b'?') {
        if name.first() == Some(&b'#') {
            return None;
        }
        return Some([b"#", name].concat());
    }
    if name.windows(3).any(|w| w == b"$$h") {
        return None;
    }
    let at = insertion(name)?;
    Some([&name[..at], b"$$h", &name[at..]].concat())
}

/// LLVM's `getArm64ECDemangledFunctionName`: `None` for a name that isn't
/// mangled.
pub fn llvm_demangle(name: &[u8]) -> Option<Vec<u8>> {
    if let Some(rest) = name.strip_prefix(b"#") {
        return Some(rest.to_vec());
    }
    if name.first() != Some(&b'?') {
        return None;
    }
    let at = name.windows(3).position(|w| w == b"$$h")?;
    let rest = &name[at + 3..];
    if rest.is_empty() {
        return None;
    }
    Some([&name[..at], rest].concat())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lib_exe_names() {
        assert_eq!(&*demangle(b"#f"), b"f");
        assert_eq!(&*demangle(b"?f@@$$hYAXXZ"), b"?f@@YAXXZ");
        assert_eq!(&*demangle(b"plain"), b"plain");
        assert_eq!(&*demangle(b"?no_h@@YAXXZ"), b"?no_h@@YAXXZ");
        assert_eq!(mangle(b"f").as_deref(), Some(&b"#f"[..]));
        assert_eq!(mangle(b"#f").as_deref(), Some(&b"#f"[..]));
        assert_eq!(mangle(b"?f@@YAXXZ").as_deref(), Some(&b"?f@@$$hYAXXZ"[..]));
        assert_eq!(
            mangle(b"?f@@$$hYAXXZ").as_deref(),
            Some(&b"?f@@$$hYAXXZ"[..])
        );
        assert_eq!(
            mangle(b"?m@C@@QEAAXXZ").as_deref(),
            Some(&b"?m@C@@$$hQEAAXXZ"[..])
        );
        assert_eq!(mangle(b"?v@@3HA"), None);
        assert_eq!(mangle(b"?broken"), None);
        assert!(is_ec_machine(Machine::AMD64) && is_ec_machine(Machine::ARM64EC));
        assert!(!is_ec_machine(Machine::I386) && !is_ec_machine(Machine::ARM64));
    }

    #[test]
    fn llvm_names() {
        assert_eq!(llvm_mangle(b"f", &insertion).as_deref(), Some(&b"#f"[..]));
        assert_eq!(llvm_mangle(b"#f", &insertion), None);
        assert_eq!(
            llvm_mangle(b"?f@@YAXXZ", &insertion).as_deref(),
            Some(&b"?f@@$$hYAXXZ"[..])
        );
        assert_eq!(llvm_mangle(b"?f@@$$hYAXXZ", &insertion), None);
        assert_eq!(llvm_mangle(b"?v@@3HA", &insertion), None);
        assert_eq!(llvm_demangle(b"#f").as_deref(), Some(&b"f"[..]));
        assert_eq!(
            llvm_demangle(b"?f@@$$hYAXXZ").as_deref(),
            Some(&b"?f@@YAXXZ"[..])
        );
        assert_eq!(llvm_demangle(b"?f@@$$h"), None);
        assert_eq!(llvm_demangle(b"plain"), None);
        assert_eq!(llvm_demangle(b"?f@@YAXXZ"), None);
    }
}
