//! `/GUARD:EHCONT` and the objects not compiled for it. An object compiled
//! with `/guard:ehcont` lists where exceptions may continue (its
//! `.gehcont$y`); of any other, the linker can only look at the unwind
//! information (`.xdata`), as link.exe 14.52 does (found by probing it):
//!
//! - A function of its own section (a COMDAT: `/Gy`) with `__except` blocks:
//!   every address in the object's code its scope table gives is listed, the
//!   blocks among them (LNK4291, once for the object). With `__finally`
//!   alone, nothing is.
//! - Anything else that might continue somewhere: C++ exception handling
//!   whose tables give addresses in the object's code, and the unwind
//!   information of several functions in one section, but for functions whose
//!   handler has no table. There, the object is refused (LNK2047), unless
//!   `/FORCE:GUARDEHCONT` is given: then it lists nothing.

use crate::object::{Object, Section, SymbolKind, scn};

/// `@feat.00`'s bit of an object compiled with `/guard:ehcont`.
const COMPILED_FOR_IT: u32 = 0x4000;

/// Where the fields of a scope table are: the count after the handler's
/// address, then the scopes (begin, end, handler, target), each field 4
/// bytes. A scope's target is given only for an `__except` block.
const SCOPES: u32 = 8;
const SCOPE_SIZE: u32 = 16;
const SCOPE_TARGET: u32 = 12;

/// What an object's unwind information comes to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Continuations {
    /// Nothing to list: it was compiled for it, or no exception continues in
    /// it.
    None,
    /// These (a symbol's index and an offset from it), perhaps not all of
    /// them places an exception continues.
    Perhaps(Vec<(u32, u32)>),
    /// It can't be told.
    Unknown,
}

/// What `object`'s unwind information comes to, of its sections `in_image`.
pub(crate) fn of(object: &Object, in_image: &dyn Fn(u32) -> bool) -> Continuations {
    if object.feat_00.is_some_and(|f| f & COMPILED_FOR_IT != 0) {
        return Continuations::None;
    }
    let mut perhaps = Vec::new();
    for (s, section) in object.sections.iter().enumerate() {
        if section.name(object).starts_with(b".xdata") && in_image(crate::n32(s)) {
            match of_section(object, section) {
                Continuations::None => {}
                Continuations::Perhaps(more) => perhaps.extend(more),
                Continuations::Unknown => return Continuations::Unknown,
            }
        }
    }
    if perhaps.is_empty() {
        Continuations::None
    } else {
        Continuations::Perhaps(perhaps)
    }
}

/// What one section of unwind information comes to.
fn of_section(object: &Object, section: &Section) -> Continuations {
    let relocations = section.relocations(object);
    let scoped = relocations
        .iter()
        .find(|r| has_scope_table(name(object, r.symbol_table_index.get())));
    if section.comdat.is_none() {
        // (A handler with no table, alone: the compiler's check of the
        // security cookie, an assembler's use of the system's handler.)
        let known = relocations.iter().all(|r| {
            let name = name(object, r.symbol_table_index.get());
            name == b"__C_specific_handler" || name == b"__GSHandlerCheck"
        });
        return if known {
            Continuations::None
        } else {
            Continuations::Unknown
        };
    }
    let in_code: Vec<(u32, u32)> = relocations
        .iter()
        .filter(|r| is_code(object, r.symbol_table_index.get()))
        .map(|r| {
            let by = addend(object, section, r.virtual_address.get());
            (r.symbol_table_index.get(), by)
        })
        .collect();
    let Some(handler) = scoped.map(|r| r.virtual_address.get()) else {
        return if in_code.is_empty() {
            Continuations::None
        } else {
            Continuations::Unknown
        };
    };
    let excepts = relocations.iter().any(|r| {
        let at = r.virtual_address.get();
        at.checked_sub(handler + SCOPES)
            .is_some_and(|at| at % SCOPE_SIZE == SCOPE_TARGET)
    });
    if excepts {
        Continuations::Perhaps(in_code)
    } else {
        Continuations::None
    }
}

/// Whether a handler has a table of scopes after it.
fn has_scope_table(handler: &[u8]) -> bool {
    handler == b"__C_specific_handler" || handler == b"__GSHandlerCheck_SEH"
}

/// Symbol `k`'s name.
fn name(object: &Object, k: u32) -> &[u8] {
    object
        .symbols
        .get(k as usize)
        .map_or(b"", |s| s.name(object))
}

/// Whether symbol `k` is in code the object has.
fn is_code(object: &Object, k: u32) -> bool {
    let Some(SymbolKind::Defined { section, .. } | SymbolKind::Local { section, .. }) =
        object.symbols.get(k as usize).map(|s| s.kind)
    else {
        return false;
    };
    object
        .sections
        .get(section as usize)
        .is_some_and(|s| s.characteristics & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0)
}

/// What the field a relocation at `at` fills holds: the offset from the
/// symbol.
fn addend(object: &Object, section: &Section, at: u32) -> u32 {
    section
        .data(object)
        .get(at as usize..)
        .and_then(|b| b.first_chunk::<4>())
        .map_or(0, |b| u32::from_le_bytes(*b))
}
