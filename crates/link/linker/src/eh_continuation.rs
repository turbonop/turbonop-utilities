//! `/GUARD:EHCONT` and the objects not compiled for it. An object compiled
//! with `/guard:ehcont` lists where exceptions may continue (its
//! `.gehcont$y`); of any other, the linker can only look at the unwind
//! information (`.xdata`), as link.exe 14.52 does (found by probing it):
//!
//! - A function of its own section (a COMDAT: `/Gy`) with `__except` blocks:
//!   every address in the object's code its scope table gives is listed, the
//!   blocks among them (LNK4291, once for the object). With `__finally`
//!   alone, nothing is. The bounds of a chained part of a function are listed
//!   so too (though no exception continues there).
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

/// Where an object's unwind information says exceptions may continue, of an
/// object not compiled to list it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Continuations {
    /// These (a symbol's index and an offset from it), perhaps not all of
    /// them places an exception continues.
    pub(crate) perhaps: Vec<(u32, u32)>,
    /// And elsewhere, which can't be told.
    pub(crate) unknown: bool,
}

/// What `object`'s unwind information comes to, of its sections `in_image`.
pub(crate) fn of(object: &Object, in_image: &dyn Fn(u32) -> bool) -> Continuations {
    let mut found = Continuations::default();
    if object.feat_00.is_some_and(|f| f & COMPILED_FOR_IT != 0) {
        return found;
    }
    for (s, section) in object.sections.iter().enumerate() {
        if section.name(object).starts_with(b".xdata") && in_image(crate::n32(s)) {
            match of_section(object, section) {
                Some(more) => found.perhaps.extend(more),
                None => found.unknown = true,
            }
        }
    }
    found
}

/// What one section of unwind information comes to: `None` if it can't be
/// told.
fn of_section(object: &Object, section: &Section) -> Option<Vec<(u32, u32)>> {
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
        return known.then(Vec::new);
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
        return (in_code.is_empty() || is_chained(object, section)).then_some(in_code);
    };
    let excepts = relocations.iter().any(|r| {
        let at = r.virtual_address.get();
        at.checked_sub(handler + SCOPES)
            .is_some_and(|at| at % SCOPE_SIZE == SCOPE_TARGET)
    });
    Some(if excepts { in_code } else { Vec::new() })
}

/// Whether a section is the unwind information of a part of a function
/// chained to the rest's: after its unwind codes, the address where the part
/// begins, where it ends, and of the information it continues.
fn is_chained(object: &Object, section: &Section) -> bool {
    /// The flag, with the version (1 or 2) in the bits below it.
    const CHAINED: u8 = 4 << 3;
    let &[version_and_flags, _, codes, _, ..] = section.data(object) else {
        return false;
    };
    let parts = 4 + 2 * u32::from(codes).next_multiple_of(2);
    version_and_flags & CHAINED != 0
        && section
            .relocations(object)
            .iter()
            .map(|r| r.virtual_address.get())
            .eq([parts, parts + 4, parts + 8])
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
