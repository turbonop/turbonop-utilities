//! The symbols of Control Flow Guard's tables, which the linker defines.

use super::file::FileKind;

/// What the `__guard_*` symbols link.exe defines are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardSymbol {
    /// A table's address (0 functions, 1 imports, 2 long jumps, 3 EH
    /// continuations; 0 if it is empty).
    Table(u8),
    /// A table's count of entries.
    Count(u8),
    /// `__guard_flags`.
    Flags,
}

impl GuardSymbol {
    /// The symbol a name is, with `/GUARD`'s tables.
    pub fn of(name: &[u8]) -> Option<GuardSymbol> {
        Some(match name {
            b"__guard_fids_table" => GuardSymbol::Table(0),
            b"__guard_fids_count" => GuardSymbol::Count(0),
            b"__guard_iat_table" => GuardSymbol::Table(1),
            b"__guard_iat_count" => GuardSymbol::Count(1),
            b"__guard_longjmp_table" => GuardSymbol::Table(2),
            b"__guard_longjmp_count" => GuardSymbol::Count(2),
            b"__guard_eh_cont_table" => GuardSymbol::Table(3),
            b"__guard_eh_cont_count" => GuardSymbol::Count(3),
            b"__guard_flags" => GuardSymbol::Flags,
            _ => return None,
        })
    }
}

/// Whether the image is "instrumented": an object was compiled with
/// `/guard:cf`, or the image has exports (link.exe's own object of them,
/// the `.exp`, says it was).
pub fn instrumented(config: &crate::config::Config, files: &[crate::resolve::File]) -> bool {
    !config.exports.is_empty()
        || config.def.is_some()
        || files
            .iter()
            .any(|f| matches!(&f.kind, FileKind::Object { object, .. } if object.is_guarded()))
}
