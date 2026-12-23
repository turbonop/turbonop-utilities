//! Symbols' names, as each source shows them.

use turbonop_demangle::itanium::Demangler;

use crate::crates::Crates;
use crate::sources::Source;

/// A name as the symbol table has it, and the address of what has it, if
/// that is known.
pub(crate) type Raw<'d> = (&'d [u8], Option<u64>);

/// The fewest names worth another thread.
const MIN_NAMES: usize = 1024;

/// Each of `names` as `source` shows it: demangled (short for `symbols`),
/// as it is, or its crate. On every core: demangling is most of the time a
/// big program's symbols take.
pub(crate) fn shown(names: &[Raw<'_>], source: Source, crates: &Crates) -> Vec<String> {
    turbonop_par::map_chunks(names, MIN_NAMES, |names| {
        let mut demangler = Demangler::new();
        let mut buf = String::new();
        names
            .iter()
            .map(|&name| shown_one(name, source, crates, &mut demangler, &mut buf))
            .collect()
    })
}

/// One name of [`shown`]; `buf` is for its use.
pub(crate) fn shown_one(
    (raw, address): Raw<'_>,
    source: Source,
    crates: &Crates,
    demangler: &mut Demangler,
    buf: &mut String,
) -> String {
    let raw = String::from_utf8_lossy(raw);
    buf.clear();
    let demangled = match source {
        Source::Symbols => demangler.demangle_short_into(&raw, buf),
        Source::FullSymbols | Source::Crates | Source::CrateOrigins => {
            demangler.demangle_symbol_into(&raw, buf)
        }
        _ => false,
    };
    let name: &str = if demangled { buf } else { &raw };
    source
        .is_crates()
        .then(|| crates.label(source, name, Some(&raw), address))
        .flatten()
        .unwrap_or_else(|| name.to_string())
}
