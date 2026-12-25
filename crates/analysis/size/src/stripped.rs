//! What the sources that name symbols say of an image without a symbol
//! table or debug information (see [`turbonop_program_model::inferred`]).

use turbonop_image::{AnyImage, Arch, ImageView as _};

use crate::crates::Crates;
use crate::sources::Source;
use turbonop_program_model::symbols::{Symbol, SymbolKind};

/// The symbols of an image without debug information, as
/// [`turbonop_program_model::symbols::build`] gives them.
fn symbols(image: &AnyImage<'_>) -> Vec<Symbol> {
    let none = turbonop_debuginfo::DebugInfo::none(image);
    turbonop_program_model::model::model(image, &none)
        .and_then(|m| turbonop_program_model::symbols::build(image, &none, &m))
        .unwrap_or_default()
}

/// What `source` (one that names symbols) labels the stripped image `data`
/// with: each symbol's start, end, and name (or crate, one of `crates`).
pub(crate) fn labels(data: &[u8], source: Source, crates: &Crates) -> Vec<(u64, u64, String)> {
    let Ok(image) = AnyImage::parse(data) else {
        return Vec::new();
    };
    labels_of(&image, &symbols(&image), source, crates)
}

/// [`labels`], of `image`, whose symbols are `symbols`.
fn labels_of(
    image: &AnyImage<'_>,
    symbols: &[Symbol],
    source: Source,
    crates: &Crates,
) -> Vec<(u64, u64, String)> {
    let named = image.symbols();
    let mut raw: turbonop_hash::Map<u64, &[u8]> = turbonop_hash::Map::default();
    for s in &named {
        raw.entry(s.address).or_insert(s.name);
    }
    let mut demangler = turbonop_demangle::itanium::Demangler::new();
    let mut buf = String::new();
    symbols
        .iter()
        .filter(|s| s.size.vm > 0)
        .map(|s| {
            let name = match raw.get(&s.addr) {
                Some(raw) if s.kind == SymbolKind::Public => {
                    let at = Some(s.addr);
                    crate::naming::shown_one((*raw, at), source, crates, &mut demangler, &mut buf)
                }
                _ if source.is_crates() => crates
                    .label(source, &s.name, None, Some(s.addr))
                    .unwrap_or_else(|| s.name.clone()),
                _ => s.name.clone(),
            };
            (s.addr, s.addr.saturating_add(s.size.vm), name)
        })
        .collect()
}

/// The address `name` is, if it is one (`0x1400012a0`), as a format's
/// functions are found by where they begin too.
pub(crate) fn address(name: &str) -> Option<u64> {
    let digits = name.strip_prefix("0x")?;
    // (`from_str_radix` would take a sign.)
    let all = digits.bytes().all(|b| b.is_ascii_hexdigit());
    all.then(|| u64::from_str_radix(digits, 16).ok())?
}

/// The function `name` (an export's, or `sub_1400012a0`) of the stripped
/// ELF or Mach-O image `data`, to disassemble; or the one that begins at the
/// address `name` is (see [`address`]).
///
/// # Errors
///
/// If no function has the name, or several could.
pub(crate) fn function<'d>(
    data: &'d [u8],
    name: &str,
) -> Result<turbonop_listing::disasm::Function<'d>, String> {
    let none = || format!("no function named '{name}'");
    let image = AnyImage::parse(data).map_err(|e| e.to_string())?;
    if image.kind() != turbonop_image::FileType::Linked {
        return Err(none());
    }
    let sections = image.sections();
    let code = |at: u64| {
        sections
            .iter()
            .any(|s| s.contains(at) && s.flags.contains(turbonop_image::SectionFlags::CODE))
    };
    let mut names: Vec<(u64, String)> = Vec::new();
    let mut found = None;
    let at = address(name);
    let mut alone = turbonop_program_model::lookup::Lookup::new(name);
    let symbols = symbols(&image);
    // (In full, then as short as the symbols source's.)
    for source in [Source::FullSymbols, Source::Symbols, Source::RawSymbols] {
        for (start, end, label) in labels_of(&image, &symbols, source, &Crates::default()) {
            if code(start) {
                if label == name || label.strip_prefix('_') == Some(name) || at == Some(start) {
                    found.get_or_insert((start, end));
                } else if source == Source::FullSymbols {
                    alone.offer(start, &label, || (start, end));
                }
            }
            if source == Source::Symbols {
                names.push((start, label));
            }
        }
    }
    let (start, end) = match found {
        Some(f) => f,
        None => alone.take().map_err(|e| e.describe("function"))?,
    };
    let code = image.bytes_at(start, end - start).ok_or_else(none)?;
    let shown = names
        .iter()
        .find(|n| n.0 == start)
        .map_or_else(|| name.to_string(), |n| n.1.clone());
    let arch = image.arch();
    let elf = image.elf();
    Ok(turbonop_listing::disasm::Function {
        name: shown,
        isa: arch,
        // (As the image's symbols, or how its functions are reached, say.)
        thumb: turbonop_image::ThumbCode::of(&image).at(start),
        data: None,
        address: start,
        code,
        symbols: names.into_iter().map(|(a, n)| (a, n.into())).collect(),
        riscv_arch: elf.and_then(|e| e.riscv_arch().map(str::to_string)),
        big_endian: image.endian() == turbonop_core::Endian::Big,
        mips_flags: elf
            .filter(|_| matches!(arch, Arch::Mips | Arch::Mips64))
            .map_or(0, |e| e.header().flags),
    })
}
