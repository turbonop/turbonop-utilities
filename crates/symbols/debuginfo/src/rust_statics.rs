//! Which of an ELF image's Rust units its statics are of, where the units
//! don't name them: built with line tables only, a unit's debug information
//! has its functions, but no variable, not even one that is `pub`.
//!
//! The symbol table says it, in two ways:
//!
//! - rustc names each object after its codegen unit
//!   (`shop.ecf33b7d64d69b51-cgu.0`), linkers keep that name (`STT_FILE`)
//!   for every object they link, and the unit's own name ends in it. A
//!   static is compiled in the crate that defines it, which its mangled
//!   name says: if only one object of that crate is in the image, it is
//!   that one's.
//! - A local symbol is of the object whose name is before it.
//!
//! Of several objects, a global static may be any's, even one that has no
//! debug information (one of statics only has none): nothing is said of it.

use turbonop_elf::{Elf, SymbolBinding, SymbolType};
use turbonop_hash::Map as HashMap;

use crate::Contribution;

/// The crate a symbol is of, as its mangled name says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Crate<'a> {
    name: &'a [u8],
    /// Its stable ID; a legacy name has none.
    id: Option<u64>,
}

/// What the symbol table says of one crate's objects.
#[derive(Clone, Copy)]
enum Objects<'a> {
    /// The only one's name.
    One(&'a [u8]),
    Several,
}

impl<'a> Objects<'a> {
    fn and(self, object: &'a [u8]) -> Self {
        match self {
            Self::One(name) if name == object => self,
            _ => Self::Several,
        }
    }
}

/// The statics of `elf`, a linked image, whose unit is known, by address:
/// each contributed by its unit, the index of its name in `compilands`.
pub fn statics<'n>(elf: &Elf<'_>, compilands: impl Iterator<Item = &'n str>) -> Vec<Contribution> {
    // (Two units of one name: neither.)
    let mut units: HashMap<&[u8], Option<u32>> = HashMap::default();
    for (i, name) in (0u32..).zip(compilands) {
        let Some(object) = unit_object(name) else {
            continue;
        };
        units
            .entry(object.as_bytes())
            .and_modify(|u| *u = None)
            .or_insert(Some(i));
    }
    if units.is_empty() {
        return Vec::new();
    }
    let symbols = elf.symbols();
    let mut by_id: HashMap<(&[u8], u64), Objects<'_>> = HashMap::default();
    let mut by_name: HashMap<&[u8], Objects<'_>> = HashMap::default();
    let mut last_file = None;
    for s in symbols.iter().filter(|s| s.kind == SymbolType::FILE) {
        last_file = Some(s.index);
        if let Some((name, id)) = object_crate(s.name) {
            let one = Objects::One(s.name);
            by_id
                .entry((name, id))
                .and_modify(|o| *o = o.and(s.name))
                .or_insert(one);
            by_name
                .entry(name)
                .and_modify(|o| *o = o.and(s.name))
                .or_insert(one);
        }
    }
    let mut found: Vec<(u64, u64, Option<u32>)> = Vec::new();
    // The object the local symbols are of, but for the last one's: symbols
    // the linker made local (a version script's) are after them, or, GNU
    // ld's, after a name that is empty.
    let mut file: Option<&[u8]> = None;
    for s in &symbols {
        if s.kind == SymbolType::FILE {
            file = Some(s.name).filter(|n| Some(s.index) != last_file && !n.is_empty());
            continue;
        }
        // (A special index is no section's.)
        let is_defined = s.shndx != 0 && elf.sections().get(s.shndx as usize).is_some();
        if s.kind != SymbolType::OBJECT || s.size == 0 || !is_defined {
            continue;
        }
        let Some(of) = crate_of(s.name) else { continue };
        let only = match of.id {
            Some(id) => by_id.get(&(of.name, id)),
            None => by_name.get(of.name),
        };
        let is_local = s.bind == SymbolBinding::LOCAL;
        let object = match (file.filter(|_| is_local), only) {
            (Some(file), _) => object_crate(file)
                .filter(|&(name, id)| name == of.name && of.id.is_none_or(|i| i == id))
                .map(|_| file),
            (None, Some(Objects::One(object))) => Some(*object),
            (None, _) => None,
        };
        let unit = object.and_then(|o| units.get(o).copied().flatten());
        found.push((s.value, s.size, unit));
    }
    // (Of one address, what all its names say.)
    found.sort_unstable();
    found
        .chunk_by(|a, b| a.0 == b.0)
        .filter_map(|names| {
            let &(addr, size, unit) = names.last()?;
            let compiland = unit.filter(|_| names.iter().all(|n| n.2 == unit))?;
            Some(Contribution {
                addr,
                size,
                compiland,
                characteristics: 0,
            })
        })
        .collect()
}

/// The object of the unit `name`: what follows the source's path and `@`
/// (`src/lib.rs/@/shop.ecf33b7d64d69b51-cgu.0`; with backslashes, compiled
/// on Windows).
fn unit_object(name: &str) -> Option<&str> {
    let (source, object) = name.rsplit_once('@')?;
    let after = object.strip_prefix(['/', '\\'])?;
    source.ends_with(['/', '\\']).then_some(after)
}

/// The crate, and its stable ID, of an object rustc named: `shop` and
/// 0xecf33b7d64d69b51, of `shop.ecf33b7d64d69b51-cgu.0`.
fn object_crate(object: &[u8]) -> Option<(&[u8], u64)> {
    let dot = object.iter().position(|&b| b == b'.')?;
    let (name, rest) = (&object[..dot], &object[dot + 1..]);
    let dash = rest.iter().position(|&b| b == b'-')?;
    let id = hexadecimal(&rest[..dash])?;
    let number = rest[dash..].strip_prefix(b"-cgu.")?;
    let is_number = !number.is_empty() && number.iter().all(u8::is_ascii_digit);
    (!name.is_empty() && is_number).then_some((name, id))
}

fn hexadecimal(digits: &[u8]) -> Option<u64> {
    let is_id = (1..=16).contains(&digits.len())
        && digits
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let text = std::str::from_utf8(digits).ok().filter(|_| is_id)?;
    u64::from_str_radix(text, 16).ok()
}

/// The crate that defines what `symbol` names, if it is a path of modules
/// (and functions) alone, as a static's is unless it is in an impl.
fn crate_of(symbol: &[u8]) -> Option<Crate<'_>> {
    if let Some(path) = symbol.strip_prefix(b"_R") {
        return v0_crate(path);
    }
    // `_ZN`, a length and a name for each of the path, `17h` and a hash,
    // `E`.
    let mut path = symbol.strip_prefix(b"_ZN")?.strip_suffix(b"E")?;
    let (name, rest) = identifier(path)?;
    path = rest;
    let mut last = None;
    while !path.is_empty() {
        let (part, rest) = identifier(path)?;
        (last, path) = (Some(part), rest);
    }
    let hash = last?.strip_prefix(b"h")?;
    (hash.len() == 16 && hexadecimal(hash).is_some()).then_some(Crate { name, id: None })
}

/// The same, of a v0 name past its `_R`.
fn v0_crate(mut path: &[u8]) -> Option<Crate<'_>> {
    let mut depth = 0usize;
    while let [b'N', namespace, rest @ ..] = path {
        if !namespace.is_ascii_alphabetic() {
            return None;
        }
        depth += 1;
        path = rest;
    }
    let (id, rest) = disambiguator(path.strip_prefix(b"C")?)?;
    let (name, mut rest) = identifier(rest.strip_prefix(b"u").unwrap_or(rest))?;
    for _ in 0..depth {
        let (_, after) = disambiguator(rest)?;
        (_, rest) = identifier(after.strip_prefix(b"u").unwrap_or(after))?;
    }
    (depth > 0 && rest.is_empty()).then_some(Crate { name, id: Some(id) })
}

/// `s`, a number in base 62, and `_`: that number and 2 (`s_` is 1); 0 if
/// there is none. And what is after it.
fn disambiguator(path: &[u8]) -> Option<(u64, &[u8])> {
    let Some(mut rest) = path.strip_prefix(b"s") else {
        return Some((0, path));
    };
    if let Some(rest) = rest.strip_prefix(b"_") {
        return Some((1, rest));
    }
    let mut n = 0u64;
    loop {
        let (&digit, after) = rest.split_first()?;
        rest = after;
        let digit = match digit {
            b'_' => return Some((n.checked_add(2)?, rest)),
            b'0'..=b'9' => digit - b'0',
            b'a'..=b'z' => digit - b'a' + 10,
            b'A'..=b'Z' => digit - b'A' + 36,
            _ => return None,
        };
        n = n.checked_mul(62)?.checked_add(u64::from(digit))?;
    }
}

/// A length, perhaps `_`, and as many bytes; and what is after them.
fn identifier(path: &[u8]) -> Option<(&[u8], &[u8])> {
    let digits = path.iter().take_while(|b| b.is_ascii_digit()).count();
    let (length, rest) = path.split_at(digits);
    let length: usize = std::str::from_utf8(length).ok()?.parse().ok()?;
    let name = rest.strip_prefix(b"_").unwrap_or(rest);
    name.split_at_checked(length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crates_of_names() {
        let named = |name: &'static str, id| {
            Some(Crate {
                name: name.as_bytes(),
                id,
            })
        };
        let shop = named("shop", Some(0xecf3_3b7d_64d6_9b51));
        assert_eq!(crate_of(b"_RNvNtCsklhmb5y0CPt_4shop1a5TABLE"), shop);
        assert_eq!(crate_of(b"_RNvCsklhmb5y0CPt_4shop5TABLE"), shop);
        assert_eq!(
            crate_of(b"_RNvNvCsklhmb5y0CPt_4shops_5countu5_a_bc"),
            None,
            "cut short"
        );
        assert_eq!(crate_of(b"_RNvC4shop5TABLE"), named("shop", Some(0)));
        assert_eq!(crate_of(b"_RNvCs_4shop5TABLE"), named("shop", Some(1)));
        // (An impl's, a generic function's, and a crate alone.)
        assert_eq!(crate_of(b"_RNvNvMs6_NtCs1_4core4task5Waker6VTABLE"), None);
        assert_eq!(crate_of(b"_RINvCs1_4shop1fmE"), None);
        assert_eq!(crate_of(b"_RCs1_4shop"), None);
        assert_eq!(
            crate_of(b"_ZN4shop1a5TABLE17h0123456789abcdefE"),
            named("shop", None)
        );
        // (C++'s.)
        assert_eq!(crate_of(b"_ZN4shop1a5TABLEE"), None);
        for cut in [
            "_R",
            "_RN",
            "_RNv",
            "_RNvCs",
            "_RNvCsZZZZZZZZZZZZZZ_1a1b",
            "_ZN",
            "_ZNE",
        ] {
            assert_eq!(crate_of(cut.as_bytes()), None, "{cut}");
        }
        assert_eq!(crate_of(b"_ZN99999999999999999999999shopE"), None);
    }

    #[test]
    fn objects_of_units() {
        let object = Some("shop.1-cgu.0");
        assert_eq!(unit_object("src/lib.rs/@/shop.1-cgu.0"), object);
        assert_eq!(unit_object(r".\src\lib.rs\@\shop.1-cgu.0"), object);
        for other in ["", "@", "/@", "a@b.c", "a/@b", "main.c"] {
            assert_eq!(unit_object(other), None, "{other}");
        }
    }

    #[test]
    fn crates_of_objects() {
        let shop = Some((&b"shop"[..], 0xecf3_3b7d_64d6_9b51));
        assert_eq!(object_crate(b"shop.ecf33b7d64d69b51-cgu.0"), shop);
        assert_eq!(object_crate(b"shop.ecf33b7d64d69b51-cgu.12"), shop);
        for other in [
            "shop.c",
            "shop.ecf33b7d64d69b51",
            "shop.ecf33b7d64d69b51-cgu.",
            "shop.ecf33b7d64d69b51-cgu.0.llvm",
            "shop.+cf33b7d64d69b51-cgu.0",
            ".1-cgu.0",
            "",
        ] {
            assert_eq!(object_crate(other.as_bytes()), None, "{other}");
        }
    }
}
