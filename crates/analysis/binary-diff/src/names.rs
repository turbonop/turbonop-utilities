//! Names for addresses in an image, for `diff`: from its debug information
//! (found as every command finds it, or given), its own symbol table, or a
//! linker map (link.exe's `/MAP` format, or turbonop-link's: `rva  name
//! file`).

use std::path::Path;

use turbonop_image::{FileType, ImageView, SymbolSource};
use turbonop_program::Program;
use turbonop_program_model::symbols::SymbolKind;

/// One named address range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Named {
    /// Its address (a PE image's: relative to its base).
    pub address: u64,
    /// Its size (to the next name's address in its section if not known).
    pub size: u64,
    pub name: String,
    /// Whether the size is the debug information's (else it runs to the
    /// next name, or to its section's end).
    pub sized: bool,
    /// The object (or source file) it is of, one of [`Names::objects`].
    pub object: Option<u32>,
}

/// A name as read: its address, its size (0: not known), itself, and its
/// object.
type Raw = (u64, u64, String, Option<u32>);

/// An image's names, by address.
#[derive(Clone, Debug, Default)]
pub(crate) struct Names {
    /// Sorted by address (and then name).
    pub list: Vec<Named>,
    /// Where they came from ("the PDB", "the map", "none").
    pub source: String,
    /// The PDB's section contributions, by address: (address, size, key),
    /// the key the contributing module's name and the contribution's
    /// ordinal among that module's (alike in two links of the same inputs,
    /// however laid out).
    pub contribs: Vec<(u64, u64, String)>,
    /// The name of each object (or source file) there is, without the
    /// folders it is in, which another build has elsewhere.
    pub objects: Vec<String>,
}

impl Names {
    /// The name of the object `n` is of, if that is known.
    pub fn object(&self, n: &Named) -> Option<&str> {
        self.objects.get(n.object? as usize).map(String::as_str)
    }

    /// The name holding `address`, and how far into it.
    pub fn at(&self, address: u64) -> Option<(&Named, u64)> {
        let i = self.list.partition_point(|n| n.address <= address);
        let n = self.list.get(i.checked_sub(1)?)?;
        let into = address - n.address;
        // (A name of unknown or zero size holds what follows it, up to the
        // next.)
        (into < n.size.max(1) || n.size == 0).then_some((n, into))
    }

    /// Every name at the start of what holds `address` (folded names share
    /// an address), and how far into it `address` is.
    pub fn all_at(&self, address: u64) -> Option<(Vec<&str>, u64)> {
        let (first, off) = self.at(address)?;
        let start = first.address;
        let from = self.list.partition_point(|n| n.address < start);
        let names = self.list[from..]
            .iter()
            .take_while(|n| n.address == start)
            .map(|n| n.name.as_str())
            .collect();
        Some((names, off))
    }

    /// `address` as `name+offset`; past a name's end, as `name~offset`
    /// from the nearest name before it (the same in both images if what is
    /// between is); before every name, as itself.
    pub fn describe(&self, address: u64) -> String {
        match self.at(address) {
            Some((n, 0)) => n.name.clone(),
            Some((n, off)) => format!("{}+{off:#x}", n.name),
            None => {
                let i = self.list.partition_point(|n| n.address <= address);
                match i.checked_sub(1).and_then(|i| self.list.get(i)) {
                    Some(n) => format!("{}~{:#x}", n.name, address - n.address),
                    None => format!("{address:#x}"),
                }
            }
        }
    }

    /// Only the names `keep` holds (those both images have, so that each
    /// describes the other's addresses alike), sizes not known running to
    /// the next of them (or to the end of the section, of `sections`).
    pub fn restricted(&self, keep: &turbonop_hash::Set<&str>, sections: &[(u64, u64)]) -> Names {
        let kept: Vec<&Named> = self
            .list
            .iter()
            .filter(|n| keep.contains(n.name.as_str()))
            .collect();
        let mut list = Vec::with_capacity(kept.len());
        // (The next name past each address: from the last.)
        let mut next: Option<u64> = None;
        for (i, n) in kept.iter().enumerate().rev() {
            if let Some(after) = kept.get(i + 1)
                && after.address > n.address
            {
                next = Some(after.address);
            }
            let size = if n.sized {
                n.size
            } else {
                let end = section_end(sections, n.address).unwrap_or(n.address);
                next.map_or(end, |m| m.min(end)).saturating_sub(n.address)
            };
            list.push(Named {
                size,
                ..(*n).clone()
            });
        }
        list.reverse();
        Names {
            list,
            source: self.source.clone(),
            contribs: self.contribs.clone(),
            objects: self.objects.clone(),
        }
    }

    /// Each name's places (its entries), by address: one, for most names;
    /// several, for a name several objects give something of their own (a
    /// file's `static`).
    pub fn by_name(&self) -> turbonop_hash::Map<&str, Vec<&Named>> {
        let mut m: turbonop_hash::Map<&str, Vec<&Named>> =
            turbonop_hash::map_with_capacity(self.list.len());
        for n in &self.list {
            m.entry(n.name.as_str()).or_default().push(n);
        }
        m
    }
}

/// Where the section (of `sections`: address, size) that holds `address`
/// ends.
fn section_end(sections: &[(u64, u64)], address: u64) -> Option<u64> {
    sections
        .iter()
        .find(|&&(s, n)| address >= s && address - s < n)
        .map(|&(s, n)| s.saturating_add(n))
}

/// Reads a linker map: link.exe's (its `Publics by Value` and static
/// symbols lines, `0001:00000000  name  0000000140001000 f  obj`, made
/// relative to its preferred load address) or turbonop-link's (`rva  name
/// file`, hexadecimal).
pub(crate) fn read_map(text: &str) -> Vec<(u64, String)> {
    let mut base: u64 = 0;
    let mut out = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Preferred load address is ") {
            base = u64::from_str_radix(rest.trim(), 16).unwrap_or(0);
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        // link.exe: "0001:00000000  name  0000000140001000 f  obj".
        if words.len() >= 3
            && words[0].len() == 13
            && words[0].as_bytes().get(4) == Some(&b':')
            && words[2].len() == 16
            && let Ok(va) = u64::from_str_radix(words[2], 16)
        {
            if va >= base && u32::try_from(va - base).is_ok_and(|rva| rva != 0) {
                out.push((va - base, words[1].to_owned()));
            }
            continue;
        }
        // turbonop-link: "00001000  name  file".
        let mut parts = line.splitn(3, "  ");
        if let (Some(rva), Some(name)) = (parts.next(), parts.next())
            && rva.len() == 8
            && let Ok(rva) = u64::from_str_radix(rva, 16)
            && !name.is_empty()
        {
            out.push((rva, name.to_owned()));
        }
    }
    out
}

/// Names from the linker map at `path`. `sections` is the image's (address,
/// size) of each section, for sizes, which a map doesn't give.
pub(crate) fn of_map(
    path: &Path,
    sections: &[(u64, u64)],
) -> Result<Names, turbonop_program::Error> {
    let text = std::fs::read(path).map_err(turbonop_program::Error::io(path))?;
    let list = read_map(&String::from_utf8_lossy(&text));
    let raw = list.into_iter().map(|(r, n)| (r, 0, n, None)).collect();
    Ok(finish(raw, "the map", sections))
}

/// `program`'s names: its debug information's, or, where it has none, its
/// own symbol table's (`missing`: whether no debug information was found).
/// None, if it has neither (an export table alone names too little to
/// compare functions by). `sections` as for [`of_map`].
pub(crate) fn of_program(
    program: &Program<'_>,
    missing: bool,
    sections: &[(u64, u64)],
) -> Result<Names, turbonop_program::Error> {
    let image = &program.image;
    let own = || {
        let all = image.symbols();
        all.iter().any(|s| s.source != SymbolSource::Exported)
    };
    if missing && !own() {
        return Ok(Names {
            source: "none".into(),
            ..Names::default()
        });
    }
    let source = if missing {
        "the symbol table"
    } else if program.debug.pdb().is_some() && image.kind() == FileType::Linked {
        "the PDB"
    } else {
        "the debug information"
    };
    let pe = image.pe().is_some();
    let base = image.image_base();
    let symbols = program.symbols()?;
    let raw = symbols
        .iter()
        // (A function named by its address isn't named.)
        .filter(|s| s.kind != SymbolKind::Inferred)
        .filter_map(|s| {
            let address = if pe && s.addr >= base {
                s.addr - base
            } else {
                s.addr
            };
            // (Absolute symbols, which name no place in a PE image.)
            if pe && u32::try_from(address).is_err() {
                return None;
            }
            Some((address, s.size.vm, s.name.clone(), s.compiland))
        })
        .collect();
    let leaf = |path: &str| {
        path.rsplit(['/', '\\'])
            .next()
            .unwrap_or_default()
            .to_owned()
    };
    // (What an object refers to and doesn't define, where it is laid out.)
    let mut raw: Vec<Raw> = raw;
    if let Some(placement) = image.placement() {
        let mut demangler = turbonop_demangle::Demangler::new();
        let flags = {
            use turbonop_demangle::msvc::flags::*;
            NO_ACCESS_SPECIFIERS
                | NO_MEMBER_TYPE
                | NO_FUNCTION_RETURNS
                | NO_MS_KEYWORDS
                | NO_THISTYPE
                | NO_ECSU
                | NO_PTR64
        };
        raw.extend(placement.symbols.iter().map(|s| {
            let name = String::from_utf8_lossy(s.name);
            let name = demangler.source_name(&name, flags, image.symbol_prefix());
            (s.address, s.size.max(1), name, None)
        }));
    }
    let objects = &program.model()?.compilands;
    Ok(Names {
        contribs: contributions(program, sections),
        objects: objects.iter().map(|c| leaf(&c.name)).collect(),
        ..finish(raw, source, sections)
    })
}

/// The names `raw`, sorted, and their sizes known.
fn finish(mut raw: Vec<Raw>, source: &str, sections: &[(u64, u64)]) -> Names {
    raw.sort_by(|a, b| (a.0, &a.2).cmp(&(b.0, &b.2)));
    raw.dedup_by(|a, b| a.0 == b.0 && a.2 == b.2);
    // Sizes not known: to the next address in the section, or its end.
    let mut nexts = vec![None; raw.len()];
    for i in (1..raw.len()).rev() {
        nexts[i - 1] = if raw[i].0 > raw[i - 1].0 {
            Some(raw[i].0)
        } else {
            nexts[i]
        };
    }
    let list = raw
        .into_iter()
        .zip(nexts)
        .map(|((address, known, name, object), next)| {
            let size = if known > 0 {
                known
            } else {
                let end = section_end(sections, address).unwrap_or(address);
                next.map_or(end, |n| n.min(end.max(address)))
                    .saturating_sub(address)
            };
            Named {
                address,
                size,
                name,
                sized: known > 0,
                object,
            }
        })
        .collect();
    Names {
        list,
        source: source.to_owned(),
        ..Names::default()
    }
}

/// The section contributions of `program`'s PDB (none, of other debug
/// information), as addresses in the image's `sections` (address, size),
/// sorted.
fn contributions(program: &Program<'_>, sections: &[(u64, u64)]) -> Vec<(u64, u64, String)> {
    let Some(p) = program.debug.pdb() else {
        return Vec::new();
    };
    let Ok(dbi) = p.dbi() else {
        return Vec::new();
    };
    let Ok(list) = dbi.section_contribs() else {
        return Vec::new();
    };
    let modules = dbi.modules();
    let ids = contribution_ids(&list);
    let mut out = Vec::with_capacity(list.len());
    for (i, c) in list.iter().enumerate() {
        let (sec, m) = (c.section.get(), c.module_index.get());
        let (Ok(off), Ok(size)) = (u64::try_from(c.offset.get()), u64::try_from(c.size.get()))
        else {
            continue;
        };
        let Some(&(start, _)) = usize::from(sec)
            .checked_sub(1)
            .and_then(|i| sections.get(i))
        else {
            continue;
        };
        let id = &ids[i];
        let name = modules.get(usize::from(m)).map_or_else(
            || format!("module {m}"),
            |md| String::from_utf8_lossy(md.name).into_owned(),
        );
        out.push((start + off, size, format!("{name}#{id}")));
    }
    out.sort_by_key(|c| c.0);
    out
}

/// Each contribution of `list`'s key within its module (index for index),
/// alike in two links of the same inputs however laid out: its section in
/// its object, where the PDB says (V2); else its kind (characteristics),
/// contents (data CRC) and size. (Not its order among the module's: a full
/// link merges `.tls` into `.data`, an incremental one doesn't.) Those of
/// a module alike in all three can't be told apart: they share a key,
/// marked `~` (see [`Names::contribution_starts`]).
pub(crate) fn contribution_ids(list: &turbonop_pdb::dbi::SectionContribs<'_>) -> Vec<String> {
    let key = |c: &turbonop_pdb::dbi::SectionContrib| {
        (
            c.module_index.get(),
            c.characteristics.get(),
            c.data_crc.get(),
            c.size.get(),
        )
    };
    let mut count: turbonop_hash::Map<(u16, u32, u32, i32), u32> = turbonop_hash::Map::default();
    for (i, c) in list.iter().enumerate() {
        if list.coff_section(i).is_none() {
            *count.entry(key(c)).or_insert(0) += 1;
        }
    }
    list.iter()
        .enumerate()
        .map(|(i, c)| match list.coff_section(i) {
            Some(n) => format!("s{n}"),
            None => {
                let k = key(c);
                let alike = if count.get(&k).copied().unwrap_or(0) > 1 {
                    "~"
                } else {
                    ""
                };
                format!("{:#x}.{:08x}.{:#x}{alike}", k.1, k.2, k.3)
            }
        })
        .collect()
}

impl Names {
    /// The contributions starting at or after `address`, up to `reach`
    /// bytes past it: (start, key), in order.
    pub fn contributions_after(
        &self,
        address: u64,
        reach: u64,
    ) -> impl Iterator<Item = (u64, &str)> {
        let i = self.contribs.partition_point(|c| c.0 < address);
        self.contribs[i..]
            .iter()
            .take_while(move |c| c.0 <= address.saturating_add(reach))
            .map(|c| (c.0, c.2.as_str()))
    }

    /// Each contribution's start, by its key (but those whose key is
    /// shared: see [`contribution_ids`]).
    pub fn contribution_starts(&self) -> turbonop_hash::Map<&str, u64> {
        self.contribs
            .iter()
            .filter(|c| !c.2.ends_with('~'))
            .map(|c| (c.2.as_str(), c.0))
            .collect()
    }

    /// Where each section contribution starts and ends (from the PDB):
    /// what a name's extent stops at, as well as the next name.
    pub fn contribution_bounds(&self) -> impl Iterator<Item = u64> + '_ {
        self.contribs
            .iter()
            .flat_map(|(start, size, _)| [*start, start.saturating_add(*size)])
    }

    /// The contribution holding `address`: its key, and how far into it.
    pub fn contribution(&self, address: u64) -> Option<(&str, u64)> {
        let i = self
            .contribs
            .partition_point(|c| c.0 <= address)
            .checked_sub(1)?;
        let (start, size, key) = &self.contribs[i];
        (address - start < *size).then(|| (key.as_str(), address - start))
    }
}
