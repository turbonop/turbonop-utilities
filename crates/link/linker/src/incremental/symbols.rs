//! Where each global of the last link is, searched where it is in the file,
//! and the names that are another global's.

use super::region::Reader;
use crate::address::Rva;
use crate::identity::{LinkId, NameHash};
use crate::ilk::Side;

/// The symbol table side file's first bytes (and its format's version).
const SYMS_MAGIC: &[u8; 8] = b"TNSYM002";

/// The symbol table's header (magic, link, base, TLS range, stubs, count)
/// and each entry (name's hash, value, kind, stub).
const SYMS_HEAD: usize = 8 + 16 + 8 + 4 + 4 + 4 + 4;
const SYMS_ENTRY: usize = 32;

/// Where every global of the last image is (`<output>.syms`, beside its
/// state, and of the same link): what a patch relocates the changed
/// objects' references against. Mapped, searched in place.
pub struct SymbolTable {
    map: crate::ilk::View,
    /// The image's base, its TLS template's range, its stubs' address.
    pub base: u64,
    pub tls: Option<(Rva, Rva)>,
    pub stubs: Option<Rva>,
    count: usize,
}

/// A global's place (see [`SymbolTable`]): where it is, and its stub.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SymbolPlace {
    pub target: crate::layout::Target,
    pub stub: Option<Rva>,
}

/// Writes the symbol table of the link `link` to `path`: each global's
/// name and place (see [`SymbolTable`]).
pub fn save_syms(
    side: &Side,
    link: LinkId,
    base: u64,
    tls: Option<(Rva, Rva)>,
    stubs: Option<Rva>,
    globals: &[(&[u8], SymbolPlace)],
) -> std::io::Result<()> {
    use crate::layout::Target;
    let mut entries: Vec<(NameHash, u64, u8, u32)> =
        turbonop_par::map(globals, 4096, |(name, p)| {
            let (value, kind) = match p.target {
                Target::None => (0, 0),
                Target::Rva(r) => (u64::from(r), 1),
                Target::Absolute(v) => (v, 2),
            };
            (
                NameHash::of(&[name]),
                value,
                kind,
                p.stub.unwrap_or_default().raw(),
            )
        });
    turbonop_par::sort_by(&mut entries, |a, b| a.0.cmp(&b.0));
    entries.dedup_by_key(|e| e.0);
    let mut out = Vec::with_capacity(SYMS_HEAD + SYMS_ENTRY * entries.len());
    out.extend_from_slice(SYMS_MAGIC);
    out.extend_from_slice(&link.to_le_bytes());
    out.extend_from_slice(&base.to_le_bytes());
    let (lo, hi) = tls.unwrap_or_default();
    for at in [lo, hi, stubs.unwrap_or_default()] {
        out.extend_from_slice(&at.to_le_bytes());
    }
    out.extend_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for (h, value, kind, stub) in entries {
        out.extend_from_slice(&h.to_le_bytes());
        out.extend_from_slice(&value.to_le_bytes());
        out.extend_from_slice(&[kind, 0, 0, 0]);
        out.extend_from_slice(&stub.to_le_bytes());
    }
    side.write(&out)
}

impl SymbolTable {
    /// The table at `path` of the link `link`; `None` if it is another's
    /// (or none, or damaged).
    pub fn open(side: &Side, link: LinkId) -> Option<SymbolTable> {
        let map = side.read()?;
        let mut r = Reader {
            data: map.strip_prefix(SYMS_MAGIC)?,
        };
        if r.identity::<LinkId>()? != link {
            return None;
        }
        let base = r.u64()?;
        let mut address = || r.u32().map(Rva::new);
        let (lo, hi, stubs) = (address()?, address()?, address()?);
        let count = r.u32()? as usize;
        if r.data.len() != SYMS_ENTRY * count {
            return None;
        }
        Some(SymbolTable {
            map,
            base,
            tls: (hi > lo).then_some((lo, hi)),
            stubs: (stubs != Rva::ZERO).then_some(stubs),
            count,
        })
    }

    /// The entry of the global named `name`, if the last image had it.
    fn index_of(&self, name: &[u8]) -> Option<usize> {
        self.index_of_key(NameHash::of(&[name]))
    }

    /// The entry of the global whose name's hash is `key`.
    fn index_of_key(&self, key: NameHash) -> Option<usize> {
        let entries = &self.map[SYMS_HEAD..];
        let at = |i: usize| -> NameHash {
            NameHash::from_le_bytes(
                entries[SYMS_ENTRY * i..SYMS_ENTRY * i + 16]
                    .try_into()
                    .expect("16"),
            )
        };
        let (mut lo, mut hi) = (0, self.count);
        while lo < hi {
            let mid = usize::midpoint(lo, hi);
            match at(mid).cmp(&key) {
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
                std::cmp::Ordering::Equal => return Some(mid),
            }
        }
        None
    }

    /// The place of the global named `name`, if the last image had it.
    pub fn place(&self, name: &[u8]) -> Option<SymbolPlace> {
        use crate::layout::Target;
        let i = self.index_of(name)?;
        let e = &self.map[SYMS_HEAD + SYMS_ENTRY * i..SYMS_HEAD + SYMS_ENTRY * (i + 1)];
        let value = u64::from_le_bytes(e[16..24].try_into().expect("8"));
        let stub = Rva::from_le_bytes(e[28..32].try_into().expect("4"));
        let target = match e[24] {
            1 => Target::Rva(Rva::new(u32::try_from(value).ok()?)),
            2 => Target::Absolute(value),
            _ => Target::None,
        };
        Some(SymbolPlace {
            target,
            stub: (stub != Rva::ZERO).then_some(stub),
        })
    }

    /// Where in the table the kinds are of the globals whose names'
    /// hashes are `gone`: for [`write_gone`].
    pub fn gone_entries<'a>(&self, gone: impl IntoIterator<Item = &'a NameHash>) -> Vec<usize> {
        gone.into_iter()
            .filter_map(|&name| self.index_of_key(name))
            .map(|i| SYMS_HEAD + SYMS_ENTRY * i + 24)
            .collect()
    }

    /// Where in its file the entries of the globals named `moved` are, and
    /// their new addresses (each one's RVA): for [`write_moved`].
    pub fn moved_entries(&self, moved: &[(&[u8], Rva)]) -> Vec<(usize, Rva)> {
        moved
            .iter()
            .filter_map(|&(name, rva)| {
                self.index_of(name)
                    .map(|i| (SYMS_HEAD + SYMS_ENTRY * i + 16, rva))
            })
            .collect()
    }
}

/// Adds to the symbol table at `path` the globals `added` (each one's name
/// and RVA; reached directly, no stub), the table sorted again and written
/// by way of a file beside it. An error if one is there already.
pub fn add_syms(side: &Side, added: &[(&[u8], Rva)]) -> std::io::Result<()> {
    if added.is_empty() {
        return Ok(());
    }
    let bad = || std::io::Error::other("the symbol table isn't one");
    let data = side.read().ok_or_else(bad)?;
    let (head, body) = data.split_at_checked(SYMS_HEAD).ok_or_else(bad)?;
    let mut entries: Vec<[u8; SYMS_ENTRY]> = body.as_chunks::<SYMS_ENTRY>().0.to_vec();
    for &(name, rva) in added {
        let mut e = [0u8; SYMS_ENTRY];
        e[..16].copy_from_slice(&NameHash::of(&[name]).to_le_bytes());
        e[16..24].copy_from_slice(&u64::from(rva).to_le_bytes());
        e[24] = 1;
        entries.push(e);
    }
    let key = |e: &[u8; SYMS_ENTRY]| NameHash::from_le_bytes(e[..16].try_into().expect("16"));
    entries.sort_unstable_by_key(key);
    if entries.windows(2).any(|w| key(&w[0]) == key(&w[1])) {
        return Err(std::io::Error::other("a global added is there already"));
    }
    let mut out = head.to_vec();
    let n = SYMS_HEAD - 4;
    out[n..].copy_from_slice(&crate::n32(entries.len()).to_le_bytes());
    for e in &entries {
        out.extend_from_slice(e);
    }
    drop(data);
    side.write(&out)
}

/// Adds to the aliases' region (see [`crate::ilk::kind::ALIASES`]) the
/// names that are another global's: each one's, that global's first.
pub fn add_aliases(side: &Side, aliases: &[(&[u8], &[u8])]) -> std::io::Result<()> {
    let mut out = Vec::new();
    for (target, alias) in aliases {
        out.extend_from_slice(&NameHash::of(&[target]).to_le_bytes());
        out.extend_from_slice(&crate::n32(alias.len()).to_le_bytes());
        out.extend_from_slice(alias);
    }
    side.append(&out)
}

/// The other names of the globals `of` (their names' hashes), each
/// with the one it is a name of. `None` if the region can't be read.
pub fn aliases_of(
    side: &Side,
    of: &turbonop_hash::Set<NameHash>,
) -> Option<Vec<(NameHash, Vec<u8>)>> {
    let data = side.read()?;
    let mut r = Reader { data: &data };
    let mut found = Vec::new();
    while !r.data.is_empty() {
        let target = r.identity()?;
        let alias = r.bytes()?;
        if of.contains(&target) {
            found.push((target, alias.to_vec()));
        }
    }
    Some(found)
}

/// Marks the globals at `entries` (see [`SymbolTable::gone_entries`]) as no
/// longer in the image (their entries' kinds: none), in the symbol table at
/// `path`, in place.
pub fn write_gone(side: &Side, entries: &[usize]) -> std::io::Result<()> {
    for &at in entries {
        side.write_at(at as u64, &[0])?;
    }
    Ok(())
}

/// Writes into the symbol table at `path` the moved globals' new addresses
/// (`entries`: see [`SymbolTable::moved_entries`]), in place.
pub fn write_moved(side: &Side, entries: &[(usize, Rva)]) -> std::io::Result<()> {
    for &(at, rva) in entries {
        // (Its value, an RVA: its kind already is.)
        side.write_at(at as u64, &u64::from(rva).to_le_bytes())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::tests::side_dir;
    use super::*;
    use crate::identity::numbered::link;

    /// Globals added to a symbol table are found there, the others still
    /// are; one there already is an error; a moved one's address is
    /// rewritten in place.
    #[test]
    fn a_symbol_table_takes_added_and_moved_globals() {
        use crate::layout::Target;
        let dir = side_dir("syms");
        let path = dir.join("p.syms");
        let place = |rva, stub: Option<u32>| SymbolPlace {
            target: Target::Rva(Rva::new(rva)),
            stub: stub.map(Rva::new),
        };
        let globals: Vec<(&[u8], SymbolPlace)> = vec![
            (b"f", place(0x1000, Some(0x20))),
            (b"g", place(0x2000, None)),
        ];
        save_syms(
            &crate::ilk::write_side(&path),
            link(9),
            0x1_4000_0000,
            None,
            Some(Rva::new(0x20)),
            &globals,
        )
        .unwrap();
        add_syms(
            &crate::ilk::write_side(&path),
            &[(b"h", Rva::new(0x3000)), (b"a", Rva::new(0x3100))],
        )
        .unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), link(9)).unwrap();
        assert_eq!(t.place(b"f"), Some(place(0x1000, Some(0x20))));
        assert_eq!(t.place(b"h"), Some(place(0x3000, None)));
        assert_eq!(t.place(b"a"), Some(place(0x3100, None)));
        assert_eq!(t.place(b"z"), None);
        let moved = t.moved_entries(&[(b"f", Rva::new(0x4000))]);
        drop(t);
        write_moved(&crate::ilk::write_side(&path), &moved).unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), link(9)).unwrap();
        assert_eq!(t.place(b"f"), Some(place(0x4000, Some(0x20))));
        drop(t);
        assert!(add_syms(&crate::ilk::write_side(&path), &[(b"g", Rva::new(1))]).is_err());
        let t = SymbolTable::open(&crate::ilk::read_side(&path), link(9)).unwrap();
        let gone = t.gone_entries(&[NameHash::of(&[b"g"])]);
        drop(t);
        write_gone(&crate::ilk::write_side(&path), &gone).unwrap();
        let t = SymbolTable::open(&crate::ilk::read_side(&path), link(9)).unwrap();
        assert_eq!(t.place(b"g").map(|p| p.target), Some(Target::None));
        assert_eq!(t.place(b"h"), Some(place(0x3000, None)));
        drop(t);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
