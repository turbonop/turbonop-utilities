//! Data that nothing labels, charged to the code that refers to it, or to
//! the data that points to it.

use turbonop_core::Endian;
use turbonop_hash::Map as HashMap;
use turbonop_image::{AnyImage, ImageView, SectionFlags, ThumbCode};
use turbonop_listing::disasm::{Arch, Reference};
use turbonop_xref::{Memory, Mode, Via};

use crate::builder::Loaded;
use crate::rangemap::{DualMap, Label};

/// A symbol of an image, for what [`charge`] leaves out.
#[derive(Clone, Copy, Debug)]
pub struct Named<'d> {
    pub start: u64,
    pub end: u64,
    /// Its name as the symbol table has it, without the `_` Mach-O puts
    /// before C names.
    pub name: &'d [u8],
    /// Whether the linker allows one definition of it in the program: other
    /// objects may refer to it, and only one defines it. (Not a local symbol,
    /// which only its own object can refer to, nor a weak one, which whoever
    /// refers to it usually defines too: a template's or an inline function's
    /// data.)
    pub strong: bool,
}

impl Named<'_> {
    /// Whether it is a vtable that one object defines: only [`vtables`] knows
    /// which. (The debug information clang writes describes a class's vtable
    /// in each unit that uses the class.)
    pub fn is_strong_vtable(&self) -> bool {
        self.strong && self.name.starts_with(b"_ZTV")
    }
}

/// The size of each of `names` by its address, for the variables the debug
/// information locates; without the vtables only [`vtables`] can place.
pub fn sizes(names: &[Named<'_>]) -> HashMap<u64, u64> {
    let mut sizes = HashMap::default();
    for n in names.iter().filter(|n| n.end > n.start) {
        let size = if n.is_strong_vtable() {
            0
        } else {
            n.end - n.start
        };
        sizes.entry(n.start).or_insert(size);
    }
    sizes
}

/// Which named data [`charge`] leaves to what else says whose it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaveOut {
    /// None: only what no symbol names is unlabeled (`symbols`).
    Nothing,
    /// What another object may define: that a unit's code refers to a table
    /// doesn't make it that unit's (`compileunits`).
    Strong,
    /// All that has a name: a table is no line's (`inlines`).
    Named,
}

impl LeaveOut {
    /// The ranges of `names` it leaves out.
    pub fn ranges<'n>(self, names: &'n [Named<'_>]) -> impl Iterator<Item = (u64, u64)> + 'n {
        names
            .iter()
            .filter(move |n| match self {
                LeaveOut::Nothing => false,
                LeaveOut::Strong => n.strong,
                LeaveOut::Named => true,
            })
            .map(|n| (n.start, n.end))
    }
}

/// The fewest functions worth another thread to read.
const MIN_FUNCTIONS: usize = 64;

/// An image's code, as it is read for what it refers to.
pub struct Code<'a> {
    arch: Arch,
    mode: Mode,
    /// Where the image starts, if its addresses are from there: 0.
    image_base: Option<u64>,
    /// What the absolute addresses its code builds are more than its own.
    bias: u64,
    /// Which of its 32-bit ARM code is T32.
    thumb: Option<ThumbCode>,
    /// The pointers it holds: where each is, and what it points to, in order.
    slots: Vec<Reference>,
    /// What its global offset table's entries hold, by their addresses.
    table: HashMap<u64, u64>,
    /// Where that is: (start, end). It is no one function's.
    tables: Vec<(u64, u64)>,
    /// The words among its code, which may be parts of addresses.
    literals: Literals<'a>,
}

impl<'a> Code<'a> {
    pub fn of(image: &'a AnyImage<'a>) -> Self {
        let arch = image.arch();
        let mode = turbonop_listing::disasm::code_mode(image);
        let mut slots: Vec<Reference> = image
            .pointer_slots()
            .into_iter()
            .filter_map(|s| {
                Some(Reference {
                    from: s.address,
                    to: s.target?,
                })
            })
            .collect();
        slots.sort_unstable_by_key(|r| (r.from, r.to));
        let width = usize::from(image.arch().pointer_size().unwrap_or(8));
        // (An entry's word is its value, but for what the loader fills.)
        let mut table = HashMap::default();
        let mut tables = Vec::new();
        let is_table = |name: &[u8]| matches!(name, b".got" | b".got2");
        let sections = image.sections().iter();
        for s in sections.filter(|s| image.elf().is_some() && is_table(s.name)) {
            tables.push((s.address, s.address.saturating_add(s.vm_size)));
            let bytes = image.bytes_at(s.address, s.file_size.min(s.vm_size));
            for (n, w) in bytes.unwrap_or(&[]).chunks_exact(width).enumerate() {
                let to = word(w, mode.big);
                if to != 0 {
                    table.insert(s.address.saturating_add((n * width) as u64), to);
                }
            }
        }
        if !table.is_empty() {
            table.extend(slots.iter().map(|r| (r.from, r.to)));
        }
        Code {
            arch,
            mode,
            image_base: image.pe().is_some().then_some(0),
            bias: if arch == Arch::Arm {
                image.pointer_base()
            } else {
                0
            },
            thumb: (arch == Arch::Arm).then(|| ThumbCode::of(image)),
            slots,
            table,
            tables,
            literals: Literals::of(image),
        }
    }

    /// What each of `functions` (its address, and its code) refers to, in
    /// order, of what `keep` keeps: read on every core.
    pub fn references(
        &self,
        functions: &[(u64, &[u8])],
        keep: impl Fn(&Reference) -> bool + Sync,
    ) -> Vec<Reference> {
        turbonop_par::map_chunks(functions, MIN_FUNCTIONS, |part| {
            let mut out = Vec::new();
            let mut refs = Vec::new();
            for &(at, code) in part {
                refs.clear();
                turbonop_xref::scan_with(
                    self.arch,
                    self.mode,
                    code,
                    self.thumb.as_ref().map_or(at, |t| t.entry(at)),
                    self.image_base,
                    self.bias,
                    &Memory {
                        got: &|slot| self.table.get(&slot).copied(),
                        literal: &|at| self.literals.at(at),
                    },
                    &mut refs,
                );
                let addresses = refs.iter().filter(|r| {
                    // (Not its calls and branches.)
                    let its = |t: &(u64, u64)| (t.0..t.1).contains(&r.to);
                    matches!(r.via, Via::Address | Via::AddressOf) && !self.tables.iter().any(its)
                });
                let addresses = addresses.map(|r| Reference {
                    from: r.from,
                    to: r.to,
                });
                out.extend(addresses.filter(&keep));
                // (32-bit x86's hold addresses whole, which relocations say.)
                if self.arch == Arch::X86 {
                    let end = at.saturating_add(code.len() as u64);
                    let first = self.slots.partition_point(|r| r.from < at);
                    let within = self.slots[first..].iter().take_while(|r| r.from < end);
                    out.extend(within.copied().filter(&keep));
                }
            }
            out
        })
    }
}

/// An image's executable sections, whose words its code may load.
struct Literals<'a> {
    image: &'a AnyImage<'a>,
    executable: Vec<(u64, u64)>,
}

impl<'a> Literals<'a> {
    fn of(image: &'a AnyImage<'a>) -> Self {
        let sections = image.sections().iter();
        let code = sections.filter(|s| s.flags.contains(SectionFlags::CODE));
        Self {
            image,
            executable: code
                .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
                .collect(),
        }
    }

    fn at(&self, address: u64) -> Option<u64> {
        let mut sections = self.executable.iter();
        sections.find(|&&(start, end)| (start..end).contains(&address))?;
        let width = self.image.arch().pointer_size().unwrap_or(8);
        let bytes = self.image.bytes_at(address, u64::from(width))?;
        let big = self.image.endian() == Endian::Big;
        (bytes.len() == usize::from(width)).then(|| word(bytes, big))
    }
}

/// The number `bytes` hold.
fn word(bytes: &[u8], big: bool) -> u64 {
    let join = |v: u64, &b: &u8| v << 8 | u64::from(b);
    if big {
        bytes.iter().fold(0, join)
    } else {
        bytes.iter().rev().fold(0, join)
    }
}

/// Charges what `refs` refer to, where `map` labels nothing yet, to whoever
/// `map` gives the referring instruction: each referenced address to the
/// first reference to it (in `refs`' order), up to the next referenced
/// address, the next labeled range, or the end of the `loaded` range
/// (`[start, end)`, a section) it is in, whichever is first. Addresses in
/// no loaded range are skipped.
///
/// `pointers` are the pointers the image holds, in order: where one is, and
/// what it points to. What they point to is then charged to whoever has the
/// pointer (a table's strings, say, to the function that uses the table),
/// and what that points to, and so on; and nothing charged runs on into it.
///
/// `pieces` (sorted by start, `[start, end)`; may be empty) are what the
/// debug information says each object contributed: a reference never
/// charges past the end of the piece it is in, nor into the next piece
/// (another object's data is not its referrer's, nor its neighbor's).
pub fn charge(
    map: &mut DualMap,
    base: &DualMap,
    refs: &[Reference],
    pointers: &[Reference],
    loaded: &[(u64, u64)],
    pieces: &[(u64, u64)],
) {
    let mut loaded = loaded.to_vec();
    loaded.sort_unstable();
    let loaded_at = |at: u64| {
        let after = loaded.partition_point(|&(start, _)| start <= at);
        let last = loaded.get(after.checked_sub(1)?)?;
        (at < last.1).then_some(last.1)
    };
    let unlabeled = |r: &&Reference| map.vm.get(r.to).is_none() && loaded_at(r.to).is_some();
    let mut pointers: Vec<Reference> = pointers.iter().filter(unlabeled).copied().collect();
    let mut starts: Vec<u64> = (refs.iter().filter(unlabeled))
        .chain(&pointers)
        .map(|r| r.to)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    let labels_of = |map: &DualMap, refs: &[Reference]| -> Vec<(u64, Label)> {
        (refs.iter())
            .filter(|r| map.vm.get(r.to).is_none())
            .filter_map(|r| Some((r.to, map.vm.get(r.from)?.label)))
            .collect()
    };
    let mut wanted = labels_of(map, refs);
    let mut round = 0;
    while !wanted.is_empty() {
        charge_wanted(map, base, wanted, &starts, loaded_at, pieces);
        let before = pointers.len();
        pointers.retain(|r| map.vm.get(r.to).is_none());
        // (Each time, less is left; or, where a damaged file loads what is
        // in none of its segments, nothing can be charged.)
        if round > 0 && pointers.len() == before {
            break;
        }
        round += 1;
        wanted = labels_of(map, &pointers);
    }
}

/// Charges each of `wanted`, an address nothing labels, to the first label
/// it is with: up to the next of `starts` (sorted), and as [`charge`] says.
/// `loaded_at`: the end of the loaded range an address is in.
fn charge_wanted(
    map: &mut DualMap,
    base: &DualMap,
    mut wanted: Vec<(u64, Label)>,
    starts: &[u64],
    loaded_at: impl Fn(u64) -> Option<u64>,
    pieces: &[(u64, u64)],
) {
    // Stable: the first reference to an address stays first.
    wanted.sort_by_key(|w| w.0);
    wanted.dedup_by_key(|w| w.0);
    for (to, label) in wanted {
        let Some(mut end) = loaded_at(to) else {
            continue;
        };
        if let Some(&next) = starts.get(starts.partition_point(|&s| s <= to)) {
            end = end.min(next);
        }
        // The piece it is in ends it, or else the next piece's start.
        let p = pieces.partition_point(|&(s, _)| s <= to);
        if let Some(&(_, e)) = p.checked_sub(1).and_then(|p| pieces.get(p))
            && to < e
        {
            end = end.min(e);
        }
        if let Some(&(s, _)) = pieces.get(p) {
            end = end.min(s);
        }
        if let Some(e) = map.vm.overlapping(to, end).next() {
            end = end.min(e.start);
        }
        map.add_vm(to, end, label, base);
    }
}

/// The pointers the image `data` holds, that its relocations or fixups say
/// are there, in order: but for those in the linker's own tables of them
/// (one is every object's that uses it).
pub fn pointers(data: &[u8], loaded: &[Loaded]) -> Vec<Reference> {
    let Ok(image) = AnyImage::parse(data) else {
        return Vec::new();
    };
    let tables: Vec<&Loaded> = loaded.iter().filter(|l| l.is_pointers).collect();
    let slots = image.pointer_slots().into_iter();
    let mut out: Vec<Reference> = slots
        .filter(|s| !(tables.iter()).any(|t| (t.start..t.end).contains(&s.address)))
        .filter_map(|s| {
            Some(Reference {
                from: s.address,
                to: s.target?,
            })
        })
        .collect();
    out.sort_unstable_by_key(|r| (r.from, r.to));
    out
}

/// Takes the references into `ranges` (`[start, end)`, in any order) out of
/// `refs`, and gives the ranges as [`charge`]'s `pieces`, so that nothing
/// referred to before one runs on into it. A range's references into itself
/// stay: a function's jump table is its own.
pub fn leave_out(
    refs: &mut Vec<Reference>,
    ranges: impl Iterator<Item = (u64, u64)>,
) -> Vec<(u64, u64)> {
    let mut sorted: Vec<(u64, u64)> = ranges.filter(|(start, end)| start < end).collect();
    sorted.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in sorted {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }
    let within = |at: u64| {
        let after = merged.partition_point(|&(start, _)| start <= at);
        let last = after.checked_sub(1)?;
        merged.get(last).filter(|&&(_, end)| at < end)
    };
    refs.retain(|r| within(r.to).is_none_or(|own| within(r.from) == Some(own)));
    merged
}

/// The module a symbol LLVM's ThinLTO made visible to others is of: what
/// follows the last `.llvm.` of its name.
fn promoted_from(name: &[u8]) -> Option<&[u8]> {
    const MARK: &[u8] = b".llvm.";
    let at = name.windows(MARK.len()).rposition(|w| w == MARK)?;
    let id = &name[at + MARK.len()..];
    (!id.is_empty() && id.iter().all(u8::is_ascii_digit)).then_some(id)
}

/// Charges the data that LLVM's ThinLTO made visible to other modules, and
/// `map` labels nothing yet, to the compile unit it is of: local symbols
/// so named (`anon.0f53.12.llvm.4457081080515065459`) end in the number of
/// the module that defines them, and the functions of the same module, which
/// the debug information gives a unit, in the same. (Not if those are of
/// several units, as when identical functions were folded.)
pub fn promoted(map: &mut DualMap, base: &DualMap, names: &[Named<'_>], moved: u64) {
    let mut units: HashMap<&[u8], Option<Label>> = HashMap::default();
    let mut wanted: Vec<(&[u8], u64, u64)> = Vec::new();
    for n in names.iter().filter(|n| n.start < n.end) {
        let Some(module) = promoted_from(n.name) else {
            continue;
        };
        let (start, end) = (n.start.saturating_add(moved), n.end.saturating_add(moved));
        match map.vm.get(start) {
            Some(e) => {
                units
                    .entry(module)
                    .and_modify(|u| *u = u.filter(|&u| u == e.label))
                    .or_insert(Some(e.label));
            }
            None => wanted.push((module, start, end)),
        }
    }
    for (module, start, end) in wanted {
        if let Some(Some(unit)) = units.get(module) {
            map.add_vm(start, end, *unit, base);
        }
    }
}

/// Whether the function `name` (mangled as Itanium's C++ ABI has it) is a
/// member of the class whose vtable is `_ZTV` and `class`.
fn is_member(name: &[u8], class: &[u8]) -> bool {
    let nested = class
        .strip_prefix(b"N")
        .and_then(|c| c.strip_suffix(b"E"))
        .unwrap_or(class);
    let Some(mut name) = name.strip_prefix(b"_ZN") else {
        return false;
    };
    // (A member's qualifiers come first: `K` of a const one.)
    while let [b'r' | b'V' | b'K' | b'R' | b'O', rest @ ..] = name {
        name = rest;
    }
    !nested.is_empty() && name.starts_with(nested)
}

/// Charges C++ classes' vtables (and their type information) that `map`
/// labels nothing yet to the compile unit that defines them. The debug
/// information doesn't say which does (clang's describes a vtable in every
/// unit that uses it), but the C++ ABI does: a class with a
/// virtual function defined out of line (its key function: the first) has its
/// vtable where that function is, as a strong symbol. So each strong vtable is
/// the unit's that has the strong member functions of the class it points
/// to, if they are all one unit's; else no one's.
///
/// `data` is the image (`wide`: of 64 bits), `names` its symbols, and `moved`
/// what is added to its addresses in the maps.
pub fn vtables(
    map: &mut DualMap,
    base: &DualMap,
    data: &[u8],
    wide: bool,
    names: &[Named<'_>],
    moved: u64,
) {
    let wanted: Vec<(&Named<'_>, &[u8])> = names
        .iter()
        .filter(|n| n.is_strong_vtable() && map.vm.get(n.start.saturating_add(moved)).is_none())
        .filter_map(|n| Some((n, n.name.strip_prefix(b"_ZTV")?)))
        .collect();
    if wanted.is_empty() {
        return;
    }
    let Ok(image) = AnyImage::parse(data) else {
        return;
    };
    // Each address's strong function, `None` where folding has left several.
    let mut functions: HashMap<u64, Option<&[u8]>> = HashMap::default();
    // What else goes with a class's vtable.
    let mut others: HashMap<&[u8], Vec<(u64, u64)>> = HashMap::default();
    for n in names.iter().filter(|n| n.strong) {
        if n.name.starts_with(b"_ZN") {
            functions
                .entry(n.start)
                .and_modify(|f| *f = f.filter(|&f| f == n.name))
                .or_insert(Some(n.name));
        }
        for prefix in [&b"_ZTI"[..], b"_ZTS", b"_ZTT"] {
            if let Some(class) = n.name.strip_prefix(prefix) {
                others.entry(class).or_default().push((n.start, n.end));
            }
        }
    }
    let slots = image.pointer_slots();
    for (table, class) in wanted {
        let words = turbonop_image::initializers::relocated_words(
            &image,
            table.start,
            table.end,
            wide,
            &slots,
        );
        let mut units = words
            .iter()
            .filter(|(_, target)| {
                let function = functions.get(target).copied().flatten();
                function.is_some_and(|f| is_member(f, class))
            })
            .map(|(_, target)| map.vm.get(target.saturating_add(moved)).map(|e| e.label));
        let Some(Some(unit)) = units.next() else {
            continue;
        };
        if units.any(|u| u != Some(unit)) {
            continue;
        }
        let with = others.get(class).into_iter().flatten().copied();
        for (start, end) in std::iter::once((table.start, table.end)).chain(with) {
            let (start, end) = (start.saturating_add(moved), end.saturating_add(moved));
            map.add_vm(start, end, unit, base);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pointers into a section that no segment loads: nothing there can be
    /// charged to who has them, and looking for more to charge ends.
    #[test]
    fn a_section_in_no_segment() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../testdata/alike/ppc64-v2.elf"
        );
        let mut data = std::fs::read(path).unwrap();
        // (The address of the segment of `.data`, the program header 5's:
        // its second byte, big-endian.)
        let address = 64 + 5 * 56 + 16 + 1;
        assert_eq!(data[address], 0);
        data[address] = 0x32;
        let maps = crate::elf::maps(&data, "program", &[crate::sources::Source::Symbols]).unwrap();
        assert!(
            maps.labels
                .name(maps.sources[0].1.vm.get(0x10484).unwrap().label)
                == "leaf"
        );
    }

    #[test]
    fn members_of_a_class() {
        for (name, class) in [
            ("_ZNK4shop6Circle4areaEv", "N4shop6CircleE"),
            ("_ZN4shop6CircleD0Ev", "N4shop6CircleE"),
            ("_ZNK6Circle4areaEv", "6Circle"),
            ("_ZNKSt9exception4whatEv", "St9exception"),
        ] {
            assert!(is_member(name.as_bytes(), class.as_bytes()), "{name}");
        }
        for (name, class) in [
            ("_ZNK4shop5Shape4areaEv", "N4shop6CircleE"),
            ("_ZThn16_NK4shop6Circle8discountEv", "N4shop6CircleE"),
            ("__cxa_pure_virtual", "N4shop6CircleE"),
            ("_ZN4shop3addEii", ""),
            ("_ZN", "NE"),
        ] {
            assert!(!is_member(name.as_bytes(), class.as_bytes()), "{name}");
        }
    }

    #[test]
    fn references_into_ranges_are_left_out() {
        let mut refs: Vec<Reference> = [0x0F, 0x10, 0x17, 0x18, 0x1F, 0x20, 0x30]
            .iter()
            .map(|&to| Reference { from: 0, to })
            .collect();
        // In any order, overlapping, touching, and empty.
        let ranges = [(0x18, 0x20), (0x30, 0x30), (0x10, 0x18), (0x12, 0x14)];
        let left_out = leave_out(&mut refs, ranges.into_iter());
        assert_eq!(left_out, [(0x10, 0x18), (0x18, 0x20)]);
        let to: Vec<u64> = refs.iter().map(|r| r.to).collect();
        assert_eq!(to, [0x0F, 0x20, 0x30]);
        // A function's own jump table.
        let own = Reference { from: 4, to: 12 };
        let other = Reference { from: 4, to: 18 };
        let mut refs = vec![own, other];
        leave_out(&mut refs, [(0, 16), (16, 20)].into_iter());
        assert_eq!(refs.iter().map(|r| r.to).collect::<Vec<_>>(), [12]);
    }
    /// A map of memory (as far in the file) with nothing but `labeled`, and
    /// its base.
    fn mapped(labeled: &[(u64, u64, Label)], whole: Label) -> (DualMap, DualMap) {
        let mut base = DualMap::default();
        base.vm.add(0, 0x1000, whole);
        let mut map = DualMap::default();
        for &(start, end, label) in labeled {
            map.add_vm(start, end, label, &base);
        }
        (map, base)
    }

    fn at(map: &DualMap, address: u64) -> Option<Label> {
        map.vm.get(address).map(|e| e.label)
    }

    /// A table's strings are whose the table is, and what those point to;
    /// what no one's data points to isn't its neighbor's.
    #[test]
    fn what_data_points_to() {
        let mut labels = crate::rangemap::Labels::default();
        let [a, b, whole] = ["a", "b", "whole"].map(|n| labels.intern(n));
        let (mut map, base) = mapped(&[(0, 0x10, a), (0x10, 0x20, b)], whole);
        let to = |from, to| Reference { from, to };
        let refs = [to(4, 0x100)];
        let pointers = [
            to(0x18, 0x140),
            to(0x100, 0x180),
            to(0x108, 0x140), // (b's already.)
            to(0x180, 0x1C0),
            to(0x200, 0x1E0), // (From what is no one's.)
            to(0x1C0, 0x100), // (Around.)
            to(0x100, 0x800), // (To nowhere loaded.)
        ];
        // (In any order; one ends within another's range.)
        let loaded = [(0x180, 0x300), (0x100, 0x180)];
        charge(&mut map, &base, &refs, &pointers, &loaded, &[]);
        for (address, whose) in [
            (0x100, Some(a)),
            (0x13F, Some(a)),
            (0x140, Some(b)),
            (0x17F, Some(b)),
            (0x180, Some(a)),
            (0x1C0, Some(a)),
            (0x1DF, Some(a)),
            (0x1E0, None),
            (0x200, None),
            (0x800, None),
        ] {
            assert_eq!(at(&map, address), whose, "{address:#x}");
        }
    }

    /// What ThinLTO made visible is the unit's that has its module's
    /// functions, if it is one.
    #[test]
    fn data_promoted_by_thin_lto() {
        let mut labels = crate::rangemap::Labels::default();
        let [a, b, whole] = ["a", "b", "whole"].map(|n| labels.intern(n));
        let (mut map, base) = mapped(&[(0, 0x10, a), (0x10, 0x20, b), (0x20, 0x30, b)], whole);
        let named = |start, end, name: &'static str| Named {
            start,
            end,
            name: name.as_bytes(),
            strong: true,
        };
        let names = [
            named(0x100, 0x110, "anon.00ff.1.llvm.77"),
            named(0, 0x10, "f.llvm.77"),
            // (Two units' functions: folded.)
            named(0x110, 0x120, "anon.00ff.2.llvm.88"),
            named(0, 0x10, "g.llvm.88"),
            named(0x10, 0x20, "h.llvm.88"),
            // (No function; no module; no size.)
            named(0x120, 0x130, "anon.00ff.3.llvm.99"),
            named(0x130, 0x140, "anon.00ff.4.llvm."),
            named(0x140, 0x150, "table.llvm.7x"),
            named(0x150, 0x150, "none.llvm.77"),
        ];
        promoted(&mut map, &base, &names, 0);
        assert_eq!(at(&map, 0x100), Some(a));
        for address in [0x110, 0x120, 0x130, 0x140, 0x150] {
            assert_eq!(at(&map, address), None, "{address:#x}");
        }
    }
}
