//! One of the two images compared: what names its addresses, and what is
//! at them, whatever its format.

use std::borrow::Cow;

use turbonop_image::{AnyImage, Arch, Format, ImageView, PointerSlot, SectionFlags};
use turbonop_program::Program;
use turbonop_references::clr::Assembly;

use crate::names::Names;

/// What an address names, for telling whether two images' addresses are
/// one place: `Some(Some(names))` its names (all that start where it does,
/// for what is folded) and how far into what has them it is; `Some(None)`
/// inside the image, but no name both images have holds it; `None` outside
/// the image.
pub(crate) type Place = Option<Option<(Vec<String>, u64)>>;

/// Whether two addresses are the same place; `None` if one has no name both
/// images have (so it can't be told), `Some(false)` if they differ.
pub(crate) fn same_place(x: &Place, y: &Place) -> Option<bool> {
    match (x, y) {
        (Some(Some(tx)), Some(Some(ty))) => {
            Some(tx.1 == ty.1 && tx.0.iter().any(|n| ty.0.contains(n)))
        }
        (Some(tx), Some(ty)) if tx.is_none() || ty.is_none() => None,
        _ => Some(false),
    }
}

/// A section, as the comparison uses one.
#[derive(Clone, Debug)]
pub(crate) struct Span {
    pub address: u64,
    /// Its size in memory.
    pub size: u64,
    pub file_offset: u64,
    pub file_size: u64,
    /// Its name (a Mach-O section's with its segment's).
    pub name: String,
    pub flags: SectionFlags,
    /// Whether it has addresses of its own: loaded, and not a template
    /// for each thread that shares the addresses of what follows it.
    pub mapped: bool,
    /// Whether it is a table of addresses the linker made, which code loads
    /// from (a global offset table).
    pub addresses: bool,
}

impl Span {
    /// Its size, in memory or in the file: the larger.
    pub fn extent(&self) -> u64 {
        self.size.max(self.file_size)
    }

    fn holds(&self, address: u64) -> bool {
        self.mapped && address >= self.address && address - self.address < self.extent()
    }
}

/// An image read for comparing.
pub(crate) struct Side<'p, 'd> {
    pub image: &'p AnyImage<'d>,
    /// Which of its code is 32-bit ARM's T32.
    pub thumb: turbonop_image::ThumbCode,
    /// The tables a PE image's C runtime calls functions from, as its
    /// debug information's section groups say: each one's name, address,
    /// and size.
    pub called: Vec<(String, u64, u64)>,
    /// Its bytes, as the file has them.
    pub data: &'d [u8],
    /// Its DWARF, if it has any.
    pub dwarf: Option<&'p turbonop_debuginfo::dwarf_backend::DwarfInfo<'d>>,
    /// What it says of itself, if it is a file of Java's or Android's
    /// bytecode.
    pub bytecode: Option<&'p turbonop_debuginfo::bytecode_backend::BytecodeInfo<'d>>,
    /// What each function, variable, and alias is, by address, if it is a
    /// file of LLVM bitcode.
    pub bitcode: Option<turbonop_hash::Map<u64, turbonop_fingerprint::Item>>,
    /// The names both images have (to describe addresses alike).
    pub names: Names,
    /// Every name this image has.
    pub all: Names,
    /// Every section, in the file's order.
    pub sections: Vec<Span>,
    /// Each function's length, by its start, as the unwind data records it
    /// (its first part's, for a function split in parts).
    pub lengths: turbonop_hash::Map<u64, u64>,
    /// Every place something starts (each of its names, each function the
    /// unwind data has), sorted: no name's extent runs past the next.
    starts: Vec<u64>,
    /// How many bytes a pointer has.
    pub pointer: u64,
    /// Whether references through stubs are references to their targets
    /// ([`crate::Options::equivalent`]).
    pub through_stubs: bool,
    /// The TLS template: its address and size (a thread-local datum's
    /// offset in code is from its start).
    pub tls: Option<(u64, u64)>,
    /// Each section contribution's start, by its key (comparing for
    /// equivalence: see [`crate::fields`]).
    pub contrib_starts: turbonop_hash::Map<String, u64>,
    /// Comparing for equivalence: the names both images have, by where
    /// each ends (a reference just past an object, `&x + 1`, is to its
    /// end, whatever follows it in each image).
    ends: turbonop_hash::Map<u64, Vec<String>>,
    /// The words the loader (or, for the tables of addresses code loads
    /// from, the linker) writes addresses into, by address.
    slots: Vec<PointerSlot>,
    /// What each word the loader fills with another module's address is
    /// the address of, by the word's address.
    imports: turbonop_hash::Map<u64, String>,
    /// A WebAssembly module's table of functions: each place in it (what a
    /// pointer to a function holds), and the function's address.
    pub table: Vec<(u64, u64)>,
    /// A .NET assembly's methods, whose IL refers to things by its
    /// metadata's rows.
    pub assembly: Option<Assembly<'d>>,
}

impl<'p, 'd> Side<'p, 'd> {
    /// Reads `image`, whose names `names` makes from its sections (each's
    /// address and size; those with none of their own, no size). `program`
    /// is its program, unless its names are a map's.
    pub fn new(
        image: &'p AnyImage<'d>,
        program: Option<&'p Program<'d>>,
        equivalent: bool,
        names: impl FnOnce(&[(u64, u64)]) -> Result<Names, turbonop_program::Error>,
    ) -> Result<Side<'p, 'd>, turbonop_program::Error> {
        let sections = sections(image);
        let all = names(&spans(&sections))?;
        let pointer = u64::from(image.arch().pointer_size().unwrap_or(8));
        let mut slots = image.pointer_slots();
        slots.extend(crate::elf::address_tables(image, &sections));
        // (An object's tables of narrower addresses, its exception data
        // among them, as its relocations say.)
        if let Some(placement) = image.placement() {
            slots.extend(placement.references.iter().filter_map(|r| match r.kind {
                turbonop_image::ReferenceKind::Address(width) if u64::from(width) != pointer => {
                    Some(PointerSlot {
                        address: r.address,
                        width,
                        target: r.target,
                    })
                }
                _ => None,
            }));
        }
        slots.sort_by_key(|s| s.address);
        slots.dedup_by_key(|s| s.address);
        Ok(Side {
            image,
            thumb: turbonop_image::ThumbCode::of(image),
            called: program
                .filter(|_| image.pe().is_some() && !equivalent)
                .and_then(|p| p.model().ok())
                .map(|m| {
                    m.groups
                        .iter()
                        .filter(|g| g.name.starts_with(".CRT$X") || g.name.starts_with(".rtc$"))
                        .map(|g| (g.name.clone(), g.addr, g.size.vm))
                        .collect()
                })
                .unwrap_or_default(),
            data: program.map_or_else(|| image.data(), |p| p.data),
            dwarf: program
                .and_then(|p| p.debug.dwarf())
                .filter(|d| !d.is_none() && !d.units().is_empty()),
            bytecode: program.and_then(|p| p.debug.bytecode()),
            bitcode: program
                .and_then(|p| p.debug.bitcode())
                .map(turbonop_references::bitcode::items),
            lengths: crate::runtime::function_lengths(image),
            contrib_starts: all
                .contribution_starts()
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect(),
            names: all.clone(),
            all,
            sections,
            starts: Vec::new(),
            table: {
                let mut table = image.function_table();
                table.sort_unstable();
                table
            },
            pointer,
            assembly: Assembly::of(image),
            through_stubs: equivalent,
            tls: crate::runtime::tls_template(image).map(|t| (t.address, t.size)),
            ends: turbonop_hash::Map::default(),
            slots,
            imports: image
                .import_slots()
                .into_iter()
                .map(|s| (s.address, s.qualified_name()))
                .collect(),
        })
    }

    /// Makes `a` and `b` describe addresses alike: by the names both have
    /// (a map's statics, say, that the other image's names lack, would
    /// otherwise split its functions differently).
    pub fn pair(a: &mut Self, b: &mut Self) {
        let set = |s: &Self| -> turbonop_hash::Set<String> {
            s.all.list.iter().map(|n| n.name.clone()).collect()
        };
        let (na, nb) = (set(a), set(b));
        // (What an object refers to and doesn't define is never another
        // object's guess of a name: each as it is.)
        let outside = |s: &Self| -> Vec<String> {
            let names = s.all.list.iter().filter(|n| s.is_outside(n.address));
            names.map(|n| n.name.clone()).collect()
        };
        let (oa, ob) = (outside(a), outside(b));
        let both: turbonop_hash::Set<&str> = na
            .iter()
            .filter(|n| nb.contains(*n))
            .chain(oa.iter().chain(&ob))
            .map(String::as_str)
            .collect();
        for s in [a, b] {
            s.names = s.all.restricted(&both, &spans(&s.sections));
            if s.through_stubs {
                for n in s.names.list.iter().filter(|n| n.size > 0) {
                    s.ends
                        .entry(n.address.saturating_add(n.size))
                        .or_default()
                        .push(n.name.clone());
                }
            }
            let mut starts: Vec<u64> = s
                .all
                .list
                .iter()
                .map(|n| n.address)
                .chain(s.lengths.keys().copied())
                // (And where each section contribution starts and ends: a
                // datum ends with its contribution, not at the next name
                // past what an incremental image put after it, unnamed.)
                .chain(s.all.contribution_bounds())
                .collect();
            starts.sort_unstable();
            starts.dedup();
            s.starts = starts;
        }
    }

    /// What its code is of: a .NET assembly's is IL, whatever machine its
    /// header is for (a mixed one's methods that are IL, [`Self::assembly`]
    /// has).
    pub fn arch(&self) -> Arch {
        let managed = self.image.pe().is_some_and(|pe| {
            pe.data_directory(turbonop_pe_image::directory::COM_DESCRIPTOR)
                .is_some()
        }) && !self.assembly.as_ref().is_some_and(Assembly::is_mixed);
        if managed {
            return Arch::Msil;
        }
        self.image.arch()
    }

    pub fn is_pe(&self) -> bool {
        self.image.format() == Format::Pe
    }

    /// The value of `bytes`, a word of the image's data.
    pub fn word(&self, bytes: &[u8]) -> u64 {
        let add = |v: u64, &b: &u8| (v << 8) | u64::from(b);
        match self.image.endian() {
            turbonop_core::Endian::Big => bytes.iter().fold(0, add),
            turbonop_core::Endian::Little => bytes.iter().rev().fold(0, add),
        }
    }

    /// Where a pointer whose value is `value` points, as this image's
    /// addresses go.
    pub fn pointed(&self, value: u64) -> u64 {
        value.wrapping_sub(self.image.pointer_base())
    }

    /// How far a name at `address` of size `size` (perhaps only a guess)
    /// can extend: no further than the next thing that starts.
    pub fn extent(&self, address: u64, size: u64) -> u64 {
        if let Some(&n) = self.lengths.get(&address) {
            return n;
        }
        let i = self.starts.partition_point(|&s| s <= address);
        match self.starts.get(i) {
            Some(&next) => size.min(next - address),
            None => size,
        }
    }

    /// The section `address` is in.
    pub fn section_at(&self, address: u64) -> Option<&Span> {
        self.sections.iter().find(|s| s.holds(address))
    }

    /// Whether `address` is in a section of code.
    pub fn in_code(&self, address: u64) -> bool {
        // (A PE section by how it is mapped; a Mach-O segment of code maps
        // its constants executable too.)
        let code = if self.is_pe() {
            SectionFlags::EXECUTE
        } else {
            SectionFlags::CODE
        };
        self.section_at(address)
            .is_some_and(|s| s.flags.contains(code))
    }

    /// Whether `address` is in a section of read-only data (neither code
    /// nor writable).
    pub fn in_read_only_data(&self, address: u64) -> bool {
        !self.in_code(address)
            && self
                .section_at(address)
                .is_some_and(|s| !s.flags.contains(SectionFlags::WRITE))
    }

    /// Whether `address` is where something an object refers to, and
    /// doesn't define, is laid out.
    pub fn is_outside(&self, address: u64) -> bool {
        let placement = self.image.placement();
        placement.is_some_and(|p| p.symbol_at(address).is_some())
    }

    /// What holds `address`, by the names both images have.
    pub fn named(&self, address: u64) -> Place {
        // (Inside the image, named or not; the headers by how far into the
        // image they are: a PE image's __ImageBase is its RVA 0.)
        if !self
            .sections
            .iter()
            .any(|x| x.mapped && address >= x.address && address - x.address < x.size)
            // (A WebAssembly module's zeroed data is in no section, nor is
            // what an object doesn't define: only names say it is there.)
            && (self.image.wasm().is_none() && !self.is_outside(address)
                || self.all.at(address).is_none())
        {
            return self.header_offset(address).map(|at| {
                let name = format!("headers+{at:#x}");
                Some((vec![name], 0))
            });
        }
        let shared = self.names.all_at(address);
        let own = self.all.at(address).map(|(n, _)| n.address);
        if shared.is_none() {
            if self.through_stubs {
                if let Some(target) = self.stub_target(address) {
                    return self.named(target);
                }
            } else if own.is_none()
                && let Some(name) = self.made_by_linker(address)
            {
                return Some(Some((vec![name], 0)));
            }
        }
        if let (Some((_, off)), Some(start)) = (&shared, own)
            && start != address - off
        {
            return Some(None);
        }
        Some(shared.map(|(n, off)| (n.into_iter().map(str::to_owned).collect(), off)))
    }

    /// How far into the image `address` is, if it is before every section:
    /// in its headers.
    fn header_offset(&self, address: u64) -> Option<u64> {
        let start = self.image.mapping()?.file_address;
        let first = self
            .sections
            .iter()
            .filter(|s| s.mapped && s.address >= start)
            .map(|s| s.address)
            .min()
            .unwrap_or(0x1000);
        (address >= start && address < first).then(|| address - start)
    }

    /// What `address`, which no symbol names, is, if the linker made it: a
    /// word that holds an import's address, or another's, or a stub that
    /// jumps to an import.
    fn made_by_linker(&self, address: u64) -> Option<String> {
        if let Some(n) = self.imports.get(&address) {
            return Some(format!("[the address of {n}]"));
        }
        if self.section_at(address).is_some_and(|s| s.addresses)
            && let Some(target) = self.slot_at(address).and_then(|s| s.target)
            && target != address
            && self.names.at(target).is_some()
        {
            return Some(format!("[the address of {}]", self.names.describe(target)));
        }
        self.imported_by_stub(address)
            .map(|n| format!("[a stub for {n}]"))
    }

    /// The import the stub at `address` jumps to: code whose first
    /// reference to anything, in a stub's length, is the word that holds
    /// the import's address.
    fn imported_by_stub(&self, address: u64) -> Option<&str> {
        const STUB: u64 = 16;
        if self.imports.is_empty() || self.is_pe() || !self.in_code(address) {
            return None;
        }
        let code = self.bytes(address, STUB);
        let mut refs = Vec::new();
        let entry = self.code_entry(address);
        turbonop_xref::scan_image(self.arch(), self.mode(), &code, entry, None, &mut refs);
        let to = refs.iter().find(|r| r.to != address)?.to;
        self.imports.get(&to).map(String::as_str)
    }

    /// `address`, its low bit set if the code there is 32-bit ARM's T32.
    pub fn code_entry(&self, address: u64) -> u64 {
        self.thumb.entry(address)
    }

    /// What the absolute addresses 32-bit ARM's code builds are more than
    /// the image's own.
    pub fn code_bias(&self) -> u64 {
        if self.arch() == turbonop_core::Arch::Arm {
            self.image.pointer_base()
        } else {
            0
        }
    }

    /// How its code is read (its words' byte order, MIPS's flags).
    pub fn mode(&self) -> turbonop_xref::Mode {
        turbonop_listing::disasm::code_mode(self.image)
    }

    /// Whether what is at `address` never changes as the program runs:
    /// read-only data, or data only the loader writes.
    pub fn is_constant(&self, address: u64) -> bool {
        self.in_read_only_data(address)
            || self.section_at(address).is_some_and(|s| {
                s.name.starts_with(".data.rel.ro") || s.name.starts_with("__DATA_CONST,")
            })
    }

    /// The word the loader writes an address into at `address`.
    fn slot_at(&self, address: u64) -> Option<&PointerSlot> {
        let i = self
            .slots
            .binary_search_by_key(&address, |s| s.address)
            .ok()?;
        self.slots.get(i)
    }

    /// The words the loader writes addresses into in the `size` bytes at
    /// `address`.
    pub fn slots_in(&self, address: u64, size: u64) -> &[PointerSlot] {
        let end = address.saturating_add(size);
        let i = self.slots.partition_point(|s| s.address < address);
        let j = self.slots.partition_point(|s| s.address < end);
        self.slots.get(i..j).unwrap_or(&[])
    }

    /// The address the linker's table of addresses (see [`Span::addresses`])
    /// has at `slot`, if it is one's.
    pub fn got_entry(&self, slot: u64) -> Option<u64> {
        self.section_at(slot).filter(|s| s.addresses)?;
        self.slots_in(slot, 1).first()?.target
    }

    /// What the loader writes into `slot`: the place it is the address of.
    pub fn slot_place(&self, slot: &PointerSlot) -> Place {
        if let Some(n) = self.imports.get(&slot.address) {
            return Some(Some((vec![n.clone()], 0)));
        }
        match slot.target {
            Some(t) => self.named(t),
            None => Some(None),
        }
    }

    /// Where the stub at `address` jumps: a `jmp rel32` (x64) that no name
    /// starts at, to a place in code other than itself; `None` if it isn't
    /// one.
    fn stub_target(&self, address: u64) -> Option<u64> {
        if self.pointer != 8
            || !self.in_code(address)
            || self
                .all
                .at(address)
                .is_some_and(|(n, _)| n.address == address)
        {
            return None;
        }
        let b = self.bytes(address, 5);
        let &[0xE9, b0, b1, b2, b3] = &b[..] else {
            return None;
        };
        let rel = i32::from_le_bytes([b0, b1, b2, b3]);
        let target = address.checked_add(5)?.checked_add_signed(i64::from(rel))?;
        (target != address && self.in_code(target)).then_some(target)
    }

    /// The bytes at `address`, `len` of them (no further than its section
    /// reaches): what the file has, and zeros past it, to the section's
    /// size in memory (its uninitialized part).
    pub fn bytes(&self, address: u64, len: u64) -> Cow<'d, [u8]> {
        let Some(s) = self.section_at(address) else {
            return Cow::Borrowed(&[]);
        };
        let at = address - s.address;
        // (No more zeros than a section of the largest images, past what the
        // file really has: a section's sizes, in memory and in the file, are
        // what a damaged file says they are. Of code, no more than a page:
        // each two of its zeros would be read as an instruction.)
        let code = [SectionFlags::CODE, SectionFlags::EXECUTE];
        let most_zeros: u64 = if code.iter().any(|&f| s.flags.contains(f)) {
            1 << 12
        } else {
            1 << 26
        };
        let raw = s.file_size.saturating_sub(at).min(len);
        let range = || {
            let start = usize::try_from(s.file_offset.checked_add(at)?).ok()?;
            self.data
                .get(start..start.checked_add(usize::try_from(raw).ok()?)?)
        };
        let have = range().unwrap_or(&[]);
        let most = (have.len() as u64).saturating_add(most_zeros);
        let len = len.min(s.extent() - at).min(most);
        let len = usize::try_from(len).unwrap_or(0);
        if have.len() == len {
            return Cow::Borrowed(have);
        }
        let mut v = have.to_vec();
        v.resize(len, 0);
        Cow::Owned(v)
    }

    /// How many of the `len` bytes at `address` the file has.
    pub fn bytes_in_file(&self, address: u64, len: u64) -> u64 {
        let Some(s) = self.section_at(address) else {
            return 0;
        };
        let at = address - s.address;
        let to_end = (self.data.len() as u64).saturating_sub(s.file_offset.saturating_add(at));
        len.min(s.file_size.saturating_sub(at)).min(to_end)
    }

    /// Whether the file holds the image's code (a debug file apart from its
    /// program describes it without).
    pub fn holds_code(&self) -> bool {
        self.image.kind() != turbonop_image::FileType::Debug
            && self.sections.iter().any(|s| s.mapped && s.file_size > 0)
    }

    /// Comparing for equivalence, whether `x` here (named `nx`: see
    /// [`Side::named`]) and `y` in `other` (named `ny`), which the names
    /// both have don't settle, are the same place by how each link laid
    /// out its inputs: as far into the same section contribution (an
    /// object's unnamed table or string), or just past the same name
    /// (`&x + 1`), unless both start a name there too (that, the names
    /// decide: a full link has nothing between `__xd_a` and `__xd_z`, so
    /// `&__xd_a + 1` is where `__xd_z` starts; an incremental link's slack
    /// is between them).
    pub fn same_by_layout(
        &self,
        x: u64,
        nx: &Place,
        other: &Side<'_, '_>,
        y: u64,
        ny: &Place,
    ) -> bool {
        // (Contributions alike in a module's, which can't be told apart,
        // aren't the same place: see `names::contribution_ids`.)
        if let (Some(cx), Some(cy)) = (self.all.contribution(x), other.all.contribution(y))
            && cx == cy
            && !cx.0.ends_with('~')
        {
            return true;
        }
        let starts = |n: &Place| matches!(n, Some(Some((_, 0))));
        !(starts(nx) && starts(ny))
            && match (self.ends.get(&x), other.ends.get(&y)) {
                (Some(ex), Some(ey)) => ex.iter().any(|n| ey.contains(n)),
                _ => false,
            }
    }

    /// Comparing for equivalence, the address of offset `v` in the TLS
    /// template (where a thread-local's offset, in code, names it); `None`
    /// past the template or otherwise.
    pub fn tls_place(&self, v: u64) -> Option<u64> {
        let (start, size) = self.tls.filter(|_| self.through_stubs)?;
        (v < size).then(|| start.saturating_add(v))
    }

    /// What is at `address`, by the names both images have (through a
    /// stub, comparing for equivalence: an incremental link's entry point
    /// and callbacks are its stubs').
    pub fn describe(&self, address: u64) -> String {
        if self.names.all_at(address).is_some() {
            return self.names.describe(address);
        }
        if !self.through_stubs {
            return match self.made_by_linker(address) {
                Some(n) if self.all.at(address).is_none() => n,
                _ => self.names.describe(address),
            };
        }
        // (Comparing for equivalence: through a stub; else, outside every
        // name, by the section contribution that holds it, alike in two
        // links of the same inputs however far each moved it.)
        if let Some(t) = self.stub_target(address) {
            return self.names.describe(t);
        }
        match self.all.contribution(address) {
            Some((key, off)) => format!("[{key}]+{off:#x}"),
            None => self.names.describe(address),
        }
    }

    /// A pointer's value, by what it points to.
    pub fn describe_pointer(&self, value: u64) -> String {
        if value == 0 {
            return "0".into();
        }
        let at = self.pointed(value);
        if self.image.extent().is_some_and(|(start, _)| value < start)
            || self.is_pe() && u32::try_from(at).is_err()
        {
            return format!("{value:#x}");
        }
        self.describe(at)
    }
}

/// Each section's address and size, for names' sizes (those without
/// addresses of their own with none).
fn spans(sections: &[Span]) -> Vec<(u64, u64)> {
    sections
        .iter()
        .map(|s| (s.address, if s.mapped { s.extent() } else { 0 }))
        .collect()
}

fn sections(image: &AnyImage<'_>) -> Vec<Span> {
    let elf = image.elf().is_some();
    image
        .sections()
        .iter()
        .map(|s| {
            let text = |b: &[u8]| String::from_utf8_lossy(b).into_owned();
            // (`.tbss`: its addresses are those of the sections after it.)
            const SHF_TLS: u32 = 0x400;
            let template = elf && s.raw_flags & SHF_TLS != 0 && s.file_size == 0;
            Span {
                address: s.address,
                size: s.vm_size,
                file_offset: s.file_offset,
                file_size: s.file_size,
                name: if s.segment.is_empty() {
                    text(s.name)
                } else {
                    format!("{},{}", text(s.segment), text(s.name))
                },
                flags: s.flags,
                addresses: match image.format() {
                    Format::Elf => {
                        [b".got" as &[u8], b".got.plt", b".got2", b".toc"].contains(&s.name)
                    }
                    Format::MachO => [
                        b"__got" as &[u8],
                        b"__auth_got",
                        b"__la_symbol_ptr",
                        b"__nl_symbol_ptr",
                    ]
                    .contains(&s.name),
                    _ => false,
                },
                mapped: s.vm_size > 0
                    && !template
                    // (A PE image loads every section it lists.)
                    && (image.pe().is_some() || !s.flags.contains(SectionFlags::NOT_LOADED)),
            }
        })
        .collect()
}
