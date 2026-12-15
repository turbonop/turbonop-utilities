//! Reading a member's DWARF ([`Source`]): its debug sections with their
//! relocations, its units, their DIEs, line tables, and roots.

use super::keep::declarable;
use super::*;

fn reloc_size(machine: Machine, rtype: u32) -> Option<usize> {
    crate::elf::debug_reloc_size(machine, rtype)
}

fn read_uint(b: &[u8], at: usize, n: usize, endian: Endian) -> Option<u64> {
    Reader::new(
        b,
        at,
        match endian {
            Endian::Little => turbonop_core::Endian::Little,
            Endian::Big => turbonop_core::Endian::Big,
        },
    )
    .uint(n)
}

pub(super) fn core_endian(e: Endian) -> turbonop_core::Endian {
    match e {
        Endian::Little => turbonop_core::Endian::Little,
        Endian::Big => turbonop_core::Endian::Big,
    }
}

impl<'p> Source<'p> {
    /// Reads `obj`'s DWARF. `owner` gives each section's unit, so that only
    /// sections of units get roots.
    pub(crate) fn new(obj: &'p Object<'p>, owner: &[Option<usize>], dwo: Dwo<'_>) -> Result<Self> {
        let machine = obj.header.machine;
        let (abs32, abs64) = match machine {
            Machine::X86_64 => (
                relocation::x86_64::R_X86_64_32,
                relocation::x86_64::R_X86_64_64,
            ),
            Machine::AARCH64 => (
                relocation::aarch64::R_AARCH64_ABS32,
                relocation::aarch64::R_AARCH64_ABS64,
            ),
            _ => return Err("a machine whose debug relocations aren't rewritten"),
        };
        if obj.class() != turbonop_elf_object::Class::Elf64 {
            return Err("a 32-bit object");
        }
        let endian = obj.endian();
        let symbols = obj.symbols();
        // The debug sections outside groups.
        let mut index: [Option<usize>; KINDS] = [None; KINDS];
        let mut kind_of_section: Vec<Option<Kind>> = vec![None; obj.sections.len()];
        for (i, s) in obj.sections.iter().enumerate() {
            let Some(k) = Kind::of(&s.name) else {
                continue;
            };
            if s.flags & section_flags::GROUP != 0 || owner.get(i).copied().flatten().is_some() {
                continue;
            }
            if s.flags & section_flags::COMPRESSED != 0 {
                return Err("compressed debug sections");
            }
            if index[k as usize].is_some() {
                return Err("two debug sections of one kind");
            }
            index[k as usize] = Some(i);
            kind_of_section[i] = Some(k);
        }
        let sym_kind: Vec<Option<Kind>> = symbols
            .iter()
            .map(|s| {
                if s.bind() == SymbolBinding::LOCAL && s.in_section() {
                    kind_of_section.get(s.shndx as usize).copied().flatten()
                } else {
                    None
                }
            })
            .collect();
        let mut rels_of: BTreeMap<usize, Vec<SourceRelocation>> = BTreeMap::new();
        for s in &obj.sections {
            if !s.is_relocations() {
                continue;
            }
            let t = s.info as usize;
            if kind_of_section.get(t).copied().flatten().is_none() {
                continue;
            }
            // (RELA, or CREL with addends: REL and CREL without them hold
            // implicit addends in the bytes.)
            let explicit = s.kind == turbonop_elf::SectionType::RELA
                || matches!(&s.data, Data::Relocations(r) if r.crel_addends() == Some(true));
            if !explicit {
                return Err("REL debug relocations");
            }
            let Data::Relocations(rs) = &s.data else {
                continue;
            };
            let e = rels_of.entry(t).or_default();
            e.reserve(rs.len());
            for r in rs {
                e.push(SourceRelocation {
                    offset: r.offset,
                    rtype: obj.relocation_type(r),
                    sym: obj.relocation_symbol(r).0,
                    addend: r.addend,
                });
            }
        }
        let mut debug_sections: Vec<Option<SourceDebugSection<'p>>> =
            (0..KINDS).map(|_| None).collect();
        for (k, at) in index.iter().enumerate() {
            let Some(at) = *at else { continue };
            let s = &obj.sections[at];
            let Data::Bytes(b) = &s.data else {
                return Err("a debug section without contents");
            };
            let mut rels = rels_of.remove(&at).unwrap_or_default();
            rels.sort_by_key(|r| r.offset);
            let kind = index_kind(k);
            // The relocations to debug sections, applied to a copy (a
            // section without them, such as `.debug_str`, is read in place).
            let mut applied: Vec<(usize, usize, u64)> = Vec::with_capacity(rels.len());
            for r in &rels {
                let size = reloc_size(machine, r.rtype).ok_or("a debug relocation not known")?;
                if !kind.relocated() {
                    return Err("relocations in a string or abbreviation section");
                }
                let Some(_) = sym_kind.get(r.sym as usize).copied().flatten() else {
                    continue;
                };
                let value = symbols[r.sym as usize].value.wrapping_add(r.addend as u64);
                applied.push((r.offset as usize, size, value));
            }
            let bytes: Cow<'p, [u8]> = if applied.is_empty() {
                Cow::Borrowed(&b[..])
            } else {
                let mut bytes = b.to_vec();
                for (at, size, value) in applied {
                    crate::elf::put(&mut bytes, at, size, value, endian);
                }
                Cow::Owned(bytes)
            };
            debug_sections[k] = Some(SourceDebugSection { bytes, rels });
        }
        let mut src = Source {
            symbols: symbols
                .iter()
                .map(|s| SourceSymbol {
                    global: s.bind() != SymbolBinding::LOCAL,
                    section: s.in_section().then_some(s.shndx as usize),
                    value: s.value,
                    section_symbol: s.kind() == SymbolType::SECTION,
                })
                .collect(),
            sections: obj
                .sections
                .iter()
                .map(|s| {
                    let size = match &s.data {
                        Data::Bytes(b) => b.len() as u64,
                        _ => s.nobits_size,
                    };
                    SourceSection {
                        code: s.flags & section_flags::EXECINSTR != 0
                            && s.flags & section_flags::ALLOC != 0,
                        size,
                    }
                })
                .collect(),
            atoms: None,
            extents: Vec::new(),
            complete: false,
            _p: core::marker::PhantomData,
            endian,
            abs32,
            abs64,
            debug_sections,
            sym_kind,
            obj_str: None,
            skeleton: None,
            compile_units: Vec::new(),
            roots: BTreeMap::new(),
        };
        if src.debug_sections[Kind::Info as usize].is_none() {
            return Ok(src);
        }
        src.split(dwo)?;
        src.read_units(owner)?;
        Ok(src)
    }

    /// The bytes of the debug section of kind `k` (none if it has none).
    pub(super) fn section_bytes(&self, k: Kind) -> &[u8] {
        self.debug_sections[k as usize]
            .as_ref()
            .map_or(&[], |s| &s.bytes)
    }

    /// The section a relocation to a string section of kind `k` reads:
    /// the member's own (a split unit's strings are the `.dwo`'s).
    pub(super) fn reloc_str(&self, k: Kind) -> &[u8] {
        match (&self.obj_str, k) {
            (Some(s), Kind::Str) => s,
            _ => self.section_bytes(k),
        }
    }

    /// The relocations of the debug section of kind `k`, by offset.
    fn relocations(&self, k: Kind) -> &[SourceRelocation] {
        self.debug_sections[k as usize]
            .as_ref()
            .map_or(&[], |s| &s.rels)
    }

    fn dwarf(&self) -> Sections<'_> {
        let mut s = Sections::new(core_endian(self.endian));
        s.info = self.section_bytes(Kind::Info);
        s.abbrev = self.section_bytes(Kind::Abbrev);
        s.str = self.section_bytes(Kind::Str);
        s.line_str = self.section_bytes(Kind::LineStr);
        s.str_offsets = self.section_bytes(Kind::StrOffsets);
        s.addr = self.section_bytes(Kind::Addr);
        s.ranges = self.section_bytes(Kind::Ranges);
        s.rnglists = self.section_bytes(Kind::Rnglists);
        s.loc = self.section_bytes(Kind::Loc);
        s.loclists = self.section_bytes(Kind::Loclists);
        s.line = self.section_bytes(Kind::Line);
        s
    }

    /// The relocation at `offset` of `k`, if any.
    fn rel_at(&self, k: Kind, offset: u64) -> Option<&SourceRelocation> {
        let rels = self.relocations(k);
        let i = rels.partition_point(|r| r.offset < offset);
        rels.get(i).filter(|r| r.offset == offset)
    }

    /// The relocations in `[start, end)` of `k`.
    pub(super) fn rels_in(&self, k: Kind, start: u64, end: u64) -> &[SourceRelocation] {
        let rels = self.relocations(k);
        let lo = rels.partition_point(|r| r.offset < start);
        let hi = rels.partition_point(|r| r.offset < end);
        &rels[lo..hi]
    }

    /// The address of `n` bytes at `offset` of `k`.
    pub(super) fn addr_at(&self, k: Kind, offset: u64, n: usize) -> Result<Addr> {
        if let Some(r) = self.rel_at(k, offset)
            && self
                .sym_kind
                .get(r.sym as usize)
                .copied()
                .flatten()
                .is_none()
        {
            return Ok(Addr::SourceSymbol {
                sym: r.sym,
                addend: r.addend,
                rtype: r.rtype,
            });
        }
        read_uint(self.section_bytes(k), offset as usize, n, self.endian)
            .map(Addr::Const)
            .ok_or("an address past its section")
    }

    /// The address at `index` of the unit's `.debug_addr` entries.
    pub(super) fn indexed(&self, cu: &CompileUnit, index: u64) -> Result<Addr> {
        let n = u64::from(cu.address_size);
        let at = cu
            .addr_base
            .checked_add(index.checked_mul(n).ok_or("a bad address index")?)
            .ok_or("a bad address index")?;
        self.addr_at(Kind::Addr, at, usize::from(cu.address_size))
    }

    /// The member section an address is in, if it names one of the
    /// member's sections by a local symbol or a definition.
    fn section_of(&self, a: Addr) -> Option<usize> {
        self.locate(a).map(|(s, _)| s)
    }

    /// The section (for Mach-O, the atom) an address is in, and its offset
    /// in it, if it names one of the member's by a local symbol or a
    /// definition.
    pub(super) fn locate(&self, a: Addr) -> Option<(usize, i64)> {
        let Addr::SourceSymbol { sym, addend, .. } = a else {
            return None;
        };
        let s = self.symbols.get(sym as usize)?;
        if s.global && s.section.is_none() {
            return None;
        }
        let sec = s.section?;
        let off = addend.wrapping_add(if s.section_symbol { 0 } else { s.value as i64 });
        match &self.atoms {
            None => Some((sec, off)),
            Some(atoms) => {
                let list = atoms.get(sec)?;
                let o = u64::try_from(off).ok()?;
                let k = list.partition_point(|x| x.0 <= o).checked_sub(1)?;
                let (start, end, id) = list[k];
                (o < end).then_some((id, (o - start) as i64))
            }
        }
    }

    pub(super) fn unit<'s>(&'s self, cu: &CompileUnit) -> Result<Unit<'s>> {
        let mut u = Unit::at(self.dwarf(), cu.offset).ok_or("a unit that doesn't read")?;
        u.addr_base = cu.addr_base;
        u.str_offsets_base = cu.str_offsets_base;
        u.rnglists_base = cu.rnglists_base;
        u.loclists_base = cu.loclists_base;
        Ok(u)
    }

    /// A split unit (DWARF 5's `-gsplit-dwarf`): reads its skeleton, finds
    /// its `.dwo` file with `dwo`, and puts the `.dwo`'s sections in place
    /// of the member's, but for `.debug_addr` and `.debug_line`, which the
    /// skeleton's unit keeps in the member.
    fn split(&mut self, dwo: Dwo<'_>) -> Result<()> {
        let dwarf = self.dwarf();
        // DWARF 5's skeleton unit, or GNU's DWARF 4 one: a compile unit
        // with `DW_AT_GNU_dwo_id`.
        let gnu_id = |u: &Unit<'_>| -> Option<u64> {
            if u.version >= 5 {
                return None;
            }
            let a = Abbrevs::parse(dwarf.abbrev, u.abbrev_offset, dwarf.endian)?;
            let (_, top) = read_die(u, &a, u.dies).ok()?;
            let id = top.iter().find(|x| x.name == DW_AT_GNU_DWO_ID)?;
            u.uint(&id.value)
        };
        let Some(u) = Unit::iter(dwarf, turbonop_dwarf::UnitSection::Info, 0)
            .find(|u| u.unit_type == DW_UT_SKELETON || gnu_id(u).is_some())
        else {
            return Ok(());
        };
        let gnu_dwo_id = gnu_id(&u);
        let abbrevs = Abbrevs::parse(dwarf.abbrev, u.abbrev_offset, dwarf.endian)
            .ok_or("an abbreviation table that doesn't read")?;
        let (_, top) = read_die(&u, &abbrevs, u.dies)?;
        let attrs: Vec<Attr<'_>> = top
            .iter()
            .map(|a| Attr {
                name: a.name,
                form: a.form,
                value: a.value,
            })
            .collect();
        let mut unit = u;
        unit.set_bases(&attrs);
        let string = |name: u16| {
            top.iter()
                .find(|a| a.name == name)
                .and_then(|a| unit.string(&a.value))
                .map(|s| s.bytes.to_vec())
        };
        let dwo_name = string(DW_AT_DWO_NAME)
            .or_else(|| string(DW_AT_GNU_DWO_NAME))
            .ok_or("a skeleton without DW_AT_dwo_name")?;
        let comp_dir = string(DW_AT_COMP_DIR).unwrap_or_default();
        let mut strings = Vec::new();
        for n in [DW_AT_NAME, DW_AT_COMP_DIR, DW_AT_PRODUCER] {
            if let Some(s) = string(n) {
                strings.push((n, s));
            }
        }
        let probe = CompileUnit {
            offset: u.offset,
            version: u.version,
            address_size: u.address_size,
            abbrevs: abbrevs.clone(),
            dies: Vec::new(),
            low_pc: Addr::Const(0),
            addr_base: unit.addr_base,
            str_offsets_base: unit.str_offsets_base,
            rnglists_base: unit.rnglists_base,
            loclists_base: unit.loclists_base,
            gnu_split: None,
            declarable: Vec::new(),
            line: None,
            header: LineHeader::default(),
            seqs: Vec::new(),
            by_section: BTreeMap::new(),
            rows: Vec::new(),
            params: None,
            file_keys: Vec::new(),
        };
        let low_pc = match top.iter().find(|a| a.name == DW_AT_LOW_PC) {
            Some(a) => self.attr_addr(&probe, a)?,
            None => Addr::Const(0),
        };
        let stmt = top
            .iter()
            .find(|a| a.name == DW_AT_STMT_LIST)
            .and_then(|a| unit.uint(&a.value));
        let gnu = gnu_dwo_id.map(|_| {
            top.iter()
                .find(|a| a.name == DW_AT_GNU_RANGES_BASE)
                .and_then(|a| unit.uint(&a.value))
                .unwrap_or(0)
        });
        let skeleton = Skeleton {
            dwo_id: u.dwo_id.or(gnu_dwo_id).ok_or("a skeleton without its ID")?,
            gnu,
            addr_base: unit.addr_base,
            low_pc,
            stmt,
            strings,
        };
        let bytes = dwo(&comp_dir, &dwo_name).ok_or("its .dwo file isn't found")?;
        let file = Object::parse(&bytes).map_err(|_| "its .dwo file doesn't read")?;
        let mut found = [false; KINDS];
        let mut taken: Vec<(Kind, Vec<u8>)> = Vec::new();
        for s in &file.sections {
            let Some(base) = s.name.strip_suffix(b".dwo") else {
                continue;
            };
            let Some(k) = Kind::of(base) else { continue };
            // (DWARF 4's range lists stay in the member's `.debug_ranges`;
            // `.debug_line.dwo` is type units'.)
            let wanted = match k {
                Kind::Info | Kind::Abbrev | Kind::Str | Kind::StrOffsets => true,
                Kind::Loclists | Kind::Rnglists => gnu.is_none(),
                Kind::Loc => gnu.is_some(),
                _ => false,
            };
            if !wanted {
                continue;
            }
            if s.flags & section_flags::COMPRESSED != 0 {
                return Err("compressed debug sections");
            }
            if found[k as usize] {
                return Err("two debug sections of one kind");
            }
            found[k as usize] = true;
            if let Data::Bytes(b) = &s.data {
                taken.push((k, b.to_vec()));
            }
        }
        if !found[Kind::Info as usize] {
            return Err("a .dwo file without .debug_info.dwo");
        }
        self.obj_str = Some(self.section_bytes(Kind::Str).to_vec());
        let replaced: &[Kind] = if gnu.is_some() {
            &[
                Kind::Info,
                Kind::Abbrev,
                Kind::Str,
                Kind::StrOffsets,
                Kind::Loc,
            ]
        } else {
            &[
                Kind::Info,
                Kind::Abbrev,
                Kind::Str,
                Kind::StrOffsets,
                Kind::Loclists,
                Kind::Rnglists,
            ]
        };
        for &k in replaced {
            self.debug_sections[k as usize] = None;
        }
        for (k, b) in taken {
            self.debug_sections[k as usize] = Some(SourceDebugSection {
                bytes: Cow::Owned(b),
                rels: Vec::new(),
            });
        }
        self.skeleton = Some(skeleton);
        Ok(())
    }
    fn read_units(&mut self, owner: &[Option<usize>]) -> Result<()> {
        let dwarf = self.dwarf();
        let units: Vec<Unit<'_>> =
            Unit::iter(dwarf, turbonop_dwarf::UnitSection::Info, 0).collect();
        let mut compile_units = Vec::new();
        for u in &units {
            if u.dwarf64 {
                return Err("64-bit DWARF");
            }
            let skeleton = self.skeleton.as_ref();
            match skeleton {
                // A split unit: the one the skeleton names.
                Some(sk) if sk.gnu.is_some() => {
                    // GNU's: a DWARF 4 compile unit with the skeleton's ID.
                    let id = Abbrevs::parse(dwarf.abbrev, u.abbrev_offset, dwarf.endian)
                        .and_then(|a| read_die(u, &a, u.dies).ok().map(|(_, t)| t))
                        .and_then(|t| {
                            let a = t.iter().find(|a| a.name == DW_AT_GNU_DWO_ID)?;
                            u.uint(&a.value)
                        });
                    if u.version >= 5 || u.unit_type != DW_UT_COMPILE || id != Some(sk.dwo_id) {
                        continue;
                    }
                }
                Some(sk) => {
                    if u.unit_type != DW_UT_SPLIT_COMPILE || u.dwo_id != Some(sk.dwo_id) {
                        continue;
                    }
                }
                None => {
                    if u.unit_type != DW_UT_COMPILE && u.unit_type != DW_UT_PARTIAL {
                        if u.unit_type == DW_UT_SKELETON || u.unit_type == DW_UT_SPLIT_COMPILE {
                            return Err("split DWARF");
                        }
                        continue;
                    }
                }
            }
            let abbrevs = Abbrevs::parse(dwarf.abbrev, u.abbrev_offset, dwarf.endian)
                .ok_or("an abbreviation table that doesn't read")?;
            let mut cu = CompileUnit {
                offset: u.offset,
                version: u.version,
                address_size: u.address_size,
                abbrevs,
                dies: Vec::new(),
                low_pc: Addr::Const(0),
                addr_base: u.addr_base,
                str_offsets_base: u.str_offsets_base,
                rnglists_base: u.rnglists_base,
                loclists_base: u.loclists_base,
                gnu_split: None,
                declarable: Vec::new(),
                line: None,
                header: LineHeader::default(),
                seqs: Vec::new(),
                by_section: BTreeMap::new(),
                rows: Vec::new(),
                params: None,
                file_keys: Vec::new(),
            };
            // The unit's DIE: its bases.
            let (_, top) = read_die(u, &cu.abbrevs, u.dies)?;
            let attrs: Vec<Attr<'_>> = top
                .iter()
                .map(|a| Attr {
                    name: a.name,
                    form: a.form,
                    value: a.value,
                })
                .collect();
            let mut unit = *u;
            unit.set_bases(&attrs);
            cu.addr_base = unit.addr_base;
            cu.str_offsets_base = unit.str_offsets_base;
            cu.rnglists_base = unit.rnglists_base;
            cu.loclists_base = unit.loclists_base;
            if let Some(sk) = skeleton {
                // A split unit's addresses are the skeleton's, its lists'
                // offsets after the `.dwo` sections' headers.
                cu.addr_base = sk.addr_base;
                unit.addr_base = sk.addr_base;
                cu.gnu_split = sk.gnu;
                if sk.gnu.is_some() {
                    // (DWARF 4: no list bases.)
                } else if cu.loclists_base == 0 {
                    cu.loclists_base = 12;
                    unit.loclists_base = 12;
                }
                if cu.rnglists_base == 0 {
                    cu.rnglists_base = 12;
                    unit.rnglists_base = 12;
                }
            } else if top
                .iter()
                .any(|a| a.name == DW_AT_GNU_DWO_ID || a.name == DW_AT_DWO_NAME)
            {
                return Err("split DWARF");
            }
            cu.dies = walk(&unit, &cu.abbrevs)?;
            cu.declarable = declarable(&cu.dies);
            compile_units.push((
                cu,
                unit,
                top.iter().find(|a| a.name == DW_AT_LOW_PC).copied(),
                top.iter().find(|a| a.name == DW_AT_STMT_LIST).copied(),
                top.iter().find(|a| a.name == DW_AT_COMP_DIR).copied(),
            ));
        }
        let mut out = Vec::new();
        for (mut cu, unit, low, stmt, comp_dir) in compile_units {
            let mut line = stmt.and_then(|a| unit.uint(&a.value));
            if self.atoms.is_some()
                && let Some(off) = line
            {
                let dir = comp_dir
                    .and_then(|a| unit.string(&a.value))
                    .map_or(&b""[..], |s| s.bytes);
                cu.file_keys =
                    key::files(self.section_bytes(Kind::Line), off, dir).unwrap_or_default();
            }
            if let Some(a) = low {
                cu.low_pc = self.attr_addr(&cu, &a)?;
            }
            if let Some(sk) = &self.skeleton {
                cu.low_pc = sk.low_pc;
                line = sk.stmt;
            }
            if let Some(off) = line {
                let (line, header, seqs) = self.sequences(off, cu.address_size)?;
                cu.line = Some(line);
                cu.header = header;
                cu.seqs = seqs;
                if self.atoms.is_some() {
                    // (Sequences are a section's, not an atom's.)
                    for s in &mut cu.seqs {
                        s.section = None;
                    }
                    self.rows(&mut cu, off)?;
                }
            }
            for (k, q) in cu.seqs.iter().enumerate() {
                if let Some(x) = q.section {
                    cu.by_section.entry(x).or_default().push(k);
                }
            }
            out.push(cu);
        }
        // Roots: DIEs with addresses in sections of units. A unit's DIEs
        // are read in chunks on every core (a large member's unit has
        // millions); the first error, in DIE order, is the one reported.
        const CHUNK: usize = 16 * 1024;
        let me = &*self;
        let mut roots: BTreeMap<usize, BTreeSet<(usize, usize)>> = BTreeMap::new();
        for (ci, cu) in out.iter().enumerate() {
            let n = cu.dies.len();
            let found: Vec<Result<Vec<(usize, usize)>>> =
                turbonop_par::map_range(n.div_ceil(CHUNK), 1, |c| {
                    let unit = me.unit(cu)?;
                    let mut v = Vec::new();
                    let mut attrs = Vec::new();
                    for di in (c * CHUNK).max(1)..n.min((c + 1) * CHUNK) {
                        let d = &cu.dies[di];
                        // (A DIE that can't be one isn't read again.)
                        if !d.roots {
                            continue;
                        }
                        read_die_into(&unit, &cu.abbrevs, d.offset, &mut attrs)?;
                        let mut here = BTreeSet::new();
                        for a in &attrs {
                            for addr in me.addresses_of(cu, &unit, a)? {
                                if let Some(s) = me.section_of(addr)
                                    && owner.get(s).copied().flatten().is_some()
                                {
                                    here.insert(s);
                                }
                            }
                        }
                        if here.is_empty() {
                            continue;
                        }
                        let root = root_of(&cu.dies, di);
                        v.extend(here.into_iter().map(|s| (s, root)));
                    }
                    Ok(v)
                });
            for f in found {
                for (s, root) in f? {
                    roots.entry(s).or_default().insert((ci, root));
                }
            }
        }
        self.roots = roots
            .into_iter()
            .map(|(s, v)| (s, v.into_iter().collect()))
            .collect();
        self.compile_units = out;
        Ok(())
    }

    /// The address an address-class attribute holds.
    pub(super) fn attr_addr(&self, cu: &CompileUnit, a: &AttributeAt<'_>) -> Result<Addr> {
        match a.value {
            Value::Addr(_) => self.addr_at(Kind::Info, a.pos, usize::from(cu.address_size)),
            Value::AddrIndex(i) => self.indexed(cu, i),
            Value::Uint(v) => Ok(Addr::Const(v)),
            Value::Data(_) | Value::Sint(_) => Ok(Addr::Const(0)),
            _ => Err("an address of a form not known"),
        }
    }

    /// The addresses an attribute holds or names (through a range list or
    /// an expression's `DW_OP_addr`), for finding roots.
    fn addresses_of(
        &self,
        cu: &CompileUnit,
        unit: &Unit<'_>,
        a: &AttributeAt<'_>,
    ) -> Result<Vec<Addr>> {
        let mut out = Vec::new();
        match a.form {
            DW_FORM_ADDR
            | DW_FORM_ADDRX
            | DW_FORM_ADDRX1
            | DW_FORM_ADDRX2
            | DW_FORM_ADDRX3
            | DW_FORM_ADDRX4
            | DW_FORM_GNU_ADDR_INDEX => out.push(self.attr_addr(cu, a)?),
            DW_FORM_EXPRLOC => {
                if let Value::Block(b) = a.value {
                    let at = self.offset_in(Kind::Info, b);
                    if let Ok(list) =
                        ops::decode(b, core_endian(self.endian), cu.address_size, 4, cu.version)
                    {
                        for op in list {
                            for o in &op.operands {
                                match *o {
                                    Operand::Address { at: p, .. } => out.push(self.addr_at(
                                        Kind::Info,
                                        at + p as u64,
                                        usize::from(cu.address_size),
                                    )?),
                                    Operand::AddressIndex(i)
                                        if op.code == DW_OP_ADDRX
                                            || op.code == DW_OP_GNU_ADDR_INDEX =>
                                    {
                                        out.push(self.indexed(cu, i)?);
                                    }
                                    _ => {}
                                }
                            }
                        }
                    }
                }
            }
            DW_FORM_SEC_OFFSET | DW_FORM_RNGLISTX
                if a.name == DW_AT_RANGES || a.name == DW_AT_START_SCOPE =>
            {
                let off = self.list_offset(cu, unit, a, true)?;
                for (s, _) in self.range_list(cu, off)? {
                    out.push(s);
                }
            }
            _ => {}
        }
        Ok(out)
    }

    /// Where `b` (a slice of section `k`'s bytes) starts in it.
    pub(super) fn offset_in(&self, k: Kind, b: &[u8]) -> u64 {
        let base = self.section_bytes(k).as_ptr() as usize;
        (b.as_ptr() as usize).wrapping_sub(base) as u64
    }

    /// The offset of the list a range- or location-list attribute names.
    pub(super) fn list_offset(
        &self,
        cu: &CompileUnit,
        unit: &Unit<'_>,
        a: &AttributeAt<'_>,
        ranges: bool,
    ) -> Result<u64> {
        match (a.form, a.value) {
            (DW_FORM_RNGLISTX, Value::ListIndex(i)) => {
                unit.rnglist_offset(i).ok_or("a bad range list index")
            }
            (DW_FORM_LOCLISTX, Value::ListIndex(i)) => {
                unit.loclist_offset(i).ok_or("a bad location list index")
            }
            (_, Value::Uint(v)) => match cu.gnu_split {
                // GNU's split DWARF 4: a range list's offset is from the
                // skeleton's `DW_AT_GNU_ranges_base`.
                Some(base) if ranges => v.checked_add(base).ok_or("a bad range list offset"),
                _ => Ok(v),
            },
            _ => Err("a list of a form not known"),
        }
    }

    /// The entries of the range list at `off`: (start, length).
    pub(super) fn range_list(&self, cu: &CompileUnit, off: u64) -> Result<Vec<(Addr, u64)>> {
        let n = usize::from(cu.address_size);
        let mut out = Vec::new();
        let bad = "a range list that doesn't read";
        if cu.version >= 5 {
            let k = Kind::Rnglists;
            let data = self.section_bytes(k);
            let mut r = Reader::new(data, off as usize, core_endian(self.endian));
            let mut base = cu.low_pc;
            loop {
                let code = r.u8().ok_or(bad)?;
                match code {
                    DW_RLE_END_OF_LIST => break,
                    DW_RLE_BASE_ADDRESSX => base = self.indexed(cu, r.uleb().ok_or(bad)?)?,
                    DW_RLE_STARTX_ENDX => {
                        let s = self.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let e = self.indexed(cu, r.uleb().ok_or(bad)?)?;
                        out.push((s, s.distance(e).ok_or(bad)?));
                    }
                    DW_RLE_STARTX_LENGTH => {
                        let s = self.indexed(cu, r.uleb().ok_or(bad)?)?;
                        out.push((s, r.uleb().ok_or(bad)?));
                    }
                    DW_RLE_OFFSET_PAIR => {
                        let a = r.uleb().ok_or(bad)?;
                        let b = r.uleb().ok_or(bad)?;
                        out.push((base.plus(a), b.wrapping_sub(a)));
                    }
                    DW_RLE_BASE_ADDRESS => {
                        base = self.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                    }
                    DW_RLE_START_END => {
                        let s = self.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        let e = self.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        out.push((s, s.distance(e).ok_or(bad)?));
                    }
                    DW_RLE_START_LENGTH => {
                        let s = self.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        out.push((s, r.uleb().ok_or(bad)?));
                    }
                    _ => return Err(bad),
                }
            }
        } else {
            let k = Kind::Ranges;
            let data = self.section_bytes(k);
            let mut r = Reader::new(data, off as usize, core_endian(self.endian));
            let max = if n == 8 {
                u64::MAX
            } else {
                u64::from(u32::MAX)
            };
            let mut base = cu.low_pc;
            loop {
                let pa = r.pos as u64;
                let a = r.uint(n).ok_or(bad)?;
                let pb = r.pos as u64;
                let b = r.uint(n).ok_or(bad)?;
                let (sa, sb) = (self.addr_at(k, pa, n)?, self.addr_at(k, pb, n)?);
                if a == 0 && b == 0 && sa == Addr::Const(0) && sb == Addr::Const(0) {
                    break;
                }
                if a == max && sa == Addr::Const(max) {
                    base = sb;
                    continue;
                }
                let s = base.add(sa).ok_or(bad)?;
                let e = base.add(sb).ok_or(bad)?;
                out.push((s, s.distance(e).ok_or(bad)?));
            }
        }
        Ok(out)
    }

    /// The line table at `off`: its extent, its header, and its sequences.
    #[allow(clippy::type_complexity)]
    fn sequences(
        &self,
        off: u64,
        address_size: u8,
    ) -> Result<((u64, u64, u64), LineHeader, Vec<LineSequence>)> {
        let bad = "a line table that doesn't read";
        let data = self.section_bytes(Kind::Line);
        let mut r = Reader::new(data, off as usize, core_endian(self.endian));
        let (_, end, dwarf64) = r.initial_length().ok_or(bad)?;
        if dwarf64 {
            return Err("64-bit DWARF");
        }
        r.data = &data[..end];
        let version = u16::try_from(r.uint(2).ok_or(bad)?).map_err(|_| bad)?;
        if !(2..=5).contains(&version) {
            return Err(bad);
        }
        let mut asz = address_size;
        if version >= 5 {
            asz = r.u8().ok_or(bad)?;
            r.u8().ok_or(bad)?;
        }
        let header_length = r.uint(4).ok_or(bad)?;
        let program = r.pos + header_length as usize;
        let fixed_start = r.pos as u64;
        r.u8().ok_or(bad)?; // minimum instruction length
        if version >= 4 {
            r.u8().ok_or(bad)?;
        }
        r.u8().ok_or(bad)?; // default_is_stmt
        r.u8().ok_or(bad)?; // line_base
        r.u8().ok_or(bad)?; // line_range
        let opcode_base = r.u8().ok_or(bad)?;
        let mut lengths = Vec::new();
        for _ in 1..opcode_base {
            lengths.push(r.u8().ok_or(bad)?);
        }
        if program > end {
            return Err(bad);
        }
        let mut header = LineHeader {
            version,
            fixed: (fixed_start, r.pos as u64),
            lengths: lengths.clone(),
            ..LineHeader::default()
        };
        if version >= 5 {
            for table in 0..2 {
                let fstart = r.pos as u64;
                let n = r.u8().ok_or(bad)?;
                let mut formats = Vec::new();
                for _ in 0..n {
                    let kind = r.uleb().ok_or(bad)?;
                    let form = u16::try_from(r.uleb().ok_or(bad)?).map_err(|_| bad)?;
                    formats.push((kind, form));
                }
                let fend = r.pos as u64;
                let count = r.uleb().ok_or(bad)?;
                for _ in 0..count {
                    let s = r.pos as u64;
                    let mut dir = 0;
                    let mut field = None;
                    for &(kind, form) in &formats {
                        let at = r.pos as u64;
                        let v = match form {
                            DW_FORM_STRING => {
                                r.cstr().ok_or(bad)?;
                                0
                            }
                            DW_FORM_LINE_STRP | DW_FORM_STRP | DW_FORM_DATA4 => {
                                r.uint(4).ok_or(bad)?
                            }
                            DW_FORM_UDATA => r.uleb().ok_or(bad)?,
                            DW_FORM_DATA1 => r.uint(1).ok_or(bad)?,
                            DW_FORM_DATA2 => r.uint(2).ok_or(bad)?,
                            DW_FORM_DATA8 => r.uint(8).ok_or(bad)?,
                            DW_FORM_DATA16 => {
                                r.bytes(16).ok_or(bad)?;
                                0
                            }
                            DW_FORM_BLOCK => {
                                let n = r.uleb().ok_or(bad)?;
                                r.bytes(n).ok_or(bad)?;
                                0
                            }
                            _ => return Err("a line table entry of a form not known"),
                        };
                        if kind == DW_LNCT_DIRECTORY_INDEX {
                            dir = v;
                            field = Some((at, r.pos as u64, form));
                        }
                    }
                    let e = r.pos as u64;
                    if table == 0 {
                        header.dirs.push((s, e));
                    } else {
                        header.files.push(FileEnt {
                            start: s,
                            end: e,
                            dir,
                            field,
                        });
                    }
                }
                if table == 0 {
                    header.dir_formats = (fstart, fend);
                } else {
                    header.file_formats = (fstart, fend);
                }
            }
        } else {
            loop {
                let s = r.pos as u64;
                let name = r.cstr().ok_or(bad)?;
                if name.is_empty() {
                    break;
                }
                header.dirs.push((s, r.pos as u64));
            }
            loop {
                let s = r.pos as u64;
                let name = r.cstr().ok_or(bad)?;
                if name.is_empty() {
                    break;
                }
                let at = r.pos as u64;
                let dir = r.uleb().ok_or(bad)?;
                let field = Some((at, r.pos as u64, DW_FORM_UDATA));
                r.uleb().ok_or(bad)?;
                r.uleb().ok_or(bad)?;
                header.files.push(FileEnt {
                    start: s,
                    end: r.pos as u64,
                    dir,
                    field,
                });
            }
        }
        r.pos = program;
        let mut seqs = Vec::new();
        let mut start = program;
        let mut section = None;
        let mut first = true;
        while r.pos < end {
            let op = r.u8().ok_or(bad)?;
            if op >= opcode_base {
                continue;
            }
            match op {
                DW_LNS_EXTENDED_OP => {
                    let len = r.uleb().ok_or(bad)?;
                    let at = r.pos;
                    let sub = r.u8().ok_or(bad)?;
                    if sub == DW_LNE_SET_ADDRESS && first {
                        let a = self.addr_at(Kind::Line, r.pos as u64, usize::from(asz))?;
                        section = self.section_of(a);
                        first = false;
                    }
                    r.pos = at.checked_add(len as usize).ok_or(bad)?;
                    if r.pos > end {
                        return Err(bad);
                    }
                    if sub == DW_LNE_END_SEQUENCE {
                        seqs.push(LineSequence {
                            start: start as u64,
                            end: r.pos as u64,
                            section,
                        });
                        start = r.pos;
                        section = None;
                        first = true;
                    }
                }
                DW_LNS_FIXED_ADVANCE_PC => {
                    r.uint(2).ok_or(bad)?;
                }
                _ => {
                    let n = lengths.get(usize::from(op) - 1).copied().ok_or(bad)?;
                    for _ in 0..n {
                        r.uleb().ok_or(bad)?;
                    }
                }
            }
        }
        Ok(((off, program as u64, end as u64), header, seqs))
    }

    /// Mach-O: the rows of `cu`'s line table (at `off`), by real section,
    /// each row's address an offset in its section (what the sequence's
    /// `DW_LNE_set_address` relocation names).
    fn rows(&self, cu: &mut CompileUnit, off: u64) -> Result<()> {
        let data = self.section_bytes(Kind::Line);
        let e = core_endian(self.endian);
        let t = line::table(data, off as usize, cu.address_size, e)?;
        let read = |at: usize, n: u8| read_uint(data, at, usize::from(n), self.endian);
        let seqs = line::decode(data, &t, e, &read)?;
        let mut by: BTreeMap<usize, Vec<line::Row>> = BTreeMap::new();
        for s in seqs {
            let Some(at) = s.set_address else { continue };
            let Some(r) = self.rel_at(Kind::Line, at as u64) else {
                continue; // (An address no relocation names: no code's.)
            };
            let Some(sec) = self.symbols.get(r.sym as usize).and_then(|y| y.section) else {
                continue;
            };
            // The section's address: the operand's value less its offset.
            let raw = read_uint(data, at, usize::from(t.params.address_size), self.endian)
                .ok_or("a line table that doesn't read")?;
            let base = raw.wrapping_sub(r.addend as u64);
            let rows = by.entry(sec).or_default();
            for mut row in s.rows {
                row.address = row.address.wrapping_sub(base);
                rows.push(row);
            }
        }
        cu.rows = by.into_iter().collect();
        cu.params = Some(t.params);
        Ok(())
    }

    /// Mach-O: a member's DWARF, from its debug sections (`__debug_info`
    /// and the rest: each name, bytes, and relocations, every one an
    /// address: its offset, size, symbol, and addend), its symbols, its
    /// atoms (each real section's, as [`Source::atoms`]), and what each
    /// atom is ([`SourceSection`]); `owner` gives each atom's unit.
    pub(crate) fn macho(
        debug: Vec<MachoSection<'_>>,
        symbols: Vec<SourceSymbol>,
        atoms: Vec<Vec<(u64, u64, usize)>>,
        sections: Vec<SourceSection>,
        owner: &[Option<usize>],
    ) -> Result<Self> {
        let (abs32, abs64) = (MACHO_ABS32, MACHO_ABS64);
        let mut debug_sections: Vec<Option<SourceDebugSection>> =
            (0..KINDS).map(|_| None).collect();
        for (name, bytes, rels) in debug {
            let Some(k) = Kind::of_macho(name) else {
                continue;
            };
            if debug_sections[k as usize].is_some() {
                return Err("two debug sections of one kind");
            }
            let mut rels: Vec<SourceRelocation> = rels
                .into_iter()
                .map(|(offset, size, sym, addend)| SourceRelocation {
                    offset,
                    rtype: if size == 4 { abs32 } else { abs64 },
                    sym,
                    addend,
                })
                .collect();
            rels.sort_by_key(|r| r.offset);
            if !k.relocated() && !rels.is_empty() {
                return Err("relocations in a string or abbreviation section");
            }
            debug_sections[k as usize] = Some(SourceDebugSection {
                bytes: Cow::Owned(bytes),
                rels,
            });
        }
        let n = symbols.len();
        let mut extents = vec![None; sections.len()];
        for (s, list) in atoms.iter().enumerate() {
            for &(a, b, id) in list {
                if let Some(x) = extents.get_mut(id) {
                    *x = Some((s, a, b));
                }
            }
        }
        let mut src = Source {
            symbols,
            sections,
            atoms: Some(atoms),
            extents,
            complete: true,
            _p: core::marker::PhantomData,
            endian: Endian::Little,
            abs32,
            abs64,
            debug_sections,
            sym_kind: vec![None; n],
            obj_str: None,
            skeleton: None,
            compile_units: Vec::new(),
            roots: BTreeMap::new(),
        };
        if src.debug_sections[Kind::Info as usize].is_none() {
            return Ok(src);
        }
        src.read_units(owner)?;
        Ok(src)
    }

    /// Mach-O: atom `id`'s real section, start, and end.
    pub(super) fn atom_extent(&self, id: usize) -> Option<(usize, u64, u64)> {
        self.extents.get(id).copied().flatten()
    }

    /// Mach-O: the rows of `cu` in atom `id`, each address an offset in it,
    /// and the atom's size.
    pub(super) fn atom_rows<'c>(
        &self,
        cu: &'c CompileUnit,
        id: usize,
    ) -> Option<(&'c [line::Row], u64)> {
        let (s, a, b) = self.atom_extent(id)?;
        let rows = &cu.rows.iter().find(|(x, _)| *x == s)?.1;
        let lo = rows.partition_point(|r| r.address < a);
        let hi = rows.partition_point(|r| r.address < b);
        // (Within a sequence rows go up; a section's sequences don't
        // overlap.)
        let part = &rows[lo..hi];
        if part.iter().any(|r| r.end_sequence) || part.is_empty() {
            return None;
        }
        Some((part, b - a))
    }

    /// The file indexes sequence `s` sets (`DW_LNS_set_file`).
    pub(super) fn files_set(
        &self,
        h: &LineHeader,
        s: &LineSequence,
        out: &mut BTreeSet<u64>,
    ) -> Result<()> {
        let bad = "a line table that doesn't read";
        let data = self.section_bytes(Kind::Line);
        let mut r = Reader::new(data, s.start as usize, core_endian(self.endian));
        let opcode_base = h.lengths.len() as u8 + 1;
        while (r.pos as u64) < s.end {
            let op = r.u8().ok_or(bad)?;
            if op >= opcode_base {
                continue;
            }
            match op {
                DW_LNS_EXTENDED_OP => {
                    let len = r.uleb().ok_or(bad)?;
                    r.pos = r.pos.checked_add(len as usize).ok_or(bad)?;
                }
                DW_LNS_FIXED_ADVANCE_PC => {
                    r.uint(2).ok_or(bad)?;
                }
                DW_LNS_SET_FILE => {
                    out.insert(r.uleb().ok_or(bad)?);
                }
                _ => {
                    for _ in 0..h.lengths[usize::from(op) - 1] {
                        r.uleb().ok_or(bad)?;
                    }
                }
            }
        }
        Ok(())
    }
}

fn index_kind(k: usize) -> Kind {
    [
        Kind::Info,
        Kind::Abbrev,
        Kind::Str,
        Kind::LineStr,
        Kind::Line,
        Kind::Rnglists,
        Kind::Loclists,
        Kind::Ranges,
        Kind::Loc,
        Kind::Addr,
        Kind::StrOffsets,
        Kind::Aranges,
    ][k]
}

/// Reads the DIE at `offset`: its abbreviation and attributes, each with
/// where it lies.
pub(crate) fn read_die<'d, 'a>(
    unit: &Unit<'d>,
    abbrevs: &'a Abbrevs,
    offset: u64,
) -> Result<(&'a Abbrev, Vec<AttributeAt<'d>>)> {
    let mut out = Vec::new();
    let a = read_die_into(unit, abbrevs, offset, &mut out)?;
    Ok((a, out))
}

/// [`read_die`] into `out` (cleared first): for reading many DIEs without
/// a vector each.
pub(super) fn read_die_into<'d, 'a>(
    unit: &Unit<'d>,
    abbrevs: &'a Abbrevs,
    offset: u64,
    out: &mut Vec<AttributeAt<'d>>,
) -> Result<&'a Abbrev> {
    let bad = "a DIE that doesn't read";
    out.clear();
    let data = unit.sections().info;
    let mut r = Reader::new(data, offset as usize, unit.sections().endian);
    let code = r.uleb().ok_or(bad)?;
    let a = abbrevs.get(code).ok_or(bad)?;
    out.reserve(a.attrs.len());
    for spec in &a.attrs {
        let pos = r.pos as u64;
        let value = unit
            .read_value(&mut r, spec.form, spec.implicit)
            .ok_or(bad)?;
        out.push(AttributeAt {
            name: spec.name,
            form: spec.form,
            implicit: spec.implicit,
            pos,
            end: r.pos as u64,
            value,
        });
    }
    Ok(a)
}

/// What walking a unit's DIEs needs of an abbreviation, and whether a DIE
/// of it can be a root.
#[derive(Clone, Copy, Debug)]
struct DieShape {
    tag: u16,
    children: bool,
    named: bool,
    /// The size of its attributes, if every form's is fixed: skipped
    /// without reading them.
    fixed: Option<u64>,
    /// Otherwise how to pass over them (`Shapes::skips[start..end]`), if
    /// every form is one [`Skip`] knows.
    skips: Option<(u32, u32)>,
    /// Whether it has attributes [`Source::addresses_of`] reads addresses
    /// from, and no `DW_AT_declaration` (the search for roots passes over
    /// the rest without reading them).
    roots: bool,
}

/// How to pass over an attribute's value (or a run of fixed-size ones),
/// reading what `Unit::read_value` reads for its form.
#[derive(Clone, Copy, Debug)]
enum Skip {
    Fixed(u64),
    Uleb,
    Sleb,
    Cstr,
    /// A block of the length a 1-, 2-, or 4-byte field (or a ULEB128, 0)
    /// gives.
    Block(u8),
}

/// A unit's abbreviations' [`DieShape`]s, by code.
struct Shapes {
    list: Vec<(u64, DieShape)>,
    skips: Vec<Skip>,
    /// Codes to places, unless every code is its place plus 1.
    sparse: Option<HashMap<u64, usize>>,
}

impl Shapes {
    fn new(unit: &Unit<'_>, abbrevs: &Abbrevs) -> Self {
        let w = if unit.dwarf64 { 8 } else { 4 };
        let a = u64::from(unit.address_size);
        let size = |form: u16| -> Option<u64> {
            Some(match form {
                DW_FORM_ADDR => a,
                DW_FORM_DATA1 | DW_FORM_REF1 | DW_FORM_FLAG | DW_FORM_STRX1 | DW_FORM_ADDRX1 => 1,
                DW_FORM_DATA2 | DW_FORM_REF2 | DW_FORM_STRX2 | DW_FORM_ADDRX2 => 2,
                DW_FORM_STRX3 | DW_FORM_ADDRX3 => 3,
                DW_FORM_DATA4 | DW_FORM_REF4 | DW_FORM_REF_SUP4 | DW_FORM_STRX4
                | DW_FORM_ADDRX4 => 4,
                DW_FORM_DATA8 | DW_FORM_REF8 | DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => 8,
                DW_FORM_DATA16 => 16,
                DW_FORM_FLAG_PRESENT | DW_FORM_IMPLICIT_CONST => 0,
                DW_FORM_STRP | DW_FORM_LINE_STRP | DW_FORM_STRP_SUP | DW_FORM_GNU_STRP_ALT
                | DW_FORM_SEC_OFFSET | DW_FORM_GNU_REF_ALT => w,
                DW_FORM_REF_ADDR if unit.version <= 2 => a,
                DW_FORM_REF_ADDR => w,
                _ => return None,
            })
        };
        let skip = |form: u16| -> Option<Skip> {
            if let Some(n) = size(form) {
                return Some(Skip::Fixed(n));
            }
            Some(match form {
                DW_FORM_BLOCK1 => Skip::Block(1),
                DW_FORM_BLOCK2 => Skip::Block(2),
                DW_FORM_BLOCK4 => Skip::Block(4),
                DW_FORM_BLOCK | DW_FORM_EXPRLOC => Skip::Block(0),
                DW_FORM_STRING => Skip::Cstr,
                DW_FORM_SDATA => Skip::Sleb,
                DW_FORM_UDATA
                | DW_FORM_REF_UDATA
                | DW_FORM_STRX
                | DW_FORM_GNU_STR_INDEX
                | DW_FORM_ADDRX
                | DW_FORM_GNU_ADDR_INDEX
                | DW_FORM_LOCLISTX
                | DW_FORM_RNGLISTX => Skip::Uleb,
                _ => return None,
            })
        };
        let mut skips: Vec<Skip> = Vec::new();
        let list: Vec<(u64, DieShape)> = abbrevs
            .iter()
            .map(|ab| {
                let fixed = ab
                    .attrs
                    .iter()
                    .try_fold(0u64, |n, s| n.checked_add(size(s.form)?));
                // (Runs of fixed sizes merged.)
                let start = skips.len();
                let mut known = fixed.is_none();
                for a in &ab.attrs {
                    if !known {
                        break;
                    }
                    let here = skips.len() > start;
                    match (skip(a.form), skips.last_mut()) {
                        (Some(Skip::Fixed(n)), Some(Skip::Fixed(m))) if here => *m += n,
                        (Some(k), _) => skips.push(k),
                        (None, _) => known = false,
                    }
                }
                if !known {
                    skips.truncate(start);
                }
                let span = (known && skips.len() < u32::MAX as usize)
                    .then_some((start as u32, skips.len() as u32));
                let addresses = ab.attrs.iter().any(|s| match s.form {
                    DW_FORM_ADDR
                    | DW_FORM_ADDRX
                    | DW_FORM_ADDRX1
                    | DW_FORM_ADDRX2
                    | DW_FORM_ADDRX3
                    | DW_FORM_ADDRX4
                    | DW_FORM_GNU_ADDR_INDEX
                    | DW_FORM_EXPRLOC => true,
                    DW_FORM_SEC_OFFSET | DW_FORM_RNGLISTX => {
                        s.name == DW_AT_RANGES || s.name == DW_AT_START_SCOPE
                    }
                    _ => false,
                });
                let declaration = ab.attrs.iter().any(|s| s.name == DW_AT_DECLARATION);
                (
                    ab.code,
                    DieShape {
                        tag: ab.tag,
                        children: ab.children,
                        named: ab.attrs.iter().any(|s| s.name == DW_AT_NAME),
                        fixed,
                        skips: span,
                        roots: addresses && !declaration,
                    },
                )
            })
            .collect();
        let dense = list
            .iter()
            .enumerate()
            .all(|(i, &(code, _))| code == i as u64 + 1);
        let sparse = (!dense).then(|| {
            list.iter()
                .enumerate()
                .map(|(i, &(code, _))| (code, i))
                .collect()
        });
        Shapes {
            list,
            skips,
            sparse,
        }
    }

    /// Passes `r` over the attributes `skips[start..end]` describe: `None`
    /// where reading them as values would fail.
    fn skip(&self, r: &mut Reader<'_>, (start, end): (u32, u32)) -> Option<()> {
        for k in &self.skips[start as usize..end as usize] {
            match *k {
                Skip::Fixed(n) => {
                    r.bytes(n)?;
                }
                Skip::Uleb => {
                    r.uleb()?;
                }
                Skip::Sleb => {
                    r.sleb()?;
                }
                Skip::Cstr => {
                    r.cstr()?;
                }
                Skip::Block(w) => {
                    let n = if w == 0 {
                        r.uleb()?
                    } else {
                        r.uint(usize::from(w))?
                    };
                    r.bytes(n)?;
                }
            }
        }
        Some(())
    }

    fn get(&self, code: u64) -> Option<&DieShape> {
        let i = match &self.sparse {
            Some(m) => *m.get(&code)?,
            None => usize::try_from(code).ok()?.checked_sub(1)?,
        };
        self.list.get(i).map(|(_, s)| s)
    }
}

/// Every DIE of `unit`, in order, with its parent and extent.
fn walk(unit: &Unit<'_>, abbrevs: &Abbrevs) -> Result<Vec<Die>> {
    let bad = "a DIE that doesn't read";
    let shapes = Shapes::new(unit, abbrevs);
    let data = unit.sections().info;
    let mut r = Reader::new(data, unit.dies as usize, unit.sections().endian);
    let end = unit.end as usize;
    // (Room for a DIE per eight bytes, so that a unit of millions isn't
    // copied as it grows; pages not written aren't taken.)
    let mut dies: Vec<Die> = Vec::with_capacity(end.saturating_sub(r.pos) / 8 + 16);
    let mut stack: Vec<u32> = Vec::new();
    while r.pos < end {
        let at = r.pos as u64;
        let code = r.uleb().ok_or(bad)?;
        if code == 0 {
            if let Some(p) = stack.pop() {
                dies[p as usize].end = r.pos as u64;
            }
            if stack.is_empty() {
                // (Padding after the unit's DIE's children.)
                if dies.is_empty() {
                    return Err(bad);
                }
            }
            continue;
        }
        let shape = *shapes.get(code).ok_or(bad)?;
        match (shape.fixed, shape.skips) {
            (Some(n), _) => {
                r.bytes(n).ok_or(bad)?;
            }
            (None, Some(span)) => shapes.skip(&mut r, span).ok_or(bad)?,
            (None, None) => {
                let a = abbrevs.get(code).ok_or(bad)?;
                for spec in &a.attrs {
                    unit.read_value(&mut r, spec.form, spec.implicit)
                        .ok_or(bad)?;
                }
            }
        }
        let parent = stack.last().copied().unwrap_or(u32::MAX);
        if parent == u32::MAX && !dies.is_empty() {
            return Err("DIEs after the unit's DIE");
        }
        let i = dies.len() as u32;
        dies.push(Die {
            offset: at,
            parent,
            tag: shape.tag,
            end: r.pos as u64,
            named: shape.named,
            roots: shape.roots,
        });
        if shape.children {
            stack.push(i);
        }
    }
    // Unclosed DIEs end with the unit.
    for p in stack {
        dies[p as usize].end = end as u64;
    }
    Ok(dies)
}

pub(super) fn is_scope(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT | DW_TAG_NAMESPACE | DW_TAG_MODULE
    )
}

/// The root of DIE `i`: the subprogram holding it, else its last ancestor
/// below a unit or namespace.
fn root_of(dies: &[Die], i: usize) -> usize {
    let mut at = i;
    loop {
        if dies[at].tag == DW_TAG_SUBPROGRAM {
            return at;
        }
        let p = dies[at].parent;
        if p == u32::MAX || is_scope(dies[p as usize].tag) {
            return at;
        }
        at = p as usize;
    }
}

/// The DIE at `offset` of a unit's DIEs.
pub(super) fn die_at(dies: &[Die], offset: u64) -> Option<usize> {
    let i = dies.partition_point(|d| d.offset < offset);
    dies.get(i).filter(|d| d.offset == offset).map(|_| i)
}
