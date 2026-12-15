//! Building a synthesized member's debug sections ([`build`]) from the
//! DWARF a member gave ([`Source`]).

use super::keep::*;
use super::read::*;
use super::*;

/// Where a relocation of the output goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Target {
    /// The source member's section (moved into this member).
    Section(usize),
    /// A debug section of the output (its place in [`DebugOutput::sections`]).
    Debug(usize),
    /// The source member's symbol (a global, by name).
    Global(u32),
}

/// A relocation of an output debug section: at `offset`, of type `rtype`
/// (as [`Source`] reads them), to `target` plus `addend`.
#[derive(Clone, Debug)]
pub(crate) struct OutputRelocation {
    pub offset: u64,
    pub rtype: u32,
    pub target: Target,
    pub addend: i64,
}

/// A debug section of the output.
#[derive(Clone, Debug)]
pub(crate) struct OutputSection {
    pub name: &'static [u8],
    pub strings: bool,
    pub bytes: Vec<u8>,
    pub rels: Vec<OutputRelocation>,
}

/// The output's debug sections, and what building them counted.
#[derive(Clone, Debug, Default)]
pub(crate) struct DebugOutput {
    pub sections: Vec<OutputSection>,
    /// Root DIEs copied, and addresses tombstoned in the copies.
    pub roots: usize,
    pub tombstoned: usize,
}

// The output sections' places.
const O_INFO: usize = 0;
const O_ABBREV: usize = 1;
const O_LINE: usize = 2;
const O_STR: usize = 3;
const O_LINE_STR: usize = 4;
const O_RNG: usize = 5;
const O_LOC: usize = 6;

/// A reference to fill in once DIEs have their offsets.
#[derive(Clone, Copy, Debug)]
enum Fix {
    /// A 4-byte offset from the unit's start.
    Ref4,
    /// A 4-byte ULEB128 (padded) offset from the unit's start.
    Uleb4,
    /// A 2-byte offset from the unit's start.
    Ref2,
    /// A 4-byte `.debug_info` offset, relocated.
    Info,
}

/// Bytes being built, with their relocations and references.
#[derive(Clone, Debug, Default)]
struct Piece {
    bytes: Vec<u8>,
    rels: Vec<OutputRelocation>,
    /// (position, the source DIE, how).
    fixes: Vec<(usize, usize, Fix)>,
}

impl Piece {
    fn put(&mut self, v: u64, n: usize, endian: Endian) {
        let b = match endian {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        match endian {
            Endian::Little => self.bytes.extend_from_slice(&b[..n]),
            Endian::Big => self.bytes.extend_from_slice(&b[8 - n..]),
        }
    }

    fn uleb(&mut self, v: u64) {
        leb128::write_unsigned(&mut self.bytes, v);
    }

    fn append(&mut self, other: Piece) {
        let base = self.bytes.len();
        self.bytes.extend_from_slice(&other.bytes);
        self.rels.extend(other.rels.into_iter().map(|mut r| {
            r.offset += base as u64;
            r
        }));
        self.fixes
            .extend(other.fixes.into_iter().map(|(p, d, f)| (p + base, d, f)));
    }

    fn rel(&mut self, rtype: u32, target: Target, addend: i64) {
        self.rels.push(OutputRelocation {
            offset: self.bytes.len() as u64,
            rtype,
            target,
            addend,
        });
    }
}

/// A string section being built.
#[derive(Default)]
struct Strings {
    bytes: Vec<u8>,
    at: HashMap<Vec<u8>, u64>,
}

impl Strings {
    fn intern(&mut self, s: &[u8]) -> u64 {
        if let Some(&o) = self.at.get(s) {
            return o;
        }
        let o = self.bytes.len() as u64;
        self.bytes.extend_from_slice(s);
        self.bytes.push(0);
        self.at.insert(s.to_vec(), o);
        o
    }
}

/// An abbreviation of the output.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Shape {
    tag: u16,
    children: bool,
    attrs: Vec<(u16, u16, i64)>,
}

/// Builds one synthesized member's debug sections from a source member's
/// DWARF: the units' DIEs, line table, range and location lists, and
/// strings, each into its output [`Piece`].
struct Builder<'s, 'p> {
    src: &'s Source<'p>,
    moved: &'s BTreeSet<usize>,
    out: DebugOutput,
    info: Piece,
    line: Piece,
    rng: Piece,
    loc: Piece,
    aranges: Piece,
    str: Strings,
    line_str: Strings,
    abbrevs: Vec<Shape>,
    codes: HashMap<Shape, u64>,
    /// Each file index of the source unit's line table: its index in the
    /// output's (`u64::MAX`: not kept).
    files: Vec<u64>,
    /// Mach-O: the keys ([`key`]) of the classes every giver defines in
    /// every link that loads it (see [`build`]).
    supplied: Option<&'s HashSet<u128>>,
    /// Mach-O: how many times the unit written names each string of
    /// `.debug_str`: one named once is written inline (`DW_FORM_string`),
    /// 4 bytes smaller (dsymutil writes every string into the dSYM's
    /// string table all the same).
    uses: HashMap<Vec<u8>, u32>,
}

/// Whether an attribute holds a line-table file index.
fn is_file(name: u16) -> bool {
    matches!(name, DW_AT_DECL_FILE | DW_AT_CALL_FILE)
}

/// A file-index attribute's value.
fn file_value(unit: &Unit<'_>, a: &AttributeAt<'_>) -> Result<u64> {
    match a.value {
        Value::Sint(v) => u64::try_from(v).map_err(|_| "a negative file index"),
        v => unit.uint(&v).ok_or("a file index of a form not known"),
    }
}

fn is_location(name: u16) -> bool {
    matches!(
        name,
        DW_AT_LOCATION
            | DW_AT_STRING_LENGTH
            | DW_AT_RETURN_ADDR
            | DW_AT_DATA_MEMBER_LOCATION
            | DW_AT_FRAME_BASE
            | DW_AT_SEGMENT
            | DW_AT_STATIC_LINK
            | DW_AT_USE_LOCATION
            | DW_AT_VTABLE_ELEM_LOCATION
            | DW_AT_DATA_LOCATION
            | DW_AT_ALLOCATED
            | DW_AT_ASSOCIATED
            | DW_AT_UPPER_BOUND
            | DW_AT_LOWER_BOUND
            | DW_AT_COUNT
            | DW_AT_BYTE_SIZE
            | DW_AT_BIT_SIZE
    )
}

/// One entry of a location list, as read.
enum LocEntry<'d> {
    Bounded {
        start: Addr,
        len: u64,
        expr: &'d [u8],
        at: u64,
    },
    Default {
        expr: &'d [u8],
        at: u64,
    },
    /// GCC's inline view pair (`DW_LLE_GNU_view_pair`).
    View(u64, u64),
}

impl<'s, 'p> Builder<'s, 'p> {
    fn endian(&self) -> Endian {
        self.src.endian
    }

    /// Where an address of the source goes in the output: `None` to
    /// tombstone it.
    fn map_addr(&self, a: Addr) -> Option<(u32, Target, i64)> {
        let Addr::SourceSymbol { sym, addend, rtype } = a else {
            return None;
        };
        let s = self.src.symbols.get(sym as usize)?;
        if s.global && (self.src.atoms.is_none() || s.section.is_none()) {
            return Some((rtype, Target::Global(sym), addend));
        }
        match self.src.locate(a) {
            Some((sec, off)) if self.moved.contains(&sec) => {
                Some((rtype, Target::Section(sec), off))
            }
            _ => None,
        }
    }

    /// Writes an address of `n` bytes.
    fn address(&mut self, p: &mut Piece, a: Addr, n: usize) {
        match (a, self.map_addr(a)) {
            (_, Some((rtype, t, addend))) => {
                p.rel(rtype, t, addend);
                let e = self.endian();
                p.put(0, n, e);
            }
            (Addr::Const(c), None) => {
                let e = self.endian();
                p.put(c, n, e);
            }
            (Addr::SourceSymbol { .. }, None) => {
                self.out.tombstoned += 1;
                let e = self.endian();
                p.put(0, n, e);
            }
        }
    }

    /// Copies `[start, end)` of section `k` (relocated bytes), its
    /// relocations mapped.
    fn copy(&mut self, k: Kind, start: u64, end: u64, p: &mut Piece) -> Result<()> {
        let src = self.src;
        let data = src.section_bytes(k);
        let bytes = data
            .get(start as usize..end as usize)
            .ok_or("a copy past its section")?;
        let base = p.bytes.len();
        p.bytes.extend_from_slice(bytes);
        for r in src.rels_in(k, start, end) {
            let n = if r.rtype == src.abs32 {
                4
            } else if r.rtype == src.abs64 {
                8
            } else {
                reloc_size_any(r.rtype)
            };
            let at = base + (r.offset - start) as usize;
            if at + n > p.bytes.len() {
                return Err("a relocation past its copy");
            }
            p.bytes[at..at + n].fill(0);
            let target_kind = src.sym_kind.get(r.sym as usize).copied().flatten();
            match target_kind {
                Some(Kind::Str | Kind::LineStr) => {
                    let sk = target_kind.unwrap_or(Kind::Str);
                    let off = src.symbols[r.sym as usize]
                        .value
                        .wrapping_add(r.addend as u64);
                    let s = Reader::new(src.reloc_str(sk), off as usize, core_endian(src.endian))
                        .cstr()
                        .ok_or("a string past its section")?;
                    let (table, o) = if sk == Kind::Str {
                        (&mut self.str, O_STR)
                    } else {
                        (&mut self.line_str, O_LINE_STR)
                    };
                    let new = table.intern(s);
                    p.rels.push(OutputRelocation {
                        offset: at as u64,
                        rtype: r.rtype,
                        target: Target::Debug(o),
                        addend: new as i64,
                    });
                }
                Some(_) => return Err("a copied relocation to another debug section"),
                None => {
                    let a = Addr::SourceSymbol {
                        sym: r.sym,
                        addend: r.addend,
                        rtype: r.rtype,
                    };
                    match self.map_addr(a) {
                        Some((rtype, t, addend)) => p.rels.push(OutputRelocation {
                            offset: at as u64,
                            rtype,
                            target: t,
                            addend,
                        }),
                        None => self.out.tombstoned += 1,
                    }
                }
            }
        }
        Ok(())
    }

    /// Rewrites an expression of unit `cu` that lies at `at` of section
    /// `k` (see the module's documentation).
    fn expression(&mut self, cu: &CompileUnit, k: Kind, expr: &[u8], at: u64) -> Result<Piece> {
        let list = ops::decode(
            expr,
            core_endian(self.endian()),
            cu.address_size,
            4,
            cu.version,
        )
        .map_err(|_| "an expression that doesn't decode")?;
        let n = usize::from(cu.address_size);
        let mut p = Piece::default();
        let mut starts: Vec<(usize, usize)> = Vec::with_capacity(list.len() + 1);
        let mut branches: Vec<(usize, usize, i16)> = Vec::new();
        for op in &list {
            starts.push((op.start, p.bytes.len()));
            match op.code {
                DW_OP_ADDR => {
                    p.bytes.push(DW_OP_ADDR);
                    let a = self.src.addr_at(k, at + op.start as u64 + 1, n)?;
                    self.address(&mut p, a, n);
                }
                DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX | DW_OP_CONSTX | DW_OP_GNU_CONST_INDEX => {
                    let Some(Operand::AddressIndex(i)) = op.operands.first().copied() else {
                        return Err("a malformed address index");
                    };
                    let a = self.src.indexed(cu, i)?;
                    let is_addr = matches!(op.code, DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX);
                    p.bytes.push(if is_addr {
                        DW_OP_ADDR
                    } else if n == 8 {
                        DW_OP_CONST8U
                    } else {
                        DW_OP_CONST4U
                    });
                    self.address(&mut p, a, n);
                }
                DW_OP_CALL_REF
                | DW_OP_GNU_VARIABLE_VALUE
                | DW_OP_IMPLICIT_POINTER
                | DW_OP_GNU_IMPLICIT_POINTER => {
                    let Some(Operand::InfoOffset { at: f, value }) = op.operands.first().copied()
                    else {
                        return Err("a malformed DIE reference");
                    };
                    if cu.version <= 2 {
                        return Err("DWARF 2's address-sized DIE references");
                    }
                    let d = die_at(&cu.dies, value).ok_or("an expression naming another unit")?;
                    p.bytes.push(op.code);
                    p.fixes.push((p.bytes.len(), d, Fix::Info));
                    p.bytes.extend_from_slice(&[0; 4]);
                    p.bytes.extend_from_slice(&expr[f + 4..op.end]);
                }
                DW_OP_ENTRY_VALUE | DW_OP_GNU_ENTRY_VALUE => {
                    let Some(Operand::Expression(inner)) = op.operands.first().copied() else {
                        return Err("a malformed entry value");
                    };
                    let inner_at = self.src.offset_in(k, inner);
                    let q = self.expression(cu, k, inner, inner_at)?;
                    p.bytes.push(op.code);
                    p.uleb(q.bytes.len() as u64);
                    p.append(q);
                }
                DW_OP_BRA | DW_OP_SKIP => {
                    let Some(Operand::Branch(off)) = op.operands.first().copied() else {
                        return Err("a malformed branch");
                    };
                    p.bytes.push(op.code);
                    branches.push((p.bytes.len(), op.end, off));
                    p.bytes.extend_from_slice(&[0; 2]);
                }
                _ => {
                    let refs: Vec<(u64, Option<u8>)> = op
                        .operands
                        .iter()
                        .filter_map(|o| match *o {
                            Operand::UnitDie { value, size } => Some((value, size)),
                            _ => None,
                        })
                        .collect();
                    if refs.is_empty() {
                        let mut q = Piece::default();
                        self.copy(k, at + op.start as u64, at + op.end as u64, &mut q)?;
                        p.append(q);
                        continue;
                    }
                    // Re-encode, the unit-relative reference fixed later.
                    p.bytes.push(op.code);
                    for o in &op.operands {
                        match *o {
                            Operand::UnitDie { value, size } => {
                                if value == 0 && size.is_none() {
                                    p.uleb(0);
                                    continue;
                                }
                                let d = die_at(&cu.dies, cu.offset + value)
                                    .ok_or("an expression naming a DIE not there")?;
                                let fix = match size {
                                    None => Fix::Uleb4,
                                    Some(2) => Fix::Ref2,
                                    Some(_) => Fix::Ref4,
                                };
                                p.fixes.push((p.bytes.len(), d, fix));
                                let w = if matches!(fix, Fix::Ref2) { 2 } else { 4 };
                                p.bytes.extend(std::iter::repeat_n(0u8, w));
                            }
                            Operand::Unsigned(v) => match op.code {
                                DW_OP_REGVAL_TYPE | DW_OP_GNU_REGVAL_TYPE => p.uleb(v),
                                _ => p.bytes.push(v as u8),
                            },
                            Operand::Bytes(b) => p.bytes.extend_from_slice(b),
                            _ => return Err("an operand not known"),
                        }
                    }
                }
            }
        }
        starts.push((expr.len(), p.bytes.len()));
        for (pos, old_end, off) in branches {
            let target = (old_end as i64 + i64::from(off)) as usize;
            let new_target = starts
                .iter()
                .find(|&&(o, _)| o == target)
                .map(|&(_, n)| n)
                .ok_or("a branch into an operation")?;
            let new_end = pos + 2;
            let d = i16::try_from(new_target as i64 - new_end as i64)
                .map_err(|_| "a branch too far")?;
            let b = match self.endian() {
                Endian::Little => d.to_le_bytes(),
                Endian::Big => d.to_be_bytes(),
            };
            p.bytes[pos..pos + 2].copy_from_slice(&b);
        }
        Ok(p)
    }

    /// The DIEs an expression refers to.
    fn expression_refs(&self, cu: &CompileUnit, expr: &[u8], out: &mut Vec<usize>) -> Result<()> {
        let list = ops::decode(
            expr,
            core_endian(self.endian()),
            cu.address_size,
            4,
            cu.version,
        )
        .map_err(|_| "an expression that doesn't decode")?;
        for op in list {
            for o in &op.operands {
                match *o {
                    Operand::InfoOffset { value, .. } => {
                        out.push(
                            die_at(&cu.dies, value).ok_or("an expression naming another unit")?,
                        );
                    }
                    Operand::UnitDie { value, .. } if value != 0 => {
                        out.push(
                            die_at(&cu.dies, cu.offset + value)
                                .ok_or("an expression naming a DIE not there")?,
                        );
                    }
                    Operand::Expression(inner) => self.expression_refs(cu, inner, out)?,
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// The entries of the location list at `off`.
    fn location_list(&self, cu: &CompileUnit, off: u64) -> Result<Vec<LocEntry<'s>>> {
        let src = self.src;
        let n = usize::from(cu.address_size);
        let bad = "a location list that doesn't read";
        let mut out = Vec::new();
        let mut base = cu.low_pc;
        if cu.version >= 5 {
            let k = Kind::Loclists;
            let data = src.section_bytes(k);
            let mut r = Reader::new(data, off as usize, core_endian(src.endian));
            let expr = |r: &mut Reader<'s>| -> Result<(&'s [u8], u64)> {
                let len = r.uleb().ok_or(bad)?;
                let at = r.pos as u64;
                Ok((r.bytes(len).ok_or(bad)?, at))
            };
            loop {
                match r.u8().ok_or(bad)? {
                    DW_LLE_END_OF_LIST => break,
                    DW_LLE_BASE_ADDRESSX => base = src.indexed(cu, r.uleb().ok_or(bad)?)?,
                    DW_LLE_STARTX_ENDX => {
                        let s = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let e = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len: s.distance(e).ok_or(bad)?,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_STARTX_LENGTH => {
                        let s = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let len = r.uleb().ok_or(bad)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_OFFSET_PAIR => {
                        let a = r.uleb().ok_or(bad)?;
                        let b = r.uleb().ok_or(bad)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: base.plus(a),
                            len: b.wrapping_sub(a),
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_DEFAULT_LOCATION => {
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Default { expr: x, at });
                    }
                    DW_LLE_BASE_ADDRESS => {
                        base = src.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                    }
                    DW_LLE_START_END => {
                        let s = src.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        let e = src.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len: s.distance(e).ok_or(bad)?,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_START_LENGTH => {
                        let s = src.addr_at(k, r.pos as u64, n)?;
                        r.uint(n).ok_or(bad)?;
                        let len = r.uleb().ok_or(bad)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_GNU_VIEW_PAIR => {
                        let a = r.uleb().ok_or(bad)?;
                        let b = r.uleb().ok_or(bad)?;
                        out.push(LocEntry::View(a, b));
                    }
                    _ => return Err(bad),
                }
            }
        } else if cu.gnu_split.is_some() {
            // `.debug_loc.dwo`: GNU's entry kinds (DWARF 5's first four,
            // but with a 4-byte length and 2-byte expression lengths).
            let data = src.section_bytes(Kind::Loc);
            let mut r = Reader::new(data, off as usize, core_endian(src.endian));
            let expr = |r: &mut Reader<'s>| -> Result<(&'s [u8], u64)> {
                let len = r.uint(2).ok_or(bad)?;
                let at = r.pos as u64;
                Ok((r.bytes(len).ok_or(bad)?, at))
            };
            loop {
                match r.u8().ok_or(bad)? {
                    DW_LLE_END_OF_LIST => break,
                    DW_LLE_BASE_ADDRESSX => {
                        // (No entry kind is relative to it.)
                        src.indexed(cu, r.uleb().ok_or(bad)?)?;
                    }
                    DW_LLE_STARTX_ENDX => {
                        let s = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let e = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len: s.distance(e).ok_or(bad)?,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_STARTX_LENGTH => {
                        let s = src.indexed(cu, r.uleb().ok_or(bad)?)?;
                        let len = r.uint(4).ok_or(bad)?;
                        let (x, at) = expr(&mut r)?;
                        out.push(LocEntry::Bounded {
                            start: s,
                            len,
                            expr: x,
                            at,
                        });
                    }
                    DW_LLE_GNU_VIEW_PAIR => {
                        let a = r.uleb().ok_or(bad)?;
                        let b = r.uleb().ok_or(bad)?;
                        out.push(LocEntry::View(a, b));
                    }
                    _ => return Err(bad),
                }
            }
        } else {
            let k = Kind::Loc;
            let data = src.section_bytes(k);
            let mut r = Reader::new(data, off as usize, core_endian(src.endian));
            let max = if n == 8 {
                u64::MAX
            } else {
                u64::from(u32::MAX)
            };
            loop {
                let pa = r.pos as u64;
                let a = r.uint(n).ok_or(bad)?;
                let pb = r.pos as u64;
                let b = r.uint(n).ok_or(bad)?;
                let (sa, sb) = (src.addr_at(k, pa, n)?, src.addr_at(k, pb, n)?);
                if a == 0 && b == 0 && sa == Addr::Const(0) && sb == Addr::Const(0) {
                    break;
                }
                if a == max && sa == Addr::Const(max) {
                    base = sb;
                    continue;
                }
                let len = r.uint(2).ok_or(bad)?;
                let at = r.pos as u64;
                let x = r.bytes(len).ok_or(bad)?;
                let s = base.add(sa).ok_or(bad)?;
                let e = base.add(sb).ok_or(bad)?;
                out.push(LocEntry::Bounded {
                    start: s,
                    len: s.distance(e).unwrap_or(0),
                    expr: x,
                    at,
                });
            }
        }
        Ok(out)
    }

    /// Writes a range list into the output's; its offset there.
    fn write_ranges(&mut self, cu: &CompileUnit, entries: &[(Addr, u64)]) -> u64 {
        let n = usize::from(cu.address_size);
        let e = self.endian();
        let mut p = Piece::default();
        let at = self.rng.bytes.len() as u64;
        for &(s, len) in entries {
            let Some((rtype, t, addend)) = self.map_addr(s) else {
                if let Addr::SourceSymbol { .. } = s {
                    self.out.tombstoned += 1;
                    continue;
                }
                // A constant range: as it was.
                if cu.version >= 5 {
                    p.bytes.push(DW_RLE_START_LENGTH);
                    if let Addr::Const(c) = s {
                        p.put(c, n, e);
                    }
                    p.uleb(len);
                } else if let Addr::Const(c) = s {
                    p.put(c, n, e);
                    p.put(c.wrapping_add(len), n, e);
                }
                continue;
            };
            if cu.version >= 5 {
                p.bytes.push(DW_RLE_START_LENGTH);
                p.rel(rtype, t, addend);
                p.put(0, n, e);
                p.uleb(len);
            } else {
                p.rel(rtype, t.clone(), addend);
                p.put(0, n, e);
                p.rel(rtype, t, addend.wrapping_add(len as i64));
                p.put(0, n, e);
            }
        }
        if cu.version >= 5 {
            p.bytes.push(DW_RLE_END_OF_LIST);
        } else {
            p.put(0, n, e);
            p.put(0, n, e);
        }
        self.rng.append(p);
        at
    }

    /// Writes a location list (and the view pairs `views` gives, before it);
    /// the offsets of the list and of the views.
    fn write_locations(
        &mut self,
        cu: &CompileUnit,
        entries: &[LocEntry<'s>],
        views: Option<u64>,
    ) -> Result<(u64, Option<u64>)> {
        let n = usize::from(cu.address_size);
        let e = self.endian();
        let (lk, bounded) = (
            if cu.version >= 5 {
                Kind::Loclists
            } else {
                Kind::Loc
            },
            entries
                .iter()
                .filter(|x| matches!(x, LocEntry::Bounded { .. }))
                .count(),
        );
        let mut p = Piece::default();
        let views_at = match views {
            Some(v) => {
                let at = self.loc.bytes.len() as u64;
                let data = self.src.section_bytes(lk);
                let mut r = Reader::new(data, v as usize, core_endian(self.src.endian));
                for _ in 0..bounded {
                    let a = r.uleb().ok_or("view pairs that don't read")?;
                    let b = r.uleb().ok_or("view pairs that don't read")?;
                    p.uleb(a);
                    p.uleb(b);
                }
                Some(at)
            }
            None => None,
        };
        let list_at = self.loc.bytes.len() as u64 + p.bytes.len() as u64;
        for x in entries {
            match *x {
                LocEntry::View(a, b) => {
                    p.bytes.push(DW_LLE_GNU_VIEW_PAIR);
                    p.uleb(a);
                    p.uleb(b);
                }
                LocEntry::Default { expr, at } => {
                    let q = self.expression(cu, lk, expr, at)?;
                    p.bytes.push(DW_LLE_DEFAULT_LOCATION);
                    p.uleb(q.bytes.len() as u64);
                    p.append(q);
                }
                LocEntry::Bounded {
                    start,
                    len,
                    expr,
                    at,
                } => {
                    let q = self.expression(cu, lk, expr, at)?;
                    let mapped = self.map_addr(start);
                    if mapped.is_none() && matches!(start, Addr::SourceSymbol { .. }) {
                        self.out.tombstoned += 1;
                    }
                    if cu.version >= 5 {
                        p.bytes.push(DW_LLE_START_LENGTH);
                        match (mapped, start) {
                            (Some((rtype, t, addend)), _) => {
                                p.rel(rtype, t, addend);
                                p.put(0, n, e);
                                p.uleb(len);
                            }
                            (None, Addr::Const(c)) => {
                                p.put(c, n, e);
                                p.uleb(len);
                            }
                            (None, _) => {
                                p.put(0, n, e);
                                p.uleb(0);
                            }
                        }
                        p.uleb(q.bytes.len() as u64);
                    } else {
                        match (mapped, start) {
                            (Some((rtype, t, addend)), _) => {
                                p.rel(rtype, t.clone(), addend);
                                p.put(0, n, e);
                                p.rel(rtype, t, addend.wrapping_add(len as i64));
                                p.put(0, n, e);
                            }
                            (None, Addr::Const(c)) => {
                                p.put(c, n, e);
                                p.put(c.wrapping_add(len), n, e);
                            }
                            (None, _) => {
                                // lld's tombstone for .debug_loc: an empty
                                // range that doesn't end the list.
                                p.put(1, n, e);
                                p.put(1, n, e);
                            }
                        }
                        p.put(q.bytes.len() as u64, 2, e);
                    }
                    p.append(q);
                }
            }
        }
        if cu.version >= 5 {
            p.bytes.push(DW_LLE_END_OF_LIST);
        } else {
            p.put(0, n, e);
            p.put(0, n, e);
        }
        self.loc.append(p);
        Ok((list_at, views_at))
    }

    fn abbrev(&mut self, shape: Shape) -> u64 {
        if let Some(&c) = self.codes.get(&shape) {
            return c;
        }
        let c = self.abbrevs.len() as u64 + 1;
        self.abbrevs.push(shape.clone());
        self.codes.insert(shape, c);
        c
    }

    /// Counts the `.debug_str` strings the kept DIEs `kept` will name (a
    /// declaration only its name), and the unit's DIE's, into `self.uses`.
    fn count_strings(
        &mut self,
        cu: &CompileUnit,
        unit: &Unit<'s>,
        kept: &[usize],
        keep: &Keep<'_>,
    ) -> Result<()> {
        let mut attrs = Vec::new();
        for &i in std::iter::once(&0).chain(kept.iter().filter(|&&i| i != 0)) {
            read_die_into(unit, &cu.abbrevs, cu.dies[i].offset, &mut attrs)?;
            let decl = i != 0 && keep.mark(i) == DECLARATION;
            for a in &attrs {
                if decl && a.name != DW_AT_NAME {
                    continue;
                }
                if matches!(
                    a.form,
                    DW_FORM_STRP
                        | DW_FORM_STRX
                        | DW_FORM_STRX1
                        | DW_FORM_STRX2
                        | DW_FORM_STRX3
                        | DW_FORM_STRX4
                        | DW_FORM_GNU_STR_INDEX
                ) && let Some(s) = unit.string(&a.value)
                {
                    *self.uses.entry(s.bytes.to_vec()).or_default() += 1;
                }
            }
        }
        Ok(())
    }

    /// Writes unit `cu` of the source, with the roots `roots`, into the
    /// output.
    fn unit(&mut self, cu: &CompileUnit, roots: &[usize]) -> Result<()> {
        let src = self.src;
        let unit = src.unit(cu)?;
        let dies = &cu.dies;
        // What to keep.
        let mut keep = Keep::new(&cu.declarable);
        keep.complete = src.complete;
        let given = self.supplied;
        let memo: std::cell::RefCell<HashMap<usize, Option<u128>>> = Default::default();
        let supplied = |i: usize| -> bool {
            let Some(set) = given else {
                return false;
            };
            let k = type_key(cu, &unit, i, &mut memo.borrow_mut());
            k.is_some_and(|k| set.contains(&k))
        };
        if given.is_some_and(|s| !s.is_empty()) {
            keep.supplied = Some(&supplied);
        }
        for &r in roots {
            keep.whole(dies, r);
        }
        // The moved code's DIEs: the roots' subtrees (offsets).
        let mut code: Vec<(u64, u64)> = roots
            .iter()
            .map(|&r| (dies[r].offset, dies[r].end))
            .collect();
        code.sort_unstable();
        let in_code = |off: u64| {
            let k = code.partition_point(|c| c.0 <= off);
            k.checked_sub(1).is_some_and(|k| off < code[k].1)
        };
        keep.skeleton(dies, 0);
        let mut refs = Vec::new();
        let mut attrs = Vec::new();
        while let Some(i) = keep.work.pop() {
            read_die_into(&unit, &cu.abbrevs, dies[i].offset, &mut attrs)?;
            refs.clear();
            for a in &attrs {
                if a.name == DW_AT_SIBLING {
                    continue;
                }
                match a.form {
                    DW_FORM_REF1 | DW_FORM_REF2 | DW_FORM_REF4 | DW_FORM_REF8
                    | DW_FORM_REF_UDATA | DW_FORM_REF_ADDR => {
                        let at = unit
                            .reference(&Attr {
                                name: a.name,
                                form: a.form,
                                value: a.value,
                            })
                            .ok_or("a bad reference")?;
                        refs.push(die_at(dies, at).ok_or("a reference outside its unit")?);
                    }
                    DW_FORM_EXPRLOC => {
                        if let Value::Block(b) = a.value {
                            self.expression_refs(cu, b, &mut refs)?;
                        }
                    }
                    DW_FORM_SEC_OFFSET | DW_FORM_LOCLISTX if is_location(a.name) && i != 0 => {
                        let off = src.list_offset(cu, &unit, a, false)?;
                        for x in self.location_list(cu, off)? {
                            if let LocEntry::Bounded { expr, .. } | LocEntry::Default { expr, .. } =
                                x
                            {
                                self.expression_refs(cu, expr, &mut refs)?;
                            }
                        }
                    }
                    _ => {}
                }
            }
            let from_code = in_code(dies[i].offset) || keep.via_code.contains(&i);
            for &t in &refs {
                keep.refer(dies, t, from_code);
            }
        }
        // The kept DIEs, in order.
        let mut kept: Vec<usize> = keep.mark.keys().copied().collect();
        kept.sort_unstable();
        if src.atoms.is_some() {
            self.count_strings(cu, &unit, &kept, &keep)?;
        }
        // The line table's files the kept DIEs and the moved sequences
        // name (the unit's primary file too), renumbered in order.
        let mut used: BTreeSet<u64> = BTreeSet::new();
        if cu.line.is_some() {
            let first = u64::from(cu.header.version < 5);
            used.insert(first);
            used.insert(1);
            for s in cu.moved_seqs(self.moved) {
                src.files_set(&cu.header, s, &mut used)?;
            }
            for &m in self.moved {
                if let Some((rows, _)) = src.atom_rows(cu, m) {
                    used.extend(rows.iter().map(|r| r.file));
                }
            }
            for &i in &kept {
                if !matches!(keep.mark(i), SKELETON | WHOLE) {
                    continue;
                }
                read_die_into(&unit, &cu.abbrevs, dies[i].offset, &mut attrs)?;
                for a in &attrs {
                    if is_file(a.name) {
                        used.insert(file_value(&unit, a)?);
                    }
                }
            }
            let n = cu.header.files.len() as u64;
            used.retain(|&x| x >= first && x < n + first);
            self.files = vec![u64::MAX; (n + first) as usize];
            for (k, &old) in used.iter().enumerate() {
                self.files[old as usize] = k as u64 + first;
            }
        }
        // Each kept DIE's kept children.
        let mut children: HashMap<usize, Vec<usize>> = HashMap::default();
        for &i in &kept {
            let d = &dies[i];
            if d.parent != u32::MAX {
                children.entry(d.parent as usize).or_default().push(i);
            }
        }
        let none: Vec<usize> = Vec::new();
        let children_of = |d: usize| children.get(&d).unwrap_or(&none);
        // The unit.
        let e = self.endian();
        let start = self.info.bytes.len();
        let mut p = Piece::default();
        p.put(0, 4, e); // the length, later
        p.put(u64::from(cu.version), 2, e);
        if cu.version >= 5 {
            p.bytes.push(DW_UT_COMPILE);
            p.bytes.push(cu.address_size);
            p.rel(src.abs32, Target::Debug(O_ABBREV), 0);
            p.put(0, 4, e);
        } else {
            p.rel(src.abs32, Target::Debug(O_ABBREV), 0);
            p.put(0, 4, e);
            p.bytes.push(cu.address_size);
        }
        let mut offsets: HashMap<usize, u64> = HashMap::default();
        offsets.insert(0, p.bytes.len() as u64);
        let q = self.top_die(cu, &unit, !children_of(0).is_empty())?;
        p.append(q);
        // Pre-order: (DIE, next child to write).
        let mut stack: Vec<(usize, usize)> = vec![(0, 0)];
        while let Some(top) = stack.last_mut() {
            let (d, next) = *top;
            if next < children_of(d).len() {
                let c = children_of(d)[next];
                top.1 += 1;
                offsets.insert(c, p.bytes.len() as u64);
                let decl = keep.mark(c) == DECLARATION;
                let q = self.die(cu, &unit, c, !children_of(c).is_empty(), decl)?;
                p.append(q);
                if !children_of(c).is_empty() {
                    stack.push((c, 0));
                }
            } else {
                if !children_of(d).is_empty() {
                    p.bytes.push(0);
                }
                stack.pop();
            }
        }
        let len = p.bytes.len() - 4;
        let lb = match e {
            Endian::Little => (len as u32).to_le_bytes(),
            Endian::Big => (len as u32).to_be_bytes(),
        };
        p.bytes[..4].copy_from_slice(&lb);
        // References.
        let fixes = std::mem::take(&mut p.fixes);
        for (pos, d, fix) in fixes {
            let o = offsets.get(&d).copied().unwrap_or(u64::MAX);
            if o == u64::MAX {
                return Err("a reference to a DIE not kept");
            }
            write_fix(&mut p, pos, o, start as u64, fix, e, src.abs32)?;
        }
        let fixes = std::mem::take(&mut self.loc.fixes);
        for (pos, d, fix) in fixes {
            let o = offsets.get(&d).copied().unwrap_or(u64::MAX);
            if o == u64::MAX {
                return Err("a reference to a DIE not kept");
            }
            write_fix(&mut self.loc, pos, o, start as u64, fix, e, src.abs32)?;
        }
        self.info.append(p);
        // The aranges.
        if src.debug_sections[Kind::Aranges as usize].is_some() {
            let mut a = Piece::default();
            let n = usize::from(cu.address_size);
            a.put(0, 4, e);
            a.put(2, 2, e);
            a.rel(src.abs32, Target::Debug(O_INFO), start as i64);
            a.put(0, 4, e);
            a.bytes.push(cu.address_size);
            a.bytes.push(0);
            while a.bytes.len() % (2 * n) != 0 {
                a.bytes.push(0);
            }
            for &s in &self.code_sections() {
                a.rel(src.abs64, Target::Section(s), 0);
                a.put(0, n, e);
                a.put(src.sections[s].size, n, e);
            }
            a.put(0, n, e);
            a.put(0, n, e);
            let len = a.bytes.len() - 4;
            let lb = match e {
                Endian::Little => (len as u32).to_le_bytes(),
                Endian::Big => (len as u32).to_be_bytes(),
            };
            a.bytes[..4].copy_from_slice(&lb);
            self.aranges.append(a);
        }
        self.out.roots += roots.len();
        Ok(())
    }

    /// The moved sections that hold code, in order.
    fn code_sections(&self) -> Vec<usize> {
        self.moved
            .iter()
            .copied()
            .filter(|&s| {
                let x = self.src.sections[s];
                x.code && x.size > 0
            })
            .collect()
    }

    /// The unit's DIE (see the module's documentation).
    fn top_die(&mut self, cu: &CompileUnit, unit: &Unit<'s>, children: bool) -> Result<Piece> {
        let (abbrev, attrs) = read_die(unit, &cu.abbrevs, cu.dies[0].offset)?;
        let e = self.endian();
        let n = usize::from(cu.address_size);
        let mut p = Piece::default();
        let mut shape = Shape {
            tag: abbrev.tag,
            children,
            attrs: Vec::new(),
        };
        let mut body = Piece::default();
        let mut stmt = false;
        for a in &attrs {
            match a.name {
                DW_AT_LOW_PC
                | DW_AT_HIGH_PC
                | DW_AT_RANGES
                | DW_AT_STR_OFFSETS_BASE
                | DW_AT_ADDR_BASE
                | DW_AT_GNU_ADDR_BASE
                | DW_AT_RNGLISTS_BASE
                | DW_AT_GNU_RANGES_BASE
                | DW_AT_LOCLISTS_BASE
                | DW_AT_MACROS
                | DW_AT_GNU_MACROS
                | DW_AT_MACRO_INFO
                | DW_AT_SIBLING
                | DW_AT_GNU_PUBNAMES
                | DW_AT_GNU_PUBTYPES
                | DW_AT_DWO_NAME
                | DW_AT_GNU_DWO_NAME
                | DW_AT_GNU_DWO_ID => {}
                DW_AT_STMT_LIST => stmt = true,
                _ => self.attribute(cu, unit, 0, a, &attrs, &mut shape, &mut body)?,
            }
        }
        // A split unit's: what its skeleton says that it doesn't.
        if let Some(sk) = &self.src.skeleton {
            stmt |= sk.stmt.is_some();
            for (name, s) in &sk.strings {
                if !attrs.iter().any(|a| a.name == *name) {
                    shape.attrs.push((*name, DW_FORM_STRING, 0));
                    body.bytes.extend_from_slice(s);
                    body.bytes.push(0);
                }
            }
        }
        // The new unit's code.
        shape.attrs.push((DW_AT_LOW_PC, DW_FORM_ADDR, 0));
        body.put(0, n, e);
        let code = self.code_sections();
        let at = self.write_section_ranges(cu, &code);
        shape.attrs.push((DW_AT_RANGES, DW_FORM_SEC_OFFSET, 0));
        body.rel(self.src.abs32, Target::Debug(O_RNG), at as i64);
        body.put(0, 4, e);
        if stmt && let Some(line) = cu.line {
            let at = self.line_table(cu, line)?;
            shape.attrs.push((DW_AT_STMT_LIST, DW_FORM_SEC_OFFSET, 0));
            body.rel(self.src.abs32, Target::Debug(O_LINE), at as i64);
            body.put(0, 4, e);
        }
        let code = self.abbrev(shape);
        p.uleb(code);
        p.append(body);
        Ok(p)
    }

    /// Writes the unit's ranges (the moved sections, whole): its offset.
    fn write_section_ranges(&mut self, cu: &CompileUnit, sections: &[usize]) -> u64 {
        let n = usize::from(cu.address_size);
        let e = self.endian();
        let at = self.rng.bytes.len() as u64;
        let mut p = Piece::default();
        let rtype = self.src.abs64;
        for &s in sections {
            let len = self.src.sections[s].size;
            let t = Target::Section(s);
            if cu.version >= 5 {
                p.bytes.push(DW_RLE_START_LENGTH);
                p.rel(rtype, t, 0);
                p.put(0, n, e);
                p.uleb(len);
            } else {
                p.rel(rtype, t.clone(), 0);
                p.put(0, n, e);
                p.rel(rtype, t, len as i64);
                p.put(0, n, e);
            }
        }
        if cu.version >= 5 {
            p.bytes.push(DW_RLE_END_OF_LIST);
        } else {
            p.put(0, n, e);
            p.put(0, n, e);
        }
        self.rng.append(p);
        at
    }

    /// Writes the unit's line table: the original's header with only the
    /// files (and their directories) in `self.files`, renumbered, then the
    /// moved sections' sequences, their `DW_LNS_set_file`s renumbered. Its
    /// offset.
    fn line_table(
        &mut self,
        cu: &CompileUnit,
        (start, _program, _end): (u64, u64, u64),
    ) -> Result<u64> {
        let h = &cu.header;
        let e = self.endian();
        let v5 = h.version >= 5;
        let at = self.line.bytes.len() as u64;
        let mut p = Piece::default();
        p.put(0, 4, e);
        // The version (and DWARF 5's address and selector sizes).
        self.copy(
            Kind::Line,
            start + 4,
            start + if v5 { 8 } else { 6 },
            &mut p,
        )?;
        let length_at = p.bytes.len();
        p.put(0, 4, e);
        self.copy(Kind::Line, h.fixed.0, h.fixed.1, &mut p)?;
        // The directories the kept files name.
        let first = u64::from(!v5);
        let mut dirs: BTreeSet<u64> = BTreeSet::new();
        if v5 {
            dirs.insert(0);
        }
        for (k, f) in h.files.iter().enumerate() {
            if self
                .files
                .get(k + first as usize)
                .is_some_and(|&n| n != u64::MAX)
            {
                dirs.insert(f.dir);
            }
        }
        let dir_first = u64::from(!v5);
        dirs.retain(|&d| d >= dir_first && d < h.dirs.len() as u64 + dir_first);
        let mut dir_map: BTreeMap<u64, u64> = BTreeMap::new();
        for (k, &d) in dirs.iter().enumerate() {
            dir_map.insert(d, k as u64 + dir_first);
        }
        if v5 {
            self.copy(Kind::Line, h.dir_formats.0, h.dir_formats.1, &mut p)?;
            p.uleb(dirs.len() as u64);
        }
        for &d in &dirs {
            let (s, t) = h.dirs[(d - dir_first) as usize];
            self.copy(Kind::Line, s, t, &mut p)?;
        }
        if v5 {
            self.copy(Kind::Line, h.file_formats.0, h.file_formats.1, &mut p)?;
            let kept = self.files.iter().filter(|&&n| n != u64::MAX).count();
            p.uleb(kept as u64);
        } else {
            p.bytes.push(0);
        }
        for (k, f) in h.files.clone().iter().enumerate() {
            if self
                .files
                .get(k + first as usize)
                .is_none_or(|&n| n == u64::MAX)
            {
                continue;
            }
            match f.field {
                Some((fs, fe, form)) => {
                    self.copy(Kind::Line, f.start, fs, &mut p)?;
                    let d = dir_map.get(&f.dir).copied().unwrap_or(0);
                    match form {
                        DW_FORM_DATA1 if d <= 0xFF => p.bytes.push(d as u8),
                        DW_FORM_DATA2 if d <= 0xFFFF => p.put(d, 2, e),
                        DW_FORM_UDATA => p.uleb(d),
                        _ => return Err("a directory index too large for its form"),
                    }
                    self.copy(Kind::Line, fe, f.end, &mut p)?;
                }
                None => self.copy(Kind::Line, f.start, f.end, &mut p)?,
            }
        }
        if !v5 {
            p.bytes.push(0);
        }
        let header_length = (p.bytes.len() - length_at - 4) as u64;
        let b = match e {
            Endian::Little => (header_length as u32).to_le_bytes(),
            Endian::Big => (header_length as u32).to_be_bytes(),
        };
        p.bytes[length_at..length_at + 4].copy_from_slice(&b);
        for s in cu.moved_seqs(self.moved) {
            self.sequence(h, s, &mut p)?;
        }
        // Mach-O: each moved atom's rows, a sequence of their own.
        if let Some(params) = &cu.params {
            for &m in self.moved {
                let Some((rows, size)) = self.src.atom_rows(cu, m) else {
                    continue;
                };
                let (a, _, _) = self.src.atom_extent(m).unwrap_or((0, 0, 0));
                let start = self.src.atom_extent(m).map_or(0, |x| x.1);
                let _ = a;
                let mut out: Vec<line::Row> = Vec::with_capacity(rows.len() + 1);
                for r in rows {
                    let file = self
                        .files
                        .get(r.file as usize)
                        .copied()
                        .filter(|&n| n != u64::MAX)
                        .ok_or("a file index not kept")?;
                    out.push(line::Row {
                        address: r.address - start,
                        file,
                        ..*r
                    });
                }
                let last = *out.last().ok_or("no rows")?;
                out.push(line::Row {
                    address: size,
                    end_sequence: true,
                    basic_block: false,
                    prologue_end: false,
                    epilogue_begin: false,
                    discriminator: 0,
                    ..last
                });
                let first = out[0].address;
                let (bytes, at) = line::encode(params, &[&out], core_endian(e))?;
                let base = p.bytes.len();
                p.bytes.extend_from_slice(&bytes);
                let n = usize::from(params.address_size);
                for k in at {
                    p.bytes[base + k..base + k + n].fill(0);
                    p.rels.push(OutputRelocation {
                        offset: (base + k) as u64,
                        rtype: if n == 4 {
                            self.src.abs32
                        } else {
                            self.src.abs64
                        },
                        target: Target::Section(m),
                        addend: first as i64,
                    });
                }
            }
        }
        let len = p.bytes.len() - 4;
        let lb = match e {
            Endian::Little => (len as u32).to_le_bytes(),
            Endian::Big => (len as u32).to_be_bytes(),
        };
        p.bytes[..4].copy_from_slice(&lb);
        self.line.append(p);
        Ok(at)
    }

    /// Copies a sequence, its `DW_LNS_set_file`s renumbered.
    fn sequence(&mut self, h: &LineHeader, s: &LineSequence, p: &mut Piece) -> Result<()> {
        let bad = "a line table that doesn't read";
        let src = self.src;
        let data = src.section_bytes(Kind::Line);
        let mut r = Reader::new(data, s.start as usize, core_endian(src.endian));
        let opcode_base = h.lengths.len() as u8 + 1;
        let mut from = s.start;
        while (r.pos as u64) < s.end {
            let at = r.pos as u64;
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
                    let old = r.uleb().ok_or(bad)?;
                    let new = self
                        .files
                        .get(old as usize)
                        .copied()
                        .filter(|&n| n != u64::MAX)
                        .ok_or("a file index not kept")?;
                    self.copy(Kind::Line, from, at, p)?;
                    p.bytes.push(DW_LNS_SET_FILE);
                    p.uleb(new);
                    from = r.pos as u64;
                }
                _ => {
                    for _ in 0..h.lengths[usize::from(op) - 1] {
                        r.uleb().ok_or(bad)?;
                    }
                }
            }
        }
        self.copy(Kind::Line, from, s.end, p)
    }

    /// A DIE other than the unit's; as a declaration (its name only), if
    /// `decl`.
    fn die(
        &mut self,
        cu: &CompileUnit,
        unit: &Unit<'s>,
        i: usize,
        children: bool,
        decl: bool,
    ) -> Result<Piece> {
        let (abbrev, attrs) = read_die(unit, &cu.abbrevs, cu.dies[i].offset)?;
        let mut shape = Shape {
            tag: abbrev.tag,
            children,
            attrs: Vec::new(),
        };
        let mut body = Piece::default();
        for a in &attrs {
            if decl && a.name != DW_AT_NAME {
                continue;
            }
            self.attribute(cu, unit, i, a, &attrs, &mut shape, &mut body)?;
        }
        if decl {
            shape
                .attrs
                .push((DW_AT_DECLARATION, DW_FORM_FLAG_PRESENT, 0));
        }
        let mut p = Piece::default();
        let code = self.abbrev(shape);
        p.uleb(code);
        p.append(body);
        Ok(p)
    }

    /// Writes one attribute of DIE `i` (whose attributes are `all`).
    #[allow(clippy::too_many_arguments)]
    fn attribute(
        &mut self,
        cu: &CompileUnit,
        unit: &Unit<'s>,
        i: usize,
        a: &AttributeAt<'s>,
        all: &[AttributeAt<'s>],
        shape: &mut Shape,
        p: &mut Piece,
    ) -> Result<()> {
        let e = self.endian();
        let n = usize::from(cu.address_size);
        let src = self.src;
        if a.name == DW_AT_SIBLING {
            return Ok(());
        }
        if is_file(a.name) && !self.files.is_empty() {
            // Renumbered with the line table's files.
            let old = file_value(unit, a)?;
            let new = self
                .files
                .get(old as usize)
                .copied()
                .filter(|&x| x != u64::MAX)
                .ok_or("a file index not kept")?;
            shape.attrs.push((a.name, DW_FORM_UDATA, 0));
            p.uleb(new);
            return Ok(());
        }
        match a.form {
            DW_FORM_DATA1
            | DW_FORM_DATA2
            | DW_FORM_DATA4
            | DW_FORM_DATA8
            | DW_FORM_DATA16
            | DW_FORM_FLAG
            | DW_FORM_FLAG_PRESENT
            | DW_FORM_SDATA
            | DW_FORM_UDATA
            | DW_FORM_STRING
            | DW_FORM_REF_SIG8
            | DW_FORM_IMPLICIT_CONST
            | DW_FORM_BLOCK1
            | DW_FORM_BLOCK2
            | DW_FORM_BLOCK4
            | DW_FORM_BLOCK => {
                shape.attrs.push((a.name, a.form, a.implicit));
                self.copy(Kind::Info, a.pos, a.end, p)?;
            }
            DW_FORM_ADDR
            | DW_FORM_ADDRX
            | DW_FORM_ADDRX1
            | DW_FORM_ADDRX2
            | DW_FORM_ADDRX3
            | DW_FORM_ADDRX4
            | DW_FORM_GNU_ADDR_INDEX => {
                let addr = src.attr_addr(cu, a)?;
                shape.attrs.push((a.name, DW_FORM_ADDR, 0));
                self.address(p, addr, n);
            }
            DW_FORM_STRP
            | DW_FORM_STRX
            | DW_FORM_STRX1
            | DW_FORM_STRX2
            | DW_FORM_STRX3
            | DW_FORM_STRX4
            | DW_FORM_GNU_STR_INDEX
            | DW_FORM_LINE_STRP => {
                let s = unit.string(&a.value).ok_or("a string that doesn't read")?;
                let line = a.form == DW_FORM_LINE_STRP;
                if !line && self.uses.get(s.bytes) == Some(&1) && !s.bytes.contains(&0) {
                    shape.attrs.push((a.name, DW_FORM_STRING, 0));
                    p.bytes.extend_from_slice(s.bytes);
                    p.bytes.push(0);
                    return Ok(());
                }
                let (o, sec, form) = if line {
                    (self.line_str.intern(s.bytes), O_LINE_STR, DW_FORM_LINE_STRP)
                } else {
                    (self.str.intern(s.bytes), O_STR, DW_FORM_STRP)
                };
                shape.attrs.push((a.name, form, 0));
                p.rel(src.abs32, Target::Debug(sec), o as i64);
                p.put(0, 4, e);
            }
            DW_FORM_REF1 | DW_FORM_REF2 | DW_FORM_REF4 | DW_FORM_REF8 | DW_FORM_REF_UDATA
            | DW_FORM_REF_ADDR => {
                let at = unit
                    .reference(&Attr {
                        name: a.name,
                        form: a.form,
                        value: a.value,
                    })
                    .ok_or("a bad reference")?;
                let d = die_at(&cu.dies, at).ok_or("a reference outside its unit")?;
                shape.attrs.push((a.name, DW_FORM_REF4, 0));
                p.fixes.push((p.bytes.len(), d, Fix::Ref4));
                p.put(0, 4, e);
            }
            DW_FORM_EXPRLOC => {
                let Value::Block(b) = a.value else {
                    return Err("a malformed expression");
                };
                let at = src.offset_in(Kind::Info, b);
                let q = self.expression(cu, Kind::Info, b, at)?;
                shape.attrs.push((a.name, DW_FORM_EXPRLOC, 0));
                p.uleb(q.bytes.len() as u64);
                p.append(q);
            }
            DW_FORM_SEC_OFFSET | DW_FORM_LOCLISTX | DW_FORM_RNGLISTX => {
                if a.name == DW_AT_RANGES || a.name == DW_AT_START_SCOPE {
                    let off = src.list_offset(cu, unit, a, true)?;
                    let entries = src.range_list(cu, off)?;
                    let at = self.write_ranges(cu, &entries);
                    shape.attrs.push((a.name, DW_FORM_SEC_OFFSET, 0));
                    p.rel(src.abs32, Target::Debug(O_RNG), at as i64);
                    p.put(0, 4, e);
                } else if is_location(a.name) {
                    let off = src.list_offset(cu, unit, a, false)?;
                    let entries = self.location_list(cu, off)?;
                    let views = all
                        .iter()
                        .find(|v| v.name == DW_AT_GNU_LOCVIEWS && a.name == DW_AT_LOCATION)
                        .map(|v| match v.value {
                            Value::Uint(x) => Ok(x),
                            _ => Err("a malformed DW_AT_GNU_locviews"),
                        })
                        .transpose()?;
                    let (at, views_at) = self.write_locations(cu, &entries, views)?;
                    shape.attrs.push((a.name, DW_FORM_SEC_OFFSET, 0));
                    p.rel(src.abs32, Target::Debug(O_LOC), at as i64);
                    p.put(0, 4, e);
                    if let Some(v) = views_at {
                        shape
                            .attrs
                            .push((DW_AT_GNU_LOCVIEWS, DW_FORM_SEC_OFFSET, 0));
                        p.rel(src.abs32, Target::Debug(O_LOC), v as i64);
                        p.put(0, 4, e);
                    }
                } else if a.name == DW_AT_GNU_LOCVIEWS {
                    // Written with its DW_AT_location; alone, it names
                    // nothing that is copied.
                    if !all.iter().any(|x| {
                        x.name == DW_AT_LOCATION
                            && matches!(x.form, DW_FORM_SEC_OFFSET | DW_FORM_LOCLISTX)
                    }) {
                        return Err("DW_AT_GNU_locviews without a location list");
                    }
                } else if i == 0 {
                    // (The unit's own are handled by the caller.)
                } else {
                    return Err("a section offset of an attribute not known");
                }
            }
            _ => return Err("an attribute of a form not known"),
        }
        Ok(())
    }
}

fn reloc_size_any(rtype: u32) -> usize {
    use relocation::aarch64::{R_AARCH64_ABS16, R_AARCH64_ABS32};
    use relocation::x86_64::{R_X86_64_32, R_X86_64_32S, R_X86_64_DTPOFF32};
    // (x86-64's and AArch64's numbers don't overlap here.)
    match rtype {
        R_X86_64_32 | R_X86_64_32S | R_X86_64_DTPOFF32 | R_AARCH64_ABS32 => 4,
        R_AARCH64_ABS16 => 2,
        _ => 8,
    }
}

fn write_fix(
    p: &mut Piece,
    pos: usize,
    o: u64,
    unit_start: u64,
    fix: Fix,
    e: Endian,
    abs32: u32,
) -> Result<()> {
    let put = |p: &mut Piece, v: u64, n: usize| {
        let b = match e {
            Endian::Little => v.to_le_bytes(),
            Endian::Big => v.to_be_bytes(),
        };
        let s = match e {
            Endian::Little => &b[..n],
            Endian::Big => &b[8 - n..],
        };
        p.bytes[pos..pos + n].copy_from_slice(s);
    };
    match fix {
        Fix::Ref4 => put(p, o, 4),
        Fix::Ref2 => {
            if o > 0xFFFF {
                return Err("a 2-byte reference too far");
            }
            put(p, o, 2);
        }
        Fix::Uleb4 => {
            if o >= 1 << 28 {
                return Err("a unit too large");
            }
            for k in 0..4 {
                let mut b = ((o >> (7 * k)) & 0x7F) as u8;
                if k < 3 {
                    b |= 0x80;
                }
                p.bytes[pos + k] = b;
            }
        }
        Fix::Info => {
            p.rels.push(OutputRelocation {
                offset: pos as u64,
                rtype: abs32,
                target: Target::Debug(O_INFO),
                addend: (unit_start + o) as i64,
            });
        }
    }
    Ok(())
}

/// Builds the debug sections of a synthesized member holding `moved` (the
/// source member's sections). `None` when they describe nothing.
///
/// Mach-O: `supplied` are the keys ([`key`]) of the classes every giver
/// of the synthesized member defines in every link that loads it: a class
/// the moved code names is then a declaration, as the classes it doesn't
/// name are (see [`Source::complete`]).
pub(crate) fn build(
    src: &Source<'_>,
    moved: &BTreeSet<usize>,
    supplied: Option<&HashSet<u128>>,
) -> Result<Option<DebugOutput>> {
    // The roots, by unit.
    let mut by_unit: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for s in moved {
        for &(cu, d) in src.roots.get(s).map_or(&[][..], Vec::as_slice) {
            by_unit.entry(cu).or_default().insert(d);
        }
    }
    let has_lines = src.compile_units.iter().any(|cu| {
        cu.has_moved_seqs(moved) || moved.iter().any(|&m| src.atom_rows(cu, m).is_some())
    });
    if by_unit.is_empty() && !has_lines {
        return Ok(None);
    }
    if by_unit.len() > 1 {
        return Err("units from more than one compile unit");
    }
    let cu_index = match by_unit.keys().next() {
        Some(&c) => c,
        None => src
            .compile_units
            .iter()
            .position(|cu| cu.has_moved_seqs(moved))
            .unwrap_or(0),
    };
    let cu = src.compile_units.get(cu_index).ok_or("no unit")?;
    let roots: Vec<usize> = by_unit
        .get(&cu_index)
        .map(|s| s.iter().copied().collect())
        .unwrap_or_default();
    let mut b = Builder {
        src,
        moved,
        out: DebugOutput::default(),
        info: Piece::default(),
        line: Piece::default(),
        rng: Piece::default(),
        loc: Piece::default(),
        aranges: Piece::default(),
        str: Strings::default(),
        line_str: Strings::default(),
        abbrevs: Vec::new(),
        codes: HashMap::default(),
        files: Vec::new(),
        supplied,
        uses: HashMap::default(),
    };
    if cu.version >= 5 {
        // The list sections' headers.
        for piece in [&mut b.rng, &mut b.loc] {
            let e = src.endian;
            piece.put(0, 4, e);
            piece.put(5, 2, e);
            piece.bytes.push(cu.address_size);
            piece.bytes.push(0);
            piece.put(0, 4, e);
        }
    }
    b.unit(cu, &roots)?;
    let e = src.endian;
    if cu.version >= 5 {
        for piece in [&mut b.rng, &mut b.loc] {
            if piece.bytes.len() == 12 {
                // No lists: no section.
                piece.bytes.clear();
                continue;
            }
            let len = (piece.bytes.len() - 4) as u32;
            let lb = match e {
                Endian::Little => len.to_le_bytes(),
                Endian::Big => len.to_be_bytes(),
            };
            piece.bytes[..4].copy_from_slice(&lb);
        }
    }
    // The abbreviations.
    let mut ab = Piece::default();
    for (k, s) in b.abbrevs.iter().enumerate() {
        ab.uleb(k as u64 + 1);
        ab.uleb(u64::from(s.tag));
        ab.bytes.push(u8::from(s.children));
        for &(name, form, implicit) in &s.attrs {
            ab.uleb(u64::from(name));
            ab.uleb(u64::from(form));
            if form == DW_FORM_IMPLICIT_CONST {
                leb128::write_signed(&mut ab.bytes, implicit);
            }
        }
        ab.bytes.extend_from_slice(&[0, 0]);
    }
    ab.bytes.push(0);
    let v5 = cu.version >= 5;
    let mut out = std::mem::take(&mut b.out);
    let pieces: [(&'static [u8], bool, Piece); 8] = [
        (b".debug_info", false, std::mem::take(&mut b.info)),
        (b".debug_abbrev", false, ab),
        (b".debug_line", false, std::mem::take(&mut b.line)),
        (
            b".debug_str",
            true,
            Piece {
                bytes: std::mem::take(&mut b.str.bytes),
                ..Piece::default()
            },
        ),
        (
            b".debug_line_str",
            true,
            Piece {
                bytes: std::mem::take(&mut b.line_str.bytes),
                ..Piece::default()
            },
        ),
        (
            if v5 {
                b".debug_rnglists"
            } else {
                b".debug_ranges"
            },
            false,
            std::mem::take(&mut b.rng),
        ),
        (
            if v5 {
                b".debug_loclists"
            } else {
                b".debug_loc"
            },
            false,
            std::mem::take(&mut b.loc),
        ),
        (b".debug_aranges", false, std::mem::take(&mut b.aranges)),
    ];
    for (name, strings, piece) in pieces {
        if !piece.fixes.is_empty() {
            return Err("references left unfilled");
        }
        out.sections.push(OutputSection {
            name,
            strings,
            bytes: piece.bytes,
            rels: piece.rels,
        });
    }
    Ok(Some(out))
}
