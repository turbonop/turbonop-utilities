//! A unit's entries (DIEs), and what each says whatever its number: what
//! an entry refers to by what that is, an address by what is there, a
//! position in a function by how far into it.

use std::cell::{Cell, OnceCell, RefCell};
use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use turbonop_debuginfo::TypeRef;
use turbonop_debuginfo::dwarf_backend::{DwarfInfo, UnitNumber};
use turbonop_dwarf::consts::*;
use turbonop_dwarf::ops::{self, Operand};
use turbonop_dwarf::{Abbrevs, Attr, Unit, Value, spelling};

use super::lines::Lines;
use crate::side::Side;

/// How deep entries, and types within types, are followed.
const MAX_DEPTH: usize = 200;

fn hasher() -> turbonop_hash::Hash {
    turbonop_hash::State::default().build_hasher()
}

/// The hash of `parts`, in this process.
pub(super) fn mix(parts: &[u64]) -> u64 {
    let mut h = hasher();
    for &p in parts {
        h.write_u64(p);
    }
    h.finish()
}

/// The hash of `bytes`, in this process.
pub(super) fn hash(bytes: &[u8]) -> u64 {
    let mut h = hasher();
    h.write(bytes);
    h.finish()
}

/// An image's DWARF, being read.
pub(super) struct Reader<'s, 'p, 'd> {
    pub info: &'s DwarfInfo<'d>,
    pub side: &'s Side<'p, 'd>,
    /// What the entries that other units refer to are, by which they are
    /// (see [`Open::identity`]).
    pub elsewhere: turbonop_hash::Map<u64, u64>,
    /// How many more entries of location lists, and rows of line tables,
    /// are read: a damaged file can name one long list from every entry.
    left: AtomicU64,
    /// Whether something was too long, or too tangled, to be read whole.
    cut: AtomicBool,
    /// Each split unit's skeleton.
    skeletons: turbonop_hash::Map<UnitNumber, UnitNumber>,
    /// How many addresses were met that nothing both images name is at.
    pub unnamed: AtomicU64,
}

impl<'s, 'p, 'd> Reader<'s, 'p, 'd> {
    pub fn new(info: &'s DwarfInfo<'d>, side: &'s Side<'p, 'd>) -> Self {
        let units = info.units();
        let size: u64 = units.iter().map(|u| u.size).sum();
        let whole: turbonop_hash::Map<u32, UnitNumber> = units
            .iter()
            .filter(|u| !u.split)
            .filter_map(|u| Some((u.compiland?, u.number)))
            .collect();
        let skeletons = units
            .iter()
            .filter(|u| u.split)
            .filter_map(|u| Some((u.number, *whole.get(&u.compiland?)?)))
            .collect();
        Reader {
            info,
            side,
            elsewhere: turbonop_hash::Map::default(),
            left: AtomicU64::new(
                size.saturating_add(side.data.len() as u64)
                    .saturating_mul(4)
                    .saturating_add(1 << 20),
            ),
            cut: AtomicBool::new(false),
            skeletons,
            unnamed: AtomicU64::new(0),
        }
    }

    /// The skeleton of split unit `unit`.
    pub fn skeleton(&self, unit: UnitNumber) -> Option<UnitNumber> {
        self.skeletons.get(&unit).copied()
    }

    /// Whether `n` more entries of lists may be read.
    pub fn take(&self, n: usize) -> bool {
        let n = n as u64;
        let had = self
            .left
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |l| {
                Some(l.saturating_sub(n))
            })
            .unwrap_or(0);
        if had == 0 {
            self.cut();
        }
        had != 0
    }

    fn cut(&self) {
        self.cut.store(true, Ordering::Relaxed);
    }

    /// Whether something wasn't read whole.
    pub fn was_cut(&self) -> bool {
        self.cut.load(Ordering::Relaxed)
    }

    /// What is at `address` of the image, and its hash.
    pub fn place(&self, address: Option<u64>) -> (u64, String) {
        let name = address.and_then(|at| match self.side.named(at) {
            Some(Some(_)) => Some(self.side.describe(at)),
            _ => None,
        });
        match name {
            Some(n) => (hash(n.as_bytes()), n),
            None => {
                self.unnamed.fetch_add(1, Ordering::Relaxed);
                (0, "an address without a name".into())
            }
        }
    }
}

/// An entry of a unit: where it is, and what it is in.
struct Node {
    offset: u64,
    parent: u32,
    /// The number of the entry after its last descendant.
    end: u32,
    tag: u16,
    /// Whether it is compared on its own, not as part of what holds it.
    own: bool,
}

/// A unit opened: its entries numbered in order (the unit's own is 0).
pub(super) struct Open<'r, 's, 'p, 'd> {
    pub reader: &'r Reader<'s, 'p, 'd>,
    pub number: UnitNumber,
    pub unit: Unit<'r>,
    abbrevs: &'r Abbrevs,
    nodes: Vec<Node>,
    /// Each entry's identity, once made (0: not yet).
    known: RefCell<Vec<u64>>,
    /// The entries whose identity is being made, and the lowest of them
    /// that one made since depends on.
    making: RefCell<Vec<u32>>,
    lowest: Cell<usize>,
    depth: Cell<usize>,
    /// How many more entries' identities may be made: entries that hold
    /// each other in many ways could take for ever.
    work: Cell<u64>,
    lines: OnceCell<Option<Lines<'r>>>,
}

/// Who is told what an entry, and those in it, say.
pub(super) trait Listener {
    /// An entry, before what it says; `label` says what it is.
    fn enter(&mut self, tag: u16, label: &dyn Fn() -> String);
    fn leave(&mut self);
    /// What attribute `name` says: its hash, and how it is shown.
    fn says(&mut self, name: u16, value: u64, show: &dyn Fn() -> String);
    /// Where the source has it: a file, a line, a column.
    fn position(&mut self, value: u64);
}

/// What an entry says, as two numbers: what, and where the source has it.
pub(super) struct Digest {
    what: turbonop_hash::Hash,
    /// What the entry last entered says, in whatever order.
    says: u64,
    position: turbonop_hash::Hash,
}

impl Digest {
    pub fn new() -> Self {
        Digest {
            what: hasher(),
            says: 0,
            position: hasher(),
        }
    }

    /// (An entry's attributes come before the entries in it.)
    fn flush(&mut self) {
        self.what.write_u64(std::mem::take(&mut self.says));
    }

    pub fn finish(&self) -> (u64, u64) {
        (self.what.finish(), self.position.finish())
    }
}

impl Listener for Digest {
    fn enter(&mut self, tag: u16, _: &dyn Fn() -> String) {
        self.flush();
        self.what.write_u64(1 << 32 | u64::from(tag));
    }

    fn leave(&mut self) {
        self.flush();
        self.what.write_u64(1 << 33);
    }

    fn says(&mut self, name: u16, value: u64, _: &dyn Fn() -> String) {
        let said = mix(&[u64::from(name), value]);
        self.says = self.says.wrapping_add(said);
    }

    fn position(&mut self, value: u64) {
        self.position.write_u64(value);
    }
}

/// Whether an entry of `tag` is a type with a name of its own to know it
/// by, if it has one.
pub(super) fn is_type(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_STRUCTURE_TYPE
            | DW_TAG_CLASS_TYPE
            | DW_TAG_UNION_TYPE
            | DW_TAG_INTERFACE_TYPE
            | DW_TAG_ENUMERATION_TYPE
            | DW_TAG_TYPEDEF
            | DW_TAG_TEMPLATE_ALIAS
            | DW_TAG_BASE_TYPE
            | DW_TAG_UNSPECIFIED_TYPE
    )
}

/// Whether an entry of `tag` only says what another type is like (a
/// pointer to it, an array of it): part of whatever refers to it.
fn is_derived_type(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_ARRAY_TYPE
            | DW_TAG_POINTER_TYPE
            | DW_TAG_REFERENCE_TYPE
            | DW_TAG_RVALUE_REFERENCE_TYPE
            | DW_TAG_STRING_TYPE
            | DW_TAG_SUBROUTINE_TYPE
            | DW_TAG_PTR_TO_MEMBER_TYPE
            | DW_TAG_SET_TYPE
            | DW_TAG_SUBRANGE_TYPE
            | DW_TAG_GENERIC_SUBRANGE
            | DW_TAG_CONST_TYPE
            | DW_TAG_VOLATILE_TYPE
            | DW_TAG_RESTRICT_TYPE
            | DW_TAG_ATOMIC_TYPE
            | DW_TAG_IMMUTABLE_TYPE
            | DW_TAG_PACKED_TYPE
            | DW_TAG_SHARED_TYPE
            | DW_TAG_FILE_TYPE
            | DW_TAG_THROWN_TYPE
            | DW_TAG_COARRAY_TYPE
            | DW_TAG_DYNAMIC_TYPE
            | DW_TAG_LLVM_PTRAUTH_TYPE
    )
}

fn is_unit(tag: u16) -> bool {
    matches!(
        tag,
        DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT | DW_TAG_TYPE_UNIT | DW_TAG_SKELETON_UNIT
    )
}

/// Whether the names in an entry of `tag` are in its own.
fn is_scope(tag: u16) -> bool {
    is_type(tag) || matches!(tag, DW_TAG_NAMESPACE | DW_TAG_MODULE | DW_TAG_SUBPROGRAM)
}

fn has(attrs: &[Attr<'_>], name: u16) -> bool {
    attrs.iter().any(|a| a.name == name)
}

/// Whether attribute `name`'s value is an expression, where its form
/// doesn't say so (before DWARF 4), or a list of them.
fn is_location(name: u16) -> bool {
    matches!(
        name,
        DW_AT_LOCATION
            | DW_AT_FRAME_BASE
            | DW_AT_DATA_MEMBER_LOCATION
            | DW_AT_VTABLE_ELEM_LOCATION
            | DW_AT_RETURN_ADDR
            | DW_AT_STATIC_LINK
            | DW_AT_USE_LOCATION
            | DW_AT_SEGMENT
            | DW_AT_STRING_LENGTH
            | DW_AT_DATA_LOCATION
            | DW_AT_CALL_VALUE
            | DW_AT_CALL_TARGET
            | DW_AT_CALL_TARGET_CLOBBERED
            | DW_AT_CALL_DATA_LOCATION
            | DW_AT_CALL_DATA_VALUE
            | DW_AT_GNU_CALL_SITE_VALUE
            | DW_AT_GNU_CALL_SITE_DATA_VALUE
            | DW_AT_GNU_CALL_SITE_TARGET
    )
}

/// Whether attribute `name` says only how the debug information is laid
/// out (where a table starts, what is next), or names another section's
/// contents.
fn is_layout(name: u16) -> bool {
    matches!(
        name,
        DW_AT_SIBLING
            | DW_AT_STMT_LIST
            | DW_AT_STR_OFFSETS_BASE
            | DW_AT_ADDR_BASE
            | DW_AT_RNGLISTS_BASE
            | DW_AT_LOCLISTS_BASE
            | DW_AT_DWO_NAME
            | DW_AT_GNU_DWO_NAME
            | DW_AT_GNU_DWO_ID
            | DW_AT_GNU_RANGES_BASE
            | DW_AT_GNU_ADDR_BASE
            | DW_AT_GNU_PUBNAMES
            | DW_AT_GNU_PUBTYPES
            | DW_AT_GNU_LOCVIEWS
            | DW_AT_GNU_ENTRY_VIEW
            | DW_AT_MACRO_INFO
            | DW_AT_MACROS
            | DW_AT_GNU_MACROS
    )
}

/// `tag` as DWARF 5 has it: GNU's before it are the same.
fn standard_tag(tag: u16) -> u16 {
    match tag {
        DW_TAG_GNU_CALL_SITE => DW_TAG_CALL_SITE,
        DW_TAG_GNU_CALL_SITE_PARAMETER => DW_TAG_CALL_SITE_PARAMETER,
        t => t,
    }
}

/// Attribute `name`, of an entry of `tag`, as DWARF 5 has it.
fn standard_attribute(tag: u16, name: u16) -> u16 {
    match name {
        DW_AT_MIPS_LINKAGE_NAME => DW_AT_LINKAGE_NAME,
        DW_AT_ABSTRACT_ORIGIN if tag == DW_TAG_GNU_CALL_SITE => DW_AT_CALL_ORIGIN,
        DW_AT_LOW_PC if tag == DW_TAG_GNU_CALL_SITE => DW_AT_CALL_RETURN_PC,
        DW_AT_GNU_CALL_SITE_VALUE => DW_AT_CALL_VALUE,
        DW_AT_GNU_CALL_SITE_DATA_VALUE => DW_AT_CALL_DATA_VALUE,
        DW_AT_GNU_CALL_SITE_TARGET => DW_AT_CALL_TARGET,
        DW_AT_GNU_TAIL_CALL => DW_AT_CALL_TAIL_CALL,
        DW_AT_GNU_ALL_CALL_SITES => DW_AT_CALL_ALL_CALLS,
        DW_AT_GNU_ALL_TAIL_CALL_SITES => DW_AT_CALL_ALL_TAIL_CALLS,
        n => n,
    }
}

/// Operation `code` as it is without a table: an address, or a constant,
/// is what it is whether it is in the expression or in `.debug_addr`.
fn standard_operation(code: u8) -> u8 {
    match code {
        DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX => DW_OP_ADDR,
        DW_OP_CONSTX | DW_OP_GNU_CONST_INDEX => DW_OP_CONST8U,
        DW_OP_GNU_ENTRY_VALUE => DW_OP_ENTRY_VALUE,
        DW_OP_GNU_PUSH_TLS_ADDRESS => DW_OP_FORM_TLS_ADDRESS,
        c => c,
    }
}

/// Code an entry's addresses are told from: its function's, as its unit
/// says it.
pub(super) type Frame<'a> = &'a [(u64, u64)];

/// How far into `frame` `address` is: which piece of it, and how far into
/// that.
pub(super) fn into(frame: Frame<'_>, address: u64) -> Option<(u64, u64)> {
    frame
        .iter()
        .zip(0..)
        .find(|(r, _)| address >= r.0 && address - r.0 <= r.1)
        .map(|(r, i)| (i, address - r.0))
}

fn show_into((piece, offset): (u64, u64)) -> String {
    if piece == 0 {
        format!("+{offset:#x}")
    } else {
        format!("part {piece}+{offset:#x}")
    }
}

impl<'r, 's, 'p, 'd> Open<'r, 's, 'p, 'd> {
    /// Opens unit `number`: its entries, to the end or to the first that
    /// can't be read.
    pub fn new(reader: &'r Reader<'s, 'p, 'd>, number: UnitNumber) -> Option<Self> {
        let (unit, abbrevs) = reader.info.open_unit(number)?;
        let mut nodes: Vec<Node> = Vec::new();
        let mut open: Vec<(u32, i64)> = Vec::new();
        let mut attrs = Vec::new();
        let mut r = unit.dies();
        while let Some(a) = r.next(abbrevs) {
            let offset = r.offset;
            let depth = r.depth - i64::from(a.children);
            if r.attrs(&unit, a, &mut attrs).is_none() {
                reader.cut();
                break;
            }
            let i = u32::try_from(nodes.len()).ok()?;
            while let Some(&(p, d)) = open.last()
                && d >= depth
            {
                nodes[p as usize].end = i;
                open.pop();
            }
            // (A second entry beside the unit's own is damage.)
            if i > 0 && open.is_empty() {
                break;
            }
            let own = if a.tag == DW_TAG_SUBPROGRAM {
                has(&attrs, DW_AT_LOW_PC) || has(&attrs, DW_AT_RANGES) || has(&attrs, DW_AT_INLINE)
            } else {
                is_type(a.tag) && has(&attrs, DW_AT_NAME)
            };
            nodes.push(Node {
                offset,
                parent: open.last().map_or(0, |o| o.0),
                end: i + 1,
                tag: a.tag,
                own,
            });
            if a.children {
                open.push((i, depth));
            }
        }
        let count = u32::try_from(nodes.len()).ok()?;
        for (p, _) in open {
            nodes[p as usize].end = count;
        }
        if nodes.is_empty() {
            return None;
        }
        Some(Open {
            reader,
            number,
            unit,
            abbrevs,
            known: RefCell::new(vec![0; nodes.len()]),
            making: RefCell::new(Vec::new()),
            lowest: Cell::new(usize::MAX),
            depth: Cell::new(0),
            work: Cell::new(
                (nodes.len() as u64)
                    .saturating_mul(16)
                    .saturating_add(1 << 16),
            ),
            nodes,
            lines: OnceCell::new(),
        })
    }

    pub fn tag(&self, i: u32) -> u16 {
        self.nodes[i as usize].tag
    }

    /// The entry `i`, as others name it.
    pub fn entry(&self, i: u32) -> TypeRef {
        self.reader
            .info
            .entry(&self.unit, self.nodes[i as usize].offset)
    }

    /// The number of the entry at `offset`.
    pub fn at(&self, offset: u64) -> Option<u32> {
        let i = self
            .nodes
            .binary_search_by_key(&offset, |n| n.offset)
            .ok()?;
        u32::try_from(i).ok()
    }

    pub fn attrs(&self, i: u32) -> Vec<Attr<'r>> {
        self.unit
            .entry(self.abbrevs, self.nodes[i as usize].offset)
            .map(|d| d.attrs)
            .unwrap_or_default()
    }

    pub fn text(&self, attrs: &[Attr<'r>], name: u16) -> Option<&'r [u8]> {
        let a = attrs.iter().find(|a| a.name == name)?;
        Some(self.unit.string(&a.value)?.bytes)
    }

    pub fn number_of(&self, attrs: &[Attr<'r>], name: u16) -> Option<u64> {
        self.unit
            .uint(&attrs.iter().find(|a| a.name == name)?.value)
    }

    /// The entries compared on their own, each with its number and whether
    /// it is one of those that hold others' (see [`Node::own`]) or simply
    /// in a unit or a namespace.
    pub fn compared(&self) -> Vec<u32> {
        let mut out = Vec::new();
        // Whether each entry is part of one compared.
        let mut part = vec![false; self.nodes.len()];
        for (i, n) in (0u32..).zip(&self.nodes) {
            let within = i > 0 && part[n.parent as usize];
            let alone = !within
                && !is_unit(n.tag)
                && !matches!(n.tag, DW_TAG_NAMESPACE | DW_TAG_MODULE | DW_TAG_IMPORTED_UNIT)
                && !is_derived_type(n.tag)
                // (An unnamed type is what refers to it's; but no one need
                // refer to an enumeration for its constants to be used.)
                && (!is_type(n.tag) || n.tag == DW_TAG_ENUMERATION_TYPE);
            if n.own || alone {
                out.push(i);
            }
            let holds = !is_unit(n.tag) && !matches!(n.tag, DW_TAG_NAMESPACE | DW_TAG_MODULE);
            part[i as usize] = within || holds;
        }
        out
    }

    fn children(&self, i: u32) -> impl Iterator<Item = u32> + '_ {
        let end = self.nodes[i as usize].end;
        let mut next = i + 1;
        std::iter::from_fn(move || {
            let c = next;
            (c < end).then(|| {
                next = self.nodes[c as usize].end.max(c + 1);
                c
            })
        })
    }

    /// An entry's code: as the image has it, and as its unit says it.
    pub fn code(&self, i: u32) -> (Vec<(u64, u64)>, Vec<(u64, u64)>) {
        self.unit
            .entry(self.abbrevs, self.nodes[i as usize].offset)
            .map(|d| self.reader.info.code(&self.unit, &d))
            .unwrap_or_default()
    }

    /// The unit's lines.
    pub fn lines(&self) -> Option<&Lines<'r>> {
        self.lines.get_or_init(|| Lines::of(self)).as_ref()
    }

    /// What entry `i` is, as a number alike in every unit, and in both
    /// images: a name's by its scopes, a declaration's for what defines
    /// it, an unnamed type's by what it says.
    pub fn identity(&self, i: u32) -> u64 {
        let known = self.known.borrow()[i as usize];
        if known != 0 {
            return known;
        }
        let depth = self.making.borrow().len();
        // (Unnamed types that hold each other: by how far out the first
        // is.)
        let again = self.making.borrow().iter().position(|&m| m == i);
        if let Some(at) = again {
            self.lowest.set(self.lowest.get().min(at));
            return mix(&[2, (depth - at) as u64]);
        }
        if self.depth.get() >= MAX_DEPTH || self.work.get() == 0 {
            self.reader.cut();
            self.lowest.set(0);
            return mix(&[3]);
        }
        self.work.set(self.work.get() - 1);
        self.depth.set(self.depth.get() + 1);
        self.making.borrow_mut().push(i);
        let before = self.lowest.replace(usize::MAX);
        let made = self.make_identity(i).max(1);
        self.making.borrow_mut().pop();
        self.depth.set(self.depth.get() - 1);
        let lowest = self.lowest.get();
        // (What depends on one still being made is what it is only from
        // here.)
        if lowest >= depth {
            self.known.borrow_mut()[i as usize] = made;
            self.lowest.set(before);
        } else {
            self.lowest.set(before.min(lowest));
        }
        made
    }

    fn make_identity(&self, i: u32) -> u64 {
        let attrs = self.attrs(i);
        let tag = self.tag(i);
        for name in [DW_AT_LINKAGE_NAME, DW_AT_MIPS_LINKAGE_NAME] {
            if let Some(n) = self.text(&attrs, name) {
                return mix(&[4, hash(n)]);
            }
        }
        for name in [
            DW_AT_SPECIFICATION,
            DW_AT_ABSTRACT_ORIGIN,
            DW_AT_SIGNATURE,
            DW_AT_EXTENSION,
        ] {
            if let Some(a) = attrs.iter().find(|a| a.name == name) {
                return self.identity_of(self.reader.info.entry_referred_to(&self.unit, a));
            }
        }
        let name = self.text(&attrs, DW_AT_NAME);
        if name.is_none() && tag != DW_TAG_NAMESPACE {
            let mut d = Digest::new();
            self.tell(i, &[], &mut d);
            return mix(&[5, d.finish().0]);
        }
        let mut said = vec![6, u64::from(tag), name.map_or(0, hash)];
        said.push(self.scope(i).map_or(0, |s| self.identity(s)));
        if tag == DW_TAG_BASE_TYPE {
            for name in [DW_AT_ENCODING, DW_AT_BYTE_SIZE, DW_AT_BIT_SIZE] {
                said.push(self.number_of(&attrs, name).unwrap_or(u64::MAX));
            }
        }
        // (A template's name may be without its arguments.)
        if is_type(tag) && !name.is_some_and(|n| n.contains(&b'<')) {
            for c in self.children(i) {
                if matches!(
                    self.tag(c),
                    DW_TAG_TEMPLATE_TYPE_PARAMETER
                        | DW_TAG_TEMPLATE_VALUE_PARAMETER
                        | DW_TAG_GNU_TEMPLATE_PARAMETER_PACK
                        | DW_TAG_GNU_TEMPLATE_TEMPLATE_PARAM
                ) {
                    let mut d = Digest::new();
                    self.tell(c, &[], &mut d);
                    said.push(d.finish().0);
                }
            }
        }
        mix(&said)
    }

    /// The nearest entry around `i` whose name its own is in.
    fn scope(&self, i: u32) -> Option<u32> {
        let mut at = i;
        while at > 0 {
            at = self.nodes[at as usize].parent;
            if is_scope(self.tag(at)) {
                return Some(at);
            }
        }
        None
    }

    fn identity_of(&self, entry: Option<TypeRef>) -> u64 {
        let known = entry.and_then(|e| {
            let (unit, offset) = self.reader.info.unit_holding(e)?;
            if unit == self.number {
                return Some(self.identity(self.at(offset)?));
            }
            self.reader.elsewhere.get(&e.0).copied()
        });
        known.unwrap_or_else(|| mix(&[7]))
    }

    /// The entries of other units this one refers to.
    pub fn refers_elsewhere(&self) -> Vec<TypeRef> {
        let far = |a: &turbonop_dwarf::Abbrev| {
            a.attrs
                .iter()
                .any(|s| matches!(s.form, DW_FORM_REF_ADDR | DW_FORM_REF_SIG8))
        };
        if !self.abbrevs.iter().any(far) {
            return Vec::new();
        }
        let mut out = Vec::new();
        for i in (0u32..).take(self.nodes.len()) {
            for a in self.attrs(i) {
                if matches!(a.form, DW_FORM_REF_ADDR | DW_FORM_REF_SIG8)
                    && let Some(e) = self.reader.info.entry_referred_to(&self.unit, &a)
                    && let Some((unit, _)) = self.reader.info.unit_holding(e)
                    && unit != self.number
                {
                    out.push(e);
                }
            }
        }
        out.sort_unstable_by_key(|e| e.0);
        out.dedup();
        out
    }

    /// Tells `to` all that entry `i` says, and those in it (but those
    /// compared on their own), in order. `frame` is the code of the
    /// function it is, or is in.
    pub fn tell(&self, i: u32, frame: Frame<'_>, to: &mut dyn Listener) {
        if self.depth.get() >= MAX_DEPTH {
            self.reader.cut();
            self.lowest.set(0);
            return;
        }
        self.depth.set(self.depth.get() + 1);
        let attrs = self.attrs(i);
        let tag = self.tag(i);
        to.enter(standard_tag(tag), &|| self.label(standard_tag(tag), &attrs));
        for a in &attrs {
            let name = standard_attribute(tag, a.name);
            self.attribute(i, &Attr { name, ..*a }, frame, to);
        }
        if !is_unit(tag) {
            for c in self.children(i) {
                if !self.nodes[c as usize].own {
                    self.tell(c, frame, to);
                }
            }
        }
        to.leave();
        self.depth.set(self.depth.get() - 1);
    }

    /// What an entry in another is called: `member x`.
    fn label(&self, tag: u16, attrs: &[Attr<'r>]) -> String {
        let kind = match tag {
            DW_TAG_FORMAL_PARAMETER => "parameter".to_owned(),
            DW_TAG_INLINED_SUBROUTINE => "inlined".to_owned(),
            DW_TAG_SUBPROGRAM => "function".to_owned(),
            DW_TAG_INHERITANCE => "base".to_owned(),
            t => spelled(spelling::tag(t.into()), "DW_TAG_", t.into()),
        };
        let name = self
            .text(attrs, DW_AT_NAME)
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .or_else(|| {
                let a = [DW_AT_ABSTRACT_ORIGIN, DW_AT_CALL_ORIGIN, DW_AT_IMPORT]
                    .iter()
                    .chain((tag == DW_TAG_INHERITANCE).then_some(&DW_AT_TYPE))
                    .find_map(|n| attrs.iter().find(|a| a.name == *n))?;
                let e = self.reader.info.entry_referred_to(&self.unit, a)?;
                Some(super::name_of(self.reader.info, e))
            });
        match name {
            Some(n) => format!("{kind} {n}"),
            None => kind,
        }
    }

    fn attribute(&self, i: u32, a: &Attr<'r>, frame: Frame<'_>, to: &mut dyn Listener) {
        let info = self.reader.info;
        if is_layout(a.name) {
            return;
        }
        match a.name {
            DW_AT_DECL_FILE | DW_AT_CALL_FILE => {
                let file = self.unit.uint(&a.value).unwrap_or(0);
                // (A type unit's files are its compile unit's: a program of
                // many such units would have its files read for each.)
                let whole = !matches!(self.unit.unit_type, DW_UT_TYPE | DW_UT_SPLIT_TYPE);
                let path = self.lines().filter(|_| whole).map_or(0, |l| l.file(file));
                to.position(path);
                return;
            }
            DW_AT_DECL_LINE | DW_AT_DECL_COLUMN | DW_AT_CALL_LINE | DW_AT_CALL_COLUMN => {
                to.position(self.unit.uint(&a.value).unwrap_or(0));
                return;
            }
            DW_AT_COMP_DIR => {
                to.position(self.unit.string(&a.value).map_or(0, |s| hash(s.bytes)));
                return;
            }
            DW_AT_LOW_PC | DW_AT_HIGH_PC | DW_AT_RANGES if i == 0 => return,
            // (A unit's name is a path.)
            DW_AT_NAME if i == 0 => {
                let name = super::details::unit_name(self);
                to.says(a.name, hash(name.as_bytes()), &|| name.clone());
                return;
            }
            DW_AT_HIGH_PC => {
                let size: u64 = self.code(i).1.first().map_or(0, |r| r.1);
                to.says(a.name, size, &|| format!("{size:#x}"));
                return;
            }
            DW_AT_RANGES => {
                let code = self.code(i).1;
                // (One range is what an entry's first address and size
                // say, too.)
                if let [(at, size)] = code[..]
                    && let Some(start) = into(frame, at)
                {
                    to.says(DW_AT_LOW_PC, mix(&[8, start.0, start.1]), &|| {
                        show_into(start)
                    });
                    to.says(DW_AT_HIGH_PC, size, &|| format!("{size:#x}"));
                    return;
                }
                let mut said = Vec::with_capacity(code.len() * 3);
                for &(at, size) in &code {
                    let (piece, offset) = into(frame, at).unwrap_or((u64::MAX, 0));
                    said.extend([piece, offset, size]);
                }
                to.says(a.name, mix(&said), &|| {
                    let parts = code.iter().map(|&(at, size)| match into(frame, at) {
                        Some(at) => format!("{} ({size:#x} bytes)", show_into(at)),
                        None => format!("{size:#x} bytes elsewhere"),
                    });
                    listed(parts)
                });
                return;
            }
            _ => {}
        }
        if let Some(e) = self.refers(a) {
            let id = self.identity_of(e);
            to.says(a.name, id, &|| match e {
                Some(e) => super::name_of(info, e),
                None => "what isn't here".into(),
            });
            return;
        }
        if let Some(s) = self.unit.string(&a.value) {
            to.says(a.name, hash(s.bytes), &|| {
                String::from_utf8_lossy(s.bytes).into_owned()
            });
            return;
        }
        if let Some(list) = self.location(a) {
            self.says_location(a.name, &list, frame, to);
            return;
        }
        match a.value {
            Value::Addr(_) | Value::AddrIndex(_) => {
                let Some(at) = self.unit.uint(&a.value) else {
                    return;
                };
                if let Some((piece, offset)) = into(frame, at) {
                    to.says(a.name, mix(&[8, piece, offset]), &|| {
                        show_into((piece, offset))
                    });
                } else {
                    let (h, name) = self.reader.place(info.code_address(&self.unit, at));
                    to.says(a.name, mix(&[9, h]), &|| name.clone());
                }
            }
            Value::Block(b) => to.says(a.name, hash(b), &|| hex(b)),
            _ => match (self.unit.uint(&a.value), a.value) {
                (Some(v), _) => to.says(a.name, v, &|| number(a.name, v)),
                (None, Value::Data(b)) => to.says(a.name, hash(b), &|| hex(b)),
                _ => {}
            },
        }
    }

    /// The entry `a` refers to, if it is a reference.
    fn refers(&self, a: &Attr<'r>) -> Option<Option<TypeRef>> {
        matches!(
            a.form,
            DW_FORM_REF1
                | DW_FORM_REF2
                | DW_FORM_REF4
                | DW_FORM_REF8
                | DW_FORM_REF_UDATA
                | DW_FORM_REF_ADDR
                | DW_FORM_REF_SIG8
                | DW_FORM_GNU_REF_ALT
                | DW_FORM_REF_SUP4
                | DW_FORM_REF_SUP8
        )
        .then(|| self.reader.info.entry_referred_to(&self.unit, a))
    }

    /// The expressions `a` gives, each with the addresses it is for (none:
    /// all), if it gives any.
    #[expect(clippy::type_complexity)]
    fn location(&self, a: &Attr<'r>) -> Option<Vec<(Option<(u64, u64)>, &'r [u8])>> {
        match a.value {
            Value::Block(b) if a.form == DW_FORM_EXPRLOC || is_location(a.name) => {
                return Some(vec![(None, b)]);
            }
            _ if !is_location(a.name) => return None,
            _ => {}
        }
        let offset = match (a.form, a.value) {
            (_, Value::ListIndex(i)) => self.unit.loclist_offset(i),
            (DW_FORM_SEC_OFFSET, Value::Uint(v)) => Some(v),
            // (DWARF 2 and 3 have no form of their own for a list; a
            // member's offset is a number.)
            (DW_FORM_DATA4 | DW_FORM_DATA8, _)
                if self.unit.version < 4 && a.name != DW_AT_DATA_MEMBER_LOCATION =>
            {
                self.unit.uint(&a.value)
            }
            _ => return None,
        };
        if !self.reader.take(1) {
            return Some(Vec::new());
        }
        let list = offset
            .and_then(|o| self.unit.location_list(o))
            .unwrap_or_default();
        self.reader.take(list.len());
        Some(
            list.into_iter()
                .map(|(from, to, e)| (Some((from, to)), e))
                .collect(),
        )
    }

    fn says_location(
        &self,
        name: u16,
        list: &[(Option<(u64, u64)>, &'r [u8])],
        frame: Frame<'_>,
        to: &mut dyn Listener,
    ) {
        let mut said = Vec::new();
        for (at, e) in list {
            if let Some((from, end)) = *at {
                let (piece, offset) = into(frame, from).unwrap_or((u64::MAX, 0));
                said.extend([piece, offset, end.saturating_sub(from)]);
            }
            said.push(self.expression(e, None));
        }
        to.says(name, mix(&said), &|| {
            listed(list.iter().map(|(at, e)| {
                let mut out = String::new();
                self.expression(e, Some(&mut out));
                match *at {
                    None => out,
                    Some((from, end)) => match into(frame, from) {
                        Some(f) => format!(
                            "{} ({:#x} bytes): {out}",
                            show_into(f),
                            end.saturating_sub(from)
                        ),
                        None => out,
                    },
                }
            }))
        });
    }

    /// An expression's hash, what it refers to by what that is; written to
    /// `out`, if given.
    fn expression(&self, e: &[u8], mut out: Option<&mut String>) -> u64 {
        if self.depth.get() >= MAX_DEPTH {
            self.reader.cut();
            return 0;
        }
        let u = &self.unit;
        let width = if u.dwarf64 { 8 } else { 4 };
        let endian = u.sections().endian;
        let Ok(ops) = ops::decode(e, endian, u.address_size, width, u.version) else {
            if let Some(out) = out {
                out.push_str(&hex(e));
            }
            return hash(e);
        };
        let tls = |code: u8| matches!(code, DW_OP_FORM_TLS_ADDRESS | DW_OP_GNU_PUSH_TLS_ADDRESS);
        let mut said = Vec::new();
        for (n, op) in ops.iter().enumerate() {
            let code = u64::from(standard_operation(op.code));
            said.push(code);
            let mut text = spelled(spelling::operation(code), "DW_OP_", code);
            // (What a thread-local's address is made from: its offset in
            // the module's block, or a word the loader fills.)
            let thread = ops.get(n + 1).is_some_and(|o| tls(o.code));
            for operand in &op.operands {
                let (value, shown) = match *operand {
                    Operand::Unsigned(v) if thread => self.thread_local(v),
                    Operand::Address { value, .. } if thread => self.thread_local(value),
                    Operand::Unsigned(v) => (v, v.to_string()),
                    Operand::Signed(v) => (v.cast_unsigned(), v.to_string()),
                    Operand::Address { value, .. } => {
                        let at = self.reader.info.data_address(u, value);
                        self.reader.place(at)
                    }
                    Operand::AddressIndex(index) => match u.indexed_address(index) {
                        Some(v) if thread => self.thread_local(v),
                        Some(v) if code == u64::from(DW_OP_CONST8U) => (v, v.to_string()),
                        at => {
                            let at = at.and_then(|a| self.reader.info.data_address(u, a));
                            self.reader.place(at)
                        }
                    },
                    Operand::InfoOffset { value, .. } => {
                        let entry = self.reader.info.entry(u, value);
                        (self.identity_of(Some(entry)), String::new())
                    }
                    Operand::UnitDie { value: 0, .. } => (0, "generic".into()),
                    Operand::UnitDie { value, .. } => {
                        let entry = u
                            .offset
                            .checked_add(value)
                            .map(|o| self.reader.info.entry(u, o));
                        let shown = match entry {
                            Some(e) if out.is_some() => {
                                format!("({})", super::name_of(self.reader.info, e))
                            }
                            _ => String::new(),
                        };
                        (self.identity_of(entry), shown)
                    }
                    Operand::Branch(b) => (i64::from(b).cast_unsigned(), b.to_string()),
                    Operand::Bytes(b) => (hash(b), hex(b)),
                    Operand::Expression(e) => {
                        self.depth.set(self.depth.get() + 1);
                        let mut inner = out.is_some().then(String::new);
                        let h = self.expression(e, inner.as_mut());
                        self.depth.set(self.depth.get() - 1);
                        (h, format!("({})", inner.unwrap_or_default()))
                    }
                };
                said.push(value);
                if out.is_some() && !shown.is_empty() {
                    text.push(' ');
                    text.push_str(&shown);
                }
            }
            if let Some(out) = &mut out {
                if n > 0 {
                    out.push_str(", ");
                }
                out.push_str(&text);
            }
        }
        mix(&said)
    }

    /// The thread-local `offset` into the module's block.
    fn thread_local(&self, offset: u64) -> (u64, String) {
        let at = self
            .reader
            .side
            .tls
            .filter(|t| offset < t.1)
            .and_then(|t| t.0.checked_add(offset));
        match at {
            Some(at) => self.reader.place(Some(at)),
            None => (mix(&[10, offset]), format!("{offset:#x}")),
        }
    }
}

fn hex(b: &[u8]) -> String {
    let mut s = String::new();
    for x in b.iter().take(16) {
        s.push_str(&format!("{x:02x}"));
    }
    if b.len() > 16 {
        s.push_str(&format!("... ({} bytes)", b.len()));
    }
    s
}

/// `parts`, the first few, and how many more there are.
fn listed(parts: impl Iterator<Item = String>) -> String {
    const SHOWN: usize = 4;
    let all: Vec<String> = parts.collect();
    let mut s = all[..all.len().min(SHOWN)].join("; ");
    if all.len() > SHOWN {
        s.push_str(&format!("; and {} more", all.len() - SHOWN));
    }
    if s.is_empty() {
        s.push_str("none");
    }
    s
}

/// A constant's name as words (`DW_TAG_lexical_block`: `lexical block`).
fn spelled(name: Option<&'static str>, prefix: &str, value: u64) -> String {
    name.map_or_else(
        || format!("{prefix}{value:#x}"),
        |n| n.strip_prefix(prefix).unwrap_or(n).replace('_', " "),
    )
}

/// What attribute `name` is called.
pub(super) fn attribute_name(name: u16) -> String {
    match name {
        DW_AT_HIGH_PC | DW_AT_BYTE_SIZE => "size".into(),
        DW_AT_DATA_MEMBER_LOCATION => "offset".into(),
        DW_AT_CONST_VALUE => "value".into(),
        n => spelled(spelling::attribute(n.into()), "DW_AT_", n.into()),
    }
}

/// `v`, attribute `name`'s number.
fn number(name: u16, v: u64) -> String {
    let word = match name {
        DW_AT_LANGUAGE => spelling::language(v),
        DW_AT_ENCODING => spelling::encoding(v),
        DW_AT_ACCESSIBILITY => spelling::accessibility(v),
        DW_AT_VIRTUALITY => spelling::virtuality(v),
        DW_AT_INLINE => spelling::inline(v),
        DW_AT_CALLING_CONVENTION => spelling::calling_convention(v),
        _ => None,
    };
    word.map_or_else(|| v.cast_signed().to_string(), str::to_owned)
}
