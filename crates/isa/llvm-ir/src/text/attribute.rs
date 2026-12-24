//! Attributes: in place, and in groups (`attributes #0 = { ... }`).

use alloc::vec::Vec;

use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::{Attribute, AttributeGroup};

use super::number::{integer, wide_integer};
use super::{ModuleText, Writer};

/// Where an attribute group applies: a function.
const FUNCTION: u64 = 0xFFFF_FFFF;

impl ModuleText<'_, '_> {
    /// Numbers the attribute groups LLVM writes as `#N`: the variables', the
    /// functions', then each function's calls'.
    pub(super) fn number_attributes(&mut self) {
        let m = self.module;
        let globals = m.globals.iter().map(|g| (g.attributes, true));
        let functions = m.functions.iter().map(|f| (f.attributes, false));
        let calls = m
            .functions
            .iter()
            .filter_map(|f| m.bodies.get(f.body?))
            .flat_map(|b| b.calls.iter().map(|c| (c.attributes, false)));
        let mut seen = std::collections::HashSet::new();
        for (list, global) in globals.chain(functions).chain(calls) {
            if list == 0 || !seen.insert((list, global)) {
                continue;
            }
            for group in m.attribute_list(list) {
                if (group.index != FUNCTION && !global) || group.attributes.is_empty() {
                    continue;
                }
                let slot = self
                    .attribute_sets
                    .iter()
                    .position(|s| *s == group.attributes)
                    .unwrap_or_else(|| {
                        self.attribute_sets.push(group.attributes.clone());
                        self.attribute_sets.len() - 1
                    });
                self.attribute_slots
                    .insert(group.id, u32::try_from(slot).unwrap_or(u32::MAX));
            }
        }
    }
}

/// An attribute list's groups by what they apply to.
#[derive(Default)]
pub(super) struct Attributes<'a> {
    pub(super) function: Option<&'a AttributeGroup>,
    pub(super) returned: Option<&'a AttributeGroup>,
    pub(super) parameters: Vec<&'a AttributeGroup>,
}

impl<'a> Attributes<'a> {
    fn new(groups: Vec<&'a AttributeGroup>) -> Self {
        let mut a = Self::default();
        for g in groups.into_iter().filter(|g| !g.attributes.is_empty()) {
            match g.index {
                FUNCTION => a.function = Some(g),
                0 => a.returned = Some(g),
                _ => a.parameters.push(g),
            }
        }
        a
    }

    /// Parameter `i`'s.
    pub(super) fn parameter(&self, i: usize) -> Option<&'a AttributeGroup> {
        let index = i as u64 + 1;
        self.parameters.iter().find(|g| g.index == index).copied()
    }
}

impl<'t> Writer<'t, '_, '_> {
    /// Attribute list `list`'s.
    pub(super) fn attributes(&self, list: u64) -> Attributes<'t> {
        Attributes::new(self.module().attribute_list(list))
    }

    /// ` #N`: a function's or a call's attributes (or, by name, the
    /// attributes).
    pub(super) fn attribute_group(&mut self, group: &AttributeGroup) {
        if self.text.by_name() {
            self.out.push(" [");
            self.attribute_set(&group.attributes, true);
            self.out.push("]");
        } else if let Some(n) = self.text.attribute_slots.get(&group.id) {
            self.out.format(format_args!(" #{n}"));
        }
    }

    /// Attributes, spaces between them, as in a group or in place.
    pub(super) fn attribute_set(&mut self, attributes: &[Attribute], in_group: bool) {
        self.list(attributes, " ", |w, a| w.attribute(a, in_group));
    }

    fn attribute(&mut self, a: &Attribute, in_group: bool) {
        match a {
            Attribute::String(key, value) => {
                self.out.push("\"");
                self.out.push(&alloc::string::String::from_utf8_lossy(key));
                self.out.push("\"");
                if let Some(value) = value
                    && !value.is_empty()
                {
                    self.out.push("=");
                    self.out.quoted(value);
                }
            }
            // (LLVM's reader reads the old one as the new.)
            Attribute::Enum(ATTR_KIND_NO_CAPTURE) => self.out.push("captures(none)"),
            Attribute::Enum(_) => self.out.push(&a.name()),
            Attribute::Type(_, ty) => {
                self.out.push(&a.name());
                if let Some(ty) = ty {
                    self.out.push("(");
                    self.ty(*ty);
                    self.out.push(")");
                }
            }
            Attribute::Int(kind, v) => self.integer_attribute(a, *kind, *v, in_group),
            Attribute::Range(_, width, words) => {
                self.out.format(format_args!("{}(i{width} ", a.name()));
                let mut words = words.as_slice();
                self.range(*width, &mut words);
                self.out.push(")");
            }
            Attribute::RangeList(_, width, words) => {
                self.out.push(&a.name());
                self.out.push("(");
                let mut words = words.as_slice();
                let mut first = true;
                while !words.is_empty() && !self.out.full() {
                    self.out.push(if first { "(" } else { ", (" });
                    first = false;
                    self.range(*width, &mut words);
                    self.out.push(")");
                }
                self.out.push(")");
            }
        }
    }

    /// `lower, upper`: a constant range of `width` bits, from the front of
    /// `words`.
    pub(super) fn range(&mut self, width: u64, words: &mut &[u64]) {
        let mut take = |n: usize| {
            let (head, tail) = words.split_at(n.min(words.len()));
            *words = tail;
            head.iter()
                .map(|&w| sign_rotated(w).cast_unsigned())
                .collect::<Vec<u64>>()
        };
        if width <= 64 {
            for (i, v) in take(2).into_iter().enumerate() {
                let separator = if i > 0 { ", " } else { "" };
                self.out
                    .format(format_args!("{separator}{}", v.cast_signed()));
            }
            return;
        }
        // Each bound's count of words, then the words.
        let counts = take_raw(words);
        let mut bounds = Vec::new();
        for count in [counts & 0xFFFF_FFFF, counts >> 32] {
            let n = usize::try_from(count)
                .unwrap_or(usize::MAX)
                .min(words.len());
            let (head, tail) = words.split_at(n);
            *words = tail;
            let v: Vec<u64> = head
                .iter()
                .map(|&w| sign_rotated(w).cast_unsigned())
                .collect();
            bounds.push(wide_integer(&v, width));
        }
        self.list(bounds, ", ", |w, b| w.out.push(&b));
    }

    fn integer_attribute(&mut self, a: &Attribute, kind: u32, v: u64, in_group: bool) {
        let name = a.name();
        let half = |shift: u32| (v >> shift) & 0xFFFF_FFFF;
        match kind {
            ATTR_KIND_ALIGNMENT if in_group => self.out.format(format_args!("align={v}")),
            ATTR_KIND_ALIGNMENT => self.out.format(format_args!("align {v}")),
            ATTR_KIND_DEAD_ON_RETURN if v == u64::MAX => self.out.push(&name),
            ATTR_KIND_STACK_ALIGNMENT
            | ATTR_KIND_DEREFERENCEABLE
            | ATTR_KIND_DEREFERENCEABLE_OR_NULL
            | ATTR_KIND_DEAD_ON_RETURN
                if in_group =>
            {
                self.out.format(format_args!("{name}={v}"));
            }
            ATTR_KIND_ALLOC_SIZE if half(0) == 0xFFFF_FFFF => {
                self.out.format(format_args!("{name}({})", half(32)));
            }
            ATTR_KIND_ALLOC_SIZE | ATTR_KIND_VSCALE_RANGE => {
                self.out
                    .format(format_args!("{name}({},{})", half(32), half(0)));
            }
            ATTR_KIND_UW_TABLE => {
                self.out.push(&name);
                if v == 1 {
                    self.out.push("(sync)");
                }
            }
            ATTR_KIND_ALLOC_KIND => {
                let kinds = [
                    "alloc",
                    "realloc",
                    "free",
                    "uninitialized",
                    "zeroed",
                    "aligned",
                ];
                self.out.push(&name);
                self.out.push("(\"");
                let set = (0..).zip(kinds).filter(|(bit, _)| v >> bit & 1 != 0);
                self.list(set, ",", |w, (_, k)| w.out.push(k));
                self.out.push("\")");
            }
            ATTR_KIND_MEMORY => self.memory(v),
            ATTR_KIND_CAPTURES => self.captures(v),
            ATTR_KIND_DENORMAL_FPENV => self.denormal(&name, v),
            ATTR_KIND_NOFPCLASS => self.float_classes(&name, v),
            _ => self.out.format(format_args!("{name}({v})")),
        }
    }

    /// `memory(argmem: read)`: two bits of what's done to each location.
    fn memory(&mut self, v: u64) {
        const OTHER: usize = 3;
        let access = |bits: u64| ["none", "read", "write", "readwrite"][(bits & 3) as usize];
        let at = |i: u32| (v >> (2 * i)) & 3;
        let names = [
            "argmem",
            "inaccessiblemem",
            "errnomem",
            "",
            "target_mem0",
            "target_mem1",
        ];
        // Before locations had versions (the top byte), the rest of memory
        // was the third.
        let locations = match v >> 56 {
            0 => [at(0), at(1), at(2), at(2), at(2), at(2)],
            1 => [at(0), at(1), at(2), at(3), at(3), at(3)],
            _ => [at(0), at(1), at(2), at(3), at(4), at(5)],
        };
        let other = locations[OTHER];
        self.out.push("memory(");
        let mut first = true;
        if other != 0 || locations.iter().all(|&l| l == other) {
            self.out.push(access(other));
            first = false;
        }
        let targets_alike = locations[4] == locations[5];
        for (i, (&l, name)) in locations.iter().zip(names).enumerate() {
            if l == other || (targets_alike && i == 5) {
                continue;
            }
            if !first {
                self.out.push(", ");
            }
            first = false;
            let name = if targets_alike && i == 4 {
                "target_mem"
            } else {
                name
            };
            self.out.format(format_args!("{name}: {}", access(l)));
        }
        self.out.push(")");
    }

    /// `captures(address, ret: provenance)`.
    fn captures(&mut self, v: u64) {
        let (other, returned) = (v >> 4 & 15, v & 15);
        self.out.push("captures(");
        if other != 0 || other == returned {
            self.captured(other);
        }
        if other != returned {
            self.out.push(if other != 0 { ", ret: " } else { "ret: " });
            self.captured(returned);
        }
        self.out.push(")");
    }

    fn captured(&mut self, v: u64) {
        let address = match v & 3 {
            0 => None,
            1 => Some("address_is_null"),
            _ => Some("address"),
        };
        let provenance = match v >> 2 & 3 {
            0 => None,
            1 => Some("read_provenance"),
            _ => Some("provenance"),
        };
        if v == 0 {
            self.out.push("none");
        }
        self.list(address.into_iter().chain(provenance), ", ", |w, s| {
            w.out.push(s);
        });
    }

    /// `denormal_fpenv(preservesign, float: ieee)`.
    fn denormal(&mut self, name: &str, v: u64) {
        let mode =
            |bits: u64| ["ieee", "preservesign", "positivezero", "dynamic"][(bits & 3) as usize];
        let (all, single) = (v & 15, v >> 4 & 15);
        let write = |w: &mut Self, bits: u64| {
            w.out.push(mode(bits));
            if bits & 3 != bits >> 2 {
                w.out.push("|");
                w.out.push(mode(bits >> 2));
            }
        };
        self.out.push(name);
        self.out.push("(");
        if all == single {
            write(self, all);
        } else {
            if all != 0 {
                write(self, all);
                self.out.push(", ");
            }
            self.out.push("float: ");
            write(self, single);
        }
        self.out.push(")");
    }

    /// `nofpclass(nan inf)`.
    fn float_classes(&mut self, name: &str, v: u64) {
        const CLASSES: [(u64, &str); 16] = [
            (0x3FF, "all"),
            (0x003, "nan"),
            (0x001, "snan"),
            (0x002, "qnan"),
            (0x204, "inf"),
            (0x004, "ninf"),
            (0x200, "pinf"),
            (0x060, "zero"),
            (0x020, "nzero"),
            (0x040, "pzero"),
            (0x090, "sub"),
            (0x010, "nsub"),
            (0x080, "psub"),
            (0x108, "norm"),
            (0x008, "nnorm"),
            (0x100, "pnorm"),
        ];
        self.out.push(name);
        self.out.push("(");
        if v == 0 {
            self.out.push("none");
        }
        let mut left = v;
        let set = CLASSES.iter().filter(|(bits, _)| {
            let all = left & bits == *bits;
            if all {
                left &= !bits;
            }
            all
        });
        self.list(set, " ", |w, (_, n)| w.out.push(n));
        self.out.push(")");
    }
}

fn take_raw(words: &mut &[u64]) -> u64 {
    let Some((&first, rest)) = words.split_first() else {
        return 0;
    };
    *words = rest;
    first
}

/// A sign-rotated value.
pub(super) fn sign_rotated(v: u64) -> i64 {
    match v {
        1 => i64::MIN,
        _ if v & 1 == 0 => (v >> 1).cast_signed(),
        _ => -(v >> 1).cast_signed(),
    }
}

/// A value of a debug information record that has its sign in its low bit,
/// a negative one's bits inverted: -1 is 1. (A [`sign_rotated`] one is
/// negated: -1 is 3.)
pub(super) fn zigzag(v: u64) -> i64 {
    let half = (v >> 1).cast_signed();
    if v & 1 == 0 { half } else { !half }
}

/// `v` as a signed integer of `width` bits, in decimal, `true` or `false`
/// for one bit.
pub(super) fn plain_integer(v: u64, width: u32) -> alloc::string::String {
    if width == 1 {
        return alloc::string::String::from(if v & 1 != 0 { "true" } else { "false" });
    }
    alloc::format!("{}", integer(v, width))
}

#[cfg(test)]
mod tests {
    use super::{sign_rotated, zigzag};

    #[test]
    fn signs() {
        // (As bitcode from before LLVM 11 has an enumerator's value.)
        assert_eq!([0, 1, 2, 3].map(zigzag), [0, -1, 1, -2]);
        assert_eq!(zigzag(u64::MAX), i64::MIN);
        assert_eq!(zigzag(u64::MAX - 1), i64::MAX);
        assert_eq!([0, 1, 2, 3].map(sign_rotated), [0, i64::MIN, 1, -1]);
    }
}
