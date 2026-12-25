//! Mach-O's relocations, applied.
//!
//! An object's sections are laid out in it, and what refers from one to
//! another by address is already as it is laid out: only what names a symbol
//! needs its address added to what is there.

use turbonop_macho::CpuType;
use turbonop_macho::relocation::{arm, arm64 as kinds, generic, x86_64 as x64};
use turbonop_object::{ObjectRelocation, ObjectView, RelocationTarget, SectionNumber};

use crate::field::Field;
use crate::rules::{self, BYTES_1, BYTES_2, BYTES_4, BYTES_8, arm as arm_fields, arm64 as fields};
use crate::{Layout, Named, Placement, Reference, ReferenceKind, What};

pub(crate) fn place<'data, O: ObjectView<'data>>(
    object: &O,
    address: &dyn Fn(SectionNumber) -> Option<u64>,
    layout: &mut Layout<'data>,
    cpu: CpuType,
    out: &mut Placement<'data>,
) {
    for s in object.sections() {
        let Some(at) = address(s.number) else {
            continue;
        };
        let relocations = object.relocations(s.number);
        if relocations.is_empty() {
            continue;
        }
        let mut section = Section {
            address: at,
            contents: s.contents.unwrap_or_default().to_vec(),
            layout,
            references: &mut out.references,
        };
        match cpu {
            CpuType::X86_64 => section.x86_64(&relocations),
            CpuType::ARM64 | CpuType::ARM64_32 => section.arm64(&relocations),
            _ => section.others(&relocations, cpu == CpuType::ARM),
        }
        out.sections.push((s.number, section.contents));
    }
}

/// What a relocation is of.
#[derive(Clone, Copy)]
enum Subject {
    /// A symbol.
    Named(Named),
    /// Something in a section, whose address its place already holds (or the
    /// distance to it).
    Here,
}

struct Section<'a, 'data> {
    address: u64,
    contents: Vec<u8>,
    layout: &'a mut Layout<'data>,
    references: &'a mut Vec<Reference>,
}

impl Section<'_, '_> {
    fn subject(&self, r: &ObjectRelocation) -> Option<Subject> {
        match r.target {
            RelocationTarget::Symbol(s) => self.layout.symbols.get(&s).copied().map(Subject::Named),
            RelocationTarget::Section(_) | RelocationTarget::Address(_) => Some(Subject::Here),
            RelocationTarget::None => None,
        }
    }

    fn held(&self, offset: u64, field: &Field) -> i64 {
        usize::try_from(offset)
            .ok()
            .and_then(|at| self.contents.get(at..))
            .and_then(|b| field.get(b, self.layout.endian))
            .unwrap_or(0)
    }

    fn put(&mut self, offset: u64, field: &Field, value: u64) {
        if let Some(b) = usize::try_from(offset)
            .ok()
            .and_then(|at| self.contents.get_mut(at..))
        {
            field.put(b, self.layout.endian, value);
        }
    }

    fn refer(
        &mut self,
        offset: u64,
        kind: ReferenceKind,
        symbol: Option<Named>,
        target: Option<u64>,
    ) {
        let linkers = |n: &Named| n.what == What::Linker;
        if symbol.as_ref().is_some_and(linkers) {
            return;
        }
        self.references.push(Reference {
            address: self.address.wrapping_add(offset),
            kind,
            symbol: symbol.map(|n| n.address),
            target: target.or(symbol.map(|n| n.address)),
        });
    }

    /// The number `r` patches, by its size: its field, and its bytes.
    fn number(r: &ObjectRelocation) -> (&'static Field, u8) {
        match r.size {
            Some(1) => (&BYTES_1[0], 1),
            Some(2) => (&BYTES_2[0], 2),
            Some(8) => (&BYTES_8[0], 8),
            _ => (&BYTES_4[0], 4),
        }
    }

    /// An address, or the distance between two (`less`: the other's
    /// relocation, just before).
    fn unsigned(&mut self, r: &ObjectRelocation, less: Option<&ObjectRelocation>) {
        let Some(subject) = self.subject(r) else {
            return;
        };
        let (field, bytes) = Self::number(r);
        let held = self.held(r.offset, field);
        let mut value = held.cast_unsigned();
        value = value.wrapping_add(match subject {
            Subject::Named(n) => n.address,
            Subject::Here => self.layout.moved,
        });
        let kind = if let Some(less) = less {
            value = value.wrapping_sub(match self.subject(less) {
                Some(Subject::Named(n)) => n.address,
                Some(Subject::Here) => self.layout.moved,
                None => 0,
            });
            ReferenceKind::Distance(bytes)
        } else {
            ReferenceKind::Address(bytes)
        };
        self.put(r.offset, field, value);
        let target = less.is_none().then_some(value);
        match subject {
            Subject::Named(n) => self.refer(r.offset, kind, Some(n), target),
            Subject::Here => self.refer(r.offset, kind, None, target),
        }
    }

    fn x86_64(&mut self, relocations: &[ObjectRelocation]) {
        let mut less = None;
        for r in relocations {
            let place = self.address.wrapping_add(r.offset);
            let kind = r.kind as u8;
            match kind {
                x64::X86_64_RELOC_SUBTRACTOR => {
                    less = Some(r);
                    continue;
                }
                x64::X86_64_RELOC_UNSIGNED => self.unsigned(r, less),
                x64::X86_64_RELOC_TLV => {
                    if let Some(Subject::Named(n)) = self.subject(r) {
                        let held = self.held(r.offset, &BYTES_4[0]);
                        let value = n.address.wrapping_add_signed(held);
                        let value = value.wrapping_sub(place.wrapping_add(4));
                        self.put(r.offset, &BYTES_4[0], value);
                        self.refer(r.offset, ReferenceKind::ThreadLocal, Some(n), None);
                    }
                }
                x64::X86_64_RELOC_SIGNED
                | x64::X86_64_RELOC_SIGNED_1
                | x64::X86_64_RELOC_SIGNED_2
                | x64::X86_64_RELOC_SIGNED_4
                | x64::X86_64_RELOC_BRANCH
                | x64::X86_64_RELOC_GOT_LOAD
                | x64::X86_64_RELOC_GOT => {
                    // (The bytes after the field.)
                    let after = match kind {
                        x64::X86_64_RELOC_SIGNED_1 => 1,
                        x64::X86_64_RELOC_SIGNED_2 => 2,
                        x64::X86_64_RELOC_SIGNED_4 => 4,
                        _ => 0,
                    };
                    let field = &BYTES_4[0];
                    let held = self.held(r.offset, field);
                    let next = place.wrapping_add(4);
                    match self.subject(r) {
                        Some(Subject::Named(n)) => {
                            let through =
                                matches!(kind, x64::X86_64_RELOC_GOT_LOAD | x64::X86_64_RELOC_GOT);
                            let to = if through {
                                self.layout.entry(n.address)
                            } else {
                                n.address
                            };
                            let value = to.wrapping_add_signed(held).wrapping_sub(next);
                            self.put(r.offset, field, value);
                            self.refer(r.offset, ReferenceKind::Distance(4), Some(n), None);
                        }
                        Some(Subject::Here) => {
                            let to = next.wrapping_add_signed(held).wrapping_add(after);
                            self.refer(r.offset, ReferenceKind::Distance(4), None, Some(to));
                        }
                        None => {}
                    }
                }
                _ => {}
            }
            less = None;
        }
    }

    fn arm64(&mut self, relocations: &[ObjectRelocation]) {
        let mut less = None;
        let mut addend = 0i64;
        for r in relocations {
            let place = self.address.wrapping_add(r.offset);
            let kind = r.kind as u8;
            let page = |v: u64| v & !0xFFF;
            match kind {
                kinds::ARM64_RELOC_SUBTRACTOR => {
                    less = Some(r);
                    continue;
                }
                kinds::ARM64_RELOC_ADDEND => {
                    addend = r.addend.unwrap_or(0);
                    continue;
                }
                kinds::ARM64_RELOC_UNSIGNED => self.unsigned(r, less),
                kinds::ARM64_RELOC_AUTHENTICATED_POINTER => {
                    // (Its low 32 bits, its addend; the rest, how it's
                    // signed.)
                    if let Some(Subject::Named(n)) = self.subject(r) {
                        let held = i64::from(self.held(r.offset, &BYTES_8[0]) as i32);
                        let to = n.address.wrapping_add_signed(held);
                        self.put(r.offset, &BYTES_8[0], to);
                        self.refer(r.offset, ReferenceKind::Address(8), Some(n), Some(to));
                    }
                }
                _ => {
                    let Some(Subject::Named(n)) = self.subject(r) else {
                        addend = 0;
                        less = None;
                        continue;
                    };
                    let to = n.address.wrapping_add_signed(addend);
                    let instruction = self.held(r.offset, &BYTES_4[0]) as u32;
                    let low = fields::low_12_of(instruction);
                    let (reference, target) = match kind {
                        kinds::ARM64_RELOC_BRANCH26 => {
                            let value = to.wrapping_sub(place);
                            self.put(r.offset, &fields::BRANCH_26[0], value);
                            (ReferenceKind::Instruction, Some(to))
                        }
                        kinds::ARM64_RELOC_PAGE21 => {
                            let value = page(to).wrapping_sub(page(place));
                            self.put(r.offset, &fields::ADRP[0], value);
                            (ReferenceKind::Instruction, Some(to))
                        }
                        kinds::ARM64_RELOC_PAGEOFF12 => {
                            self.put(r.offset, &low[0], to);
                            (ReferenceKind::Instruction, Some(to))
                        }
                        kinds::ARM64_RELOC_GOT_LOAD_PAGE21 => {
                            let slot = self.layout.entry(n.address);
                            let value = page(slot).wrapping_sub(page(place));
                            self.put(r.offset, &fields::ADRP[0], value);
                            (ReferenceKind::Instruction, None)
                        }
                        kinds::ARM64_RELOC_GOT_LOAD_PAGEOFF12 => {
                            let slot = self.layout.entry(n.address);
                            self.put(r.offset, &low[0], slot);
                            (ReferenceKind::Instruction, None)
                        }
                        kinds::ARM64_RELOC_POINTER_TO_GOT => {
                            let slot = self.layout.entry(n.address);
                            self.put(r.offset, &BYTES_4[0], slot.wrapping_sub(place));
                            (ReferenceKind::Distance(4), None)
                        }
                        // (Of the variable's descriptor, which its symbol is
                        // of.)
                        kinds::ARM64_RELOC_TLVP_LOAD_PAGE21 => {
                            let value = page(to).wrapping_sub(page(place));
                            self.put(r.offset, &fields::ADRP[0], value);
                            (ReferenceKind::ThreadLocal, None)
                        }
                        kinds::ARM64_RELOC_TLVP_LOAD_PAGEOFF12 => {
                            self.put(r.offset, &low[0], to);
                            (ReferenceKind::ThreadLocal, None)
                        }
                        _ => (ReferenceKind::Other, None),
                    };
                    self.refer(r.offset, reference, Some(n), target);
                }
            }
            less = None;
            addend = 0;
        }
    }

    /// 32-bit x86's and ARM's, and other machines': where a symbol is named,
    /// what is there is as if it were at 0.
    fn others(&mut self, relocations: &[ObjectRelocation], is_arm: bool) {
        for r in relocations {
            let kind = r.kind as u8;
            // (A pair's second entry says more of the first.)
            if kind == generic::GENERIC_RELOC_PAIR {
                continue;
            }
            let field = match kind {
                generic::GENERIC_RELOC_VANILLA => Some(&BYTES_4[0]),
                arm::ARM_RELOC_BR24 if is_arm => Some(&arm_fields::BRANCH_24[0]),
                arm::ARM_THUMB_RELOC_BR22 if is_arm => Some(&arm_fields::THUMB_BRANCH_24[0]),
                _ => None,
            };
            match self.subject(r) {
                Some(Subject::Named(n)) => {
                    let mut kind = ReferenceKind::Other;
                    if let Some(field) = field {
                        let value = self.held(r.offset, field).cast_unsigned();
                        self.put(r.offset, field, value.wrapping_add(n.address));
                        kind = if core::ptr::eq(field, &raw const rules::BYTES_4[0]) {
                            ReferenceKind::Address(4)
                        } else {
                            ReferenceKind::Instruction
                        };
                    }
                    self.refer(r.offset, kind, Some(n), None);
                }
                Some(Subject::Here) => {
                    // (An address, if the whole of it is here: what a branch
                    // or a distance holds is read as it is.)
                    let held = self.held(r.offset, &BYTES_4[0]).cast_unsigned();
                    let moved = held.wrapping_add(self.layout.moved);
                    let target = match r.target {
                        RelocationTarget::Address(a) => Some(a.wrapping_add(self.layout.moved)),
                        _ if kind == generic::GENERIC_RELOC_VANILLA => Some(moved & 0xFFFF_FFFF),
                        _ => None,
                    };
                    if target.is_some() {
                        self.refer(r.offset, ReferenceKind::Other, None, target);
                    }
                }
                None => {}
            }
        }
    }
}
