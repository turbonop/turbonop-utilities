//! COFF's and ELF's relocations, applied.

use rustc_hash::FxHashMap;
use turbonop_coff::relocation::Types;
use turbonop_core::Endian;
use turbonop_elf::Machine as ElfMachine;
use turbonop_elf::relocation::{arm, mips, ppc};
use turbonop_object::{
    Binding, Machine, ObjectRelocation, ObjectView, RelocationTarget, SectionNumber,
};

use crate::field::Unit;
use crate::rules::{self, From, Of, Operation, Rule};
use crate::{Layout, Named, Placement, Reference, ReferenceKind, What};

/// How many relocations past an upper half its lower one is looked for.
const NEXT_LOWER_HALF: usize = 4096;

/// Which relocation types an object's are.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Numbers {
    Coff(Types),
    Elf(ElfMachine),
    /// None read here.
    Unknown,
}

impl Numbers {
    /// What `relocation`, in `contents`, asks for.
    fn rule(self, relocation: &ObjectRelocation, contents: &[u8]) -> Rule {
        let at = usize::try_from(relocation.offset).unwrap_or(usize::MAX);
        match self {
            Numbers::Coff(types) => {
                let word = contents
                    .get(at..)
                    .and_then(|b| b.first_chunk::<4>())
                    .map_or(0, |b| u32::from_le_bytes(*b));
                rules::coff::rule(types, relocation.kind as u16, word)
            }
            Numbers::Elf(machine) => {
                let before = at
                    .checked_sub(2)
                    .and_then(|i| contents.get(i..))
                    .and_then(|b| b.first_chunk::<2>())
                    .map_or([0; 2], |b| *b);
                rules::elf::rule(machine, relocation.kind, before)
            }
            Numbers::Unknown => Rule::UNREAD,
        }
    }

    fn is_mips(self) -> bool {
        matches!(
            self,
            Numbers::Elf(ElfMachine::MIPS | ElfMachine::MIPS_RS3_LE)
        )
    }
}

/// One section being relocated.
struct Section<'a> {
    address: u64,
    contents: Vec<u8>,
    numbers: Numbers,
    endian: Endian,
    /// The distance each upper part (RISC-V's `auipc`) holds, by its place.
    upper_parts: FxHashMap<u64, u64>,
    references: &'a mut Vec<Reference>,
}

pub(crate) fn place<'data, O: ObjectView<'data>>(
    object: &O,
    address: &dyn Fn(SectionNumber) -> Option<u64>,
    layout: &mut Layout<'data>,
    out: &mut Placement<'data>,
) {
    let numbers = match object.machine() {
        Machine::Coff(m) => {
            Types::of(turbonop_coff::Machine(m)).map_or(Numbers::Unknown, Numbers::Coff)
        }
        Machine::Elf(m) => Numbers::Elf(ElfMachine(m)),
        _ => Numbers::Unknown,
    };
    // (MIPS's entries: a local symbol's holds its page; another's, itself.)
    let local: rustc_hash::FxHashSet<usize> = if numbers.is_mips() {
        object
            .symbols()
            .filter(|s| s.binding == Binding::Local)
            .map(|s| s.index)
            .collect()
    } else {
        rustc_hash::FxHashSet::default()
    };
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
            numbers,
            endian: layout.endian,
            upper_parts: FxHashMap::default(),
            references: &mut out.references,
        };
        section.relocate(&relocations, layout, &local);
        out.sections.push((s.number, section.contents));
    }
}

/// The reference a relocation is, but for its target.
fn reference_kind(rule: &Rule) -> ReferenceKind {
    let number = match rule.fields {
        [f] if f.pieces.is_empty() => match f.unit {
            Unit::Bytes(n) => Some(n),
            _ => None,
        },
        _ => None,
    };
    match (rule.of, number) {
        (Of::Thread, _) => ReferenceKind::ThreadLocal,
        (Of::Unread | Of::Nothing, _) => ReferenceKind::Other,
        (_, Some(n)) if rule.from == From::Zero && rule.operation == Operation::Set => {
            ReferenceKind::Address(n)
        }
        (_, Some(n)) => ReferenceKind::Distance(n),
        (_, None) => ReferenceKind::Instruction,
    }
}

impl Section<'_> {
    fn relocate(
        &mut self,
        relocations: &[ObjectRelocation],
        layout: &mut Layout<'_>,
        local: &rustc_hash::FxHashSet<usize>,
    ) {
        // (What names an upper part's place is done once those are.)
        let mut lower: Vec<(&ObjectRelocation, Rule)> = Vec::new();
        for (i, r) in relocations.iter().enumerate() {
            let mut rule = self.numbers.rule(r, &self.contents);
            if self.numbers.is_mips() && r.kind > 0xFF && r.kind < 1 << 24 {
                self.composite(r, layout);
                continue;
            }
            if let RelocationTarget::Symbol(s) = r.target
                && local.contains(&s)
                && matches!(r.kind, mips::R_MIPS_GOT16 | mips::R_MICROMIPS_GOT16)
            {
                rule.of = Of::SlotOfPage;
            }
            if rule.of == Of::UpperPart {
                lower.push((r, rule));
                continue;
            }
            let addend = r.addend.unwrap_or_else(|| self.held(relocations, i, &rule));
            self.one(r, &rule, addend, layout);
        }
        for (r, rule) in lower {
            let RelocationTarget::Symbol(s) = r.target else {
                continue;
            };
            let Some(distance) = layout
                .symbols
                .get(&s)
                .and_then(|n| self.upper_parts.get(&n.address))
            else {
                continue;
            };
            let distance = *distance;
            self.put(r.offset, &rule, distance);
        }
    }

    /// The addend relocation `i` has in its own place, as its field holds it.
    fn held(&self, relocations: &[ObjectRelocation], i: usize, rule: &Rule) -> i64 {
        let r = &relocations[i];
        let bytes = |offset: u64| {
            usize::try_from(offset)
                .ok()
                .and_then(|at| self.contents.get(at..))
                .unwrap_or_default()
        };
        let mut total = 0i64;
        for f in rule.fields {
            let held = f.get(bytes(r.offset), self.endian).unwrap_or(0);
            total = if rule.fields.len() > 1 {
                // (Halves of one number.)
                i64::from((total & 0xFFFF | held) as i32)
            } else {
                held
            };
        }
        match self.numbers {
            Numbers::Coff(Types::Arm64) => coff_arm64_addend(r.kind, total),
            // (A half's addend is the whole's, in 16 bits.)
            Numbers::Elf(ElfMachine::ARM)
                if matches!(
                    r.kind,
                    arm::R_ARM_MOVT_ABS
                        | arm::R_ARM_MOVT_PREL
                        | arm::R_ARM_THM_MOVT_ABS
                        | arm::R_ARM_THM_MOVT_PREL
                ) =>
            {
                total >> 16
            }
            _ if self.numbers.is_mips() => {
                let Some(low) = low_of(r.kind) else {
                    return total;
                };
                // (A page's entry's 16 bits are the high ones, as an upper
                // half's are, and the low ones are in the next lower half of
                // the same symbol.)
                let high = if rule.fields.iter().any(|f| f.pieces[0].value == 0) {
                    total << 16
                } else {
                    total
                };
                let field = rules::elf::rule(ElfMachine::MIPS, low, [0; 2]).fields[0];
                let low = relocations[i + 1..]
                    .iter()
                    .take(NEXT_LOWER_HALF)
                    .find(|l| l.kind == low && l.target == r.target)
                    .and_then(|l| field.get(bytes(l.offset), self.endian))
                    .unwrap_or(0);
                i64::from(high.wrapping_add(i64::from(low as i16)) as i32)
            }
            _ => total,
        }
    }

    /// Relocation `r`, as `rule` says, with `addend`.
    fn one(&mut self, r: &ObjectRelocation, rule: &Rule, addend: i64, layout: &mut Layout<'_>) {
        if rule.of == Of::Nothing {
            return;
        }
        let place = self.address.wrapping_add(r.offset);
        let named = match r.target {
            RelocationTarget::Symbol(s) => layout.symbols.get(&s).copied(),
            // (No symbol: an address of its own, the addend.)
            RelocationTarget::None => Some(Named {
                address: 0,
                what: What::Linker,
            }),
            RelocationTarget::Section(_) | RelocationTarget::Address(_) => None,
        };
        let Some(named) = named else { return };
        // (Its addend is for the call's stub, by which it finds its table.)
        let stubs = self.numbers == Numbers::Elf(ElfMachine::PPC) && r.kind == ppc::R_PPC_PLTREL24;
        let addend = if stubs { 0 } else { addend };
        let sum = named.address.wrapping_add_signed(addend);
        // (A lower half that has its own part of the addend only.)
        let part = r.addend.is_none()
            && matches!(
                r.kind,
                mips::R_MIPS_LO16
                    | mips::R_MIPS_PCLO16
                    | mips::R_MICROMIPS_LO16
                    | mips::R_MICROMIPS_HI0_LO16
            )
            && self.numbers.is_mips();
        self.refer(place, rule, named, (!part).then_some(addend));
        let page_of = |v: u64| v.wrapping_add(0x8000) & !0xFFFF;
        let value = match rule.of {
            Of::Symbol => match (named.what, rule.fields.first()) {
                // (The lower half's is an instruction past the upper's.)
                (What::PointerDistance, Some(f)) => {
                    let lower = f.pieces.first().is_some_and(|p| p.value == 0);
                    sum.wrapping_sub(place).wrapping_add(4 * u64::from(lower))
                }
                _ => sum,
            },
            Of::Slot => layout.entry(named.address).wrapping_add_signed(addend),
            Of::SlotOfSum => layout.entry(sum),
            Of::SlotOfPage => layout.entry(page_of(sum)),
            Of::Table => layout.table.wrapping_add_signed(addend),
            Of::Pointer => layout.pointer.unwrap_or(layout.table),
            Of::UpperPart | Of::Thread | Of::Unread | Of::Nothing => return,
        };
        if rule.from == From::Page {
            // (Rounded before its page is taken.)
            let page = |v: u64| v & !0xFFF;
            let rounding = rule.fields.first().map_or(0, |f| f.rounding);
            let pages = page(value.wrapping_add(rounding)).wrapping_sub(page(place));
            self.put(r.offset, rule, pages.wrapping_sub(rounding));
            return;
        }
        let pointer = layout.pointer.unwrap_or(layout.table);
        let less = match rule.from {
            From::Zero | From::Page => 0,
            From::Place => place,
            From::PlaceOfEight => place & !7,
            From::Pointer => pointer,
            From::Table => layout.table,
            From::OwnPage => page_of(sum),
        };
        let value = value.wrapping_sub(less).wrapping_sub(u64::from(rule.past));
        if rule.from == From::Place {
            self.upper_parts.insert(place, value);
        }
        if self.numbers == Numbers::Elf(ElfMachine::ARM) && self.interworking(r, named, value) {
            return;
        }
        self.put(r.offset, rule, value);
    }

    /// A call from 32-bit ARM's A32 code to T32's, or back, as linkers make
    /// it: `BLX`. Whether it was one.
    fn interworking(&mut self, r: &ObjectRelocation, named: Named, value: u64) -> bool {
        const BLX: u32 = 0xFA00_0000;
        let Ok(at) = usize::try_from(r.offset) else {
            return false;
        };
        let Some(bytes) = self
            .contents
            .get_mut(at..)
            .and_then(|b| b.first_chunk_mut::<4>())
        else {
            return false;
        };
        match r.kind {
            arm::R_ARM_CALL if named.address & 1 == 1 => {
                // (Its low bit but one is the instruction's.)
                let half = (value >> 1 & 1) as u32;
                let word = BLX | half << 24 | (value >> 2) as u32 & 0xFF_FFFF;
                *bytes = match self.endian {
                    Endian::Little => word.to_le_bytes(),
                    Endian::Big => word.to_be_bytes(),
                };
                true
            }
            _ => false,
        }
    }

    /// Notes what relocation at `place` refers to.
    fn refer(&mut self, place: u64, rule: &Rule, named: Named, addend: Option<i64>) {
        if matches!(named.what, What::Linker | What::PointerDistance)
            || rule.operation == Operation::Subtract
            || matches!(rule.of, Of::Table | Of::Pointer | Of::UpperPart)
        {
            return;
        }
        let kind = reference_kind(rule);
        let symbol = (named.what == What::Symbol).then_some(named.address);
        // (An addend that isn't the distance's own is into the symbol.)
        let whole = match rule.of {
            Of::Symbol => !matches!(rule.from, From::Place | From::PlaceOfEight),
            Of::SlotOfSum | Of::SlotOfPage => true,
            _ => false,
        };
        let sum = addend.map(|a| named.address.wrapping_add_signed(a));
        let target = sum.filter(|_| whole).or(symbol);
        self.references.push(Reference {
            address: place,
            kind,
            symbol,
            target,
        });
    }

    /// Puts `value` in the fields of `rule` at `offset`: all of them, or, if
    /// it doesn't fit one, none.
    fn put(&mut self, offset: u64, rule: &Rule, value: u64) {
        let Some(bytes) = usize::try_from(offset)
            .ok()
            .and_then(|at| self.contents.get_mut(at..))
        else {
            return;
        };
        let mut window = [0u8; 16];
        let n = bytes.len().min(window.len());
        window[..n].copy_from_slice(&bytes[..n]);
        for f in rule.fields {
            let v = match rule.operation {
                Operation::Set => value,
                Operation::Add | Operation::Subtract => {
                    let held = f
                        .get(&window[..n], self.endian)
                        .unwrap_or(0)
                        .cast_unsigned();
                    if rule.operation == Operation::Add {
                        held.wrapping_add(value)
                    } else {
                        held.wrapping_sub(value)
                    }
                }
            };
            if !f.put(&mut window[..n], self.endian, v) {
                return;
            }
        }
        bytes[..n].copy_from_slice(&window[..n]);
    }

    /// MIPS64's relocation of up to three types, each of what the one before
    /// gave: the distance to the global pointer, by which a function finds
    /// it (`%hi(%neg(%gp_rel(f)))`), and an entry's page.
    fn composite(&mut self, r: &ObjectRelocation, layout: &mut Layout<'_>) {
        let [first, second, third, _] = r.kind.to_le_bytes().map(u32::from);
        let RelocationTarget::Symbol(s) = r.target else {
            return;
        };
        let Some(&named) = layout.symbols.get(&s) else {
            return;
        };
        let sum = named.address.wrapping_add_signed(r.addend.unwrap_or(0));
        let pointer = layout.pointer.unwrap_or(layout.table);
        if (first, second) == (mips::R_MIPS_GPREL16, mips::R_MIPS_SUB) {
            let rule = rules::elf::rule(ElfMachine::MIPS, third, [0; 2]);
            self.put(r.offset, &rule, pointer.wrapping_sub(sum));
            return;
        }
        // (The first alone, whatever is done with it: 32 bits, sign-extended
        // to 64.)
        let mut rule = rules::elf::rule(ElfMachine::MIPS, first, [0; 2]);
        if second == mips::R_MIPS_64
            && matches!(
                first,
                mips::R_MIPS_32 | mips::R_MIPS_REL32 | mips::R_MIPS_GPREL32
            )
        {
            rule.fields = rules::BYTES_8;
        }
        let first = ObjectRelocation { kind: first, ..*r };
        self.one(&first, &rule, r.addend.unwrap_or(0), layout);
    }
}

/// The addend an ARM64 instruction holds in a COFF object, by what its field
/// does (`held`): a page's is in bytes, not pages.
fn coff_arm64_addend(kind: u32, held: i64) -> i64 {
    use turbonop_coff::relocation::arm64;
    if kind == u32::from(arm64::PAGEBASE_REL21) {
        held >> 12
    } else if kind == u32::from(arm64::PAGEOFFSET_12A) || kind == u32::from(arm64::PAGEOFFSET_12L) {
        // (Unsigned.)
        held & 0xFFF
    } else {
        held
    }
}

/// The type of the lower half that holds the rest of the addend of `kind`,
/// one of MIPS's upper halves'.
fn low_of(kind: u32) -> Option<u32> {
    Some(match kind {
        mips::R_MIPS_HI16 | mips::R_MIPS_GOT16 => mips::R_MIPS_LO16,
        mips::R_MIPS_PCHI16 => mips::R_MIPS_PCLO16,
        mips::R_MICROMIPS_HI16 | mips::R_MICROMIPS_GOT16 => mips::R_MICROMIPS_LO16,
        _ => return None,
    })
}
