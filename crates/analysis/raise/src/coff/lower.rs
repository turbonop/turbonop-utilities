//! A module lowered to a COFF object.

use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{ComdatSelection, StorageClass};
use turbonop_coff_object::{
    Aux, Name, Relocation, SectionData, SectionId as CoffSectionId, SectionNumber,
    SymbolId as CoffSymbolId, WeakExternal,
};
use turbonop_isa::Label;
use turbonop_isa_code::AnyCode;
use turbonop_isa_code::any::{AnyEncode, VisitCode};

use super::SectionFormat;
use super::raise::{binding_of, definitions};
use crate::code::{self, KindChoice, LoweredSection};
use crate::error::LowerError;
use crate::module::{Binding, Contents, Definition, FormatData, Module, Selection, SymbolFormat};
use crate::relocation::{self, RelocationMap};

/// `module` as a COFF object's bytes: each section's code assembled and
/// its data's references made relocations, the object rebuilt from what
/// raising kept, and written. A module raised and not changed lowers to
/// the bytes it was raised from.
///
/// # Errors
///
/// [`LowerError`]: code doesn't assemble; a reference names what no
/// relocation can, or fills a field no type does, or its addend doesn't
/// fit; a symbol's label isn't bound; or the object doesn't write.
pub fn lower(module: &Module<'_>) -> Result<Vec<u8>, LowerError> {
    let FormatData::Coff(format) = &module.format else {
        return Err(LowerError::Format);
    };
    let machine = format.object.machine;
    let map = relocation::coff(machine);
    let no_choices: &[KindChoice] = &[];

    // Each section, lowered; each label's offset.
    let mut offsets: Vec<Option<u64>> = vec![None; module.labels as usize];
    let mut lowered: Vec<Option<LoweredSection>> = Vec::with_capacity(module.sections.len());
    for (i, section) in module.sections.iter().enumerate() {
        let id = turbonop_isa::SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        let choices = match &section.format {
            crate::module::SectionFormat::Coff(f) => &f.kinds[..],
            crate::module::SectionFormat::New => no_choices,
            crate::module::SectionFormat::Pe(_) => return Err(LowerError::Format),
        };
        let out = match &section.contents {
            Contents::Code(code) => {
                let isa = module
                    .isa
                    .as_ref()
                    .ok_or(LowerError::NoInstructionSet { section: id })?;
                let map = map.ok_or(LowerError::NoMap)?;
                Some(turbonop_isa_code::any::visit(
                    isa,
                    LowerCode {
                        code,
                        section: id,
                        map,
                        choices,
                    },
                )?)
            }
            Contents::Data(data) => Some(code::lower_data(data, id, map, choices)?),
            Contents::Uninitialized(u) => {
                for &(l, o) in &u.labels {
                    if let Some(slot) = offsets.get_mut(l.0 as usize) {
                        *slot = Some(o);
                    }
                }
                None
            }
        };
        if let Some(out) = &out {
            for &(l, o) in &out.labels {
                if let Some(slot) = offsets.get_mut(l.0 as usize) {
                    *slot = Some(o);
                }
            }
        }
        lowered.push(out);
    }

    let mut object = format.object.clone();
    // Sections.
    let mut changed: Vec<bool> = Vec::with_capacity(module.sections.len());
    let mut originals: Vec<Option<(&[u8], u32)>> = Vec::with_capacity(module.sections.len());
    for (i, (section, out)) in module.sections.iter().zip(lowered).enumerate() {
        let id = turbonop_isa::SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        let mut flags =
            u32::try_from(section.flags).map_err(|_| LowerError::TooLarge { section: id })?;
        if scn::alignment(flags).unwrap_or(0) != section.alignment {
            flags = (flags & !scn::ALIGN_MASK) | alignment_bits(section.alignment);
        }
        let (data, relocations) = match (out, &section.contents) {
            (Some(out), _) => {
                let mut relocations: Vec<Relocation> = out
                    .relocations
                    .iter()
                    .map(|r| Relocation {
                        offset: r.offset,
                        symbol: CoffSymbolId(r.symbol.0),
                        kind: r.kind,
                    })
                    .collect();
                if let crate::module::SectionFormat::Coff(SectionFormat {
                    relocation_order: Some(order),
                    ..
                }) = &section.format
                    && order.len() == relocations.len()
                {
                    relocations = order.iter().map(|&k| relocations[k as usize]).collect();
                }
                (SectionData::Bytes(out.bytes.into()), relocations)
            }
            (None, Contents::Uninitialized(u)) => (
                SectionData::Uninitialized(
                    u32::try_from(u.size).map_err(|_| LowerError::TooLarge { section: id })?,
                ),
                Vec::new(),
            ),
            (None, _) => (SectionData::Uninitialized(0), Vec::new()),
        };
        let mut s = turbonop_coff_object::Section::new(Name::new(&b""[..]), flags, data);
        s.relocations = relocations;
        match &section.format {
            crate::module::SectionFormat::Coff(f) => {
                s.name = if f.name.as_bytes() == &section.name[..] {
                    f.name.clone()
                } else {
                    Name::new(section.name.clone())
                };
                s.virtual_size = f.virtual_size;
                s.virtual_address = f.virtual_address;
                s.line_numbers.clone_from(&f.line_numbers);
                let same = s.bytes() == &f.bytes[..]
                    && u32::try_from(s.relocations.len()).ok() == Some(f.relocations);
                changed.push(!same);
                originals.push(Some((&f.bytes[..], f.relocations)));
            }
            crate::module::SectionFormat::New | crate::module::SectionFormat::Pe(_) => {
                s.name = Name::new(section.name.clone());
                changed.push(true);
                originals.push(None);
            }
        }
        object.sections.push(s);
    }

    // Symbols.
    for (k, symbol) in module.symbols.iter().enumerate() {
        let mut record = match &symbol.format {
            SymbolFormat::Coff(f) => f.record.clone(),
            SymbolFormat::New | SymbolFormat::Pe(_) => turbonop_coff_object::Symbol::new(
                Name::new(&b""[..]),
                0,
                SectionNumber::Undefined,
                0,
                StorageClass::STATIC,
            ),
        };
        if record.name.as_bytes() != &symbol.name[..] {
            record.name = Name::new(symbol.name.clone());
        }
        let symbol_index = u32::try_from(k).unwrap_or(u32::MAX);
        match symbol.definition {
            Definition::Label { section, label } => {
                let offset = label_offset(&offsets, label)
                    .and_then(|o| u32::try_from(o).ok())
                    .ok_or(LowerError::Label {
                        symbol: symbol_index,
                    })?;
                record.section = SectionNumber::Section(CoffSectionId(section.0));
                record.value = offset;
            }
            Definition::Undefined => {
                record.section = SectionNumber::Undefined;
                record.value = 0;
            }
            Definition::Common { size, .. } => {
                record.section = SectionNumber::Undefined;
                record.value = u32::try_from(size).unwrap_or(u32::MAX);
            }
            Definition::Absolute(v) => {
                record.section = SectionNumber::Absolute;
                record.value = u32::try_from(v).unwrap_or(u32::MAX);
            }
            Definition::Format => {}
        }
        if binding_of(&record) != symbol.binding {
            match symbol.binding {
                Binding::Local => record.storage_class = StorageClass::STATIC,
                Binding::Global => record.storage_class = StorageClass::EXTERNAL,
                Binding::Weak { default } => {
                    record.storage_class = StorageClass::WEAK_EXTERNAL;
                    if let Some(d) = default {
                        let search = match record.aux {
                            Aux::WeakExternal(w) => w.search,
                            _ => turbonop_coff::weak_search::LIBRARY,
                        };
                        record.aux = Aux::WeakExternal(WeakExternal {
                            tag: CoffSymbolId(d.0),
                            search,
                        });
                    }
                }
            }
        }
        object.symbols.push(record);
    }

    // Section definitions: recomputed where their sections changed, and
    // COMDATs as the groups say.
    let defs = definitions(&object.symbols, object.sections.len());
    for (i, def) in defs.iter().enumerate() {
        let Some(k) = *def else { continue };
        if !changed[i] {
            continue;
        }
        let section = &object.sections[i];
        let (size, count) = (section.size(), section.relocations.len());
        let checksum = turbonop_coff_object::checksum(section.bytes());
        let Aux::Section(d) = &mut object.symbols[k].aux else {
            continue;
        };
        match originals[i] {
            Some((bytes, relocations)) => {
                let original_size = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
                if d.length == original_size || bytes.is_empty() {
                    d.length = size;
                }
                if u32::from(d.relocations) == relocations.min(0xFFFF) {
                    d.relocations = u16::try_from(count.min(0xFFFF)).unwrap_or(u16::MAX);
                }
                if d.checksum == turbonop_coff_object::checksum(bytes) {
                    d.checksum = checksum;
                }
            }
            None => {
                d.length = size;
                d.relocations = u16::try_from(count.min(0xFFFF)).unwrap_or(u16::MAX);
                d.checksum = checksum;
            }
        }
    }
    for g in &module.groups {
        let Some(&leader) = g.sections.first() else {
            continue;
        };
        let (leader_id, leader) = (leader.0, leader.0 as usize);
        if let Some(Some(k)) = defs.get(leader)
            && let Aux::Section(d) = &mut object.symbols[*k].aux
        {
            let selection = selection(g.selection);
            if d.selection != selection {
                d.selection = selection;
            }
        }
        for member in &g.sections[1..] {
            let Some(Some(k)) = defs.get(member.0 as usize) else {
                continue;
            };
            if let Aux::Section(d) = &mut object.symbols[*k].aux {
                let in_group = d
                    .number
                    .is_some_and(|n| g.sections.iter().any(|s| s.0 == n.0));
                if d.selection != ComdatSelection::ASSOCIATIVE || !in_group {
                    d.selection = ComdatSelection::ASSOCIATIVE;
                    d.number = Some(CoffSectionId(leader_id));
                }
            }
        }
    }

    if object.sections.len() != format.sections || object.symbols.len() != format.symbols {
        object.forget_layout();
    }
    object.write().map_err(LowerError::Write)
}

/// A label's offset in its section.
fn label_offset(offsets: &[Option<u64>], label: Label) -> Option<u64> {
    *offsets.get(label.0 as usize)?
}

/// A selection, as COFF's.
fn selection(s: Selection) -> ComdatSelection {
    match s {
        Selection::NoDuplicates => ComdatSelection::NODUPLICATES,
        Selection::Any => ComdatSelection::ANY,
        Selection::SameSize => ComdatSelection::SAME_SIZE,
        Selection::ExactMatch => ComdatSelection::EXACT_MATCH,
        Selection::Largest => ComdatSelection::LARGEST,
        Selection::Newest => ComdatSelection::NEWEST,
    }
}

/// An alignment's `IMAGE_SCN_ALIGN_*` bits (none for 0, or for one COFF
/// can't say).
fn alignment_bits(alignment: u32) -> u32 {
    if alignment == 0 || !alignment.is_power_of_two() || alignment > 8192 {
        return 0;
    }
    (alignment.trailing_zeros() + 1) << 20
}

/// A code section, lowered as its instruction set's.
struct LowerCode<'a> {
    code: &'a AnyCode,
    section: turbonop_isa::SectionId,
    map: &'static RelocationMap,
    choices: &'a [KindChoice],
}

impl VisitCode for LowerCode<'_> {
    type Output = Result<LoweredSection, LowerError>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let code = I::code(self.code).ok_or(LowerError::Assemble {
            section: self.section,
            error: turbonop_isa_code::AssembleError::InstructionSet,
        })?;
        code::lower(isa, code, self.section, self.map, self.choices)
    }
}
