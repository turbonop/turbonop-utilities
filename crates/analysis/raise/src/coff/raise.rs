//! A COFF object raised into a module.

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::section_characteristics as scn;
use turbonop_coff::{ComdatSelection, FileKind, Machine, StorageClass, file_kind};
use turbonop_coff_object::{Aux, Object, SectionData, SectionNumber};
use turbonop_isa::{Certainty, Label, Reference, Referent, SectionId, SymbolId};
use turbonop_isa_any::{AnyField, AnyIsa, Config};
use turbonop_isa_code::{Data, DataReference};

use super::{KindChoice, ObjectFormat, SectionFormat, SymbolFormat};
use crate::code::{self, CodeSection, Located, bias};
use crate::error::{RaiseError, RelocationProblem};
use crate::module::{
    Binding, Contents, Definition, FormatData, Group, Module, Section, SectionKind, Selection,
    Symbol, Uninitialized,
};
use crate::relocation::{self, RelocationMap};

/// The COFF object `data` as a module.
///
/// # Errors
///
/// [`RaiseError`]: it doesn't read; it's an object kept as bytes (an
/// import object, a `/GL` one); it has relocations and its machine has no
/// relocation map; or a relocation's type has no mapping, its field isn't
/// in its section, it overlaps another's, or it names no symbol.
pub fn raise(data: &[u8]) -> Result<Module<'_>, RaiseError> {
    if let Some(kind @ (FileKind::Import | FileKind::Ltcg | FileKind::Anonymous)) = file_kind(data)
    {
        return Err(RaiseError::Opaque(kind));
    }
    let mut object = Object::parse(data)?;
    let machine = object.machine;
    let map = relocation::coff(machine);
    let isa = map.and_then(|_| AnyIsa::new(machine.arch(), &Config::default()));
    let sections = core::mem::take(&mut object.sections);
    let records = core::mem::take(&mut object.symbols);
    let section_count = sections.len();
    let symbol_count = records.len();

    // Where symbols are: each section's anchors.
    let mut anchors: Vec<Vec<u32>> = vec![Vec::new(); section_count];
    for r in &records {
        if let SectionNumber::Section(id) = r.section
            && let Some(a) = anchors.get_mut(id.index())
        {
            a.push(r.value);
        }
    }
    for a in &mut anchors {
        a.sort_unstable();
        a.dedup();
    }

    let mut module = Module {
        isa: isa.clone(),
        sections: Vec::with_capacity(section_count),
        symbols: Vec::with_capacity(symbol_count),
        groups: Vec::new(),
        labels: 0,
        format: FormatData::Coff(ObjectFormat {
            object,
            sections: section_count,
            symbols: symbol_count,
        }),
    };
    // Each section's anchors' labels.
    let mut anchor_labels: Vec<Vec<Label>> = Vec::with_capacity(section_count);
    for (i, section) in sections.into_iter().enumerate() {
        let id = SectionId(u32::try_from(i).unwrap_or(u32::MAX));
        let (located, relocation_order) = locate(&section, id, machine, map, symbol_count)?;
        let flags = section.characteristics;
        let kind = kind_of(section.name.as_bytes(), flags, &section.data);
        let anchors = &anchors[i];
        let mut choices = Vec::new();
        let (contents, labels, bytes) = match section.data {
            SectionData::Uninitialized(size) => {
                let labels: Vec<Label> = anchors.iter().map(|_| module.label()).collect();
                let contents = Contents::Uninitialized(Uninitialized {
                    size: u64::from(size),
                    labels: labels
                        .iter()
                        .zip(anchors)
                        .map(|(&l, &o)| (l, u64::from(o)))
                        .collect(),
                });
                (contents, labels, Cow::Borrowed(&[][..]))
            }
            SectionData::Bytes(bytes) => {
                let raised = match (kind, &isa, map) {
                    (SectionKind::Code, Some(isa), Some(map))
                        if anchors.last().is_none_or(|&a| a as usize <= bytes.len()) =>
                    {
                        code::raise(
                            isa,
                            &CodeSection {
                                section: id,
                                bytes: &bytes,
                                relocations: &located,
                                anchors,
                                first_label: module.labels,
                                map,
                                data: &[],
                                marks: &[],
                            },
                        )
                    }
                    _ => None,
                };
                match raised {
                    Some(raised) => {
                        module.labels = raised.next_label;
                        choices = raised.choices;
                        (Contents::Code(raised.code), raised.anchors, bytes)
                    }
                    None => {
                        let labels: Vec<Label> = anchors.iter().map(|_| module.label()).collect();
                        let data = as_data(&bytes, &located, map, anchors, &labels, &mut choices);
                        (Contents::Data(data), labels, bytes)
                    }
                }
            }
        };
        anchor_labels.push(labels);
        module.sections.push(Section {
            name: section.name.data(),
            kind,
            alignment: scn::alignment(flags).unwrap_or(0),
            flags: u64::from(flags),
            contents,
            format: crate::module::SectionFormat::Coff(SectionFormat {
                name: section.name,
                virtual_size: section.virtual_size,
                virtual_address: section.virtual_address,
                line_numbers: section.line_numbers,
                bytes,
                relocations: u32::try_from(section.relocations.len()).unwrap_or(u32::MAX),
                relocation_order,
                kinds: choices,
            }),
        });
    }

    // Groups, from the section definitions.
    module.groups = groups(&records, &module.sections);

    // Symbols, bound to labels.
    for r in records {
        let definition = match r.section {
            SectionNumber::Section(id) if id.index() < section_count => {
                let a = &anchors[id.index()];
                match a.binary_search(&r.value) {
                    Ok(k) => Definition::Label {
                        section: SectionId(id.0),
                        label: anchor_labels[id.index()][k],
                    },
                    Err(_) => Definition::Format,
                }
            }
            SectionNumber::Undefined if r.value == 0 => Definition::Undefined,
            SectionNumber::Undefined => Definition::Common {
                size: u64::from(r.value),
                alignment: 0,
            },
            SectionNumber::Absolute => Definition::Absolute(u64::from(r.value)),
            _ => Definition::Format,
        };
        module.symbols.push(Symbol {
            name: r.name.data(),
            binding: binding_of(&r),
            definition,
            format: crate::module::SymbolFormat::Coff(SymbolFormat { record: r }),
        });
    }
    Ok(module)
}

/// A section's relocations, mapped and sorted by offset, and their order
/// if they weren't.
fn locate(
    section: &turbonop_coff_object::Section<'_>,
    id: SectionId,
    machine: Machine,
    map: Option<&'static RelocationMap>,
    symbols: usize,
) -> Result<(Vec<Located>, Option<Vec<u32>>), RaiseError> {
    if section.relocations.is_empty() {
        return Ok((Vec::new(), None));
    }
    let map = map.ok_or(RaiseError::Machine(machine))?;
    let bytes = section.bytes();
    let problem = |r: &turbonop_coff_object::Relocation, problem| RaiseError::Relocation {
        section: id,
        offset: r.offset,
        kind: r.kind,
        machine,
        problem,
    };
    let mut located = Vec::with_capacity(section.relocations.len());
    for r in &section.relocations {
        let mapping = map
            .mapping(r.kind)
            .ok_or_else(|| problem(r, RelocationProblem::NoMapping))?;
        if r.symbol.index() >= symbols {
            return Err(problem(r, RelocationProblem::Symbol));
        }
        let addend = bytes
            .get(r.offset as usize..)
            .filter(|b| b.len() >= mapping.addend.width() as usize)
            .and_then(|b| mapping.addend.read(b))
            .ok_or_else(|| problem(r, RelocationProblem::OutOfBounds))?;
        located.push(Located {
            offset: r.offset,
            symbol: SymbolId(r.symbol.0),
            kind: r.kind,
            mapping,
            addend,
            certainty: Certainty::Certain,
        });
    }
    let order = if located.is_sorted_by_key(|r| r.offset) {
        None
    } else {
        let mut by_offset: Vec<u32> =
            (0..u32::try_from(located.len()).unwrap_or(u32::MAX)).collect();
        by_offset.sort_by_key(|&k| located[k as usize].offset);
        let mut order = vec![0u32; located.len()];
        for (sorted, &original) in by_offset.iter().enumerate() {
            order[original as usize] = u32::try_from(sorted).unwrap_or(u32::MAX);
        }
        located = by_offset.iter().map(|&k| located[k as usize]).collect();
        Some(order)
    };
    for pair in located.windows(2) {
        if pair[1].offset < pair[0].end() {
            let r = &pair[1];
            return Err(RaiseError::Relocation {
                section: id,
                offset: r.offset,
                kind: r.kind,
                machine,
                problem: RelocationProblem::Overlaps,
            });
        }
    }
    Ok((located, order))
}

/// What a section holds, as its name and flags say.
fn kind_of(name: &[u8], flags: u32, data: &SectionData<'_>) -> SectionKind {
    if matches!(data, SectionData::Uninitialized(_)) {
        SectionKind::Uninitialized
    } else if name.starts_with(b".debug$") {
        SectionKind::Debug
    } else if name.starts_with(b".pdata") || name.starts_with(b".xdata") {
        SectionKind::Unwind
    } else if flags & (scn::CNT_CODE | scn::MEM_EXECUTE) != 0 {
        SectionKind::Code
    } else if flags & (scn::LNK_INFO | scn::LNK_REMOVE) != 0 {
        SectionKind::Other
    } else if flags & scn::MEM_WRITE != 0 {
        SectionKind::Data
    } else {
        SectionKind::ReadOnly
    }
}

/// A section's bytes as data: its relocations references, their addends
/// zeroed in the bytes; its anchors labelled.
fn as_data(
    bytes: &[u8],
    located: &[Located],
    map: Option<&'static RelocationMap>,
    anchors: &[u32],
    labels: &[Label],
    choices: &mut Vec<KindChoice>,
) -> Data<AnyField> {
    let mut out = Data {
        bytes: bytes.to_vec(),
        references: Vec::with_capacity(located.len()),
        labels: labels
            .iter()
            .copied()
            .zip(anchors.iter().copied())
            .collect(),
    };
    for r in located {
        let m = r.mapping;
        let field = m.data_field();
        // (In bounds: `locate` read the addend there.)
        m.addend.write(&mut out.bytes[r.offset as usize..], 0);
        if map
            .and_then(|map| map.kind(field, m.relation, m.part))
            .map(|d| d.kind)
            != Some(r.kind)
        {
            choices.push(KindChoice {
                label: None,
                offset: r.offset,
                kind: r.kind,
            });
        }
        out.references.push(DataReference {
            offset: r.offset,
            field,
            reference: Reference {
                referent: Referent::Symbol(r.symbol),
                addend: r.addend.wrapping_add(bias(field, m)),
                relation: m.relation,
                part: m.part,
                certainty: Certainty::Certain,
            },
        });
    }
    out
}

/// Who sees a symbol, as its record says.
pub(super) fn binding_of(r: &turbonop_coff_object::Symbol<'_>) -> Binding {
    match (r.storage_class, &r.aux) {
        (StorageClass::WEAK_EXTERNAL, Aux::WeakExternal(w)) => Binding::Weak {
            default: Some(SymbolId(w.tag.0)),
        },
        (StorageClass::WEAK_EXTERNAL, _) => Binding::Weak { default: None },
        (StorageClass::EXTERNAL, Aux::WeakExternal(w)) if r.section == SectionNumber::Undefined => {
            Binding::Weak {
                default: Some(SymbolId(w.tag.0)),
            }
        }
        (StorageClass::EXTERNAL, _) => Binding::Global,
        _ => Binding::Local,
    }
}

/// A COMDAT selection, as the module's.
pub(super) fn selection_of(s: ComdatSelection) -> Option<Selection> {
    Some(match s {
        ComdatSelection::NODUPLICATES => Selection::NoDuplicates,
        ComdatSelection::ANY => Selection::Any,
        ComdatSelection::SAME_SIZE => Selection::SameSize,
        ComdatSelection::EXACT_MATCH => Selection::ExactMatch,
        ComdatSelection::LARGEST => Selection::Largest,
        ComdatSelection::NEWEST => Selection::Newest,
        _ => return None,
    })
}

/// Each section's definition: the index of the first static symbol
/// defining it.
pub(super) fn definitions(
    records: &[turbonop_coff_object::Symbol<'_>],
    sections: usize,
) -> Vec<Option<usize>> {
    let mut out = vec![None; sections];
    for (k, r) in records.iter().enumerate() {
        if let (Aux::Section(_), SectionNumber::Section(id)) = (&r.aux, r.section)
            && let Some(slot) = out.get_mut(id.index())
            && slot.is_none()
        {
            *slot = Some(k);
        }
    }
    out
}

/// The COMDATs: each COMDAT section with a selection other than
/// associative leads one, with its symbol (the first after its
/// definition); each associative one joins its section's.
fn groups(records: &[turbonop_coff_object::Symbol<'_>], sections: &[Section<'_>]) -> Vec<Group> {
    let n = sections.len();
    let defs = definitions(records, n);
    let mut group_of: Vec<Option<usize>> = vec![None; n];
    let mut parent: Vec<Option<usize>> = vec![None; n];
    let mut groups: Vec<Group> = Vec::new();
    for (i, s) in sections.iter().enumerate() {
        let comdat = u32::try_from(s.flags).is_ok_and(|f| f & scn::LNK_COMDAT != 0);
        let Some(k) = defs[i] else { continue };
        let Aux::Section(d) = &records[k].aux else {
            continue;
        };
        if !comdat {
            continue;
        }
        if d.selection == ComdatSelection::ASSOCIATIVE {
            parent[i] = d
                .number
                .map(turbonop_coff_object::SectionId::index)
                .filter(|&p| p < n && p != i);
        } else if let Some(selection) = selection_of(d.selection) {
            let symbol = records[k + 1..]
                .iter()
                .position(|r| r.section == records[k].section)
                .map(|j| SymbolId(u32::try_from(k + 1 + j).unwrap_or(u32::MAX)));
            group_of[i] = Some(groups.len());
            groups.push(Group {
                selection,
                symbol,
                sections: vec![SectionId(u32::try_from(i).unwrap_or(u32::MAX))],
            });
        }
    }
    for i in 0..n {
        if parent[i].is_none() {
            continue;
        }
        // (Up the chain to a leader, at most n steps.)
        let mut at = i;
        let mut steps = 0;
        while let Some(p) = parent[at] {
            at = p;
            steps += 1;
            if steps > n {
                break;
            }
        }
        if let Some(g) = group_of[at].filter(|_| steps <= n) {
            groups[g]
                .sections
                .push(SectionId(u32::try_from(i).unwrap_or(u32::MAX)));
        }
    }
    groups
}
