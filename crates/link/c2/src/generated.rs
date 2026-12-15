//! The generated object: its sections and symbols as the back end gives
//! them, the order link.exe gives its code, and its COFF file.

use std::collections::HashMap;

use turbonop_coff::raw::{
    BigObjHeader, EXTENDED_RELOCATION_COUNT, NAME_SIZE, Relocation, SectionAuxiliary,
    SectionHeader, SymbolEx, WeakAuxiliary,
};
use turbonop_coff::section_characteristics::{CNT_CODE, LNK_NRELOC_OVFL};
use turbonop_coff::{
    ANONYMOUS_SIG1, ANONYMOUS_SIG2, BIGOBJ_CLASS_ID, BIGOBJ_VERSION, ComdatSelection, Machine,
    StorageClass,
};
use turbonop_core::{U32Le, as_bytes};

use crate::{Error, Token};

/// A section of the generated code.
#[derive(Clone, Debug, Default)]
pub struct Section {
    /// Its name.
    pub name: Vec<u8>,
    /// Its characteristics.
    pub characteristics: u32,
    /// Its size (more than its contents' if it's uninitialized).
    pub size: u32,
    /// Its contents (none if it's uninitialized).
    pub contents: Vec<u8>,
    /// Its relocations: `IMAGE_RELOCATION`s, whose symbols are numbered as
    /// [`Generated::symbols`]' records are, auxiliary ones counted.
    pub relocations: Vec<u8>,
}

/// A symbol of the generated code.
#[derive(Clone, Copy, Debug, Default)]
pub struct Symbol {
    /// Its value.
    pub value: u32,
    /// Its section's number, from 1 (0: undefined, or common; negative:
    /// absolute, or a file's name).
    pub section: i32,
    /// Its type.
    pub kind: u16,
    /// Its storage class.
    pub class: StorageClass,
    /// The object it comes from.
    pub file: Token,
    /// How many auxiliary records it has.
    pub auxiliary_count: u8,
    /// What the first of them says (any others are blank).
    pub auxiliary: Auxiliary,
}

/// What a symbol's auxiliary record says.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Auxiliary {
    /// Nothing that's known.
    #[default]
    Blank,
    /// The definition of the symbol's section.
    Section {
        length: u32,
        relocations: u16,
        lines: u16,
        checksum: u32,
        /// With [`ComdatSelection::ASSOCIATIVE`], the number of the section
        /// it goes with.
        number: u32,
        selection: ComdatSelection,
    },
    /// A weak external's default (a symbol, by its record), and how it's
    /// searched for.
    Weak { default: u32, search: u32 },
}

/// A symbol's name: in its record, or where it is among the long ones.
#[derive(Clone, Copy, Debug)]
enum Name {
    Short([u8; NAME_SIZE]),
    Long(usize),
}

/// The generated code, as an object.
#[derive(Clone, Debug, Default)]
pub struct Generated {
    /// Its sections (numbered from 1).
    pub sections: Vec<Section>,
    /// Its symbols.
    symbols: Vec<(Name, Symbol)>,
    /// The symbols' names longer than their records' fields
    /// ([`NAME_SIZE`]), each NUL-terminated.
    long_names: Vec<u8>,
    /// The code's sections, by number, in the order link.exe lays them out
    /// (`CodeGen6`'s first output).
    pub code_order: Vec<u32>,
    /// The sections, by number, whose address is taken: the data `/OPT:ICF`
    /// must keep apart (`CodeGen6`'s second output).
    pub address_taken: Vec<u32>,
}

impl Generated {
    /// An object of `sections`, without a symbol yet.
    pub fn new(sections: Vec<Section>) -> Generated {
        Generated {
            sections,
            ..Generated::default()
        }
    }

    /// Adds a symbol, after the others.
    pub fn add_symbol(&mut self, name: &[u8], symbol: Symbol) {
        let mut short = [0; NAME_SIZE];
        let name = if let Some(field) = short.get_mut(..name.len()) {
            field.copy_from_slice(name);
            Name::Short(short)
        } else {
            let at = self.long_names.len();
            self.long_names.extend_from_slice(name);
            self.long_names.push(0);
            Name::Long(at)
        };
        self.symbols.push((name, symbol));
    }

    /// Its symbols.
    pub fn symbols(&self) -> impl Iterator<Item = &Symbol> {
        self.symbols.iter().map(|(_, symbol)| symbol)
    }

    /// The object each record of its symbol table comes from
    /// ([`Token::NONE`] for an auxiliary one).
    pub fn files(&self) -> impl Iterator<Item = Token> {
        self.symbols().flat_map(|symbol| {
            let auxiliary = usize::from(symbol.auxiliary_count);
            std::iter::once(symbol.file).chain(std::iter::repeat_n(Token::NONE, auxiliary))
        })
    }

    /// Puts its code in link.exe's order: [`Generated::code_order`], with an
    /// associative section where the one it goes with is. Data keeps the
    /// back end's order, as does code that isn't listed. Every section's
    /// number is changed with it, wherever it's given.
    pub fn put_in_link_order(&mut self) {
        let count = self.sections.len();
        let index = |number: u32| (number as usize).checked_sub(1).filter(|&i| i < count);

        // The section each associative one goes with, and each section's
        // place in the order.
        let mut goes_with: Vec<usize> = (0..count).collect();
        for symbol in self.symbols() {
            if let Auxiliary::Section {
                number,
                selection: ComdatSelection::ASSOCIATIVE,
                ..
            } = symbol.auxiliary
                && let Some(section) = u32::try_from(symbol.section).ok().and_then(index)
                && let Some(parent) = index(number)
            {
                goes_with[section] = parent;
            }
        }
        let mut listed: Vec<Option<usize>> = vec![None; count];
        for (place, &number) in self.code_order.iter().enumerate() {
            if let Some(section) = index(number) {
                listed[section].get_or_insert(place);
            }
        }

        // The sections that move: those listed, if code (link.exe keeps the
        // back end's order for data, across the whole object), and those
        // that go with them. They take one another's places.
        let place = |section: usize| {
            let parent = goes_with[section];
            let code = self.sections[parent].characteristics & CNT_CODE != 0;
            listed[parent].filter(|_| code)
        };
        let moving: Vec<usize> = (0..count).filter(|&s| place(s).is_some()).collect();
        let mut sorted = moving.clone();
        sorted.sort_by_key(|&section| (place(section), section));
        if sorted == moving {
            return;
        }
        let mut new_index: Vec<usize> = (0..count).collect();
        for (&to, &section) in moving.iter().zip(&sorted) {
            new_index[section] = to;
        }

        let mut sections = vec![Section::default(); count];
        for (section, &to) in self.sections.drain(..).zip(&new_index) {
            sections[to] = section;
        }
        self.sections = sections;
        let renumber = |number: &mut u32| {
            if let Some(section) = index(*number) {
                // (No more than the number of sections, which fits.)
                *number = u32::try_from(new_index[section] + 1).unwrap_or(0);
            }
        };
        for (_, symbol) in &mut self.symbols {
            if let Ok(mut number) = u32::try_from(symbol.section) {
                renumber(&mut number);
                symbol.section = number.cast_signed();
            }
            if let Auxiliary::Section {
                number,
                selection: ComdatSelection::ASSOCIATIVE,
                ..
            } = &mut symbol.auxiliary
            {
                renumber(number);
            }
        }
        self.code_order.iter_mut().for_each(renumber);
        self.address_taken.iter_mut().for_each(renumber);
    }

    /// The object as a COFF file: a `/bigobj` one, as a large program's
    /// generated code has more than 65,279 sections.
    pub fn to_coff(&self) -> Result<Vec<u8>, Error> {
        // The sections' long names are first in the string table, each once:
        // their offsets then fit the seven digits a header has for them (the
        // symbols' names can be tens of megabytes).
        let mut strings = vec![0u8; size_of::<U32Le>()];
        let mut at_string: HashMap<&[u8], usize> = HashMap::new();
        let mut names: Vec<[u8; NAME_SIZE]> = Vec::with_capacity(self.sections.len());
        for section in &self.sections {
            let mut field = [0; NAME_SIZE];
            if let Some(field) = field.get_mut(..section.name.len()) {
                field.copy_from_slice(&section.name);
            } else {
                let at = *at_string.entry(&section.name).or_insert_with(|| {
                    let at = strings.len();
                    strings.extend_from_slice(&section.name);
                    strings.push(0);
                    at
                });
                let reference = format!("/{at}");
                field
                    .get_mut(..reference.len())
                    .ok_or(Error::TooLarge(
                        "the generated sections' names are longer than 10 MB",
                    ))?
                    .copy_from_slice(reference.as_bytes());
            }
            names.push(field);
        }
        let long_names = strings.len();
        let strings_size = field32(long_names + self.long_names.len())?;
        strings[..size_of::<U32Le>()].copy_from_slice(as_bytes(&strings_size));

        // Where everything is.
        let headers = size_of::<BigObjHeader>() + size_of::<SectionHeader>() * self.sections.len();
        let symbols_at = headers + self.sections.iter().map(size_in_file).sum::<usize>();
        let records: usize = self
            .symbols()
            .map(|symbol| 1 + usize::from(symbol.auxiliary_count))
            .sum();
        let size =
            symbols_at + size_of::<SymbolEx>() * records + strings.len() + self.long_names.len();

        let mut file = Vec::with_capacity(size);
        file.extend_from_slice(as_bytes(&BigObjHeader {
            sig1: ANONYMOUS_SIG1.into(),
            sig2: ANONYMOUS_SIG2.into(),
            version: BIGOBJ_VERSION.into(),
            machine: Machine::AMD64.0.into(),
            time_date_stamp: 0.into(),
            class_id: BIGOBJ_CLASS_ID,
            size_of_data: 0.into(),
            flags: 0.into(),
            meta_data_size: 0.into(),
            meta_data_offset: 0.into(),
            number_of_sections: field32(self.sections.len())?,
            pointer_to_symbol_table: field32(symbols_at)?,
            number_of_symbols: field32(records)?,
        }));
        let mut at = headers;
        for (section, &name) in self.sections.iter().zip(&names) {
            file.extend_from_slice(as_bytes(&section_header(section, name, &mut at)?));
        }
        for section in &self.sections {
            file.extend_from_slice(&section.contents);
            if let Some(record) = counting_record(section) {
                file.extend_from_slice(as_bytes(&record));
            }
            file.extend_from_slice(&section.relocations);
        }
        for (name, symbol) in &self.symbols {
            write_symbol(&mut file, name, long_names, symbol);
        }
        file.extend_from_slice(&strings);
        file.extend_from_slice(&self.long_names);
        Ok(file)
    }
}

/// `n` (an offset or a number of things in the object) as its field.
fn field32(n: usize) -> Result<U32Le, Error> {
    let n = u32::try_from(n);
    Ok(
        n.map_err(|_| Error::TooLarge("the generated object is larger than 4 GB"))?
            .into(),
    )
}

/// How many relocations a section has.
fn relocation_count(section: &Section) -> usize {
    section.relocations.len() / size_of::<Relocation>()
}

/// The record before a section's relocations that counts them, itself
/// included, if its header can't (`LNK_NRELOC_OVFL`: 65,535 or more).
fn counting_record(section: &Section) -> Option<Relocation> {
    let count = relocation_count(section);
    (count >= usize::from(EXTENDED_RELOCATION_COUNT)).then(|| Relocation {
        virtual_address: u32::try_from(count + 1).unwrap_or(u32::MAX).into(),
        symbol_table_index: 0.into(),
        kind: 0.into(),
    })
}

/// The size of what a section has in the file.
fn size_in_file(section: &Section) -> usize {
    let record = counting_record(section).map_or(0, |_| size_of::<Relocation>());
    section.contents.len() + record + section.relocations.len()
}

/// The header of `section`, whose name field is `name`, and whose contents
/// and relocations are at `at`: moved past them.
fn section_header(
    section: &Section,
    name: [u8; NAME_SIZE],
    at: &mut usize,
) -> Result<SectionHeader, Error> {
    let place = |size: usize, at: usize| field32(if size == 0 { 0 } else { at });
    let count = relocation_count(section);
    let overflow = if counting_record(section).is_some() {
        LNK_NRELOC_OVFL
    } else {
        0
    };
    let header = SectionHeader {
        name,
        virtual_size: 0.into(),
        virtual_address: 0.into(),
        size_of_raw_data: section.size.into(),
        pointer_to_raw_data: place(section.contents.len(), *at)?,
        pointer_to_relocations: place(count, *at + section.contents.len())?,
        pointer_to_linenumbers: 0.into(),
        number_of_relocations: u16::try_from(count)
            .unwrap_or(EXTENDED_RELOCATION_COUNT)
            .into(),
        number_of_linenumbers: 0.into(),
        characteristics: (section.characteristics | overflow).into(),
    };
    *at += size_in_file(section);
    Ok(header)
}

/// Writes a symbol's records. `long_names`: where the symbols' long names
/// are in the string table.
fn write_symbol(file: &mut Vec<u8>, name: &Name, long_names: usize, symbol: &Symbol) {
    let name = match *name {
        Name::Short(name) => name,
        Name::Long(at) => {
            // (Within the table, which is no larger than 4 GB.)
            let at = u32::try_from(long_names + at).unwrap_or(u32::MAX);
            let [a, b, c, d] = at.to_le_bytes();
            [0, 0, 0, 0, a, b, c, d]
        }
    };
    file.extend_from_slice(as_bytes(&SymbolEx {
        name,
        value: symbol.value.into(),
        section_number: symbol.section.into(),
        kind: symbol.kind.into(),
        storage_class: symbol.class.0,
        number_of_aux_symbols: symbol.auxiliary_count,
    }));
    let end = file.len() + size_of::<SymbolEx>() * usize::from(symbol.auxiliary_count);
    if symbol.auxiliary_count > 0 {
        match symbol.auxiliary {
            Auxiliary::Blank => {}
            Auxiliary::Section {
                length,
                relocations,
                lines,
                checksum,
                number,
                selection,
            } => {
                let [a, b, c, d] = number.to_le_bytes();
                file.extend_from_slice(as_bytes(&SectionAuxiliary {
                    length: length.into(),
                    number_of_relocations: relocations.into(),
                    number_of_linenumbers: lines.into(),
                    checksum: checksum.into(),
                    number: u16::from_le_bytes([a, b]).into(),
                    selection: selection.0,
                    reserved: 0,
                    high_number: u16::from_le_bytes([c, d]).into(),
                    unused: [0; 2],
                }));
            }
            Auxiliary::Weak { default, search } => {
                file.extend_from_slice(as_bytes(&WeakAuxiliary {
                    tag_index: default.into(),
                    characteristics: search.into(),
                    unused: [0; 12],
                }));
            }
        }
    }
    file.resize(end, 0);
}

#[cfg(test)]
mod tests {
    use super::*;
    use turbonop_coff::section_characteristics::{
        CNT_INITIALIZED_DATA, CNT_UNINITIALIZED_DATA, LNK_COMDAT,
    };
    use turbonop_coff_object::ObjectFile;

    fn section(name: &str, characteristics: u32, contents: &[u8]) -> Section {
        Section {
            name: name.as_bytes().to_vec(),
            characteristics,
            size: u32::try_from(contents.len()).unwrap(),
            contents: contents.to_vec(),
            relocations: Vec::new(),
        }
    }

    /// Adds the definition of section `number`, and a symbol in it.
    fn define(object: &mut Generated, number: i32, goes_with: Option<u32>, symbol: &str) {
        object.add_symbol(
            b".text$mn",
            Symbol {
                section: number,
                class: StorageClass::STATIC,
                auxiliary_count: 1,
                auxiliary: Auxiliary::Section {
                    length: 1,
                    relocations: 2,
                    lines: 3,
                    checksum: 4,
                    number: goes_with.unwrap_or(0),
                    selection: goes_with
                        .map_or(ComdatSelection::ANY, |_| ComdatSelection::ASSOCIATIVE),
                },
                ..Symbol::default()
            },
        );
        object.add_symbol(
            symbol.as_bytes(),
            Symbol {
                section: number,
                class: StorageClass::EXTERNAL,
                file: Token(7),
                ..Symbol::default()
            },
        );
    }

    /// The file is read as it was written: names of every length, contents,
    /// uninitialized sections, and each kind of auxiliary record.
    #[test]
    fn the_file_reads_back() {
        let mut object = Generated {
            sections: vec![
                section(".text$mn", CNT_CODE | LNK_COMDAT, b"code"),
                section(".a_long_name", CNT_INITIALIZED_DATA, b"data!"),
                section(".a_long_name", CNT_INITIALIZED_DATA, b""),
                Section {
                    size: 0x1000,
                    ..section(".bss", CNT_UNINITIALIZED_DATA, b"")
                },
            ],
            ..Generated::default()
        };
        object.sections[1].relocations = vec![9; size_of::<Relocation>() * 2];
        define(&mut object, 1, None, "a_function_with_a_long_name");
        object.add_symbol(
            b"weak",
            Symbol {
                class: StorageClass::WEAK_EXTERNAL,
                auxiliary_count: 2,
                auxiliary: Auxiliary::Weak {
                    default: 2,
                    search: 3,
                },
                ..Symbol::default()
            },
        );
        object.add_symbol(
            b"absolute",
            Symbol {
                section: -1,
                value: 5,
                ..Symbol::default()
            },
        );

        let file = object.to_coff().unwrap();
        let read = ObjectFile::parse(&file).unwrap();
        assert!(read.is_bigobj());
        let sections = read.sections();
        let name = |i: usize| read.section_name(&sections[i]);
        assert_eq!(sections.len(), 4);
        assert_eq!(name(0), b".text$mn");
        assert_eq!(
            (name(1), name(2)),
            (&b".a_long_name"[..], &b".a_long_name"[..])
        );
        // (One name in the string table for the two.)
        assert_eq!(sections[1].name, sections[2].name);
        assert_eq!(read.section_data(&sections[0]), b"code");
        assert_eq!(read.section_data(&sections[1]), b"data!");
        assert_eq!(sections[1].number_of_relocations.get(), 2);
        assert_eq!(sections[2].pointer_to_raw_data.get(), 0);
        assert_eq!(sections[3].size_of_raw_data.get(), 0x1000);

        let table = read.symbols().unwrap().unwrap();
        let symbols: Vec<_> = table.iter().collect();
        assert_eq!(
            symbols.iter().map(|s| s.index).collect::<Vec<_>>(),
            [0, 2, 3, 6]
        );
        let definition = symbols[0].section_definition().unwrap();
        assert_eq!((definition.length, definition.relocations), (1, 2));
        assert_eq!((definition.line_numbers, definition.checksum), (3, 4));
        assert_eq!(definition.selection, ComdatSelection::ANY);
        assert_eq!(
            table.name(&symbols[1]),
            Some(&b"a_function_with_a_long_name"[..])
        );
        let weak: Vec<&[u8]> = symbols[2].aux().collect();
        assert_eq!(weak[0][..8], [2, 0, 0, 0, 3, 0, 0, 0]);
        assert!(weak[1].iter().all(|&b| b == 0));
        assert_eq!((symbols[3].section, symbols[3].value), (-1, 5));

        let files: Vec<u64> = object.files().map(|token| token.0).collect();
        assert_eq!(files, [0, 0, 7, 0, 0, 0, 0]);
    }

    /// 65,535 relocations or more are counted in a record of their own.
    #[test]
    fn many_relocations_are_counted_before_them() {
        for count in [65_534usize, 65_535, 70_000] {
            let mut object = Generated {
                sections: vec![section(".text", CNT_CODE, b"x"), section(".data", 0, b"y")],
                ..Generated::default()
            };
            object.sections[0].relocations = vec![1; size_of::<Relocation>() * count];
            let file = object.to_coff().unwrap();
            let read = ObjectFile::parse(&file).unwrap();
            let sections = read.sections();
            assert_eq!(read.relocations(&sections[0]).len(), count);
            assert_eq!(read.section_data(&sections[1]), b"y");
        }
    }

    /// The code goes in the order given, and with it what is associated
    /// with it; data, and code that isn't listed, stay; and every number
    /// follows.
    #[test]
    fn code_is_put_in_link_order() {
        let mut object = Generated {
            sections: ["data", "a", "b", "unlisted", "c", "b's"]
                .iter()
                .map(|&name| {
                    let code = !matches!(name, "data" | "b's");
                    section(name, if code { CNT_CODE } else { 0 }, b"")
                })
                .collect(),
            // (Data in the list doesn't move, nor does what isn't a section.)
            code_order: vec![5, 1, 3, 2, 5, 99, 0],
            address_taken: vec![1, 2],
            ..Generated::default()
        };
        for (number, goes_with) in [(1, None), (2, None), (3, None), (5, None), (6, Some(3))] {
            define(&mut object, number, goes_with, &format!("in {number}"));
        }
        object.put_in_link_order();
        let names: Vec<&[u8]> = object.sections.iter().map(|s| &s.name[..]).collect();
        assert_eq!(names, [&b"data"[..], b"c", b"b", b"unlisted", b"b's", b"a"]);
        assert_eq!(object.address_taken, [1, 6]);
        let numbers: Vec<i32> = object.symbols().map(|s| s.section).collect();
        assert_eq!(numbers, [1, 1, 6, 6, 3, 3, 2, 2, 5, 5]);
        let goes_with = object
            .symbols()
            .filter_map(|symbol| match symbol.auxiliary {
                Auxiliary::Section {
                    number,
                    selection: ComdatSelection::ASSOCIATIVE,
                    ..
                } => Some(number),
                _ => None,
            });
        assert_eq!(goes_with.collect::<Vec<_>>(), [3]);
    }
}
