//! What each format gives the comparison: its headers', sections', and
//! segments' fields, what it imports, its relocations, unwind data, TLS, and
//! initializers, each in one form, which [`crate::layout`],
//! [`crate::linkage`], and [`crate::runtime`] compare whatever the format;
//! and the parts only it has.

use std::ops::Range;

use turbonop_image::{AnyImage, Format, ImageView};

use crate::side::Side;
use crate::{Options, Part};

/// A field of a header or a table.
#[derive(Clone, Debug)]
pub(crate) struct Value {
    pub name: &'static str,
    /// Its value, as it is shown and compared.
    pub text: String,
    /// What an address is the address of, if the field holds one.
    pub place: Option<String>,
    /// Whether it only says where something is, or when it was linked.
    pub layout: bool,
    /// Whether another part compares it: here only to say whose bytes
    /// these are.
    pub aside: bool,
    /// Its bytes in the file.
    pub at: Range<u64>,
}

impl Value {
    pub fn new(name: &'static str, text: impl Into<String>, at: u64, width: u64) -> Value {
        Value {
            name,
            text: text.into(),
            place: None,
            layout: false,
            aside: false,
            at: at..at.saturating_add(width),
        }
    }

    /// A number, in hexadecimal.
    pub fn number(name: &'static str, value: u64, at: u64, width: u64) -> Value {
        Value::new(name, format!("{value:#x}"), at, width)
    }

    /// The same, of a field that only says where something is.
    pub fn moves(mut self) -> Value {
        self.layout = true;
        self
    }

    /// The same, of a field another part compares.
    pub fn aside(mut self) -> Value {
        self.aside = true;
        self
    }
}

/// A header, or an entry of a table: its fields, in order.
#[derive(Clone, Debug)]
pub(crate) struct Row {
    /// What it is, or is of: `file header`; a section's or segment's name.
    pub name: String,
    /// What a section begins with, by name, where others have its name.
    pub holds: Option<String>,
    pub values: Vec<Value>,
}

impl Row {
    /// Its name, and what tells it from others of that name.
    pub fn told(&self) -> String {
        match &self.holds {
            Some(held) => format!("{} ({held})", self.name),
            None => self.name.clone(),
        }
    }
}

/// What an image imports from one library, or (of a format that doesn't
/// say which library) from any.
#[derive(Clone, Debug, Default)]
pub(crate) struct Imports {
    /// The library, if the format says.
    pub library: Option<String>,
    /// Whether it is loaded on its first use.
    pub delayed: bool,
    pub names: Vec<String>,
    /// Other fields of the library's: compared.
    pub stamp: Option<String>,
    /// Where its table of names and its table of addresses are: only noted.
    pub tables: Option<[u64; 2]>,
}

/// A relocation the loader applies: where, and what kind it is.
pub(crate) type Relocation = (u64, String);

/// How one function (or a part of one) is unwound.
#[derive(Clone, Debug)]
pub(crate) struct Unwind {
    /// The function's start.
    pub function: u64,
    pub length: u64,
    /// What must be the same.
    pub rules: Vec<u8>,
    /// The rules, shown.
    pub text: String,
}

/// An image's thread-local storage.
#[derive(Clone, Debug, Default)]
pub(crate) struct Tls {
    /// Each field, and its value.
    pub fields: Vec<(&'static str, String)>,
    /// What the loader calls as threads start and end.
    pub callbacks: Vec<String>,
}

/// A list of functions called before (or after) the program's own code.
#[derive(Clone, Debug)]
pub(crate) struct Initializers {
    pub name: String,
    /// Each function's address.
    pub entries: Vec<u64>,
}

/// Compares one part.
pub(crate) type Compare = fn(&Side<'_, '_>, &Side<'_, '_>, &Options) -> Part;

/// A format's tables (see the module's documentation). What a format
/// doesn't have is empty.
pub(crate) trait Tables: Sync {
    /// The parts to compare, in the order to say them: each's name
    /// (`--only`), and its comparison.
    fn parts(&self) -> &'static [(&'static str, Compare)];

    /// The header that says how wide the image's addresses are, and what
    /// it says: images of different widths have no fields to compare.
    fn class(&self, _: &Side<'_, '_>) -> Option<(&'static str, &'static str)> {
        None
    }

    /// The file's headers.
    fn headers(&self, _: &Side<'_, '_>) -> Vec<Row> {
        Vec::new()
    }

    /// Each section, in the order of [`ImageView::sections`]: the fields of
    /// its header.
    fn sections(&self, s: &Side<'_, '_>) -> Vec<Row> {
        s.sections
            .iter()
            .map(|x| Row {
                holds: None,
                name: x.name.clone(),
                values: vec![
                    Value::number("size", x.extent(), 0, 0),
                    Value::number("flags", u64::from(x.flags.0), 0, 0),
                ],
            })
            .collect()
    }

    /// Each segment, if they aren't the sections.
    fn segments(&self, _: &Side<'_, '_>) -> Vec<Row> {
        Vec::new()
    }

    /// What the byte at `offset`, in no field and no section, is.
    fn elsewhere(&self, _: &Side<'_, '_>, _offset: u64) -> String {
        "between sections (headers, tables, padding)".into()
    }

    /// What else to say of what `address`, in a section, is in.
    fn within(&self, _: &Side<'_, '_>, _address: u64) -> String {
        String::new()
    }

    fn imports(&self, s: &Side<'_, '_>) -> Vec<Imports> {
        crate::linkage::imports_by_slot(s)
    }

    /// The export table's own name and first ordinal, if it has them.
    fn export_table(&self, _: &Side<'_, '_>) -> Option<(String, u32)> {
        None
    }

    fn relocations(&self, _: &Side<'_, '_>) -> Vec<Relocation> {
        Vec::new()
    }

    /// How many pages the relocations are grouped by, if they are.
    fn relocation_pages(&self, _: &Side<'_, '_>) -> Option<usize> {
        None
    }

    fn unwind(&self, s: &Side<'_, '_>) -> Vec<Unwind> {
        crate::runtime::call_frames(s)
    }

    fn tls(&self, _: &Side<'_, '_>) -> Option<Tls> {
        None
    }

    fn initializers(&self, s: &Side<'_, '_>) -> Vec<Initializers> {
        s.image
            .initializers()
            .into_iter()
            .map(|l| Initializers {
                name: l.full_name,
                entries: l.entries.iter().map(|&(_, at)| at).collect(),
            })
            .collect()
    }

    /// More of the headers to compare: what isn't fields.
    fn more_of_headers(&self, _: &Side<'_, '_>, _: &Side<'_, '_>, _: &Options, _: &mut Part) {}
}

/// The parts every image has.
const COMMON: &[(&str, Compare)] = &[
    ("bytes", crate::layout::bytes),
    ("headers", crate::layout::headers),
    ("sections", crate::layout::sections),
    ("libraries", crate::linkage::libraries),
    ("imports", crate::linkage::imports),
    ("exports", crate::linkage::exports),
    ("relocations", crate::linkage::relocations),
    ("exceptions", crate::runtime::exceptions),
    ("initializers", crate::runtime::initializers),
    ("tls", crate::runtime::tls),
    ("functions", crate::contents::functions),
    ("data", crate::contents::data),
];

/// A file whose format has no tables here: an object, a dump.
struct Other;

impl Tables for Other {
    fn parts(&self) -> &'static [(&'static str, Compare)] {
        COMMON
    }
}

/// The tables of `image`'s format.
pub(crate) fn of(image: &AnyImage<'_>) -> &'static dyn Tables {
    match image.format() {
        Format::Pe if image.pe().is_some() => &crate::pe::PeFile,
        Format::Elf => &crate::elf::ElfFile,
        Format::MachO => &crate::macho::MachOFile,
        Format::Wasm => &crate::wasm::WasmFile,
        _ => &Other,
    }
}
