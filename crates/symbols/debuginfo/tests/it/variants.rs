//! Variants (`DW_TAG_variant_part`): built by hand, each way DWARF says
//! which discriminants a variant is live for, and damaged ones; and rustc's
//! enums (tools/rust/enums.rs), read as values, and with their DWARF
//! damaged. (Their layouts are compared with rustc's own account in
//! Hexcavator's tests.)

#![allow(clippy::cast_possible_truncation, reason = "small test data")]

use turbonop_debuginfo::layout::{DiscriminantRange, Layout, PartKind, Selector, flat_fields};
use turbonop_debuginfo::value::{self, Limits, Value};
use turbonop_debuginfo::{DebugInfo, TypeRef};
use turbonop_image::ImageView;

use crate::hostile_dwarf::{FIRST_DIE, elf, on_small_stack, unit};

// Abbreviation codes (1 is the unit's).
const STRUCT: u8 = 2;
const MEMBER: u8 = 3;
const BASIC: u8 = 4;
const PART: u8 = 5;
const PART_ALONE: u8 = 6;
const VALUE: u8 = 7;
const OTHERWISE: u8 = 8;
const LIST: u8 = 9;
const WIDE: u8 = 10;
const VIRTUAL_BASE: u8 = 11;
const DECLARED: u8 = 12;
const ARRAY: u8 = 13;
const NO_BOUND: u8 = 14;

const ABBREVS: &[u8] = &[
    1,
    0x11,
    1,
    0,
    0, // compile unit, children
    STRUCT,
    0x13,
    1,
    0x03,
    0x08,
    0x0B,
    0x0F,
    0,
    0, // name, byte size (udata)
    MEMBER,
    0x0D,
    0,
    0x03,
    0x08,
    0x49,
    0x13,
    0x38,
    0x0F,
    0,
    0, // name, type, location
    BASIC,
    0x24,
    0,
    0x03,
    0x08,
    0x0B,
    0x0B,
    0x3E,
    0x0B,
    0,
    0, // name, size, encoding
    PART,
    0x33,
    1,
    0x15,
    0x13,
    0,
    0, // variant part: discriminant (ref4)
    PART_ALONE,
    0x33,
    1,
    0,
    0, // with none
    VALUE,
    0x19,
    1,
    0x16,
    0x0B,
    0,
    0, // variant: discriminant value (data1)
    OTHERWISE,
    0x19,
    1,
    0,
    0, // with none
    LIST,
    0x19,
    1,
    0x3D,
    0x0A,
    0,
    0, // discriminant list (block1)
    WIDE,
    0x19,
    1,
    0x16,
    0x0A,
    0,
    0, // discriminant value (block1)
    VIRTUAL_BASE,
    0x1C,
    0,
    0x49,
    0x13,
    0x4C,
    0x0B,
    0,
    0, // base: type, virtuality
    DECLARED,
    0x13,
    0,
    0x03,
    0x08,
    0x0B,
    0x0F,
    0x3C,
    0x19,
    0,
    0, // structure: name, byte size, declaration
    ARRAY,
    0x01,
    1,
    0x49,
    0x13,
    0,
    0, // array: type
    NO_BOUND,
    0x21,
    0,
    0,
    0, // subrange
    0,
];

const SIGNED: u8 = 0x05;
const UNSIGNED: u8 = 0x07;

/// DIEs, written in order; types are referred to by where they start.
#[derive(Default)]
struct Dies(Vec<u8>);

impl Dies {
    fn here(&self) -> u32 {
        (FIRST_DIE + self.0.len()) as u32
    }

    fn end(&mut self) {
        self.0.push(0);
    }

    fn name(&mut self, name: &str) {
        self.0.extend_from_slice(name.as_bytes());
        self.0.push(0);
    }

    fn uleb(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    fn basic(&mut self, name: &str, size: u8, encoding: u8) -> u32 {
        let at = self.here();
        self.0.push(BASIC);
        self.name(name);
        self.0.extend([size, encoding]);
        at
    }

    fn open_struct(&mut self, name: &str, size: u64) -> u32 {
        let at = self.here();
        self.0.push(STRUCT);
        self.name(name);
        self.uleb(size);
        at
    }

    fn member(&mut self, name: &str, ty: u32, offset: u64) -> u32 {
        let at = self.here();
        self.0.push(MEMBER);
        self.name(name);
        self.0.extend_from_slice(&ty.to_le_bytes());
        self.uleb(offset);
        at
    }

    /// A variant part, its discriminant the DIE `past` bytes after it.
    fn open_part(&mut self, past: u32) {
        let at = self.here() + 5 + past;
        self.0.push(PART);
        self.0.extend_from_slice(&at.to_le_bytes());
    }

    fn open_block(&mut self, code: u8, block: &[u8]) {
        self.0.extend([code, block.len() as u8]);
        self.0.extend_from_slice(block);
    }

    fn file(&self) -> Vec<u8> {
        elf(&[(".debug_info", &unit(&self.0)), (".debug_abbrev", ABBREVS)])
    }
}

fn find(d: &DebugInfo<'_>, name: &str) -> Layout {
    let layouts = d.layouts().unwrap();
    let found = layouts.into_iter().find(|l| l.name == name);
    found.unwrap_or_else(|| panic!("no {name}"))
}

fn is(first: i128, last: i128) -> DiscriminantRange {
    // (As a two-byte discriminant's bits.)
    DiscriminantRange {
        first: first as u128 & 0xFFFF,
        last: last as u128 & 0xFFFF,
    }
}

/// Members in the variants themselves (as Pascal's and Ada's records have
/// them), beside one always there; a signed discriminant; and each way to
/// say which values a variant is live for.
#[test]
fn every_way_to_say_which() {
    let mut dies = Dies::default();
    let short = dies.basic("short", 2, SIGNED);
    let int = dies.basic("int", 4, SIGNED);
    dies.open_struct("Record", 24);
    dies.member("always", int, 4);
    dies.open_part(0);
    dies.member("tag", short, 0);
    // (0xFB: -5, in as few bytes as hold it.)
    dies.0.extend([VALUE, 0xFB]);
    dies.member("minus_five", int, 8);
    dies.end();
    // -2 and 10 to 20.
    dies.open_block(LIST, &[0, 0x7E, 1, 10, 20]);
    dies.member("listed", int, 12);
    dies.member("listed_too", short, 16);
    dies.end();
    dies.open_block(WIDE, &[0x2C, 0x01]);
    dies.end();
    // (An empty list says no more than none.)
    dies.open_block(LIST, &[]);
    dies.member("else", short, 2);
    dies.end();
    dies.end();
    dies.end();
    let file = dies.file();
    let d = DebugInfo::parse(&file).unwrap();
    let l = find(&d, "Record");
    let [part] = l.variant_parts.as_slice() else {
        panic!("{l:?}");
    };
    let tag = part.discriminant.as_ref().unwrap();
    assert_eq!(
        (tag.offset, tag.size, tag.kind, tag.type_name.as_str()),
        (0, 2, PartKind::Discriminant, "short")
    );
    assert!(part.signed);
    let selectors: Vec<&Selector> = part.variants.iter().map(|v| &v.selector).collect();
    assert_eq!(
        selectors,
        [
            &Selector::Values(vec![is(-5, -5)]),
            &Selector::Values(vec![is(-2, -2), is(10, 20)]),
            &Selector::Values(vec![is(300, 300)]),
            &Selector::Otherwise,
        ]
    );
    let texts: Vec<_> = selectors.iter().map(|s| part.selector_text(s)).collect();
    let texts: Vec<_> = texts.iter().map(|t| t.as_deref().unwrap()).collect();
    assert_eq!(texts, ["-5", "-2, 10..=20", "300", "otherwise"]);
    let places = |i: usize| -> Vec<(&str, u64, u64)> {
        let parts = part.variants[i].parts.iter();
        parts.map(|p| (p.name.as_str(), p.offset, p.size)).collect()
    };
    assert_eq!(places(0), [("minus_five", 8, 4)]);
    assert_eq!(places(1), [("listed", 12, 4), ("listed_too", 16, 2)]);
    assert_eq!(places(2), []);
    assert_eq!(places(3), [("else", 2, 2)]);
    // Used: 0..18.
    assert!(!l.incomplete);
    let parts: Vec<_> = l.parts.iter().map(|p| (p.offset, p.size, p.kind)).collect();
    assert_eq!(
        parts,
        [(4, 4, PartKind::Member), (18, 6, PartKind::TailPadding)]
    );
    assert_eq!(l.waste(), 6);
    // Read as a value: the live variant's members, and what is always there.
    let mut bytes = [0u8; 24];
    bytes[0] = 12;
    bytes[4] = 1;
    bytes[12] = 7;
    let v = value::read(&d, l.ty, &bytes, Limits::default());
    let read: Vec<_> = v
        .children
        .iter()
        .map(|c| (c.name.as_str(), c.text.as_str()))
        .collect();
    assert_eq!(
        read[..3],
        [("always", "1"), ("listed", "7"), ("listed_too", "0")]
    );
}

/// Members that take no room (an empty structure, a flexible array) are not
/// ones whose size isn't known (a structure only declared, though its
/// declaration says a size).
#[test]
fn no_room_is_not_unknown() {
    let mut dies = Dies::default();
    let int = dies.basic("int", 4, SIGNED);
    let empty = dies.open_struct("Empty", 0);
    dies.end();
    let declared = dies.here();
    dies.0.push(DECLARED);
    dies.name("Declared");
    dies.uleb(0);
    let array = dies.here();
    dies.0.push(ARRAY);
    dies.0.extend_from_slice(&int.to_le_bytes());
    dies.0.push(NO_BOUND);
    dies.end();
    for (name, ty) in [("A", empty), ("B", array), ("C", declared)] {
        dies.open_struct(name, 8);
        dies.member("x", int, 0);
        dies.member("last", ty, 4);
        dies.end();
    }
    let file = dies.file();
    let d = DebugInfo::parse(&file).unwrap();
    for (name, incomplete) in [("Empty", false), ("A", false), ("B", false), ("C", true)] {
        let l = find(&d, name);
        assert_eq!(l.incomplete, incomplete, "{l:?}");
        assert_eq!(l.waste(), if name == "A" || name == "B" { 4 } else { 0 });
    }
    assert_eq!(d.type_size(TypeRef(u64::from(empty))), Some(0));
    assert_eq!(d.type_size(TypeRef(u64::from(declared))), None);
}

/// A Rust unit's types, named as Rust: a pointer by its own name, or by what
/// it points to; an array, and a slice. And a function kept as a member,
/// which is described as a pointer but takes no room.
#[test]
fn rust_units() {
    const POINTER: u8 = 15;
    const NAMED_POINTER: u8 = 16;
    const COUNTED: u8 = 17;
    // (The unit's language is in its abbreviation: DW_FORM_implicit_const.)
    let mut abbrevs = vec![1, 0x11, 1, 0x13, 0x21, 0x1C, 0, 0];
    abbrevs.extend_from_slice(&ABBREVS[5..ABBREVS.len() - 1]);
    abbrevs.extend([POINTER, 0x0F, 0, 0x49, 0x13, 0, 0]);
    abbrevs.extend([NAMED_POINTER, 0x0F, 0, 0x49, 0x13, 0x03, 0x08, 0, 0]);
    abbrevs.extend([COUNTED, 0x21, 0, 0x37, 0x0B, 0, 0, 0]);
    let mut dies = Dies::default();
    let int = dies.basic("u32", 4, UNSIGNED);
    let to = |dies: &mut Dies, code: u8, ty: u32| {
        let at = dies.here();
        dies.0.push(code);
        dies.0.extend_from_slice(&ty.to_le_bytes());
        at
    };
    let pointer = to(&mut dies, POINTER, int);
    let function = to(&mut dies, NAMED_POINTER, int);
    dies.name("fn(u32) -> u32");
    let array = to(&mut dies, ARRAY, int);
    dies.0.extend([COUNTED, 3]);
    dies.end();
    let slice = to(&mut dies, ARRAY, int);
    dies.0.push(NO_BOUND);
    dies.end();
    dies.open_struct("Map", 24);
    dies.member("kept", function, 0);
    dies.member("array", array, 8);
    dies.member("called", function, 24);
    dies.end();
    let data = |abbrevs: &[u8]| elf(&[(".debug_info", &unit(&dies.0)), (".debug_abbrev", abbrevs)]);
    let rust = data(&abbrevs);
    let d = DebugInfo::parse(&rust).unwrap();
    let name = |at: u32| d.type_name(TypeRef(u64::from(at)));
    assert_eq!(name(pointer), "*u32");
    assert_eq!(name(function), "fn(u32) -> u32");
    assert_eq!(name(array), "[u32; 3]");
    assert_eq!(name(slice), "[u32]");
    let l = find(&d, "Map");
    let sizes: Vec<_> = l.parts.iter().map(|p| (p.name.as_str(), p.size)).collect();
    assert_eq!(sizes, [("kept", 8), ("array", 12), ("", 4), ("called", 0)]);
    // (Another language's are C++'s.)
    abbrevs[5] = 0x04;
    let other = data(&abbrevs);
    let d = DebugInfo::parse(&other).unwrap();
    let name = |at: u32| d.type_name(TypeRef(u64::from(at)));
    assert_eq!(
        (name(pointer), name(array)),
        ("u32 *".into(), "u32[3]".into())
    );
}

/// Everything a type's layout is used for.
fn use_all(d: &DebugInfo<'_>) -> usize {
    let layouts = d.layouts().unwrap_or_default();
    for l in &layouts {
        let _ = (l.waste(), d.layout(l.ty));
        let _ = flat_fields(d, l.ty);
        for bytes in [[0u8; 64], [0xFF; 64]] {
            let limits = Limits {
                nodes: 200,
                ..Limits::default()
            };
            let _ = value::read(d, l.ty, &bytes, limits);
        }
        for part in &l.variant_parts {
            for v in &part.variants {
                let _ = part.selector_text(&v.selector);
            }
        }
    }
    layouts.len()
}

/// Discriminants that are nowhere, no member, or past the end; values and
/// lists cut short, or too wide; variants of the enum's own type, and
/// sharing a structure; offsets at the limits.
#[test]
fn damaged_variants() {
    let mut dies = Dies::default();
    let int = dies.basic("int", 4, UNSIGNED);
    // Its discriminant: nothing's; the enclosing structure; the end.
    let mut wrong = Vec::new();
    for (name, to) in [("A", u32::MAX), ("B", int), ("C", 0), ("D", 1 << 20)] {
        wrong.push(name);
        dies.open_struct(name, 8);
        dies.0.push(PART);
        dies.0.extend_from_slice(&to.to_le_bytes());
        dies.0.extend([VALUE, 1]);
        dies.member("x", int, 4);
        dies.end();
        dies.0.push(OTHERWISE);
        dies.end();
        dies.end();
        dies.end();
    }
    // Of itself, twice, and with one structure for two variants.
    let itself = dies.open_struct("Itself", 8);
    dies.0.push(PART_ALONE);
    let own = itself + 1 + 7 + 1 + 1 + 4 * (1 + 1 + 2 + 4 + 1 + 1) + 1;
    for ty in [itself, itself, own, own] {
        dies.0.push(OTHERWISE);
        dies.member("v", ty, 0);
        dies.end();
    }
    dies.end();
    assert_eq!(dies.here(), own);
    dies.open_struct("Own", 8);
    dies.member("y", int, 0);
    dies.end();
    dies.end();
    // Far away, and lists and values that can't be read.
    dies.open_struct("Far", u64::MAX);
    dies.open_part(0);
    dies.member("tag", int, u64::MAX);
    for block in [&[1u8, 5][..], &[0], &[9, 1], &[0x80; 30], &[]] {
        dies.open_block(LIST, block);
        dies.member("far", int, u64::MAX - 1);
        dies.end();
        dies.open_block(WIDE, block);
        dies.member("near", int, 1);
        dies.end();
    }
    dies.end();
    dies.end();
    // (And a virtual base placed after a member there.)
    dies.open_struct("Derived", 8);
    dies.member("far", int, u64::MAX - 1);
    dies.0.push(VIRTUAL_BASE);
    dies.0.extend_from_slice(&int.to_le_bytes());
    dies.0.push(1);
    dies.end();
    // Variants in variants, a long way down.
    dies.open_struct("Deep", 8);
    for _ in 0..3000 {
        dies.0.extend([PART_ALONE, OTHERWISE]);
        dies.member("z", int, 0);
    }
    for _ in 0..3000 {
        dies.end();
        dies.end();
    }
    dies.end();
    let file = dies.file();
    on_small_stack(move || {
        let d = DebugInfo::parse(&file).unwrap();
        assert!(use_all(&d) >= 7);
        for name in wrong {
            let l = find(&d, name);
            let part = &l.variant_parts[0];
            assert_eq!(part.discriminant, None, "{name}");
            // (The variants are there still, and what they use.)
            assert_eq!(part.variants[0].parts[0].offset, 4, "{name}");
            assert_eq!(l.waste(), 4, "{name}");
        }
        // The first with the structure has its members; for the next it is
        // a member as any other.
        let l = find(&d, "Itself");
        let names: Vec<_> = l.variant_parts[0]
            .variants
            .iter()
            .map(|v| v.parts[0].name.as_str())
            .collect();
        assert_eq!(names, ["v", "v", "y", "v"]);
        let l = find(&d, "Far");
        let last = l.variant_parts[0].variants.last().unwrap();
        assert_eq!(last.selector, Selector::Unrecorded);
        assert!(find(&d, "Deep").incomplete);
    });
}

fn rust_enums(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/rust")
        .join(name);
    std::fs::read(path).unwrap()
}

/// SAMPLE, read: each enum's live variant, and its members; from DWARF, and
/// from a PDB.
#[test]
fn rust_enum_values() {
    let linux = rust_enums("enums-x86_64-linux");
    read_sample(&linux, &linux);
    read_sample(
        &rust_enums("enums-x86_64-windows.dll"),
        &rust_enums("enums-x86_64-windows.pdb"),
    );
}

/// SAMPLE of the image `data`, by `debug`.
fn read_sample(data: &[u8], debug: &[u8]) {
    let d = DebugInfo::parse(debug).unwrap();
    let symbols = d.symbols().unwrap();
    let sample = symbols.iter().find(|s| s.name.ends_with("SAMPLE")).unwrap();
    let ty = TypeRef(sample.type_index);
    let image = turbonop_image::AnyImage::parse(data).unwrap();
    let section = image
        .sections()
        .iter()
        .find(|s| s.address <= sample.addr && sample.addr < s.address + s.file_size)
        .unwrap();
    let at = (section.file_offset + sample.addr - section.address) as usize;
    let size = d.type_size(ty).unwrap() as usize;
    let v = value::read(&d, ty, &data[at..at + size], Limits::default());
    let live = |v: &Value| -> (String, Vec<(String, String)>) {
        let members = v.children.iter().filter(|c| !c.name.is_empty());
        (
            v.text.clone(),
            members.map(|c| (c.name.clone(), c.text.clone())).collect(),
        )
    };
    for (name, variant, members) in [
        ("boxed", "None", &[][..]),
        ("text", "Some", &[("__0", "")]),
        ("no_text", "None", &[]),
        ("shape", "Rectangle", &[("width", "3"), ("height", "4")]),
        ("message", "Move", &[("x", "-1"), ("y", "5")]),
        ("color", "Blue (-4)", &[]),
        ("no_color", "None", &[]),
        ("signed", "Below", &[("__0", "9")]),
        ("wide", "High", &[("__0", "77")]),
        ("single", "Only", &[("__0", "6"), ("__1", "1")]),
        ("fallible", "Value", &[("__0", "8")]),
        ("sure", "Ok", &[("__0", "10")]),
        ("nested", "Some", &[("__0", "None")]),
        ("maybe_shape", "Some", &[("__0", "Dot")]),
    ] {
        let member = v.children.iter().find(|c| c.name == name).unwrap();
        let (text, have) = live(member);
        let have: Vec<_> = have.iter().map(|(n, t)| (n.as_str(), t.as_str())).collect();
        assert_eq!(
            (text.as_str(), have.as_slice()),
            (variant, members),
            "{name}"
        );
    }
}

/// The DWARF of rustc's enums damaged, a byte at a time: no panics.
#[test]
fn damaged_rust_enums() {
    let mut data = rust_enums("enums-x86_64-linux");
    let image = turbonop_image::AnyImage::parse(&data).unwrap();
    let places: Vec<_> = image
        .sections()
        .iter()
        .filter(|s| s.name == b".debug_info" || s.name == b".debug_abbrev")
        .map(|s| s.file_offset as usize..(s.file_offset + s.file_size) as usize)
        .collect();
    assert_eq!(places.len(), 2);
    drop(image);
    for at in places.into_iter().flat_map(|r| r.step_by(7)) {
        let was = data[at];
        for v in [0x00, 0xFF, was ^ 0x40] {
            data[at] = v;
            if let Ok(d) = DebugInfo::parse(&data) {
                use_all(&d);
            }
        }
        data[at] = was;
    }
}
