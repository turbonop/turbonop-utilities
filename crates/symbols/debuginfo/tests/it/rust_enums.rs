//! Rust's types from a PDB, its enums first, where rustc describes them as unions: the same
//! program's (tools/rust/enums.rs) laid out as from its DWARF, unions that
//! only look like enums, and damaged ones.

#![allow(clippy::cast_possible_truncation, reason = "small test data")]

use std::collections::BTreeSet;

use turbonop_codeview::types::leaf::{LF_FIELDLIST, LF_MEMBER, LF_STRUCTURE, LF_UNION};
use turbonop_debuginfo::layout::{Layout, Selector, VariantPart, flat_fields};
use turbonop_debuginfo::{DebugInfo, TypeRef, TypeSpelling};

use crate::hostile_pdb::pdb;

fn read(name: &str) -> Vec<u8> {
    let path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/rust")
        .join(name);
    std::fs::read(path).unwrap()
}

fn find<'a>(layouts: &'a [Layout], name: &str) -> &'a Layout {
    let found = layouts.iter().find(|l| l.name == name);
    found.unwrap_or_else(|| panic!("no {name}"))
}

/// The values a discriminant's variants begin and end at, and those beside
/// them.
fn interesting(part: &VariantPart) -> Vec<u128> {
    let mut values = vec![0, 1, u128::MAX];
    for v in &part.variants {
        if let Selector::Values(ranges) = &v.selector {
            for r in ranges {
                for x in [r.first, r.last] {
                    values.extend([x.wrapping_sub(1), x, x.wrapping_add(1)]);
                }
            }
        }
    }
    let mask = match part.discriminant.as_ref().map(|d| d.size) {
        Some(size @ 1..16) => (1 << (size * 8)) - 1,
        _ => u128::MAX,
    };
    values.iter().map(|v| v & mask).collect()
}

/// The enums of one program, from its PDB and from its DWARF: their sizes,
/// waste, discriminants, variants, and fields are the same, and the same
/// variant is live for a value (where the PDB says; it says less of a value
/// no variant has).
#[test]
fn a_pdb_and_dwarf_agree() {
    let (windows, linux) = (read("enums-x86_64-windows.pdb"), read("enums-x86_64-linux"));
    let windows = DebugInfo::parse(&windows).unwrap();
    let linux = DebugInfo::parse(&linux).unwrap();
    let (from_pdb, from_dwarf) = (windows.layouts().unwrap(), linux.layouts().unwrap());
    let mut signed = 0;
    for (theirs, ours) in [
        ("enum2$<enums::Shape>", "enums::Shape"),
        ("enum2$<enums::Message>", "enums::Message"),
        ("enum2$<enums::Signed>", "enums::Signed"),
        ("enum2$<enums::Wide>", "enums::Wide"),
        ("enum2$<enums::Single>", "enums::Single"),
        ("enum2$<enums::Fallible>", "enums::Fallible"),
        (
            "enum2$<core::option::Option<alloc::string::String> >",
            "core::option::Option<alloc::string::String>",
        ),
        (
            "enum2$<core::option::Option<alloc::boxed::Box<u32,alloc::alloc::Global> > >",
            "core::option::Option<alloc::boxed::Box<u32, alloc::alloc::Global>>",
        ),
        (
            "enum2$<core::option::Option<enum2$<core::option::Option<bool> > > >",
            "core::option::Option<core::option::Option<bool>>",
        ),
        (
            "enum2$<core::option::Option<enum2$<enums::Shape> > >",
            "core::option::Option<enums::Shape>",
        ),
        (
            "enum2$<core::option::Option<enums::Color> >",
            "core::option::Option<enums::Color>",
        ),
        (
            "enum2$<core::result::Result<u32,never$> >",
            "core::result::Result<u32, !>",
        ),
        (
            "enum2$<enums::wait::async_fn_env$0>",
            "enums::wait::{async_fn_env#0}",
        ),
    ] {
        let (p, d) = (find(&from_pdb, ours), find(&from_dwarf, ours));
        assert_eq!((p.recorded_name(), d.recorded_name()), (theirs, ours));
        assert_eq!((p.size, p.union, p.incomplete), (d.size, false, false));
        assert_eq!(p.waste(), d.waste(), "{ours}: {p:#?}");
        let places = |l: &Layout| -> Vec<(u64, u64, _)> {
            l.parts.iter().map(|p| (p.offset, p.size, p.kind)).collect()
        };
        assert_eq!(places(p), places(d), "{ours}");
        let ([p], [d]) = (p.variant_parts.as_slice(), d.variant_parts.as_slice()) else {
            panic!("{ours}");
        };
        let tag = |v: &VariantPart| v.discriminant.as_ref().map(|d| (d.offset, d.size));
        assert_eq!(tag(p), tag(d), "{ours}");
        assert_eq!(p.signed, d.signed, "{ours}");
        signed += usize::from(p.signed);
        // (rustc leaves variants that can't be out of a PDB's enum with no
        // tag.)
        let left_out = |v: &&turbonop_debuginfo::layout::Variant| {
            v.uninhabited
                && p.discriminant.is_none()
                && !p.variants.iter().any(|x| x.name == v.name)
        };
        let variants: Vec<_> = d.variants.iter().filter(|v| !left_out(v)).collect();
        assert_eq!(p.variants.len(), variants.len(), "{ours}");
        for (x, y) in p.variants.iter().zip(variants) {
            assert_eq!((&x.name, x.uninhabited), (&y.name, y.uninhabited), "{ours}");
            let fields = |v: &turbonop_debuginfo::layout::Variant| -> Vec<_> {
                let parts = v.parts.iter();
                parts.map(|p| (p.name.clone(), p.offset, p.size)).collect()
            };
            assert_eq!(fields(x), fields(y), "{ours}::{}", x.name);
        }
        if p.discriminant.is_none() {
            assert_eq!(p.live(None).map(|v| &v.name), d.live(None).map(|v| &v.name));
            continue;
        }
        let mut seen = BTreeSet::new();
        for value in interesting(p) {
            if let Some(v) = p.live(Some(value)) {
                let other = d.live(Some(value)).map(|v| v.name.as_str());
                assert_eq!(other, Some(v.name.as_str()), "{ours} {value:#x}");
                seen.insert(&v.name);
            }
        }
        assert_eq!(seen.len(), p.variants.len(), "{ours}: every one is live");
    }
    assert_eq!(signed, 1);
    // As many enums in all, and none of the structures that only describe
    // variants.
    let enums = |all: &[Layout]| all.iter().filter(|l| !l.variant_parts.is_empty()).count();
    assert!(enums(&from_pdb) >= 13);
    for l in &from_pdb {
        assert!(!l.recorded_name().contains(">::"), "{}", l.name);
        assert!(!l.union && !l.incomplete, "{}", l.name);
    }
}

/// `ours` (from DWARF), as a PDB can say it: it has no `usize`, nor which
/// kind of pointer one is.
fn as_a_pdb_says(ours: &str) -> String {
    let ours = ours.replace("usize", "u64").replace("unsafe ", "");
    let boxed = |s: &str| {
        Some(
            s.strip_prefix("alloc::boxed::Box<")?
                .split(',')
                .next()?
                .into(),
        )
    };
    if ours.starts_with("fn(") {
        return ours.replace("*const ", "*");
    }
    let unsized_ = ["str", "dyn ", "(dyn "];
    let pointers = ["&mut ", "&", "*const ", "*mut "];
    match pointers.iter().find_map(|p| ours.strip_prefix(p)) {
        // (Those of a type with no size of its own are structures, which
        // have names.)
        Some(to)
            if !unsized_.iter().any(|u| to.starts_with(u))
                && (!to.starts_with('[') || to.contains("; ")) =>
        {
            format!("*{}", as_a_pdb_says(to))
        }
        _ => boxed(&ours).map_or(ours.clone(), |to: String| format!("*{to}")),
    }
}

/// Every type both builds have, by its name in Rust: members' types' names
/// too, but for what a PDB doesn't say.
#[test]
fn names_agree() {
    let (windows, linux) = (read("enums-x86_64-windows.pdb"), read("enums-x86_64-linux"));
    let windows = DebugInfo::parse(&windows).unwrap();
    let linux = DebugInfo::parse(&linux).unwrap();
    let from_dwarf = linux.layouts().unwrap();
    let from_pdb = windows.layouts().unwrap();
    assert_eq!(from_pdb.len(), 50);
    let (mut compared, mut only) = (0, Vec::new());
    for l in &from_pdb {
        assert!(!l.name.contains('$'), "{}", l.name);
        assert_eq!(l.spelling, TypeSpelling::Rust);
        assert_eq!(windows.type_name(l.ty), l.name);
        let Some(d) = from_dwarf.iter().find(|d| d.name == l.name) else {
            only.push(l.name.as_str());
            continue;
        };
        assert_eq!(d.spelling, TypeSpelling::Rust);
        let (p, d) = (windows.layout(l.ty).unwrap(), linux.layout(d.ty).unwrap());
        let parts = |l: &Layout| -> Vec<(u64, String, String)> {
            let variants = l.variant_parts.iter().flat_map(|v| {
                let of_variants = v.variants.iter().flat_map(|v| &v.parts);
                v.discriminant.iter().chain(of_variants)
            });
            let all = l.parts.iter().chain(variants);
            all.map(|p| (p.offset, p.name.clone(), p.type_name.clone()))
                .collect()
        };
        let (mut p, mut d) = (parts(&p), parts(&d));
        for (_, _, ty) in &mut d {
            *ty = as_a_pdb_says(ty);
        }
        // (A coroutine's discriminant has a name in DWARF.)
        for (_, name, _) in &mut d {
            if name == "__state" {
                name.clear();
            }
        }
        // (`Err`'s, of a `Result<u32, !>`, isn't in the PDB; and a 16-byte
        // discriminant has no type there.)
        if l.name == "core::result::Result<u32, !>" {
            d.retain(|p| p.2 != "!");
        }
        if l.name == "enums::Wide" {
            d[1].2.clear();
        }
        p.sort();
        d.sort();
        assert_eq!(p, d, "{}", l.name);
        compared += p.len();
    }
    assert!(compared > 80, "{compared}");
    // (Those of a panic only Windows' code has; and `()` has no structure in
    // DWARF.)
    only.sort_unstable();
    assert_eq!(
        only,
        [
            "()",
            "*const str",
            "core::marker::PhantomData<&str>",
            "core::panic::location::Location",
            "core::ptr::non_null::NonNull<str>",
        ]
    );
}

/// The fields a disassembly names: a variant's, by its name.
#[test]
fn fields_of_variants() {
    for (file, name) in [
        ("enums-x86_64-windows.pdb", "enums::Shape"),
        ("enums-x86_64-linux", "enums::Shape"),
    ] {
        let data = read(file);
        let d = DebugInfo::parse(&data).unwrap();
        let layouts = d.layouts().unwrap();
        let fields = flat_fields(&d, find(&layouts, name).ty);
        let fields: Vec<_> = fields
            .iter()
            .map(|f| (f.name.as_str(), f.offset, f.size))
            .collect();
        assert_eq!(
            fields,
            [
                ("discriminant", 0, 1),
                ("Circle.__0", 8, 8),
                ("Dot.__0", 1, 1),
                ("Rectangle.width", 4, 4),
                ("Rectangle.height", 8, 4),
            ],
            "{file}"
        );
    }
}

/// A member of a field list.
fn member(ty: u32, offset: u16, name: &str) -> Vec<u8> {
    let mut m = LF_MEMBER.to_le_bytes().to_vec();
    m.extend_from_slice(&3u16.to_le_bytes());
    m.extend_from_slice(&ty.to_le_bytes());
    m.extend_from_slice(&offset.to_le_bytes());
    m.extend_from_slice(name.as_bytes());
    m.push(0);
    while !m.len().is_multiple_of(4) {
        m.push(0xF0 | (4 - m.len() % 4) as u8);
    }
    m
}

fn structure(list: u32, size: u16, name: &str) -> (u16, Vec<u8>) {
    let mut s = vec![0; 4];
    for ti in [list, 0, 0] {
        s.extend_from_slice(&ti.to_le_bytes());
    }
    s.extend_from_slice(&size.to_le_bytes());
    s.extend_from_slice(name.as_bytes());
    s.push(0);
    (LF_STRUCTURE, s)
}

fn union(list: u32, size: u16, name: &str) -> (u16, Vec<u8>) {
    let mut s = vec![0; 4];
    s.extend_from_slice(&list.to_le_bytes());
    s.extend_from_slice(&size.to_le_bytes());
    s.extend_from_slice(name.as_bytes());
    s.push(0);
    (LF_UNION, s)
}

/// The layout of the union `enum2$<E>` with `members`, beside a variant's
/// structures as rustc writes them (0x1001: named `fields`, a `u32`; 0x1003:
/// `around`, with it as `value`).
fn enum_of(members: &[Vec<u8>], fields: &str, around: &str) -> Layout {
    let records = [
        (LF_FIELDLIST, member(0x75, 4, "__0")),
        structure(0x1000, 8, fields),
        (LF_FIELDLIST, member(0x1001, 0, "value")),
        structure(0x1002, 8, around),
        (LF_FIELDLIST, members.concat()),
        union(0x1004, 8, "enum2$<E>"),
    ];
    let data = pdb(&records);
    let d = DebugInfo::parse(&data).unwrap();
    let layouts = d.layouts().unwrap();
    let l = find(&layouts, "enum2$<E>");
    assert_eq!(l.variant_parts.is_empty(), l.union);
    // The variant's structures are listed if they are only structures.
    assert_eq!(layouts.len(), if l.union { 3 } else { 1 });
    d.layout(TypeRef(0x1005)).unwrap()
}

/// Unions named as enums are, but with something rustc doesn't write, are
/// the unions they say they are.
#[test]
fn unions_that_are_no_enums() {
    let (fields, around) = ("enum2$<E>::A", "enum2$<E>::Variant0");
    let v = |name| member(0x1003, 0, name);
    let tag = |name, ty, offset| member(ty, offset, name);
    // As rustc writes it, but for the values it is live for, which are
    // nowhere.
    let l = enum_of(&[v("variant0"), tag("tag", 0x13, 0)], fields, around);
    let [part] = l.variant_parts.as_slice() else {
        panic!("{l:?}");
    };
    assert!(part.signed);
    assert_eq!(part.variants[0].name, "A");
    assert_eq!(part.variants[0].selector, Selector::Unrecorded);
    assert_eq!(part.variants[0].parts[0].type_name, "unsigned int");
    let l = enum_of(&[v("variant0")], fields, around);
    assert_eq!(l.variant_parts[0].variants[0].selector, Selector::Always);
    assert_eq!(l.waste(), 4);
    let far = [tag("tag128_lo", 0x23, 0), tag("tag128_hi", 0x23, 8)];
    let l = enum_of(&[&[v("variant0")], &far[..]].concat(), fields, around);
    let discriminant = l.variant_parts[0].discriminant.as_ref().unwrap();
    assert_eq!((discriminant.offset, discriminant.size), (0, 16));
    for members in [
        vec![],
        vec![tag("tag", 0x13, 0)],
        vec![v("variant0"), tag("other", 0x13, 0)],
        vec![v("variant0"), v("variant0")],
        vec![v("variant1")],
        vec![v("variant")],
        vec![v("variant99999999999")],
        vec![member(0x1003, 4, "variant0")],
        vec![member(0x75, 0, "variant0")],
        vec![member(0x1005, 0, "variant0")],
        vec![v("variant0"), tag("tag", 0x78, 0)],
        vec![v("variant0"), tag("tag", 0, 0)],
        vec![v("variant0"), tag("tag", 0x13, 0), tag("tag", 0x13, 0)],
        vec![v("variant0"), far[0].clone()],
        vec![v("variant0"), far[1].clone()],
        vec![v("variant0"), tag("tag", 0x13, 0), far[0].clone()],
        vec![v("variant0"), far[0].clone(), tag("tag128_hi", 0x23, 12)],
    ] {
        assert!(enum_of(&members, fields, around).union, "{members:?}");
    }
    for (fields, around) in [
        ("A", around),
        ("enum2$<F>::A", around),
        (fields, "Variant0"),
        (fields, "enum2$<E>::Variant1"),
        (fields, "enum2$<E>::variant0"),
    ] {
        let l = enum_of(&[v("variant0")], fields, around);
        assert!(l.union, "{fields} {around}");
    }
}

/// The PDB of rustc's enums with its type and symbol records damaged: no
/// panics.
#[test]
fn damaged_pdb() {
    let mut data = read("enums-x86_64-windows.pdb");
    for at in (4096..data.len()).step_by(211) {
        let was = data[at];
        for v in [0x00, 0xFF, was ^ 0x40] {
            data[at] = v;
            if let Ok(d) = DebugInfo::parse(&data) {
                for l in d.layouts().unwrap_or_default() {
                    let _ = (l.waste(), d.layout(l.ty), flat_fields(&d, l.ty));
                }
            }
        }
        data[at] = was;
    }
}
