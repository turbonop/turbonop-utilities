//! `testdata/clr/aot/Ahead.exe`, compiled by .NET 9, compared with its PDB,
//! which has the compiler's own names of everything, and with what the
//! compiler listed as it wrote the metadata (`--metadatalog`; its counts,
//! as constants here).

use std::collections::{BTreeMap, BTreeSet};

use turbonop_image::AnyImage;
use turbonop_native_aot::{Element, NativeAot, Runtime, Type, mangled_type, section};

fn testdata(name: &str) -> Vec<u8> {
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../testdata/clr/aot/");
    std::fs::read(format!("{root}{name}")).unwrap()
}

/// Every public of the PDB's, by address.
fn publics() -> BTreeMap<u64, Vec<String>> {
    let data = testdata("Ahead.pdb");
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let sections = pdb.sections().unwrap();
    let mut out: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    for at in pdb.publics().unwrap().address_map() {
        let record = turbonop_pdb::gsi::symbol_at(pdb.symbol_records(), at.get()).unwrap();
        if let Ok(turbonop_codeview::Symbol::Public {
            segment,
            offset,
            name,
            ..
        }) = record.parse()
        {
            let Some(section) = sections.get(usize::from(segment).wrapping_sub(1)) else {
                continue;
            };
            let address = u64::from(section.0) + u64::from(offset);
            let name = String::from_utf8_lossy(name).into_owned();
            out.entry(address).or_default().push(name);
        }
    }
    out
}

#[test]
fn the_header() {
    let data = testdata("Ahead.exe");
    let image = AnyImage::parse(&data).unwrap();
    let program = NativeAot::find(&image).unwrap();
    assert!(program.problems().is_empty(), "{:?}", program.problems());
    assert_eq!(program.runtime(), Some(Runtime::Net9));
    let header = program.header();
    assert_eq!((header.major_version, header.minor_version), (10, 1));
    let publics = publics();
    let named = |address: u64, name: &str| {
        let there = publics.get(&address);
        assert!(
            there.is_some_and(|all| all.iter().any(|n| n == name)),
            "{name}: {address:#x} is {there:?}"
        );
    };
    named(header.address, "__ReadyToRunHeader");
    for (id, name) in [
        (section::EMBEDDED_METADATA, "__embedded_metadata"),
        (section::TYPE_MAP, "__type_to_metadata_map"),
        (section::ARRAY_MAP, "__array_type_map"),
        (section::INVOKE_MAP, "__method_to_entrypoint_map"),
        (section::GENERICS_HASHTABLE, "__generic_types_hashtable"),
        (section::DEHYDRATED_DATA, "__dehydrated_data"),
        (section::NATIVE_LAYOUT_INFO, "__nativelayoutinfo"),
        (
            section::STACK_TRACE_METHOD_MAP,
            "_stacktrace_methodRVA_to_token_mapping",
        ),
        (
            section::COMMON_FIXUPS_TABLE,
            "__external_CommonFixupsTable_references",
        ),
    ] {
        named(header.section(id).unwrap().address, name);
    }
    // Assemblies aren't found in a program of another language.
    let other = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../testdata/mingw/program.exe"
    ));
    let other = other.unwrap();
    assert!(NativeAot::find(&AnyImage::parse(&other).unwrap()).is_none());
}

/// How many of each record the compiler listed.
#[test]
fn the_metadata() {
    let data = testdata("Ahead.exe");
    let program = NativeAot::find(&AnyImage::parse(&data).unwrap()).unwrap();
    let assemblies = program.assemblies().unwrap();
    let names: Vec<(&str, u32)> = assemblies
        .iter()
        .map(|a| (a.name.as_str(), a.version[0]))
        .collect();
    assert_eq!(
        names,
        [
            ("Ahead", 0),
            ("System.Private.CoreLib", 9),
            ("System.Console", 9),
            ("System.Private.Reflection.Execution", 9),
            ("System.Private.StackTraceMetadata", 9),
            ("System.Private.TypeLoader", 9),
        ]
    );
    assert_eq!(assemblies.iter().map(|a| a.types).sum::<usize>(), 513);
    assert_eq!(assemblies.iter().map(|a| a.fields).sum::<usize>(), 115);
    // The members that are kept of an enumeration's.
    let metadata = program.metadata().unwrap();
    let mut constants = Vec::new();
    for scope in metadata.scopes().unwrap() {
        let scope = metadata.record(scope).unwrap();
        metadata
            .for_each_type(&scope, &mut |handle, ty| {
                if metadata.type_name(handle) != "Shapes.Color" {
                    return;
                }
                for &field in &ty.fields {
                    let f: turbonop_native_aot::metadata::FieldDefinition =
                        metadata.record(field).unwrap();
                    let value = metadata.constant(f.default_value).unwrap();
                    constants.push(format!("{}={value}", metadata.text(f.name).unwrap()));
                }
            })
            .unwrap();
    }
    assert_eq!(constants, ["Red=0", "Green=5", "Blue=6"]);
}

/// Each function that the image names is where the compiler's symbol of that
/// name is, and all of the compiler's methods are named.
#[test]
fn functions_are_the_compilers() {
    let data = testdata("Ahead.exe");
    let program = NativeAot::find(&AnyImage::parse(&data).unwrap()).unwrap();
    let publics = publics();
    let functions = program.functions();
    for f in functions {
        let names = publics.get(&f.address);
        let names = names.unwrap_or_else(|| panic!("{:#x} {}", f.address, f.name));
        let owner = f
            .owner
            .as_ref()
            .unwrap_or_else(|| panic!("{} {names:?}", f.name));
        let owner = mangled_type(owner);
        let method = f
            .name
            .name
            .replace(|c: char| !c.is_ascii_alphanumeric(), "_");
        // (An instance of a generic type has its arguments after its name.)
        assert!(
            names.iter().any(|n| {
                let rest = n.strip_prefix(&owner);
                rest.is_some_and(|r| r.starts_with("__") || r.starts_with(['<', '_']))
                    && n.contains(&format!("__{method}"))
            }),
            "{:#x} {} is {names:?}",
            f.address,
            f.name
        );
    }
    let at: BTreeSet<u64> = functions.iter().map(|f| f.address).collect();
    let ours =
        |f: &turbonop_native_aot::Function| f.owner.as_ref().is_some_and(|o| o.assembly == "Ahead");
    let ours: Vec<String> = functions
        .iter()
        .filter(|f| ours(f))
        .map(|f| f.name.to_string())
        .collect();
    for name in [
        "Program::Main(string[])",
        "Program::Exported(int32)",
        "Program/<>c::<Main>b__6_1()",
        "Shapes.Shape::ToString()",
        "Shapes.Rectangle/Square::get_Name()",
        "Containers.Stack`1::Push(!0)",
        "Containers.Algorithms::Largest<T>(!!0[])",
    ] {
        assert!(ours.iter().any(|n| n == name), "{name}: {ours:?}");
    }
    // Every method of the program's own assembly.
    let mut unnamed = Vec::new();
    let code = at.first().unwrap()..=at.last().unwrap();
    for (address, names) in publics.range(code) {
        let ours = names.iter().find(|n| {
            let owner = n.strip_prefix("Ahead_").and_then(|n| n.split_once("__"));
            // (What starts the program is of no method.)
            owner.is_some() && !n.starts_with("Ahead__Module___")
        });
        unnamed.extend(ours.filter(|_| !at.contains(address)));
    }
    assert_eq!(unnamed, Vec::<&String>::new());
}

/// What a signature's own names for types are the compiler's of.
const PRIMITIVES: [(&str, &str); 17] = [
    ("bool", "Bool"),
    ("char", "Char"),
    ("int8", "Int8"),
    ("uint8", "UInt8"),
    ("int16", "Int16"),
    ("uint16", "UInt16"),
    ("int32", "Int32"),
    ("uint32", "UInt32"),
    ("int64", "Int64"),
    ("uint64", "UInt64"),
    ("native int", "IntPtr"),
    ("native uint", "UIntPtr"),
    ("float32", "Single"),
    ("float64", "Double"),
    ("string", "String"),
    ("object", "Object"),
    ("void", "S_P_CoreLib_System_Void"),
];

/// How the compiler may call the type named `name`, one of `types` or made
/// of them: more than one assembly can have one.
fn mangled(types: &[Type], name: &str) -> Vec<String> {
    let wrapped = |suffix: &str, before: &str, after: &str| -> Option<Vec<String>> {
        let inner = mangled(types, name.strip_suffix(suffix)?);
        Some(
            inner
                .iter()
                .map(|n| format!("{before}{n}{after}"))
                .collect(),
        )
    };
    let whole = wrapped("[]", "__Array<", ">").or_else(|| wrapped("*", "", "<Pointer>"));
    if let Some(whole) = whole {
        return whole;
    }
    // (The `<` of the `>` it ends with, but not a name's of the C# compiler's,
    // `<>c`.)
    let mut depth = 0;
    let open = name.char_indices().rev().find(|&(_, c)| {
        depth += i32::from(c == '>') - i32::from(c == '<');
        depth == 0
    });
    let open = open.map(|o| o.0).filter(|&i| i > 0 && name.ends_with('>'));
    if let Some(open) = open {
        let mut arguments = vec![String::new()];
        let (mut depth, mut from) = (0, open + 1);
        let mut add = |argument: &str| {
            let its = mangled(types, argument);
            arguments = arguments
                .iter()
                .flat_map(|a| {
                    let glue = if a.is_empty() { "" } else { "__" };
                    its.iter().map(move |i| format!("{a}{glue}{i}"))
                })
                .collect();
        };
        for (i, c) in name.char_indices().skip(open + 1) {
            match c {
                '<' | '[' => depth += 1,
                '>' | ']' if i + 1 < name.len() => depth -= 1,
                ',' if depth == 0 => {
                    add(&name[from..i]);
                    from = i + 2;
                }
                _ => {}
            }
        }
        add(&name[from..name.len() - 1]);
        let generic = mangled(types, &name[..open]);
        return generic
            .iter()
            .flat_map(|g| arguments.iter().map(move |a| format!("{g}<{a}>")))
            .collect();
    }
    if let Some((_, theirs)) = PRIMITIVES.iter().find(|p| p.0 == name) {
        return vec![(*theirs).to_string()];
    }
    let known = types.iter().filter(|t| t.name.as_deref() == Some(name));
    known
        .filter_map(|t| t.identity.as_ref())
        .map(mangled_type)
        .collect()
}

/// Each method table is where the compiler's symbol of its type's is, ends
/// before the next, and nearly all are found.
#[test]
fn method_tables_are_the_compilers() {
    let data = testdata("Ahead.exe");
    let program = NativeAot::find(&AnyImage::parse(&data).unwrap()).unwrap();
    let publics = publics();
    let types = program.types();
    let mut unnamed = 0;
    for t in types {
        let table = &t.table;
        let Some(name) = t.name.as_deref() else {
            unnamed += 1;
            continue;
        };
        let mangled = mangled(types, name);
        let there = &publics[&table.address];
        assert!(
            there.iter().any(|n| {
                let n = n.strip_prefix("??_7").and_then(|n| n.strip_suffix("@@6B@"));
                n.is_some_and(|n| {
                    mangled
                        .iter()
                        .any(|m| m == n.strip_prefix("Boxed_").unwrap_or(n))
                })
            }),
            "{:#x} {name} is {mangled:?}, not {there:?}",
            table.address
        );
        // (The next symbol is no sooner than its end.)
        let next = publics.range(table.address + 1..).next();
        assert!(next.is_none_or(|(&at, _)| at >= table.end), "{name}");
    }
    let (start, end) = program.hydrated().unwrap();
    let theirs = publics.range(start..end);
    let theirs = theirs.filter(|(_, names)| names.iter().any(|n| n.starts_with("??_7")));
    // The others are of types that only the code refers to, and of instances
    // whose arguments are references of any type. One without a name is only
    // another's base.
    assert_eq!((types.len(), theirs.count(), unnamed), (796, 813, 1));

    let ty = |name: &str| {
        let found = types.iter().find(|t| t.name.as_deref() == Some(name));
        &found.unwrap_or_else(|| panic!("{name}")).table
    };
    let of = |address: Option<u64>| program.type_at(address.unwrap()).unwrap().name.clone();
    let square = ty("Shapes.Rectangle/Square");
    assert_eq!(square.element, Element::Class);
    assert_eq!(of(square.related).as_deref(), Some("Shapes.Rectangle"));
    // Two doubles, a method table's pointer, and the object's header.
    assert_eq!(square.base_size, 32);
    let interfaces: Vec<_> = square.interfaces.iter().map(|&i| of(i)).collect();
    assert_eq!(interfaces, [Some("Shapes.IShape".to_string())]);
    assert_eq!(ty("Shapes.IShape[]").component_size(), Some(8));
}

/// The strings that the program loads are all there.
#[test]
fn string_literals() {
    let data = testdata("Ahead.exe");
    let program = NativeAot::find(&AnyImage::parse(&data).unwrap()).unwrap();
    let objects = program.frozen_objects();
    let publics = publics();
    for o in &objects {
        assert!(publics.contains_key(&o.address), "{o:x?}");
    }
    let region = program.header().section(section::FROZEN_OBJECT_REGION);
    let region = region.unwrap();
    let end = region.address + region.size.unwrap();
    // (Up to the null that ends them.)
    assert!(end - objects.last().unwrap().end < 16);
    let strings: Vec<String> = objects.iter().filter_map(|o| program.string(o)).collect();
    for text in ["circle", "rectangle", "square", " of ", "empty", "one"] {
        assert!(strings.contains(&format!("\"{text}\"")), "{text}");
    }
    // Each literal has a symbol of its own.
    let literals = publics
        .range(region.address..end)
        .filter(|(_, names)| names.iter().any(|n| n.starts_with("__Str_")));
    assert_eq!(strings.len(), literals.count());
}
