//! ReadyToRun images that .NET's own compiler compiled (testdata/clr/crossgen,
//! built by tools/clr/crossgen.cmd), against the maps it wrote of them: where
//! each method's native code is, how long it is, and whose.

use std::path::PathBuf;

use turbonop_clr::r2r::ReadyToRun;
use turbonop_clr::r2r::debug;
use turbonop_clr::r2r::exceptions::{Kind, clauses};
use turbonop_clr::r2r::names::Namer;
use turbonop_clr::{CliImage, Metadata};

fn testdata(name: &str) -> PathBuf {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    root.join("../../../testdata/clr/crossgen").join(name)
}

/// Where a method's native code is, its size, and its name.
type Entry = (u32, u32, String);

/// The map's lines but its header's, whose addresses start with `FFFFFF`.
/// Its names are those of the runtime's reflection: `Ns.Type+Inner::Name`,
/// with a type before, and the parameters', arguments substituted, after.
fn map(name: &str) -> Vec<Entry> {
    let text = std::fs::read_to_string(testdata(name)).unwrap();
    let hexadecimal = |s: &str| u32::from_str_radix(s, 16).unwrap();
    let lines = text.lines().filter(|l| !l.starts_with("FFFFFF"));
    let mut entries: Vec<Entry> = lines
        .map(|line| {
            let mut fields = line.splitn(3, ' ');
            let (rva, size) = (fields.next().unwrap(), fields.next().unwrap());
            let name = fields.next().unwrap();
            let end = name.find('(').unwrap();
            let start = name[..end].rfind(' ').map_or(0, |i| i + 1);
            (
                hexadecimal(rva),
                hexadecimal(size),
                name[start..end].replace('+', "/"),
            )
        })
        .collect();
    entries.sort();
    entries
}

/// The same, as `image`'s tables have it.
fn methods(image: &ReadyToRun<'_>, own: &Metadata<'_>) -> Vec<Entry> {
    let namer = Namer::new(image, Some(own));
    let mut entries: Vec<Entry> = image
        .methods()
        .iter()
        .map(|m| {
            let functions: Vec<_> = image.functions_of(m).collect();
            let start = functions[0].start;
            let end = functions.last().unwrap().end.unwrap();
            let name = namer
                .method_parts(&m.method)
                .unwrap_or_else(|| panic!("{:?}", m.method));
            // Every piece of it is in it.
            for b in debug::bounds(image, m.functions.start).unwrap() {
                assert!(b.native <= end - start);
            }
            (start, end - start, format!("{}::{}", name.owner, name.name))
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn each_machine_and_system() {
    for (name, target) in [
        ("x64-windows", ("x64", None)),
        ("x86-windows", ("x86", None)),
        ("arm64-windows", ("arm64", None)),
        ("x64-linux", ("x64", Some("Linux"))),
        ("arm-linux", ("arm", Some("Linux"))),
        ("arm64-osx", ("arm64", Some("macOS"))),
    ] {
        let data = std::fs::read(testdata(&format!("{name}.dll"))).unwrap();
        let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
        let image = cli.native_image().unwrap().unwrap();
        assert_eq!(image.problems(), [], "{name}");
        assert!(!image.is_composite(), "{name}");
        let (machine, system) = image.target();
        assert_eq!((machine.short_name(), system), target, "{name}");
        let theirs = map(&format!("{name}.map"));
        assert_eq!(theirs.len(), 6);
        assert_eq!(methods(&image, cli.metadata()), theirs, "{name}");
        let namer = Namer::new(&image, Some(cli.metadata()));
        for m in image.methods() {
            for (section, cell) in image.fixups(m).unwrap() {
                assert!(cell < image.imports()[section as usize].cells());
            }
        }
        for c in image.cells() {
            let text = namer.fixup(&c.fixup.unwrap());
            assert!(!text.contains("0x0"), "{name}: {text}");
        }
    }
}

#[test]
fn a_composite_image() {
    let read = |name: &str| std::fs::read(testdata(&format!("composite/{name}"))).unwrap();
    let data = read("composite.r2r.dll");
    let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
    let mut image = cli.native_image().unwrap().unwrap();
    assert_eq!(image.problems(), []);
    assert!(image.is_composite());
    assert_eq!(image.component_names(), ["Compiled", "Extra"]);

    // By itself, it says which assembly's each method is, and its token.
    let namer = Namer::new(&image, Some(cli.metadata()));
    let names: Vec<String> = image
        .methods()
        .iter()
        .map(|m| namer.method(&m.method))
        .collect();
    assert_eq!(names[0], "[Compiled]0x06000001");
    assert_eq!(names[5], "[Extra]0x06000001");

    // With the assemblies, their names.
    let files = [read("Compiled.dll"), read("Extra.dll")];
    let metadata = |i: usize| {
        let cli = CliImage::parse_bytes(&files[i]).unwrap().unwrap();
        // (Its own native code is all in the composite image.)
        let own = cli.native_image().unwrap().unwrap();
        assert_eq!(own.owner().as_deref(), Some("composite.r2r.dll"));
        assert_eq!(own.methods().len(), 0);
        Metadata::parse(cli.metadata().data()).unwrap()
    };
    assert!(!image.name_component(0, metadata(1)));
    assert!(!image.name_component(2, metadata(1)));
    assert!(image.name_component(0, metadata(0)));
    assert!(image.name_component(1, metadata(1)));
    let theirs = map("composite/composite.map");
    assert_eq!(theirs.len(), 10);
    assert_eq!(methods(&image, cli.metadata()), theirs);
}

/// Each method's exception handlers, as its C# (tools/clr/Handlers.cs) has
/// them. A handler, and a filter, is a function of its own, which begins
/// where the function table says that one of the method's does.
#[test]
fn exception_clauses() {
    for name in ["x64-windows", "x86-windows", "arm64-osx"] {
        let data = std::fs::read(testdata(&format!("handlers/{name}.dll"))).unwrap();
        let cli = CliImage::parse_bytes(&data).unwrap().unwrap();
        let image = cli.native_image().unwrap().unwrap();
        let namer = Namer::new(&image, Some(cli.metadata()));
        let mut found = Vec::new();
        for m in image.methods() {
            let functions: Vec<_> = image.functions_of(m).collect();
            let start = functions[0].start;
            let starts: Vec<u32> = functions.iter().map(|f| f.start - start).collect();
            let end = functions.last().unwrap().end.unwrap() - start;
            for c in clauses(&image, m).unwrap() {
                assert!(starts[1..].contains(&c.handler.start), "{name}: {c:?}");
                assert!(c.block.start < c.block.end && c.block.end <= end);
                assert!(c.handler.start < c.handler.end && c.handler.end <= end);
                let handled = match c.kind {
                    Kind::Filter(at) => {
                        assert!(starts[1..].contains(&at), "{name}: {c:?}");
                        "filter".into()
                    }
                    kind => namer.handled(&m.method, kind),
                };
                if !c.repeated {
                    let method = namer.method_parts(&m.method).unwrap().name;
                    found.push(format!("{method}: {handled}"));
                }
            }
        }
        assert_eq!(
            found,
            [
                "Caught: catch [System.Runtime]System.FormatException",
                "Caught: catch Handlers.Refused",
                "Filtered: filter",
                // (The compiler gave the way on without an exception a copy of
                // the handler, and left it for one alone.)
                "Finished: fault",
                "Nested: finally",
                "Nested: catch Handlers.Refused",
            ],
            "{name}"
        );
    }
}
