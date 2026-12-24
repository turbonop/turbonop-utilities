//! `hexcavator types` end to end, over the type layout test program
//! (tools/types: one structure for each kind of part and hole).

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/types")
        .join(name)
}

fn hexcavator(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("types")
        .args(args)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

fn layout(name: &str) -> String {
    let exe = fixture("types.exe");
    let (code, out, err) = hexcavator(&["-layout", name, exe.to_str().unwrap()]);
    assert_eq!(code, 0, "{name}: {err}");
    out
}

#[test]
fn layouts() {
    assert_eq!(
        layout("Padded"),
        "Padded (12 bytes; 6 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     1  a               char\n\
         \x20      1     3  [padding]\n\
         \x20      4     4  b               int\n\
         \x20      8     1  c               char\n\
         \x20      9     3  [tail padding]\n"
    );
    assert_eq!(
        layout("Bits"),
        "Bits (8 bytes; 3 wasted)\n\
         \x20 offset  size  part\n\
         \x20    0.0    :3  a              unsigned int\n\
         \x20    0.3    :5  b              unsigned int\n\
         \x20    0.8   :24  [bit padding]\n\
         \x20      4     4  c              int\n"
    );
    assert_eq!(
        layout("Base"),
        "Base (16 bytes; 4 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     8  [vfptr]\n\
         \x20      8     4  x               int\n\
         \x20     12     4  [tail padding]\n"
    );
    assert!(layout("Derived").contains("       0    16  [base]          Base\n      16     1  y               char\n      17     7  [tail padding]\n"));
    // The empty base takes nothing.
    assert!(layout("WithEmpty").starts_with("WithEmpty (4 bytes; 0 wasted)\n"));
    assert!(layout("WithEmpty").contains("       0     0  [base]  Empty\n"));
    // The virtual base after the rest, aligned.
    assert_eq!(
        layout("Diamond"),
        "Diamond (24 bytes; 8 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     8  [vbptr]\n\
         \x20      8     4  d               int\n\
         \x20     12     4  [padding]\n\
         \x20     16     4  [virtual base]  VBase\n\
         \x20     20     4  [tail padding]\n"
    );
    assert!(layout("Either").starts_with("union Either (8 bytes; 0 wasted)\n"));
    // A regular expression that matches one type.
    assert_eq!(layout("^Padd"), layout("Padded"));
}

#[test]
fn list_and_json() {
    let exe = fixture("types.exe");
    let exe = exe.to_str().unwrap();
    let (code, out, _) = hexcavator(&["-n", "0", exe]);
    assert_eq!(code, 0);
    let rows: Vec<&str> = out.lines().skip(2).collect();
    for (name, size, wasted) in [
        ("Diamond", 24, 8),
        ("Derived", 24, 7),
        ("Padded", 12, 6),
        ("Base", 16, 4),
        ("Bits", 8, 3),
    ] {
        let row = format!("  {size:>11}  {wasted:>11}  {name}");
        assert!(rows.contains(&row.as_str()), "{name}: {out}");
    }
    // Most waste first.
    let wastes: Vec<u64> = rows
        .iter()
        .filter_map(|r| r.split_whitespace().nth(1).and_then(|w| w.parse().ok()))
        .collect();
    assert!(wastes.windows(2).all(|w| w[0] >= w[1]), "{out}");
    let (_, out, _) = hexcavator(&["-json", "-layout", "Bits", exe]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["bitPadding"], 24);
    assert_eq!(v["parts"][1]["name"], "b");
    assert_eq!(v["parts"][1]["bit"], 3);
    assert_eq!(v["parts"][1]["bits"], 5);
    assert_eq!(v["parts"][2]["kind"], "bit-padding");
    let (_, out, _) = hexcavator(&["-json", "-n", "2", exe]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["types"].as_array().unwrap().len(), 2);
    assert_eq!(v["types"][0]["name"], "_STARTUPINFOW");
    // A PDB directly.
    let pdb = fixture("types.pdb");
    let (code, out, _) = hexcavator(&["-layout", "Padded", pdb.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert_eq!(out, layout("Padded"));
}

#[test]
fn diff() {
    let (new, old) = (fixture("types-v2.exe"), fixture("types.exe"));
    let (code, out, err) = hexcavator(&[new.to_str().unwrap(), "--", old.to_str().unwrap()]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(
        out,
        "Types: 3 changed layout, 0 added, 0 removed\n\
         \n\
         Changed (size, and wasted bytes), largest change first:\n\
         \x20          +4  Grows (4 -> 8 bytes; wasted 0 -> 0)\n\
         \x20          -4  Padded (12 -> 8 bytes; wasted 6 -> 2)\n\
         \x20           0  Sample (72 -> 72 bytes; wasted 3 -> 7)\n"
    );
    let (_, out, _) = hexcavator(&["-json", new.to_str().unwrap(), "--", old.to_str().unwrap()]);
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    // (Sample holds a Padded: its padding moved with Padded's.)
    assert_eq!(v["changedCount"], 3);
    assert_eq!(v["addedCount"], 0);
}

#[test]
fn errors() {
    let exe = fixture("types.exe");
    let exe = exe.to_str().unwrap();
    let (code, _, err) = hexcavator(&["-layout", "Nope", exe]);
    assert_eq!(code, 3);
    assert!(err.contains("no type named 'Nope'"), "{err}");
    let (code, _, err) = hexcavator(&["-layout", "^(Padded|Bits)$", exe]);
    assert_eq!(code, 3);
    assert!(
        err.contains("matches 2 types (Bits, Padded); give one exactly")
            || err.contains("matches 2 types"),
        "{err}"
    );
    let (code, _, err) = hexcavator(&["-bogus", exe]);
    assert_eq!(code, 2);
    assert!(err.contains("unknown option '-bogus'"), "{err}");
    // An image with no debug information to be found.
    let elf = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/elf/program-stripped");
    let (code, _, err) = hexcavator(&[elf.to_str().unwrap()]);
    assert_eq!(code, 3);
    assert!(err.contains("no matching debug information found"), "{err}");
}

/// DWARF: the same source built by clang (see tools/types/build-dwarf.cmd),
/// its layouts as the Itanium ABI has them, and two builds compared.
#[test]
fn dwarf() {
    let image = fixture("types-x86_64-linux-gnu");
    let image = image.to_str().unwrap();
    let (code, out, err) = hexcavator(&[image]);
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("11 types; their padding wastes 17 bytes"),
        "{out}"
    );
    let (code, out, _) = hexcavator(&["-layout", "Diamond", image]);
    assert_eq!(code, 0);
    assert!(out.contains("12     4  [virtual base]  VBase"), "{out}");
    assert!(!out.contains("vbptr"), "{out}");
    let v2 = fixture("types-x86_64-linux-gnu-v2");
    let (code, out, _) = hexcavator(&[image, "--", v2.to_str().unwrap()]);
    assert_eq!(code, 0);
    assert!(
        out.starts_with("Types: 3 changed layout, 0 added, 0 removed"),
        "{out}"
    );
}

/// The builds of the Rust enums (tools/rust/enums.rs).
const RUST_ENUMS: [(&str, &str); 4] = [
    (
        "../rust/enums-x86_64-linux",
        "../rust/enums-x86_64-linux.sizes.txt",
    ),
    ("../rust/enums-wasm.wasm", "../rust/enums-wasm.sizes.txt"),
    (
        "../rust/enums-arm64-macos.o",
        "../rust/enums-arm64-macos.sizes.txt",
    ),
    (
        "../rust/enums-x86_64-windows.dll",
        "../rust/enums-x86_64-windows.sizes.txt",
    ),
];

/// A variant's fields: (name, offset, size).
type Fields = Vec<(String, u64, u64)>;

/// A type's layout as rustc gives it (-Zprint-type-sizes).
#[derive(Debug, Default)]
struct RustLayout {
    size: u64,
    /// Its tag's size, if it has one of its own (at its start).
    tag: u64,
    variants: std::collections::BTreeMap<String, Fields>,
}

/// rustc's account of the type it calls `name`.
fn rustc_layout(text: &str, name: &str) -> RustLayout {
    let mut out = RustLayout::default();
    let number = |s: &str| -> u64 {
        let digits = s.trim_start().split(' ').next().unwrap();
        digits.parse().unwrap()
    };
    let mut lines = text
        .lines()
        .map(|l| l.strip_prefix("print-type-size").unwrap().trim());
    let start = format!("type: `{name}`: ");
    let size = lines.find_map(|l| l.strip_prefix(&start));
    out.size = number(size.unwrap_or_else(|| panic!("no {name}")));
    let mut variant = String::new();
    let mut at = 0;
    for line in lines.take_while(|l| !l.starts_with("type: ")) {
        if let Some(n) = line.strip_prefix("discriminant: ") {
            out.tag = number(n);
        } else if let Some(rest) = line.strip_prefix("variant `") {
            variant = rest.split_once('`').unwrap().0.to_string();
            out.variants.insert(variant.clone(), Vec::new());
            at = out.tag;
        } else if let Some(n) = line.strip_prefix("padding: ") {
            at += number(n);
        } else if let Some(rest) = line.strip_prefix("field `.") {
            let (field, rest) = rest.split_once("`: ").unwrap();
            if let Some((_, offset)) = rest.split_once("offset: ") {
                at = number(offset);
            }
            // (DWARF names a tuple's fields `__0`, `__1`, ...)
            let digits = field.bytes().all(|b| b.is_ascii_digit());
            let field = if digits {
                format!("__{field}")
            } else {
                field.to_string()
            };
            let size = number(rest);
            out.variants
                .get_mut(&variant)
                .unwrap()
                .push((field, at, size));
            at += size;
        }
    }
    out
}

/// Rust's enums, from DWARF in an ELF image, a WebAssembly module, and a
/// Mach-O object, and from a PDB: each variant's fields where rustc says it put them, and
/// as padding just the bytes none of them (nor a tag) uses.
#[test]
fn rust_enums_match_rustc() {
    let box_u32 = "core::option::Option<alloc::boxed::Box<u32, alloc::alloc::Global>>";
    for (image, sizes) in RUST_ENUMS {
        let text = std::fs::read_to_string(fixture(sizes)).unwrap();
        let image = fixture(image);
        let image = image.to_str().unwrap();
        for (theirs, ours) in [
            ("core::option::Option<alloc::boxed::Box<u32>>", box_u32),
            (
                "core::option::Option<alloc::string::String>",
                "core::option::Option<alloc::string::String>",
            ),
            ("Shape", "enums::Shape"),
            ("Message", "enums::Message"),
            ("Signed", "enums::Signed"),
            ("Wide", "enums::Wide"),
            ("Single", "enums::Single"),
            ("Fallible", "enums::Fallible"),
            (
                "core::result::Result<u32, !>",
                "core::result::Result<u32, !>",
            ),
            (
                "core::option::Option<core::option::Option<bool>>",
                "core::option::Option<core::option::Option<bool>>",
            ),
            (
                "core::option::Option<Shape>",
                "core::option::Option<enums::Shape>",
            ),
            (
                "core::option::Option<Color>",
                "core::option::Option<enums::Color>",
            ),
        ] {
            let want = rustc_layout(&text, theirs);
            let (code, out, err) = hexcavator(&["-json", "-layout", ours, image]);
            assert_eq!(code, 0, "{image} {ours}: {err}");
            let have: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(have["size"], want.size, "{image} {ours}");
            assert_eq!(have["incomplete"], false, "{image} {ours}");
            let part = &have["variantParts"][0];
            if want.tag > 0 {
                assert_eq!(part["discriminant"]["offset"], 0, "{image} {ours}");
                assert_eq!(part["discriminant"]["size"], want.tag, "{image} {ours}");
            }
            let mut used = vec![false; usize::try_from(want.size).unwrap()];
            used[..usize::try_from(want.tag).unwrap()].fill(true);
            let variants = part["variants"].as_array().unwrap();
            for (name, fields) in &want.variants {
                let v = variants
                    .iter()
                    .find(|v| v["name"] == **name)
                    .unwrap_or_else(|| panic!("{image} {ours}: no {name}"));
                let mut fields = fields.clone();
                fields.sort();
                let mut parts: Fields = v["parts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|p| {
                        (
                            p["name"].as_str().unwrap().to_string(),
                            p["offset"].as_u64().unwrap(),
                            p["size"].as_u64().unwrap(),
                        )
                    })
                    .collect();
                parts.sort();
                assert_eq!(parts, fields, "{image} {ours}::{name}");
                for (_, at, size) in fields {
                    let at = usize::try_from(at).unwrap();
                    used[at..at + usize::try_from(size).unwrap()].fill(true);
                }
            }
            // (Those rustc leaves out can't be.)
            for v in variants {
                let known = want.variants.contains_key(v["name"].as_str().unwrap());
                assert!(known || v["uninhabited"] == true, "{image} {ours}: {v}");
            }
            let wasted = used.iter().filter(|u| !**u).count();
            assert_eq!(have["waste"], wasted, "{image} {ours}");
        }
    }
}

/// How a Rust enum's layout reads: a niche, a tag of its own, a signed one,
/// one variant, and variants that can't be.
#[test]
fn rust_enum_text() {
    let image = fixture("../rust/enums-x86_64-linux");
    let image = image.to_str().unwrap();
    for want in [
        "core::option::Option<alloc::string::String> (24 bytes; 0 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     8  [discriminant]  u64\n\
         \x20 variant None: discriminant 0xffffffffffffffff\n\
         \x20 variant Some: otherwise\n\
         \x20      0    24  __0             alloc::string::String\n",
        "enums::Shape (16 bytes; 2 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     1  [discriminant]  u8\n\
         \x20      2     2  [padding]\n\
         \x20 variant Empty: discriminant 0\n\
         \x20 variant Circle: discriminant 1\n\
         \x20      8     8  __0             f64\n\
         \x20 variant Dot: discriminant 2\n\
         \x20      1     1  __0             u8\n\
         \x20 variant Rectangle: discriminant 3\n\
         \x20      4     4  width           u32\n\
         \x20      8     4  height          u32\n",
        "enums::Signed (16 bytes; 6 wasted)\n\
         \x20 offset  size  part\n\
         \x20      0     8  [discriminant]  i64\n\
         \x20     10     6  [tail padding]\n\
         \x20 variant Below: discriminant -5\n\
         \x20      8     1  __0             u8\n\
         \x20 variant Above: discriminant 7\n\
         \x20      8     2  __0             u16\n",
        "enums::Single (8 bytes; 3 wasted)\n\
         \x20 offset  size  part\n\
         \x20      5     3  [tail padding]\n\
         \x20 variant Only: always\n\
         \x20      0     4  __0             u32\n\
         \x20      4     1  __1             u8\n",
        "core::result::Result<u32, !> (4 bytes; 0 wasted)\n\
         \x20 offset  size  part\n\
         \x20 variant Ok: always\n\
         \x20      0     4  __0  u32\n\
         \x20 variant Err: no discriminant recorded (can't be: uninhabited)\n\
         \x20      0     0  __0  !\n",
    ] {
        let name = want.split_once(" (").unwrap().0;
        let (code, out, err) = hexcavator(&["-layout", name, image]);
        assert_eq!(code, 0, "{name}: {err}");
        assert_eq!(out, want);
    }
}

/// A type by either spelling, whatever the format: Rust's own, or a PDB's.
#[test]
fn rust_types_by_either_spelling() {
    let ours = "core::option::Option<alloc::string::String>";
    let theirs = "enum2$<core::option::Option<alloc::string::String> >";
    for (image, _) in RUST_ENUMS {
        let image = fixture(image);
        let image = image.to_str().unwrap();
        let start = format!("{ours} (");
        for name in [ours, theirs, "Option<alloc::string::String>$"] {
            let (code, out, err) = hexcavator(&["-layout", name, image]);
            assert_eq!(code, 0, "{image} {name}: {err}");
            assert!(out.starts_with(&start), "{image} {name}: {out}");
            let (code, out, err) = hexcavator(&["-refs", name, image]);
            assert_eq!(code, 0, "{image} {name}: {err}");
            assert!(out.starts_with(&format!("{ours}: in 2 types")), "{out}");
        }
        for filter in [
            ours,
            theirs,
            "ref_mut$<dyn$<core::any::Any> >",
            "&mut dyn core::any::Any",
        ] {
            let (code, out, err) = hexcavator(&["-json", "-filter", filter, image]);
            assert_eq!(code, 0, "{image} {filter}: {err}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert!(v["matchCount"].as_u64().unwrap() >= 1, "{filter}: {out}");
        }
        // (The PDB's own is its mangled name; C++'s mangling is no name of
        // a Rust type.)
        let (_, out, _) = hexcavator(&["-json", "-filter", ours, image]);
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["types"][0]["name"], ours);
        if image.ends_with(".dll") {
            assert_eq!(v["types"][0]["mangled"], theirs);
        } else {
            assert!(v["types"][0]["mangled"].is_null());
        }
    }
}

/// A coroutine's states, by the names of what each holds.
#[test]
fn rust_coroutine_states() {
    for (image, _) in RUST_ENUMS {
        let image = fixture(image);
        let name = "enums::wait::{async_fn_env#0}";
        let (code, out, err) = hexcavator(&["-json", "-layout", name, image.to_str().unwrap()]);
        assert_eq!(code, 0, "{err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        let states = v["variantParts"][0]["variants"].as_array().unwrap();
        let states: Vec<_> = states.iter().map(|s| (&s["name"], &s["when"])).collect();
        assert_eq!(
            serde_json::json!(states),
            serde_json::json!([
                ["Unresumed", "0"],
                ["Returned", "1"],
                ["Panicked", "2"],
                ["Suspend0", "3"],
            ])
        );
    }
}

/// The list: enums by the bytes no variant uses, and no variant's own
/// structure as a type (nor an enum of no fields, which has no layout);
/// what refers to a type, in a variant; and two builds alike.
#[test]
fn rust_enums_listed() {
    for (image, _) in RUST_ENUMS {
        let image = fixture(image);
        let image = image.to_str().unwrap();
        let (code, out, err) = hexcavator(&["-n", "0", image]);
        assert_eq!(code, 0, "{err}");
        for row in [
            "           32           12  enums::Wide",
            "           16            6  enums::Signed",
            "           16            2  enums::Shape",
        ] {
            assert!(out.lines().any(|l| l == row), "{row}: {out}");
        }
        for name in ["::None", "::Some", "::Quit", "::Circle", "::Ok", "Color"] {
            assert!(
                !out.lines().any(|l| l.ends_with(name)),
                "{image} {name}: {out}"
            );
        }
        let (code, out, _) = hexcavator(&["-refs", "enums::Shape", image]);
        assert_eq!(code, 0);
        assert!(
            out.contains("core::option::Option<enums::Shape>  (member: enums::Shape Some::__0)"),
            "{out}"
        );
        let (_, out, _) = hexcavator(&[image, "--", image]);
        assert!(out.starts_with("Types: 0 changed layout"), "{out}");
    }
}

/// arm64e's `__ptrauth`-qualified pointers (tools/macho/ptrauth.c): laid
/// out as pointers (their structure's padding known), and named with their
/// signing as the source gives it.
#[test]
fn ptrauth_pointers() {
    let macho = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/macho");
    let (image, dwarf) = (
        macho.join("ptrauth-arm64e.dylib"),
        macho.join("ptrauth-arm64e.dwarf"),
    );
    let args = |extra: &[&'static str]| {
        let mut v: Vec<String> = extra.iter().map(|s| (*s).to_string()).collect();
        v.extend([
            "-debug".into(),
            dwarf.display().to_string(),
            image.display().to_string(),
        ]);
        v
    };
    let run = |a: Vec<String>| {
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        hexcavator(&a)
    };
    let (code, out, err) = run(args(&[]));
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with("1 type; their padding wastes 4 bytes"),
        "{out}"
    );
    assert!(!out.contains("no definition"), "{out}");
    let (code, out, err) = run(args(&["-layout", "callbacks"]));
    assert_eq!(code, 0, "{err}");
    for part in [
        "0     8  on_event        void (int) *__ptrauth(0, 1, 4660)",
        "8     8  data            void *__ptrauth(2, 0, 77)",
        "16     8  name            const char *__ptrauth(3, 1, 0)",
        "28     4  [tail padding]",
    ] {
        assert!(out.contains(part), "{part}: {out}");
    }
}

/// Each type's mangled name (a PDB's unique name; DWARF's made, Itanium),
/// and what refers to one type.
#[test]
fn mangled_names_and_references() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("types")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout).unwrap()
    };
    let list = |v: &serde_json::Value| v["types"].as_array().unwrap().clone();
    let pe = list(&run(&["-json", "-n", "0", "types/types.exe"]));
    let diamond = pe.iter().find(|t| t["name"] == "Diamond").unwrap();
    assert_eq!(diamond["mangled"], ".?AUDiamond@@");
    let elf = list(&run(&["-json", "-n", "0", "types/types-x86_64-linux-gnu"]));
    let diamond = elf.iter().find(|t| t["name"] == "Diamond").unwrap();
    assert_eq!(diamond["mangled"], "7Diamond");
    // Diamond derives from what Derived does: Base is a base of several.
    for file in ["types/types.exe", "types/types-x86_64-linux-gnu"] {
        let refs = run(&["-refs", "Base", "-json", file]);
        let types: Vec<&str> = refs["types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["type"].as_str().unwrap())
            .collect();
        assert!(types.contains(&"Derived"), "{file}: {refs}");
    }
}

/// A page of the types, for a viewer: filtered (name or mangled name, any
/// case, or a regular expression), sorted, from a row; and a layout by
/// reference, as a part's `expand` gives it.
#[test]
fn pages_of_types_and_layouts_by_reference() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("types")
            .args(args)
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let json = |args: &[&str]| serde_json::from_str::<serde_json::Value>(&run(args)).unwrap();
    let file = "xref/xref-x64.exe";
    let names = |v: &serde_json::Value| -> Vec<String> {
        v["types"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["name"].as_str().unwrap().to_string())
            .collect()
    };
    let all = json(&["-json", "-sort", "name", "-n", "0", file]);
    let total = all["typeCount"].as_u64().unwrap();
    assert_eq!(all["matchCount"].as_u64(), Some(total));
    let by_name = names(&all);
    let mut sorted = by_name.clone();
    sorted.sort_by(|a, b| a.to_lowercase().cmp(&b.to_lowercase()).then(a.cmp(b)));
    assert_eq!(by_name, sorted);
    // A page from a row.
    let page = json(&["-json", "-sort", "name", "-from", "10", "-n", "5", file]);
    assert_eq!(names(&page), by_name[10..15]);
    // By size, largest first.
    let sizes: Vec<u64> = json(&["-json", "-sort", "size", "-n", "0", file])["types"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["size"].as_u64().unwrap())
        .collect();
    assert!(sizes.windows(2).all(|w| w[0] >= w[1]));
    // Filtered: any case; a mangled name too; a regular expression.
    let except = json(&["-json", "-filter", "EXCEPT", "-n", "0", file]);
    assert!(
        names(&except)
            .iter()
            .all(|n| n.to_lowercase().contains("except"))
    );
    assert!(except["matchCount"].as_u64().unwrap() > 0);
    let mangled = json(&[
        "-json",
        "-filter",
        ".?AU_EXCEPTION_RECORD@@",
        "-n",
        "0",
        file,
    ]);
    assert_eq!(names(&mangled), ["_EXCEPTION_RECORD"]);
    let re = json(&[
        "-json",
        "-filter",
        "^_EXCEPTION_(RECORD|POINTERS)$",
        "-regex",
        "-n",
        "0",
        file,
    ]);
    assert_eq!(names(&re), ["_EXCEPTION_RECORD", "_EXCEPTION_POINTERS"]);
    // A member that is a structure: its layout by reference.
    let layout = json(&["-layout", "EHExceptionRecord", "-json", file]);
    let params = layout["parts"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["name"] == "params")
        .unwrap();
    let ty = params["expand"].as_u64().unwrap().to_string();
    let inner = run(&["-expand", &ty, file]);
    assert!(
        inner.starts_with("EHExceptionRecord::EHParameters"),
        "{inner}"
    );
}

#[test]
fn type_definitions() {
    // From the PDB's LF_UDT_SRC_LINE records, and DWARF's declarations
    // (split DWARF too): the struct's line in types.cpp.
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/types");
    for image in ["types.exe", "types-x86_64-linux-gnu", "types-split5"] {
        for (name, line) in [("Derived", 43), ("Diamond", 57)] {
            let out = std::process::Command::new(env!("CARGO_BIN_EXE_hexcavator"))
                .args(["types", "-definition", name, "-json"])
                .arg(root.join(image))
                .output()
                .unwrap();
            let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
                panic!(
                    "{image} {name}: {e}: {}",
                    String::from_utf8_lossy(&out.stderr)
                )
            });
            assert!(
                v["source"].as_str().unwrap().ends_with("types.cpp"),
                "{image}: {v}"
            );
            assert_eq!(v["line"], line, "{image} {name}");
        }
    }
}

/// The builds of tools/types/layouts.rs.
const LAYOUTS: [&str; 4] = [
    "x86_64-windows.dll",
    "x86_64-linux",
    "arm64-macos.o",
    "wasm.wasm",
];

/// `types <args> <new> -- <old>`, of [`LAYOUTS`]' builds for `target`.
fn layouts_compared(target: &str, args: &[&str]) -> String {
    let new = fixture(&format!("../layouts/layouts-v2-{target}"));
    let old = fixture(&format!("../layouts/layouts-{target}"));
    let files = [new.to_str().unwrap(), "--", old.to_str().unwrap()];
    let (code, out, err) = hexcavator(&[args, &files].concat());
    assert_eq!(code, 0, "{target} {args:?}: {err}");
    out
}

/// The types that changed: the same in every format. (A PDB's list doesn't
/// name members' types, and its Rust types' unique names change with their
/// members: a type was missed, and two were others.)
#[test]
fn diff_in_every_format() {
    for target in LAYOUTS {
        assert_eq!(
            layouts_compared(target, &[]),
            "Types: 4 changed layout, 1 added, 1 removed\n\
             \n\
             Changed (size, and wasted bytes), largest change first:\n\
             \x20          -8  layouts::Data (56 -> 48 bytes; wasted 2 -> 0)\n\
             \x20          -8  layouts::Everything (32 -> 24 bytes; wasted 5 -> 3)\n\
             \x20          -8  layouts::Inner (16 -> 8 bytes; wasted 7 -> 0)\n\
             \x20           0  layouts::Retyped (4 -> 4 bytes; wasted 0 -> 0)\n\
             \n\
             Added:\n\
             \x20           4  layouts::New\n\
             \n\
             Removed:\n\
             \x20           2  layouts::Old\n",
            "{target}"
        );
    }
}

/// One type's layout compared, part by part: the same in every format.
#[test]
fn layout_diff() {
    for target in LAYOUTS {
        assert_eq!(
            layouts_compared(target, &["-layout", "Everything"]),
            "\
layouts::Everything (32 -> 24 bytes, -8; wasted 5 -> 3)
    before   after     size  part
         0       0        4  first           u32
  ~      4       4        4  ratio           u32 -> f32      another type
  -      8                1  gone            u8              removed
  -      9                1  [padding]                       removed
  ~     10       8   2 -> 4  count           u16 -> u32      moved, resized, another type
  -     12                4  [padding]                       removed
  ~     16      12  16 -> 8  inner           layouts::Inner  moved, resized, its type's layout changed
  +             20        1  new             u8              added
  +             21        3  [tail padding]                  added
",
            "{target}"
        );
        // What a member is made of changed, and nothing else.
        assert_eq!(
            layouts_compared(target, &["-layout", "Holder"]),
            "\
layouts::Holder (8 bytes; 0 wasted)
    before   after  size  part
  ~      0       0     8  first  [layouts::Retyped; 2]  its type's layout changed
",
            "{target}"
        );
        assert_eq!(
            layouts_compared(target, &["-layout", "Same"]),
            "\
layouts::Same (8 bytes; 3 wasted): not changed
    before   after  size  part
         0       0     1  a          u8
         1       1     3  [padding]
         4       4     4  b          u32
",
            "{target}"
        );
        // In one build only.
        for (name, first) in [
            ("Old", "layouts::Old (2 bytes; 0 wasted): removed\n"),
            ("New", "layouts::New (4 bytes; 1 wasted): added\n"),
        ] {
            let out = layouts_compared(target, &["-layout", name]);
            assert!(out.starts_with(first), "{target}: {out}");
        }
        let v: serde_json::Value = serde_json::from_str(&layouts_compared(
            target,
            &["-json", "-layout", "Everything"],
        ))
        .unwrap();
        assert_eq!(
            (&v["before"]["size"], &v["after"]["size"]),
            (&32.into(), &24.into())
        );
        assert_eq!(v["differs"], true);
        let parts = v["parts"].as_array().unwrap();
        let changes: Vec<_> = parts.iter().map(|p| &p["changes"]).collect();
        assert_eq!(
            serde_json::json!(changes),
            serde_json::json!([
                [],
                ["retyped"],
                ["removed"],
                ["removed"],
                ["moved", "resized", "retyped"],
                ["removed"],
                ["moved", "resized", "type-changed"],
                ["added"],
                ["added"],
            ])
        );
        assert_eq!(parts[2]["before"]["name"], "gone");
        assert!(parts[2]["after"].is_null());
    }
}

/// C++'s and Rust's: holes by what they follow, tables' pointers, bases,
/// and variants, whose discriminants are part of them.
#[test]
fn layout_diff_of_every_part() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let compared = |name: &str, new: &str, old: &str| {
        let (new, old) = (root.join(new), root.join(old));
        let args = [
            "-layout",
            name,
            new.to_str().unwrap(),
            "--",
            old.to_str().unwrap(),
        ];
        let (code, out, err) = hexcavator(&args);
        assert_eq!(code, 0, "{err}");
        out
    };
    for (new, old) in [
        ("types/types-v2.exe", "types/types.exe"),
        (
            "types/types-x86_64-linux-gnu-v2",
            "types/types-x86_64-linux-gnu",
        ),
        // (A PDB has other keys than DWARF, and the same names.)
        ("types/types-x86_64-linux-gnu-v2", "types/types.exe"),
    ] {
        assert_eq!(
            compared("Padded", new, old),
            "\
Padded (12 -> 8 bytes, -4; wasted 6 -> 2)
    before   after    size  part
  ~      4       0       4  b               int   moved
  ~      0       4       1  a               char  moved
  -      1               3  [padding]             removed
  ~      8       5       1  c               char  moved
  ~      9       6  3 -> 2  [tail padding]        moved, resized
"
        );
    }
    // 32-bit pointers, for 64-bit ones: a build of WebAssembly, and ELF's.
    let (wasm, elf) = ("four-formats/shop.wasm", "four-formats/shop.elf");
    assert_eq!(
        compared("Shape", wasm, elf),
        "\
shop::Shape (16 -> 8 bytes, -8; wasted 4 -> 0)
    before   after    size  part
  ~      0       0  8 -> 4  [vfptr]                      resized
  ~      8       4       4  color           shop::Color  moved
  -     12               4  [tail padding]               removed
"
    );
    assert_eq!(
        compared("Square", wasm, elf),
        "\
shop::Square (16 -> 12 bytes, -4; 0 wasted)
    before   after     size  part
  ~      0       0  16 -> 8  [base]  shop::Shape  resized, its type's layout changed
  ~     12       8        4  side    int          moved
"
    );
    assert_eq!(
        compared("Message", "rust/enums-wasm.wasm", "rust/enums-arm64-macos.o"),
        "\
enums::Message (24 -> 12 bytes, -12; 0 wasted)
    before   after      size  part
  ~      0       0    8 -> 4  [discriminant]  u64 -> u32             resized, another type
  ~ variant Quit: discriminant 0x80000000  (was discriminant 0x8000000000000000)
    variant Text: otherwise
  ~      0       0  24 -> 12  __0             alloc::string::String  resized, its type's layout changed
  ~ variant Move: discriminant 0x80000002  (was discriminant 0x8000000000000002)
  ~      8       4         4  x               i32                    moved
  ~     12       8         4  y               i32                    moved
"
    );
}

/// What asks of one build doesn't take two; and a type neither has.
#[test]
fn layout_diff_errors() {
    let exe = fixture("types.exe");
    let exe = exe.to_str().unwrap();
    for option in [&["-code"][..], &["-refs", "Base"], &["-definition", "Base"]] {
        let (code, _, err) = hexcavator(&[option, &[exe, "--", exe]].concat());
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("doesn't go with a base image"), "{err}");
    }
    let (code, _, err) = hexcavator(&["-layout", "Nope", exe, "--", exe]);
    assert_eq!(code, 3);
    assert!(
        err.contains("no type named 'Nope' in either build"),
        "{err}"
    );
    // The base's debug information, given (it was ignored).
    let (code, _, err) = hexcavator(&["-base-debug", "nonesuch.pdb", exe, "--", exe]);
    assert_eq!(code, 3);
    assert!(err.contains("nonesuch.pdb"), "{err}");
}

/// The generic functions of `testdata/generics`: three of `fill`'s four
/// instances are identical, and `weigh`'s two differ in a constant.
#[test]
fn templates() {
    let file = |name: &str| {
        let path = fixture(&format!("../generics/generics-{name}"));
        path.to_str().unwrap().to_string()
    };
    let asked = |name: &str, options: &[&str]| {
        let file = file(name);
        let (code, out, err) = hexcavator(&[&["--templates"], options, &[&file]].concat());
        assert_eq!(code, 0, "{name}: {err}");
        out
    };
    for (name, each) in [
        ("x86_64-windows.dll", 50),
        ("x86_64-linux", 50),
        ("arm64-macos.dylib", 72),
        ("wasm.wasm", 119),
    ] {
        let v: serde_json::Value = serde_json::from_str(&asked(name, &["--json"])).unwrap();
        assert_eq!(v["schemaVersion"], 1);
        assert_eq!(
            (&v["templateCount"], &v["saving"]),
            (&2.into(), &(each * 2).into())
        );
        let (fill, weigh) = (&v["templates"][0], &v["templates"][1]);
        assert_eq!(fill["name"], "generics::fill<>");
        assert_eq!(weigh["name"], "generics::weigh<>");
        for (t, of) in [(fill, [4, 4, 2, each * 2]), (weigh, [2, 2, 2, 0])] {
            let found =
                ["instanceCount", "copyCount", "distinctCount", "saving"].map(|k| t[k].clone());
            assert_eq!(found, of.map(serde_json::Value::from), "{name}");
        }
        let body = &fill["bodies"][0];
        assert_eq!(body["size"], each);
        assert_eq!(body["copies"].as_array().unwrap().len(), 3);
        // (`once` has one instance.)
        assert!(!asked(name, &[]).contains("once"));
    }
    // The linker's folding left two copies; the image's symbol table still
    // names the four instances (its DWARF doesn't).
    let out = asked("x86_64-linux-folded", &["--filter", "FILL"]);
    assert!(
        out.contains(
            "          0         101         4        2        2     0%  generics::fill<>\n"
        ),
        "{out}"
    );
    assert!(
        out.contains("  generics::fill::<u32>  (folded into it)\n"),
        "{out}"
    );
    assert!(!out.contains("weigh"), "{out}");
    // No more are listed than asked for, and it is said.
    let out = asked("x86_64-linux", &["--limit", "1"]);
    assert!(out.contains("(1 more; --limit 0 lists all)"), "{out}");
    // Debug information alone has no code to say so much of (all of it was
    // taken to be identical).
    for alone in [
        file("x86_64-windows.pdb"),
        fixture("../four-formats/shop.macho.dwarf")
            .to_str()
            .unwrap()
            .to_string(),
    ] {
        let (code, _, err) = hexcavator(&["--templates", &alone]);
        assert_eq!(code, 3, "{err}");
        assert!(err.contains("needs the image"), "{err}");
    }
    let dll = file("x86_64-windows.dll");
    let (code, _, _) = hexcavator(&["--templates", &dll, "--", &dll]);
    assert_eq!(code, 2);
}
