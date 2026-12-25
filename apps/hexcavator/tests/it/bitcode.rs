//! LLVM bitcode, asked what native images are: its functions and variables,
//! and what their IR takes and refers to, answer, or the answer says why it
//! can't.

use std::process::Command;

use serde_json::Value;

macro_rules! testdata {
    ($name:literal) => {
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../testdata/llvm-bitcode/",
            $name
        )
    };
}

const KINDS: &str = testdata!("kinds.bc");
const THIN: &str = testdata!("kinds-thin.bc");
const EVERY: &str = testdata!("every.bc");
const LINUX: &str = testdata!("shapes-linux.bc");
const WINDOWS: &str = testdata!("shapes-windows.bc");
const WRAPPED: &str = testdata!("embed-darwin.bc");
const SEVERAL: &str = testdata!("multi.bc");
const LAYOUTS: &str = testdata!("layouts.bc");
const ENUMS: &str = testdata!("enums.bc");

const LINKED: &str = testdata!("linked.bc");

const ALL: [&str; 10] = [
    LINKED, KINDS, THIN, EVERY, LINUX, WINDOWS, WRAPPED, SEVERAL, LAYOUTS, ENUMS,
];

fn run(args: &[&str]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace('\r', "");
    (out.status.success(), text(&out.stdout), text(&out.stderr))
}

fn json(command: &str, args: &[&str]) -> Value {
    let (ok, out, err) = run(&[&[command, "--json"], args].concat());
    assert!(ok, "{command} {args:?}: {err}");
    serde_json::from_str(&out).unwrap()
}

/// The answer's notes, as one text.
fn notes(v: &Value) -> String {
    let all = v["notes"].as_array().map(Vec::as_slice).unwrap_or_default();
    let all: Vec<&str> = all.iter().filter_map(Value::as_str).collect();
    all.join("\n")
}

/// A static library of bitcode alone, written for a test, which removes it.
struct Library(std::path::PathBuf);

impl Library {
    fn new() -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut out = b"!<arch>\n".to_vec();
        for (name, path) in [
            ("shapes.o", LINUX),
            ("kinds.o", KINDS),
            ("types.o", LAYOUTS),
        ] {
            let data = std::fs::read(path).unwrap();
            let title = format!("{name}/");
            let header = format!("{title:<16}{:<32}{:<10}`\n", "0", data.len());
            out.extend(header.into_bytes());
            out.extend(&data);
        }
        Self::write(&out, number, "a")
    }

    /// A universal file of `parts`, each an architecture's CPU type and
    /// subtype and what it has for it.
    fn universal(parts: &[(u32, u32, &[u8])]) -> Self {
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(1000);
        let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let word = |n: usize| u32::try_from(n).unwrap().to_be_bytes();
        let mut head = [0xCAFE_BABE_u32.to_be_bytes(), word(parts.len())].concat();
        let mut body = Vec::new();
        for (cpu, subtype, data) in parts {
            body.resize(body.len().next_multiple_of(16), 0);
            head.extend(cpu.to_be_bytes());
            head.extend(subtype.to_be_bytes());
            head.extend(word(4096 + body.len()));
            head.extend(word(data.len()));
            head.extend(word(4));
            body.extend_from_slice(data);
        }
        head.resize(4096, 0);
        head.extend(body);
        Self::write(&head, number, "universal")
    }

    fn write(data: &[u8], number: u32, extension: &str) -> Self {
        let name = format!("hexc-bitcode-{}-{number}.{extension}", std::process::id());
        let path = std::env::temp_dir().join(name);
        std::fs::write(&path, data).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// The bitcode in an object's section opens by a path into the object, and
/// answers as a file of it does.
#[test]
fn an_objects_bitcode_answers_by_its_path() {
    for (object, section) in [
        (testdata!("embed-elf.o"), ".llvmbc"),
        (testdata!("embed-coff.obj"), ".llvmbc"),
        (testdata!("embed-wasm.o"), ".llvmbc"),
        (testdata!("embed-macho.o"), "__LLVM,__bitcode"),
    ] {
        let path = format!("{object}!/{section}");
        for command in ["info", "size", "symbols", "dump", "findings", "types"] {
            let (ok, out, err) = run(&[command, &path]);
            assert!(ok && !out.is_empty(), "{command} {path}: {err}");
        }
        let all = json("symbols", &["--limit", "0", &path]).to_string();
        assert!(all.contains("embedded_entry"), "{all}");
        let (ok, code, err) = run(&["disasm", &path, "embedded_entry"]);
        assert!(ok && code.contains("ret "), "{code}{err}");
        let (ok, _, err) = run(&["info", &format!("{path}#2")]);
        assert!(
            !ok && err.contains(&format!("the last is {section}#1")),
            "{err}"
        );
    }
    let (ok, _, err) = run(&["info", &format!("{KINDS}!/.llvmbc")]);
    assert!(!ok && err.contains("no LLVM bitcode in a section"), "{err}");
    let (ok, _, err) = run(&["info", concat!(testdata!("embed-elf.o"), "!/a.o")]);
    assert!(!ok && err.contains("it isn't an archive"), "{err}");
}

/// What a universal file has for one architecture opens by its name; and of
/// one of bitcode, every command answers or says so.
#[test]
fn a_universal_file_of_bitcode() {
    const ARM64: u32 = 0x0100_000C;
    const X86_64: u32 = 0x0100_0007;
    let library = std::fs::read(Library::new().path()).unwrap();
    let file = std::fs::read(KINDS).unwrap();
    let libraries = Library::universal(&[(ARM64, 0, &library), (X86_64, 3, &library)]);
    let path = format!("{}!/arm64", libraries.path());
    let all = json("symbols", &["--limit", "0", &path]).to_string();
    assert!(all.contains("kinds_main") && all.contains("Circle::area() const"));
    let member = format!("{}!/x86_64!/kinds.o", libraries.path());
    let ours = run(&["disasm", &member, "dispatch"]);
    assert_eq!(ours, run(&["disasm", KINDS, "dispatch"]));
    let (ok, _, err) = run(&["info", &format!("{}!/armv7", libraries.path())]);
    assert!(
        !ok && err.contains("nothing for armv7: only for arm64, x86_64"),
        "{err}"
    );

    let files = Library::universal(&[(X86_64, 3, &file)]);
    for whole in [libraries.path(), files.path()] {
        let (ok, out, err) = run(&["dump", "/symbols", whole]);
        assert!(ok && out.contains("kinds_main"), "{err}");
        for asked in [&["symbols", whole][..], &["disasm", whole, "dispatch"]] {
            let (ok, _, err) = run(asked);
            assert!(
                !ok && err.contains("a universal file of LLVM bitcode"),
                "{err}"
            );
        }
        let (ok, _, err) = run(&["deps", whole]);
        assert!(!ok && err.contains("no loader loads it"), "{err}");
    }
    let (ok, _, err) = run(&["size", files.path()]);
    assert!(
        !ok && err.contains("a universal file of LLVM bitcode"),
        "{err}"
    );
}

/// A static library whose objects are all bitcode answers as a file of
/// several modules does.
#[test]
fn a_library_of_bitcode_answers_as_a_file_does() {
    let library = Library::new();
    let image = library.path();
    let all = json("symbols", &["--limit", "0", image]).to_string();
    for name in ["kinds_main", "Circle::area() const"] {
        assert!(all.contains(name), "{name}");
    }
    let (ok, ours, err) = run(&["disasm", image, "dispatch"]);
    assert!(ok, "{err}");
    assert_eq!(ours, run(&["disasm", KINDS, "dispatch"]).1);
    let refs = json("refs", &[image, "kinds_main"]).to_string();
    assert!(refs.contains("\"dispatch\""), "{refs}");
    let (ok, ours, err) = run(&["dump", "/symbols", image]);
    assert!(ok, "{err}");
    let each = [LINUX, KINDS, LAYOUTS].map(|file| run(&["dump", "/symbols", file]).1);
    assert_eq!(ours, each.concat());
    let about = json("about", &[image, "Circle::area"]);
    let at = json("at", &[image, about["address"].as_str().unwrap()]);
    assert!(at.to_string().contains("shapes.o"), "{at}");
    let all = json("types", &[image]);
    let all = all["types"].as_array().unwrap();
    let types = json("types", &[LAYOUTS]);
    for of_file in types["types"].as_array().unwrap() {
        // (A nameless namespace's has its number in its linkage name.)
        let is_same = |t: &Value| ["name", "size", "waste"].iter().all(|k| t[k] == of_file[k]);
        assert!(all.iter().any(is_same), "{of_file}");
    }
    assert_eq!(
        json("init", &[image])["phases"][0]["entries"][0]["name"],
        "_GLOBAL__sub_I_shapes.cpp"
    );
}

#[test]
fn every_command_answers_of_every_file_of_bitcode() {
    let library = Library::new();
    for image in ALL.into_iter().chain([library.path()]) {
        for command in [
            "info",
            "size",
            "symbols",
            "findings",
            "recommend",
            "types",
            "vtables",
            "refs",
            "annotations",
            "init",
            "relocations",
            "inlines",
            "sourcefiles",
            "generics",
            "panics",
            "futures",
            "batch",
            "security",
        ] {
            let (ok, _, err) = run(&[command, image]);
            assert!(ok, "{command} {image}: {err}");
        }
        let (ok, out, _) = run(&["diff", image, image]);
        assert!(ok && out.contains("Bytes: the same"), "{image}: {out}");
    }
    let (ok, out, _) = run(&["diff", LINUX, WINDOWS]);
    assert!(!ok && out.contains("Functions, by name: "), "{out}");
}

/// What a question of machine code comes to is said, and why.
#[test]
fn what_does_not_apply_says_why() {
    for (command, why) in [
        ("vtables", "they are constants like any others"),
        ("init", "@llvm.global_ctors"),
        ("relocations", "bitcode has no relocations"),
        ("findings", "duplicate data isn't looked for"),
        ("recommend", "nothing is recommended for LLVM bitcode"),
    ] {
        let said = notes(&json(command, &[KINDS]));
        assert!(said.contains(why), "{command}: {said}");
    }
    for command in ["deps", "resources", "signature"] {
        let (ok, _, err) = run(&[command, KINDS]);
        assert!(!ok && !err.is_empty(), "{command}");
    }
}

/// What runs before `main` is what `@llvm.global_ctors` lists, with what it
/// calls.
#[test]
fn initializers_are_the_list_s() {
    let phases = |image: &str| json("init", &["--calls", image])["phases"].clone();
    let linux = phases(LINUX);
    assert_eq!(linux.as_array().unwrap().len(), 1, "{linux}");
    assert_eq!(linux[0]["name"], "@llvm.global_ctors, priority 65535");
    let entries = linux[0]["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0]["name"], "_GLOBAL__sub_I_shapes.cpp");
    // (Its list is there, and empty.)
    assert_eq!(phases(WINDOWS), Value::Array(Vec::new()));
    // By priority, not as listed.
    let several = phases(testdata!("constructors.bc"));
    let all: Vec<(&str, Vec<&str>)> = several
        .as_array()
        .unwrap()
        .iter()
        .map(|p| {
            let entries = p["entries"].as_array().unwrap().iter();
            let names = entries.map(|e| e["name"].as_str().unwrap());
            (p["name"].as_str().unwrap(), names.collect())
        })
        .collect();
    assert_eq!(
        all,
        [
            ("@llvm.global_ctors, priority 0", vec!["very_first"]),
            (
                "@llvm.global_ctors, priority 101",
                vec!["first", "also_first"]
            ),
            ("@llvm.global_ctors, priority 65535", vec!["last"]),
        ]
    );
}

/// The types debug metadata describes, C++'s and Rust's, are those the DWARF
/// of the object it compiles to does.
#[test]
fn types_are_the_object_s() {
    for (bitcode, object) in [
        (LAYOUTS, testdata!("layouts.o")),
        (ENUMS, testdata!("enums.o")),
    ] {
        let types = |image: &str| {
            let (ok, out, err) = run(&["types", image]);
            assert!(ok, "{image}: {err}");
            out
        };
        let said = types(bitcode);
        assert_eq!(said, types(object));
        assert!(said.lines().count() > 10, "{said}");
    }
}

/// `hexcavator dump`, in the fixtures' folder: as the LLVM tools were run.
fn dump(args: &[&str]) -> (bool, String, String) {
    let folder = std::path::Path::new(KINDS).parent().unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("dump")
        .args(args)
        .current_dir(folder)
        .output()
        .unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).replace('\r', "");
    (out.status.success(), text(&out.stdout), text(&out.stderr))
}

/// What LLVM's own tools say of a file: llvm-bcanalyzer of its blocks and
/// records, and llvm-dis of its IR.
#[test]
fn dumps_are_llvm_s() {
    let theirs = |name: &str| {
        let text = std::fs::read_to_string(format!("{}{name}", testdata!(""))).unwrap();
        text.replace('\r', "")
    };
    let headers = &["/headers"][..];
    for (options, file, oracle) in [
        (&[][..], "kinds-thin.bc", "kinds-thin.bc.stats.txt"),
        (headers, "kinds.bc", "kinds.bc.dump.txt"),
        (headers, "multi.bc", "multi.bc.dump.txt"),
        // (Other bitstreams: clang's diagnostics, and its remarks.)
        (headers, "warn.dia", "warn.dia.dump.txt"),
        (
            headers,
            "embed.opt.bitstream",
            "embed.opt.bitstream.dump.txt",
        ),
        (&["/disasm"][..], "rare.bc", "rare.bc.ll"),
    ] {
        let (ok, out, err) = dump(&[options, &[file]].concat());
        assert!(ok && err.is_empty(), "{file}: {err}");
        assert!(out == theirs(oracle), "{file} {options:?}");
    }
    // A signature a line, and nothing else.
    let (ok, out, err) = dump(&["/symbols", "rare.bc"]);
    assert!(ok, "{err}");
    let ir = theirs("rare.bc.ll");
    let starts = ["@", "define ", "declare "];
    let signatures = ir
        .lines()
        .filter(|l| starts.iter().any(|start| l.starts_with(start)))
        .map(|l| l.trim_end_matches(" {"));
    assert_eq!(
        out.lines().collect::<Vec<_>>(),
        signatures.collect::<Vec<_>>()
    );
    // What there is none of is said.
    let (ok, out, err) = dump(&["/symbols", "warn.dia"]);
    assert!(ok && out.is_empty() && err.contains("not of IR"), "{err}");
    let (_, _, err) = dump(&["/pdata", "rare.bc"]);
    assert!(err.contains("nothing that these show"), "{err}");
}

/// A static library's bitcode counts as a file's does, beside its native
/// objects.
#[test]
fn a_library_s_bitcode_is_by_function() {
    let library = testdata!("libbitcode.a");
    let v = json("size", &["-d", "symbols", "--limit", "0", library]);
    let len = std::fs::metadata(library).unwrap().len();
    assert_eq!(v["total"]["file"], len);
    let own = json("size", &["-d", "symbols", "--limit", "0", THIN]);
    let size = |v: &Value| {
        let all = v["total"]["children"].as_array().unwrap();
        let found = all.iter().find(|c| c["name"] == "kinds_main").unwrap();
        found["file"].as_u64().unwrap()
    };
    assert!(size(&v) > 0);
    assert_eq!(size(&v), size(&own));
}

/// A file cut short is said to be, by whatever reads it.
#[test]
fn a_file_cut_short_is_said_to_be() {
    let whole = std::fs::read(KINDS).unwrap();
    let path = std::env::temp_dir().join(format!("hexc-cut-{}.bc", std::process::id()));
    std::fs::write(&path, &whole[..whole.len() / 2]).unwrap();
    let file = path.to_str().unwrap();
    let symbols = notes(&json("symbols", &[file]));
    let (ok, info, _) = run(&["info", file]);
    std::fs::remove_file(&path).unwrap();
    let why = "neither a whole block nor padding";
    assert!(symbols.contains(why), "{symbols}");
    assert!(ok && info.contains(why), "{info}");
}

/// The sizes of a file's parts are the file's, whichever source has them, and
/// are said to be the IR's.
#[test]
fn every_byte_is_an_object_s_or_a_table_s() {
    let library = Library::new();
    for image in ALL.into_iter().chain([library.path()]) {
        let size = std::fs::metadata(image).unwrap().len();
        // (All of it is something's, by name.)
        for source in ["symbols", "compileunits", "libraries", "sections"] {
            let (ok, out, err) = run(&["size", image, "-d", source, "-n", "0", "--csv"]);
            assert!(ok, "{image} {source}: {err}");
            let sizes = out
                .lines()
                .skip(1)
                .filter_map(|l| l.rsplit(',').next()?.parse::<u64>().ok());
            let total: u64 = sizes.sum();
            assert_eq!(total, size, "{image} {source}:\n{out}");
            if source != "sections" {
                assert!(!out.contains("[section "), "{image} {source}:\n{out}");
            }
            if source == "symbols" {
                assert!(err.contains("not what its machine code will"), "{err}");
            }
        }
    }
}

#[test]
fn a_function_is_named_as_its_source_has_it() {
    for (image, linkage, name) in [
        (LINUX, "_ZNK6Circle4areaEv", "Circle::area() const"),
        (WINDOWS, "?area@Circle@@UEBANXZ", "Circle::area(void)"),
    ] {
        let about = json("about", &[image, name]);
        assert_eq!(about["name"], name);
        // (By any of its names.)
        for given in [linkage, "Circle::area", name] {
            let listing = json("disasm", &[image, given]);
            assert_eq!(listing["name"], name, "{given}");
        }
        let at = json("at", &[image, about["address"].as_str().unwrap()]);
        assert!(at.to_string().contains(name), "{at}");
    }
}

/// What a module only declares is referred to too.
#[test]
fn references_are_what_instructions_name() {
    let refs = json("refs", &[KINDS, "kinds_main"]).to_string();
    for callee in ["dispatch", "sum_va", "global_array"] {
        assert!(refs.contains(&format!("\"{callee}\"")), "{callee}: {refs}");
    }
    let refs = json("refs", &[KINDS, "operations"]).to_string();
    assert!(refs.contains("\"helper\""), "{refs}");
    let declared = json("refs", &[KINDS, "external_value"]).to_string();
    assert!(declared.contains("\"name\":\"kinds_main\""), "{declared}");
}

/// A variable's is what it is defined to be, not its bytes.
#[test]
fn a_variable_is_its_definition() {
    let data = json("data", &[KINDS, "operations"]);
    assert_eq!(data["kind"], "data");
    let ir = data["ir"].as_str().unwrap();
    assert!(
        ir.contains("[2 x ptr] [ptr @helper, ptr @asm_increment]"),
        "{ir}"
    );
    let (ok, out, _) = run(&["data", KINDS, "message"]);
    assert!(
        ok && out.contains("c\"kinds of instructions\\00\""),
        "{out}"
    );
}

/// The text is llvm-dis's; the listing's is that with labels.
#[test]
fn a_listing_has_blocks_and_lines() {
    let listing = json("disasm", &["--blocks", KINDS, "dispatch"]);
    assert_eq!(listing["isa"], "llvm-ir");
    let text = listing.to_string();
    assert!(text.contains("br i1 %11, label L7, label L5"), "{text}");
    assert!(!text.contains("!dbg"), "{text}");
    assert!(text.contains("kinds.c"), "{text}");
    let (ok, ours, _) = run(&["disasm", KINDS, "dispatch"]);
    let theirs = std::fs::read_to_string(testdata!("kinds.bc.ll")).unwrap();
    assert!(ok);
    let define = |text: &str| {
        let at = text.find("define dso_local i32 @dispatch").unwrap();
        text[at..text[at..].find("\n}").unwrap() + at].to_string()
    };
    assert_eq!(define(&ours), define(&theirs));
}

/// A listing with its sources says what the function's variables are.
#[test]
fn a_listing_has_its_variables() {
    let listing = json("disasm", &["--blocks", LINUX, "Circle::Circle(double)"]);
    let all = listing["variables"].as_array().unwrap();
    let one = |name: &str| all.iter().find(|v| v["name"] == name).unwrap();
    let this = one("this");
    assert_eq!(
        (&this["type"], &this["param"]),
        (&"Circle *".into(), &true.into())
    );
    let place = &this["ranges"][0];
    assert_eq!(place["base"].as_str().unwrap().chars().next(), Some('%'));
    let listing = json("disasm", &["--blocks", KINDS, "sum_va"]);
    let text = listing["variables"].to_string();
    assert!(text.contains("\"register\":\"%0\""), "{text}");
}

/// Two builds have the same functions where they do the same, whatever
/// their values' and metadata's numbers.
#[test]
fn functions_are_compared_by_what_they_name() {
    let (_, out, _) = run(&["diff", KINDS, THIN, "--functions"]);
    assert!(out.contains("Functions: "), "{out}");
}
