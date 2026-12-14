//! LTCG's stand-in object: what resolution sees of a `/GL` object (its
//! definitions, COMDATs as the IL's are, its references, its directives);
//! and resolution's part in LTCG, driven through a stand-in for the back
//! end: a library's `/GL` member opened at its offset, the generated
//! object laid out first in the stand-ins' place, and the libraries
//! searched again for what it refers to.

use std::path::{Path, PathBuf};

use turbonop_linker::c2::{IlObject, Public};
use turbonop_linker::object::{Object, Selection, SymbolKind};
use turbonop_linker::resolve::{self, Def, GeneratedCode, Ltcg, LtcgView};
use turbonop_linker::{args, config};

fn public(name: &str, kind: u32, comdat: Option<u8>) -> Public {
    Public {
        name: name.as_bytes().to_vec(),
        kind,
        handle: 0,
        comdat,
        refs: Vec::new(),
        size: 0,
        default: None,
    }
}

#[test]
fn a_stand_in_defines_and_refers_as_the_il_does() {
    let il = IlObject {
        publics: vec![
            public("main", 2, None),
            public("printf", 2, Some(2)),
            public("_OptionsStorage_long_name", 4, Some(2)),
            public("square", 8, None),
            public("__imp___stdio_common_vfprintf", 1, None),
        ],
        directives: b"/DEFAULTLIB:\"MSVCRT\" /DEFAULTLIB:\"OLDNAMES\"".to_vec(),

        token: 0,
    };
    let bytes: &'static [u8] = Box::leak(
        turbonop_linker::ltcg::stand_in(&il)
            .unwrap()
            .into_boxed_slice(),
    );
    let object = Object::parse(bytes).expect("a valid COFF object");
    let find = |n: &str| {
        object
            .symbols
            .iter()
            .find(|s| s.name(&object) == n.as_bytes())
            .unwrap_or_else(|| panic!("{n}"))
    };
    // Definitions, each in a section of its own; a COMDAT as the IL's is.
    let section_of = |n: &str| match find(n).kind {
        SymbolKind::Defined { section, .. } => section as usize,
        k => panic!("{n}: {k:?}"),
    };
    assert!(object.sections[section_of("main")].comdat.is_none());
    for n in ["printf", "_OptionsStorage_long_name"] {
        assert!(matches!(
            object.sections[section_of(n)].comdat,
            Some(Selection::Any)
        ));
    }
    assert_ne!(section_of("main"), section_of("printf"));
    // A reference, undefined; a static, not there.
    assert!(matches!(
        find("__imp___stdio_common_vfprintf").kind,
        SymbolKind::Undefined
    ));
    assert!(object.symbols.iter().all(|s| s.name(&object) != b"square"));
    // The directives.
    assert_eq!(object.directives.len(), 2);
}

fn n32(n: usize) -> u32 {
    u32::try_from(n).unwrap()
}

/// An x64 object of one `.text` section (`text`; a REL32 relocation at
/// each `(offset, symbol index)`) and the external symbols `syms` (name,
/// 1 defined in `.text` at 0, 0 undefined).
fn object(text: &[u8], relocations: &[(u32, u32)], syms: &[(&str, i16)]) -> Vec<u8> {
    let mut strings = Vec::new();
    let mut records = Vec::new();
    for (name, section) in syms {
        let n = name.as_bytes();
        if n.len() <= 8 {
            let mut short = [0u8; 8];
            short[..n.len()].copy_from_slice(n);
            records.extend_from_slice(&short);
        } else {
            records.extend_from_slice(&[0; 4]);
            records.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
            strings.extend_from_slice(n);
            strings.push(0);
        }
        records.extend_from_slice(&0u32.to_le_bytes());
        records.extend_from_slice(&section.to_le_bytes());
        records.extend_from_slice(&0x20u16.to_le_bytes());
        records.push(2);
        records.push(0);
    }
    let text_at = 20 + 40;
    let relocations_at = text_at + text.len();
    let symbols_at = relocations_at + 10 * relocations.len();
    let mut o = Vec::new();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&1u16.to_le_bytes());
    o.extend_from_slice(&0u32.to_le_bytes());
    o.extend_from_slice(&n32(symbols_at).to_le_bytes());
    o.extend_from_slice(&n32(syms.len()).to_le_bytes());
    o.extend_from_slice(&[0; 4]);
    o.extend_from_slice(b".text\0\0\0");
    let relocs_at = if relocations.is_empty() {
        0
    } else {
        n32(relocations_at)
    };
    for v in [0u32, 0, n32(text.len()), n32(text_at), relocs_at, 0] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    o.extend_from_slice(&u16::try_from(relocations.len()).unwrap().to_le_bytes());
    o.extend_from_slice(&0u16.to_le_bytes());
    o.extend_from_slice(&0x6050_0020u32.to_le_bytes());
    o.extend_from_slice(text);
    for &(at, symbol) in relocations {
        o.extend_from_slice(&at.to_le_bytes());
        o.extend_from_slice(&symbol.to_le_bytes());
        o.extend_from_slice(&4u16.to_le_bytes());
    }
    o.extend_from_slice(&records);
    o.extend_from_slice(&(4 + n32(strings.len())).to_le_bytes());
    o.extend_from_slice(&strings);
    o
}

/// An archive of `members` (short names, each defining the names given),
/// with both linker members.
fn archive(members: &[(&str, &[u8], &[&str])]) -> Vec<u8> {
    let header = |name: &str, size: usize| {
        format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{size:<10}`\n", 0, 0, 0, 644).into_bytes()
    };
    let symbols: Vec<(usize, &str)> = members
        .iter()
        .enumerate()
        .flat_map(|(i, (_, _, names))| names.iter().map(move |n| (i, *n)))
        .collect();
    let names_size: usize = symbols.iter().map(|(_, n)| n.len() + 1).sum();
    let first_size = 4 + 4 * symbols.len() + names_size;
    let second_size = 4 + 4 * members.len() + 4 + 2 * symbols.len() + names_size;
    let pad = |n: usize| n + (n & 1);
    let mut at = 8 + 60 + pad(first_size) + 60 + pad(second_size);
    let mut offsets = Vec::new();
    for (_, data, _) in members {
        offsets.push(n32(at));
        at += 60 + pad(data.len());
    }
    let mut a = b"!<arch>\n".to_vec();
    a.extend(header("/", first_size));
    a.extend_from_slice(&n32(symbols.len()).to_be_bytes());
    for (i, _) in &symbols {
        a.extend_from_slice(&offsets[*i].to_be_bytes());
    }
    for (_, n) in &symbols {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    let mut sorted = symbols.clone();
    sorted.sort_by(|x, y| x.1.cmp(y.1));
    a.extend(header("/", second_size));
    a.extend_from_slice(&n32(members.len()).to_le_bytes());
    for o in &offsets {
        a.extend_from_slice(&o.to_le_bytes());
    }
    a.extend_from_slice(&n32(sorted.len()).to_le_bytes());
    for (i, _) in &sorted {
        a.extend_from_slice(&(u16::try_from(*i).unwrap() + 1).to_le_bytes());
    }
    for (_, n) in &sorted {
        a.extend_from_slice(n.as_bytes());
        a.push(0);
    }
    if a.len() % 2 == 1 {
        a.push(b'\n');
    }
    for (name, data, _) in members {
        a.extend(header(&format!("{name}/"), data.len()));
        a.extend_from_slice(data);
        if a.len() % 2 == 1 {
            a.push(b'\n');
        }
    }
    a
}

/// A `/GL` object's header (what tells one), then `id`: the stand-in back
/// end knows each by it.
fn il(id: u8) -> Vec<u8> {
    let mut d = vec![0u8; 32];
    d[0..4].copy_from_slice(&[0, 0, 0xFF, 0xFF]);
    d[4] = 1;
    d[12..28].copy_from_slice(&turbonop_coff::LTCG_CLASS_ID);
    d.push(id);
    d
}

/// What the stand-in back end opened: each object's file, offset, size.
type Opened = std::sync::Arc<std::sync::Mutex<Vec<(PathBuf, u64, usize)>>>;

/// The back end's stand-in: object 1 defines `main` and calls `lib_f`;
/// object 2 (a library's) defines `lib_f` and calls `native_g`. The code
/// it "generates" defines both and calls `native_g` and `late_h`.
#[derive(Default)]
struct FakeBackEnd {
    opened: Opened,
}

impl Ltcg for FakeBackEnd {
    fn open(
        &mut self,
        _: &config::Config,
        _: u32,
        path: &Path,
        offset: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String> {
        self.opened
            .lock()
            .unwrap()
            .push((path.to_path_buf(), offset, data.len()));
        let publics = match data[32] {
            1 => vec![
                public("main", 2, None),
                public("lib_f", 1, None),
                public("il_only", 2, None),
            ],
            _ => vec![public("lib_f", 2, None), public("native_g", 1, None)],
        };
        let il = IlObject {
            publics,
            directives: Vec::new(),
            token: 0,
        };
        Ok(Box::leak(
            turbonop_linker::ltcg::stand_in(&il)
                .unwrap()
                .into_boxed_slice(),
        ))
    }

    fn generate(
        &mut self,
        link: &LtcgView<'_>,
    ) -> Result<GeneratedCode, Vec<turbonop_linker::resolve::LinkError>> {
        // Before it: lib_f from the library member's stand-in, native_g
        // from the native library; late_h unheard of.
        let def = |n: &str| link.globals[link.names.get(n.as_bytes()).unwrap() as usize].def;
        assert!(matches!(def("lib_f"), Def::Section { .. }));
        assert!(matches!(def("native_g"), Def::Section { .. }));
        assert!(!link.names.contains_key(&b"late_h"[..]));
        let code = object(
            &[0xE8, 0, 0, 0, 0, 0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 2), (6, 3)],
            &[("main", 1), ("lib_f", 1), ("native_g", 0), ("late_h", 0)],
        );
        Ok(GeneratedCode {
            coff: Box::leak(code.into_boxed_slice()),
            ..GeneratedCode::default()
        })
    }
}

/// A library's `/GL` member is opened in the library, at its data's
/// offset, when the search loads it; the generated object comes first,
/// the stand-ins leave, and what it alone refers to (`late_h`) is searched
/// for afterwards.
#[test]
fn a_librarys_gl_member_is_generated_with_the_rest() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-ltcg-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let native = object(&[0xC3], &[], &[("native_g", 1)]);
    let late = object(&[0xC3], &[], &[("late_h", 1)]);
    let member = il(2);
    let gl = archive(&[("libf.obj", &member, &["lib_f"])]);
    let nat = archive(&[
        ("g.obj", &native, &["native_g"]),
        ("h.obj", &late, &["late_h"]),
    ]);
    std::fs::write(dir.join("main.obj"), il(1)).unwrap();
    std::fs::write(
        dir.join("first.obj"),
        // (first_f calls il_only, which the generated code leaves out.)
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1)],
            &[("first_f", 1), ("il_only", 0)],
        ),
    )
    .unwrap();
    std::fs::write(dir.join("gl.lib"), &gl).unwrap();
    std::fs::write(dir.join("nat.lib"), &nat).unwrap();
    let p = |f: &str| dir.join(f).display().to_string();
    // (The inputs given as such: an absolute path elsewhere than Windows
    // begins with `/`, which the command line would take for an option.)
    let argv = [
        "/LTCG",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/NODEFAULTLIB",
    ]
    .map(str::to_owned);
    let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    config.inputs = ["first.obj", "main.obj", "gl.lib", "nat.lib"]
        .map(p)
        .to_vec();
    let backend = FakeBackEnd::default();
    let opened = backend.opened.clone();
    let mut errors = Vec::new();
    let resolved = resolve::resolve_with(config, Some(Box::new(backend)), &mut errors)
        .unwrap_or_else(|| panic!("{errors:?}"));
    // Opened: the command line's object whole, the member in its library.
    let opened = opened.lock().unwrap().clone();
    let at = gl.windows(member.len()).position(|w| w == member).unwrap();
    assert_eq!(
        opened,
        vec![
            (dir.join("main.obj"), 0, member.len()),
            (dir.join("gl.lib"), u64::try_from(at).unwrap(), member.len()),
        ]
    );
    // The generated object first, then the native files; no stand-ins.
    assert!(resolved.ltcg);
    let names: Vec<&str> = resolved.files.iter().map(|f| f.name.as_str()).collect();
    assert_eq!(names[0], resolve::LTCG_FILE);
    assert_eq!(names[1], p("first.obj"));
    assert!(
        names
            .iter()
            .all(|n| !n.contains("main.obj") && !n.contains("libf.obj")),
        "{names:?}"
    );
    let file_of =
        |n: &str| match resolved.globals[resolved.names.get(n.as_bytes()).unwrap() as usize].def {
            Def::Section { file, .. } => resolved.files[file as usize].name.clone(),
            d => panic!("{n}: {d:?}"),
        };
    assert_eq!(file_of("main"), resolve::LTCG_FILE);
    assert_eq!(file_of("lib_f"), resolve::LTCG_FILE);
    assert!(file_of("native_g").ends_with("(g.obj)"));
    assert!(file_of("late_h").ends_with("(h.obj)"));
    // What the generated code left out is dropped: not unresolved, not
    // looked for in the libraries (as link.exe has it).
    assert_eq!(
        resolved.globals[resolved.names.get(b"il_only").unwrap() as usize].def,
        Def::Dropped
    );
    // Where the generated object joined the link (its data is laid out
    // there): after g.obj, loaded before code generation, at h.obj, loaded
    // after.
    let join = resolved.ltcg_join as usize;
    assert!(names[join - 1].ends_with("(g.obj)"), "{names:?} {join}");
    assert!(names[join].ends_with("(h.obj)"), "{names:?} {join}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A back end for one object that defines `?f@@YAHXZ`, which notes the entry
/// point it was told of, and `main`, which it leaves out.
#[derive(Default)]
struct OneFunction {
    entry: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl Ltcg for OneFunction {
    fn open(
        &mut self,
        _: &config::Config,
        _: u32,
        _: &Path,
        _: u64,
        _: &'static [u8],
    ) -> Result<&'static [u8], String> {
        let il = IlObject {
            publics: vec![public("?f@@YAHXZ", 2, None), public("main", 2, None)],
            directives: Vec::new(),
            token: 0,
        };
        Ok(Box::leak(
            turbonop_linker::ltcg::stand_in(&il)
                .unwrap()
                .into_boxed_slice(),
        ))
    }

    fn generate(
        &mut self,
        link: &LtcgView<'_>,
    ) -> Result<GeneratedCode, Vec<turbonop_linker::resolve::LinkError>> {
        *self.entry.lock().unwrap() = link
            .entry
            .map(|g| String::from_utf8_lossy(link.globals[g as usize].name).into_owned());
        Ok(GeneratedCode {
            coff: Box::leak(object(&[0xC3], &[], &[("?f@@YAHXZ", 1)]).into_boxed_slice()),
            ..GeneratedCode::default()
        })
    }
}

/// Resolves a link of the `/GL` object `data` alone, its entry point `f`:
/// the errors' codes, and the entry point its back end was told of.
fn resolve_one(name: &str, data: Vec<u8>) -> (Vec<u32>, Option<String>) {
    let (errors, entry, _) = resolve_as(name, data, &["/ENTRY:f", "/SUBSYSTEM:CONSOLE"]);
    (errors, entry)
}

/// [`resolve_one`], with options of its own; the subsystem inferred, too.
fn resolve_as(
    name: &str,
    data: Vec<u8>,
    options: &[&str],
) -> (Vec<u32>, Option<String>, Option<config::Subsystem>) {
    let dir = std::env::temp_dir().join(format!("turbonop-link-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.obj"), data).unwrap();
    let argv = [&["/LTCG", "/NODEFAULTLIB"], options].concat();
    let argv = argv.into_iter().map(str::to_owned);
    let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    assert!(diags.is_empty(), "{diags:?}");
    config.inputs = vec![dir.join("f.obj").display().to_string()];
    let backend = OneFunction::default();
    let entry = backend.entry.clone();
    let mut errors = Vec::new();
    let resolved = resolve::resolve_with(config, Some(Box::new(backend)), &mut errors);
    let subsystem = resolved.and_then(|r| r.config.subsystem);
    let _ = std::fs::remove_dir_all(&dir);
    let entry = entry.lock().unwrap().clone();
    (errors.iter().map(|e| e.code).collect(), entry, subsystem)
}

/// Without `/SUBSYSTEM`, a `main` a `/GL` object defines makes a console
/// image, though nothing refers to it and no code is generated for it (a
/// DLL's).
#[test]
fn a_main_left_out_of_the_generated_code_gives_the_subsystem() {
    let (errors, _, subsystem) = resolve_as("ltcg-main", il(1), &["/DLL", "/NOENTRY"]);
    assert_eq!(errors, [0u32; 0]);
    assert_eq!(subsystem, Some(config::Subsystem::Console));
}

/// An option of link-time code generation that isn't done yet is a warning,
/// and the link goes on.
#[test]
fn an_ltcg_option_not_done_yet_is_a_warning() {
    let options = ["/ENTRY:f", "/SUBSYSTEM:CONSOLE", "/LTCG:INCREMENTAL"];
    let (errors, entry, _) = resolve_as("ltcg-undone", il(1), &options);
    assert_eq!(errors, [0]);
    assert_eq!(entry.as_deref(), Some("?f@@YAHXZ"));
}

/// An entry point given undecorated is matched before code generation: the
/// back end generates what only it refers to.
#[test]
fn an_undecorated_entry_point_is_generated() {
    let (errors, entry) = resolve_one("ltcg-entry", il(1));
    assert_eq!(errors, [0u32; 0]);
    assert_eq!(entry.as_deref(), Some("?f@@YAHXZ"));
}

/// A `/GL` object for a machine but x64 is refused, not generated as x64's.
#[test]
fn a_gl_object_of_another_machine_is_refused() {
    let mut data = il(1);
    data[6..8].copy_from_slice(&0x014Cu16.to_le_bytes());
    assert_eq!(resolve_one("ltcg-x86", data), (vec![1257], None));
}

/// A section of [`coff`]: its name, characteristics and contents.
struct Part(&'static str, u32, Vec<u8>);

/// An x64 object of `parts`, each with its section symbol (two records, the
/// first of them `2 * k`), then an external function for each `(name,
/// section)`. A part of a COMDAT's characteristics is one of any.
fn coff(parts: &[Part], functions: &[(&str, i16)]) -> Vec<u8> {
    let mut o = Vec::new();
    let contents: usize = parts.iter().map(|p| p.2.len()).sum();
    let count = 2 * parts.len() + functions.len();
    let mut at = 20 + 40 * parts.len();
    o.extend_from_slice(&0x8664u16.to_le_bytes());
    o.extend_from_slice(&u16::try_from(parts.len()).unwrap().to_le_bytes());
    for v in [0, n32(at + contents), n32(count), 0] {
        o.extend_from_slice(&v.to_le_bytes());
    }
    let short = |name: &str| {
        let mut n = [0u8; 8];
        n[..name.len()].copy_from_slice(name.as_bytes());
        n
    };
    for Part(name, characteristics, data) in parts {
        o.extend_from_slice(&short(name));
        for v in [0, 0, n32(data.len()), n32(at), 0, 0, 0, *characteristics] {
            o.extend_from_slice(&v.to_le_bytes());
        }
        at += data.len();
    }
    for part in parts {
        o.extend_from_slice(&part.2);
    }
    for (k, Part(name, characteristics, data)) in parts.iter().enumerate() {
        let section = i16::try_from(k + 1).unwrap();
        o.extend_from_slice(&short(name));
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&section.to_le_bytes());
        o.extend_from_slice(&[0, 0, 3, 1]);
        o.extend_from_slice(&n32(data.len()).to_le_bytes());
        o.extend_from_slice(&[0; 10]);
        o.push(if characteristics & COMDAT == 0 { 0 } else { 2 });
        o.extend_from_slice(&[0; 3]);
    }
    for (name, section) in functions {
        o.extend_from_slice(&short(name));
        o.extend_from_slice(&0u32.to_le_bytes());
        o.extend_from_slice(&section.to_le_bytes());
        o.extend_from_slice(&[0x20, 0, 2, 0]);
    }
    o.extend_from_slice(&4u32.to_le_bytes());
    o
}

/// `IMAGE_SCN_LNK_COMDAT`.
const COMDAT: u32 = 0x1000;
/// Code's characteristics.
const CODE: u32 = 0x6010_0020;
/// Debug information's.
const DEBUG: u32 = 0x4210_0040;

/// A `.debug$S` that names its object `name` and says its function `f` is
/// of type 0x1000.
fn debug_symbols(name: &str, f: &str) -> Vec<u8> {
    let mut symbols = Vec::new();
    let mut record = |kind: u16, body: &[u8]| {
        let body = [body, &vec![0; (2 + 4 - body.len() % 4) % 4]].concat();
        symbols.extend_from_slice(&u16::try_from(body.len() + 2).unwrap().to_le_bytes());
        symbols.extend_from_slice(&kind.to_le_bytes());
        symbols.extend_from_slice(&body);
    };
    // S_OBJNAME; S_GPROC32 (its type after six words) and S_END.
    record(0x1101, &[&[0; 4], name.as_bytes(), &[0]].concat());
    let mut function = vec![0u8; 24];
    function.extend_from_slice(&0x1000u32.to_le_bytes());
    function.extend_from_slice(&[0; 7]);
    function.extend_from_slice(f.as_bytes());
    function.push(0);
    record(0x1110, &function);
    record(0x0006, &[]);
    let mut data = 4u32.to_le_bytes().to_vec();
    data.extend_from_slice(&0xF1u32.to_le_bytes());
    data.extend_from_slice(&n32(symbols.len()).to_le_bytes());
    data.extend_from_slice(&symbols);
    data
}

/// A `.debug$T` of one type, 0x1000: a pointer to the type `to`.
fn debug_types(to: u32) -> Vec<u8> {
    let mut data = 4u32.to_le_bytes().to_vec();
    data.extend_from_slice(&[10, 0, 2, 0x10]);
    data.extend_from_slice(&to.to_le_bytes());
    data.extend_from_slice(&0x1_000Cu32.to_le_bytes());
    data
}

/// A back end for `/GL` objects that each define what `defines` says; the
/// code generated is `coff`, its symbol records `origins`' (by object, in
/// the link's order).
struct Generated {
    defines: fn(u8) -> Vec<&'static str>,
    coff: Vec<u8>,
    origins: Vec<Option<usize>>,
    places: Vec<u32>,
}

impl Ltcg for Generated {
    fn open(
        &mut self,
        _: &config::Config,
        place: u32,
        _: &Path,
        _: u64,
        data: &'static [u8],
    ) -> Result<&'static [u8], String> {
        self.places.push(place);
        let publics = (self.defines)(data[32]);
        let il = IlObject {
            publics: publics.iter().map(|n| public(n, 2, None)).collect(),
            directives: Vec::new(),
            token: 0,
        };
        Ok(Box::leak(
            turbonop_linker::ltcg::stand_in(&il)
                .unwrap()
                .into_boxed_slice(),
        ))
    }

    fn generate(
        &mut self,
        _: &LtcgView<'_>,
    ) -> Result<GeneratedCode, Vec<turbonop_linker::resolve::LinkError>> {
        let place = |o: &Option<usize>| o.map_or(resolve::NONE, |o| self.places[o]);
        Ok(GeneratedCode {
            coff: Box::leak(self.coff.clone().into_boxed_slice()),
            places: self.origins.iter().map(place).collect(),
            ..GeneratedCode::default()
        })
    }
}

/// Links `inputs` (written to a directory of its own; the rest of the
/// command line `more`) with `backend`: the directory, with `out.exe` in it.
fn link_generated(
    name: &str,
    inputs: &[(&str, Vec<u8>)],
    more: &[&str],
    backend: Generated,
) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("turbonop-link-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let mut words: Vec<String> = [
        "/LTCG",
        "/ENTRY:main",
        "/SUBSYSTEM:CONSOLE",
        "/NODEFAULTLIB",
        "/OPT:NOREF",
        "/FIXED",
    ]
    .iter()
    .chain(more)
    .map(|w| (*w).to_owned())
    .collect();
    words.push(format!("/OUT:{}", dir.join("out.exe").display()));
    let words = args::command_line(words, None, None, &|f| std::fs::read(f)).unwrap();
    let mut diags = Vec::new();
    let mut config = config::parse(&words, &mut diags);
    assert!(diags.is_empty(), "{diags:?}");
    for (name, data) in inputs {
        std::fs::write(dir.join(name), data).unwrap();
        config.inputs.push(dir.join(name).display().to_string());
    }
    let outcome = turbonop_linker::link::link_with(config, Box::new(backend));
    assert!(outcome.written, "{:?}", outcome.diagnostics);
    dir
}

/// Generated functions in COMDATs (`/O2`'s) are laid out before the native
/// objects' code; those in none (`/Od`'s), where the generated code joined
/// the link. (As link.exe 14.52 lays both out.)
#[test]
fn generated_code_is_placed_as_its_comdats_are() {
    for (comdat, first) in [(COMDAT, 0xF4), (0, 0xC3)] {
        let name = format!("ltcg-order-{comdat}");
        let native = coff(&[Part(".text$mn", CODE, vec![0xC3])], &[("native", 1)]);
        let backend = Generated {
            defines: |_| vec!["main"],
            coff: coff(
                &[Part(".text$mn", CODE | comdat, vec![0xF4])],
                &[("main", 1)],
            ),
            origins: Vec::new(),
            places: Vec::new(),
        };
        let inputs = [("native.obj", native), ("main.obj", il(1))];
        let dir = link_generated(&name, &inputs, &[], backend);
        let image = std::fs::read(dir.join("out.exe")).unwrap();
        // (The code's first byte: its section's contents, in the file.)
        let text = image.windows(8).position(|w| w == b".text\0\0\0").unwrap();
        let at = u32::from_le_bytes(image[text + 20..text + 24].try_into().unwrap());
        assert_eq!(image[at as usize], first, "{comdat:#x}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// With `/GUARD:CF`, the functions generated code refers to aren't taken to
/// be called through pointers, as those a native object compiled without
/// `/guard:cf` refers to are: the generated object says itself whose
/// addresses it takes.
#[test]
fn generated_code_is_no_unguarded_object() {
    let call = || {
        object(
            &[0xE8, 0, 0, 0, 0, 0xC3],
            &[(1, 1)],
            &[("main", 1), ("f", 0)],
        )
    };
    let function_count = |name: &str, main: Vec<u8>| {
        let backend = Generated {
            defines: |_| vec!["main"],
            coff: call(),
            origins: Vec::new(),
            places: Vec::new(),
        };
        let names = [("f", 1), ("__guard_fids_count", 0)];
        let f = object(&[0xC3], &[], &names);
        let inputs = [("main.obj", main), ("f.obj", f)];
        let dir = link_generated(name, &inputs, &["/GUARD:CF", "/MAP"], backend);
        let map = std::fs::read_to_string(dir.join("out.map")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        let line = map.lines().find(|l| l.contains("__guard_fids_count"));
        // (` 0000:00000001       __guard_fids_count ...`)
        let value = line.unwrap().trim().split([':', ' ']).nth(1).unwrap();
        u32::from_str_radix(value, 16).unwrap()
    };
    // (The entry point, and `f` if it's called by a native object.)
    assert_eq!(function_count("ltcg-guard-native", call()), 2);
    assert_eq!(function_count("ltcg-guard-generated", il(1)), 1);
}

/// Each `/GL` object is a module of the PDB, named for it, with its own
/// functions and debug information (its types as its functions name them),
/// after the objects loaded before code generation; what no one object gave,
/// the data, is the module `* CIL *`'s. (As link.exe 14.52 writes them; an
/// object with no code has a module too.)
#[test]
fn each_gl_object_is_a_module_of_the_pdb() {
    const INT: u32 = 0x74;
    const CHAR: u32 = 0x70;
    let parts = [
        Part(".debug$S", DEBUG, debug_symbols("one", "main")),
        Part(".debug$T", DEBUG, debug_types(INT)),
        Part(".debug$S", DEBUG, debug_symbols("two", "other")),
        Part(".debug$T", DEBUG, debug_types(CHAR)),
        Part(".text$mn", CODE | COMDAT, vec![0xC3]),
        Part(".text$mn", CODE | COMDAT, vec![0xF4, 0xC3]),
        Part(".data", 0xC010_0040, vec![1, 2, 3]),
    ];
    let of_section = [Some(0), Some(0), Some(1), Some(1), Some(0), Some(1), None];
    let backend = Generated {
        defines: |id| match id {
            1 => vec!["main"],
            2 => vec!["other"],
            _ => vec![],
        },
        coff: coff(&parts, &[("main", 5), ("other", 6)]),
        // (A section symbol's second record has no origin.)
        origins: of_section
            .iter()
            .flat_map(|&o| [o, None])
            .chain([Some(0), Some(1)])
            .collect(),
        places: Vec::new(),
    };
    let native = object(&[0xC3, 0xC3, 0xC3, 0xC3], &[], &[("native", 1)]);
    let inputs = [
        ("one.obj", il(1)),
        ("native.obj", native),
        ("two.obj", il(2)),
        ("three.obj", il(3)),
    ];
    let dir = link_generated("ltcg-modules", &inputs, &["/DEBUG"], backend);
    let data = std::fs::read(dir.join("out.pdb")).unwrap();
    let pdb = turbonop_pdb::Pdb::parse(&data).unwrap();
    let dbi = pdb.dbi().unwrap();
    let path = |name: &str| {
        let path = std::path::absolute(dir.join(name)).unwrap();
        path.display().to_string().into_bytes()
    };
    let modules: Vec<(Vec<u8>, Vec<u8>)> = dbi
        .modules()
        .iter()
        .map(|m| (m.name.to_vec(), m.object_name.to_vec()))
        .collect();
    let object = |name: &str| (path(name), path(name));
    assert_eq!(
        modules,
        [
            object("native.obj"),
            object("one.obj"),
            object("two.obj"),
            object("three.obj"),
            (b"* CIL *".to_vec(), Vec::new()),
            (b"* Linker *".to_vec(), Vec::new()),
        ]
    );
    // Each module's piece of the image, by its size.
    let module_of = |size: i32| {
        let contributions = dbi.section_contribs().unwrap();
        let mut found = contributions.iter().filter(|c| c.size.get() == size);
        let module = found.next().expect("its contribution").module_index.get();
        assert!(found.next().is_none());
        module
    };
    assert_eq!([4, 1, 2, 3].map(module_of), [0, 1, 2, 4]);
    // Each one's function, its type its own object's.
    let types = pdb.types().unwrap();
    for (module, name, to) in [(1, "main", INT), (2, "other", CHAR)] {
        let stream = pdb.module_stream(&dbi.modules()[module]).unwrap().unwrap();
        let b = stream.symbol_bytes();
        let functions: Vec<usize> = b
            .windows(4)
            .enumerate()
            .filter(|(at, w)| at % 4 == 0 && w[2..] == [0x10, 0x11])
            .map(|(at, _)| at)
            .collect();
        let [at] = functions[..] else {
            panic!("{module}: {functions:?}");
        };
        assert!(b[at + 39..].starts_with(name.as_bytes()));
        let ty = u32::from_le_bytes(b[at + 28..at + 32].try_into().unwrap());
        let record = types.record(turbonop_codeview::TypeIndex(ty)).unwrap();
        assert_eq!(record.data[..4], to.to_le_bytes(), "{name}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A link with an undefined symbol ends before any code is generated
/// (the stand-in back end would panic): LNK2001 for each, native objects'
/// too, about the object that refers to it, then the entry point no option
/// names; with `/FORCE`, code is generated all the same, unless the entry
/// point is the undefined one.
#[test]
fn an_undefined_symbol_ends_the_link_before_code_is_generated() {
    let dir = std::env::temp_dir().join(format!("turbonop-link-ltcg-ends-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("main.obj"), il(1)).unwrap();
    let calls = object(
        &[0xE8, 0, 0, 0, 0, 0xC3],
        &[(1, 1)],
        &[("first_f", 1), ("nowhere", 0)],
    );
    std::fs::write(dir.join("first.obj"), calls).unwrap();
    for (options, last) in [
        (&["/ENTRY:main"][..], None),
        (&[][..], Some("mainCRTStartup")),
        (&["/FORCE", "/ENTRY:none"][..], None),
    ] {
        let argv = ["/LTCG", "/SUBSYSTEM:CONSOLE", "/NODEFAULTLIB"]
            .iter()
            .chain(options)
            .map(|&o| o.to_owned());
        let words = args::command_line(argv, None, None, &|f| std::fs::read(f)).unwrap();
        let mut config = config::parse(&words, &mut Vec::new());
        config.inputs = ["first.obj", "main.obj"]
            .map(|f| dir.join(f).display().to_string())
            .to_vec();
        config.out = Some(dir.join("out.exe"));
        let mut errors = Vec::new();
        let backend = Box::new(FakeBackEnd::default());
        assert!(resolve::resolve_with(config, Some(backend), &mut errors).is_none());
        let said: Vec<(u32, &str)> = errors
            .iter()
            .map(|e| (e.code, e.message.rsplit(' ').next().unwrap()))
            .collect();
        let mut want = vec![(2001, "nowhere"), (2001, "lib_f")];
        if options.contains(&"/ENTRY:none") {
            want.insert(0, (2001, "none"));
        }
        want.extend(last.map(|entry| (2001, entry)));
        want.push((1120, "symbols"));
        assert_eq!(said, want, "{options:?}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
