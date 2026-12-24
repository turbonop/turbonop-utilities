//! The libraries programs load by name as they run
//! ([`turbonop_references::loads`]): one program, on every platform (tools/
//! deps/dynamic.c).

use std::path::Path;

use turbonop_program::Opened;
use turbonop_references::loads::{self, Known, Library, Loads, Name};

/// What `file` loads, its functions named: a line for each call, then for
/// each name another may be given.
fn lines(file: &str) -> Vec<String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/deps/dynamic")
        .join(file);
    let opened =
        Opened::open_or_infer(&path, None, turbonop_macho::SliceChoice::default()).unwrap();
    let program = opened.program().unwrap();
    let x = program.references().unwrap();
    let found: Loads = loads::find(&program.image, x);
    assert_eq!(found.unread, None);
    let of_name = |name: &Name| match name {
        Name::Constant { text, known } => {
            let known = if *known == Known::Certain {
                ""
            } else {
                "likely "
            };
            format!("{known}{text}")
        }
        Name::None => "none".into(),
        Name::Address => "by address".into(),
        Name::Ordinal(n) => format!("#{n}"),
        Name::Passed => "passed".into(),
        Name::Unknown => "unknown".into(),
    };
    let mut out: Vec<String> = Vec::new();
    for c in &found.calls {
        let name = of_name(&c.name);
        let flags = match c.flags {
            None => String::new(),
            Some(None) => ", flags unknown".into(),
            Some(Some(f)) => format!(", {f:#x}"),
        };
        let of = match c.library {
            Library::None => String::new(),
            Library::Unknown => " of unknown".into(),
            Library::All => " of all".into(),
            Library::Of(at) => {
                let i = found.calls.iter().position(|c| c.address == at).unwrap();
                format!(" of {}", of_name(&found.calls[i].name))
            }
        };
        let through = if c.through.is_some() { " through" } else { "" };
        out.push(format!("{}({name}{flags}){of}{through}", c.routine.name));
    }
    out.extend(found.possible.iter().map(|p| {
        let table = if p.table.is_some() { " in a table" } else { "" };
        format!("possible {}{table}", p.name)
    }));
    out
}

/// Asserts that each of `expected` is a line of `found`, and no other is.
fn same(file: &str, mut expected: Vec<String>) {
    let mut found = lines(file);
    found.sort();
    expected.sort();
    assert_eq!(found, expected, "{file}");
}

/// What every program has: the constants its calls are given, through a
/// function of its own too; that a name computed, one of two, one of a
/// table's, and one in a buffer that can change aren't known; and which
/// names those may be.
fn windows(name: &str) -> Vec<String> {
    let mut out: Vec<String> = [
        "LoadLibraryA(plugin.dll)",
        "GetProcAddress(plugin_start) of plugin.dll",
        "LoadLibraryExA(flagged.dll, 0x800)",
        "LoadLibraryExA(passed, flags unknown)",
        "LoadLibraryExA(passed.dll, 0x800) through",
        "LoadLibraryExA(passed_too.dll, flags unknown) through",
        "LoadLibraryA(unknown)",
        "LoadLibraryA(unknown)",
        "LoadLibraryA(unknown)",
        "LoadLibraryA(unknown)",
        "GetModuleHandleA(none)",
        "GetProcAddress(#7) of none",
        "LoadLibraryW(wide)",
        "GetModuleHandleA(there.dll)",
    ]
    .map(String::from)
    .to_vec();
    // (clang passes this function's arguments in registers of its own
    // choice on 32-bit x86, where only it calls it: they aren't known.)
    if name == "x86.exe" {
        out.retain(|l| !l.contains("passed"));
        out.push("LoadLibraryExA(unknown, flags unknown)".into());
    }
    out.extend(possible("", ".dll"));
    out
}

fn unix(prefix: &str, ending: &str) -> Vec<String> {
    let lib = |name: &str| format!("{prefix}lib{name}{ending}");
    let mut out = vec![
        format!("dlopen({}, 0x2)", lib("plugin")),
        format!("dlsym(plugin_start) of {}", lib("plugin")),
        format!("dlopen({}, 0x1)", lib("flagged")),
        "dlopen(passed, flags unknown)".into(),
        format!("dlopen({}, 0x1) through", lib("passed")),
        format!("dlopen({}, flags unknown) through", lib("passed_too")),
        "dlsym(anywhere) of all".into(),
    ];
    out.extend(std::iter::repeat_n("dlopen(unknown, 0x2)".to_string(), 4));
    out.extend(possible(&format!("{prefix}lib"), ending));
    out
}

fn possible(prefix: &str, ending: &str) -> impl Iterator<Item = String> {
    [
        ("first", ""),
        ("second", ""),
        ("table1", " in a table"),
        ("table2", " in a table"),
        ("table3", " in a table"),
        ("written", ""),
    ]
    .into_iter()
    .map(move |(name, how)| format!("possible {prefix}{name}{ending}{how}"))
}

#[test]
fn pe() {
    for file in ["x64.exe", "x64-debug.exe", "x86.exe", "arm64.exe"] {
        same(file, windows(file));
    }
}

#[test]
fn elf() {
    for file in ["x64.elf", "arm64.elf", "riscv64.elf"] {
        same(file, unix("", ".so"));
    }
    // (32-bit x86: as for Windows; and what is relative to a register that
    // lives through a call isn't certain.)
    let mut expected = unix("", ".so");
    expected.retain(|l| !l.contains("passed") && !l.starts_with("dlsym(plugin"));
    expected.push("dlopen(unknown, flags unknown)".into());
    expected.push("dlsym(likely plugin_start) of libplugin.so".into());
    same("x86.elf", expected);
}

#[test]
fn macho() {
    for file in ["arm64.macho", "x64.macho"] {
        let mut expected = unix("@rpath/", ".dylib");
        expected.push("NSAddImage(/usr/lib/libadded.dylib)".into());
        same(file, expected);
    }
}

#[test]
fn wasm() {
    same("wasm32.wasm", unix("", ".wasm"));
}

/// A program that loads nothing by name says so; it isn't unread.
#[test]
fn none() {
    assert_eq!(lines("libplugin.so"), Vec::<String>::new());
    assert_eq!(lines("plugin.dll"), Vec::<String>::new());
}

/// Damaged programs: whatever is found, it comes to an end.
#[test]
fn damaged() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/deps/dynamic");
    let copy = std::env::temp_dir().join(format!("turbonop-loads-{}", std::process::id()));
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut next = |below: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        usize::try_from(state % u64::try_from(below).unwrap()).unwrap()
    };
    let mut read = 0;
    for file in [
        "x64.exe",
        "x86.exe",
        "arm64.elf",
        "riscv64.elf",
        "x86.elf",
        "arm64.macho",
        "wasm32.wasm",
    ] {
        let whole = std::fs::read(directory.join(file)).unwrap();
        for _ in 0..40 {
            let mut data = whole.clone();
            for _ in 0..=next(8) {
                let at = next(data.len());
                data[at] = next(256).to_le_bytes()[0];
            }
            std::fs::write(&copy, &data).unwrap();
            let slice = turbonop_macho::SliceChoice::default();
            let Ok(opened) = Opened::open_or_infer(&copy, None, slice) else {
                continue;
            };
            let Ok(program) = opened.program() else {
                continue;
            };
            if let Ok(x) = program.references() {
                loads::find(&program.image, x);
                read += 1;
            }
        }
    }
    std::fs::remove_file(&copy).ok();
    assert!(read > 100, "{read}");
}

/// A .NET assembly's graph is of IL, whatever machine its header is for: no
/// reader of it takes IL for that machine's code.
#[test]
fn an_assemblys_code_is_il() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/clr/Sample.dll");
    let opened =
        Opened::open_or_infer(&path, None, turbonop_macho::SliceChoice::default()).unwrap();
    let program = opened.program().unwrap();
    let x = program.references().unwrap();
    assert_eq!(x.arch, turbonop_core::Arch::Msil);
    let node = |name: &str| x.ids().find(|&n| x.names[n as usize].starts_with(name));
    let from = node("Sample.Point::ToString(").unwrap();
    let to = node("Sample.Point::PrintMembers(").unwrap();
    let called = turbonop_references::startup::callees(&program.image, x, from);
    assert!(called.iter().any(|&(n, _)| n == to), "{called:?}");
}
