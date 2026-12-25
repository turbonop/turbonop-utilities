//! [`dotnet`] against System.Reflection.Metadata: the fixtures (testdata/clr,
//! built by tools/clr/build.cmd) dumped as tools/clr/ClrDump.cs dumps them,
//! line for line against its committed output; and, where there's a `dotnet`
//! to run the oracle, the machine's framework assemblies against it live.
//! (The lines that say more than it does, [`dotnet::MORE`], are left out.
//! The MSIL opcode table against System.Reflection.Emit's is turbonop-msil's
//! test.)

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use turbonop_dump::dotnet::{self, Options};

fn testdata(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../testdata/clr")
        .join(name)
}

/// The dump of `data`, or why it can't be dumped.
fn dump(options: &Options, data: &[u8]) -> Result<String, String> {
    let mut out = Vec::new();
    let done = dotnet::dump(&mut out, options, "the file", data).unwrap();
    done.map_err(|e| e.to_string())?;
    Ok(String::from_utf8(out).unwrap())
}

/// What ClrDump dumps of `data`.
fn as_the_oracle(data: &[u8]) -> String {
    let options = Options {
        native: false,
        pdb: false,
        ..Options::all()
    };
    let all = dump(&options, data).unwrap();
    let lines = all.lines().filter(|l| !l.starts_with(dotnet::MORE));
    lines.collect::<Vec<_>>().join("\n")
}

/// The oracle's `dump` without a PDB's imports as it decodes them: they are
/// written otherwise here (and turbonop-clr's tests compare them).
fn without_imports(dump: &str) -> String {
    let lines = dump.lines().filter(|l| !l.starts_with("  using "));
    lines.collect::<Vec<_>>().join("\n")
}

/// Where the two first differ, with the lines before.
fn first_difference(ours: &str, theirs: &str) -> Option<String> {
    let (a, b): (Vec<&str>, Vec<&str>) = (ours.lines().collect(), theirs.lines().collect());
    let i = (0..a.len().max(b.len())).find(|&i| a.get(i) != b.get(i))?;
    let mut s = format!("line {}:\n", i + 1);
    for line in &a[i.saturating_sub(3)..i.min(a.len())] {
        let _ = writeln!(s, "   {line}");
    }
    let _ = writeln!(s, " - {}", b.get(i).unwrap_or(&"<end>"));
    let _ = writeln!(s, " + {}", a.get(i).unwrap_or(&"<end>"));
    Some(s)
}

/// The newest .NET runtime's assemblies, where there is one.
fn framework_dir() -> Option<PathBuf> {
    let out = Command::new("dotnet")
        .arg("--list-runtimes")
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    // (The oldest is first.)
    text.lines()
        .filter_map(|line| {
            let (version, dir) = line
                .strip_prefix("Microsoft.NETCore.App ")?
                .split_once(" [")?;
            Some(Path::new(dir.trim_end_matches(']')).join(version))
        })
        .rfind(|dir| dir.join("System.Private.CoreLib.dll").is_file())
}

fn check(name: &str) {
    let data = std::fs::read(testdata(name)).unwrap();
    let theirs = std::fs::read_to_string(testdata(&format!("{name}.dump.txt")))
        .unwrap()
        .replace("\r\n", "\n");
    let ours = as_the_oracle(&data);
    if let Some(d) = first_difference(&ours, &without_imports(&theirs)) {
        panic!("{name} differs from the oracle at {d}");
    }
}

#[test]
fn sample_dll_matches_the_oracle() {
    check("Sample.dll");
}

#[test]
fn sample_pdb_matches_the_oracle() {
    check("Sample.pdb");
}

#[test]
fn debugging_matches_the_oracle() {
    check("Debugging.dll");
    check("Debugging.pdb");
    check("Legacy.dll");
}

/// Dumps the file at `path`, with what is beside it.
fn dump_file(options: &Options, path: &Path) -> String {
    let mut out = Vec::new();
    let data = std::fs::read(path).unwrap();
    let done = dotnet::dump(&mut out, options, path.to_str().unwrap(), &data);
    done.unwrap().unwrap();
    String::from_utf8(out).unwrap()
}

/// What a PDB says, with its assembly's names: a file's own, its assembly
/// beside it; an assembly's, beside it, or embedded in it.
#[test]
fn a_pdb_and_its_assembly() {
    let constants = Options {
        only: vec![turbonop_clr::TableId::LocalConstant],
        ..Options::default()
    };
    let named = "    = [System.Runtime]System.Decimal -12345.678\n";
    let of_pdb = dump_file(&constants, &testdata("Debugging.pdb"));
    assert!(of_pdb.contains(named), "{of_pdb}");
    // (Nothing is beside this one: its types are tokens.)
    let alone = dump(
        &constants,
        &std::fs::read(testdata("Debugging.pdb")).unwrap(),
    )
    .unwrap();
    assert!(
        alone.contains("    = 0x01000008 0x834e61bc000000000000000000\n"),
        "{alone}"
    );

    let with_pdb = Options {
        pdb: true,
        ..Options::default()
    };
    let of_dll = dump_file(&with_pdb, &testdata("Debugging.dll"));
    assert!(
        of_dll.starts_with("    = the PDB beside it:\nDocument[1] "),
        "{of_dll}"
    );
    for said in [
        named,
        "    = using static [System.Runtime]System.Math\n",
        "    = async method stepping: await at IL_0071, to IL_008f\n",
        "    =   await at IL_00e6, to IL_0105\n",
        "    = embedded source: 3634 bytes, deflated to ",
        "    =   language=C#\n",
    ] {
        assert!(of_dll.contains(said), "{said:?} in {of_dll}");
    }
    let of_dll = dump_file(&with_pdb, &testdata("Legacy.dll"));
    assert!(
        of_dll.starts_with("    = the PDB embedded in it:\n"),
        "{of_dll}"
    );
    for said in [
        "default namespace: Old",
        r#"xmlns:book="urn:books""#,
        "using Txt = System.Text",
    ] {
        assert!(
            of_dll.contains(&format!("    = {said}\n")),
            "{said:?} in {of_dll}"
        );
    }
    let of_exe = dump_file(&with_pdb, &testdata("Hello.exe"));
    assert_eq!(of_exe, "    = no PDB is embedded in it, or beside it\n");
}

#[test]
fn netmodule_matches_the_oracle() {
    check("Sample.Extra.netmodule");
}

#[test]
fn hello_exe_matches_the_oracle() {
    check("Hello.exe");
}

/// (Its metadata: ClrDump doesn't read native code. See below.)
#[test]
fn ready_to_run_dll_matches_the_oracle() {
    check("ReadyToRun.dll");
}

/// The oracle's dump of `path`, if it runs here.
fn oracle(path: &Path) -> Option<String> {
    let out = Command::new("dotnet")
        .arg(testdata("oracle/ClrDump.dll"))
        .arg(path)
        .output()
        .ok()?;
    if !out.status.success() {
        eprintln!(
            "the oracle didn't run: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return None;
    }
    Some(String::from_utf8(out.stdout).unwrap())
}

fn compare_with_oracle(path: &Path) -> Result<(), String> {
    let Some(theirs) = oracle(path) else {
        return Ok(());
    };
    let data = std::fs::read(path).unwrap();
    let ours = as_the_oracle(&data);
    match first_difference(&ours, &without_imports(&theirs)) {
        Some(d) => Err(format!("{} differs from the oracle at {d}", path.display())),
        None => Ok(()),
    }
}

#[test]
fn framework_assemblies_match_the_oracle() {
    let Some(dir) = framework_dir() else {
        eprintln!("no dotnet: skipped");
        return;
    };
    // A facade of forwarders, generics-heavy collections and LINQ,
    // interop, and a few resources.
    let names = [
        "System.Runtime.dll",
        "System.Collections.dll",
        "System.Linq.dll",
        "System.Console.dll",
        "System.Private.Uri.dll",
        "System.Runtime.InteropServices.dll",
    ];
    let mut failures = Vec::new();
    for n in names {
        let p = dir.join(n);
        if p.exists()
            && let Err(e) = compare_with_oracle(&p)
        {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Every framework assembly against the oracle (minutes: run by hand,
/// `cargo test -p turbonop-dump -- --ignored`).
#[test]
#[ignore]
fn every_framework_assembly_matches_the_oracle() {
    let Some(dir) = framework_dir() else {
        return;
    };
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|e| e == "dll"))
        .filter(|p| {
            std::fs::read(p)
                .ok()
                .and_then(|d| dump(&Options::usual(), &d).ok())
                .is_some()
        })
        .collect();
    files.sort();
    let failures: Vec<String> = turbonop_par::map(&files, 1, |p| compare_with_oracle(p).err())
        .into_iter()
        .flatten()
        .collect();
    assert!(
        failures.is_empty(),
        "{} failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn a_ready_to_run_image_s_native_code() {
    let data = std::fs::read(testdata("ReadyToRun.dll")).unwrap();
    let options = Options {
        native: true,
        ..Options::default()
    };
    let text = dump(&options, &data).unwrap();
    // (As tools/clr/readytorun.py lays it out.)
    for expected in [
        "ReadyToRun version=9.1 flags=0x1 (platform-neutral source) machine=x64 rva=0x8160\n",
        "  section 104 ExceptionInfo rva=0x8118 size=0x10\n",
        "NativeMethod[3] functions=3-4 cold=- Compiled.Program::Guarded(int32)\n\
         \u{20} function 0x6030+0x1d unwind=0x8084\n\
         \u{20} function 0x6050+0x1a unwind=0x8090\n\
         \u{20} needs type [System.Console]System.Console\n\
         \u{20} needs string \"done\"\n\
         \u{20} try +0x4..+0xa finally handler +0x20..+0x3a\n\
         \u{20} at +0x0 prolog\n\
         \u{20} at +0x4 IL_0000\n\
         \u{20} at +0xa IL_0001 call\n",
        "NativeMethod[4] functions=5 cold=- Compiled.Program::Same<int32>(!!0)\n",
        "ImportSection[2] rva=0xa008 size=0x18 type=2 flags=0x0 cellsize=8 cells=3\n",
        "ImportCell[3] rva=0xa010 section=2 signature=0x801a call Compiled.Program::Twice(int32)\n",
    ] {
        assert!(text.contains(expected), "{expected}\n-- in --\n{text}");
    }
    assert!(!text.contains("undecodable"), "{text}");
}

#[test]
fn one_table() {
    let data = std::fs::read(testdata("Sample.dll")).unwrap();
    let of = |name: &str| {
        let options = Options {
            only: vec![dotnet::table_named(name).unwrap()],
            ..Options::default()
        };
        dump(&options, &data).unwrap()
    };
    let references = of("assemblyref");
    assert_eq!(references.lines().count(), 5, "{references}");
    assert!(references.lines().all(|l| l.starts_with("AssemblyRef[")));
    // One that ClrDump has under other rows alone: by its columns.
    let nested = of("0x29");
    assert_eq!(nested.lines().count(), 8, "{nested}");
    assert!(
        nested.starts_with("NestedClass[1] nested_class=0x11 enclosing_class=0x8\n"),
        "{nested}"
    );
    // (A method's IL is asked for by itself.)
    assert!(!of("MethodDef").contains("IL_0000"));
    assert_eq!(dotnet::table_named("Nonesuch"), None);
}

#[test]
fn what_a_resource_s_values_are() {
    let data = std::fs::read(testdata("Sample.dll")).unwrap();
    let options = Options {
        resources: true,
        ..Options::default()
    };
    let text = dump(&options, &data).unwrap();
    // (As tools/clr/Sample.resources' maker writes them.)
    let value = |name: &str| {
        let mut lines = text.lines();
        let entry = format!("  entry \"{name}\" ");
        lines.find(|l| l.starts_with(&entry)).unwrap();
        lines.next().unwrap().strip_prefix(dotnet::MORE)
    };
    assert_eq!(value("greeting"), Some("\"Hello, resources\""));
    assert_eq!(value("int"), Some("-123456"));
    assert_eq!(value("double"), Some("-2.5"));
    assert_eq!(value("letter"), Some("\"q\""));
    assert_eq!(value("flag"), Some("True"));
    // (Of these, the bytes are shown alone.)
    assert_eq!(value("date"), None);
}

#[test]
fn what_is_neither() {
    let options = Options::all();
    for data in [&b""[..], b"MZ", b"text"] {
        let e = dump(&options, data).unwrap_err();
        assert_eq!(
            e,
            "the file: not a .NET assembly or module, nor a portable PDB"
        );
    }
    // A PE image, cut short.
    let image = std::fs::read(testdata("Sample.dll")).unwrap();
    let e = dump(&options, &image[..200]).unwrap_err();
    assert!(!e.contains("not a .NET"), "{e}");
    let e = dump(&options, b"BSJB").unwrap_err();
    assert!(e.starts_with("the file: "), "{e}");
}

/// A damaged file is dumped as far as it goes, or is an error.
#[test]
fn damage() {
    for name in [
        "Sample.dll",
        "Sample.pdb",
        "ReadyToRun.dll",
        "Debugging.pdb",
        "Legacy.dll",
    ] {
        let data = std::fs::read(testdata(name)).unwrap();
        let places: Vec<usize> = (0..data.len()).step_by(61).collect();
        turbonop_par::map(&places, 1, |&at| {
            let mut changed = data.clone();
            changed[at] ^= 0xff;
            let _ = dump(&Options::all(), &changed);
            let _ = dump(&Options::all(), &data[..at]);
        });
    }
}
