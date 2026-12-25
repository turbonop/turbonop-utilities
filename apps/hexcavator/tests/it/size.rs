//! `hexcavator size` end to end, over SizeBench's test binaries.

mod disassembly;
mod formats;

use std::path::{Path, PathBuf};
use std::process::Command;

fn bin(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/sizebench/bin")
        .join(name)
}

fn hexcavator(args: &[&std::ffi::OsStr]) -> (bool, String, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(args)
        .output()
        .unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

#[test]
fn sizebench_mode_matches_the_oracle() {
    let image = bin("SizeBenchV2.AnalysisEngine.Tests.CppDll.dll");
    let (ok, stdout, stderr) =
        hexcavator(&["size".as_ref(), image.as_os_str(), "-sizebench".as_ref()]);
    assert!(ok, "{stderr}");
    let oracle = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/sizebench/oracle/SizeBenchV2.AnalysisEngine.Tests.CppDll.txt"),
    )
    .unwrap();
    let expected: Vec<&str> = oracle
        .lines()
        .filter(|l| !l.starts_with("SYMBOL "))
        .collect();
    let actual: Vec<&str> = stdout.lines().collect();
    assert_eq!(actual, expected);
}

/// Without --by, what isn't text is by sections (it was the overview's
/// text), and so is what a filter leaves.
#[test]
fn structured_without_sources() {
    let image = bin("PEParser.Tests.Dllx64.dll");
    let run = |options: &[&str]| {
        let mut args = vec!["size".as_ref(), image.as_os_str()];
        args.extend(options.iter().map(std::ffi::OsStr::new));
        let (ok, stdout, stderr) = hexcavator(&args);
        assert!(ok, "{stderr}");
        stdout
    };
    let json: serde_json::Value = serde_json::from_str(&run(&["--json"])).unwrap();
    assert_eq!(json["sources"], serde_json::json!(["sections"]));
    for options in [
        &["--json"][..],
        &["--csv"],
        &["--tsv"],
        &["--source-filter", "text"],
    ] {
        let by = [options, &["--by", "sections"]].concat();
        assert_eq!(run(options), run(&by), "{options:?}");
    }
}

#[test]
fn table_mode() {
    let image = bin("PEParser.Tests.Dllx64.dll");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-limit".as_ref(),
        "3".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("(x64)"));
    assert!(stdout.contains("PEParser.Tests.Dllx64.pdb"));
    // Every section, with its groups indented below it.
    for name in [
        ".text", ".rdata", ".data", ".pdata", ".gfids", ".rsrc", ".reloc",
    ] {
        assert!(
            stdout.lines().any(|l| l.starts_with(&format!("{name} "))),
            "{name}"
        );
    }
    assert!(stdout.contains("\n  .text$mn "));
    assert!(stdout.contains("\n  [base relocations] "));
    // Totals and the top 3 libraries and compilands.
    assert!(stdout.contains("Total                                   950,272        949,902"));
    assert!(stdout.contains("Libraries: 9 (by file size, top 3; --limit 0 lists all)"));
    assert!(stdout.contains("Compilands: 38 (by file size, top 3; --limit 0 lists all)"));
    let libraries = stdout
        .split("Libraries:")
        .nth(1)
        .unwrap()
        .split("Compilands:")
        .next()
        .unwrap();
    assert_eq!(libraries.lines().filter(|l| l.contains(":\\")).count(), 3);
    assert!(stdout.contains("Attributed to compilands: "));
}

#[test]
fn explicit_pdb() {
    let image = bin("PEParser.Tests.Dllx64.dll");
    let pdb = bin("PEParser.Tests.Dllx64.pdb");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-pdb".as_ref(),
        pdb.as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("PEParser.Tests.Dllx64.pdb"));
}

#[test]
fn errors() {
    // Another binary's PDB.
    let image = bin("PEParser.Tests.Dllx64.dll");
    let other = bin("PEParser.Tests.Dllx86.pdb");
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-pdb".as_ref(),
        other.as_os_str(),
    ]);
    assert!(!ok);
    assert!(stderr.contains("does not match"), "{stderr}");

    // A /DEBUG:FASTLINK PDB.
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        bin("SizeBenchV2.AnalysisEngine.Tests.Dllx64MinimalPDB.dll").as_os_str(),
    ]);
    assert!(!ok);
    assert!(stderr.contains("FASTLINK"), "{stderr}");

    // No PDB beside the image.
    let dir = std::env::temp_dir().join(format!("turbonop-size-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let lonely = dir.join("PEParser.Tests.Dllx64.dll");
    std::fs::copy(&image, &lonely).unwrap();
    // (Reported by its sections, as any image without debug information
    // is, with a note saying why.)
    let (ok, stdout, stderr) = hexcavator(&["size".as_ref(), lonely.as_os_str()]);
    std::fs::remove_dir_all(&dir).ok();
    assert!(ok, "{stderr}");
    assert!(stdout.contains("FILE SIZE"), "{stdout}");
    assert!(stderr.contains("no matching PDB found"), "{stderr}");

    // Not an image; no such file; bad usage.
    let pdb = bin("PEParser.Tests.Dllx64.pdb");
    let (ok, _, stderr) = hexcavator(&["size".as_ref(), pdb.as_os_str()]);
    assert!(!ok && !stderr.is_empty());
    let (ok, _, _) = hexcavator(&["size".as_ref(), "no-such-file.dll".as_ref()]);
    assert!(!ok);
    let (ok, _, stderr) = hexcavator(&["size".as_ref()]);
    assert!(!ok && stderr.contains("usage"));
}

/// Sums the `filesize` column (the last) of CSV output.
fn csv_file_total(csv: &str) -> i64 {
    csv.lines()
        .skip(1)
        .map(|l| l.rsplit(',').next().unwrap().parse::<i64>().unwrap())
        .sum()
}

#[test]
fn bloaty_mode_labels_every_byte() {
    let image = bin("PEParser.Tests.Dllx64.dll");
    let len = std::fs::metadata(&image).unwrap().len() as i64;
    for sources in [
        "sections",
        "sections,symbols",
        "compileunits",
        "libraries,groups",
    ] {
        let (ok, stdout, stderr) = hexcavator(&[
            "size".as_ref(),
            image.as_os_str(),
            "-d".as_ref(),
            sources.as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            "-csv".as_ref(),
        ]);
        assert!(ok, "{sources}: {stderr}");
        let header = stdout.lines().next().unwrap();
        assert_eq!(header, format!("{sources},vmsize,filesize"));
        assert_eq!(csv_file_total(&stdout), len, "{sources}");
    }
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "sections".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("    FILE SIZE        VM SIZE    \n"));
    assert!(stdout.contains("    .rsrc\n"));
    assert!(stdout.contains("    [PE Headers]\n"));
    assert!(stdout.trim_end().ends_with("TOTAL"));
    // JSON.
    let (ok, stdout, _) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "sections".as_ref(),
        "-json".as_ref(),
    ]);
    assert!(ok);
    assert!(
        stdout.starts_with(
            "{\"schemaVersion\":1,\"sources\":[\"sections\"],\"diff\":false,\"total\":{\"name\":\"TOTAL\""
        )
    );
    assert!(stdout.contains(&format!("\"file\":{len}")));
}

#[test]
fn bloaty_diffs() {
    let a = bin("PEParser.Tests.Dllx64.dll");
    let b = bin("PEParser.Tests.Dllx86.dll");
    // An image against itself: nothing but the total.
    let (ok, stdout, stderr) =
        hexcavator(&["size".as_ref(), a.as_os_str(), "--".as_ref(), a.as_os_str()]);
    assert!(ok, "{stderr}");
    let rows: Vec<&str> = stdout.lines().skip(2).collect();
    assert_eq!(rows.len(), 1, "{stdout}");
    assert!(rows[0].ends_with("TOTAL"));
    // Against another: the sizes are the differences.
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        a.as_os_str(),
        "-csv".as_ref(),
        "--".as_ref(),
        b.as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    let la = std::fs::metadata(&a).unwrap().len() as i64;
    let lb = std::fs::metadata(&b).unwrap().len() as i64;
    let total: i64 = stdout
        .lines()
        .skip(1)
        .map(|l| l.split(',').nth(2).unwrap().parse::<i64>().unwrap())
        .sum();
    assert_eq!(total, la - lb);
}

#[test]
fn bloaty_mode_errors() {
    let image = bin("PEParser.Tests.Dllx64.dll");
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "nope".as_ref(),
    ]);
    assert!(!ok);
    assert!(stderr.contains("unknown data source 'nope'"), "{stderr}");
    let (ok, stdout, _) = hexcavator(&["size".as_ref(), "-list-sources".as_ref()]);
    assert!(ok);
    assert!(stdout.contains("compileunits"));
}

fn coff(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/coff")
        .join(name)
}

fn elf(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/elf")
        .join(name)
}

/// bloaty's several input files (summed, `inputfiles` telling them apart),
/// and its remaining options: `-C`, `-w`, `--version`, `--name=value`,
/// `--debug-vmaddr`, `--debug-fileoff`, `--raw-map`.
#[test]
fn bloaty_options() {
    let (a, b) = (
        elf("program-x86_64-linux-gnu.o"),
        elf("program-aarch64-linux-gnu.o"),
    );
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "inputfiles".as_ref(),
        "-csv".as_ref(),
        a.as_os_str(),
        b.as_os_str(),
    ]);
    assert!(ok, "{err}");
    let rows: Vec<&str> = out.lines().skip(1).collect();
    assert_eq!(rows.len(), 2, "{out}");
    let total: i64 = rows
        .iter()
        .map(|r| r.rsplit(',').next().unwrap().parse::<i64>().unwrap())
        .sum();
    let size = |p: &Path| std::fs::metadata(p).unwrap().len() as i64;
    assert_eq!(total, size(&a) + size(&b));
    // Several against several.
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "inputfiles".as_ref(),
        a.as_os_str(),
        b.as_os_str(),
        "--".as_ref(),
        b.as_os_str(),
        a.as_os_str(),
    ]);
    assert!(ok, "{err}");
    assert!(out.contains("TOTAL"), "{out}");
    // Demangling: none gives the mangled names, full the parameters.
    let names = elf("names.o");
    let (_, raw, _) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-C".as_ref(),
        "none".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        names.as_os_str(),
    ]);
    assert!(raw.contains("_Z"), "{raw}");
    let (_, full, _) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "--demangle=full".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        names.as_os_str(),
    ]);
    assert!(full.contains("use_points(int)"), "{full}");
    let (ok, _, err) = hexcavator(&[
        "size".as_ref(),
        "-C".as_ref(),
        "sideways".as_ref(),
        names.as_os_str(),
    ]);
    assert!(!ok && err.contains("none, short, or full"), "{err}");
    // -w changes nothing (labels are never cut).
    let (_, wide, _) = hexcavator(&["size".as_ref(), "-w".as_ref(), a.as_os_str()]);
    let (_, plain, _) = hexcavator(&["size".as_ref(), a.as_os_str()]);
    assert_eq!(wide, plain);
    // What each source says about an address, and the maps.
    let exe = elf("program-x86_64-linux-gnu");
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "sections".as_ref(),
        "--debug-fileoff=0".as_ref(),
        exe.as_os_str(),
    ]);
    assert!(ok, "{err}");
    assert!(out.starts_with("file offset 0x0:\n  [base]  "), "{out}");
    assert!(out.contains("\n  sections       [0x0, "), "{out}");
    let (ok, out, _) = hexcavator(&["size".as_ref(), "--raw-map".as_ref(), exe.as_os_str()]);
    assert!(ok && out.starts_with("[base] VM map:\n"), "{out}");
    assert!(out.contains("sections file map:\n"), "{out}");
    let (ok, _, err) = hexcavator(&[
        "size".as_ref(),
        "--debug-vmaddr=zz".as_ref(),
        exe.as_os_str(),
    ]);
    assert!(!ok && err.contains("not an address: zz"), "{err}");
}

fn macho(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/macho")
        .join(name)
}

#[test]
fn findings() {
    let image = bin("CppTestCases_BasicDiffObjectsAfter.dll");
    let (ok, stdout, stderr) = hexcavator(&["findings".as_ref(), image.as_os_str()]);
    assert!(ok, "{stderr}");
    assert!(
        stdout.starts_with("Duplicate data: 2 variables"),
        "{stdout}"
    );
    assert!(stdout.contains("duplicatedPointArray"), "{stdout}");
    assert!(stdout.contains("Wasteful virtuals: 6 classes"), "{stdout}");
    assert!(
        stdout.contains("std::exception: what() const (never overridden)"),
        "{stdout}"
    );
    let (ok, stdout, stderr) =
        hexcavator(&["findings".as_ref(), image.as_os_str(), "-json".as_ref()]);
    assert!(ok, "{stderr}");
    let v = serde_json::from_str::<serde_json::Value>(&stdout).unwrap();
    let dups = v.get("duplicateData").unwrap();
    assert_eq!(dups.get("count").unwrap().as_i64(), Some(2));
    assert_eq!(dups.get("wastedFile").unwrap().as_i64(), Some(96));
    let first = &dups.get("items").unwrap().as_array().unwrap()[0];
    assert_eq!(
        first.get("name").unwrap().as_str(),
        Some("duplicatedPointArray")
    );
    assert_eq!(
        first.get("compilands").unwrap().as_array().unwrap().len(),
        4
    );
    let virtuals = v.get("wastefulVirtuals").unwrap();
    assert_eq!(virtuals.get("count").unwrap().as_i64(), Some(6));
    assert_eq!(virtuals.get("wasted").unwrap().as_i64(), Some(744));
}

#[test]
fn linker_logs() {
    let log = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkerlog/verbose.txt");
    let run = |args: &[&str]| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("linkerlog")
            .arg(&log)
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let summary = run(&[]);
    assert!(summary.contains("inputs linked."), "{summary}");
    assert!(summary.contains("libucrt.lib"), "{summary}");
    assert!(summary.contains("OLDNAMES.lib"), "{summary}");
    let why = run(&["-why", "xthrow.obj"]);
    assert!(why.starts_with("libcpmt.lib(xthrow.obj) was loaded for void __cdecl std::_Xlength_error(char const *), referenced in main.obj"), "{why}");
    let json = run(&["-why", "LIBCMT.lib(gshandler.obj)", "-json"]);
    let v = serde_json::from_str::<serde_json::Value>(&json).unwrap();
    assert_eq!(v.get("chain").unwrap().as_array().unwrap().len(), 1);
    let summary = serde_json::from_str::<serde_json::Value>(&run(&["-json"])).unwrap();
    assert!(summary.get("linkedCount").unwrap().as_i64().unwrap() > 300);
}

#[test]
fn maps_instead_of_pdbs() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkerlog");
    let image = dir.join("main.exe");
    let map = dir.join("main.map");
    let len = std::fs::metadata(&image).unwrap().len() as i64;
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-map".as_ref(),
        map.as_os_str(),
        "-limit".as_ref(),
        "3".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("Map: "), "{stdout}");
    assert!(stdout.contains("libucrt.lib"), "{stdout}");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-map".as_ref(),
        map.as_os_str(),
        "-d".as_ref(),
        "libraries,compileunits,symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        "-csv".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert_eq!(csv_file_total(&stdout), len);
    assert!(stdout.contains("libucrt.lib,"), "{stdout}");
    let (ok, _, stderr) = hexcavator(&[
        "findings".as_ref(),
        image.as_os_str(),
        "-map".as_ref(),
        map.as_os_str(),
    ]);
    assert!(!ok && stderr.contains("unknown option '-map'"), "{stderr}");
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-map".as_ref(),
        image.as_os_str(),
    ]);
    assert!(!ok && stderr.contains("not a linker map"), "{stderr}");
}

#[test]
fn source_filters_and_custom_sources() {
    let path = elf("dwarf5-x86_64-linux-gnu");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        path.as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-source-filter".as_ref(),
        "^(compute|second_)".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    let rows: Vec<&str> = stdout.lines().skip(2).collect();
    assert!(
        rows.iter()
            .filter(|r| !r.ends_with("TOTAL") && !r.starts_with("Filtering"))
            .all(|r| r.ends_with("compute") || r.contains("second_")),
        "{stdout}"
    );
    assert!(
        stdout.contains("Filtering enabled (source_filter); omitted file ="),
        "{stdout}"
    );
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        path.as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-source-filter".as_ref(),
        "(".as_ref(),
    ]);
    assert!(!ok && stderr.contains("-source-filter"), "{stderr}");
    // A custom source from a config file.
    let dir = std::env::temp_dir().join(format!("hexcavator-config-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let config = dir.join("x.bloaty");
    std::fs::write(
        &config,
        "custom_data_source: {\n  name: \"kind\"\n  base_data_source: \"sections\"\n  rewrite: { pattern: \"^\\\\.debug_\" replacement: \"debug info\" }\n}\ndata_source: \"kind\"\n",
    )
    .unwrap();
    let len = std::fs::metadata(&path).unwrap().len() as i64;
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        "-c".as_ref(),
        config.as_os_str(),
        path.as_os_str(),
        "-n".as_ref(),
        "0".as_ref(),
        "-csv".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("kind,vmsize,filesize\n"), "{stdout}");
    assert!(
        stdout.contains("\ndebug info,") && !stdout.contains(".debug_"),
        "{stdout}"
    );
    assert_eq!(csv_file_total(&stdout), len);
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        "-c".as_ref(),
        config.as_os_str(),
        path.as_os_str(),
        "-d".as_ref(),
        "nope".as_ref(),
    ]);
    assert!(
        !ok && stderr.contains("unknown data source 'nope'"),
        "{stderr}"
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

/// The symbol index: none unless asked for. `--cache <dir>` writes one in
/// the directory on the first symbols report and reads it (giving the same
/// report) on the next; a damaged one is rebuilt; `--cache <file>` is that
/// file.
#[test]
fn symbol_index() {
    let dir = std::env::temp_dir().join(format!("turbonop-index-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("CppTestCases_BasicDiffObjectsAfter.dll");
    std::fs::copy(bin("CppTestCases_BasicDiffObjectsAfter.dll"), &image).unwrap();
    std::fs::copy(
        bin("CppTestCases_BasicDiffObjectsAfter.pdb"),
        dir.join("CppTestCases_BasicDiffObjectsAfter.pdb"),
    )
    .unwrap();
    let indexes = || -> Vec<std::path::PathBuf> {
        let mut all: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().ends_with(".turbonop-index"))
            .collect();
        all.sort();
        all
    };
    let run = |cache: Option<&std::path::Path>| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_hexcavator"));
        if let Some(p) = cache {
            c.arg("--cache").arg(p);
        }
        let out = c
            .args(["size".as_ref(), image.as_os_str()])
            .args(["-d", "symbols", "-n", "0", "-csv"])
            .current_dir(&dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    // None by default.
    let first = run(None);
    assert!(indexes().is_empty());
    // In a directory: `--cache .`.
    assert_eq!(run(Some(".".as_ref())), first);
    let found = indexes();
    assert_eq!(found.len(), 1, "{found:?}");
    let index = &found[0];
    let name = index.file_name().unwrap().to_string_lossy().into_owned();
    assert!(
        name.starts_with("CppTestCases_BasicDiffObjectsAfter.dll."),
        "{name}"
    );
    let written = std::fs::metadata(index).unwrap().modified().unwrap();
    assert_eq!(run(Some(".".as_ref())), first);
    // Read, not rewritten.
    assert_eq!(
        std::fs::metadata(index).unwrap().modified().unwrap(),
        written
    );
    // Damaged: rebuilt, and the report the same.
    let mut data = std::fs::read(index).unwrap();
    let mid = data.len() / 2;
    data[mid] ^= 0xFF;
    std::fs::write(index, &data).unwrap();
    assert_eq!(run(Some(".".as_ref())), first);
    assert_ne!(std::fs::read(index).unwrap(), data);
    std::fs::remove_file(index).unwrap();
    // A file.
    let file = dir.join("mine.idx");
    assert_eq!(run(Some(&file)), first);
    assert!(file.exists());
    assert_eq!(run(Some(&file)), first);
    assert!(indexes().is_empty());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// --cache without a path is an error, as a usage.
#[test]
fn cache_option_needs_a_path() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["version", "--cache"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("--cache"));
}

/// `budget`: limits on sizes and on growth from a base; exits 1, listing
/// what exceeds them, when anything does.
#[test]
fn size_budgets() {
    let dir = std::env::temp_dir().join(format!("hexcavator-budget-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let image = elf("program-x86_64-linux-gnu");
    let base = elf("program-i386-linux-gnu");
    let len = std::fs::metadata(&image).unwrap().len();
    let check = |rules: &str, extra: &[&std::ffi::OsStr]| {
        let path = dir.join("budget.json");
        std::fs::write(&path, rules).unwrap();
        let mut args = vec!["budget".as_ref(), path.as_os_str(), image.as_os_str()];
        args.extend_from_slice(extra);
        hexcavator(&args)
    };
    let (ok, stdout, stderr) = check(&format!(r#"{{"rules": [{{"maxFile": {len}}}]}}"#), &[]);
    assert!(ok, "{stderr}");
    assert_eq!(stdout, "Budget met: 1 rule\n");
    let (ok, stdout, stderr) = check(
        &format!(
            r#"{{"rules": [
                {{"name": "image", "maxFile": {}}},
                {{"source": "sections", "match": "^\\.text$", "maxVm": 100}},
                {{"source": "sections", "maxVm": "1 MiB"}}
            ]}}"#,
            len - 1
        ),
        &[],
    );
    assert!(!ok && stderr.is_empty(), "{stderr}");
    assert!(stdout.contains("FAIL  image: file"), "{stdout}");
    assert!(stdout.contains(": .text: vm 178 > 100"), "{stdout}");
    assert!(
        stdout.ends_with("Budget exceeded: 2 of 3 rules, 2 limits\n"),
        "{stdout}"
    );
    // Growth from a base, and JSON.
    let rules = r#"{"rules": [{"source": "symbols", "match": "^compute$", "maxFileGrowth": 0}]}"#;
    let (_, _, stderr) = check(rules, &[]);
    assert!(stderr.contains("need a base image"), "{stderr}");
    // Against itself, nothing grows; a limit below zero (it must shrink)
    // then fails.
    let (ok, stdout, stderr) = check(rules, &["-json".as_ref(), "--".as_ref(), image.as_os_str()]);
    assert!(ok, "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(
        (json["met"].clone(), json["ruleCount"].clone()),
        (true.into(), 1.into())
    );
    let shrink = r#"{"rules": [{"source": "symbols", "match": "^compute$", "maxFileGrowth": -1}]}"#;
    let (ok, stdout, _) = check(
        shrink,
        &["-json".as_ref(), "--".as_ref(), image.as_os_str()],
    );
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(!ok);
    assert_eq!(json["violations"][0]["label"], "compute");
    assert_eq!(json["violations"][0]["measure"], "file-growth");
    assert_eq!(json["violations"][0]["actual"], 0);
    // Against another build, `compute` is whatever it grew by.
    let (_, stdout, _) = check(rules, &["-json".as_ref(), "--".as_ref(), base.as_os_str()]);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(json["met"].is_boolean());
    // Errors.
    let (ok, _, stderr) = check(r#"{"rules": [{"source": "nope", "maxFile": 1}]}"#, &[]);
    assert!(
        !ok && stderr.contains("unknown data source 'nope'"),
        "{stderr}"
    );
    let (ok, _, stderr) = check(r#"{"rules": [{"max_flie": 1}]}"#, &[]);
    assert!(!ok && stderr.contains("unknown field"), "{stderr}");
    std::fs::remove_dir_all(&dir).unwrap();
}

fn testdata(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(path)
}

/// -sizebench and -findings read DWARF as well as PDBs (they used to be
/// ignored for ELF and Mach-O, which went to the bloaty-style report).
#[test]
fn sizebench_and_findings_on_every_format() {
    let elf = testdata("elf/dwarf5-x86_64-linux-gnu");
    let (ok, stdout, stderr) =
        hexcavator(&["size".as_ref(), elf.as_os_str(), "-sizebench".as_ref()]);
    assert!(ok, "{stderr}");
    assert!(
        // (Its code and its data: 165 bytes of .text, 20 of .data and
        // .rodata, and 4,100 of .bss.)
        stdout.contains("COMPILAND ...no name found... | program.c size=185 vsize=4285"),
        "{stdout}"
    );
    assert!(!stdout.contains("FILE SIZE"), "{stdout}");
    let macho = testdata("macho/program-arm64");
    let dwarf = testdata("macho/program-arm64.dwarf");
    let (ok, stdout, stderr) = hexcavator(&[
        "findings".as_ref(),
        macho.as_os_str(),
        "--debug".as_ref(),
        dwarf.as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("Duplicate data:"), "{stdout}");
    // Without them, ELF's default report is a PE image's: sections,
    // libraries, and compilands.
    let (ok, stdout, _) = hexcavator(&["size".as_ref(), elf.as_os_str()]);
    assert!(ok && stdout.contains("Compilands: 2"), "{stdout}");
    assert!(stdout.contains("bytes in sections"), "{stdout}");
    // Objects have no debug information to read that way.
    let obj = coff("objects-big.obj");
    let (ok, _, stderr) = hexcavator(&["size".as_ref(), obj.as_os_str(), "-sizebench".as_ref()]);
    assert!(!ok);
    assert!(
        stderr.contains("reads linked images, not objects or libraries"),
        "{stderr}"
    );
}

/// size -table: summed by any source, the rollup hexcavator would give.
#[test]
fn a_table_sums_to_every_rollup() {
    let image = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/xref/xref-x64.exe");
    let (ok, out, err) = hexcavator(&["size".as_ref(), image.as_os_str(), "-table".as_ref()]);
    assert!(ok, "{err}");
    let t: serde_json::Value = serde_json::from_str(&out).unwrap();
    let columns: Vec<&str> = t["columns"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    let strings: Vec<&str> = t["strings"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_str().unwrap())
        .collect();
    for source in ["sections", "groups", "compileunits", "libraries"] {
        let (ok, out, err) = hexcavator(&[
            "size".as_ref(),
            image.as_os_str(),
            "-d".as_ref(),
            format!("{source},symbols").as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            "-json".as_ref(),
        ]);
        assert!(ok, "{err}");
        let r: serde_json::Value = serde_json::from_str(&out).unwrap();
        let k = columns.iter().position(|c| *c == source).unwrap();
        let mut sums: std::collections::BTreeMap<&str, (i64, i64)> = Default::default();
        for row in t["rows"].as_array().unwrap() {
            let row = row.as_array().unwrap();
            let e = sums
                .entry(strings[usize::try_from(row[k].as_u64().unwrap()).unwrap()])
                .or_default();
            e.0 += row[row.len() - 2].as_i64().unwrap();
            e.1 += row[row.len() - 1].as_i64().unwrap();
        }
        sums.retain(|_, v| *v != (0, 0));
        let want: std::collections::BTreeMap<&str, (i64, i64)> = r["total"]["children"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| {
                (
                    c["name"].as_str().unwrap(),
                    (c["file"].as_i64().unwrap(), c["vm"].as_i64().unwrap()),
                )
            })
            .collect();
        assert_eq!(sums, want, "{source}");
    }
}

#[test]
fn source_files_and_definitions() {
    // sourcefiles: code by the file its line tables name, as `hexcavator
    // sourcefiles` counts it.
    let image = testdata("xref/xref-x64.exe").into_os_string();
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "sourcefiles".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        "-csv".as_ref(),
        &image,
    ]);
    assert!(ok, "{err}");
    let main = out
        .lines()
        .find(|l| l.contains("main.cpp"))
        .unwrap_or_else(|| panic!("{out}"));
    let files = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args([
            "sourcefiles".as_ref(),
            "-json".as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            image.as_os_str(),
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&files.stdout).unwrap();
    let want = v["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["source"].as_str().unwrap().ends_with("main.cpp"))
        .unwrap()["size"]
        .as_u64()
        .unwrap();
    assert!(main.contains(&format!(",{want},")), "{main} vs {want}");
    // As a table, with symbols: what the Symbols page groups by Source.
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-table".as_ref(),
        "-d".as_ref(),
        "sourcefiles,symbols".as_ref(),
        &image,
    ]);
    assert!(ok, "{err}");
    let t: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(t["columns"], serde_json::json!(["sourcefiles", "symbols"]));
    // A function's definition: PDB (its signature's line), DWARF (its
    // declaration), and Mach-O through a debug map.
    for (image, name, want) in [
        ("xref/xref-x64.exe", "main", "main.cpp:53"),
        ("xref/xref-x64.exe", "Circle::area", "main.cpp:17"),
        ("xref/xref-x64.exe", "dead_entry(int)", "dead.cpp:13"),
        ("types/types-x86_64-linux-gnu", "main", "types.cpp:106"),
        ("macho/oso/oso-arm64", "_compute", "program.c:17"),
    ] {
        let (ok, out, err) = hexcavator(&[
            "disasm".as_ref(),
            testdata(image).as_os_str(),
            "-definition".as_ref(),
            name.as_ref(),
        ]);
        assert!(
            ok && out.trim_end().ends_with(want),
            "{image} {name}: {out}{err}"
        );
    }
    let (ok, _, err) = hexcavator(&[
        "disasm".as_ref(),
        &image,
        "-definition".as_ref(),
        "no_such_function".as_ref(),
    ]);
    assert!(!ok && err.contains("no function"), "{err}");
}

#[test]
fn diff_of_two_builds() {
    // testdata/diff (tools/diff): a function and a datum added, removed,
    // and changed between v1 and v2; the rest the same.
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        "-csv".as_ref(),
        testdata("diff/diff-v2.exe").as_os_str(),
        "--".as_ref(),
        testdata("diff/diff-v1.exe").as_os_str(),
    ]);
    assert!(ok, "{err}");
    let row = |name: &str| {
        out.lines()
            .find(|l| l.starts_with(&format!("{name},")) || l.starts_with(&format!("\"{name}\",")))
            .unwrap_or_else(|| panic!("{name}: {out}"))
            .to_string()
    };
    // (CSV: name, the memory and file changes, then the old and new sizes.)
    let delta = |name: &str| -> i64 { row(name).split(',').nth(2).unwrap().parse().unwrap() };
    assert_eq!(delta("g_added_table"), 512);
    assert_eq!(delta("g_removed_table"), -256);
    assert_eq!(delta("g_lookup"), 256);
    assert!(delta("added_fn(int)") > 0);
    assert!(delta("removed_fn(int)") < 0);
    assert!(delta("transform(int)") > 0);
    assert!(
        !out.lines()
            .any(|l| l.starts_with("kept_same(int),") || l.starts_with("g_same,")),
        "unchanged: {out}"
    );
    // By fingerprint: one changed (and main, which calls another), one
    // added, one removed.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args([
            "diff".as_ref(),
            "--functions".as_ref(),
            testdata("diff/diff-v1.exe").as_os_str(),
            testdata("diff/diff-v2.exe").as_os_str(),
        ])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        text.contains("2 changed, 0 renamed, 1 added, 1 removed"),
        "{text}"
    );
}

#[test]
fn a_diffs_table_sums_to_its_report() {
    // hexcavator size -table new -- old: each row's change and base sizes, every
    // set of labels either build has; summed by symbol, the diff report's.
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-table".as_ref(),
        testdata("diff/diff-v2.exe").as_os_str(),
        "--".as_ref(),
        testdata("diff/diff-v1.exe").as_os_str(),
    ]);
    assert!(ok, "{err}");
    let t: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(t["diff"], true);
    let strings = t["strings"].as_array().unwrap();
    let col = t["columns"]
        .as_array()
        .unwrap()
        .iter()
        .position(|c| c == "symbols")
        .unwrap();
    let mut by: std::collections::BTreeMap<String, (i64, i64)> = Default::default();
    for r in t["rows"].as_array().unwrap() {
        let r = r.as_array().unwrap();
        let n = r.len();
        let e = by
            .entry(
                strings[usize::try_from(r[col].as_u64().unwrap()).unwrap()]
                    .as_str()
                    .unwrap()
                    .to_string(),
            )
            .or_default();
        e.0 += r[n - 4].as_i64().unwrap();
        e.1 += r[n - 2].as_i64().unwrap();
    }
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
        "-json".as_ref(),
        testdata("diff/diff-v2.exe").as_os_str(),
        "--".as_ref(),
        testdata("diff/diff-v1.exe").as_os_str(),
    ]);
    assert!(ok, "{err}");
    let report: serde_json::Value = serde_json::from_str(&out).unwrap();
    for c in report["total"]["children"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let (change, base) = by[name];
        assert_eq!(change, c["file"].as_i64().unwrap(), "{name}");
        assert_eq!(base, c["oldFile"].as_i64().unwrap(), "{name}");
    }
    // Unchanged symbols are rows too (their groups' base sizes need them).
    assert_eq!(by["kept_same(int)"].0, 0);
    assert!(by["kept_same(int)"].1 > 0);
    assert_eq!(t["file"], report["total"]["file"]);
    assert_eq!(t["oldFile"], report["total"]["oldFile"]);
}

#[test]
fn findings_of_elf_and_mach_o() {
    // (Their headers once read as COFF objects', which findings refused.)
    for image in ["types/types-x86_64-linux-gnu", "macho/oso/oso-arm64"] {
        let (ok, out, err) = hexcavator(&[
            "findings".as_ref(),
            "-json".as_ref(),
            testdata(image).as_os_str(),
        ]);
        assert!(ok, "{image}: {err}");
        let v: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert!(v["duplicateData"].is_object(), "{image}: {v}");
    }
}

/// A one-source report's rows, by label: (memory size, file size).
fn rows_of(args: &[&std::ffi::OsStr]) -> std::collections::BTreeMap<String, (i64, i64)> {
    let mut all = args.to_vec();
    all.extend::<[&std::ffi::OsStr; 3]>(["-n".as_ref(), "0".as_ref(), "-csv".as_ref()]);
    let (ok, stdout, stderr) = hexcavator(&all);
    assert!(ok, "{stderr}");
    stdout
        .lines()
        .skip(1)
        .map(|l| {
            let mut f = l.rsplitn(3, ',');
            let file = f.next().unwrap().parse().unwrap();
            let vm = f.next().unwrap().parse().unwrap();
            (f.next().unwrap().trim_matches('"').to_string(), (vm, file))
        })
        .collect()
}

/// -d crates: each symbol by its Rust crate (testdata/elf/rust-v0.o: core,
/// the corpus's own, alloc, std), or C++'s top-level namespace.
#[test]
fn crates_source() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("size")
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let rust = root.join("elf/rust-v0.o");
    let out = run(&["-d", "crates", "-n", "0", rust.to_str().unwrap()]);
    for c in ["core", "corpus", "alloc"] {
        assert!(
            out.lines()
                .any(|l| l.trim_end().ends_with(&format!("  {c}"))),
            "{c}: {out}"
        );
    }
    // No symbol's full name is left as a label.
    assert!(!out.contains("::"), "{out}");
    // A C++ image's (with its PDB): its namespaces, and the global one.
    let exe = root.join("xref/xref-x64.exe");
    let out = run(&["-d", "crates", "-n", "0", exe.to_str().unwrap()]);
    assert!(out.contains("[global]") && out.contains("  std"), "{out}");
    // Listed, and named so by -list-sources.
    assert!(run(&["-list-sources"]).contains("crates"));
}
