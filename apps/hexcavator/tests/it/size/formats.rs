//! `hexcavator size` of every format's files.

use super::*;

/// What each data source is, in each format's terms; or in one file's.
#[test]
fn sources_in_every_format_s_terms() {
    let list = |more: &[&str]| {
        let args = [&["size", "--list-sources"], more].concat();
        let (ok, out, err) = hexcavator(&args.iter().map(AsRef::as_ref).collect::<Vec<_>>());
        assert!(ok, "{err}");
        let json = more.contains(&"--json");
        assert!(
            json || out.lines().all(|l| l.chars().count() <= 80),
            "{out}"
        );
        out
    };
    let all = list(&[]);
    assert!(all.contains("ELF, Mach-O, WebAssembly: none:"), "{all}");
    assert!(
        all.lines()
            .any(|l| l.trim_start().starts_with("PE: COFF groups"))
    );
    let shop = |ext: &str| {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/four-formats");
        root.join(format!("shop.{ext}")).display().to_string()
    };
    let compile_units = |ext: &str| {
        let out = list(&[&shop(ext)]);
        let (_, rest) = out.split_once("\ncompileunits").unwrap();
        rest.split_once("\narmembers").unwrap().0.to_string()
    };
    assert!(compile_units("exe").contains("PDB"));
    for ext in ["elf", "macho", "wasm"] {
        let line = compile_units(ext);
        assert!(line.contains("DWARF") && !line.contains("PDB"), "{line}");
        let json: serde_json::Value = serde_json::from_str(&list(&["--json", &shop(ext)])).unwrap();
        let of = |name: &str| {
            let all = json["sources"].as_array().unwrap();
            all.iter().find(|s| s["name"] == name).unwrap()["available"].clone()
        };
        assert_eq!((of("groups"), of("sections")), (false.into(), true.into()));
    }
    let missing = hexcavator(&[
        "size".as_ref(),
        "--list-sources".as_ref(),
        "nonesuch".as_ref(),
    ]);
    assert!(!missing.0 && missing.2.contains("no such file"));
}

/// A PE image's source lines, from its PDB, as an ELF image's from DWARF.
#[test]
fn source_lines_of_every_format() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/four-formats");
    for ext in ["exe", "elf", "macho", "wasm"] {
        let (ok, out, err) = hexcavator(&[
            "size".as_ref(),
            "-d".as_ref(),
            "inlines".as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            root.join(format!("shop.{ext}")).as_os_str(),
        ]);
        assert!(ok, "{ext}: {err}");
        let lines = out.lines().filter(|l| {
            l.rsplit_once(':')
                .is_some_and(|(f, n)| f.ends_with(".cpp") && n.parse::<u32>().is_ok())
        });
        assert!(lines.count() > 10, "{ext}: {out}");
    }
}

#[test]
fn objects_and_libraries() {
    for name in [
        "objects.obj",
        "objects-big.obj",
        "objects.lib",
        "imports.lib",
    ] {
        let path = coff(name);
        let len = std::fs::metadata(&path).unwrap().len() as i64;
        // The default report is by sections.
        let (ok, stdout, stderr) = hexcavator(&["size".as_ref(), path.as_os_str()]);
        assert!(ok, "{name}: {stderr}");
        assert!(stdout.trim_end().ends_with("TOTAL"), "{name}: {stdout}");
        for sources in [
            "sections",
            "symbols",
            "groups,symbols",
            "armembers",
            "libraries,inputfiles",
        ] {
            let (ok, stdout, stderr) = hexcavator(&[
                "size".as_ref(),
                path.as_os_str(),
                "-d".as_ref(),
                sources.as_ref(),
                "-n".as_ref(),
                "0".as_ref(),
                "-csv".as_ref(),
            ]);
            assert!(ok, "{name} {sources}: {stderr}");
            assert_eq!(csv_file_total(&stdout), len, "{name} {sources}");
        }
    }
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        coff("objects.obj").as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
    ]);
    assert!(stdout.contains("use_statics(int)"), "{stdout}");
    assert!(
        stdout.contains("    .text$mn")
            || stdout.contains("[section .text$mn]")
            || stdout.contains("exported"),
        "{stdout}"
    );
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        coff("objects.lib").as_os_str(),
        "-d".as_ref(),
        "armembers".as_ref(),
    ]);
    assert!(
        stdout.contains("objects.obj") && stdout.contains("objects-big.obj"),
        "{stdout}"
    );
    assert!(stdout.contains("[AR Symbol Table]"), "{stdout}");
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        coff("imports.lib").as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
    ]);
    assert!(stdout.contains("[import] ByName (example.dll)"), "{stdout}");
    // A library diffed against itself is empty.
    let lib = coff("objects.lib");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        lib.as_os_str(),
        "--".as_ref(),
        lib.as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    assert_eq!(stdout.lines().count(), 3, "{stdout}");
}

#[test]
fn elf_files() {
    for name in [
        "program-x86_64-linux-gnu",
        "program-x86_64-linux-gnu.o",
        "program-aarch64_be-linux-gnu",
        "program.so",
        "program.a",
    ] {
        let path = elf(name);
        let len = std::fs::metadata(&path).unwrap().len() as i64;
        // The default report: an object's or archive's by sections; a
        // linked image's by sections, libraries, and compilands, as a PE
        // image's is.
        let (ok, stdout, stderr) = hexcavator(&["size".as_ref(), path.as_os_str()]);
        assert!(ok, "{name}: {stderr}");
        if name.ends_with(".o") || name.ends_with(".a") {
            assert!(stdout.contains("    .text\n"), "{name}: {stdout}");
        } else {
            assert!(stdout.contains("\n.text "), "{name}: {stdout}");
        }
        for sources in [
            "sections",
            "segments",
            "symbols",
            "armembers,sections",
            "inputfiles",
        ] {
            let (ok, stdout, stderr) = hexcavator(&[
                "size".as_ref(),
                path.as_os_str(),
                "-d".as_ref(),
                sources.as_ref(),
                "-n".as_ref(),
                "0".as_ref(),
                "-csv".as_ref(),
            ]);
            assert!(ok, "{name} {sources}: {stderr}");
            assert_eq!(csv_file_total(&stdout), len, "{name} {sources}");
        }
    }
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        elf("program-x86_64-linux-gnu").as_os_str(),
        "-d".as_ref(),
        "segments".as_ref(),
    ]);
    assert!(stdout.contains("    LOAD #2 [RX]\n"), "{stdout}");
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        elf("program-x86_64-linux-gnu.o").as_os_str(),
        "-d".as_ref(),
        "segments".as_ref(),
    ]);
    assert!(stdout.contains("    Section [AX]\n"), "{stdout}");
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        elf("program.a").as_os_str(),
        "-d".as_ref(),
        "armembers".as_ref(),
    ]);
    assert!(
        stdout.contains("    program-aarch64-linux-gnu.o\n"),
        "{stdout}"
    );
    assert!(stdout.contains("    [AR Symbol Table]\n"), "{stdout}");
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        elf("unwind-x86_64-linux-gnu").as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
    ]);
    assert!(
        stdout.contains("    compute\n") && stdout.contains("    [ELF Header]\n"),
        "{stdout}"
    );
    // Diffs: one target against another.
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        elf("program-x86_64-linux-gnu").as_os_str(),
        "-csv".as_ref(),
        "--".as_ref(),
        elf("unwind-x86_64-linux-gnu").as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    let total: i64 = stdout
        .lines()
        .skip(1)
        .map(|l| l.split(',').nth(2).unwrap().parse::<i64>().unwrap())
        .sum();
    let la = std::fs::metadata(elf("program-x86_64-linux-gnu"))
        .unwrap()
        .len() as i64;
    let lb = std::fs::metadata(elf("unwind-x86_64-linux-gnu"))
        .unwrap()
        .len() as i64;
    assert_eq!(total, la - lb);
}

#[test]
fn macho_files() {
    for name in [
        "program-arm64",
        "program-x86_64.o",
        "libsecond-arm64.dylib",
        "program-universal",
        "libprogram-arm64.a",
        "libprogram-universal.a",
    ] {
        let path = macho(name);
        let len = std::fs::metadata(&path).unwrap().len() as i64;
        let (ok, stdout, stderr) = hexcavator(&["size".as_ref(), path.as_os_str()]);
        assert!(ok, "{name}: {stderr}");
        assert!(stdout.contains("__TEXT,__text"), "{name}: {stdout}");
        for sources in [
            "sections",
            "segments",
            "symbols",
            "archs,segments",
            "fullsymbols",
            "armembers,sections",
        ] {
            let (ok, stdout, stderr) = hexcavator(&[
                "size".as_ref(),
                path.as_os_str(),
                "-d".as_ref(),
                sources.as_ref(),
                "-n".as_ref(),
                "0".as_ref(),
                "-csv".as_ref(),
            ]);
            assert!(ok, "{name} {sources}: {stderr}");
            assert_eq!(csv_file_total(&stdout), len, "{name} {sources}");
        }
    }
    // A static library's members.
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        macho("libprogram-arm64.a").as_os_str(),
        "-d".as_ref(),
        "armembers".as_ref(),
    ]);
    for row in [
        "program-arm64.o",
        "second-arm64.o",
        "[AR Headers]",
        "[AR Symbol Table]",
    ] {
        assert!(
            stdout.contains(&format!(
                "    {row}
"
            )),
            "{row}: {stdout}"
        );
    }
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        macho("program-universal").as_os_str(),
        "-d".as_ref(),
        "archs".as_ref(),
    ]);
    assert!(
        stdout.contains("    arm64\n") && stdout.contains("    x86_64\n"),
        "{stdout}"
    );
    let (_, stdout, _) = hexcavator(&[
        "size".as_ref(),
        macho("program-arm64").as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
    ]);
    assert!(
        stdout.contains("    _compute\n") && stdout.contains("    [Mach-O Headers]\n"),
        "{stdout}"
    );
}

#[test]
fn debug_files() {
    // A dSYM bundle next to the image is found.
    let dir = std::env::temp_dir().join(format!("hexcavator-dsym-{}", std::process::id()));
    let dwarf_dir = dir.join("program-arm64.dSYM/Contents/Resources/DWARF");
    std::fs::create_dir_all(&dwarf_dir).unwrap();
    let image = dir.join("program-arm64");
    std::fs::copy(macho("program-arm64"), &image).unwrap();
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(!stdout.contains("program.c"), "{stdout}");
    std::fs::copy(
        macho("program-arm64.dwarf"),
        dwarf_dir.join("program-arm64"),
    )
    .unwrap();
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("    program.c\n"), "{stdout}");
    std::fs::remove_dir_all(&dir).unwrap();
    // Or given.
    let (ok, stdout, _) = hexcavator(&[
        "size".as_ref(),
        macho("program-x86_64").as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
        "-debug-file".as_ref(),
        macho("program-x86_64.dwarf").as_os_str(),
    ]);
    assert!(ok && stdout.contains("    program.c\n"), "{stdout}");
    // ELF: a stripped image and its debug file.
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        elf("program-split").as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
        "-debug-file".as_ref(),
        elf("program-split.debug").as_os_str(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.contains("    program.c\n"), "{stdout}");
    // One for another build is refused.
    let (ok, _, stderr) = hexcavator(&[
        "size".as_ref(),
        elf("program-split").as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
        "-debug-file".as_ref(),
        elf("program-aarch64-linux-gnu").as_os_str(),
    ]);
    assert!(!ok && stderr.contains("another build"), "{stderr}");
}

#[test]
fn wasm_modules() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/module.wasm");
    let len = std::fs::metadata(&path).unwrap().len() as i64;
    for sources in ["sections", "symbols", "archs", "fullsymbols,sections"] {
        let (ok, stdout, stderr) = hexcavator(&[
            "size".as_ref(),
            path.as_os_str(),
            "-d".as_ref(),
            sources.as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            "-csv".as_ref(),
        ]);
        assert!(ok, "{sources}: {stderr}");
        assert_eq!(csv_file_total(&stdout), len, "{sources}");
    }
    let (ok, stdout, _) = hexcavator(&[
        "size".as_ref(),
        path.as_os_str(),
        "-d".as_ref(),
        "symbols".as_ref(),
        "-n".as_ref(),
        "0".as_ref(),
    ]);
    assert!(
        ok && stdout.contains("    main\n") && stdout.contains("    func[3]\n"),
        "{stdout}"
    );
    for sources in ["compileunits", "inlines", "compileunits,symbols"] {
        let (ok, stdout, stderr) = hexcavator(&[
            "size".as_ref(),
            path.as_os_str(),
            "-d".as_ref(),
            sources.as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            "-csv".as_ref(),
        ]);
        assert!(ok, "{sources}: {stderr}");
        assert_eq!(csv_file_total(&stdout), len, "{sources}");
    }
}

/// A module's source map: found beside it by its sourceMappingURL, or
/// given with -source-map (by URL or path) or -debug-file.
#[test]
fn wasm_source_maps() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm");
    let module = dir.join("module.wasm");
    let run = |extra: &[&std::ffi::OsStr]| {
        let mut args = vec![
            "size".as_ref(),
            module.as_os_str(),
            "-d".as_ref(),
            "compileunits".as_ref(),
        ];
        args.extend_from_slice(extra);
        hexcavator(&args)
    };
    let (ok, stdout, stderr) = run(&[]);
    assert!(ok, "{stderr}");
    assert!(
        stdout.contains("    src/math.c\n") && stdout.contains("    src/main.c\n"),
        "{stdout}"
    );

    // A copy elsewhere, with another file name, so only the options find it.
    let tmp = std::env::temp_dir().join(format!("hexcavator-sourcemap-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let copy = tmp.join("module.wasm");
    std::fs::copy(&module, &copy).unwrap();
    let other = tmp.join("other.map");
    let text = std::fs::read_to_string(dir.join("module.wasm.map")).unwrap();
    std::fs::write(&other, text.replace("math.c", "other.c")).unwrap();
    let by = |args: &[&std::ffi::OsStr]| {
        let mut all = vec![
            "size".as_ref(),
            copy.as_os_str(),
            "-d".as_ref(),
            "compileunits".as_ref(),
        ];
        all.extend_from_slice(args);
        hexcavator(&all)
    };
    let (ok, stdout, _) = by(&[]);
    assert!(ok && !stdout.contains(".c\n"), "{stdout}");
    let by_url = format!("module.wasm.map={}", other.display());
    let by_path = format!("{}={}", copy.display(), other.display());
    for args in [
        vec!["-source-map".as_ref(), by_url.as_ref()],
        vec!["-source-map".as_ref(), by_path.as_ref()],
        vec!["-debug-file".as_ref(), other.as_os_str()],
    ] {
        let (ok, stdout, stderr) = by(&args);
        assert!(ok, "{args:?}: {stderr}");
        assert!(stdout.contains("    src/other.c\n"), "{args:?}: {stdout}");
    }
    // A map for something else is not used.
    let (ok, stdout, _) = by(&["-source-map".as_ref(), "nope.map=x".as_ref()]);
    assert!(ok && !stdout.contains(".c\n"), "{stdout}");
    let (ok, _, stderr) = by(&["-source-map".as_ref(), "no-equals".as_ref()]);
    assert!(!ok && stderr.contains("<id>=<path>"), "{stderr}");
    std::fs::write(&other, "{not json").unwrap();
    let (ok, _, stderr) = by(&["-debug-file".as_ref(), other.as_os_str()]);
    assert!(!ok && stderr.contains("source map"), "{stderr}");

    // A module's URL that climbs out of its directory (or is absolute)
    // isn't followed: a module names only files beside or below it.
    let sub = tmp.join("sub");
    std::fs::create_dir_all(&sub).unwrap();
    let mut bytes = std::fs::read(&module).unwrap();
    let at = bytes
        .windows(15)
        .position(|w| w == b"module.wasm.map")
        .unwrap();
    bytes[at..at + 15].copy_from_slice(b"../aaaaaaaa.map");
    let climbing = sub.join("module.wasm");
    std::fs::write(&climbing, &bytes).unwrap();
    std::fs::write(tmp.join("aaaaaaaa.map"), text).unwrap();
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        climbing.as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(
        !stdout.contains(
            ".c
"
        ),
        "followed ../: {stdout}"
    );
    std::fs::remove_dir_all(&tmp).unwrap();
}

/// -stripped: the file as if stripped, its debug information and symbol
/// tables uncounted but still naming the rest; nothing else changes.
#[test]
fn stripped() {
    let s = |p: &PathBuf, d: &str, stripped: bool| {
        let mut args = vec!["size".as_ref(), p.as_os_str(), "-d".as_ref(), d.as_ref()];
        if stripped {
            args.push("-stripped".as_ref());
        }
        rows_of(&args)
    };
    // ELF: the debug sections, .symtab and .strtab go, and their headers.
    let image = elf("program-x86_64-linux-gnu");
    let (whole, stripped) = (s(&image, "sections", false), s(&image, "sections", true));
    assert!(whole.contains_key(".debug_info") && whole.contains_key(".symtab"));
    for (name, size) in &whole {
        let gone = name.starts_with(".debug") || name == ".symtab" || name == ".strtab";
        match stripped.get(name) {
            None => assert!(gone, "{name} went"),
            Some(after)
                if name == "[ELF Section Headers]"
                    || name == ".shstrtab"
                    || name == "[Unmapped]" =>
            {
                assert!(after.1 < size.1, "{name}: {after:?} of {size:?}");
            }
            Some(after) => assert_eq!(after, size, "{name}"),
        }
    }
    // As GNU strip leaves it, within its rewritten .comment and padding.
    let total = |r: &std::collections::BTreeMap<String, (i64, i64)>| {
        r.values().fold((0, 0), |a, v| (a.0 + v.0, a.1 + v.1))
    };
    let real = total(&s(&elf("program-stripped"), "sections", false));
    let sim = total(&stripped);
    assert_eq!(sim.0, real.0);
    assert!((sim.1 - real.1).abs() <= 32, "{sim:?} vs {real:?}");
    // An image already stripped is as it was.
    let already = elf("program-stripped");
    assert_eq!(
        s(&already, "sections", true),
        s(&already, "sections", false)
    );
    // Symbols keep their names and memory; their symbol table entries
    // and DWARF no longer count.
    let (whole, stripped) = (s(&image, "symbols", false), s(&image, "symbols", true));
    let (w, t) = (whole["compute"], stripped["compute"]);
    assert!(t.0 == w.0 && t.1 < w.1, "{w:?} {t:?}");
    assert!(!stripped.contains_key("[section .debug_info]"));
    // An object keeps its symbol table (as strip --strip-debug does).
    let object = s(&elf("program-x86_64-linux-gnu.o"), "sections", true);
    assert!(
        object.contains_key(".symtab") && !object.keys().any(|k| k.contains("debug")),
        "{object:?}"
    );

    // Mach-O: the debug map and local symbols, in memory too (__LINKEDIT).
    let image = macho("program-arm64");
    let (whole, stripped) = (s(&image, "sections", false), s(&image, "sections", true));
    let (w, t) = (whole["Symbol Table"], stripped["Symbol Table"]);
    assert!(t.1 < w.1 && t.0 == t.1, "{w:?} {t:?}");
    assert!(stripped["String Table"].1 < whole["String Table"].1);
    assert_eq!(stripped["__TEXT,__text"], whole["__TEXT,__text"]);
    // An object's DWARF, its section headers too.
    let object = s(&macho("program-arm64.o"), "sections", true);
    assert!(!object.keys().any(|k| k.contains("__DWARF")), "{object:?}");

    // WebAssembly: the DWARF and the name section; the names still name.
    let module =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/sample-dwarf.wasm");
    let (whole, stripped) = (s(&module, "sections", false), s(&module, "sections", true));
    assert!(whole.contains_key("name") && whole.keys().any(|k| k.starts_with(".debug_")));
    assert!(
        !stripped.contains_key("name") && !stripped.keys().any(|k| k.starts_with(".debug_")),
        "{stripped:?}"
    );
    assert_eq!(stripped.get("Code"), whole.get("Code"));
    assert!(
        s(&module, "symbols", true)
            .keys()
            .any(|k| !k.starts_with('[') && !k.starts_with("func["))
    );

    // PE with a PDB: nothing to strip.
    let pe = bin("PEParser.Tests.Dllx64.dll");
    assert_eq!(s(&pe, "sections", true), s(&pe, "sections", false));
    // PE with DWARF (MinGW's): its DWARF, and the COFF symbol and string
    // tables (as strip --strip-all leaves it).
    let mingw = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/mingw/program.exe");
    let (whole, stripped) = (s(&mingw, "sections", false), s(&mingw, "sections", true));
    assert!(whole.contains_key(".debug_info") && whole.contains_key("[COFF Symbol Table]"));
    assert!(
        !stripped
            .keys()
            .any(|k| k.starts_with(".debug_") || k.starts_with("[COFF ")),
        "{stripped:?}"
    );
    assert_eq!(stripped[".text"], whole[".text"]);

    // A diff of two stripped builds, and the -table.
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-stripped".as_ref(),
        "--".as_ref(),
        macho("program-arm64").as_os_str(),
    ]);
    assert!(ok && stdout.contains("TOTAL"), "{stderr}");
    let (ok, stdout, stderr) = hexcavator(&[
        "size".as_ref(),
        elf("program-x86_64-linux-gnu").as_os_str(),
        "-stripped".as_ref(),
        "-table".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    let t: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(t["file"].as_i64().unwrap(), sim.1, "{t}");
}

/// A WebAssembly module's compileunits, sourcefiles, and inlines from its
/// own DWARF, without a source map (its DWARF's addresses are its code
/// section's offsets).
#[test]
fn wasm_compile_units_from_dwarf() {
    let module = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/startup.wasm");
    for (source, label) in [
        ("compileunits", "startup.c"),
        ("sourcefiles", "startup.c"),
        ("inlines", "startup.c:13"),
    ] {
        let (ok, stdout, stderr) = hexcavator(&[
            "size".as_ref(),
            module.as_os_str(),
            "-d".as_ref(),
            source.as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
        ]);
        assert!(ok, "{source}: {stderr}");
        assert!(
            stdout.lines().any(|l| l.trim_end().ends_with(label)),
            "{source}: {stdout}"
        );
    }
}

pub(super) fn wasm_data_module() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/data.wasm")
}

/// A WebAssembly module's data (tools/wasm/data.c): its segments are
/// sections of the report, and its variables its compile unit's, as its
/// DWARF says; by wasm-ld's map, its object's.
#[test]
fn wasm_data() {
    let image = wasm_data_module();
    let (ok, out, err) = hexcavator(&["size".as_ref(), image.as_os_str()]);
    assert!(ok, "{err}");
    for section in ["Code", ".rodata", ".data"] {
        assert!(
            out.lines().any(|l| l.starts_with(section)),
            "{section}: {out}"
        );
    }
    assert!(
        out.contains("Attributed to compilands: 294 of 296 bytes"),
        "{out}"
    );
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
    ]);
    assert!(ok, "{err}");
    // (What is no unit's: the section's header, and its segments'.)
    let rest = out.lines().find(|l| l.ends_with("    [section Data]"));
    assert_eq!(
        rest.and_then(|l| l.split_whitespace().nth(1)),
        Some("19"),
        "{out}"
    );
    let map = image.with_extension("wasm.map");
    let (ok, out, err) = hexcavator(&[
        "size".as_ref(),
        image.as_os_str(),
        "-map".as_ref(),
        map.as_os_str(),
        "-d".as_ref(),
        "compileunits".as_ref(),
    ]);
    assert!(ok, "{err}");
    // (Its code, 0x6a bytes, and data, 0xa4.)
    assert!(
        out.lines()
            .any(|l| l.ends_with(" data.o") && l.contains(" 270 ")),
        "{out}"
    );
    assert!(out.lines().any(|l| l.ends_with(" [linker]")), "{out}");
}

/// `/GL` objects, alone and in a library: every byte labeled, the IL's
/// sections by name, each function charged its record, its IL, and its
/// locals, and the IL of functions nothing refers to apart.
#[test]
fn ltcg_objects_and_libraries() {
    use turbonop_coff_object::ltcg::LtcgObject;
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/ltcg-il");
    let csv = |file: &str, sources: &str| {
        let path = dir.join(file);
        let (ok, stdout, stderr) = hexcavator(&[
            "size".as_ref(),
            path.as_os_str(),
            "-d".as_ref(),
            sources.as_ref(),
            "-n".as_ref(),
            "0".as_ref(),
            "-csv".as_ref(),
        ]);
        assert!(ok, "{file} {sources}: {stderr}");
        let len = std::fs::metadata(&path).unwrap().len() as i64;
        assert_eq!(csv_file_total(&stdout), len, "{file} {sources}");
        assert!(!stdout.contains("[Unparsed Member]"), "{file}: {stdout}");
        stdout
    };
    for file in [
        "records.obj",
        "records-a64.obj",
        "records-c.obj",
        "records-x86.obj",
        "records.lib",
    ] {
        for section in [".cil$ex", ".cil$gl", ".cil$sy", ".cil$in", ".cil$db"] {
            let out = csv(file, "sections");
            assert!(
                out.lines().any(|l| l.starts_with(&format!("{section},0,"))),
                "{file} {section}: {out}"
            );
        }
        csv(file, "compileunits,symbols");
    }
    // C's names are as the reader gives them.
    let data = std::fs::read(dir.join("records-c.obj")).unwrap();
    let object = LtcgObject::parse(&data).unwrap();
    let (globals, units, locals) = (
        object.globals().unwrap(),
        object.il_units(),
        object.locals().unwrap(),
    );
    let out = csv("records-c.obj", "symbols");
    let mut functions = 0;
    for s in &globals.symbols {
        let Some(il) = s.il else { continue };
        let stream = locals.at(il.symbols_offset).unwrap();
        let size = (s.end - s.offset)
            + units.size_at(il.il_offset).unwrap() as usize
            + (stream.end - stream.offset);
        let want = format!("{},0,{size}", String::from_utf8_lossy(s.name));
        assert!(out.lines().any(|l| l == want), "{want}: {out}");
        functions += 1;
    }
    assert!(functions >= 4, "{functions}");
    let out = csv("records.obj", "symbols");
    assert!(
        out.contains("\n[IL of functions nothing refers to],0,"),
        "{out}"
    );
}

/// A managed image: by its types, namespaces, and members, from its CLI
/// metadata (no PDB), every byte labeled; and a method's IL.
#[test]
fn managed_images() {
    let image = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/clr/Sample.dll");
    let run = |args: &[&str]| {
        // (The command, the image, and what is asked of it.)
        let mut all: Vec<&std::ffi::OsStr> = args.iter().map(std::convert::AsRef::as_ref).collect();
        all.insert(1, image.as_os_str());
        let (ok, out, err) = hexcavator(&all);
        assert!(ok, "{args:?}: {err}");
        out
    };
    let units = run(&["size", "-d", "compileunits", "-n", "0", "-csv"]);
    assert!(units.contains("Sample.Circle,"), "{units}");
    assert!(units.contains("[CLR heap: #Strings],"), "{units}");
    assert_eq!(csv_file_total(&units), 18432);
    let namespaces = run(&["size", "-d", "crates", "-n", "0", "-csv"]);
    assert!(
        namespaces.lines().any(|l| l.starts_with("Sample,")),
        "{namespaces}"
    );
    assert!(
        namespaces.contains("[global namespace],") || namespaces.contains("<Module>"),
        "{namespaces}"
    );
    let symbols = run(&["size", "-d", "symbols", "-n", "0", "-csv"]);
    assert!(
        symbols.contains("\"Sample.Code::Switch(int32)\"")
            || symbols.contains("Sample.Code::Switch(int32),"),
        "{symbols}"
    );
    assert_eq!(csv_file_total(&symbols), 18432);
    let json = run(&["size", "-d", "symbols", "-json"]);
    assert!(json.contains("Sample.Circle"), "{json}");
    let il = run(&["disasm", "Sample.Code::Switch(int32)"]);
    assert!(il.contains(": switch (IL_"), "{il}");
}
