//! `hexcavator disasm`: a function's code, its lines, and its variables.

use super::*;

/// -disassemble: one function's code, its branches labeled and its calls
/// named, from ELF and Mach-O files; errors name what is wrong.
#[test]
fn disassemble() {
    for (file, name, header) in [
        (elf("refs-x86_64-linux-gnu"), "jumps", "jumps:"),
        (elf("refs-aarch64-linux-gnu"), "jumps", "jumps:"),
        (macho("refs-arm64"), "jumps", "_jumps:"),
        (macho("refs-x86_64"), "_jumps", "_jumps:"),
        (elf("program-i386-linux-gnu"), "compute", "compute:"),
    ] {
        let (ok, stdout, stderr) =
            hexcavator(&["disasm".as_ref(), file.as_os_str(), name.as_ref()]);
        assert!(ok, "{name}: {stderr}");
        assert!(stdout.starts_with(&format!("{header}\n")), "{stdout}");
        assert!(stdout.contains(">0"), "{stdout}");
        if name.ends_with("jumps") {
            assert!(stdout.contains("shared_first"), "{stdout}");
        }
    }
    // A C++ function by its name without its parameters, though a lambda
    // inside it begins the same way.
    let (ok, stdout, stderr) = hexcavator(&[
        "disasm".as_ref(),
        elf("names.o").as_os_str(),
        "use_points".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("use_points("), "{stdout}");
    let (ok, _, stderr) = hexcavator(&[
        "disasm".as_ref(),
        elf("refs-x86_64-linux-gnu").as_os_str(),
        "nope".as_ref(),
    ]);
    assert!(
        !ok && stderr.contains("no function named 'nope'"),
        "{stderr}"
    );
    let (ok, _, stderr) = hexcavator(&[
        "disasm".as_ref(),
        elf("program-armeb-linux-gnueabi").as_os_str(),
        "compute".as_ref(),
    ]);
    assert!(!ok && stderr.contains("no disassembler"), "{stderr}");
    // 32-bit ARM, A32 and Thumb: as llvm-objdump writes each line (but a
    // branch's or call's target, which reads as a label or a name).
    for mode in ["arm", "thumb"] {
        let file = elf(&format!("program-{mode}-linux-gnueabihf"));
        let objdump = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../testdata/elf/program-{mode}-linux-gnueabihf.objdump.txt"
        )))
        .unwrap();
        let mut theirs = std::collections::HashMap::new();
        for line in objdump.lines() {
            let Some((at, text)) = line.trim_start().split_once(':') else {
                continue;
            };
            let Ok(at) = u64::from_str_radix(at, 16) else {
                continue;
            };
            let text = text.split(" @ ").next().unwrap().trim();
            theirs.insert(at, text.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        for name in ["compute", "_start"] {
            let (ok, stdout, stderr) =
                hexcavator(&["disasm".as_ref(), file.as_os_str(), name.as_ref()]);
            assert!(ok, "{mode} {name}: {stderr}");
            let mut lines = 0;
            for line in stdout.lines().skip(1) {
                let mut it = line.split_whitespace();
                let Some(at) = it.next().and_then(|a| u64::from_str_radix(a, 16).ok()) else {
                    continue;
                };
                let rest: Vec<&str> = it.filter(|w| !w.ends_with(':')).collect();
                if rest.first() == Some(&"(not") {
                    continue;
                }
                let ours = rest.join(" ");
                let want = &theirs[&at];
                let branch =
                    ["b", "bl", "bne", "blt", "bge", "beq", "cbz", "cbnz"].contains(&rest[0]);
                if branch {
                    assert_eq!(rest[0], want.split(' ').next().unwrap(), "{mode} {at:x}");
                } else {
                    assert_eq!(&ours, want, "{mode} {at:x}");
                }
                lines += 1;
            }
            assert!(
                lines > 10,
                "{mode} {name}:
{stdout}"
            );
        }
    }
    // RISC-V, RV64GC and RV32IMAC (compressed instructions as their full
    // forms), LoongArch, LA64 and LA32, PowerPC, 64-bit little- and
    // big-endian and 32-bit, and MIPS, 32-bit big- and little-endian and
    // 64-bit little-endian: as llvm-objdump writes each line (but a
    // branch's or call's target, which reads as a label or a name).
    for xlen in [
        "riscv64",
        "riscv32",
        "loongarch64",
        "loongarch32",
        "powerpc64le",
        "powerpc64",
        "powerpc",
        "mips",
        "mipsel",
        "mips64el",
        // (16- and 32-bit instructions.)
        "mips-micromips",
        "mipsel-micromips",
    ] {
        let file = elf(&format!("program-{xlen}-linux-gnu"));
        let objdump = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(format!(
            "../../testdata/elf/program-{xlen}-linux-gnu.objdump.txt"
        )))
        .unwrap();
        let mut theirs = std::collections::HashMap::new();
        for line in objdump.lines() {
            let Some((at, text)) = line.trim_start().split_once(':') else {
                continue;
            };
            let Ok(at) = u64::from_str_radix(at, 16) else {
                continue;
            };
            theirs.insert(at, text.split_whitespace().collect::<Vec<_>>().join(" "));
        }
        for name in ["compute", "_start"] {
            let (ok, stdout, stderr) =
                hexcavator(&["disasm".as_ref(), file.as_os_str(), name.as_ref()]);
            assert!(ok, "{xlen} {name}: {stderr}");
            let mut lines = 0;
            // (PowerPC's zeros after a function's return, in its symbol:
            // not instructions, which llvm-objdump shows as `...`.)
            for line in stdout
                .lines()
                .skip(1)
                .filter(|l| !l.contains("(not instructions)"))
            {
                let mut it = line.split_whitespace();
                let Some(at) = it.next().and_then(|a| u64::from_str_radix(a, 16).ok()) else {
                    continue;
                };
                let rest: Vec<&str> = it.filter(|w| !w.ends_with(':')).collect();
                let ours = rest.join(" ");
                let want = &theirs[&at];
                let branch = [
                    "j", "jal", "beqz", "bnez", "blez", "bgez", "bltz", "bgtz", "beq", "bne",
                    "blt", "bge", "bltu", "bgeu", "bgt", "ble", "bgtu", "bleu", "b", "bl", "bceqz",
                    "bcnez", "bt", "bf", "bdnz", "bdz", "bc", "bcl", "bal", "jal", "jals", "jalx",
                    "b16", "bc16", "beqz16", "bnez16", "beqzc", "bnezc", "beqzc16", "bnezc16",
                    "balc", "bgezals", "bltzals",
                ]
                .contains(&rest[0]);
                if branch {
                    assert_eq!(rest[0], want.split(' ').next().unwrap(), "{xlen} {at:x}");
                } else {
                    assert_eq!(&ours, want, "{xlen} {at:x}");
                }
                lines += 1;
            }
            assert!(
                lines > 5,
                "{xlen} {name}:
{stdout}"
            );
        }
    }
    // A module without -d: its sections.
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/module.wasm");
    let (ok, stdout, stderr) = hexcavator(&["size".as_ref(), wasm.as_os_str()]);
    assert!(ok && stdout.contains("    Code\n"), "{stdout}{stderr}");
    // A module's function: offsets in the code section (as in
    // DWARF, and as `at` takes them), calls named; one without a name is func[i], with its locals.
    let (ok, stdout, stderr) = hexcavator(&["disasm".as_ref(), wasm.as_os_str(), "main".as_ref()]);
    assert!(ok, "{stderr}");
    assert_eq!(
        stdout,
        "main:\n\
         \x20              13  i32.const 2\n\
         \x20              15  i32.const 3\n\
         \x20              17  call 1 <add>\n\
         \x20              19  call 2 <square>\n\
         \x20              1b  call 0 <log>\n\
         \x20              1d  end\n"
    );
    let (ok, stdout, stderr) =
        hexcavator(&["disasm".as_ref(), wasm.as_os_str(), "func[3]".as_ref()]);
    assert!(ok, "{stderr}");
    assert!(
        stdout.starts_with("func[3]:\n               1f  (local i32 i32)\n"),
        "{stdout}"
    );
    // A PE image's function, from its PDB: by its name without its
    // parameters too; calls named.
    let dll = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata/sizebench/bin/CppTestCases_BasicDiffObjectsAfter.dll");
    let (ok, stdout, stderr) =
        hexcavator(&["disasm".as_ref(), dll.as_os_str(), "DllMain".as_ref()]);
    assert!(ok, "{stderr}");
    assert!(stdout.starts_with("DllMain("), "{stdout}");
    assert!(stdout.lines().count() > 3, "{stdout}");
    assert!(stdout.contains("ret"), "{stdout}");
    let (ok, _, stderr) = hexcavator(&["disasm".as_ref(), dll.as_os_str(), "nope".as_ref()]);
    assert!(
        !ok && stderr.contains("no function named 'nope'"),
        "{stderr}"
    );
    let (ok, _, stderr) = hexcavator(&["disasm".as_ref(), wasm.as_os_str(), "nope".as_ref()]);
    assert!(
        !ok && stderr.contains("no function named 'nope'"),
        "{stderr}"
    );
}

/// -disassemble -blocks: by basic block, labeled L1, L2, ...; and -json:
/// the lines, blocks and their edges, and (from the PDB) source lines.
#[test]
fn disassemble_blocks_and_json() {
    let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/xref/xref-x64.exe");
    let name = "__scrt_common_main_seh()";
    let run = |extra: &str| {
        let (ok, stdout, stderr) = hexcavator(&[
            "disasm".as_ref(),
            exe.as_os_str(),
            extra.as_ref(),
            name.as_ref(),
        ]);
        assert!(ok, "{stderr}");
        stdout
    };
    let blocks = run("-blocks");
    assert!(blocks.starts_with(&format!("{name}:\n\n")), "{blocks}");
    // Each label on its own line, after a blank one; branches to labels.
    assert!(blocks.contains("\n\nL1:\n "), "{blocks}");
    assert!(!blocks.contains(">0") && !blocks.contains("<0"), "{blocks}");
    let jumps = blocks
        .lines()
        .filter(|l| {
            l.split_whitespace()
                .last()
                .is_some_and(|w| w.starts_with('L') && w[1..].parse::<u32>().is_ok())
        })
        .count();
    assert!(jumps > 5, "{blocks}");
    let json: serde_json::Value = serde_json::from_str(&run("-json")).unwrap();
    assert_eq!(json["name"], name);
    assert_eq!(json["isa"], "x86-64");
    let lines = json["lines"].as_array().unwrap();
    let blocks_ = json["blocks"].as_array().unwrap();
    // The blocks cover the lines, in order.
    let mut next = 0;
    for b in blocks_ {
        assert_eq!(b["firstInstruction"].as_u64().unwrap(), next);
        next += b["instructionCount"].as_u64().unwrap();
        for s in b["successors"].as_array().unwrap() {
            assert!(s["block"].as_u64().unwrap() < blocks_.len() as u64);
            assert!(["next", "taken", "not-taken", "jump"].contains(&s["edge"].as_str().unwrap()));
        }
        // A block's first line has its label (all but the entry's).
        assert_eq!(
            b["label"],
            lines[usize::try_from(b["firstInstruction"].as_u64().unwrap()).unwrap()]
                .get("label")
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        );
    }
    assert_eq!(next, lines.len() as u64);
    // A conditional branch: taken, and not.
    let branch = blocks_
        .iter()
        .find(|b| b["successors"].as_array().unwrap().len() == 2)
        .unwrap();
    let edges: Vec<&str> = branch["successors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["edge"].as_str().unwrap())
        .collect();
    assert_eq!(edges, ["taken", "not-taken"]);
    // A return ends a block with nowhere to go.
    let ret = lines.iter().position(|l| l["flow"] == "return").unwrap();
    let last = blocks_
        .iter()
        .find(|b| {
            (b["firstInstruction"].as_u64().unwrap()
                ..b["firstInstruction"].as_u64().unwrap() + b["instructionCount"].as_u64().unwrap())
                .contains(&(ret as u64))
        })
        .unwrap();
    assert!(last["successors"].as_array().unwrap().is_empty());
    // The CRT's source, from the PDB's line tables.
    let files = json["sources"].as_array().unwrap();
    assert!(
        files
            .iter()
            .any(|f| f.as_str().unwrap().ends_with("exe_common.inl")),
        "{files:?}"
    );
    assert!(
        lines
            .iter()
            .all(|l| l["line"].as_u64().is_some_and(|n| n > 0))
    );
    assert!(
        lines
            .iter()
            .all(|l| l["bytes"].as_str().unwrap().len() >= 2)
    );
}

/// -disassemble -json's variables (from the PDB): each parameter, where it
/// lives over which code, and its pointee's fields (through its bases).
#[test]
fn disassemble_variables() {
    let exe = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/types/types.exe");
    let (ok, stdout, stderr) = hexcavator(&[
        "disasm".as_ref(),
        exe.as_os_str(),
        "-json".as_ref(),
        "use(Padded*, Bits*, Derived*, WithEmpty*, Diamond*, Either*, Grows*)".as_ref(),
    ]);
    assert!(ok, "{stderr}");
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let vars = json["variables"].as_array().unwrap();
    let names: Vec<&str> = vars.iter().map(|v| v["name"].as_str().unwrap()).collect();
    assert_eq!(names, ["p", "b", "d", "w", "m", "e", "g"]);
    let p = &vars[0];
    assert_eq!(p["type"], "Padded *");
    assert_eq!(p["param"], true);
    // In rcx at the entry (the first parameter, on x64), at the function's start.
    let first = &p["ranges"][0];
    assert_eq!(first["register"], "rcx");
    assert_eq!(first["start"], json["address"]);
    // Its home slot too (an S_REGREL32: [rsp+...]), merged into it.
    assert!(
        p["ranges"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r["base"] == "rsp"),
        "{p}"
    );
    let field = |v: &serde_json::Value, name: &str| {
        v["pointee"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .cloned()
    };
    assert_eq!(field(p, "b").unwrap()["offset"], 4);
    // Derived's x is its base's.
    assert_eq!(field(&vars[2], "x").unwrap()["offset"], 8);
    assert_eq!(field(&vars[2], "vfptr").unwrap()["offset"], 0);
    // No variables for code without debug information about them.
    let wasm = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm/module.wasm");
    let (ok, stdout, _) = hexcavator(&[
        "disasm".as_ref(),
        wasm.as_os_str(),
        "-json".as_ref(),
        "main".as_ref(),
    ]);
    assert!(ok);
    let json: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    assert!(json.get("variables").is_none());
}

/// -disassemble -json on ELF and Mach-O: each instruction's source line,
/// and the function's parameters and locals, from its DWARF, as a PE
/// image's are from its PDB.
#[test]
fn disassembly_with_debug_information_of_every_format() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkopts");
    for image in ["funcs-plain", "macho-plain"] {
        let (ok, stdout, stderr) = hexcavator(&[
            "disasm".as_ref(),
            dir.join(image).as_os_str(),
            "-json".as_ref(),
            "add_a".as_ref(),
        ]);
        assert!(ok, "{image}: {stderr}");
        let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
        assert!(
            v["sources"][0].as_str().unwrap().ends_with("funcs.c"),
            "{image}: {v}"
        );
        assert!(v["lines"][0]["sourceIndex"].is_u64(), "{image}: {v}");
        let vars: Vec<&str> = v["variables"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert!(
            vars.contains(&"x") && vars.contains(&"y"),
            "{image}: {vars:?}"
        );
    }
}

/// A Mach-O image is named by its CPU subtype too: arm64e, not arm64.
#[test]
fn arm64e_named_so() {
    let macho = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/macho");
    for (name, arch) in [("program-arm64e", "(arm64e)"), ("program-arm64", "(arm64)")] {
        let p = macho.join(name);
        let (ok, out, err) = hexcavator(&["size".as_ref(), p.as_os_str()]);
        assert!(ok, "{err}");
        assert!(out.lines().next().unwrap().ends_with(arch), "{out}");
    }
}

#[test]
fn two_functions_compared() {
    // Two instances of one template: alike but for their element type's
    // size (the maximum size, and how a count becomes bytes).
    let image = bin("SizeBenchV2.AnalysisEngine.Tests.CppTestCasesBefore.dll");
    let a = "std::vector<wchar_t,std::allocator<wchar_t> >::_Reallocate(unsigned __int64)";
    let b = "std::vector<int,std::allocator<int> >::_Reallocate(unsigned __int64)";
    let (ok, out, err) = hexcavator(&[
        "disasm".as_ref(),
        "-compare".as_ref(),
        b.as_ref(),
        "-json".as_ref(),
        image.as_os_str(),
        a.as_ref(),
    ]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["first"], a);
    assert_eq!(v["second"], b);
    let similarity = v["similarity"].as_f64().unwrap();
    assert!(similarity > 0.8 && similarity < 1.0, "{similarity}");
    let lines = v["lines"].as_array().unwrap();
    assert!(lines.iter().any(|l| l["in"] == "first") && lines.iter().any(|l| l["in"] == "second"));
    // No addresses: the lines are the instructions alone.
    assert!(
        lines
            .iter()
            .all(|l| !l["text"].as_str().unwrap().starts_with("18000")),
        "{out}"
    );
    // A function and itself: the same.
    let (ok, out, _) = hexcavator(&[
        "disasm".as_ref(),
        "-compare".as_ref(),
        a.as_ref(),
        image.as_os_str(),
        a.as_ref(),
    ]);
    assert!(ok);
    assert!(out.contains("100% of their lines alike"), "{out}");
    // The findings name each template family's functions, to compare.
    let (ok, out, err) = hexcavator(&["findings".as_ref(), "-json".as_ref(), image.as_os_str()]);
    assert!(ok, "{err}");
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    let family = v["templateFamilies"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["family"] == "std::vector<>::_Reallocate")
        .unwrap();
    let names: Vec<&str> = family["functions"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect();
    assert!(names.contains(&a) && names.contains(&b), "{names:?}");
}

/// What an editor asks: the sources there are with a configuration's own,
/// from its text; a table by them, filtered; and where the symbols are.
#[test]
fn what_an_editor_asks() {
    let run = |args: &[&str]| {
        let args: Vec<&std::ffi::OsStr> = args.iter().map(std::ffi::OsStr::new).collect();
        let (ok, stdout, stderr) = hexcavator(&args);
        assert!(ok, "{stderr}");
        serde_json::from_str::<serde_json::Value>(&stdout).unwrap()
    };
    let config = r#"custom_data_source: {
        name: "kind" base_data_source: "sections"
        rewrite: { pattern: "^(.).*" replacement: "starts with \\1" }
    }"#;
    let listed = run(&["size", "--list-sources", "--json", "--config-text", config]);
    assert_eq!(listed["custom"][0]["name"], "kind");
    assert_eq!(listed["custom"][0]["base"], "sections");
    let built_in = listed["sources"].as_array().unwrap();
    assert!(built_in.iter().any(|s| s["name"] == "compileunits"));

    for format in ["exe", "elf", "macho", "wasm"] {
        let testdata = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/four-formats");
        let image = format!("{testdata}/shop.{format}");
        let by = ["--by", "kind,symbols", "--config-text", config];
        let table = run(&[&["size", "--table"][..], &by, &[&image]].concat());
        let report = run(&[&["size", "--json", "-n", "0"][..], &by, &[&image]].concat());
        assert_eq!(table["file"], report["total"]["file"], "{format}");
        let filter = ["--source-filter", "shop::"];
        let less = run(&[&["size", "--table"][..], &by, &filter, &[&image]].concat());
        assert!(less["file"].as_u64() < table["file"].as_u64(), "{format}");

        let addresses = run(&["size", "--addresses", &image]);
        let names = addresses["names"].as_array().unwrap();
        let find = |n: &str| names.iter().find(|s| s["name"] == n);
        let about = run(&["about", &image, "shop::price_table", "--json"]);
        assert_eq!(
            find("shop::price_table").unwrap()["addresses"][0],
            about["address"],
            "{format}"
        );
    }

    let bad = "custom_data_source: { name: }";
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["size", "--list-sources", "--config-text", bad])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
