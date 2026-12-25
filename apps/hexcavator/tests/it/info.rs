//! `hexcavator info`: each format's one-line description and details.

use std::path::Path;
use std::process::Command;

fn info(path: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(path);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("info")
        .arg(&p)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // (Without the path, which is the platform's spelling.)
    let text = String::from_utf8(out.stdout).unwrap();
    let (_, rest) = text.split_once(": ").unwrap();
    rest.replace("\r\n", "\n")
}

#[test]
fn wasm() {
    assert_eq!(
        info("wasm/module.wasm"),
        "WebAssembly module (version 1), 353 bytes\n  \
         4 functions (1 imported), 3 data segments\n  \
         custom sections: name, producers, sourceMappingURL\n  \
         source map: module.wasm.map\n"
    );
}

/// A PE image says what it is, what linked it, what it needs, and its PDB.
#[test]
fn pe() {
    assert_eq!(
        info("xref/xref-x64.exe"),
        "PE32+ image, x64, 14,336 bytes\n  \
         program, Windows CUI subsystem 6.0, entry 0x140001910\n  \
         linker version 14.51, a reproducible build\n  \
         needs: KERNEL32.dll, VCRUNTIME140.dll, api-ms-win-crt-stdio-l1-1-0.dll, \
         api-ms-win-crt-heap-l1-1-0.dll, api-ms-win-crt-runtime-l1-1-0.dll, \
         api-ms-win-crt-math-l1-1-0.dll, api-ms-win-crt-locale-l1-1-0.dll\n  \
         5 sections, 44 imports, 1 export\n  \
         PDB: R:\\target\\fixtures\\xref-x64\\xref-x64.pdb \
         {383BF288-494F-0409-B1D9-83BBA6A25E8C}, age 1\n  \
         Rich header: 10 tool builds, 103 objects\n"
    );
}

#[test]
fn elf() {
    assert_eq!(
        info("elf/consumer.so"),
        "ELF64 little-endian, x86-64, 2,712 bytes\n  \
         shared object\n  \
         needs: libversions.so\n  \
         build ID: 92264d77f3e8bfb8325ad02dd89d05f51b92ff72\n  \
         17 sections, 7 symbols\n"
    );
    assert!(info("elf/names.o").contains("\n  relocatable object\n"));
    assert!(info("elf/dwarf5-x86_64-linux-gnu").contains("\n  executable, entry 0x201290\n"));
}

#[test]
fn coff_objects() {
    assert_eq!(
        info("coff/objects.obj"),
        "COFF object, x64, 13,231 bytes\n  \
         48 sections, 139 symbols\n  \
         debug information: CodeView (.debug$S, .debug$T)\n"
    );
    assert!(info("coff/objects-big.obj").starts_with("COFF object (bigobj), x64, "));
}

#[test]
fn bitcode() {
    let kinds = info("llvm-bitcode/kinds.bc");
    assert!(kinds.starts_with("LLVM bitcode, "), "{kinds}");
    assert!(
        kinds.contains(
            "\n  target x86_64-unknown-linux-gnu, from R:\\tools\\bitcode\\kinds.c (LLVM24"
        ),
        "{kinds}"
    );
    assert!(kinds.contains("\n  data layout: e-m:e-"), "{kinds}");
    assert!(
        kinds.contains(
            "\n  17 functions defined, 8 declared; 9 globals, 1 aliases, 1 ifuncs, 0 comdats\n"
        ),
        "{kinds}"
    );
    assert!(
        kinds.contains("\n  170 instructions in 33 basic blocks; function bodies "),
        "{kinds}"
    );
    assert!(
        kinds.contains("\n  debug information: 1 compile unit (clang version 24"),
        "{kinds}"
    );
    let thin = info("llvm-bitcode/kinds-thin.bc");
    assert!(
        thin.contains(
            "\n  ThinLTO summary: 17 functions (173 instructions), 8 variables, 1 alias; \
             other modules can't import 2 of them\n  symbol table: 23 symbols\n"
        ),
        "{thin}"
    );
    let vtables = info("llvm-bitcode/vtables.bc");
    let summary = "\n  ThinLTO summary: 2 functions (14 instructions), 3 variables, 0 aliases\n";
    assert!(vtables.contains(summary), "{vtables}");
    let library = info("llvm-bitcode/libbitcode.a");
    assert!(
        library.contains("\n  LLVM bitcode: 2 members of it, 22,612 bytes"),
        "{library}"
    );
    assert!(
        library.contains("\n  embedded bitcode: .llvmbc, 3,716 bytes"),
        "{library}"
    );
    let multi = info("llvm-bitcode/multi.bc");
    assert!(
        multi.contains("\n  module 1:\n    target x86_64-unknown-linux-gnu"),
        "{multi}"
    );
    assert!(
        multi.contains("\n  module 2:\n    target x86_64-unknown-linux-gnu, from every.ll"),
        "{multi}"
    );
    assert!(
        info("llvm-bitcode/embed-darwin.bc").starts_with("LLVM bitcode (wrapped), 4,064 bytes\n")
    );
    assert!(info("llvm-bitcode/warn.dia").starts_with(
        "clang serialized diagnostics (bitstream), 1,224 bytes\n  6 top-level blocks\n"
    ));
    assert!(
        info("llvm-bitcode/embed.opt.bitstream")
            .starts_with("LLVM optimization remarks (bitstream), ")
    );
    // An object's embedded bitcode.
    let elf = info("llvm-bitcode/embed-elf.o");
    assert!(
        elf.contains("\n  embedded bitcode: .llvmbc, 3,716 bytes (x86_64-unknown-linux-gnu)\n"),
        "{elf}"
    );
    let macho = info("llvm-bitcode/embed-macho.o");
    assert!(
        macho.contains("\n  embedded bitcode: __LLVM,__bitcode, "),
        "{macho}"
    );
}

#[test]
fn managed() {
    let sample = info("clr/Sample.dll");
    assert!(
        sample.starts_with(
            "PE32 image, x86, 18,432 bytes\n  \
             DLL, Windows CUI subsystem 4.0, entry 0x10005eea\n  \
             linker version 48.0, a reproducible build\n  \
             needs: mscoree.dll\n  \
             3 sections, 1 import, 0 exports\n  \
             PDB: R:\\target\\fixtures\\clr\\Sample.pdb \
             {96FCCB02-5933-4E7D-ADC7-B5D3D89513F8}, age 1\n  \
             managed: CLR 2.5, metadata v4.0.30319 (IL only, strong-name signed)\n  \
             assembly Sample 1.2.3.4, 5 assembly references\n  \
             24 types, 105 methods, 51 fields; 82 type references, 89 member references\n  \
             metadata tables: Module 1, TypeRef 82, TypeDef 24, Field 51, MethodDef 105, "
        ),
        "{sample}"
    );
    assert!(
        info("clr/Sample.Extra.netmodule")
            .contains("\n  module Sample.Extra.netmodule (no assembly manifest)\n")
    );
}

#[test]
fn dex() {
    assert_eq!(
        info("dex/Sample-039.dex"),
        "Android DEX file (version 039), 21,736 bytes\n  \
         DEX 039, 21,736 bytes: checksum 2e7f522b valid, signature d6a1a69d99f37dede50c9c57aeeaccf4ed10f4cc valid\n  \
         413 strings, 101 types, 75 prototypes, 65 fields, 153 methods, 20 classes\n  \
         76 methods with code, 5,557 bytes of code items\n  \
         2 call sites, 11 method handles\n"
    );
    let c = info("dex/Handmade-container.dex");
    assert!(
        c.starts_with("Android DEX file (version 041), 4,000 bytes\n  container of 2 DEX files\n"),
        "{c}"
    );
    assert!(
        c.contains("\n  DEX 041 at 0xe24, 380 bytes: checksum fe6129a4 valid, "),
        "{c}"
    );
    assert!(c.contains("\n  hidden-API flags\n"), "{c}");
}

#[test]
fn java() {
    assert_eq!(
        info("java/main/fixture/Hello.class"),
        "Java class file, version 65.0 (Java 21), 1,098 bytes\n  \
         class fixture.Hello\n  \
         0 fields, 2 methods, 0 interfaces; constant pool of 57 entries (853 bytes)\n  \
         source file: Hello.java\n"
    );
    assert!(info("java/preview/preview/Preview.class").contains("(Java 21, preview features)"));
    let jar = info("java/fixtures.jar");
    assert!(jar.starts_with("JAR (ZIP archive), 42 entries, "), "{jar}");
    for line in [
        "\n  Main-Class: fixture.Hello\n",
        "\n  36 classes in 3 packages, class version 65 (Java 21)\n",
        "\n  modular JAR (module-info.class)\n",
        "\n  signed: META-INF/FIXTURE.SF, META-INF/FIXTURE.EC\n",
    ] {
        assert!(jar.contains(line), "{jar}");
    }
    let mr = info("java/mr.jar");
    assert!(
        mr.contains("class versions 52 to 61 (Java 8 to Java 17)"),
        "{mr}"
    );
    assert!(mr.contains("multi-release: versions 17"), "{mr}");
    assert_eq!(
        info("zip/prefixed.zip"),
        "ZIP archive, 1 entry, 676 bytes\n  1 entry, 7,490 bytes uncompressed, after 46 bytes of other data\n"
    );
}

#[test]
fn static_libraries() {
    assert_eq!(
        info("coff/objects.lib"),
        "ar archive, 28,108 bytes\n  2 members\n  1: COFF object (bigobj), x64\n  1: COFF object, x64\n"
    );
    assert_eq!(
        info("elf/program.a"),
        "ar archive, 11,476 bytes\n  2 members\n  1: ELF64 little-endian, x86-64\n  1: ELF64 little-endian, AArch64\n"
    );
}

/// An object in a library is answered of as the object itself is.
#[test]
fn an_object_in_a_library() {
    let testdata = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata");
    let run = |command: &str, file: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(command.split(' '))
            .arg(testdata.join(file))
            .output()
            .unwrap();
        assert!(out.status.success(), "{command} {file}");
        String::from_utf8(out.stdout).unwrap()
    };
    for command in ["info", "symbols", "types", "sourcefiles", "dump --headers"] {
        let alone = run(command, "coff/objects.obj");
        let member = run(command, "coff/objects.lib!/objects.obj");
        // (But for how it is named.)
        let same = alone.replace("objects.obj", "objects.lib!/objects.obj");
        let words = |text: &str| -> Vec<String> {
            let text = text.replace("objects.lib!/", "");
            text.split_whitespace().map(str::to_string).collect()
        };
        assert_eq!(words(&member), words(&same), "{command}");
    }
}

/// A file of the test data, and what `info --json` says of it.
fn described(path: &str) -> (std::path::PathBuf, serde_json::Value) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../testdata")
        .join(path);
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["info", "--json"])
        .arg(&p)
        .output()
        .unwrap();
    let mut all: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let file = all["files"][0].take();
    assert_eq!(file["path"].as_str().unwrap(), p.to_str().unwrap());
    (p, file)
}

fn commands(file: &serde_json::Value) -> Vec<String> {
    let all = file["commands"].as_array().unwrap().iter();
    all.map(|c| c.as_str().unwrap().to_string()).collect()
}

/// The commands that read a file: Rust's only of a Rust program, and its
/// futures only with debug information (which has their types).
#[test]
fn rust_commands() {
    let rust = |path: &str| -> Vec<String> {
        let mut all = commands(&described(path).1);
        all.retain(|c| ["generics", "panics", "futures"].contains(&c.as_str()));
        all
    };
    for path in [
        "rust/shop-x86_64-windows.exe",
        "rust/shop-x86_64-linux",
        "rust/shop-wasm.wasm",
    ] {
        assert_eq!(rust(path), ["generics", "panics", "futures"], "{path}");
    }
    assert_eq!(rust("rust/shop-arm64-macos"), ["generics", "panics"]);
    for path in [
        "xref/xref-x64.exe",
        "wasm/module.wasm",
        "rust/enums-arm64-macos.o",
    ] {
        assert!(rust(path).is_empty(), "{path}");
    }
}

/// Each command said to read a file does, and those that aren't can't, or
/// have nothing to say of it.
#[test]
fn the_commands_that_read_a_file() {
    let mut unlisted: Vec<String> = Vec::new();
    // (That it has none.)
    let nothing_to_say = [
        "dump pdb",
        "resources",
        "init",
        "security",
        "relocations",
        "signature",
    ];
    for path in [
        "four-formats/shop.exe",
        "four-formats/shop.elf",
        "four-formats/shop.macho",
        "four-formats/shop.wasm",
        "rust/shop-arm64-macos",
        "rust/traits-bare-x86_64-linux",
        "coff/objects.obj",
        "coff/objects.lib",
        "elf/names.o",
        "elf/program.a",
        "clr/Sample.dll",
        "four-formats/waste-count.macho.o",
        "four-formats/shop.pdb",
        "four-formats/shop.macho.dwarf",
        "zip/prefixed.zip",
    ] {
        let (file, said) = described(path);
        let kind = said["kind"].as_str().unwrap().to_string();
        let kind = kind.as_str();
        let said = commands(&said);
        for command in [
            "dump pdb",
            "dump dwarf",
            "size",
            "diff",
            "symbols",
            "refs",
            "vtables",
            "findings",
            "recommend",
            "export",
            "resources",
            "deps",
            "init",
            "security",
            "batch",
            "relocations",
            "signature",
            "types",
            "inlines",
            "sourcefiles",
        ] {
            let mut hexcavator = Command::new(env!("CARGO_BIN_EXE_hexcavator"));
            hexcavator.args(command.split(' ')).arg(&file);
            match command {
                "diff" => _ = hexcavator.arg(&file),
                // (Of anything: that nothing in it is an image.)
                "batch" if !said.contains(&"batch".to_string()) => continue,
                _ => {}
            }
            let out = hexcavator.output().unwrap();
            // (1, of a signature: not signed.)
            let read = out.status.code().is_some_and(|c| c <= 1);
            let listed = said.iter().any(|c| c == command);
            if listed {
                let why = String::from_utf8_lossy(&out.stderr);
                assert!(read, "{command} {path}: {why}");
            } else if read
                && !(kind != "linked" && nothing_to_say.contains(&command))
                && (command, kind) != ("relocations", "linked")
                // (That a .NET assembly can have none.)
                && !(path.starts_with("clr/") && ["vtables", "inlines"].contains(&command))
            {
                let (out, err) = (out.stdout, out.stderr);
                let all = String::from_utf8_lossy(&[out, err].concat()).into_owned();
                eprintln!("{path}: {command} isn't listed, but says: {all:.200}");
                unlisted.push(format!("{path}: {command}"));
            }
        }
    }
    assert_eq!(unlisted, [""; 0]);
}
