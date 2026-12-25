//! Java class files, JARs, Android DEX files, and packages, asked what native images
//! are: what they say of themselves answers, or the answer says why it
//! can't.

use std::process::Command;

use serde_json::Value;

macro_rules! testdata {
    ($name:literal) => {
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/", $name)
    };
}

const DEX: &str = testdata!("dex/Sample-035.dex");
const NEWER_DEX: &str = testdata!("dex/Sample-037.dex");
const CONTAINER: &str = testdata!("dex/Sample-041.dex");
const CLASS: &str = testdata!("java/main/fixture/Everything.class");
const JAR: &str = testdata!("java/fixtures.jar");
const MULTI_RELEASE: &str = testdata!("java/mr.jar");
const APK: &str = testdata!("android/debug.apk");
const RELEASE_APK: &str = testdata!("android/release.apk");
const BUNDLE: &str = testdata!("android/app.aab");
const AAR: &str = testdata!("android/library.aar");
const WAR: &str = testdata!("android/web.war");
const EAR: &str = testdata!("android/suite.ear");
const JMOD: &str = testdata!("android/shared.jmod");

/// A file of each kind.
const RUNTIME_IMAGE: &str = testdata!("java/image-compact");

const ALL: [&str; 14] = [
    RUNTIME_IMAGE,
    testdata!("java/image-plain"),
    DEX,
    CONTAINER,
    CLASS,
    JAR,
    MULTI_RELEASE,
    APK,
    RELEASE_APK,
    BUNDLE,
    AAR,
    WAR,
    EAR,
    JMOD,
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

#[test]
fn every_command_answers_of_every_file_of_bytecode() {
    for image in ALL {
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
    // (No: they differ.)
    for (old, new) in [(DEX, CONTAINER), (JAR, MULTI_RELEASE)] {
        let (ok, out, _) = run(&["diff", old, new]);
        assert!(!ok && out.contains("Functions, by name: "), "{new}: {out}");
    }
    let (ok, _, err) = run(&["diff", CLASS, DEX]);
    assert!(
        !ok && err.contains("one is Java class and the other DEX"),
        "{err}"
    );
}

/// What wastes space in a package, as text and as recommendations; and
/// compared with another.
#[test]
fn findings_of_a_package() {
    let found = json("findings", &["-n", "0", APK]);
    let groups = found["packaging"].as_array().unwrap();
    let (_, text, _) = run(&["findings", "-n", "0", APK]);
    for g in groups {
        assert!(text.contains(g["title"].as_str().unwrap()), "{text}");
        let items = g["items"].as_array().unwrap();
        assert_eq!(g["count"], items.len());
        let sum: u64 = items
            .iter()
            .map(|i| i["wastedFile"].as_u64().unwrap())
            .sum();
        assert_eq!(g["wastedFile"], sum);
    }
    assert!(
        text.contains("        ~90  org.turbonop.shared.Shared"),
        "{text}"
    );
    let (_, text, _) = run(&["recommend", APK]);
    assert!(text.contains("strip the native libraries"), "{text}");
    let (_, text, _) = run(&["findings", APK, "--", RELEASE_APK]);
    assert!(
        text.contains("Native libraries not stripped (bytes): 0 -> "),
        "{text}"
    );
    let none = testdata!("android/sparse.apk");
    let (_, text, _) = run(&["findings", none]);
    assert!(text.starts_with("Nothing in it is there twice"), "{text}");
}

/// Constants as what alone uses them has them: the total is the same, and it
/// is said.
#[test]
fn constants_by_use() {
    for image in [DEX, CLASS, JAR, APK] {
        let by = ["--by", "compileunits,symbols", "-n", "0"];
        let plain = json("size", &[&by[..], &[image]].concat());
        let by_use = json("size", &[&by[..], &["--constants-by-use", image]].concat());
        assert_eq!(plain["total"]["file"], by_use["total"]["file"], "{image}");
        assert_ne!(plain["total"]["children"], by_use["total"]["children"]);
        assert!(notes(&by_use).contains("alone uses"), "{image}");
        assert!(!notes(&plain).contains("alone uses"), "{image}");
    }
    let (_, text, _) = run(&["size", "--constants-by-use", "-n", "0", CLASS]);
    assert!(text.contains("fixture.Everything"), "{text}");
    let exe = testdata!("xref/xref-x64.exe");
    let (ok, _, err) = run(&["size", "--constants-by-use", exe]);
    assert!(!ok && err.contains("only a file of Java's"), "{err}");
}

/// What overrides a method refers to it, and a listing says which method of
/// the file each instruction calls.
#[test]
fn overrides_and_calls() {
    let program = testdata!("java/program.jar");
    let (ok, text, err) = run(&["refs", program, "other.Pie.area"]);
    assert!(ok, "{err}");
    assert!(text.contains("shapes.Round.area()"), "{text}");
    assert!(text.contains("is overridden by"), "{text}");
    let code = json("disasm", &[program, "other.Main.more"]);
    let calls = code["lines"].as_array().unwrap().iter();
    let calls: Vec<&Value> = calls.filter_map(|i| i.get("callee")).collect();
    assert_eq!(calls, ["other.Main.load(java.lang.String)"]);
}

/// The native libraries that bytecode loads: where each is in its package,
/// and how each name is known.
#[test]
fn native_libraries_loaded_by_name() {
    let g = json("deps", &[APK]);
    let library = &g["modules"][1];
    let path = library["path"].as_str().unwrap().replace('\\', "/");
    assert!(
        path.ends_with("/debug.apk!/lib/arm64-v8a/libsample.so"),
        "{path}"
    );
    assert_eq!(library["how"], "in the package");
    assert_eq!(library["byProcessor"].as_array().unwrap().len(), 2);
    let (ok, text, _) = run(&["deps", APK]);
    assert!(ok, "{text}");
    for part in [
        "It names 1 native library to load, which is here.",
        "; and for x86_64, armeabi-v7a  [by name, as it runs]",
        "System.loadLibrary(sample); found",
        "org.turbonop.sample.Main.<clinit>()",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    let program = testdata!("dex/Program-035.dex");
    for file in [testdata!("java/program.jar"), program] {
        let g = json("deps", &[file]);
        let calls = g["modules"][0]["runTime"]["calls"].as_array().unwrap();
        let mut calls: Vec<String> = calls
            .iter()
            .map(|c| {
                let text = |member: &str| c[member].as_str().unwrap_or("-").to_string();
                format!(
                    "{} {} {} {}",
                    text("name"),
                    text("certainty"),
                    text("routine"),
                    text("through")
                )
            })
            .collect();
        calls.sort();
        let expected = [
            "/opt/shapes/libfast.so certain System.load -",
            "extra certain Runtime.loadLibrary -",
            "kept certain System.loadLibrary -",
            "large possible System.loadLibrary -",
            "paint certain System.loadLibrary -",
            "passed certain System.loadLibrary other.Main.load(java.lang.String)",
            "small possible System.loadLibrary -",
        ];
        assert_eq!(calls, expected, "{file}");
    }
    let (ok, _, err) = run(&["deps", "--run", APK]);
    assert!(!ok && err.contains("no program to run"), "{err}");
    let of = |image| json("info", &[image])["files"][0]["commands"].to_string();
    assert!(of(APK).contains("\"deps\""));
}

/// What a question of native code comes to is said, and why.
#[test]
fn what_does_not_apply_says_why() {
    for (command, why) in [
        ("vtables", "the virtual machine makes them as it loads"),
        ("init", "<clinit>"),
        ("relocations", "bytecode has no relocations"),
        ("types", "where an object's fields are"),
        ("recommend", "only how it is packaged is looked at"),
    ] {
        for image in [DEX, CLASS, JAR, APK] {
            let said = notes(&json(command, &[image]));
            assert!(said.contains(why), "{command} {image}: {said}");
        }
    }
    for command in ["resources", "signature"] {
        let (ok, _, err) = run(&[command, DEX]);
        assert!(!ok && err.contains("image"), "{command}: {err}");
    }
}

/// A runtime image's modules, its files by their paths, and what it holds,
/// whichever way it is compressed.
#[test]
fn a_runtime_image() {
    for image in [
        RUNTIME_IMAGE,
        testdata!("java/image-plain"),
        testdata!("java/image-zip"),
    ] {
        let info = json("info", &[image]);
        let file = &info["files"][0];
        assert_eq!(file["format"], "jimage", "{file}");
        let held = &file["runtimeImage"];
        assert_eq!(
            held["modules"],
            serde_json::json!(["fixture.shapes", "java.base"])
        );
        assert_eq!(held["classCount"], 5);
        assert_eq!(held["resourceCount"], 1);
        // (What `jimage list --verbose` says each is: 401 + 216 + 215 + 160 +
        // 196 + 223.)
        assert_eq!(held["unpackedSize"], 1411);

        let (ok, notes, err) = run(&[
            "dump",
            &format!("{image}!/java.base/java/lang/Object.class"),
        ]);
        assert!(ok && notes.contains("java.lang.Object"), "{err}");
        let (ok, _, err) = run(&["dump", &format!("{image}!/java.base/None.class")]);
        assert!(
            !ok && err.contains("the runtime image has no file"),
            "{err}"
        );

        let code = json("disasm", &[image, "fixture.shapes.Circle.<init>"]);
        assert!(code.to_string().contains("invokespecial"), "{code}");
        let (ok, sections, _) = run(&["size", image, "-d", "sections", "-n", "0", "--csv"]);
        assert!(ok);
        for part in [
            "header",
            "locations",
            "names",
            "java.base",
            "fixture.shapes",
        ] {
            assert!(sections.contains(part), "{part}: {sections}");
        }
    }
}

/// A method without bytecode is there, abstract or native; and which of the
/// package's libraries define a native one.
#[test]
fn methods_without_bytecode() {
    let native = "org.turbonop.sample.Main.triple";
    for name in [native, "org.turbonop.sample.Main.triple(int)"] {
        let about = json("about", &[APK, name]);
        assert_eq!(about["why"], "no-bytecode", "{about}");
        assert_eq!(about["memberOf"], "org.turbonop.sample.Main");
        let definitions = about["nativeDefinitions"].as_array().unwrap();
        assert!(definitions.len() > 1, "{about}");
        for d in definitions {
            assert_eq!(d["symbol"], "Java_org_turbonop_sample_Main_triple");
            // (Each is there to look at.)
            let library = format!("{APK}!/{}", d["library"].as_str().unwrap());
            let there = json("about", &[&library, d["symbol"].as_str().unwrap()]);
            assert_eq!(there["found"], true, "{library}: {there}");
        }
    }
    let (ok, code, _) = run(&["disasm", APK, native]);
    assert!(ok && code.contains("defined by lib/"), "{code}");

    let interface = json("about", &[NEWER_DEX, "dex.sample.Shape.area"]);
    let reason = interface["reason"].as_str().unwrap();
    assert_eq!(
        reason, "declared abstract, which needs no code",
        "{interface}"
    );
}

/// A package's signatures, verified: `jarsigner`'s and `apksigner`'s.
#[test]
fn signatures_verified() {
    for (file, format, count, status) in [
        (JAR, "jar", 1, "warn"),
        (testdata!("signature/two-signers.jar"), "jar", 2, "warn"),
        (RELEASE_APK, "apk", 1, "pass"),
        (testdata!("signature/rotated.apk"), "apk", 4, "pass"),
        (MULTI_RELEASE, "jar", 0, "unsigned"),
    ] {
        let (ok, out, err) = run(&["signature", "--json", file]);
        let answer: Value = serde_json::from_str(&out).unwrap();
        let answer = &answer["files"][0];
        let packages = answer["packages"].as_array().unwrap();
        assert_eq!(answer["format"], format, "{file}: {err}");
        assert_eq!(answer["status"], status, "{file}: {answer}");
        assert_eq!(packages.len(), count, "{file}: {answer}");
        assert_eq!(ok, count > 0, "{file}");
        let info = json("info", &[file]);
        assert!(
            info["files"][0]["commands"]
                .to_string()
                .contains("signature")
        );
    }
    let (_, text, _) = run(&["signature", JAR]);
    assert!(text.contains("Verified, with warnings"), "{text}");
}

#[test]
fn a_method_is_a_function() {
    let name = "dex.sample.Sample.exceptions(java.lang.String)";
    let about = json("about", &[DEX, name]);
    assert_eq!(about["name"], name);
    assert_eq!(about["address"], "0x1a88");
    let at = json("at", &[DEX, "0x1a99"]);
    assert!(at.to_string().contains(name), "{at}");
    let refs = json("refs", &[DEX, name]);
    let text = refs.to_string();
    assert!(text.contains("dex.sample.Sample.main(java.lang.String[])"));
    assert!(text.contains("dex.sample.Sample.counter"));
}

/// The sizes of a class's parts are the file's, whichever source has them.
#[test]
fn every_byte_is_a_class_s_or_a_table_s() {
    for image in ALL {
        let size = std::fs::metadata(image).unwrap().len();
        for source in ["symbols", "compileunits", "libraries", "crates", "sections"] {
            let (ok, out, err) = run(&["size", image, "-d", source, "-n", "0", "--csv"]);
            assert!(ok, "{image} {source}: {err}");
            let sizes = out.lines().skip(1).filter_map(|l| {
                let mut from_end = l.rsplit(',');
                from_end.next()?;
                from_end.next()?.parse::<u64>().ok()
            });
            let total: u64 = sizes.sum();
            assert_eq!(total, size, "{image} {source}:\n{out}");
            // (All of it is something's.)
            if source != "sections" {
                assert!(!out.contains("[section "), "{image} {source}:\n{out}");
            }
        }
    }
}

/// The shares of a compressed class aren't passed off as measured.
#[test]
fn a_jar_s_shares_are_said_to_be_shares() {
    let said = "shared out by their sizes uncompressed, not measured";
    let of = |image: &str, source: &str| run(&["size", image, "-d", source]).2;
    assert!(of(JAR, "symbols").contains(said));
    assert!(of(JAR, "compileunits,symbols").contains(said));
    // (A class's own size is what it takes.)
    assert!(!of(JAR, "compileunits").contains(said));
    assert!(!of(DEX, "symbols").contains(said));
    assert!(notes(&json("symbols", &[JAR])).contains(said));
    // (A class in a compressed DEX file, or a JAR in a WAR, is one too.)
    for image in [RELEASE_APK, BUNDLE, AAR, EAR] {
        for source in ["compileunits", "libraries", "symbols"] {
            assert!(of(image, source).contains(said), "{image} {source}");
        }
        assert!(!of(image, "sections").contains(said), "{image}");
        assert!(run(&["size", image]).2.contains(said), "{image}");
    }
}

/// A resource table's parts are told apart, an app bundle's as an APK's.
#[test]
fn the_parts_of_a_resource_table() {
    for (image, table, others) in [
        (APK, "resources.arsc", ["[strings]", "string [flags]"]),
        (BUNDLE, "base/resources.pb", ["[sources]", "color (v31)"]),
    ] {
        let (ok, text, err) = run(&["size", image, "-d", "symbols", "-n", "0"]);
        assert!(ok, "{err}");
        for part in ["string", "string (de)", "style"].iter().chain(&others) {
            let name = format!("{table}!/{part}");
            assert!(text.contains(&name), "{name} in {text}");
        }
    }
}

/// Class files, DEX files, and JARs say of themselves what their lines do;
/// and have no DWARF to dump.
#[test]
fn info_s_members() {
    let file = |image: &str| json("info", &[image])["files"][0].clone();
    let class = file(testdata!("java/main/fixture/Color.class"));
    let of = &class["classFile"];
    assert_eq!(of["name"], "fixture.Color");
    assert_eq!(of["kind"], "enum");
    assert_eq!(of["base"], "java.lang.Enum");
    assert_eq!(of["interfaces"][0], "fixture.Iface");
    assert_eq!(of["classFileVersion"]["major"], 65);
    assert_eq!(of["classFileVersion"]["java"], "21");
    assert_eq!(
        (&of["fieldCount"], &of["methodCount"]),
        (&5.into(), &7.into())
    );
    let container = file(CONTAINER);
    let header = &container["dex"][0];
    assert_eq!(header["formatVersion"], "041");
    assert_eq!(header["isAdler32Valid"], true);
    assert_eq!(header["isSha1Valid"], true);
    let jar = file(MULTI_RELEASE);
    assert_eq!(jar["archive"]["entryCount"], 12);
    assert_eq!(jar["jar"]["releases"][0], 17);
    assert_eq!(jar["jar"]["newestVersion"]["java"], "17");
    assert_eq!(jar["package"], Value::Null);
    for image in ALL {
        let file = file(image);
        assert_eq!(file["debug"]["kind"], "metadata", "{image}");
        let commands = file["commands"].as_array().unwrap();
        assert!(!commands.contains(&"dump dwarf".into()), "{image}");
    }
}

/// A package says what it is, and which size is which.
#[test]
fn info_of_a_package() {
    let info = json("info", &[RELEASE_APK]);
    let file = &info["files"][0];
    assert_eq!(file["format"], "apk");
    let package = &file["package"];
    assert_eq!(package["name"], "org.turbonop.sample");
    assert_eq!(package["versionCode"], 42);
    assert_eq!(package["versionName"], "1.2.3");
    assert_eq!(package["minSdk"], "24");
    assert_eq!(package["targetSdk"], "36");
    assert_eq!(package["debuggable"], false);
    // (Its largest ABI's libraries are 2,400 bytes, its smallest's 1,552.)
    let size = std::fs::metadata(RELEASE_APK).unwrap().len();
    assert_eq!(package["fileSize"], size);
    assert_eq!(package["installedSizeAtLeast"], size + 1552);
    let schemes = |image: &str| -> Vec<String> {
        let all = json("info", &[image])["files"][0]["package"]["signatures"].clone();
        let all = all.as_array().unwrap().iter();
        // (What apksigner says of the certificate.)
        let dump = std::fs::read_to_string(format!("{image}.signatures.txt")).unwrap();
        all.map(|s| {
            let sha256 = s["certificate"]["sha256"].as_str().unwrap();
            assert!(dump.contains(sha256), "{image}: {s}");
            s["scheme"].as_str().unwrap().to_string()
        })
        .collect()
    };
    assert_eq!(schemes(RELEASE_APK), ["v2"]);
    assert_eq!(schemes(APK), ["v1", "v2", "v3"]);
    let (_, text, _) = run(&["info", BUNDLE]);
    // (Its manifest names the resource alone.)
    assert!(text.contains("version 1.2.3"), "{text}");
    assert!(text.contains("not signed"), "{text}");
    assert!(text.contains("Android App Bundle"), "{text}");
    // A library's manifest is text.
    let library = json("info", &[AAR]);
    let package = &library["files"][0]["package"];
    assert_eq!(package["name"], "org.turbonop.shared");
    assert_eq!(package["minSdk"], "24");
    assert_eq!(package["nativeLibraries"].as_array().unwrap().len(), 3);
    let (_, text, _) = run(&["info", AAR]);
    assert!(!text.contains("not signed"), "{text}");
}

/// Native libraries are what they are for, and open as files do.
#[test]
fn a_package_s_native_libraries() {
    let (ok, out, err) = run(&["size", APK, "-d", "archs", "--csv"]);
    assert!(ok, "{err}");
    for arch in ["arm64,4408,", "arm,3152,", "x64,3808,", "dalvik,"] {
        assert!(out.contains(arch), "{out}");
    }
    let library = format!("{APK}!/lib/x86_64/libsample.so");
    let info = json("info", &[&library]);
    assert_eq!(info["files"][0]["format"], "elf");
    assert_eq!(info["files"][0]["size"], 3808);
    let (ok, out, err) = run(&["size", &library, "-d", "symbols", "--csv", "-n", "0"]);
    assert!(ok && out.contains("sample"), "{out}{err}");
    let nested = format!("{EAR}!/web.war!/WEB-INF/lib/shared.jar");
    let (ok, out, err) = run(&["symbols", &nested]);
    assert!(ok && out.contains("org.turbonop.shared.Shared"), "{err}");
    let (ok, _, err) = run(&["size", &format!("{APK}!/lib/none.so")]);
    assert!(!ok && err.contains("has no file lib/none.so"), "{err}");
    let (ok, out, _) = run(&["diff", APK, RELEASE_APK, "--functions"]);
    assert!(!ok && out.starts_with("Functions: "), "{out}");
}

/// A listing's branches are to its labels, its handlers are blocks, and its
/// lines are the source's.
#[test]
fn a_listing_has_blocks_handlers_and_lines() {
    let name = "dex.sample.Sample.exceptions(java.lang.String)";
    let listing = json("disasm", &["--blocks", DEX, name]);
    assert_eq!(listing["isa"], "dalvik");
    let text = listing.to_string();
    assert!(text.contains("catch java.lang.NumberFormatException: L"));
    assert!(text.contains("dex/sample/Sample.java"), "{text}");
    let (ok, text, _) = run(&["disasm", DEX, name]);
    assert!(ok);
    assert!(text.contains("  001d: if-gt v1, v0, 0021\n"), "{text}");
    let (ok, text, _) = run(&["disasm", CLASS, "fixture.Everything.<init>()"]);
    assert!(ok && text.contains("     0: aload_0\n"), "{text}");
    // (One in a JAR is the same, wherever the JAR has it.)
    let (_, in_jar, _) = run(&["disasm", JAR, "fixture.Everything.<init>()"]);
    assert_eq!(in_jar, text);
}

/// Another compiler's file has the same methods where they do the same,
/// whatever their numbers.
#[test]
fn methods_are_compared_by_what_they_name() {
    let (_, out, _) = run(&["diff", DEX, NEWER_DEX, "--functions"]);
    let first = "Functions: 53 unchanged, 8 changed, 6 renamed, 0 added, 3 removed";
    assert!(out.starts_with(first), "{out}");
    // (Byte by byte, each method's is elsewhere, and numbers others.)
    let (_, out, _) = run(&["diff", DEX, NEWER_DEX, "--only", "functions,data"]);
    assert!(out.contains("differ only where they refer to what moved"));
    assert!(!out.contains("dex.sample.Color.values()"), "{out}");
    assert!(!out.contains("dex.sample.Color.$VALUES"), "{out}");
    let (ok, out, _) = run(&["diff", JAR, JAR, "--functions"]);
    assert!(ok, "{out}");
}

/// A ZIP archive's first bytes read as a COFF object's header of 1,027
/// sections, which a file of 41 KB or more has room for.
#[test]
fn a_large_jar_is_not_a_coff_object() {
    let mut data = std::fs::read(JAR).unwrap();
    // (The end record's last field is its comment's length.)
    let comment = 0x4000_u16;
    let at = data.len() - 2;
    data[at..].copy_from_slice(&comment.to_le_bytes());
    data.resize(data.len() + usize::from(comment), b' ');
    let path = std::env::temp_dir().join(format!("hexc-large-{}.jar", std::process::id()));
    std::fs::write(&path, &data).unwrap();
    let image = path.to_str().unwrap();
    let size = run(&["size", "-d", "compileunits", "--csv", "-n", "0", image]);
    let info = run(&["info", image]);
    std::fs::remove_file(&path).unwrap();
    let (ok, out, err) = size;
    assert!(ok && out.contains("fixture.Everything"), "{out}{err}");
    let in_memory: u64 = out
        .lines()
        .skip(1)
        .map(|l| l.rsplit(',').nth(1).unwrap().parse::<u64>().unwrap())
        .sum();
    assert_eq!(in_memory, data.len() as u64, "{out}");
    assert!(info.0 && !info.1.contains("1,027 sections"), "{}", info.1);
}
