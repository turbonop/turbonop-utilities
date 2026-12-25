//! `hexcavator recommend` on real images and small programs of each case.

use super::*;

/// Recommendations for the test program: dead.obj (compiled without /Gy)
/// keeps 308 bytes nothing reaches; the link already uses /OPT:REF and
/// /OPT:ICF, and the CRT's objects can't be rebuilt.
#[test]
fn recommend() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("recommend")
        .arg(fixture("x64"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines[0], "The link: /OPT:REF on, /OPT:ICF on.", "{text}");
    assert_eq!(
        lines[1], "1 recommendation, saving 308 bytes in all:",
        "{text}"
    );
    assert!(lines[3].ends_with("308  compile dead.obj with /Gy: its functions nothing reaches are kept with the sections they share with ones that are used"), "{text}");
    assert!(lines[4].ends_with("66    dead_entry(int)"), "{text}");
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(fixture("arm64"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["link"]["optRef"], true);
    let recs = v["recommendations"].as_array().unwrap();
    assert_eq!(recs.len(), 1, "{v}");
    assert!(
        recs[0]["advice"]
            .as_str()
            .unwrap()
            .starts_with("compile dead.obj with /Gy")
    );
    assert_eq!(recs[0]["saving"], v["saving"]);
}

/// ELF images get advice in GCC's and Clang's terms, judged from the image
/// (nothing records the link's options): `second.c`'s functions and data
/// nothing reaches were kept, so nothing collected them.
#[test]
fn recommend_without_debug_information() {
    // Nothing to find for it: what the image's structure shows.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("recommend")
        .arg(elf("relr-rela.so"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "No debug information: only what the image's structure and code show (give it with --debug for the rest).",
        "{text}"
    );
    assert_eq!(
        lines[1], "1 recommendation, saving 192 bytes in all:",
        "{text}"
    );
    assert!(lines[3].contains("pack-relative-relocs"), "{text}");
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(elf("relr-rela.so"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["hasDebug"], false);
    assert!(v["judged"].is_null() && v["link"].is_null(), "{v}");
    assert_eq!(v["recommendations"][0]["kind"], "relr", "{v}");
    // Already packed: nothing.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("recommend")
        .arg(elf("relr.so"))
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8(out.stdout)
            .unwrap()
            .contains("No recommendations")
    );
    // Debug information given, but not found: still an error.
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-debug", "no-such-file"])
        .arg(elf("relr-rela.so"))
        .output()
        .unwrap();
    assert!(!out.status.success());
}

#[test]
fn recommend_elf() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("recommend")
        .arg(elf("dwarf5-x86_64-linux-gnu"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines[0],
        "The link's options aren't recorded: as the image shows it, the link didn't collect unreferenced functions (--gc-sections) and didn't fold identical ones (ICF).",
        "{text}"
    );
    assert_eq!(
        lines[1], "1 recommendation, saving 209 bytes in all:",
        "{text}"
    );
    assert!(lines[3].ends_with("209  link with -Wl,--gc-sections (compiling with -ffunction-sections -fdata-sections): functions and data nothing reaches are kept"), "{text}");
    assert!(!text.contains("/OPT") && !text.contains("PDB"), "{text}");
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(elf("dwarf5-x86_64-linux-gnu"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(v["toolchain"], "gnu");
    assert!(v["link"].is_null());
    assert_eq!(v["saving"], 209);
}

/// What a link without recorded options did, judged from what it left
/// (tools/linkopts: one program linked with and without --gc-sections and
/// --icf=all), and the recommendations that follow: none for what it did.
#[test]
fn recommend_judges_the_link() {
    let linkopts = |name: &str| {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../testdata/linkopts")
            .join(name)
    };
    let recommend = |name: &str| -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["recommend", "-json"])
            .arg(linkopts(name))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let kinds = |v: &serde_json::Value| -> Vec<String> {
        let mut k: Vec<String> = v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r["kind"].as_str().unwrap().to_string())
            .collect();
        k.sort();
        k
    };
    // (name, collected, folded, what's recommended)
    let cases: [(&str, bool, bool, &[&str]); 27] = [
        ("funcs-plain", false, false, &["gc", "icf"]),
        ("funcs-gc", true, false, &["icf"]),
        ("funcs-icf", false, true, &["gc"]),
        ("funcs-gc-icf", true, true, &[]),
        // (Nothing unreferenced to collect. Folded across compile units:
        // the DWARF of both at one address; and work<N>, with an LSDA,
        // which lld's ICF never folds.)
        // (work<1> and work<2>, which ICF doesn't fold, differ only in a
        // constant: near-identical.)
        ("eh-icf", false, true, &["near-identical"]),
        // (Without ICF, only plain<N>: work<N> has an LSDA, and use<N>
        // calls different work<N>.)
        ("eh", false, false, &["icf", "near-identical"]),
        // (Only data folded: nothing says the link folded functions,
        // and there are none to fold.)
        ("dup-icf", false, false, &[]),
        // GCC's (non-PIE: its code refers to tables by their absolute
        // addresses), linked by GNU ld (which has no ICF), gold (which
        // points a folded function's DWARF at the kept one's code, keeping
        // its symbol), and mold (which keeps neither of a folded function,
        // as of a collected one: its callers tell them apart).
        ("gnu-bfd-funcs-plain", false, false, &["gc", "icf"]),
        ("gnu-bfd-funcs-gc", true, false, &["icf"]),
        ("gnu-gold-funcs-plain", false, false, &["gc", "icf"]),
        ("gnu-gold-funcs-gc", true, false, &["icf"]),
        ("gnu-gold-funcs-icf", false, true, &["gc"]),
        ("gnu-gold-funcs-gc-icf", true, true, &[]),
        ("gnu-mold-funcs-plain", false, false, &["gc", "icf"]),
        ("gnu-mold-funcs-gc", true, false, &["icf"]),
        ("gnu-mold-funcs-icf", false, true, &["gc"]),
        ("gnu-mold-funcs-gc-icf", true, true, &[]),
        // (GCC's work<1> and work<2> are alike: gold folds them, with
        // their LSDAs; mold doesn't.)
        ("gnu-bfd-eh", false, false, &["icf", "near-identical"]),
        ("gnu-gold-eh", false, false, &["icf", "near-identical"]),
        ("gnu-gold-eh-icf", false, true, &[]),
        ("gnu-mold-eh", false, false, &["icf", "near-identical"]),
        ("gnu-mold-eh-icf", false, true, &["near-identical"]),
        // (Neither gold's nor mold's ICF folds data: the constants stay
        // copied.)
        ("gnu-bfd-dup", false, false, &["duplicates"]),
        ("gnu-gold-dup", false, false, &["duplicates"]),
        ("gnu-gold-dup-icf", false, false, &["duplicates"]),
        ("gnu-mold-dup", false, false, &["duplicates"]),
        ("gnu-mold-dup-icf", false, false, &["duplicates"]),
    ];
    for (name, collected, folded, want) in cases {
        let v = recommend(name);
        assert!(v["link"].is_null(), "{name}");
        assert_eq!(v["judged"]["optRef"], collected, "{name}: {v}");
        assert_eq!(v["judged"]["optIcf"], folded, "{name}: {v}");
        assert_eq!(kinds(&v), want, "{name}: {v}");
    }
    let v = recommend("funcs-plain");
    let icf = &v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "icf")
        .unwrap()["examples"];
    assert_eq!(icf[0]["name"], "add_a(int, int) (3 copies)", "{v}");
    let v = recommend("eh");
    let icf = v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "icf")
        .unwrap();
    assert_eq!(icf["examples"].as_array().unwrap().len(), 1, "{v}");
    assert!(
        icf["examples"][0]["name"]
            .as_str()
            .unwrap()
            .starts_with("plain<"),
        "{v}"
    );
    // Duplicated variables: constants copied from one definition (the
    // header's lut, dup.c's tag, three times each), not variables, nor
    // other.c's tag, alike but defined apart.
    let v = recommend("dup");
    assert_eq!(kinds(&v), ["duplicates"], "{v}");
    let examples: Vec<&str> = v["recommendations"][0]["examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert_eq!(examples, ["lut (3 copies)", "tag (3 copies)"], "{v}");
    // (Compiled without -ffunction-sections, the link's --gc-sections and
    // --icf=all have nothing to drop or fold, and leave no evidence: the
    // advice says to compile so.)
    let v = recommend("funcs-nosections-gc-icf");
    for r in v["recommendations"].as_array().unwrap() {
        assert!(
            r["advice"]
                .as_str()
                .unwrap()
                .contains("compiling with -ffunction-sections"),
            "{v}"
        );
    }
    // Its options recorded (in DW_AT_producer), with -ffunction-sections
    // and -fdata-sections: the advice needn't say to compile so.
    let v = recommend("funcs-rec");
    assert_eq!(kinds(&v), ["gc", "icf"], "{v}");
    let advice: Vec<&str> = v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["advice"].as_str().unwrap())
        .collect();
    assert!(advice.iter().all(|a| !a.contains("compiling with")), "{v}");
    // Recorded (in .GCC.command.line) without them: the link can't be
    // judged, nothing is foldable, and what nothing reaches is kept with
    // funcs.c's sections, its functions' and its data's.
    let v = recommend("funcs-rec-nosections-gc-icf");
    assert!(v["judged"].is_null() && v["hasDebug"] == true, "{v}");
    assert_eq!(kinds(&v), ["data-sections", "function-sections"], "{v}");
    for r in v["recommendations"].as_array().unwrap() {
        let a = r["advice"].as_str().unwrap();
        assert!(
            a.starts_with("compile funcs.c with -f")
                && a.contains("(and link with -Wl,--gc-sections)"),
            "{v}"
        );
    }
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .arg("recommend")
        .arg(linkopts("funcs-rec-nosections-gc-icf"))
        .output()
        .unwrap();
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(
        text.starts_with("The link's options aren't recorded, and its objects were compiled without -ffunction-sections"),
        "{text}"
    );
}

/// What a Mach-O link did, judged from the image (testdata/linkopts's
/// macho-*: ld64.lld's links of one object, and two marked as Apple's
/// ld's), and the advice in Apple's terms.
#[test]
fn recommend_judges_a_macho_link() {
    let run = |args: &[&str], name: &str| {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("recommend")
            .args(args)
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../testdata/linkopts")
                    .join(name),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let recommend =
        |name: &str| -> serde_json::Value { serde_json::from_str(&run(&["-json"], name)).unwrap() };
    let advice = |v: &serde_json::Value, kind: &str| -> Option<String> {
        v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == kind)
            .map(|r| r["advice"].as_str().unwrap().to_string())
    };
    // (name, collected, folded, gc recommended, ICF recommended)
    let cases = [
        ("macho-plain", false, false, true, true),
        // (ld64.lld's ICF keeps the folded functions' symbols, at the
        // kept one's address.)
        ("macho-icf", false, true, true, false),
        // (-dead_strip drops even an executable's exports: their DWARF is
        // in the debug map's object, their symbols aren't in the image.)
        ("macho-dead", true, false, false, true),
        ("macho-dead-icf", true, true, false, false),
        // Apple's ld folds unless given -no_deduplicate, which clang
        // gives it at -O0 and -O1: -O2 recorded, it's taken to have.
        ("macho-ld", false, true, true, false),
        ("macho-ld-O1", false, false, true, true),
    ];
    for (name, collected, folded, gc, icf) in cases {
        let v = recommend(name);
        assert_eq!(v["toolchain"], "apple", "{name}");
        assert_eq!(v["judged"]["optRef"], collected, "{name}: {v}");
        assert_eq!(v["judged"]["optIcf"], folded, "{name}: {v}");
        assert_eq!(advice(&v, "gc").is_some(), gc, "{name}: {v}");
        assert_eq!(advice(&v, "icf").is_some(), icf, "{name}: {v}");
    }
    let v = recommend("macho-plain");
    assert!(
        advice(&v, "gc")
            .unwrap()
            .starts_with("link with -Wl,-dead_strip"),
        "{v}"
    );
    assert!(
        advice(&v, "icf").unwrap().starts_with(
            "link with -Wl,--icf=all (ld64.lld; Apple's ld folds them unless given -no_deduplicate)"
        ),
        "{v}"
    );
    let v = recommend("macho-ld-O1");
    assert!(
        advice(&v, "icf")
            .unwrap()
            .starts_with("link without -no_deduplicate"),
        "{v}"
    );
    let text = run(&[], "macho-ld");
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .starts_with("(Apple's ld linked it:"),
        "{text}"
    );
    assert!(!run(&[], "macho-plain").contains("Apple's ld linked it"));
}

/// What an ELF shared object's exports cost, and what hiding them would
/// save (testdata/linkopts's libexp*.so, without debug information, and
/// exp-main, which imports exp_used).
#[test]
fn recommend_exports() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkopts");
    let recommend = |args: &[&str], name: &str| -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .arg("recommend")
            .arg("-json")
            .args(args)
            .arg(dir.join(name))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let rec = |v: &serde_json::Value, kind: &str| -> Option<serde_json::Value> {
        v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == kind)
            .cloned()
    };
    let names = |r: &serde_json::Value| -> Vec<String> {
        let mut v: Vec<String> = r["examples"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e["name"].as_str().unwrap().to_string())
            .collect();
        v.sort();
        v
    };
    // Template instantiations (Box<T>::get, ::twice), exported, and called
    // through the PLT; and its calls to its own exports.
    let v = recommend(&[], "libexp.so");
    assert_eq!(v["hasDebug"], false);
    assert!(v["importerCount"].is_null());
    let vague = rec(&v, "vague-linkage").unwrap();
    assert!(
        vague["advice"]
            .as_str()
            .unwrap()
            .contains("it exports 8 template instantiations and inline functions"),
        "{v}"
    );
    assert!(
        names(&vague).iter().all(|n| n.starts_with("Box<")),
        "{vague}"
    );
    let calls = rec(&v, "bsymbolic").unwrap();
    assert_eq!(
        names(&calls),
        ["exp_helper(int)", "exp_internal_a(int)", "exp_used(int)"],
        "{calls}"
    );
    // (Without importers, which exports are its API isn't known.)
    assert!(rec(&v, "visibility").is_none(), "{v}");
    // Its importer imports exp_used: the rest of its own exports aren't.
    for importers in [&["-importers", "exp-main"][..], &["-importers", "."]] {
        let args: Vec<String> = importers
            .iter()
            .map(|a| {
                if *a == "-importers" {
                    a.to_string()
                } else {
                    dir.join(a).to_string_lossy().into_owned()
                }
            })
            .collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let v = recommend(&args, "libexp.so");
        // (Of the directory's files, only exp-main loads it.)
        assert_eq!(v["importerCount"], 1, "{v}");
        let hide = rec(&v, "visibility").unwrap();
        assert_eq!(
            names(&hide),
            [
                "exp_helper(int)",
                "exp_internal_a(int)",
                "exp_internal_b(int)",
                "exp_unused(int)"
            ],
            "{hide}"
        );
        assert!(
            hide["advice"]
                .as_str()
                .unwrap()
                .ends_with("4 exported symbols aren't imported by the importer given"),
            "{hide}"
        );
    }
    // An importer that doesn't load it: none of its exports are imported.
    let funcs = dir.join("funcs-plain").to_string_lossy().into_owned();
    let v = recommend(&["-importers", &funcs], "libexp.so");
    assert_eq!(v["importerCount"], 0, "{v}");
    assert!(
        rec(&v, "visibility").unwrap()["advice"]
            .as_str()
            .unwrap()
            .contains("5 exported symbols aren't imported by any importer"),
        "{v}"
    );
    // -Bsymbolic-functions: no calls through the PLT; its template
    // instantiations cost only their entries.
    let v = recommend(&[], "libexp-bsymbolic.so");
    assert!(rec(&v, "bsymbolic").is_none(), "{v}");
    assert!(
        rec(&v, "vague-linkage").unwrap()["saving"].as_u64()
            < rec(&recommend(&[], "libexp.so"), "vague-linkage").unwrap()["saving"].as_u64(),
        "{v}"
    );
    // -fvisibility=hidden: only its API is exported, two of which call
    // each other through the PLT.
    let v = recommend(&[], "libexp-hidden.so");
    assert!(rec(&v, "vague-linkage").is_none(), "{v}");
    assert_eq!(
        names(&rec(&v, "bsymbolic").unwrap()),
        ["exp_helper(int)", "exp_used(int)"],
        "{v}"
    );
}

/// Near-identical functions: templates' instantiations alike but for the
/// sizes of what they work on, or what they call (testdata/linkopts/near:
/// total<T>, apply<F>), and not those that differ (pick<T>).
#[test]
fn recommend_near_identical() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkopts/near"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let near = v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "near-identical")
        .unwrap_or_else(|| panic!("{v}"));
    let examples: Vec<&str> = near["examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["name"].as_str().unwrap())
        .collect();
    assert!(examples.iter().any(|e| e.starts_with("total<>")), "{v}");
    let apply = "apply<> (2 versions; the largest: ";
    assert!(examples.iter().any(|e| e.starts_with(apply)), "{v}");
    assert!(!examples.iter().any(|e| e.starts_with("pick<>")), "{v}");
    // At most all but the largest version of each.
    let saving = near["saving"].as_u64().unwrap();
    let sum: u64 = near["examples"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["size"].as_u64().unwrap())
        .sum();
    assert_eq!(saving, sum, "{v}");
}

/// Inlining weighed: testdata/linkopts/inline's mix, inlined into 12
/// functions, would cost less called (each call estimated by its two
/// parameters); nothing else is worth it.
#[test]
fn recommend_inlining() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/linkopts/inline"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let r = v["recommendations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["kind"] == "inlining")
        .unwrap_or_else(|| panic!("{v}"));
    assert!(
        r["advice"]
            .as_str()
            .unwrap()
            .starts_with("mark a function __attribute__((noinline))"),
        "{r}"
    );
    let e = &r["examples"][0];
    let name = e["name"].as_str().unwrap();
    assert!(name.starts_with("mix (12 copies, "), "{r}");
    // As calls: 12 × (5 + 2 × 5 + 8), and a copy of the largest with a
    // return.
    let inlined: u64 = name
        .trim_start_matches("mix (12 copies, ")
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    let as_calls: u64 = name
        .split("; ")
        .nth(1)
        .unwrap()
        .split(' ')
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert!(as_calls > 12 * 23, "{r}");
    assert_eq!(e["size"].as_u64().unwrap(), inlined - as_calls, "{r}");
    assert_eq!(r["examples"].as_array().unwrap().len(), 1, "{r}");
}

/// What an image's strings recommend: the build's paths (testdata/
/// linkopts/strings: four __FILE__s under /home/user/project, as #line
/// sets them), and string literals with copies (msvc-strs-nogf.exe, /GF-:
/// two, in each of two objects; msvc-strs-gf.exe, /GF: pooled, none), but
/// not named arrays alike (strings' banner_a and banner_b).
#[test]
fn recommend_strings() {
    let recommend = |name: &str| -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["recommend", "-json"])
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../testdata/linkopts")
                    .join(name),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let rec = |v: &serde_json::Value, kind: &str| {
        v["recommendations"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["kind"] == kind)
            .cloned()
    };
    let v = recommend("strings");
    let paths = rec(&v, "build-paths").unwrap_or_else(|| panic!("{v}"));
    assert!(
        paths["advice"]
            .as_str()
            .unwrap()
            .starts_with("compile with -fmacro-prefix-map=/home/user/project=. "),
        "{paths}"
    );
    // ("/home/user/project" less the "." it becomes: 17 bytes a path.)
    assert_eq!(paths["saving"], 4 * 17, "{paths}");
    assert_eq!(paths["examples"][0]["name"], "/home/user/project (4 paths)");
    assert!(rec(&v, "duplicate-strings").is_none(), "{v}");
    let v = recommend("msvc-strs-nogf.exe");
    let dups = rec(&v, "duplicate-strings").unwrap_or_else(|| panic!("{v}"));
    assert!(
        dups["advice"]
            .as_str()
            .unwrap()
            .starts_with("compile with /GF"),
        "{dups}"
    );
    assert_eq!(dups["saving"], 47 + 46, "{dups}");
    assert_eq!(
        dups["examples"][0]["name"],
        "\"the same literal in two objects, pooled or not\" (2 copies)"
    );
    let v = recommend("msvc-strs-gf.exe");
    assert!(rec(&v, "duplicate-strings").is_none(), "{v}");
}

/// What exception handling costs each function, and the cleanups nothing a
/// function calls can throw through (testdata/linkopts/noexc: needless()
/// calls only helper(), which can't throw; needed() calls thrower(),
/// which throws); none in a C++ image built without them (eh's work<N>
/// call what isn't resolved: it may throw).
#[test]
fn recommend_exceptions() {
    let recommend = |name: &str| -> serde_json::Value {
        let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
            .args(["recommend", "-json"])
            .arg(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../testdata/linkopts")
                    .join(name),
            )
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{name}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    };
    let v = recommend("noexc");
    let e = &v["exceptions"];
    let f = |name: &str| {
        e["functions"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == name)
            .cloned()
            .unwrap_or_else(|| panic!("{name}: {e}"))
    };
    // Each with an FDE; the two with cleanups with an LSDA each.
    for name in [
        "needless(int)",
        "needed(int)",
        "thrower(int)",
        "helper(int)",
    ] {
        assert!(f(name)["unwindSize"].as_u64().unwrap() > 0, "{name}: {e}");
    }
    assert!(
        f("needless(int)")["handlerSize"].as_u64().unwrap() > 0,
        "{e}"
    );
    assert_eq!(f("needless(int)")["needless"], true, "{e}");
    assert_eq!(f("needed(int)")["needless"], false, "{e}");
    assert_eq!(f("helper(int)")["handlerSize"], 0, "{e}");
    let total: u64 = e["functions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["handlerSize"].as_u64().unwrap())
        .sum();
    assert_eq!(e["handlerSize"].as_u64().unwrap(), total, "{e}");
    let v = recommend("eh");
    assert!(
        v["exceptions"]["functions"]
            .as_array()
            .unwrap()
            .iter()
            .all(|f| f["needless"] == false),
        "{v}"
    );
}

/// Read-only data defined twice under two names: advice to keep one, with
/// what the linker would do with it (wasm-ld, nothing).
#[test]
fn recommend_identical_data() {
    let out = Command::new(env!("CARGO_BIN_EXE_hexcavator"))
        .args(["recommend", "-json"])
        .arg(testdata("wasm/data.wasm"))
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let list = v["recommendations"].as_array().unwrap();
    let found = list.iter().find(|r| r["kind"] == "identical-data");
    let found = found.unwrap_or_else(|| panic!("{v}"));
    assert_eq!(found["saving"], 64);
    assert_eq!(found["examples"][0]["name"], "twice_a = twice_b");
    assert!(
        found["advice"]
            .as_str()
            .unwrap()
            .contains("wasm-ld folds none"),
        "{found}"
    );
}

/// `hexcavator recommend --json` of a testdata/wasm module.
pub(super) fn recommend_wasm(module: &str, importers: Option<&str>) -> serde_json::Value {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/wasm");
    let mut command = Command::new(env!("CARGO_BIN_EXE_hexcavator"));
    command.args(["recommend", "--json"]).arg(dir.join(module));
    if let Some(importers) = importers {
        command.arg("--importers").arg(dir.join(importers));
    }
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{module}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

/// A WebAssembly module's exports that none of its importers imports
/// (tools/wasm/exports.c), with the functions kept for them alone, and that
/// its host may use them; nothing without importers.
#[test]
fn recommend_wasm_exports() {
    let unused = |v: &serde_json::Value| {
        let all = v["recommendations"].as_array().unwrap();
        all.iter().find(|r| r["kind"] == "visibility").cloned()
    };
    let v = recommend_wasm("exports/library.wasm", None);
    assert!(unused(&v).is_none(), "{v}");
    // (Of the directory's, only the one imports anything.)
    for importers in ["exports/importer.wasm", "exports"] {
        let v = recommend_wasm("exports/library.wasm", Some(importers));
        assert_eq!(v["importerCount"], 1, "{v}");
        let r = unused(&v).unwrap();
        let advice = r["advice"].as_str().unwrap();
        assert!(
            advice.contains("if its host doesn't use it either")
                && advice.ends_with(
                    "2 exports aren't imported by the importer given, and 4 functions are there for them alone"
                ),
            "{advice}"
        );
        assert_eq!(r["exampleCount"], 4, "{r}");
    }
}

/// What exception handling costs a WebAssembly module's functions, in both
/// encodings (tools/wasm/exceptions.cpp; the sizes, by its disassembly).
#[test]
fn recommend_wasm_exceptions() {
    // (`try` with its type, catch_all or `catch` with a padded tag, `end`;
    // `try_table` with its catches, `end`.)
    let legacy = [
        ("caught(int)", 9, 112, false),
        ("guarded(int)", 4, 22, false),
        ("needless(int)", 4, 22, true),
    ];
    let try_table = [
        ("caught(int)", 11, 113, false),
        ("guarded(int)", 6, 25, false),
        ("needless(int)", 6, 25, true),
    ];
    for (module, expected) in [
        ("exceptions/legacy.wasm", legacy),
        ("exceptions/try-table.wasm", try_table),
    ] {
        let v = recommend_wasm(module, None);
        let e = &v["exceptions"];
        let functions = e["functions"].as_array().unwrap();
        // (Not plain, or harmless, which handle nothing.)
        assert_eq!(functions.len(), expected.len(), "{e}");
        for (f, (name, catching, handlers, needless)) in functions.iter().zip(expected) {
            assert_eq!(f["name"], name, "{e}");
            assert_eq!(f["unwindSize"], catching, "{e}");
            assert_eq!(f["handlerSize"], handlers, "{e}");
            assert_eq!(f["needless"], needless, "{e}");
        }
    }
    // A module without any.
    let v = recommend_wasm("sample-dwarf.wasm", None);
    assert!(v["exceptions"].is_null(), "{v}");
}
