use super::*;

/// Objects' names, as a PDB, a library's member, a symbol table, and debug
/// information give them.
#[test]
fn units() {
    let u = unit(r"C:\out\shop.core-4577d92718737b2b.core.32d34355a42fe4fc-cgu.0.rcgu.o.rcgu.o");
    let u = u.unwrap();
    assert_eq!((u.prefix, u.name), ("shop.core-4577d92718737b2b", "core"));
    assert_eq!((u.id, u.number), (0x32d3_4355_a42f_e4fc, 0));
    let u = unit("/x/libsemver-53cc.rlib(semver-53cc.semver.d8e88031eb797ede-cgu.12.rcgu.o)");
    assert_eq!(u.map(|u| (u.name, u.number)), Some(("semver", 12)));
    let u = unit("src/main.rs/@/shop.24a73cb6fd60dacb-cgu.1").unwrap();
    assert_eq!((u.prefix, u.name, u.number), ("", "shop", 1));
    for not in [
        "",
        "main.o",
        "-cgu.0",
        ".-cgu.0",
        "a.xyz-cgu.0",
        "a.1-cgu.",
        ")",
    ] {
        assert_eq!(unit(not), None, "{not}");
    }
    assert_eq!(
        incremental_unit(r"C:\out\shop.eigni9qic5b73yfr5l708hdtm.0luj5de.rcgu.o"),
        Some("shop")
    );
    assert_eq!(incremental_unit("0706ly4ydjkv7cjp8qbk9wre1"), Some(""));
    assert_eq!(incremental_unit("crtbegin.c"), None);
}

#[test]
fn link_time_optimization_by_objects() {
    use LinkTimeOptimization::{Fat, None as Apart, NotFat, Thin};
    let own = "shop.shop.d3c9621ec74b94-cgu.0.rcgu.o";
    let std = "std-389636fd4dca543a.std.7ac5527a03ca1e7b-cgu.0.rcgu.o";
    let thin = "shop.std-389636fd4dca543a.std.7ac5527a03ca1e7b-cgu.0.rcgu.o.rcgu.o";
    let builtins = "compiler_builtins.d43c706ce398eb31-cgu.106";
    let table = "std.43efb4cf1812915-cgu.0";
    for (objects, library, expected) in [
        (&[own, std][..], true, Some(Apart)),
        (&[own, thin], true, Some(Thin)),
        (&["shop.24a73cb6fd60dacb-cgu.0", table], true, Some(NotFat)),
        (&["shop.24a73cb6fd60dacb-cgu.0", builtins], true, Some(Fat)),
        // (Nothing of the library's own there: it may have used none.)
        (&[own], false, None),
        (&[own, "semver.d8e88031eb797ede-cgu.0"], true, None),
        (&[], true, None),
    ] {
        assert_eq!(
            link_time_optimization(objects, library),
            expected,
            "{objects:?}"
        );
    }
}

#[test]
fn opt_level_by_command_line() {
    let natvis = r"/NATVIS:C:\toolchains\stable\lib\rustlib\etc\libstd.natvis";
    let of = |options: &str| opt_level(&format!("/NOLOGO {options} /DEBUG {natvis}"));
    assert_eq!(of("/OPT:REF,ICF"), Some(OptLevel::Optimized));
    assert_eq!(of("/OPT:REF,NOICF"), Some(OptLevel::Zero));
    assert_eq!(of("/OPT:REF"), None);
    // (Not rustc's.)
    assert_eq!(opt_level("/OPT:REF,ICF"), None);
}

#[test]
fn overflow_reports() {
    let of = |n: &str| reports_overflow(&format!("core::panicking::panic_const::panic_const_{n}"));
    assert!(of("add_overflow") && of("shl_overflow()"));
    // (Checked for always.)
    assert!(!of("div_overflow") && !of("rem_by_zero"));
    assert!(!reports_overflow("shop::panic_const_add_overflow"));
}

fn advice(kind: &'static str, advice: &str) -> Recommendation {
    Recommendation {
        kind,
        advice: advice.into(),
        saving: 100,
        examples: vec![("a (2 copies)".into(), 100)],
    }
}

/// No option of a C++ compiler's, or of a linker's but through rustc.
#[test]
fn in_rusts_terms() {
    let zero = Settings {
        opt_level: Some(OptLevel::Zero),
        ..Settings::default()
    };
    let one = |s: &Settings, t, kind, text: &str| {
        let r = s.in_rusts_terms(vec![advice(kind, text)], t);
        r.first().map(|r| r.advice.clone())
    };
    let text = one(
        &zero,
        Toolchain::Msvc,
        "icf",
        "link with /OPT:ICF: 2 groups",
    );
    let text = text.unwrap();
    assert!(
        text.starts_with("build with opt-level = 1 or more") && text.ends_with(": 2 groups"),
        "{text}"
    );
    let relr = "link with -z pack-relative-relocs (lld): its 8 relative relocations";
    assert_eq!(
        one(&zero, Toolchain::Gnu, "relr", relr).as_deref(),
        Some(
            "build with -C link-arg=-Wl,-z,pack-relative-relocs (lld): its 8 relative relocations"
        )
    );
    let main = "compile main.o with /Gy (and link with /OPT:REF): its functions";
    assert_eq!(
        one(&zero, Toolchain::Msvc, "function-sections", main).as_deref(),
        Some(
            "compile main.o with /Gy (from a build script: cc::Build::flag, or CFLAGS): its functions"
        )
    );
    let of_rust = "compile shop.1a2b-cgu.0 with -ffunction-sections: its functions";
    assert_eq!(
        one(&zero, Toolchain::Gnu, "function-sections", of_rust).as_deref(),
        Some("build without -Z function-sections=no: its functions")
    );
    let copies = "build with LTO (Cargo: lto = true in the profile): 2 string literals";
    assert_eq!(
        one(&zero, Toolchain::Gnu, "duplicate-strings", copies).as_deref(),
        Some(copies)
    );
    let fat = Settings {
        lto: Some(LinkTimeOptimization::Fat),
        ..Settings::default()
    };
    assert_eq!(one(&fat, Toolchain::Gnu, "duplicate-strings", copies), None);
    // (Advice of a form not expected is kept as it is.)
    for odd in ["", "compile", ": "] {
        assert!(one(&zero, Toolchain::Gnu, "function-sections", odd).is_some());
    }
}

#[test]
fn what_is_not_shown_is_said() {
    let none = Settings::default();
    assert!(none.shown().is_empty());
    assert_eq!(none.unsaid().len(), 6);
    let some = Settings {
        panic: Some(Panic::Abort),
        codegen_units: vec![("semver 1.0.27".into(), 2)],
        ..Settings::default()
    };
    assert_eq!(some.unsaid(), ["opt-level", "debug", "strip", "lto"]);
    let shown = some.shown();
    assert_eq!(shown[0].value, "\"abort\"");
    assert_eq!(
        shown[1].evidence,
        "1 crate compiled in several units, at least: semver 1.0.27 in 2"
    );
    // (Of many, a line's worth.)
    let many = Settings {
        codegen_units: (0..60).map(|n| (format!("c{n}"), 16)).collect(),
        ..Settings::default()
    };
    let evidence = &many.shown()[0].evidence;
    assert!(evidence.starts_with("60 crates compiled in several units, at least: c0 in 16, "));
    assert!(evidence.ends_with(", c7 in 16, and 52 more"), "{evidence}");
}
