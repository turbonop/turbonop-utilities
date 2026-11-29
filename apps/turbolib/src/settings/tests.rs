use super::*;

#[test]
fn options_in_any_case() {
    let mut s = Settings::default();
    for o in [
        "FOLD=Select-Any",
        "pick=largest",
        "pull=relaxed",
        "locals=merge",
        "precomp=clustered=8",
        "debug-types=Shared",
        "threads=3",
        "DIAGNOSE",
        "stats",
        "extract-whole",
        "report=ODR",
        "Min-Saving=1024",
        "Max-Members=25%:16",
        "verify=OFF",
        "strict",
        "Size-Guard=OFF",
        "inject-failure=panic",
    ] {
        s.apply(o).unwrap();
    }
    assert_eq!(
        s,
        Settings {
            compact: false,
            fold: Fold::SelectAny,
            pick: Pick::Largest,
            pull: Pull::Relaxed,
            locals: Locals::Merge,
            precomp: Precomp::Clustered(Some(8)),
            debug_types: DebugTypes::Shared,
            threads: Some(3),
            diagnose: true,
            stats: true,
            extract_whole: true,
            report_odr: true,
            min_saving: 1024,
            max_members: Some(turbonop_fold::rewrite::budget::MaxMembers::Percent {
                percent: 25,
                floor: 16,
                cap: None,
            }),
            verify: Verify::Off,
            strict: true,
            size_guard: Some(false),
            inject: Some(Inject::Panic),
            named_fold: true,
            named_precomp: true,
            named_max_members: true,
        }
    );
    s.apply("verify").unwrap();
    assert_eq!(s.verify, Verify::Full);
    assert_eq!(Settings::default().verify, Verify::Full);
}

/// `max-members`: a count, a percentage of the library's members, or
/// `none` (the default); anything else is refused.
#[test]
fn max_members() {
    use turbonop_fold::rewrite::budget::MaxMembers;
    let pct = |percent, floor, cap| MaxMembers::Percent {
        percent,
        floor,
        cap,
    };
    assert_eq!(Settings::default().max_members, None);
    let mut s = Settings::default();
    for (o, want) in [
        ("max-members=200", Some(MaxMembers::Count(200))),
        ("max-members=0", Some(MaxMembers::Count(0))),
        ("MAX-MEMBERS=50%", Some(pct(50, 0, None))),
        ("max-members=50%:16", Some(pct(50, 16, None))),
        ("max-members=5%:4:200", Some(pct(5, 4, Some(200)))),
        ("max-members=0%", Some(pct(0, 0, None))),
        ("max-members=None", None),
    ] {
        s.apply(o).unwrap();
        assert_eq!(s.max_members, want, "{o}");
    }
    for o in [
        "max-members",
        "max-members=",
        "max-members=x",
        "max-members=-1",
        "max-members=%",
        "max-members=20:5",
        "max-members=5%:x",
        "max-members=5%:1:2:3",
        "max-members=5%::3",
    ] {
        assert!(s.apply(o).is_err(), "{o}");
    }
    s.apply_env("--max-members=10% --max-members=7").unwrap();
    assert_eq!(s.max_members, Some(MaxMembers::Count(7)));
}

/// `verify`'s spellings: the full check by default and under every name it
/// had (`verify`, `verify=on`) or has (`verify=full`); `links` the lighter
/// check; `off` none. The last one given wins, the command line's over
/// `TURBOLIB_OPTIONS`'s.
#[test]
fn verify_modes() {
    for (o, want) in [
        ("verify", Verify::Full),
        ("verify=on", Verify::Full),
        ("VERIFY=ON", Verify::Full),
        ("verify=full", Verify::Full),
        ("verify=Full", Verify::Full),
        ("verify=links", Verify::Links),
        ("Verify=LINKS", Verify::Links),
        ("verify=off", Verify::Off),
    ] {
        for start in [Verify::Off, Verify::Full, Verify::Links] {
            let mut s = Settings {
                verify: start,
                ..Settings::default()
            };
            s.apply(o).unwrap();
            assert_eq!(s.verify, want, "{o} after {start:?}");
        }
    }
    let mut s = Settings::default();
    s.apply_env("--verify=links").unwrap();
    assert_eq!(s.verify, Verify::Links);
    s.apply_env("--verify=off --verify=full").unwrap();
    assert_eq!(s.verify, Verify::Full);
    s.apply_env("--verify=links").unwrap();
    s.apply("verify=on").unwrap();
    assert_eq!(s.verify, Verify::Full);
    for bad in [
        "verify=link",
        "verify=names",
        "verify=deep",
        "verify=links=1",
        "verify=",
    ] {
        assert!(Settings::default().apply(bad).is_err(), "{bad}");
    }
}

#[test]
fn bad_options() {
    let mut s = Settings::default();
    for o in [
        "fold",
        "fold=some",
        "threads=0",
        "j=x",
        "precomp=clustered=0",
        "debug-types",
        "debug-types=declarations",
        "stats=yes",
        "report",
        "report=everything",
        "verify=maybe",
        "strict=yes",
        "inject-failure",
        "inject-failure=disk",
        "compact=on",
        "compact=yes",
        "nope",
    ] {
        assert!(s.apply(o).is_err(), "{o}");
    }
}

#[test]
fn environment() {
    let mut s = Settings::default();
    s.apply_env("--stats -j 4 --fold=none").unwrap();
    assert!(s.stats);
    assert_eq!(s.threads, Some(4));
    s.apply_env("-j2").unwrap();
    assert_eq!(s.threads, Some(2));
    assert!(s.apply_env("stats").is_err());
    assert!(s.apply_env("-j").is_err());
}

#[test]
fn what_is_written_so_far() {
    let s = Settings::default();
    assert_eq!(s.fold, Fold::None);
    assert!(s.clone().finish(Format::Coff).is_ok());
    let mut s = Settings::default();
    s.apply("fold=identical").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    s.apply("fold=select-any").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    let mut s = Settings::default();
    s.apply("locals=copy").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    s.apply("locals=merge").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    // Shared types: one precompiled-types member, or clusters; none is
    // still the default.
    let mut s = Settings::default();
    assert_eq!(s.precomp, Precomp::None);
    s.apply("precomp=library").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    s.apply("precomp=clustered=4").unwrap();
    assert!(s.clone().finish(Format::Coff).is_ok());
    assert_eq!(s.precomp, Precomp::Clustered(Some(4)));
    s.apply("precomp=clustered").unwrap();
    assert_eq!(s.precomp, Precomp::Clustered(None));
}

/// `size-guard`: on by default for COFF and ELF, off for Mach-O (for now);
/// `on` and `off` as asked for every format; anything else refused.
#[test]
fn size_guard_by_format() {
    let all = [Format::Coff, Format::Elf, Format::MachO];
    let d = Settings::default();
    assert_eq!(all.map(|f| d.size_guard(f)), [true, true, MACHO_SIZE_GUARD]);
    for (o, want) in [("size-guard=on", true), ("size-guard=off", false)] {
        let mut s = Settings::default();
        s.apply(o).unwrap();
        assert_eq!(all.map(|f| s.size_guard(f)), [want; 3]);
        let mut e = Settings::default();
        e.apply_env(&format!("--{o}")).unwrap();
        assert_eq!(e, s);
    }
    for bad in ["size-guard", "size-guard=yes"] {
        assert!(Settings::default().apply(bad).is_err(), "{bad}");
    }
}

/// The settings after `TURBOLIB_OPTIONS` (`env`) and then the command
/// line's options, as each personality reads them, for `format`.
fn read(env: &str, line: &[&str], format: Format) -> Settings {
    let mut s = Settings::default();
    s.apply_env(env).unwrap();
    for o in line {
        s.apply(o).unwrap();
    }
    s.finish(format).unwrap();
    s
}

/// The defaults are the tool turbolib replaces: nothing folds, no types
/// are shared, and nothing else that changes bytes applies, in every
/// format, until an option asks.
#[test]
fn the_defaults_change_nothing() {
    for format in [Format::Coff, Format::Elf, Format::MachO] {
        let s = read("", &[], format);
        assert_eq!(s.fold, Fold::None, "{format:?}");
        assert_eq!(s.precomp, Precomp::None, "{format:?}");
        assert!(!s.compact);
        assert_eq!(s.locals, Locals::Keep);
        assert_eq!(s.pull, Pull::Preserve);
        assert!(!s.report_odr && !s.extract_whole && !s.strict);
        assert_eq!(s.inject, None);
        assert_eq!(s, Settings::default());
    }
}

/// `compact`, per format: COFF folds identical copies and shares types;
/// ELF and Mach-O fold identical copies (no `precomp`: CodeView's), with
/// the size guard on (Mach-O's default is off). Everything else is the
/// safe default.
#[test]
fn compact_per_format() {
    assert_eq!(
        Settings::compact_for(Format::Coff),
        Compact {
            fold: Fold::Identical,
            precomp: Precomp::Library,
            size_guard: true,
            max_members: COMPACT_MAX_MEMBERS,
        }
    );
    let unix = Compact {
        fold: Fold::Identical,
        precomp: Precomp::None,
        size_guard: true,
        max_members: None,
    };
    assert_eq!(Settings::compact_for(Format::Elf), unix);
    // (The `ar` and `libtool` personalities finish as ELF: the same.)
    assert_eq!(Settings::compact_for(Format::MachO), unix);
    for format in [Format::Coff, Format::Elf, Format::MachO] {
        let s = read("", &["compact"], format);
        let c = Settings::compact_for(format);
        assert_eq!((s.fold, s.precomp), (c.fold, c.precomp), "{format:?}");
        assert!(s.size_guard(format), "{format:?}");
        assert_eq!(s.pull, Pull::Preserve);
        assert_eq!(s.locals, Locals::Keep);
        assert_eq!(s.pick, Pick::First);
        assert_eq!(s.debug_types, DebugTypes::Complete);
        assert_eq!(s.min_saving, 4096);
        assert_eq!(s.max_members, c.max_members, "{format:?}");
        assert_eq!(s.verify, Verify::Full);
        assert!(!s.strict && !s.report_odr && !s.extract_whole);
        // In any case, and from the environment the same.
        assert_eq!(read("", &["COMPACT"], format), s);
        assert_eq!(read("--compact", &[], format), s);
        assert_eq!(read("--Compact", &["compact"], format), s);
    }
}

/// A named option wins over what `compact` implies, before or after it,
/// in `TURBOLIB_OPTIONS` or on the command line.
#[test]
fn named_options_win_over_compact() {
    let c = Format::Coff;
    let orders: [(&str, &[&str]); 4] = [
        ("", &["compact", "precomp=none"]),
        ("", &["precomp=none", "compact"]),
        ("--precomp=none", &["compact"]),
        ("--compact", &["precomp=none"]),
    ];
    for (env, line) in orders {
        let s = read(env, line, c);
        assert_eq!(
            (s.fold, s.precomp),
            (Fold::Identical, Precomp::None),
            "{env:?} {line:?}"
        );
    }
    // `compact fold=none`: off, wherever each is.
    let orders: [(&str, &[&str]); 4] = [
        ("", &["compact", "fold=none"]),
        ("", &["fold=none", "compact"]),
        ("--fold=none", &["compact"]),
        ("--compact", &["FOLD=None"]),
    ];
    for (env, line) in orders {
        let s = read(env, line, c);
        assert_eq!((s.fold, s.precomp), (Fold::None, Precomp::None), "{line:?}");
        // The size guard is as without options too (it applies only to
        // folding).
        assert_eq!(s.size_guard, None);
        for format in [Format::Elf, Format::MachO] {
            assert_eq!(read(env, line, format).fold, Fold::None);
        }
    }
    // ... but a named `precomp` still applies: shared types alone.
    let s = read("", &["compact", "fold=none", "precomp=library"], c);
    assert_eq!((s.fold, s.precomp), (Fold::None, Precomp::Library));
    // Other values, and other options, kept as named.
    let s = read("--compact --precomp=clustered=4", &["fold=select-any"], c);
    assert_eq!(
        (s.fold, s.precomp),
        (Fold::SelectAny, Precomp::Clustered(Some(4)))
    );
    let s = read(
        "",
        &["compact", "size-guard=off", "verify=links"],
        Format::MachO,
    );
    assert!(!s.size_guard(Format::MachO));
    assert_eq!(s.verify, Verify::Links);
    assert_eq!(s.fold, Fold::Identical);
    let s = read("--size-guard=off", &["compact"], Format::MachO);
    assert!(!s.size_guard(Format::MachO));
    // Among named options the command line's still win.
    let s = read("--compact --precomp=none", &["precomp=library"], c);
    assert_eq!(s.precomp, Precomp::Library);
    let s = read("--compact --fold=none", &["fold=identical"], c);
    assert_eq!((s.fold, s.precomp), (Fold::Identical, Precomp::Library));
}

/// `compact`'s member budget ([`COMPACT_MAX_MEMBERS`], none for now) is
/// what no `max-members` names: a named one wins, `none` included,
/// wherever each is given.
#[test]
fn a_named_member_budget_wins_over_compact() {
    use turbonop_fold::rewrite::budget::MaxMembers;
    let c = Format::Coff;
    assert_eq!(read("", &["compact"], c).max_members, COMPACT_MAX_MEMBERS);
    let pct = Some(MaxMembers::Percent {
        percent: 50,
        floor: 0,
        cap: None,
    });
    for (env, line) in [
        ("", &["compact", "max-members=50%"][..]),
        ("", &["max-members=50%", "compact"]),
        ("--max-members=50%", &["compact"]),
        ("--compact", &["max-members=50%"]),
    ] {
        assert_eq!(read(env, line, c).max_members, pct, "{env:?} {line:?}");
    }
    let mut s = Settings::default();
    s.apply("max-members=none").unwrap();
    s.apply("compact").unwrap();
    s.finish(c).unwrap();
    assert_eq!(s.max_members, None);
    assert!(s.named_max_members);
    // Folding nothing, compact implies no budget either.
    assert_eq!(read("", &["compact", "fold=none"], c).max_members, None);
}

/// `max-members=auto` and its rule's words.
#[test]
fn max_members_auto() {
    use turbonop_fold::rewrite::budget::{Auto, MaxMembers};
    let get = |o: &str| {
        let mut s = Settings::default();
        s.apply(o).map(|()| s.max_members)
    };
    assert_eq!(
        get("max-members=auto"),
        Ok(Some(MaxMembers::Auto(Auto::DEFAULT)))
    );
    assert_eq!(
        get("MAX-MEMBERS=Auto"),
        Ok(Some(MaxMembers::Auto(Auto::DEFAULT)))
    );
    assert_eq!(
        get("max-members=auto,min=16k,rel=0.25%,cap=none,knee"),
        Ok(Some(MaxMembers::Auto(Auto {
            min_bytes: 16 * 1024,
            basis_points: 25,
            knee: true,
            cap_percent: None,
        })))
    );
    assert_eq!(
        get("max-members=auto,min=1m,rel=1%,cap=200%"),
        Ok(Some(MaxMembers::Auto(Auto {
            min_bytes: 1 << 20,
            basis_points: 100,
            knee: false,
            cap_percent: Some(200),
        })))
    );
    assert_eq!(
        get("max-members=auto,rel=.5%,min=0"),
        Ok(Some(MaxMembers::Auto(Auto {
            min_bytes: 0,
            basis_points: 50,
            ..Auto::DEFAULT
        })))
    );
    for bad in [
        "max-members=auto,",
        "max-members=auto,min=",
        "max-members=auto,rel=1",
        "max-members=auto,rel=0.125%",
        "max-members=auto,cap=5",
        "max-members=auto,foo",
        "max-members=autox",
    ] {
        assert!(get(bad).is_err(), "{bad}");
    }
}
