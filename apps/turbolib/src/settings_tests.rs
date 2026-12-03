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
        "precomp-min-size=3M",
        "debug-types=Shared",
        "threads=3",
        "DIAGNOSE",
        "stats",
        "extract-whole",
        "report=ODR",
        "Min-Saving=1024",
        "Max-Members=AUTO,min=1m",
        "verify=OFF",
        "strict",
        "Size-Guard=OFF",
        "inject-failure=panic",
        r"Previous=Out\Old.lib",
        "previous-waste=25%",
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
            partial_folds: true,
            moved_names: turbonop_fold::MovedNames::Commons,
            max_commons: None,
            previous: Some(Previous::Path(r"Out\Old.lib".into())),
            previous_waste: 25,
            previous_changes: PREVIOUS_CHANGES,
            refold: false,
            precomp_min_size: 3 << 20,
            max_members: Some(turbonop_fold::coff::rewrite::budget::MaxMembers::Auto(
                turbonop_fold::coff::rewrite::budget::Auto {
                    min_bytes: 1 << 20,
                    cap_percent: Some(50),
                },
            )),
            verify: Verify::Off,
            strict: true,
            size_guard: Some(false),
            inject: Some(Inject::Panic),
            pch: Vec::new(),
            sections: Vec::new(),
            named_fold: true,
            named_precomp: true,
            named_max_members: true,
        }
    );
    s.apply("verify").unwrap();
    assert_eq!(s.verify, Verify::Full);
    assert_eq!(Settings::default().verify, Verify::Full);
}

/// `max-members`: `auto` with its two knobs, or `none` (the default);
/// anything else is refused. The last one given wins, the command line's
/// over `TURBOLIB_OPTIONS`'s.
#[test]
fn max_members() {
    use turbonop_fold::coff::rewrite::budget::{Auto, MaxMembers};
    let get = |o: &str| {
        let mut s = Settings::default();
        s.apply(o).map(|()| s.max_members)
    };
    let auto = |min_bytes, cap_percent| {
        Ok(Some(MaxMembers::Auto(Auto {
            min_bytes,
            cap_percent,
        })))
    };
    assert_eq!(Settings::default().max_members, None);
    assert_eq!(
        Auto::DEFAULT,
        Auto {
            min_bytes: 256 * 1024,
            cap_percent: Some(50),
        }
    );
    assert_eq!(get("max-members=auto"), auto(256 * 1024, Some(50)));
    assert_eq!(get("MAX-MEMBERS=Auto"), auto(256 * 1024, Some(50)));
    assert_eq!(get("max-members=auto,min=64k"), auto(64 * 1024, Some(50)));
    assert_eq!(
        get("max-members=auto,cap=100%"),
        auto(256 * 1024, Some(100))
    );
    assert_eq!(get("max-members=auto,min=1m,cap=none"), auto(1 << 20, None));
    assert_eq!(
        get("max-members=auto,cap=25%,min=4096"),
        auto(4096, Some(25))
    );
    assert_eq!(get("max-members=auto,min=0,cap=0%"), auto(0, Some(0)));
    assert_eq!(get("max-members=none"), Ok(None));
    for bad in [
        "max-members",
        "max-members=",
        "max-members=200",
        "max-members=25%",
        "max-members=auto,",
        "max-members=auto,min=",
        "max-members=auto,min=x",
        "max-members=auto,cap=5",
        "max-members=auto,rel=1%",
        "max-members=auto,knee",
        "max-members=autox",
    ] {
        assert!(get(bad).is_err(), "{bad}");
    }
    let mut s = Settings::default();
    s.apply_env("--max-members=auto,min=1m --max-members=auto,cap=none")
        .unwrap();
    assert_eq!(
        s.max_members,
        Some(MaxMembers::Auto(Auto {
            min_bytes: 256 * 1024,
            cap_percent: None,
        }))
    );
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

/// `compact` implies `max-members=auto` ([`COMPACT_MAX_MEMBERS`]) for COFF,
/// where no `max-members` is named: a named one wins, `none` included,
/// wherever each is given.
#[test]
fn a_named_member_budget_wins_over_compact() {
    use turbonop_fold::coff::rewrite::budget::{Auto, MaxMembers};
    let c = Format::Coff;
    assert_eq!(COMPACT_MAX_MEMBERS, Some(MaxMembers::Auto(Auto::DEFAULT)));
    assert_eq!(read("", &["compact"], c).max_members, COMPACT_MAX_MEMBERS);
    for format in [Format::Elf, Format::MachO] {
        assert_eq!(read("", &["compact"], format).max_members, None);
    }
    let named = Some(MaxMembers::Auto(Auto {
        min_bytes: 64 * 1024,
        cap_percent: Some(50),
    }));
    for (env, line) in [
        ("", &["compact", "max-members=auto,min=64k"][..]),
        ("", &["max-members=auto,min=64k", "compact"]),
        ("--max-members=auto,min=64k", &["compact"]),
        ("--compact", &["max-members=auto,min=64k"]),
    ] {
        assert_eq!(read(env, line, c).max_members, named, "{env:?} {line:?}");
    }
    for (env, line) in [
        ("", &["max-members=none", "compact"][..]),
        ("--compact", &["max-members=none"]),
    ] {
        assert_eq!(read(env, line, c).max_members, None, "{env:?} {line:?}");
    }
    // Folding nothing, compact implies no budget either.
    assert_eq!(read("", &["compact", "fold=none"], c).max_members, None);
}

/// `pch=<path>`: the path as given (its case, colons, commas, `=`, and
/// spaces), each time given, from the command line and
/// `TURBOLIB_OPTIONS` (whose words may be quoted); alone it turns nothing
/// on.
#[test]
fn pch_paths_as_given() {
    let mut s = Settings::default();
    s.apply(r"pch=C:\Some Dir\A,b=c.lib").unwrap();
    s.apply(r#"PCH="C:\q d\x.obj""#).unwrap();
    s.apply_env(r#"--pch="C:\My PCHs\p.lib" --pch=rel/x.lib --stats "--pch=D:\a b\c.obj""#)
        .unwrap();
    s.apply(r"pch=C:\Some Dir\A,b=c.lib").unwrap();
    assert_eq!(
        s.pch,
        [
            r"C:\Some Dir\A,b=c.lib",
            r"C:\q d\x.obj",
            r"C:\My PCHs\p.lib",
            "rel/x.lib",
            r"D:\a b\c.obj",
            r"C:\Some Dir\A,b=c.lib",
        ]
    );
    assert!(s.stats);
    for bad in ["pch", "pch=", r#"pch="""#] {
        assert!(Settings::default().apply(bad).is_err(), "{bad}");
    }
    assert!(Settings::default().apply_env(r#"--pch="C:\x"#).is_err());
    let mut t = Settings::default();
    t.apply("pch=x.lib").unwrap();
    t.finish(Format::Coff).unwrap();
    assert_eq!((t.fold, t.precomp), (Fold::None, Precomp::None));
}

/// `sections`: patterns keep their case (section names are
/// case-sensitive), the name and the kinds don't; each adds to the list,
/// from `TURBOLIB_OPTIONS` and the command line alike; `none` empties it.
#[test]
fn sections_keep_their_case_and_add_up() {
    use turbonop_fold::SectionKind;
    let mut s = Settings::default();
    assert!(s.sections.is_empty() && s.sections().is_empty());
    s.apply_env("--sections=.myinit$*:Initializers --Sections=.MyData:data")
        .unwrap();
    s.apply("SECTIONS=.big_custom_section_name:DATA,.x$a:initializers")
        .unwrap();
    let shown: Vec<String> = s.sections.iter().map(ToString::to_string).collect();
    assert_eq!(
        shown,
        [
            ".myinit$*:initializers",
            ".MyData:data",
            ".big_custom_section_name:data",
            ".x$a:initializers",
        ]
    );
    let d = s.sections();
    assert_eq!(d.kind(b".myinit$m"), Some(SectionKind::Initializers));
    assert_eq!(d.kind(b".MyData"), Some(SectionKind::Data));
    assert_eq!(d.kind(b".mydata"), None);
    // The kind alone doesn't turn folding on, and isn't compact's.
    s.finish(Format::Coff).unwrap();
    assert_eq!(s.fold, Fold::None);
    s.apply("sections=none").unwrap();
    assert!(s.sections.is_empty());
    for bad in [
        "sections",
        "sections=",
        "sections=.x",
        "sections=.x:code",
        "sections=*:data",
        "sections=.a*b:data",
    ] {
        let e = Settings::default().apply(bad).unwrap_err();
        assert!(e.starts_with(bad), "{bad}: {e}");
    }
    // `compact` leaves them as they are.
    let mut c = Settings::default();
    c.apply("compact").unwrap();
    c.apply("sections=.s:data").unwrap();
    c.finish(Format::Coff).unwrap();
    assert_eq!(c.fold, Fold::Identical);
    assert_eq!(c.sections.len(), 1);
}

/// `previous=<path>` keeps the path as given; `previous` alone is the
/// output's own path; `previous-waste` is a percentage, with or without
/// `%`, at most 100.
#[test]
fn previous_and_its_waste_limit() {
    let mut s = Settings::default();
    assert_eq!((&s.previous, s.previous_waste), (&None, PREVIOUS_WASTE));
    s.apply(r#"previous="C:\My Libs\a.lib""#).unwrap();
    assert_eq!(s.previous, Some(Previous::Path(r"C:\My Libs\a.lib".into())));
    s.apply("PREVIOUS").unwrap();
    assert_eq!(s.previous, Some(Previous::Output));
    for (v, want) in [("0", 0), ("100", 100), ("7%", 7)] {
        s.apply(&format!("previous-waste={v}")).unwrap();
        assert_eq!(s.previous_waste, want);
    }
    for bad in [
        "previous=",
        "previous-waste=101",
        "previous-waste=-1",
        "previous-waste=x",
        "previous-waste",
    ] {
        assert!(s.apply(bad).is_err(), "{bad}");
    }
}

/// Moved names are commons unless `moved-names` says otherwise (`aliases`
/// opts out), with `compact` or without.
#[test]
fn moved_names_are_commons_unless_named() {
    for options in [&[][..], &["compact"][..], &["fold=identical"][..]] {
        let s = read("", options, Format::Coff);
        assert_eq!(
            s.moved_names,
            turbonop_fold::MovedNames::Commons,
            "{options:?}"
        );
    }
    for options in [
        &["compact", "moved-names=aliases"][..],
        &["moved-names=aliases", "compact"][..],
    ] {
        let s = read("", options, Format::Coff);
        assert_eq!(
            s.moved_names,
            turbonop_fold::MovedNames::Aliases,
            "{options:?}"
        );
    }
    let s = read("--moved-names=copies", &["compact"], Format::Coff);
    assert_eq!(s.moved_names, turbonop_fold::MovedNames::Copies);
}

/// `previous` never folds afresh for waste or for the members changed
/// unless asked (a fresh fold costs every program a full link).
#[test]
fn previous_defaults() {
    let s = Settings::default();
    assert_eq!(
        (s.previous_waste, s.previous_changes, s.refold),
        (100, 100, false)
    );
    let mut s = Settings::default();
    s.apply("Refold").unwrap();
    assert!(s.refold);
    assert!(s.apply("refold=yes").is_err());
}
