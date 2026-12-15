use super::*;
use crate::args::Arg;
use crate::args::split_words;
use crate::diagnostic::{Code, Diagnostic};

fn config(line: &str) -> (Config, Vec<OptionProblem>) {
    let args: Vec<Arg> = split_words(line).iter().map(|w| Arg::parse(w)).collect();
    let mut d = Vec::new();
    let c = parse(&args, &mut d);
    (c, d)
}

fn clean(line: &str) -> Config {
    let (c, d) = config(line);
    assert!(d.is_empty(), "{line}: {d:?}");
    c
}

/// Whether `problems` is one, of number `code`.
fn says(problems: &[OptionProblem], code: Code) -> bool {
    matches!(problems, [OptionProblem::Said(d)] if d.code == Some(code))
}

#[test]
fn numbers_read_as_strtoul_does() {
    assert_eq!(parse_number("4096"), Some(4096));
    assert_eq!(parse_number("0x1000"), Some(4096));
    assert_eq!(parse_number("0X10"), Some(16));
    assert_eq!(parse_number("010"), Some(8));
    assert_eq!(parse_number("0"), Some(0));
    assert_eq!(parse_number("09"), None);
    assert_eq!(parse_number("x"), None);
}

#[test]
fn defaults() {
    let c = clean("a.obj");
    assert_eq!(c.inputs, ["a.obj"]);
    assert!(c.dynamic_base() && c.nx_compat() && c.allow_bind && c.allow_isolation);
    assert_eq!(c.stack, (0x10_0000, None));
    assert_eq!(c.debug, Debug::None);
    // Without /DEBUG: REF and ICF; with it: neither, unless asked.
    assert!(c.gc_sections() && c.icf());
    let c = clean("/DEBUG");
    assert!(!c.gc_sections() && !c.icf());
    let c = clean("/DEBUG /OPT:REF");
    assert!(c.gc_sections() && c.icf());
    let c = clean("/OPT:REF,NOICF");
    assert!(c.gc_sections() && !c.icf());
    let c = clean("/opt:icf=3");
    assert_eq!((c.opt_icf, c.icf_iterations), (Some(true), Some(3)));
}

#[test]
fn common_options() {
    let c = clean(
        r#"/NOLOGO /OUT:"out dir\a.exe" /MACHINE:X64 /SUBSYSTEM:CONSOLE,6.02 /ENTRY:mainCRTStartup
           /LIBPATH:C:\lib /DEFAULTLIB:kernel32.lib /NODEFAULTLIB:LIBCMT /INCLUDE:sym
           /ALTERNATENAME:a=b /MERGE:.rdata=.text /STACK:0x200000,0x1000 /HEAP:65536
           /BASE:0x140000000 /DYNAMICBASE:NO /HIGHENTROPYVA:NO /LARGEADDRESSAWARE /VERSION:2.5
           /DEBUG:FULL /PDB:a.pdb /PDBALTPATH:%_PDB% /MAP /GUARD:CF /CETCOMPAT /Brepro
           /DELAYLOAD:user32.dll /DELAY:UNLOAD /WX /IGNORE:4099,4217 /INCREMENTAL:NO"#,
    );
    assert_eq!(c.out, Some(PathBuf::from(r"out dir\a.exe")));
    assert_eq!(c.machine, Some(Machine::X64));
    assert_eq!(c.subsystem, Some(Subsystem::Console));
    assert_eq!(c.subsystem_version, Some((6, 2)));
    assert_eq!(c.entry, Entry::Named("mainCRTStartup".into()));
    assert_eq!(c.lib_paths, [PathBuf::from(r"C:\lib")]);
    assert_eq!(c.default_libs, ["kernel32.lib"]);
    assert_eq!(c.no_default_lib, NoDefaultLib::These(vec!["libcmt".into()]));
    assert_eq!(c.includes, ["sym"]);
    assert_eq!(c.alternate_names, [("a".into(), "b".into())]);
    let merge = Merge {
        from: ".rdata".into(),
        into: ".text".into(),
        by: None,
    };
    assert_eq!(c.merges, [merge]);
    assert_eq!(c.stack, (0x20_0000, Some(0x1000)));
    assert_eq!(c.heap, (65536, None));
    assert_eq!(c.base, Some(0x1_4000_0000));
    assert_eq!(c.dynamic_base, Some(false));
    assert_eq!(c.high_entropy_va, Some(false));
    assert_eq!(c.large_address_aware, Some(true));
    assert_eq!(c.version, (2, 5));
    assert_eq!(c.debug, Debug::Full);
    assert_eq!(c.pdb, Some(PathBuf::from("a.pdb")));
    assert_eq!(c.pdb_alt_path.as_deref(), Some("%_PDB%"));
    assert_eq!(c.map, Some(None));
    assert!(c.guard_cf && c.cet_compat && c.repro && c.delay_unload);
    assert_eq!(c.delay_load, ["user32.dll"]);
    assert_eq!(c.warnings_as_errors, Some(vec![]));
    assert_eq!(
        c.ignore_warnings,
        [Code::PDB_NOT_FOUND, Code::LOCAL_SYMBOL_IMPORTED_IN_FUNCTION]
    );
    assert_eq!(c.incremental, Some(false));
    // /NODEFAULTLIB alone wins over named ones.
    let c = clean("/NODEFAULTLIB:a /NODEFAULTLIB /NODEFAULTLIB:b");
    assert_eq!(c.no_default_lib, NoDefaultLib::All);
}

#[test]
fn exports() {
    let e = Export::parse("f").unwrap();
    assert_eq!(
        (e.name.as_str(), e.internal, e.ordinal, e.data),
        ("f", None, None, false)
    );
    let e = Export::parse("g=impl_g,@7,NONAME,DATA,PRIVATE").unwrap();
    assert_eq!(e.name, "g");
    assert_eq!(e.internal.as_deref(), Some("impl_g"));
    assert_eq!(e.ordinal, Some(7));
    assert!(e.noname && e.data && e.private);
    let e = Export::parse("h,EXPORTAS,h2").unwrap();
    assert_eq!(e.export_as.as_deref(), Some("h2"));
    assert!(Export::parse("").is_err());
    assert!(Export::parse("f,@0").is_err());
    assert!(Export::parse("f,@70000").is_err());
    assert!(Export::parse("f,BOGUS").is_err());
    assert!(Export::parse("f,EXPORTAS").is_err());
}

/// `/EXPORT`'s grammar as link.exe 14.52 reads it: the words in order
/// (`@n`, `NONAME` right after it, `DATA`, then `PRIVATE` or `EXPORTAS
/// name` last), any case, each once, empty fields skipped; LNK1161
/// otherwise, LNK1119 for an ordinal (decimal digits, 32 bits wrapping)
/// outside 1..=65535; LNK4051 for one or two trailing empty fields with
/// none before them, or a trailing `=`. (Each row probed against
/// link.exe.)
#[test]
fn export_grammar_is_link_exes() {
    let ok = |v: &str| Export::parse_spec(v).map(|e| (e.ordinal, e.noname, e.data, e.private));
    for (v, want) in [
        ("f,@3,NONAME,DATA", Ok((Some(3), true, true, false))),
        ("f,@3,DATA,PRIVATE", Ok((Some(3), false, true, true))),
        ("f,@3,NONAME,PRIVATE", Ok((Some(3), true, false, true))),
        ("f,DATA,PRIVATE", Ok((None, false, true, true))),
        ("f,data", Ok((None, false, true, false))),
        ("f,@3,noname", Ok((Some(3), true, false, false))),
        ("f,@03", Ok((Some(3), false, false, false))),
        ("f,@3x", Ok((Some(3), false, false, false))),
        ("f,@4294967299", Ok((Some(3), false, false, false))),
        ("f,@65535", Ok((Some(65535), false, false, false))),
        ("f,,DATA", Ok((None, false, true, false))),
        ("f,@3,,NONAME", Ok((Some(3), true, false, false))),
        ("f,,,", Ok((None, false, false, false))),
        ("=f", Ok((None, false, false, false))),
        ("f,NONAME", Err(Code::BAD_EXPORT)),
        ("f,NONAME,@3", Err(Code::BAD_EXPORT)),
        ("f,DATA,@3", Err(Code::BAD_EXPORT)),
        ("f,@3,DATA,NONAME", Err(Code::BAD_EXPORT)),
        ("f,PRIVATE,@3", Err(Code::BAD_EXPORT)),
        ("f,PRIVATE,DATA", Err(Code::BAD_EXPORT)),
        ("f,EXPORTAS,g,DATA", Err(Code::BAD_EXPORT)),
        ("f,PRIVATE,EXPORTAS,g", Err(Code::BAD_EXPORT)),
        ("f,DATA,EXPORTAS,g,PRIVATE", Err(Code::BAD_EXPORT)),
        ("f,EXPORTAS", Err(Code::BAD_EXPORT)),
        ("f,EXPORTAS,,", Err(Code::BAD_EXPORT)),
        ("f,@3,NONAME,NONAME", Err(Code::BAD_EXPORT)),
        ("f,@3,@4", Err(Code::BAD_EXPORT)),
        ("f,DATA,DATA", Err(Code::BAD_EXPORT)),
        ("f,CONSTANT", Err(Code::BAD_EXPORT)),
        ("f,EXPORTAS=g", Err(Code::BAD_EXPORT)),
        (",f", Err(Code::BAD_EXPORT)),
        ("f,@0", Err(Code::BAD_ORDINAL)),
        ("f,@65536", Err(Code::BAD_ORDINAL)),
        ("f,@99999999999", Err(Code::BAD_ORDINAL)),
        ("f,@abc", Err(Code::BAD_ORDINAL)),
        ("f,@-1", Err(Code::BAD_ORDINAL)),
        ("f,@0x10", Err(Code::BAD_ORDINAL)),
        ("f,@", Err(Code::BAD_ORDINAL)),
    ] {
        assert_eq!(ok(v).map_err(|e| e.code.unwrap()), want, "{v}");
    }
    assert_eq!(
        Export::parse_spec("f,@0x10").unwrap_err().message,
        "not an export ordinal: '0x10'"
    );
    let e = Export::parse_spec("f,DATA,EXPORTAS,g").unwrap();
    assert_eq!(e.export_as.as_deref(), Some("g"));
    let e = Export::parse_spec("f==g").unwrap();
    assert_eq!((e.name.as_str(), e.internal.as_deref()), ("f", Some("=g")));
    for (v, want) in [
        ("f,", true),
        ("f,,", true),
        ("f,DATA,", true),
        ("f,DATA,,", true),
        ("f,@3,NONAME,", true),
        ("f=", true),
        ("f,EXPORTAS,,", true),
        ("f", false),
        ("f,,,", false),
        ("f,DATA,,,", false),
        ("f,,DATA", false),
        ("f,,DATA,", false),
        ("f=,DATA", false),
    ] {
        assert_eq!(Export::extra_delimiter(v), want, "{v}");
    }
    // On the command line: LNK4051 for each, LNK1161 and LNK1119 fatal,
    // kept for the exports pass; LNK1146 for none, at once.
    use crate::diagnostic::Diagnostic;
    let lnk4051 = Diagnostic::warning(Code::EXTRA_COMMA, "/EXPORT has a comma too many");
    let (c, d) = config("/EXPORT:f, /EXPORT:g,,");
    assert!(d.is_empty());
    assert_eq!(c.unsaid.exports, [lnk4051.clone(), lnk4051]);
    let (c, d) = config("/EXPORT:f,NONAME");
    assert!(d.is_empty());
    assert_eq!(
        c.unsaid.exports,
        [Diagnostic::error(Code::BAD_EXPORT, "malformed export")]
    );
    assert!(matches!(
        config("/EXPORT:").1[..],
        [OptionProblem::Missing(_)]
    ));
}

#[test]
fn section_attributes() {
    let s = SectionAttributes::parse(".shared,RWS").unwrap();
    assert_eq!(s.name, ".shared");
    assert_eq!(s.set, 0x4000_0000 | 0x8000_0000 | 0x1000_0000);
    assert_eq!(s.clear, 0);
    // (A `!` is for every letter up to the next `!`; the last of a letter
    // counts; `N` does nothing.)
    let (read, write, execute) = (0x4000_0000, 0x8000_0000, 0x2000_0000);
    let (shared, discardable, not_cached) = (0x1000_0000, 0x0200_0000, 0x0400_0000);
    for (letters, set, clear, replaces_access, not_paged) in [
        ("!WKPN", not_cached, write, false, true),
        ("!ES", 0, execute | shared, false, false),
        ("!W!S", shared, write, false, false),
        ("!!W", write, 0, true, false),
        ("!W!W", write, 0, true, false),
        ("W!W", 0, write, true, false),
        ("S!R!W", shared | write, read, true, false),
        ("!D!E", execute, discardable, true, false),
        ("!K!P", not_cached, 0, false, false),
        ("!K!K", 0, 0, false, false),
        ("!P!P", 0, 0, false, false),
        ("K!P", 0, 0, false, true),
    ] {
        let s = SectionAttributes::parse(&format!(".x,{letters}")).unwrap();
        assert_eq!(
            (s.set, s.clear, s.replaces_access, s.not_paged, s.invalid),
            (set, clear, replaces_access, not_paged, false),
            "{letters}"
        );
    }
    // (Another letter, or `ALIGN=` in the letters' place: taken here,
    // LNK1137 if the image has the section.)
    for v in [".x,Q", ".x,ALIGN=16"] {
        let s = SectionAttributes::parse(v).unwrap();
        assert!(s.invalid && s.align.is_none(), "{v}");
    }
    let s = SectionAttributes::parse(".x,R,align=8192").unwrap();
    assert_eq!((s.set, s.invalid), (0x4000_0000, false));
    assert_eq!(s.align, Some(SectionAlign::To(8192)));
    assert_eq!(s.given, ".x,R,align=8192");
    // (Not a power of 2, past 64 KB, or with more after it; at least the
    // image's section alignment. Anything else there is ignored.)
    for v in ["0", "100", "131072", "8192,D", "", "-1", "8192x"] {
        let s = SectionAttributes::parse(&format!(".x,,ALIGN={v}")).unwrap();
        assert_eq!(s.align, Some(SectionAlign::Invalid), "{v}");
    }
    assert!(SectionAlign::To(4096).is_valid(PAGE) && !SectionAlign::To(64).is_valid(PAGE));
    for v in [".x,RW,RE", ".x,RW,", ".x,RW,align"] {
        let s = SectionAttributes::parse(v).unwrap();
        assert_eq!((s.set, s.align), (0xC000_0000, None), "{v}");
        assert!(!s.invalid, "{v}");
    }
    // (No name: LNK4039 for '', later.)
    assert_eq!(SectionAttributes::parse(",R").unwrap().name, "");
}

#[test]
fn manifests() {
    assert_eq!(clean("/MANIFEST").manifest, Manifest::SideBySide);
    assert_eq!(
        clean("/MANIFEST:EMBED").manifest,
        Manifest::Embed { id: None }
    );
    assert_eq!(
        clean("/manifest:embed,id=2").manifest,
        Manifest::Embed { id: Some(2) }
    );
    assert_eq!(clean("/MANIFESTUAC:NO").manifest_uac, Some(None));
    let c = clean(r#""/MANIFESTUAC:level='asInvoker' uiAccess='false'""#);
    assert_eq!(
        c.manifest_uac,
        Some(Some("level='asInvoker' uiAccess='false'".into()))
    );
}

/// What link-time code generation doesn't do yet is kept, to be warned of
/// if the link has `/GL` objects; `/LTCGASMLIST` is a switch of the back
/// end's, in its place among `/D2`'s.
#[test]
fn ltcg_options() {
    let (c, d) = config("/LTCG /LTCG:STATUS /D2:-a /LTCGASMLIST /D2:-b");
    assert_eq!(d, []);
    assert!(c.ltcg && c.unsaid.ltcg.is_empty());
    assert_eq!(c.back_end_switches, ["-a", "-FAa", "-b"]);
    let (c, d) = config("/LTCG:incremental /LTCGOUT:x.iobj /USEPROFILE");
    assert_eq!(d, []);
    assert!(c.ltcg);
    let undone = ["/LTCG:incremental", "/LTCGOUT:x.iobj", "/USEPROFILE"];
    assert_eq!(c.unsaid.ltcg, undone);
    let (c, d) = config("/LTCG:OFF");
    assert_eq!(d, []);
    assert!(!c.ltcg);
    assert_eq!(c.unsaid.ltcg, ["/LTCG:OFF"]);
    let (_, d) = config("/LTCGASMLIST:x");
    assert!(says(&d[..], Code::OPTION_SYNTAX), "{d:?}");
}

#[test]
fn diagnostics() {
    let (_, d) = config("/BOGUS /CLRIMAGETYPE:IJW /WINMD /OUT /MACHINE:Z80");
    assert_eq!(
        d,
        [
            OptionProblem::Unknown("/BOGUS".into()),
            OptionProblem::NotYet("/WINMD".into()),
            OptionProblem::Missing("/OUT".into()),
            OptionProblem::warning(
                Code::UNKNOWN_MACHINE,
                "invalid value 'Z80', not a machine known here (ARM64, ARM64X, EBC, X64, X86), so the option is skipped"
            ),
        ]
    );
    // Machines whose images aren't made.
    for (m, not_yet) in [
        ("ARM64EC", true),
        ("arm64x", true),
        ("EBC", true),
        ("ARM", false),
    ] {
        let (c, d) = config(&format!("/MACHINE:{m}"));
        let expected = if not_yet {
            matches!(&d[..], [OptionProblem::NotYet(o)] if *o == format!("/MACHINE:{m}"))
        } else {
            says(&d[..], Code::MACHINE_NOT_SUPPORTED)
        };
        assert!(expected && c.machine.is_none(), "{m}: {d:?}");
    }
    // /LTCG:OFF asks for nothing.
    let (c, d) = config("/LTCG:OFF");
    assert!(!c.ltcg && d.is_empty());
    // Plain /LTCG (and its STATUS forms) is supported.
    for o in ["/LTCG", "/ltcg:status", "/LTCG:NOSTATUS"] {
        let (c, d) = config(o);
        assert!(c.ltcg && d.is_empty(), "{o}: {d:?}");
    }
}

#[test]
fn directives_are_limited() {
    let mut c = Config::default();
    let mut d = Vec::new();
    let args = crate::args::directives(
        br#"/DEFAULTLIB:"LIBCMT" /FAILIFMISMATCH:"_MSC_VER=1900" /DISALLOWLIB:msvcrt.lib /LIBPATH:x"#,
    );
    crate::directives::Directives::default().apply(&mut c, &args, &mut d);
    assert_eq!(c.default_libs, ["LIBCMT"]);
    assert_eq!(c.fail_if_mismatch, [("_MSC_VER".into(), "1900".into())]);
    assert_eq!(c.disallow_libs, ["msvcrt.lib"]);
    assert!(c.lib_paths.is_empty());
    assert_eq!(d.len(), 1);
}

#[test]
fn failifmismatch_is_only_a_directive() {
    // On the command line link.exe doesn't know it (LNK4044, ignored).
    let (c, d) = config("/FAILIFMISMATCH:Key=Three x.obj");
    assert!(c.fail_if_mismatch.is_empty());
    assert_eq!(
        d,
        [OptionProblem::Unknown("/FAILIFMISMATCH:Key=Three".into())]
    );
}

/// The patch relink is the default under the incremental layout; `patch` and
/// `no-patch` say which, the last one given winning.
#[test]
fn the_patch_relink_is_the_default() {
    let patches = |settings: &[&str]| {
        let mut t = Turbonop::default();
        for s in settings {
            t.apply(s).unwrap();
        }
        t.patches()
    };
    assert!(patches(&["incremental"]));
    assert!(!patches(&["incremental", "no-patch"]));
    assert!(patches(&["incremental", "no-patch", "patch"]));
    assert!(!patches(&["incremental", "patch", "no-patch"]));
}

/// `/DEBUGTYPE` takes CV, PDATA and FIXUP (link.exe 14.52 rejects every
/// other value: LNK1117); FIXUP's image isn't incremental, as link.exe's
/// isn't. `/MAPINFO:PDATA` lists the function table's statics.
#[test]
fn debug_types() {
    let c = clean("/DEBUGTYPE:CV,PDATA,FIXUP /MAPINFO:PDATA");
    assert!(c.debug_pdata && c.debug_fixup && c.map_pdata);
    let c = clean("/DEBUGTYPE:cv");
    assert!(!c.debug_pdata && !c.debug_fixup);
    let c = clean("/debugtype:pdata /TURBONOP:incremental");
    assert!(c.debug_pdata && c.turbonop.incremental);
    let c = clean("/TURBONOP:incremental /DEBUGTYPE:FIXUP");
    assert!(c.debug_fixup && !c.turbonop.incremental);
    let (_, d) = config("/DEBUGTYPE:OMAP");
    assert_eq!(
        d,
        [OptionProblem::error(
            Code::OPTION_SYNTAX,
            "syntax error in option 'DEBUGTYPE:OMAP'"
        )]
    );
}

/// `/ILK` names the incremental layout's state file (any name, as
/// link.exe takes it); with no name, LNK1146.
#[test]
fn the_state_file_is_ilks() {
    let out = std::path::Path::new("x/out.exe");
    assert_eq!(clean("").ilk_path(out), std::path::Path::new("x/out.ilk"));
    let c = clean("/ILK:y/state.xyz");
    assert_eq!(c.ilk_path(out), std::path::Path::new("y/state.xyz"));
    let (_, d) = config("/ILK");
    assert_eq!(d, [OptionProblem::Missing("/ILK".into())]);
}

/// `/GUARDSYM:name,S` names a suppressed guard target; link.exe takes no
/// other letter (LNK1117).
#[test]
fn guardsym() {
    let c = clean("/GUARDSYM:__C_specific_handler,S");
    assert_eq!(c.guard_symbols, ["__C_specific_handler"]);
    let (_, d) = config("/GUARDSYM:f,E");
    assert_eq!(
        d,
        [OptionProblem::Bad(
            "syntax error in option 'GUARDSYM:f,E'".into()
        )]
    );
}

/// No incremental layout for an image with a checksum, whenever what asks
/// for one is read (a directive's `/SUBSYSTEM:NATIVE` after the options).
#[test]
fn a_checksum_rules_out_the_incremental_layout() {
    let mut c = clean("/DEBUG /TURBONOP:incremental");
    assert!(c.incremental_layout());
    let words = crate::args::directives(b"/SUBSYSTEM:NATIVE");
    crate::directives::Directives::default().apply(&mut c, &words, &mut Vec::new());
    assert!(c.needs_checksum() && !c.incremental_layout());
    assert!(!clean("/DEBUG /RELEASE /TURBONOP:incremental").incremental_layout());
}

/// `/BASE:address[,size]`, and `/BASE:@file,key` (the key needed:
/// LNK1146 without one).
#[test]
fn base_forms() {
    let c = clean("/BASE:0x180000000,0x2000");
    assert_eq!((c.base, c.base_max), (Some(0x1_8000_0000), Some(0x2000)));
    let c = clean("/BASE:0x180000000");
    assert_eq!((c.base, c.base_max), (Some(0x1_8000_0000), None));
    let c = clean("/BASE:@x/bases.txt,Key");
    assert_eq!(
        c.base_file,
        Some((PathBuf::from("x/bases.txt"), "Key".to_owned()))
    );
    let (_, d) = config("/BASE:@bases.txt");
    assert_eq!(d, [OptionProblem::Missing("/BASE:@bases.txt".into())]);
    let (_, d) = config("/BASE:0x180000000,zz");
    assert_eq!(
        d,
        [OptionProblem::error(
            Code::BAD_NUMBER,
            "not a number this option can take: '/BASE:0x180000000,zz'"
        )]
    );
}

/// The repro options (`/LINKREPRO` and its family, `/PDBMAP`), and the
/// command line's words kept for `link.rsp`.
#[test]
fn repro_options() {
    let c = clean(
        r"/LINKREPRO:rp /LINKREPROTARGET:x.exe /LINKREPROFULLPATHRSP:full.rsp /ONFAILREPRO:fail
          /pdbmap:c:\b\vc140.pdb=.\vc140.pdb /PDBMAP:a.pdb=b.pdb a.obj",
    );
    assert_eq!(c.link_repro, Some(PathBuf::from("rp")));
    assert_eq!(c.link_repro_target.as_deref(), Some("x.exe"));
    assert_eq!(c.link_repro_full_path_rsp, Some(PathBuf::from("full.rsp")));
    assert_eq!(c.on_fail_repro, Some(PathBuf::from("fail")));
    assert!(!c.no_link_repro);
    assert_eq!(
        c.pdb_maps,
        [
            (r"c:\b\vc140.pdb".to_owned(), PathBuf::from(r".\vc140.pdb")),
            ("a.pdb".to_owned(), PathBuf::from("b.pdb")),
        ]
    );
    assert_eq!(c.words.len(), 7);
    assert_eq!(c.words[0], "/LINKREPRO:rp");
    assert!(clean("/NOLINKREPRO /LINKREPRO:rp").no_link_repro);
    // `/ONFAILREPRO` without a directory: link.exe's LNK1146.
    let (_, d) = config("/ONFAILREPRO a.obj");
    assert_eq!(d, [OptionProblem::Missing("/ONFAILREPRO".into())]);
    let (c, d) = config("/PDBMAP:a.pdb a.obj");
    assert!(c.pdb_maps.is_empty());
    assert_eq!(
        d,
        [OptionProblem::error(
            Code::OPTION_SYNTAX,
            "syntax error in option 'PDBMAP:a.pdb'"
        )]
    );
}

/// link.exe 14.52's numbers for options' values: a value it can't read,
/// LNK1117 (the option without its `/`); a number, LNK1147; `/MACHINE`'s,
/// LNK4012 and `/ALIGN`'s not a power of 2, LNK4043 (warnings, the option
/// ignored); a value an option takes none of, LNK4056. An input of no
/// extension is an object's.
#[test]
fn option_values_as_link_exe_reports_them() {
    let one = |line: &str| config(line).1;
    let syntax = |o: &str| {
        vec![OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!("syntax error in option '{o}'"),
        )]
    };
    assert_eq!(one("/DYNAMICBASE:FOO"), syntax("DYNAMICBASE:FOO"));
    assert_eq!(one("/DLL:YES"), syntax("DLL:YES"));
    assert_eq!(one("/SECTION:.text"), syntax("SECTION:.text"));
    assert_eq!(one("/LTCG:FOO"), syntax("LTCG:FOO"));
    assert_eq!(one("/DRIVER:FOO"), syntax("DRIVER:FOO"));
    assert_eq!(
        one("/CLRTHREADATTRIBUTE:FOO"),
        syntax("CLRTHREADATTRIBUTE:FOO")
    );
    assert_eq!(
        one("/CLRTHREADATTRIBUTE:STA"),
        [OptionProblem::Ignored("/CLRTHREADATTRIBUTE:STA".into())]
    );
    assert_eq!(
        one("/HEAP:x"),
        [OptionProblem::error(
            Code::BAD_NUMBER,
            "not a number this option can take: '/HEAP:x'"
        )]
    );
    assert_eq!(
        one("/IGNORE:abc"),
        [OptionProblem::error(
            Code::BAD_NUMBER,
            "not a number this option can take: '/IGNORE:abc'"
        )]
    );
    assert_eq!(
        one("/ALIGN:3"),
        [OptionProblem::warning(
            Code::NOT_A_POWER_OF_TWO,
            "3 isn't a power of 2, so '/ALIGN' keeps its default"
        )]
    );
    assert_eq!(
        one("/RELEASE:NO"),
        [OptionProblem::warning(
            Code::EXTRA_VALUES,
            "more values than needed, the rest unused, for option '/RELEASE:NO'"
        )]
    );
    let c = clean(r"x x. sub\y a.lib b.obj");
    assert_eq!(c.inputs, ["x.obj", "x.", r"sub\y.obj", "a.lib", "b.obj"]);
}

/// Numbers as link.exe 14.52 reads and checks them, option by option
/// (probed: each case's diagnostic link.exe's).
#[test]
fn option_numbers_as_link_exe_checks_them() {
    let one = |line: &str| config(line).1;
    let number = |o: &str| {
        vec![OptionProblem::error(
            Code::BAD_NUMBER,
            format!("not a number this option can take: '{o}'"),
        )]
    };
    let extra = |o: &str| {
        vec![OptionProblem::warning(
            Code::EXTRA_VALUES,
            format!("more values than needed, the rest unused, for option '{o}'"),
        )]
    };
    // /IGNORE and /WX: each from 4000 to 4999, in any base.
    for o in ["IGNORE", "WX"] {
        for v in ["0", "3999", "5000", "04000", "4099,1", "4099,", "LNK4099"] {
            let a = format!("/{o}:{v}");
            assert_eq!(one(&a), number(&a), "{a}");
        }
        for v in ["4000", "4999", "0x1000", "4099,4217", "+4099"] {
            assert_eq!(one(&format!("/{o}:{v}")), [], "{o}:{v}");
        }
        let a = format!("/{o}:,4099");
        assert_eq!(one(&a), [OptionProblem::Missing(a.clone())]);
    }
    let ignored = clean("/IGNORE:4099,0x1000").ignore_warnings;
    assert_eq!(
        ignored.iter().map(|c| c.number()).collect::<Vec<_>>(),
        [4099, 4096]
    );
    assert_eq!(
        clean("/WX:4217").warnings_as_errors,
        Some(vec![Code::LOCAL_SYMBOL_IMPORTED_IN_FUNCTION])
    );
    // /STACK and /HEAP: each part rounded up to 4; the reserve may be
    // left out, the commit not.
    let c = clean("/STACK:0x1001 /HEAP:,8");
    assert_eq!((c.stack.0, c.heap.1), (0x1004, Some(8)));
    assert_eq!(one("/STACK:4,"), number("/STACK:4,"));
    assert_eq!(one("/STACK:08"), number("/STACK:08"));
    // /VERSION: decimal parts, each at most 65535.
    assert_eq!(clean("/VERSION:65535").version, (65535, 0));
    assert_eq!(one("/VERSION:65536"), number("/VERSION:65536"));
    assert_eq!(
        one("/VERSION:1.2.3"),
        [OptionProblem::error(
            Code::OPTION_SYNTAX,
            "syntax error in option 'VERSION:1.2.3'"
        )]
    );
    // Out of range, a warning and the default.
    assert_eq!(
        one("/TLBID:0x10000"),
        [
            OptionProblem::warning(Code::BAD_TLB_ID, "/TLBID can't be 65536; using the default"),
            OptionProblem::Ignored("/TLBID:0x10000".into()),
        ]
    );
    assert_eq!(
        one("/CGTHREADS:65")[0],
        OptionProblem::warning(
            Code::BAD_THREAD_COUNT,
            "/CGTHREADS takes 1 to 64 threads, not 65; using 4"
        )
    );
    assert_eq!(
        one("/PDBPAGESIZE:2048"),
        [OptionProblem::error(
            Code::BAD_PDB_PAGE_SIZE,
            "/PDBPAGESIZE can't be 0x00000800: choose 4096, 8192, 16384 or 32768"
        )]
    );
    assert_eq!(
        one("/PDBPAGESIZE:4096,1")[0],
        extra("/PDBPAGESIZE:4096,1")[0]
    );
    // /EXPORTPADMIN: wrapping to 32 bits.
    assert_eq!(clean("/EXPORTPADMIN:-1").export_pad_min, Some(u32::MAX));
    assert_eq!(one("/EXPORTPADMIN:1,2"), extra("/EXPORTPADMIN:1,2"));
    // /ALIGN: LNK4108 without /DRIVER; /SECTION's ALIGN=, only of a section
    // that is there.
    assert_eq!(
        one("/ALIGN:16"),
        [OptionProblem::warning(
            Code::ALIGNMENT_WITHOUT_DRIVER,
            "/ALIGN is meant for /DRIVER links: Windows may refuse to load the image"
        )]
    );
    clean("/SECTION:.text,R,ALIGN=16");
}

/// `/DEBUG:FASTLINK` is a full link, with LNK4315, as link.exe 14.52 has it.
#[test]
fn fastlink_is_a_full_link() {
    let (c, d) = config("/DEBUG:FASTLINK");
    assert_eq!(
        d,
        [OptionProblem::warning(
            Code::NO_FASTLINK,
            "/DEBUG:FASTLINK isn't available; linking with /DEBUG:FULL",
        )]
    );
    assert_ne!(c.debug, Debug::None);
}

/// `/KERNEL` rules `/INCREMENTAL` out before anything else does, and
/// `/DEBUG` doesn't imply it.
#[test]
fn kernel_is_not_incremental() {
    let fatal = [OptionProblem::error(
        Code::OPTIONS_CONFLICT,
        "'/INCREMENTAL' can't be combined with '/KERNEL'; remove '/INCREMENTAL'",
    )];
    for options in ["", "/OPT:LBR", "/LTCG"] {
        let (_, d) = config(&format!("/KERNEL /INCREMENTAL {options}"));
        assert_eq!(d, fatal, "{options}");
    }
    assert!(config("/DEBUG").0.link_exe_incremental());
    let (c, d) = config("/DEBUG /KERNEL");
    assert!(d.is_empty() && !c.link_exe_incremental());
}

/// `/INCREMENTAL` given with an option that rules it out is link.exe's
/// LNK4075 (/OPT:LBR's, which is LNK1295, aside), naming one (/LTCG, /PROFILE, /FORCE, /OPT:ICF, /OPT:REF,
/// /ORDER, /RELEASE, in that order); /DEBUG's implied one says nothing.
#[test]
fn incremental_ruled_out() {
    let warn = |o: &str| {
        vec![OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            format!("'/INCREMENTAL' has no effect together with '{o}'"),
        )]
    };
    assert_eq!(config("/INCREMENTAL /OPT:REF").1, warn("/OPT:REF"));
    assert_eq!(config("/OPT:REF,ICF /INCREMENTAL").1, warn("/OPT:ICF"));
    assert_eq!(
        config("/INCREMENTAL /FORCE:MULTIPLE /OPT:ICF").1,
        warn("/FORCE")
    );
    assert_eq!(
        config("/INCREMENTAL /RELEASE /ORDER:@o.txt").1,
        warn("/ORDER")
    );
    assert_eq!(config("/INCREMENTAL /PROFILE /RELEASE").1, warn("/PROFILE"));
    assert_eq!(config("/INCREMENTAL /PROFILE /LTCG").1, warn("/LTCG"));
    assert!(config("/DEBUG /OPT:REF").1.is_empty());
    assert!(config("/INCREMENTAL /INCREMENTAL:NO /OPT:REF").1.is_empty());
    // (/OPT:LBR: after the first four, and not a warning.)
    let fatal = [OptionProblem::error(
        Code::OPTIONS_CONFLICT,
        "'/INCREMENTAL' can't be combined with '/OPT:LBR'; remove '/INCREMENTAL'",
    )];
    for options in ["/FIXED", "/OPT:REF", "/RELEASE"] {
        let line = format!("/INCREMENTAL /OPT:LBR {options}");
        assert_eq!(config(&line).1, fatal, "{options}");
    }
    for name in ["/LTCG", "/PROFILE", "/FORCE", "/OPT:ICF"] {
        let line = format!("/INCREMENTAL /OPT:LBR {name}");
        assert_eq!(config(&line).1, warn(name));
    }
    assert!(config("/INCREMENTAL /OPT:LBR /OPT:NOLBR").1.is_empty());
    assert!(config("/INCREMENTAL:NO /OPT:LBR").1.is_empty());
    assert!(config("/DEBUG /OPT:LBR").1.is_empty());
}

/// What `/DEBUG` and `/PROFILE` make of `/OPT:REF`, `/OPT:ICF` and
/// `/OPT:LBR` where they aren't given (as link.exe 14.52 does).
#[test]
fn optimizations_by_default() {
    for (line, optimized) in [
        ("", [true, true, true]),
        ("/DEBUG", [false, false, false]),
        ("/DEBUG /OPT:REF", [true, true, true]),
        ("/DEBUG /OPT:ICF", [false, true, false]),
        ("/OPT:NOREF", [false, false, false]),
        ("/PROFILE", [true, false, true]),
        ("/DEBUG /PROFILE", [true, false, true]),
        ("/PROFILE /OPT:REF", [true, false, true]),
        ("/PROFILE /OPT:ICF", [true, true, true]),
        ("/PROFILE /OPT:NOREF", [false, false, false]),
    ] {
        let c = config(line).0;
        assert_eq!(
            [c.gc_sections(), c.icf(), c.long_branches_optimized()],
            optimized,
            "{line}"
        );
    }
}

/// Options checked against each other, and values link.exe reads its own
/// way (link.exe 14.52's diagnostics, probed).
#[test]
fn options_checked_as_link_exe_checks_them() {
    // (Options accepted and ignored aside.)
    let one = |line: &str| {
        let mut d = config(line).1;
        d.retain(|d| !matches!(d, OptionProblem::Ignored(_)));
        d
    };
    let fatal = |code: Code, m: &str| vec![OptionProblem::error(code, m)];
    let syntax = |o: &str| {
        fatal(
            Code::OPTION_SYNTAX,
            &format!("syntax error in option '{o}'"),
        )
    };
    let number = |o: &str| {
        fatal(
            Code::BAD_NUMBER,
            &format!("not a number this option can take: '{o}'"),
        )
    };
    assert_eq!(
        one("/DLL /ALLOWISOLATION:NO"),
        fatal(
            Code::OPTIONS_CONFLICT,
            "'/ALLOWISOLATION' can't be combined with '/DLL'; remove '/ALLOWISOLATION'"
        )
    );
    assert_eq!(
        one("/DELAYSIGN"),
        fatal(
            Code::NEEDS_OTHER_OPTION,
            "/DELAYSIGN needs a key: give /KEYFILE or /KEYCONTAINER"
        )
    );
    // (A value .NET's options don't take, whatever the image.)
    for (option, taken) in [
        ("/CLRTHREADATTRIBUTE:MTA", true),
        ("/CLRTHREADATTRIBUTE:x", false),
        ("/CLRLOADEROPTIMIZATION:mdh", true),
        ("/CLRLOADEROPTIMIZATION:1", false),
        ("/CLRSUPPORTLASTERROR", true),
        ("/CLRSUPPORTLASTERROR:SYSTEMDLL", true),
        ("/CLRSUPPORTLASTERROR:x", false),
        ("/CLRIMAGETYPE:IJW", true),
        ("/CLRIMAGETYPE:PURE", true),
        ("/CLRIMAGETYPE:x", false),
        ("/NOASSEMBLY", false),
        ("/NOASSEMBLY /DLL", true),
    ] {
        assert_eq!(one(option).is_empty(), taken, "{option}");
    }
    assert!(one("/DELAYSIGN:NO").is_empty());
    assert!(one("/DELAYSIGN /KEYFILE:k.snk").is_empty());
    // /ENTRY and /NOENTRY: the last given counts.
    let c = clean("/DLL /NOENTRY /ENTRY:start");
    assert_eq!(c.entry, Entry::Named("start".into()));
    let c = clean("/DLL /ENTRY:start /NOENTRY");
    assert_eq!(c.entry, Entry::None);
    // /DEPENDENTLOADFLAG: 16 bits; a list, LNK1117.
    assert_eq!(
        one("/DEPENDENTLOADFLAG:0x10000"),
        number("/DEPENDENTLOADFLAG:0x10000")
    );
    assert_eq!(
        one("/DEPENDENTLOADFLAG:NO"),
        number("/DEPENDENTLOADFLAG:NO")
    );
    assert_eq!(
        one("/DEPENDENTLOADFLAG:1,2"),
        syntax("DEPENDENTLOADFLAG:1,2")
    );
    assert_eq!(one("/PDBTHREADS:x"), number("/PDBTHREADS:x"));
    assert_eq!(one("/MANIFESTINPUT:a,b"), syntax("MANIFESTINPUT:a,b"));
    assert_eq!(
        one("/GUARDSYM:f"),
        [OptionProblem::Bad(
            "syntax error in option 'GUARDSYM:f'".into()
        )]
    );
    // The repro options: no value, unknown; an empty one, each its own.
    assert_eq!(
        one("/LINKREPRO"),
        [OptionProblem::Unknown("/LINKREPRO".into())]
    );
    assert_eq!(
        one("/LINKREPRO:"),
        [OptionProblem::warning(
            Code::EMPTY_REPRO_VARIABLE,
            "LINK_REPRO is empty, so no repro case is made"
        )]
    );
    assert!(one("/LINKREPROTARGET:").is_empty());
    assert!(says(
        &one("/LINKREPROFULLPATHRSP:")[..],
        Code::CANNOT_OPEN_FILE
    ));
    // /WINMD:NO, the default; another word, LNK1117.
    assert!(one("/WINMD:NO /WINMDDELAYSIGN:NO").is_empty());
    assert_eq!(one("/WINMD:X"), syntax("WINMD:X"));
    assert!(one("/LOWMEMORY").is_empty());
}

/// `/DELAYLOAD` of a DLL a program is always loaded with is refused
/// (link.exe's LNK4194, once for each): kernel32.dll delay-loaded would leave
/// the helper calling itself to find `LoadLibraryExA`. `/DRIVER` then has
/// nothing more to say.
#[test]
fn delay_loads_of_the_helpers_dlls_are_refused() {
    let refused = |dll: &str| {
        OptionProblem::warning(
            Code::CANNOT_DELAY_LOAD,
            format!("{dll} can't be delay-loaded; it is loaded with the program"),
        )
    };
    let (c, d) = config(
        "/DELAYLOAD:user32.dll /DELAYLOAD:KERNEL32.DLL /DELAYLOAD:kernel32.dll \
         /DELAYLOAD:kernel32 /DELAYLOAD:msvcr100.dll /DELAYLOAD:msvcr120d.dll",
    );
    assert_eq!(d, [refused("KERNEL32.DLL"), refused("msvcr120d.dll")]);
    assert_eq!(c.delay_load, ["user32.dll", "kernel32", "msvcr100.dll"]);
    let (c, d) = config("/DRIVER /DELAYLOAD:ntdll.dll");
    assert_eq!(d, [refused("ntdll.dll")]);
    assert!(c.delay_load.is_empty());
}

/// The options whose value is a list of words, each read; a word that
/// isn't one of the option's is LNK1117 for the whole option, as
/// link.exe 14.52 has it.
#[test]
fn lists_of_words() {
    let c = clean("/SWAPRUN:CD,net /FORCE:multiple,UNRESOLVED,guardehcont");
    assert!(c.swap_run_cd && c.swap_run_net);
    assert!(c.force_multiple && c.force_unresolved && c.force_guard_ehcont);
    let c = clean("/DELAY:nobind,unload,nobind /MAPINFO:pdata,exports");
    assert!(c.delay_nobind && c.delay_unload && c.map_pdata && c.map_exports);
    clean("/ERRORREPORT /ERRORREPORT:prompt,NONE,queue,send");
    for line in [
        "/SWAPRUN:cd,",
        "/SWAPRUN:cd,foo",
        "/FORCE:multiple,pdb",
        "/DELAY:unload,sign",
        "/MAPINFO:exports,fixups",
        "/MAPINFO:lines",
        "/ERRORREPORT:no",
        "/ERRORREPORT:prompt,",
        "/MANIFEST:EMBED,ID=2,ID=3",
        "/OPT:ref,",
        "/OPT:icf,5x",
        "/OPT:icf,5,6",
        "/OPT:noicf,5",
        "/IGNORE:4001=3",
        "/WX:4001,a=b",
        "/ALTERNATENAME:a,c=b",
        "/INCREMENTAL:foo",
    ] {
        let (_, d) = config(line);
        assert!(says(&d[..], Code::OPTION_SYNTAX), "{line}: {d:?}");
    }
}

/// `/OPT:ICF`'s iterations: the next word, or after `=`, where what
/// follows is ignored (LNK4056).
#[test]
fn iterations_of_icf() {
    for (line, n) in [
        ("/OPT:icf,5,noref", 5),
        ("/OPT:icf,5,icf,6,noref", 6),
        ("/OPT:noref,icf=0x10", 16),
        ("/OPT:noref,icf=-1", u64::MAX),
    ] {
        let c = clean(line);
        assert_eq!((c.opt_icf, c.icf_iterations), (Some(true), Some(n)));
        assert_eq!(c.opt_ref, Some(false), "{line}");
    }
    let (c, d) = config("/OPT:icf=3,noref");
    assert!(
        says(&d[..], Code::EXTRA_VALUES) && c.opt_ref.is_none(),
        "{d:?}"
    );
}

/// Values with more after them than the option reads (LNK4056), and one
/// out of date (LNK4224): warnings.
#[test]
fn values_that_are_only_warned_of() {
    for line in [
        "/FUNCTIONPADMIN:6,2",
        "/FUNCTIONPADMIN:6,",
        "/EXPORTPADMIN:6,2",
    ] {
        let (c, d) = config(line);
        assert!(says(&d[..], Code::EXTRA_VALUES), "{line}: {d:?}");
        assert_eq!(c.function_pad_min.or(c.export_pad_min), Some(6), "{line}");
    }
    let (c, d) = config("/INCREMENTAL:yes");
    assert!(says(&d[..], Code::OLD_OPTION), "{d:?}");
    assert_eq!(c.incremental, Some(true));
}

/// `/IGNORE` leaves a warning unsaid, and then `/WX` makes no error of it;
/// but not those link.exe always says.
#[test]
fn ignored_warnings_and_warnings_as_errors() {
    let warning = |code: Code| Diagnostic::warning(code, "");
    let ignorable = warning(Code::NOT_A_POWER_OF_TWO);
    let always = warning(Code::UNKNOWN_OPTION);
    let c = clean("/IGNORE:4043,4044");
    assert!(c.ignores(&ignorable) && !c.ignores(&always));
    assert!(!c.makes_an_error_of(&ignorable) && !c.makes_an_error_of(&always));
    let c = clean("/IGNORE:4043,4044 /WX");
    assert!(!c.makes_an_error_of(&ignorable) && c.makes_an_error_of(&always));
    let c = clean("/WX:4043");
    assert!(c.makes_an_error_of(&ignorable) && !c.makes_an_error_of(&always));
    // (One without a number: only by `/WX` alone.)
    let own = Diagnostic::warning(None, "");
    assert!(!c.makes_an_error_of(&own) && clean("/WX").makes_an_error_of(&own));
    // (Errors and notes are neither's, but what `/FORCE` lets through is.)
    let c = clean("/WX");
    let error = Diagnostic::error(Code::UNDEFINED_SYMBOL, "");
    assert!(!c.makes_an_error_of(&error));
    assert!(c.makes_an_error_of(&error.forced_if(true)));
    assert!(!c.makes_an_error_of(&Diagnostic::note(String::new())));
}

/// A given export dropped as another's name leaves its ordinal in the
/// range and an empty place in the import library's index where it was
/// (but a `PRIVATE` one); the places after it move with the exports.
#[test]
fn a_dropped_given_export_keeps_its_place() {
    let mut c = clean("/EXPORT:_a,@5 /EXPORT:a /EXPORT:_b,PRIVATE /EXPORT:b /EXPORT:x");
    crate::exports::settle(&mut c, None);
    c.found.export_holes = vec![4, 5];
    c.drop_given_export(2);
    c.drop_given_export(0);
    let names: Vec<&str> = c.exports.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["a", "b", "x"]);
    assert_eq!((c.exports_given(), c.found.option_exports), (3, 3));
    assert_eq!(c.def_file.dropped_ordinals, [5]);
    assert_eq!(c.found.export_holes, [0, 2, 3]);
    // (Only a given one.)
    c.drop_given_export(3);
    assert_eq!(c.exports.len(), 3);
}
