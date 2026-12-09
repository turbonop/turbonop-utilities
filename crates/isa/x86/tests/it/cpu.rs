//! CPU features: each form's ISA set against XED's, and decoding per CPU
//! model and feature.

use std::collections::BTreeMap;

use turbonop_x86::{
    CpuModel, DecodeError, Feature, Features, IsaSet, Mnemonic, Mode, X86, decode, decode_with,
    form_origin, format,
};

fn bytes(hex: &str) -> Vec<u8> {
    hex.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

/// Where the tables' ISA sets differ from XED's on purpose: XED's ISA set,
/// and ours.
const DIFFERENCES: &[(&str, &str)] = &[
    // XED's decoder leaves its MPX, CET, LZCNT, TZCNT, and P4 modes off
    // by default, and so decodes these hints and prefixed forms as the
    // instructions older CPUs make of them (a `nop`, `bsf`, `wbinvd`);
    // the default here decodes the newer instruction.
    ("FAT_NOP", "ICACHE_PREFETCH"),
    ("FAT_NOP", "MOVRS"),
    ("PPRO", "CET"),
    ("PPRO", "CLDEMOTE"),
    ("PPRO", "MPX"),
    ("I386", "BMI1"),
    ("I386", "LZCNT"),
    ("I486REAL", "WBNOINVD"),
    ("I86", "PAUSE"),
    // A line for every operand size (`movs Yv,Xv`) has the lowest one's
    // set: a 32-bit operand size needs the 80386 anyway (its mode, or the
    // 66 prefix, which isn't one before it).
    ("I386", "I186"),
    ("I386", "I86"),
    // XED has the 80386's 0F instructions (`jcc rel32`, `push fs`, `mov
    // cr`) as I86; the 80286 had only those of `0F 00` to `0F 06`. And
    // INT1 (ICEBP) is the 80386's (NASM), F1 the 8086's `lock`.
    ("I86", "I386"),
    // LAHF and SAHF need their CPUID bit only in 64-bit mode.
    ("LAHF", "I86"),
];

/// Every sample XED decodes has XED's ISA set (or one of `DIFFERENCES`).
#[test]
fn isa_sets_agree_with_xed() {
    let mut differ: BTreeMap<(String, String), Vec<String>> = BTreeMap::new();
    let mut checked = 0;
    for line in include_str!("../data/access.txt").lines() {
        if line.starts_with('#') || line.contains("| error") {
            continue;
        }
        let parts: Vec<&str> = line.split(" | ").collect();
        let (mode, hex) = parts[0].split_once(' ').unwrap();
        let xed = parts[6].strip_prefix("isa=").unwrap();
        let mode = if mode == "64" {
            Mode::Bits64
        } else {
            Mode::Bits32
        };
        let Ok(i) = decode(&bytes(hex), mode) else {
            continue;
        };
        checked += 1;
        let ours = i.isa_set().name();
        if ours != xed && !DIFFERENCES.contains(&(xed, ours)) {
            differ
                .entry((xed.to_string(), ours.to_string()))
                .or_default()
                .push(format!(
                    "{hex} {}",
                    form_origin(i.form()).unwrap_or_default()
                ));
        }
    }
    assert!(checked > 6000, "only {checked} samples");
    let report: Vec<String> = differ
        .iter()
        .map(|((x, o), v)| format!("XED {x}, ours {o} ({}): {}", v.len(), v[0]))
        .collect();
    assert!(
        report.is_empty(),
        "{} ISA set pairs differ:\n{}",
        report.len(),
        report.join("\n")
    );
}

/// What a feature list (as `Features::parse` reads it) makes of bytes in a
/// mode: the text, or the error.
fn show(cpu: &str, mode: Mode, hex: &str) -> String {
    let x86 = X86::new(mode, Features::parse(cpu).unwrap());
    match decode_with(&bytes(hex), &x86) {
        Ok(i) => format::format(&i, 0),
        Err(e) => format!("{e:?}"),
    }
}

/// The same bytes, as each generation decodes them.
const GENERATIONS: &[(&str, Mode, &str, &str)] = &[
    // The 8086: 0F is `pop cs`, 60-6F the conditional jumps, C0/C1 and
    // C8/C9 `ret` and `retf`, F1 `lock`; 64-67 aren't prefixes.
    ("8086", Mode::Bits16, "0F", "pop         cs"),
    ("8086", Mode::Bits16, "60 05", "jo          00000007"),
    ("8086", Mode::Bits16, "66 05", "jbe         00000007"),
    ("8086", Mode::Bits16, "6F FE", "jg          00000000"),
    ("8086", Mode::Bits16, "C0 05 00", "ret         5"),
    ("8086", Mode::Bits16, "C1", "ret"),
    ("8086", Mode::Bits16, "C8 04 00", "retf        4"),
    ("8086", Mode::Bits16, "C9", "retf"),
    ("8086", Mode::Bits16, "F1 90", "lock nop"),
    ("8086", Mode::Bits16, "D6", "salc"),
    ("8086", Mode::Bits16, "D8 C1", "Unsupported"),
    ("8086-8087", Mode::Bits16, "D8 C1", "fadd        st,st(1)"),
    ("8086", Mode::Bits32, "90", "Unsupported"),
    // The 80186: its additions; 0F is invalid.
    ("80186", Mode::Bits16, "60", "pusha"),
    (
        "80186",
        Mode::Bits16,
        "C1 00 05",
        "rol         word ptr [bx+si],5",
    ),
    ("80186", Mode::Bits16, "C8 04 00 02", "enter       4,2"),
    ("80186", Mode::Bits16, "C9", "leave"),
    ("80186", Mode::Bits16, "68 34 12", "push        1234h"),
    ("80186", Mode::Bits16, "0F", "Unsupported"),
    ("80186", Mode::Bits16, "66 90", "Unsupported"),
    ("80186", Mode::Bits16, "F1", "Unsupported"),
    // The 80286: 0F 00 to 0F 06, and LOADALL at 0F 05.
    ("80286", Mode::Bits16, "0F 05", "loadall286"),
    ("80286", Mode::Bits16, "0F 06", "clts"),
    (
        "80286",
        Mode::Bits16,
        "0F 01 00",
        "sgdt        fword ptr [bx+si]",
    ),
    ("80286", Mode::Bits16, "0F 07", "Unsupported"),
    ("80286", Mode::Bits16, "0F A0", "Unsupported"),
    ("80286", Mode::Bits16, "0F 84 00 00", "Unsupported"),
    ("80286", Mode::Bits32, "90", "Unsupported"),
    // The 80386: 32-bit code, its LOADALL at 0F 07, UMOV, the test
    // registers; not yet CPUID or CMPXCHG.
    ("80386", Mode::Bits32, "0F 07", "loadall"),
    ("80386", Mode::Bits32, "0F 05", "Unsupported"),
    (
        "80386",
        Mode::Bits32,
        "0F 10 00",
        "umov        byte ptr [eax],al",
    ),
    (
        "80386",
        Mode::Bits32,
        "0F 13 00",
        "umov        eax,dword ptr [eax]",
    ),
    (
        "80386",
        Mode::Bits32,
        "66 0F 11 00",
        "umov        word ptr [eax],ax",
    ),
    ("80386", Mode::Bits32, "0F 24 C0", "mov         eax,tr0"),
    ("80386", Mode::Bits32, "F1", "int1"),
    ("80386", Mode::Bits32, "0F A2", "Unsupported"),
    ("80386", Mode::Bits32, "0F B0 C0", "Unsupported"),
    ("80386", Mode::Bits32, "0F A6 C0", "Unsupported"),
    ("80386-b0", Mode::Bits32, "0F A6 C0", "xbts        eax,eax"),
    ("80386-b0", Mode::Bits32, "0F A7 C0", "ibts        eax,eax"),
    ("80386", Mode::Bits64, "90", "Unsupported"),
    // The 80486: CPUID, CMPXCHG (at 0F A6 and 0F A7 on the A steppings).
    ("80486", Mode::Bits32, "0F A2", "cpuid"),
    ("80486", Mode::Bits32, "0F B0 C0", "cmpxchg     al,al"),
    ("80486", Mode::Bits32, "0F 31", "Unsupported"),
    ("80486-a", Mode::Bits32, "0F A6 C0", "cmpxchg     al,al"),
    ("80486-a", Mode::Bits32, "0F A7 C8", "cmpxchg     eax,ecx"),
    // The Pentium: RDTSC, CMPXCHG8B; UMOV and the test registers gone.
    ("pentium", Mode::Bits32, "0F 31", "rdtsc"),
    (
        "pentium",
        Mode::Bits32,
        "0F C7 0E",
        "cmpxchg8b   qword ptr [esi]",
    ),
    ("pentium", Mode::Bits32, "0F 10 00", "Unsupported"),
    ("pentium", Mode::Bits32, "0F 24 C0", "Unsupported"),
    ("pentium", Mode::Bits32, "0F 40 C0", "Unsupported"),
    // The P6: CMOV, UD2, and UD0 without a ModRM byte.
    (
        "pentiumpro",
        Mode::Bits32,
        "0F 40 C0",
        "cmovo       eax,eax",
    ),
    ("pentiumpro", Mode::Bits32, "0F 0B", "ud2"),
    ("pentiumpro", Mode::Bits32, "0F FF C0", "ud0"),
    ("pentiumpro", Mode::Bits32, "0F 10 C0", "Unsupported"),
    ("pentium4", Mode::Bits32, "0F FF C0", "ud0         eax,eax"),
    ("pentium4", Mode::Bits32, "F3 90", "pause"),
    // x86-64: the psABI's levels.
    ("x86-64", Mode::Bits64, "0F 05", "syscall"),
    ("x86-64", Mode::Bits32, "0F 05", "Unsupported"),
    ("x86-64", Mode::Bits64, "F3 48 0F B8 C0", "Unsupported"),
    ("x86-64", Mode::Bits64, "F3 0F BD C0", "rep bsr     eax,eax"),
    ("x86-64", Mode::Bits64, "F3 0F BC C0", "rep bsf     eax,eax"),
    ("x86-64", Mode::Bits64, "F3 0F 1E FA", "rep nop     edx"),
    ("x86-64", Mode::Bits64, "C5 F8 58 C0", "Unsupported"),
    (
        "x86-64-v2",
        Mode::Bits64,
        "F3 48 0F B8 C0",
        "popcnt      rax,rax",
    ),
    (
        "x86-64-v3",
        Mode::Bits64,
        "F3 0F BD C0",
        "lzcnt       eax,eax",
    ),
    (
        "x86-64-v3",
        Mode::Bits64,
        "C4 E2 7D 58 C0",
        "vpbroadcastd ymm0,xmm0",
    ),
    (
        "x86-64-v3",
        Mode::Bits64,
        "62 F1 7C 48 58 C0",
        "Unsupported",
    ),
    (
        "x86-64-v4",
        Mode::Bits64,
        "62 F1 7C 08 58 C0",
        "vaddps      xmm0,xmm0,xmm0",
    ),
    ("x86-64-v4", Mode::Bits64, "D5 10 50", "Unsupported"),
    // Knights Landing: AVX-512 without VL, but with the 128-bit forms
    // that don't need it.
    (
        "knl",
        Mode::Bits64,
        "62 F1 7C 48 58 C0",
        "vaddps      zmm0,zmm0,zmm0",
    ),
    ("knl", Mode::Bits64, "62 F1 7C 08 58 C0", "Unsupported"),
    (
        "knl",
        Mode::Bits64,
        "62 F1 7C 08 12 C1",
        "vmovhlps    xmm0,xmm0,xmm1",
    ),
    // AVX (VEX.128) and AVX2 (VEX.256) forms of one line.
    (
        "sandybridge",
        Mode::Bits64,
        "C5 F9 FC C0",
        "vpaddb      xmm0,xmm0,xmm0",
    ),
    ("sandybridge", Mode::Bits64, "C5 FD FC C0", "Unsupported"),
    (
        "haswell",
        Mode::Bits64,
        "C5 FD FC C0",
        "vpaddb      ymm0,ymm0,ymm0",
    ),
    // APX: NDD and NF need apx-f-nci-ndd-nf too.
    (
        "x86-64-v4,apx-f",
        Mode::Bits64,
        "62 F4 7C 08 01 C3",
        "{evex} add  ebx,eax",
    ),
    (
        "x86-64-v4,apx-f",
        Mode::Bits64,
        "62 F4 74 18 01 C3",
        "Unsupported",
    ),
    (
        "x86-64-v4,apx-f,apx-f-nci-ndd-nf",
        Mode::Bits64,
        "62 F4 74 18 01 C3",
        "add         ecx,ebx,eax",
    ),
    // VIA PadLock.
    ("pentium4,via", Mode::Bits32, "0F A7 C0", "xstore"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 C0", "rep xstore"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 C8", "xcryptecb"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 D0", "xcryptcbc"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 D8", "xcryptctr"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 E0", "xcryptcfb"),
    ("pentium4,via", Mode::Bits32, "F3 0F A7 E8", "xcryptofb"),
    ("pentium4,via", Mode::Bits32, "F3 0F A6 C0", "montmul"),
    ("pentium4,via", Mode::Bits32, "F3 0F A6 C8", "xsha1"),
    ("pentium4,via", Mode::Bits32, "F3 0F A6 D0", "xsha256"),
    ("pentium4", Mode::Bits32, "F3 0F A7 C8", "Unsupported"),
    // Cyrix.
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 78 00",
        "svdc        tbyte ptr [eax],es",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 79 00",
        "rsdc        es,tbyte ptr [eax]",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 7A 00",
        "svldt       tbyte ptr [eax]",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 7B 00",
        "rsldt       tbyte ptr [eax]",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 7C 00",
        "svts        tbyte ptr [eax]",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 7D 00",
        "rsts        tbyte ptr [eax]",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 36 C0",
        "rdshr       eax",
    ),
    (
        "i486,cyrix-smm",
        Mode::Bits32,
        "0F 37 C0",
        "wrshr       eax",
    ),
    ("i486,cyrix-smint-486", Mode::Bits32, "0F 7E", "smint"),
    ("pentium,cyrix-gx", Mode::Bits32, "0F 38", "smint"),
    ("pentium,cyrix-gx", Mode::Bits32, "0F 39", "dmint"),
    ("pentium,cyrix-gx", Mode::Bits32, "0F 3A", "rdm"),
    ("pentium,cyrix-debug", Mode::Bits32, "0F 3A", "bb0_reset"),
    ("pentium,cyrix-debug", Mode::Bits32, "0F 3B", "bb1_reset"),
    ("pentium,cyrix-debug", Mode::Bits32, "0F 3C", "cpu_write"),
    ("pentium,cyrix-debug", Mode::Bits32, "0F 3D", "cpu_read"),
    // Every feature: where forms conflict, the default's.
    ("all", Mode::Bits64, "0F 05", "syscall"),
    ("all", Mode::Bits32, "60", "pushad"),
    (
        "all",
        Mode::Bits32,
        "0F 10 00",
        "movups      xmm0,xmmword ptr [eax]",
    ),
    ("all", Mode::Bits32, "0F FF C0", "ud0         eax,eax"),
];

#[test]
fn generations() {
    let mut wrong = Vec::new();
    for &(cpu, mode, hex, expected) in GENERATIONS {
        let actual = show(cpu, mode, hex);
        if actual != expected {
            wrong.push(format!(
                "{cpu} {mode:?} {hex}: expected '{expected}', got '{actual}'"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Every form that is off by default decodes on some CPU (one of
/// `GENERATIONS`'s).
#[test]
fn every_form_off_by_default_is_reached() {
    // (By table line: `file:line`.)
    let line = |f: u16| form_origin(f).unwrap().split(' ').next().unwrap();
    let mut reached = std::collections::BTreeSet::new();
    let mut cases: Vec<(&str, Mode, String)> = GENERATIONS
        .iter()
        .map(|&(cpu, mode, hex, _)| (cpu, mode, hex.to_string()))
        .collect();
    // The 8086's conditional jumps at 60-6F are those at 70-7F.
    let i8086 = X86::new(Mode::Bits16, Features::of_model(CpuModel::I8086));
    for op in 0x60..0x70u8 {
        let alias = decode_with(&[op, 5], &i8086).unwrap();
        let jcc = decode(&[op + 0x10, 5], Mode::Bits16).unwrap();
        assert_eq!(format::format(&alias, 0), format::format(&jcc, 0));
        reached.insert(line(alias.form()));
    }
    cases.push(("80386", Mode::Bits32, "0F 12 00".to_string()));
    for (cpu, mode, hex) in &cases {
        let x86 = X86::new(*mode, Features::parse(cpu).unwrap());
        if let Ok(i) = decode_with(&bytes(hex), &x86) {
            reached.insert(line(i.form()));
        }
    }
    let count = u16::try_from(turbonop_x86::form_count()).unwrap();
    let mut missing: Vec<&str> = (0..count)
        .filter(|&f| !turbonop_x86::form_is_default(f) && !reached.contains(line(f)))
        .map(|f| form_origin(f).unwrap())
        .collect();
    missing.dedup();
    assert!(missing.is_empty(), "unreached: {missing:#?}");
}

/// The instructions current CPUs have that the tables didn't.
#[test]
fn newer_instructions() {
    let x64 = |hex: &str| show("all", Mode::Bits64, hex);
    assert_eq!(x64("0F B9 C8"), "ud1         ecx,eax");
    assert_eq!(x64("0F B9 04 24"), "ud1         eax,dword ptr [rsp]");
    assert_eq!(x64("0F FF C0"), "ud0         eax,eax");
    assert_eq!(x64("F1"), "int1");
    assert_eq!(x64("F3 0F 01 FA"), "mcommit");
    assert_eq!(x64("D6"), "Undefined");
    assert_eq!(show("all", Mode::Bits32, "D6"), "salc");
    let i = decode(&bytes("0F B9 C8"), Mode::Bits64).unwrap();
    assert_eq!(i.mnemonic(), Mnemonic::Ud1);
    assert_eq!(i.isa_set(), IsaSet::Ppro);
}

#[test]
fn features() {
    let default = Features::default();
    assert!(default.contains(Feature::Avx512f));
    assert!(default.contains(Feature::I386));
    for f in [
        Feature::I8086Aliases,
        Feature::PopCs,
        Feature::Loadall286,
        Feature::Umov,
        Feature::ViaPadlockRng,
        Feature::CyrixSmm,
    ] {
        assert!(!default.contains(f), "{f:?} is on by default");
        assert!(Features::all().contains(f));
    }
    // What a feature implies comes with it; what implies it goes with it.
    let f = Features::none().with(Feature::Avx2);
    assert!(f.contains(Feature::Sse2) && f.contains(Feature::Avx));
    let g = f.without(Feature::Sse2);
    assert!(!g.contains(Feature::Avx2) && !g.contains(Feature::Sse3));
    assert!(g.contains(Feature::Sse));
    // Names.
    assert_eq!(Feature::from_name("sse4.1"), Some(Feature::Sse4_1));
    assert_eq!(Feature::Sse4_1.name(), "sse4.1");
    assert_eq!(CpuModel::from_name("80286"), Some(CpuModel::I80286));
    assert_eq!(IsaSet::from_name("AVX512F_128"), Some(IsaSet::Avx512f128));
    assert!(CpuModel::all().all(|m| CpuModel::from_name(m.name()) == Some(m)));
    assert!(Feature::all().all(|f| Feature::from_name(f.name()) == Some(f)));
    assert!(IsaSet::all().all(|s| IsaSet::from_name(s.name()) == Some(s)));
    // Parsing: a model, then features in and out.
    let p = Features::parse("x86-64-v2,+avx,-sse4.2").unwrap();
    assert!(
        p.contains(Feature::Popcnt) && !p.contains(Feature::Sse4_2) && !p.contains(Feature::Avx)
    );
    assert_eq!(
        Features::parse("x86-64-v3").unwrap(),
        Features::of_model(CpuModel::X86_64V3)
    );
    assert!(Features::parse("pentium4 bogus").is_err());
    assert_eq!(Features::parse("").unwrap(), Features::default());
    // The psABI's levels nest.
    let levels = [
        CpuModel::X86_64,
        CpuModel::X86_64V2,
        CpuModel::X86_64V3,
        CpuModel::X86_64V4,
    ];
    for w in levels.windows(2) {
        assert!(w[1].features().contains_all(&w[0].features()));
    }
    // Every model's features are closed under implication.
    for m in CpuModel::all() {
        let f = m.features();
        for g in f.iter() {
            assert_eq!(f.with(g), f, "{}: {} implies more", m.name(), g.name());
        }
    }
}

/// An instruction's ISA set is the one decoding checked: what
/// `EncodedInstruction::isa_set` says, over every sample, is supported by
/// the default features.
#[test]
fn isa_set_of_samples_is_supported() {
    let default = Features::default();
    for line in include_str!("../data/access.txt").lines() {
        if line.starts_with('#') {
            continue;
        }
        let (mode, hex) = line.split(" | ").next().unwrap().split_once(' ').unwrap();
        let mode = if mode == "64" {
            Mode::Bits64
        } else {
            Mode::Bits32
        };
        if let Ok(i) = decode(&bytes(hex), mode) {
            assert!(
                default.supports(i.isa_set()),
                "{hex}: {}",
                i.isa_set().name()
            );
            // And without that set's features, it doesn't decode so.
            let x86 = X86::new(mode, Features::none().with(Feature::LongMode));
            if let Ok(j) = decode_with(&bytes(hex), &x86) {
                assert!(
                    x86.features().supports(j.isa_set()),
                    "{hex}: {}",
                    j.isa_set().name()
                );
            }
        }
    }
}

#[test]
fn unsupported_is_not_undefined() {
    let x86 = X86::new(Mode::Bits64, Features::of_model(CpuModel::X86_64));
    assert_eq!(
        decode_with(&bytes("C5 F8 58 C0"), &x86).map(|i| i.mnemonic()),
        Err(DecodeError::Unsupported)
    );
    assert_eq!(
        decode_with(&bytes("0F 0A"), &x86).map(|i| i.mnemonic()),
        Err(DecodeError::Undefined)
    );
}

/// No CPU model makes the decoder panic: pseudo-random bytes in every mode.
#[test]
fn every_model_decodes_without_panicking() {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut data = vec![0u8; 1 << 14];
    for b in &mut data {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        *b = state.to_le_bytes()[3];
    }
    let mut models: Vec<Features> = CpuModel::all().map(Features::of_model).collect();
    models.extend([Features::all(), Features::none(), Features::default()]);
    for features in models {
        for mode in [Mode::Bits16, Mode::Bits32, Mode::Bits64] {
            let x86 = X86::new(mode, features);
            for at in 0..data.len() - 16 {
                if let Ok(i) = decode_with(&data[at..], &x86) {
                    assert!(x86.features().supports(i.isa_set()));
                }
            }
        }
    }
}
