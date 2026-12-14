//! What each option does to the configuration.

mod given;
mod image;
mod steps;

use super::problem::OptionProblem;
use super::section_attributes::SectionAttributes;
use super::values::{one_of, pair, pair_of, parse_number, with_default_extension, words};
use super::{
    Config, Debug, Entry, Merge, NoDefaultLib, PdbSource, PdbSourceKind, StrippedPdb, conflicts,
};
use crate::args::Arg;
use crate::diagnostic::Code;
use crate::options::LinkOption;
use given::Given;
use std::path::PathBuf;

/// `/VERBOSE`'s values link.exe 14.52 takes (another, LNK1117).
const VERBOSE_VALUES: &[&str] = &[
    "clr",
    "icf",
    "incr",
    "lib",
    "ref",
    "safeseh",
    "telemetry",
    "unuseddelayload",
    "unusedlibs",
];

/// Reads `args` (and appends to `diags` what to report).
pub fn parse(args: &[Arg], diags: &mut Vec<OptionProblem>) -> Config {
    let mut c = Config {
        words: args.iter().map(ToString::to_string).collect(),
        ..Config::default()
    };
    for a in args {
        match a {
            // (A name of no extension is an object's, as link.exe takes
            // it: `x` is `x.obj`; `x.` is `x`.)
            Arg::Input(path) => c.inputs.push(with_default_extension(path)),
            Arg::Option { name, value, .. } => match name.known() {
                Some(o) if o.on_command_line() => {
                    apply(&mut c, o, value.as_deref(), a, diags);
                }
                // (Unknown, or a directive's only, which link.exe doesn't
                // know here, LNK4044; an empty value, LNK1146.)
                _ if value.as_deref() == Some("") => {
                    diags.push(OptionProblem::Missing(a.to_string()));
                }
                _ => diags.push(OptionProblem::Unknown(a.to_string())),
            },
        }
    }
    // (Its options' words, as the command line has them: its inputs apart,
    // in `inputs`.)
    c.command = crate::identity::ContentHash::of(&[args
        .iter()
        .filter(|a| !matches!(a, Arg::Input(_)))
        .map(|a| format!("{a:?}\n"))
        .collect::<String>()
        .as_bytes()]);
    c.found.option_exports = c.exports.len();
    conflicts::settle(&mut c, args, diags);
    c
}

/// Applies `option`, as `arg` gives it with `value`, to `c` (and appends to
/// `diags` what to report).
pub fn apply(
    c: &mut Config,
    option: LinkOption,
    value: Option<&str>,
    arg: &Arg,
    diags: &mut Vec<OptionProblem>,
) {
    use LinkOption as O;
    let Some(given) = &mut Given::new(option, value, arg, diags) else {
        return;
    };
    let value = given.value;
    if option == O::Manifest {
        c.manifest_given = true;
    }
    match option {
        O::Out => c.out = given.need().map(PathBuf::from),
        O::Machine => image::machine(c, given),
        // (`/DLL` takes no value: `/DLL:YES` is LNK1117.)
        O::Dll if value.is_some() => given.bad(),
        O::Dll => c.dll = true,
        // (Either undoes the other: the last given counts.)
        O::Entry => {
            if let Some(name) = given.need() {
                c.entry = Entry::Named(name);
            }
        }
        O::NoEntry => c.entry = Entry::None,
        O::Subsystem => image::subsystem(c, given),
        O::OsVersion | O::Version => image::version(c, given),
        O::Base => image::base(c, given),
        O::Fixed => given.flag(&mut c.fixed),
        O::DynamicBase => given.flag(&mut c.dynamic_base),
        O::NxCompat => given.flag(&mut c.nx_compat),
        O::HighEntropyVa => given.flag(&mut c.high_entropy_va),
        O::LargeAddressAware => given.flag(&mut c.large_address_aware),
        O::TsAware => given.flag(&mut c.ts_aware),
        O::AppContainer => given.flag(&mut c.app_container),
        O::HotPatchCompatible => given.flag(&mut c.hot_patch_compatible),
        O::CetCompat => given.flag(&mut c.cet_compat),
        O::CetCompatStrict => given.flag(&mut c.cet_compat_strict),
        O::CetDynamicApisInProc => given.flag(&mut c.cet_dynamic_apis_in_proc),
        O::CetIpValidationRelaxed => given.flag(&mut c.cet_ip_validation_relaxed),
        O::AllowBind => given.flag(&mut c.allow_bind),
        O::AllowIsolation => given.flag(&mut c.allow_isolation),
        O::IntegrityCheck => given.flag(&mut c.integrity_check),
        O::Guard => image::guard(c, given),
        O::Stack | O::Heap => image::reserve_and_commit(c, given),
        O::Align | O::FileAlign => image::alignment(c, given),
        // (No value: nothing, as link.exe.)
        O::LibPath => {
            if let Some(v) = value {
                c.lib_paths.push(v.into());
            }
        }
        O::DefaultLib => {
            if let Some(v) = given.need() {
                c.default_libs.push(v);
            }
        }
        O::NoDefaultLib | O::NoD => match value {
            None | Some("") => c.no_default_lib = NoDefaultLib::All,
            Some(v) => match &mut c.no_default_lib {
                NoDefaultLib::All => {}
                NoDefaultLib::These(list) => list.push(v.to_ascii_lowercase()),
                n @ NoDefaultLib::None => {
                    *n = NoDefaultLib::These(vec![v.to_ascii_lowercase()]);
                }
            },
        },
        O::Include => {
            if let Some(v) = given.need() {
                c.includes.push(v);
            }
        }
        O::AlternateName if value.is_some_and(|v| v.contains(',')) => given.bad(),
        O::AlternateName => match value.and_then(pair_of) {
            Some((from, to)) => c.add_alternate_name(from, to),
            None => given.bad(),
        },
        O::Merge => match value.and_then(pair) {
            Some((from, into)) => c.merges.push(Merge {
                from,
                into,
                by: None,
            }),
            None => given.bad(),
        },
        // (`/SECTION:name,attributes`: no attributes, or ones it can't
        // read, LNK1117.)
        O::Section => match value
            .filter(|v| v.contains(','))
            .map(SectionAttributes::parse)
        {
            Some(Ok(s)) => c.sections.push(s),
            Some(Err(_)) | None => given.bad(),
        },
        O::Export => steps::export(c, given),
        O::Def => c.def = given.need().map(PathBuf::from),
        // (After /NOIMPLIB, it asks for the library again.)
        O::ImpLib => {
            c.implib = given.need().map(PathBuf::from);
            c.no_implib = false;
        }
        O::NoImpLib => c.no_implib = true,
        O::NoExp => c.no_exp = true,
        O::Opt => steps::opt(c, given),
        O::Debug => match value.map(str::to_ascii_lowercase).as_deref() {
            None | Some("full") => c.debug = Debug::Full,
            Some("fastlink") => {
                c.debug = Debug::FastLink;
                given.push(OptionProblem::warning(
                    Code::NO_FASTLINK,
                    "/DEBUG:FASTLINK isn't available; linking with /DEBUG:FULL",
                ));
            }
            Some("none") => c.debug = Debug::None,
            Some("ctypes" | "pdbmap") => given.push(OptionProblem::Ignored(given.text())),
            Some(_) => given.bad(),
        },
        O::DebugType => {
            for p in given.need().unwrap_or_default().split(',') {
                match p.to_ascii_lowercase().as_str() {
                    "cv" => {}
                    "pdata" => c.debug_pdata = true,
                    "fixup" => c.debug_fixup = true,
                    _ => given.bad(),
                }
            }
        }
        O::Pdb => c.pdb = given.need().map(PathBuf::from),
        O::Ilk => c.ilk = given.need().map(PathBuf::from),
        O::PdbAltPath => c.pdb_alt_path = given.need(),
        O::PdbStripped => {
            c.pdb_stripped = Some(match value {
                Some(path) => StrippedPdb::At(path.into()),
                None => StrippedPdb::BesidePdb,
            });
        }
        O::Natvis | O::SourceLink => {
            if let Some(v) = given.need() {
                c.pdb_sources.push(PdbSource {
                    kind: if option == O::Natvis {
                        PdbSourceKind::Natvis
                    } else {
                        PdbSourceKind::SourceLink
                    },
                    path: v.into(),
                });
            }
        }
        O::Map => c.map = Some(value.filter(|v| !v.is_empty()).map(PathBuf::from)),
        // (Not older link.exes' `LINES` and `FIXUPS`.)
        O::MapInfo => {
            for word in words(value) {
                match word.as_str() {
                    "exports" => c.map_exports = true,
                    "pdata" => c.map_pdata = true,
                    _ => return given.bad(),
                }
            }
        }
        O::Order => match value.and_then(|v| v.strip_prefix('@')) {
            Some(f) if !f.is_empty() => c.order = Some(f.into()),
            _ => given.bad(),
        },
        O::DelayLoad => {
            if let Some(v) = given.need() {
                c.delay_load.push(v);
            }
        }
        O::Delay => {
            for word in words(value) {
                match word.as_str() {
                    "unload" => c.delay_unload = true,
                    "nobind" => c.delay_nobind = true,
                    _ => return given.bad(),
                }
            }
        }
        // (A list: LNK1117; a number not 16 bits, LNK1147.)
        O::DependentLoadFlag => match value {
            Some(v) if v.contains(',') => given.bad(),
            v => match v.and_then(parse_number).and_then(|n| u16::try_from(n).ok()) {
                Some(n) => c.dependent_load_flag = Some(n),
                None => given.bad_number(),
            },
        },
        O::ExportPadMin | O::FunctionPadMin => image::padding(c, given),
        O::EmitVolatileMetadata => given.flag(&mut c.emit_volatile_metadata),
        O::EmitToolVersionInfo => given.flag(&mut c.tool_version_info),
        O::EmitPogoPhaseInfo | O::NoCoffGrpInfo => c.coff_group_info = false,
        O::NoVcFeature => c.vc_feature = false,
        O::FastFail => given.flag(&mut c.fast_fail),
        // (Its one value: MAPFILE.)
        O::PdbInject => match value {
            Some(v) if v.eq_ignore_ascii_case("mapfile") => c.pdb_inject_map = true,
            _ => given.bad(),
        },
        O::SafeSeh => given.flag(&mut c.safe_seh),
        O::Stub => c.stub = given.need().map(PathBuf::from),
        O::SwapRun => {
            for word in words(value) {
                match word.as_str() {
                    "cd" => c.swap_run_cd = true,
                    "net" => c.swap_run_net = true,
                    _ => return given.bad(),
                }
            }
        }
        O::Release => {
            given.no_value();
            c.release = true;
        }
        O::Brepro => c.repro = true,
        // (A `,` in the name: LNK1117.)
        O::WholeArchive if value.is_some_and(|v| v.contains(',')) => given.bad(),
        O::WholeArchive => c.whole_archive.push(value.map(str::to_owned)),
        O::Force => steps::force(c, given),
        // (Nothing is ever sent.)
        O::ErrorReport if value.is_none() => {}
        O::ErrorReport => {
            let known = ["none", "prompt", "queue", "send"];
            if !words(value).iter().all(|w| known.contains(&w.as_str())) {
                given.bad();
            }
        }
        O::Manifest => steps::manifest(c, given),
        O::ManifestUac => match value {
            None => c.manifest_uac = Some(Some(String::new())),
            Some(v) if v.eq_ignore_ascii_case("no") => c.manifest_uac = Some(None),
            Some(v) => c.manifest_uac = Some(Some(v.to_owned())),
        },
        O::ManifestDependency => {
            if let Some(v) = given.need() {
                c.manifest_dependencies.push(v);
            }
        }
        O::ManifestFile => c.manifest_file = given.need().map(PathBuf::from),
        // (A list: LNK1117.)
        O::ManifestInput => match given.need() {
            Some(v) if v.contains(',') => given.bad(),
            Some(v) => c.manifest_inputs.push(v.into()),
            None => {}
        },
        O::FailIfMismatch => match value.and_then(pair) {
            Some(p) => c.fail_if_mismatch.push(p),
            None => given.bad(),
        },
        O::Wx | O::Ignore if value.is_some_and(|v| v.contains('=')) => given.bad(),
        O::Wx => steps::warnings_as_errors(c, given),
        O::Ignore => c
            .ignore_warnings
            .extend(steps::warnings(given).unwrap_or_default()),
        O::NoLogo => {
            given.no_value();
            c.no_logo = true;
        }
        // (Its values link.exe takes, each of a list; another, LNK1117.)
        O::Verbose => {
            let known = |w: &str| VERBOSE_VALUES.contains(&w.to_ascii_lowercase().as_str());
            if value.is_some_and(|v| !v.split(',').all(known)) {
                return given.bad();
            }
            c.verbose = true;
        }
        O::Time => c.time = value.is_none(),
        O::TimeDetail => {
            c.time = true;
            c.time_detail = true;
        }
        O::Turbonop => match value.map(|v| c.turbonop.apply(v)) {
            Some(Ok(())) => {}
            _ => given.bad(),
        },
        O::Ltcg | O::LtcgOut | O::UseProfile | O::GenProfile | O::FastGenProfile => {
            steps::ltcg(c, given);
        }
        // (The back end writes it beside the objects' sources' names: in the
        // current directory.)
        O::LtcgAsmList if value.is_none() => c.back_end_switches.push("-FAa".to_owned()),
        O::LtcgAsmList => given.bad(),
        // (The link is incremental all the same.)
        O::Incremental if one_of(value, &["yes"]) => {
            c.incremental = Some(true);
            given.push(OptionProblem::warning(
                Code::OLD_OPTION,
                "'/INCREMENTAL:YES' is out of date: '/INCREMENTAL' says the same",
            ));
        }
        O::Incremental => given.flag(&mut c.incremental),
        O::Driver => image::driver(c, given),
        O::Kernel => {
            c.kernel = true;
        }
        // (Ignored for a native image, but their values checked: LNK1117.)
        O::ClrThreadAttribute if !one_of(value, &["mta", "sta", "none"]) => given.bad(),
        O::ClrLoaderOptimization if !one_of(value, &["sd", "md", "mdh", "none"]) => given.bad(),
        O::ClrSupportLastError if value.is_some() && !one_of(value, &["no", "systemdll"]) => {
            given.bad();
        }
        // (What a native image isn't, refused once the inputs are read.)
        O::ClrImageType => match value {
            Some(v) if one_of(value, &["pure", "safe", "safe32bitpreferred"]) => {
                c.managed_image = Some(v.to_owned());
            }
            _ if one_of(value, &["ijw"]) => c.managed_image = None,
            _ => given.bad(),
        },
        O::ThrowingNew => c.throwing_new = true,
        O::ClrNetCore => c.clr_net_core = true,
        // (No value: an option link.exe doesn't know, LNK4044. An empty
        // one: `/LINKREPRO`'s LNK4046, the option ignored;
        // `/LINKREPROTARGET`'s, nothing; `/LINKREPROFULLPATHRSP`'s, the
        // current directory to write to, LNK1104.)
        O::LinkRepro | O::LinkReproTarget | O::LinkReproFullPathRsp if value.is_none() => {
            given.push(OptionProblem::Unknown(given.text()));
        }
        O::LinkRepro if value == Some("") => given.push(OptionProblem::warning(
            Code::EMPTY_REPRO_VARIABLE,
            "LINK_REPRO is empty, so no repro case is made",
        )),
        O::LinkReproTarget if value == Some("") => {}
        O::LinkReproFullPathRsp if value == Some("") => {
            let here = std::env::current_dir().unwrap_or_default();
            given.push(OptionProblem::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}'", here.display()),
            ));
        }
        O::LinkRepro => c.link_repro = given.need().map(PathBuf::from),
        O::LinkReproTarget => c.link_repro_target = given.need(),
        O::LinkReproFullPathRsp => c.link_repro_full_path_rsp = given.need().map(PathBuf::from),
        O::NoLinkRepro => c.no_link_repro = true,
        // (What link.exe adds to the command line it links again with to
        // make `/ONFAILREPRO`'s case.)
        O::NoOnFailRepro => c.no_on_fail_repro = true,
        O::OnFailRepro => match value {
            Some(v) if !v.is_empty() => c.on_fail_repro = Some(PathBuf::from(v)),
            _ => given.push(OptionProblem::error(
                Code::MISSING_VALUE,
                format!("a value is missing for option '/{}'", given.name()),
            )),
        },
        O::PdbMap => match value.and_then(|v| v.split_once('=')) {
            Some((from, to)) if !from.is_empty() && !to.is_empty() => {
                c.pdb_maps.push((from.to_owned(), PathBuf::from(to)));
            }
            _ => given.bad(),
        },
        O::Profile => {
            // Keeps relocations and a full PDB for profilers: /FIXED:NO
            // (see `Config::fixed`), /DEBUG, /INCREMENTAL:NO, and /OPT:REF
            // and /OPT:NOICF unless given otherwise.
            if c.debug == Debug::None {
                c.debug = Debug::Full;
            }
            c.profile = true;
        }
        // Directives that only check or note (handled by the link: kept
        // for it to see).
        O::DisallowLib => {
            if let Some(v) = given.need() {
                c.disallow_libs.push(v);
            }
        }
        // (`name,S`: link.exe takes no other letter, LNK1117.)
        O::GuardSym => match value.map(|v| v.rsplit_once(',')) {
            Some(Some((symbol, "S"))) if !symbol.is_empty() => {
                c.guard_symbols.push(symbol.to_owned());
            }
            Some(_) => given.push(OptionProblem::Bad(format!(
                "syntax error in option '{}'",
                given.text().trim_start_matches(['/', '-'])
            ))),
            None => {}
        },
        O::InferAsanLibs => {}
        // (`:NO`, the default: nothing to do. `/WINMD` and `/WINMD:ONLY`
        // aren't done; another value, LNK1117.)
        O::Winmd | O::WinmdDelaySign if value.is_some_and(|v| v.eq_ignore_ascii_case("no")) => {}
        O::Winmd if value.is_some_and(|v| !v.eq_ignore_ascii_case("only")) => given.bad(),
        O::TlbId | O::CgThreads | O::PdbPageSize | O::PdbThreads => steps::checked_number(c, given),
        O::D2 => (c.back_end_switches).extend(
            value
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned),
        ),
        // (Nothing to a native user-mode image: managed code, link.exe's
        // own machinery, its tools' switches.)
        O::AssemblyDebug
        | O::AssemblyLinkResource
        | O::AssemblyModule
        | O::AssemblyResource
        | O::ClrLoaderOptimization
        | O::ClrSupportLastError
        | O::ClrThreadAttribute
        | O::ClrUnmanagedCodeCheck
        | O::DelaySign
        | O::EditAndContinue
        | O::Experimental
        | O::IdlOut
        | O::IgnoreIdl
        | O::IltcgWarningOff
        | O::KeyContainer
        | O::KeyFile
        | O::LowMemory
        | O::Midl
        | O::NoAssembly
        | O::TlbOut => given.push(OptionProblem::Ignored(given.text())),
        // (Their number checked: LNK1147.)
        O::Arm64XFunctionPadMinX64
        | O::EncPadSize
        | O::ExpectedOutputSize
        | O::ImpThunkAlign
        | O::LayoutPageSize
        | O::MaxIlkSize
        | O::MinPdbPathLen
            if value.is_some_and(|v| {
                parse_number(v.split(',').next().unwrap_or_default()).is_none()
            }) =>
        {
            given.bad_number();
        }
        O::Arm64XFunctionPadMinX64
        | O::EncPadSize
        | O::ExpectedOutputSize
        | O::ImpThunkAlign
        | O::LayoutPageSize
        | O::MaxIlkSize
        | O::MinPdbPathLen
        | O::AllowImageSizeOver2Gb
        | O::AllPdata
        | O::AltSourceFiles
        | O::Arm64HazardExist
        | O::Arm64HazardFree
        | O::Arm64XAggressiveRwDataFold
        | O::Arm64XCrossDebug
        | O::Arm64XCrossResolve
        | O::Arm64XEmulatorBuild
        | O::Arm64XFastForward
        | O::Arm64XFoldRwData
        | O::Arm64XHack
        | O::Arm64XNewChameleonLibFmt
        | O::Arm64XNoMergeImports
        | O::Arm64XNoReorderObjs
        | O::Arm64XSameAddress
        | O::Arm64XUseLegacyFfs
        | O::AssemblyModuleMap
        | O::BaseRelocClustering
        | O::ClrHeader
        | O::ClrRvaEntry
        | O::ClrSignHash
        | O::ClrSupportLastErrorDll
        | O::CoffSectToPdbStrm
        | O::CrashOnDiag
        | O::CvtRes
        | O::CxxModuleStrongOwnership
        | O::Db
        | O::DecisionDir
        | O::DefArm64Native
        | O::DidatOwnSection
        | O::DiscardTrack
        | O::DllRename
        | O::DynamicDeopt
        | O::DynamicDeoptAllowIcf
        | O::DynamicDeoptDeoptLink
        | O::DynamicValueFixupSym
        | O::EmitAsX64Image
        | O::Enclave
        | O::Etm
        | O::ExportArm64Native
        | O::Fe
        | O::ForceWinmdVersion12
        | O::FullBuild
        | O::FuncOverride
        | O::FuncOverrideDisableFunc
        | O::FuncOverrideEmitCand
        | O::FuncOverrideOnCallSites
        | O::GenPdbFromScratch
        | O::HybridDefUpgrade
        | O::HybridExportThunks
        | O::HybridUseGuestMachine
        | O::IcfSection
        | O::IncludeCoffSection
        | O::Last
        | O::MidlExe
        | O::Mt
        | O::NoComEntry
        | O::NoFunctionPadSection
        | O::NoILinkCoffGrpPad
        | O::NoOptGids
        | O::NoOptIdata
        | O::NoOptRefBeforeLtcg
        | O::NoOptTls
        | O::NoXdataMerge
        | O::ObjMap
        | O::Odr
        | O::OdrIgnoreSameSize
        | O::OptIcfByteComp
        | O::PchMap
        | O::PdbRpc
        | O::PreprocessAllModules
        | O::ReportNonComdatGuardFunc
        | O::RetryOnFileOpenFailure
        | O::Winmd
        | O::WinmdDelaySign
        | O::WinmdFile
        | O::WinmdKeyContainer
        | O::WinmdKeyFile
        | O::WowA64 => given.push(OptionProblem::NotYet(given.text())),
    }
}
