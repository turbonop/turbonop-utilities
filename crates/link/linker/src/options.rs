//! The linker's options: link.exe 14.52's own table of them (the documented
//! and the undocumented), which values each takes, and whether the command
//! line or an object's directives may give it. What each does is in
//! [`crate::config`].

/// Which values an option takes, checked before the option's own rules: what
/// link.exe 14.52 says of `/X`, `/X:` and `/X:value` (probed, each option).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueRule {
    /// One or none; an empty one (`/X:`) is LNK1146.
    Optional,
    /// One or none, and it may be empty.
    MayBeEmpty,
    /// One: none, or an empty one, is LNK1146.
    Needed,
    /// None: one given is LNK4056 and ignored, the option taken.
    Never,
    /// `NO` or none: another is LNK1117.
    OnlyNo,
    /// One, as [`ValueRule::Needed`], which is then LNK4056 and ignored:
    /// `/EXPORTARM64NATIVE` alone.
    NeededUnused,
}

/// Where an option may be given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The command line; a directive is LNK4229.
    CommandLineOnly,
    /// The command line and directives.
    Anywhere,
    /// An object's directives; on the command line, LNK4044.
    DirectiveOnly,
    /// In link.exe's table, and yet refused in both places.
    Nowhere,
}

/// What the table says of an option.
struct Row {
    /// The option.
    option: LinkOption,
    /// Its name, in lower case.
    name: &'static str,
    /// Which values it takes.
    value: ValueRule,
    /// Where it may be given.
    place: Place,
}

macro_rules! options {
    ($($option:ident = $name:literal, $value:ident, $place:ident;)*) => {
        /// An option of the linker.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
        pub enum LinkOption {
            $(#[doc = concat!("`", $name, "`")] $option,)*
        }

        /// Every option, in the order of its name (and of [`LinkOption`]).
        const TABLE: &[Row] = &[$(Row {
            option: LinkOption::$option,
            name: $name,
            value: ValueRule::$value,
            place: Place::$place,
        },)*];
    };
}

// (`time+` and `turbonop` are the two link.exe's table hasn't.)
options! {
    Align = "align", Needed, Anywhere;
    AllowBind = "allowbind", OnlyNo, CommandLineOnly;
    AllowImageSizeOver2Gb = "allowimagesizeover2gb", Never, CommandLineOnly;
    AllowIsolation = "allowisolation", Optional, CommandLineOnly;
    AllPdata = "allpdata", Never, CommandLineOnly;
    AlternateName = "alternatename", Needed, Anywhere;
    AltSourceFiles = "altsourcefiles", Optional, Nowhere;
    AppContainer = "appcontainer", OnlyNo, CommandLineOnly;
    Arm64HazardExist = "arm64hazardexist", Never, CommandLineOnly;
    Arm64HazardFree = "arm64hazardfree", Never, CommandLineOnly;
    Arm64XAggressiveRwDataFold = "arm64xaggressiverwdatafold", Never, CommandLineOnly;
    Arm64XCrossDebug = "arm64xcrossdebug", Never, CommandLineOnly;
    Arm64XCrossResolve = "arm64xcrossresolve", Never, CommandLineOnly;
    Arm64XEmulatorBuild = "arm64xemulatorbuild", Never, CommandLineOnly;
    Arm64XFastForward = "arm64xfastforward", Never, CommandLineOnly;
    Arm64XFoldRwData = "arm64xfoldrwdata", Never, CommandLineOnly;
    Arm64XFunctionPadMinX64 = "arm64xfunctionpadminx64", Needed, CommandLineOnly;
    Arm64XHack = "arm64xhack", Never, CommandLineOnly;
    Arm64XNewChameleonLibFmt = "arm64xnewchameleonlibfmt", Optional, CommandLineOnly;
    Arm64XNoMergeImports = "arm64xnomergeimports", Never, CommandLineOnly;
    Arm64XNoReorderObjs = "arm64xnoreorderobjs", Never, CommandLineOnly;
    Arm64XSameAddress = "arm64xsameaddress", Optional, Nowhere;
    Arm64XUseLegacyFfs = "arm64xuselegacyffs", Optional, CommandLineOnly;
    AssemblyDebug = "assemblydebug", Optional, CommandLineOnly;
    AssemblyLinkResource = "assemblylinkresource", Needed, CommandLineOnly;
    AssemblyModule = "assemblymodule", Needed, Anywhere;
    AssemblyModuleMap = "assemblymodulemap", Needed, CommandLineOnly;
    AssemblyResource = "assemblyresource", Needed, CommandLineOnly;
    Base = "base", Needed, Anywhere;
    BaseRelocClustering = "baserelocclustering", Optional, CommandLineOnly;
    Brepro = "brepro", Never, CommandLineOnly;
    CetCompat = "cetcompat", OnlyNo, CommandLineOnly;
    CetCompatStrict = "cetcompatstrict", Optional, CommandLineOnly;
    CetDynamicApisInProc = "cetdynamicapisinproc", Optional, CommandLineOnly;
    CetIpValidationRelaxed = "cetipvalidationrelaxed", Optional, CommandLineOnly;
    CgThreads = "cgthreads", Needed, CommandLineOnly;
    ClrHeader = "clrheader", Optional, Nowhere;
    ClrImageType = "clrimagetype", Needed, CommandLineOnly;
    ClrLoaderOptimization = "clrloaderoptimization", Needed, Anywhere;
    ClrNetCore = "clrnetcore", Never, Anywhere;
    ClrRvaEntry = "clrrvaentry", Optional, CommandLineOnly;
    ClrSignHash = "clrsignhash", Needed, CommandLineOnly;
    ClrSupportLastError = "clrsupportlasterror", Optional, CommandLineOnly;
    ClrSupportLastErrorDll = "clrsupportlasterrordll", Needed, CommandLineOnly;
    ClrThreadAttribute = "clrthreadattribute", Needed, Anywhere;
    ClrUnmanagedCodeCheck = "clrunmanagedcodecheck", OnlyNo, CommandLineOnly;
    CoffSectToPdbStrm = "coffsecttopdbstrm", Needed, Anywhere;
    CrashOnDiag = "crashondiag", Optional, CommandLineOnly;
    CvtRes = "cvtres", Needed, CommandLineOnly;
    CxxModuleStrongOwnership = "cxxmodulestrongownership", Optional, CommandLineOnly;
    D2 = "d2", Needed, CommandLineOnly;
    Db = "db", Never, CommandLineOnly;
    Debug = "debug", Optional, CommandLineOnly;
    DebugType = "debugtype", Needed, CommandLineOnly;
    DecisionDir = "decisiondir", Needed, CommandLineOnly;
    Def = "def", Needed, CommandLineOnly;
    DefArm64Native = "defarm64native", Optional, CommandLineOnly;
    DefaultLib = "defaultlib", Needed, Anywhere;
    Delay = "delay", Needed, CommandLineOnly;
    DelayLoad = "delayload", Needed, CommandLineOnly;
    DelaySign = "delaysign", OnlyNo, CommandLineOnly;
    DependentLoadFlag = "dependentloadflag", Needed, CommandLineOnly;
    DidatOwnSection = "didatownsection", Never, Anywhere;
    DisallowLib = "disallowlib", Needed, Anywhere;
    DiscardTrack = "discardtrack", Never, CommandLineOnly;
    Dll = "dll", Optional, Anywhere;
    DllRename = "dllrename", Needed, CommandLineOnly;
    Driver = "driver", Optional, CommandLineOnly;
    DynamicBase = "dynamicbase", OnlyNo, CommandLineOnly;
    DynamicDeopt = "dynamicdeopt", Optional, CommandLineOnly;
    DynamicDeoptAllowIcf = "dynamicdeopt-allowicf", Never, CommandLineOnly;
    DynamicDeoptDeoptLink = "dynamicdeopt-deoptlink", Never, CommandLineOnly;
    DynamicValueFixupSym = "dynamicvaluefixupsym", Needed, CommandLineOnly;
    EditAndContinue = "editandcontinue", Optional, Anywhere;
    EmitAsX64Image = "emitasx64image", Optional, CommandLineOnly;
    EmitPogoPhaseInfo = "emitpogophaseinfo", Never, CommandLineOnly;
    EmitToolVersionInfo = "emittoolversioninfo", OnlyNo, CommandLineOnly;
    EmitVolatileMetadata = "emitvolatilemetadata", Optional, CommandLineOnly;
    Enclave = "enclave", Optional, CommandLineOnly;
    EncPadSize = "encpadsize", Needed, Anywhere;
    Entry = "entry", Needed, Anywhere;
    ErrorReport = "errorreport", Optional, CommandLineOnly;
    Etm = "etm", Optional, CommandLineOnly;
    ExpectedOutputSize = "expectedoutputsize", Needed, CommandLineOnly;
    Experimental = "experimental", Needed, CommandLineOnly;
    Export = "export", Needed, Anywhere;
    ExportArm64Native = "exportarm64native", NeededUnused, CommandLineOnly;
    ExportPadMin = "exportpadmin", Optional, CommandLineOnly;
    FailIfMismatch = "failifmismatch", Optional, DirectiveOnly;
    FastFail = "fastfail", Optional, CommandLineOnly;
    FastGenProfile = "fastgenprofile", Optional, CommandLineOnly;
    Fe = "fe", Needed, CommandLineOnly;
    FileAlign = "filealign", Needed, CommandLineOnly;
    Fixed = "fixed", OnlyNo, CommandLineOnly;
    Force = "force", Optional, CommandLineOnly;
    ForceWinmdVersion12 = "forcewinmdversion12", Never, CommandLineOnly;
    FullBuild = "fullbuild", Never, CommandLineOnly;
    FuncOverride = "funcoverride", Optional, CommandLineOnly;
    FuncOverrideDisableFunc = "funcoverridedisablefunc", Needed, CommandLineOnly;
    FuncOverrideEmitCand = "funcoverrideemitcand", Needed, CommandLineOnly;
    FuncOverrideOnCallSites = "funcoverrideoncallsites", Optional, CommandLineOnly;
    FunctionPadMin = "functionpadmin", Optional, CommandLineOnly;
    GenPdbFromScratch = "genpdbfromscratch", Optional, CommandLineOnly;
    GenProfile = "genprofile", Optional, CommandLineOnly;
    Guard = "guard", Needed, CommandLineOnly;
    GuardSym = "guardsym", Needed, Anywhere;
    Heap = "heap", Needed, Anywhere;
    HighEntropyVa = "highentropyva", OnlyNo, CommandLineOnly;
    HotPatchCompatible = "hotpatchcompatible", Optional, Anywhere;
    HybridDefUpgrade = "hybriddefupgrade", Never, Anywhere;
    HybridExportThunks = "hybridexportthunks", Optional, CommandLineOnly;
    HybridUseGuestMachine = "hybriduseguestmachine", Optional, CommandLineOnly;
    IcfSection = "icfsection", Needed, Anywhere;
    IdlOut = "idlout", Needed, CommandLineOnly;
    Ignore = "ignore", Needed, CommandLineOnly;
    IgnoreIdl = "ignoreidl", Never, CommandLineOnly;
    Ilk = "ilk", Needed, CommandLineOnly;
    IltcgWarningOff = "iltcgwarningoff", Optional, CommandLineOnly;
    ImpLib = "implib", Needed, CommandLineOnly;
    ImpThunkAlign = "impthunkalign", Needed, CommandLineOnly;
    Include = "include", Needed, Anywhere;
    IncludeCoffSection = "includecoffsection", Needed, Anywhere;
    Incremental = "incremental", Optional, Anywhere;
    InferAsanLibs = "inferasanlibs", OnlyNo, Anywhere;
    IntegrityCheck = "integritycheck", Never, CommandLineOnly;
    Kernel = "kernel", Never, CommandLineOnly;
    KeyContainer = "keycontainer", Needed, CommandLineOnly;
    KeyFile = "keyfile", Needed, CommandLineOnly;
    LargeAddressAware = "largeaddressaware", OnlyNo, CommandLineOnly;
    Last = "last", Needed, CommandLineOnly;
    LayoutPageSize = "layoutpagesize", Needed, CommandLineOnly;
    LibPath = "libpath", Optional, CommandLineOnly;
    LinkRepro = "linkrepro", MayBeEmpty, CommandLineOnly;
    LinkReproFullPathRsp = "linkreprofullpathrsp", MayBeEmpty, CommandLineOnly;
    LinkReproTarget = "linkreprotarget", MayBeEmpty, CommandLineOnly;
    LowMemory = "lowmemory", Never, CommandLineOnly;
    Ltcg = "ltcg", Optional, CommandLineOnly;
    LtcgAsmList = "ltcgasmlist", Optional, CommandLineOnly;
    LtcgOut = "ltcgout", Needed, CommandLineOnly;
    Machine = "machine", Needed, CommandLineOnly;
    Manifest = "manifest", Optional, CommandLineOnly;
    ManifestDependency = "manifestdependency", Needed, Anywhere;
    ManifestFile = "manifestfile", Needed, CommandLineOnly;
    ManifestInput = "manifestinput", Needed, CommandLineOnly;
    ManifestUac = "manifestuac", Optional, CommandLineOnly;
    Map = "map", Optional, CommandLineOnly;
    MapInfo = "mapinfo", Needed, CommandLineOnly;
    MaxIlkSize = "maxilksize", Needed, CommandLineOnly;
    Merge = "merge", Needed, Anywhere;
    Midl = "midl", Needed, CommandLineOnly;
    MidlExe = "midlexe", Needed, CommandLineOnly;
    MinPdbPathLen = "minpdbpathlen", Needed, CommandLineOnly;
    Mt = "mt", Needed, CommandLineOnly;
    Natvis = "natvis", Needed, CommandLineOnly;
    NoAssembly = "noassembly", Never, CommandLineOnly;
    NoCoffGrpInfo = "nocoffgrpinfo", Never, CommandLineOnly;
    NoComEntry = "nocomentry", Never, Anywhere;
    NoD = "nod", Optional, Anywhere;
    NoDefaultLib = "nodefaultlib", Optional, Anywhere;
    NoEntry = "noentry", Never, CommandLineOnly;
    NoExp = "noexp", Never, CommandLineOnly;
    NoFunctionPadSection = "nofunctionpadsection", Optional, Anywhere;
    NoILinkCoffGrpPad = "noilinkcoffgrppad", Needed, Anywhere;
    NoImpLib = "noimplib", Never, CommandLineOnly;
    NoLinkRepro = "nolinkrepro", Never, CommandLineOnly;
    NoLogo = "nologo", Never, CommandLineOnly;
    NoOnFailRepro = "noonfailrepro", Never, CommandLineOnly;
    NoOptGids = "nooptgids", Never, CommandLineOnly;
    NoOptIdata = "nooptidata", Never, CommandLineOnly;
    NoOptRefBeforeLtcg = "nooptrefbeforeltcg", Never, CommandLineOnly;
    NoOptTls = "noopttls", Never, CommandLineOnly;
    NoVcFeature = "novcfeature", Never, CommandLineOnly;
    NoXdataMerge = "noxdatamerge", Never, CommandLineOnly;
    NxCompat = "nxcompat", OnlyNo, CommandLineOnly;
    ObjMap = "objmap", Needed, CommandLineOnly;
    Odr = "odr", Never, CommandLineOnly;
    OdrIgnoreSameSize = "odrignoresamesize", Never, CommandLineOnly;
    OnFailRepro = "onfailrepro", Needed, CommandLineOnly;
    Opt = "opt", Needed, CommandLineOnly;
    OptIcfByteComp = "opticfbytecomp", Optional, CommandLineOnly;
    Order = "order", Needed, CommandLineOnly;
    OsVersion = "osversion", Needed, CommandLineOnly;
    Out = "out", Needed, Anywhere;
    PchMap = "pchmap", Needed, CommandLineOnly;
    Pdb = "pdb", Needed, CommandLineOnly;
    PdbAltPath = "pdbaltpath", Needed, CommandLineOnly;
    PdbInject = "pdbinject", Needed, CommandLineOnly;
    PdbMap = "pdbmap", Needed, CommandLineOnly;
    PdbPageSize = "pdbpagesize", Needed, CommandLineOnly;
    PdbRpc = "pdbrpc", Optional, CommandLineOnly;
    PdbStripped = "pdbstripped", Optional, CommandLineOnly;
    PdbThreads = "pdbthreads", Needed, CommandLineOnly;
    PreprocessAllModules = "preprocessallmodules", Never, CommandLineOnly;
    Profile = "profile", Never, CommandLineOnly;
    Release = "release", Never, CommandLineOnly;
    ReportNonComdatGuardFunc = "reportnoncomdatguardfunc", Never, CommandLineOnly;
    RetryOnFileOpenFailure = "retryonfileopenfailure", Never, CommandLineOnly;
    SafeSeh = "safeseh", OnlyNo, CommandLineOnly;
    Section = "section", Needed, Anywhere;
    SourceLink = "sourcelink", Needed, CommandLineOnly;
    Stack = "stack", Needed, Anywhere;
    Stub = "stub", Needed, CommandLineOnly;
    Subsystem = "subsystem", Needed, Anywhere;
    SwapRun = "swaprun", Needed, CommandLineOnly;
    ThrowingNew = "throwingnew", Optional, DirectiveOnly;
    Time = "time", OnlyNo, CommandLineOnly;
    TimeDetail = "time+", Optional, CommandLineOnly;
    TlbId = "tlbid", Needed, CommandLineOnly;
    TlbOut = "tlbout", Needed, CommandLineOnly;
    TsAware = "tsaware", OnlyNo, CommandLineOnly;
    Turbonop = "turbonop", Optional, CommandLineOnly;
    UseProfile = "useprofile", Optional, CommandLineOnly;
    Verbose = "verbose", Optional, CommandLineOnly;
    Version = "version", Needed, Anywhere;
    WholeArchive = "wholearchive", Optional, Anywhere;
    Winmd = "winmd", Optional, CommandLineOnly;
    WinmdDelaySign = "winmddelaysign", OnlyNo, CommandLineOnly;
    WinmdFile = "winmdfile", Needed, CommandLineOnly;
    WinmdKeyContainer = "winmdkeycontainer", Needed, CommandLineOnly;
    WinmdKeyFile = "winmdkeyfile", Needed, CommandLineOnly;
    WowA64 = "wowa64", Optional, CommandLineOnly;
    Wx = "wx", Optional, CommandLineOnly;
}

impl LinkOption {
    /// The option named `name`, in any case.
    pub fn named(name: &str) -> Option<LinkOption> {
        let name = name.as_bytes();
        TABLE
            .binary_search_by(|row| {
                let lower = name.iter().map(u8::to_ascii_lowercase);
                row.name.bytes().cmp(lower)
            })
            .ok()
            .map(|i| TABLE[i].option)
    }

    /// Its row of the table.
    fn row(self) -> &'static Row {
        &TABLE[self as usize]
    }

    /// Its name, in lower case.
    pub fn name(self) -> &'static str {
        self.row().name
    }

    /// Which values it takes.
    pub fn value_rule(self) -> ValueRule {
        self.row().value
    }

    /// Where it may be given.
    pub fn place(self) -> Place {
        self.row().place
    }

    /// Whether the command line may give it.
    pub fn on_command_line(self) -> bool {
        matches!(self.place(), Place::CommandLineOnly | Place::Anywhere)
    }

    /// Whether an object's directives may give it.
    pub fn in_directives(self) -> bool {
        matches!(self.place(), Place::DirectiveOnly | Place::Anywhere)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table is in its names' order (they are searched by halves), which
    /// is the options' own.
    #[test]
    fn options_are_in_order() {
        assert!(TABLE.windows(2).all(|w| w[0].name < w[1].name));
        for (i, row) in TABLE.iter().enumerate() {
            assert_eq!(row.option as usize, i, "{}", row.name);
            assert_eq!(row.name, row.name.to_ascii_lowercase());
            assert_eq!(LinkOption::named(row.name), Some(row.option));
        }
    }

    #[test]
    fn options_are_named_in_any_case() {
        assert_eq!(
            LinkOption::named("DefaultLib"),
            Some(LinkOption::DefaultLib)
        );
        assert_eq!(LinkOption::named("TIME+"), Some(LinkOption::TimeDetail));
        for unknown in ["", "ou", "outt", "zz", "\u{f6}ut"] {
            assert_eq!(LinkOption::named(unknown), None, "{unknown}");
        }
    }
}
