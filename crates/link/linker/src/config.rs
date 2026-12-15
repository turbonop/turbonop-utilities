//! What the command line asks for ([`Config`]), from its words
//! ([`crate::args`]), with `link.exe`'s defaults, and the diagnostics
//! `link.exe` would give for them.
//!
//! Every option `link.exe` knows is known here (its option table, from
//! the 14.52 tools, is [`crate::options`]): an option turbonop-link doesn't implement
//! yet is reported as such ([`OptionProblem::NotYet`]), never mistaken for a
//! misspelling, which `link.exe` ignores with LNK4044.

mod apply;
mod conflicts;
mod export;
mod machine;
mod problem;
mod section_attributes;
mod subsystem;
#[cfg(test)]
mod tests;
mod values;

pub use apply::{apply, parse};
pub use export::Export;
pub use machine::{Machine, machine_name};
pub use problem::{OptionProblem, alignment_past_a_page};
pub use section_attributes::{SectionAlign, SectionAttributes};
pub use subsystem::{Subsystem, WINDOWS_8};
pub use values::parse_number;

use crate::diagnostic::{Code, Diagnostic};
use std::path::{Path, PathBuf};

/// What sections are aligned to in the file by default.
const FILE_ALIGNMENT: u32 = 0x200;

/// What an EFI ROM image's are.
const EFI_ROM_FILE_ALIGNMENT: u32 = 0x10;

/// What an x86 EFI ROM image's sections are aligned to in memory.
const EFI_ROM_X86_SECTION_ALIGNMENT: u32 = 0x40;

/// Where a 64-bit EXE is based by default.
const EXE_BASE_64: u64 = 0x1_4000_0000;

/// Where a 64-bit DLL is based by default.
const DLL_BASE_64: u64 = 0x1_8000_0000;

/// Where a 32-bit EXE is based by default, and an x64 EXE that isn't large
/// address aware.
const EXE_BASE_32: u64 = 0x40_0000;

/// Where a 32-bit DLL is based by default.
const DLL_BASE_32: u64 = 0x1000_0000;

/// What the stack and the heap reserve by default (`/STACK`, `/HEAP`, a
/// `.def` file's `STACKSIZE` and `HEAPSIZE`): 1 MB.
pub const DEFAULT_RESERVE: u64 = 0x10_0000;

/// `/DEBUG`'s kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Debug {
    /// No PDB (no `/DEBUG`, or `/DEBUG:NONE`).
    None,
    /// `/DEBUG` or `/DEBUG:FULL`: a PDB with everything.
    Full,
    /// `/DEBUG:FASTLINK`: a PDB that refers to the objects' debug
    /// information (turbonop-link writes a full one instead, which is as
    /// fast for it: see `docs/turbonop-link-speed.md`).
    FastLink,
}

/// `/DEFAULTLIB`'s and `/NODEFAULTLIB`'s effect.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum NoDefaultLib {
    /// Default libraries are searched.
    #[default]
    None,
    /// `/NODEFAULTLIB` alone: none are.
    All,
    /// `/NODEFAULTLIB:name`: these aren't (lower case, as named).
    These(Vec<String>),
}

/// `/DRIVER`'s flags.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Driver {
    /// `WDM`: `IMAGE_DLLCHARACTERISTICS_WDM_DRIVER`, and the OS and
    /// subsystem versions 1.10 unless given.
    pub wdm: bool,
    /// `UPONLY`: `IMAGE_FILE_UP_SYSTEM_ONLY`.
    pub up_only: bool,
}

/// `/MANIFEST`'s choice.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Manifest {
    /// No manifest (`/MANIFEST:NO`, the default).
    No,
    /// `/MANIFEST`: written beside the image.
    SideBySide,
    /// `/MANIFEST:EMBED[,ID=n]`: a resource of the image.
    Embed {
        /// The resource's ID (1 for an EXE, 2 for a DLL, by default).
        id: Option<u16>,
    },
}

/// turbonop-link's own options, `/TURBONOP:<setting>` (turbonop-link reads
/// no environment variables but those link.exe reads):
///
/// | Setting | Means |
/// |---|---|
/// | `c2=<path>` | the LTCG back end (`c2.dll`), in place of the one found beside `link.exe` or `cl.exe` on `PATH` |
/// | `in-process` | link in this process (no worker process: for debugging) |
/// | `threads=<n>` | how many threads (default: every processor; 1 links on one) |
/// | `ltcg-keep=<path>` | write the LTCG back end's object there, as linked (for study) |
/// | `ltcg-keep-raw=<path>` | ... as the back end gave it, before its sections are put in link.exe's order |
/// | `worker` | (internal: the worker process's mark) |
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Turbonop {
    /// `c2=<path>`.
    pub c2: Option<PathBuf>,
    /// `in-process`.
    pub in_process: bool,
    /// `threads=<n>`.
    pub threads: Option<usize>,
    /// `ltcg-keep=<path>`.
    pub ltcg_keep: Option<PathBuf>,
    /// `ltcg-keep-raw=<path>`.
    pub ltcg_keep_raw: Option<PathBuf>,
    /// `worker`.
    pub worker: bool,
    /// `incremental`: a full link in the incremental layout (see
    /// docs/turbonop-link-incremental.md): the sections link.exe keeps apart
    /// in an incremental image (.idata, .didat, .00cfg, .tls) not merged,
    /// and room after each contribution of code and data. No folding.
    incremental: bool,
    /// `slack=N`: with `incremental`, the room after each contribution, in
    /// percent of its size (an option to measure, not a decision).
    pub slack: Option<u32>,
    /// `slack-in=.text,.data,...` (or `+`): with `incremental`, the groups (by name
    /// before any `$`) that get room after each contribution (an option to
    /// measure; by default .text, .data, .rdata and .bss).
    pub slack_in: Option<Vec<String>>,
    /// `tail=N`: with `incremental`, the room at the end of each section of
    /// plain code and data (and `.pdata`), in percent of its size: where a
    /// patch puts what grew or is new (10 by default).
    pub tail: Option<u32>,
    /// `patch` / `no-patch`: with `incremental`, whether a relink a patch
    /// relink can do is done so (the changed objects alone linked, the
    /// image and the PDB patched, without the link's resolution or
    /// layout), or a pinned one. By default it is.
    pub patch: Option<bool>,
}

impl Turbonop {
    /// Whether a relink a patch relink can do is done so (see
    /// [`Turbonop::patch`]).
    pub fn patches(&self) -> bool {
        self.patch.unwrap_or(true)
    }

    /// Applies one setting (`name[=value]`, the name in any case).
    pub fn apply(&mut self, setting: &str) -> Result<(), String> {
        let (name, value) = match setting.split_once('=') {
            Some((n, v)) => (n.to_ascii_lowercase(), Some(v)),
            None => (setting.to_ascii_lowercase(), None),
        };
        let path = |v: Option<&str>| match v {
            Some(v) if !v.is_empty() => Ok(PathBuf::from(v)),
            _ => Err(format!("{name} needs a path")),
        };
        match (name.as_str(), value) {
            ("c2", v) => self.c2 = Some(path(v)?),
            ("in-process", None) => self.in_process = true,
            ("threads", Some(v)) => {
                self.threads = Some(
                    v.parse()
                        .ok()
                        .filter(|&n| n > 0)
                        .ok_or("threads needs a number")?,
                );
            }
            ("ltcg-keep", v) => self.ltcg_keep = Some(path(v)?),
            ("ltcg-keep-raw", v) => self.ltcg_keep_raw = Some(path(v)?),
            ("worker", None) => self.worker = true,
            ("incremental", None) => self.incremental = true,
            ("patch", None) => self.patch = Some(true),
            ("no-patch", None) => self.patch = Some(false),
            ("slack-in", Some(v)) => {
                // (Separated by commas, or by `+`: a batch file's arguments
                // split at commas.)
                self.slack_in = Some(v.split([',', '+']).map(|g| g.trim().to_owned()).collect());
            }
            ("tail", Some(v)) => {
                self.tail = Some(v.parse().map_err(|_| "tail needs a percentage")?);
            }
            ("slack", Some(v)) => {
                self.slack = Some(v.parse().map_err(|_| "slack needs a percentage")?);
            }
            _ => return Err(format!("no setting '{setting}'")),
        }
        Ok(())
    }
}

/// `/PDBSTRIPPED`: where the PDB without private symbols goes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StrippedPdb {
    /// No name given: beside the PDB (`x.pdb`'s is `x.stripped.pdb`).
    BesidePdb,
    /// The path given.
    At(PathBuf),
}

/// A file the command line puts in the PDB.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PdbSource {
    /// What it is.
    pub kind: PdbSourceKind,
    /// Where it is.
    pub path: PathBuf,
}

/// What a [`PdbSource`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PdbSourceKind {
    /// `/NATVIS`: how a debugger shows types.
    Natvis,
    /// `/SOURCELINK`: where a debugger finds the sources.
    SourceLink,
}

/// Where the image starts.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Entry {
    /// No option: the C run-time library's function for the subsystem.
    Inferred,
    /// `/NOENTRY`: nowhere.
    None,
    /// `/ENTRY`: this function, as named there.
    Named(String),
}

/// A `/MERGE`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Merge {
    /// The section merged.
    pub from: String,
    /// The section it is merged into.
    pub into: String,
    /// The object whose directive gave it (none: the command line).
    pub by: Option<String>,
}

/// What a command line asks for.
#[derive(Clone, Debug)]
pub struct Config {
    /// The inputs, in order (objects, libraries, `.res`, ...).
    pub inputs: Vec<String>,
    /// `/OUT`.
    pub out: Option<PathBuf>,
    /// `/MACHINE`.
    pub machine: Option<Machine>,
    /// `/DLL`.
    pub dll: bool,
    /// `/ENTRY` or `/NOENTRY`.
    pub entry: Entry,
    /// `/SUBSYSTEM`.
    pub subsystem: Option<Subsystem>,
    /// `/SUBSYSTEM:x,major.minor`'s version.
    pub subsystem_version: Option<(u16, u16)>,
    /// That version as given (`4.0`), for LNK4010.
    pub subsystem_version_text: Option<String>,
    /// `/OSVERSION`.
    pub os_version: Option<(u16, u16)>,
    /// `/VERSION`.
    pub version: (u16, u16),
    /// `/BASE`.
    pub base: Option<u64>,
    /// `/BASE:address,size`'s size (or the base file's): the image's
    /// largest (LNK4013 past it).
    pub base_max: Option<u64>,
    /// `/BASE:@file,key`: the file of bases (`key address [size]` lines,
    /// `;` comments) and the key, looked up when the link starts.
    pub base_file: Option<(PathBuf, String)>,
    /// `/FIXED` (no relocations), as given; `None`: not given (see
    /// [`Config::fixed`]).
    pub fixed: Option<bool>,
    /// `/DYNAMICBASE` (ASLR), as given; `None`: not given (see
    /// [`Config::dynamic_base`]).
    pub dynamic_base: Option<bool>,
    /// `/NXCOMPAT`, as given; `None`: not given (see
    /// [`Config::nx_compat`]).
    pub nx_compat: Option<bool>,
    /// `/HIGHENTROPYVA`; `None`: the default (on for 64-bit images, with
    /// `/DYNAMICBASE` or without).
    pub high_entropy_va: Option<bool>,
    /// `/LARGEADDRESSAWARE`; `None`: the default (on for 64-bit images).
    pub large_address_aware: Option<bool>,
    /// `/TSAWARE`; `None`: the default (on for EXEs).
    pub ts_aware: Option<bool>,
    /// `/APPCONTAINER`.
    pub app_container: bool,
    /// `/HOTPATCHCOMPATIBLE`.
    pub hot_patch_compatible: bool,
    /// `/CETCOMPAT`.
    pub cet_compat: bool,
    /// `/CETCOMPATSTRICT`.
    pub cet_compat_strict: bool,
    /// `/CETDYNAMICAPISINPROC`.
    pub cet_dynamic_apis_in_proc: bool,
    /// `/CETIPVALIDATIONRELAXED`.
    pub cet_ip_validation_relaxed: bool,
    /// `/GUARD:CF`.
    pub guard_cf: bool,
    /// `/GUARD:EHCONT`.
    pub guard_ehcont: bool,
    /// `/GUARD:LONGJMP`, the long-jump table, which `/GUARD:CF` gives too
    /// (until `/GUARD:NOLONGJMP`).
    pub guard_longjmp: bool,
    /// `/GUARD:MEMCPY`: guarded memcpy (`__guard_flags`' 0x02000000).
    pub guard_memcpy: bool,
    /// `/GUARDSYM:name,S` (a directive: the CRT's `__C_specific_handler`):
    /// functions whose guard metadata says "suppressed" (flag 1).
    pub guard_symbols: Vec<String>,
    /// `/ALLOWBIND`; `false`: `NO_BIND`.
    pub allow_bind: bool,
    /// `/ALLOWISOLATION`; `false`: `NO_ISOLATION`.
    pub allow_isolation: bool,
    /// `/INTEGRITYCHECK`.
    pub integrity_check: bool,
    /// `/STACK`: reserve, and commit if given.
    pub stack: (u64, Option<u64>),
    /// Whether `/STACK` was given: a `.def`'s `STACKSIZE` then counts for
    /// nothing.
    pub stack_given: bool,
    /// `/HEAP`: reserve, and commit if given.
    pub heap: (u64, Option<u64>),
    /// Whether `/HEAP` was given (a `.def`'s `HEAPSIZE` then for nothing).
    pub heap_given: bool,
    /// `/ALIGN`: section alignment.
    pub align: Option<u32>,
    /// `/FILEALIGN`.
    pub file_align: Option<u32>,
    /// `/LIBPATH`s, in order (before the `LIB` variable's).
    pub lib_paths: Vec<PathBuf>,
    /// `/DEFAULTLIB`s, in order.
    pub default_libs: Vec<String>,
    /// `/NODEFAULTLIB`.
    pub no_default_lib: NoDefaultLib,
    /// `/DISALLOWLIB`s, as written: libraries the link shouldn't use (a
    /// CRT's objects name the CRTs they can't be mixed with).
    pub disallow_libs: Vec<String>,
    /// `/INCLUDE`s: symbols to keep (and to pull from libraries).
    pub includes: Vec<String>,
    /// `/ALTERNATENAME:from=to`: each pair once, in the order first given.
    pub alternate_names: Vec<(String, String)>,
    /// [`Self::alternate_names`] by their pairs' hashes (the first of each
    /// hash): a pair given again (as C++/WinRT's objects each give the same
    /// thousands) not added again.
    alternate_index: turbonop_hash::Map<u64, u32>,
    /// `/MERGE:from=to`s, in order.
    pub merges: Vec<Merge>,
    /// `/SECTION`s, in order.
    pub sections: Vec<SectionAttributes>,
    /// The exports: the `.def` file's, then the options' (`/EXPORT`), then
    /// the objects' directives' ([`Config::exports_given`]).
    pub exports: Vec<Export>,
    /// `/DEF`.
    pub def: Option<PathBuf>,
    /// `/IMPLIB`.
    pub implib: Option<PathBuf>,
    /// `/NOIMPLIB`.
    pub no_implib: bool,
    /// `/NOEXP`.
    pub no_exp: bool,
    /// `/OPT:REF`; `None`: the default (on without `/DEBUG`).
    pub opt_ref: Option<bool>,
    /// `/OPT:ICF`; `None`: the default (as `/OPT:REF`).
    pub opt_icf: Option<bool>,
    /// `/OPT:ICF=n`'s iterations.
    pub icf_iterations: Option<u64>,
    /// `/OPT:LBR` or `/OPT:NOLBR` (see [`Config::long_branches_optimized`]).
    pub opt_lbr: Option<bool>,
    /// `/DEBUG`.
    pub debug: Debug,
    /// `/PDB`.
    pub pdb: Option<PathBuf>,
    /// `/PDBALTPATH`.
    pub pdb_alt_path: Option<String>,
    /// `/PDBSTRIPPED`.
    pub pdb_stripped: Option<StrippedPdb>,
    /// `/PDBPAGESIZE`: the PDB's block size (4096, 8192, 16384 or
    /// 32768; 4096 by default).
    pub pdb_page_size: u32,
    /// `/NATVIS` and `/SOURCELINK` files, in the order given.
    pub pdb_sources: Vec<PdbSource>,
    /// `/MAP` (and its file, if named).
    pub map: Option<Option<PathBuf>>,
    /// `/MAPINFO:EXPORTS`.
    pub map_exports: bool,
    /// `/MAPINFO:PDATA`: the map lists the function table's entries.
    pub map_pdata: bool,
    /// `/DEBUGTYPE:PDATA`: the PDB keeps a copy of the image's function
    /// table (.pdata) and its unwind information (.xdata).
    pub debug_pdata: bool,
    /// `/DEBUGTYPE:FIXUP`: the PDB keeps a list of the image's relocations
    /// (each one's type, site and target); the image isn't incremental.
    pub debug_fixup: bool,
    /// `/ILK`: the incremental layout's state file (else `<out>.ilk`).
    pub ilk: Option<PathBuf>,
    /// `/ORDER:@file`.
    pub order: Option<PathBuf>,
    /// `/DELAYLOAD` DLLs.
    pub delay_load: Vec<String>,
    /// `/DELAY:UNLOAD`.
    pub delay_unload: bool,
    /// `/DELAY:NOBIND`.
    pub delay_nobind: bool,
    /// `/DEPENDENTLOADFLAG`.
    pub dependent_load_flag: Option<u16>,
    /// `/FUNCTIONPADMIN`: bytes before each function, if given.
    pub function_pad_min: Option<u32>,
    /// `/EXPORTPADMIN`: bytes before each exported function, if given (0:
    /// the machine's default).
    pub export_pad_min: Option<u32>,
    /// `/EMITVOLATILEMETADATA`, or `:NO`: the load configuration's volatile
    /// metadata ([`Config::emits_volatile_metadata`]).
    pub emit_volatile_metadata: Option<bool>,
    /// The debug directory's list of the COFF groups (a POGO entry):
    /// without `/NOCOFFGRPINFO` and `/EMITPOGOPHASEINFO`.
    pub coff_group_info: bool,
    /// The debug directory's VC feature entry, with `/DEBUG`: without
    /// `/NOVCFEATURE`.
    pub vc_feature: bool,
    /// `/CLRIMAGETYPE` of an image of managed code alone, as given.
    pub managed_image: Option<String>,
    /// `/EMITTOOLVERSIONINFO` (the default; `:NO`): the Rich header.
    pub tool_version_info: bool,
    /// `/FASTFAIL` (link.exe changes nothing for it in an image of native
    /// code that we have found).
    pub fast_fail: bool,
    /// `/PDBINJECT:MAPFILE`: the map, compressed, in the PDB (its
    /// `/CompressedMapFile` stream), `/MAP` or not.
    pub pdb_inject_map: bool,
    /// `/SAFESEH`; `None`: the default.
    pub safe_seh: Option<bool>,
    /// `/STUB`.
    pub stub: Option<PathBuf>,
    /// `/DRIVER`: a kernel-mode driver.
    pub driver: Option<Driver>,
    /// `/SWAPRUN:CD`.
    pub swap_run_cd: bool,
    /// `/SWAPRUN:NET`.
    pub swap_run_net: bool,
    /// `/RELEASE` (a checksum in the header).
    pub release: bool,
    /// `/PROFILE`.
    pub profile: bool,
    /// `/Brepro`: no time stamps; reproducible output.
    pub repro: bool,
    /// `/WHOLEARCHIVE` (all) or `/WHOLEARCHIVE:lib`.
    pub whole_archive: Vec<Option<String>>,
    /// `/FORCE:MULTIPLE`.
    pub force_multiple: bool,
    /// `/FORCE:GUARDEHCONT`: an image though `/GUARD:EHCONT`'s table lacks
    /// what an object should have listed.
    pub force_guard_ehcont: bool,
    /// `/FORCE:UNRESOLVED`.
    pub force_unresolved: bool,
    /// `/MANIFEST`.
    pub manifest: Manifest,
    /// Whether `/MANIFEST` was given (without it, a `/MANIFESTDEPENDENCY`
    /// asks for a manifest beside the image, as link.exe writes one).
    pub manifest_given: bool,
    /// `/MANIFESTUAC`; `None`: the default fragment; `Some(None)`:
    /// `/MANIFESTUAC:NO`.
    pub manifest_uac: Option<Option<String>>,
    /// `/MANIFESTDEPENDENCY`s.
    pub manifest_dependencies: Vec<String>,
    /// `/MANIFESTFILE`.
    pub manifest_file: Option<PathBuf>,
    /// `/MANIFESTINPUT`s.
    pub manifest_inputs: Vec<PathBuf>,
    /// `/FAILIFMISMATCH:key=value`s: keys and values.
    pub fail_if_mismatch: Vec<(String, String)>,
    /// `/WX` (warnings are errors; `/WX:nnnn,...`: these).
    pub warnings_as_errors: Option<Vec<Code>>,
    /// `/IGNORE:nnnn`s.
    pub ignore_warnings: Vec<Code>,
    /// `/NOLOGO`.
    pub no_logo: bool,
    /// `/VERBOSE`.
    pub verbose: bool,
    /// `/TIME`.
    pub time: bool,
    /// `/TIME+`: the phases in more detail (the PDB's too).
    pub time_detail: bool,
    /// `/TURBONOP:<setting>`: turbonop-link's own options.
    pub turbonop: Turbonop,
    /// `/LTCG` (any form): link-time code generation is asked for.
    pub ltcg: bool,
    /// `/INCREMENTAL`, as given: what link.exe's messages go by
    /// ([`Config::link_exe_incremental`]). turbonop-link's own incremental
    /// layout is `/TURBONOP:incremental`'s.
    pub incremental: Option<bool>,
    /// The switches `/CGTHREADS`, `/D2` and `/LTCGASMLIST` give the
    /// compiler's back end for `/GL` objects, in order.
    pub back_end_switches: Vec<String>,
    /// `/KERNEL`: no volatile metadata unless it's asked for, never
    /// incremental, and LNK4257 for each object not compiled with
    /// `/kernel`.
    pub kernel: bool,
    /// `/THROWINGNEW`.
    pub throwing_new: bool,
    /// `/CLRNETCORE`: the image says it is a DLL, as .NET's programs do
    /// (and is otherwise no different).
    pub clr_net_core: bool,
    /// The command line's options' hash (their words, after response files
    /// and `LINK`; its inputs are `inputs`): an incremental relink patches
    /// only an image the same options made. ([`Config::count_files`] adds
    /// the contents of the files they name.)
    pub command: crate::identity::ContentHash,
    /// The command line's words, as written (`LINK`'s, the command line's
    /// with response files expanded, `_LINK_`'s): a repro case's
    /// `link.rsp` is made of them ([`crate::repro`]).
    pub words: Vec<String>,
    /// `/LINKREPRO:dir` (or the `LINK_REPRO` variable): a repro case made
    /// there.
    pub link_repro: Option<PathBuf>,
    /// `/LINKREPROTARGET:name`: the repro case made only if the output is
    /// `name` (its full path ends with it, at a separator).
    pub link_repro_target: Option<String>,
    /// `/LINKREPROFULLPATHRSP:file`: the inputs' full paths written there.
    pub link_repro_full_path_rsp: Option<PathBuf>,
    /// `/NOLINKREPRO`: no repro case, not even `LINK_REPRO`'s.
    pub no_link_repro: bool,
    /// `/ONFAILREPRO:dir`: a failed link's repro case made in
    /// `dir\<output's name>\{GUID}`.
    pub on_fail_repro: Option<PathBuf>,
    /// `/NOONFAILREPRO`: none (link.exe's, in the command line it links
    /// again with to make one).
    pub no_on_fail_repro: bool,
    /// `/PDBMAP:from=to`s: a type server found at `from` (a full path,
    /// letters' case aside) read from `to` (a repro case's own copy).
    pub pdb_maps: Vec<(String, PathBuf)>,
    /// What the `.def` file says, read.
    pub def_file: DefFile,
    /// What the link has found out itself.
    pub found: Found,
    /// What reading the options found to say, for later.
    pub unsaid: Unsaid,
}

/// What the `/DEF` file says (with its exports, the first of
/// [`Config::exports`]): empty until the link reads it.
#[derive(Clone, Debug, Default)]
pub struct DefFile {
    /// Its bytes: what the export object says of it is their hash.
    pub contents: Option<Vec<u8>>,
    /// Its `LIBRARY` name: the DLL's name in its export directory (else the
    /// output's file name).
    pub library_name: Option<String>,
    /// What its `LIBRARY` or `NAME` says to link with (` /DLL /OUT:x.dll`):
    /// the export object's `.drectve`.
    pub directives: Option<String>,
    /// How many of [`Config::exports`] it gave (first).
    pub exports: usize,
    /// The ordinals of its exports dropped as repeats, and of objects'
    /// exports dropped as its or the command line's by their undecorated
    /// names ([`crate::exports::given_by_undecorated_name`]): link.exe still
    /// counts them in the ordinals' range (the directory's base and size,
    /// where numbering starts), though no export has them.
    pub dropped_ordinals: Vec<u16>,
}

/// What the link has found out itself, which no option says: set as it
/// starts, and by an `/OUT` directive.
#[derive(Clone, Debug, Default)]
pub struct Found {
    /// The image's path: `/OUT`'s, the `.def` file's, or the first object's
    /// ([`crate::output_paths::output_path`]).
    pub image: Option<PathBuf>,
    /// Whether [`Config::implib`] is the link's own choice, not `/IMPLIB`'s:
    /// an `/OUT` directive, read later, then names the import library.
    pub implib_inferred: bool,
    /// Whether the base file's base is taken ([`Config::base_file`]).
    pub base_file_read: bool,
    /// `/STUB`'s file, read and padded to 8 bytes: the image's DOS header
    /// and stub, as given.
    pub stub_image: Option<Vec<u8>>,
    /// The hash of the `/ORDER` file's contents (0 without one): an
    /// incremental relink keeps the last layout only if it's the same. Set
    /// as the link starts ([`Config::count_files`]).
    pub order_contents: crate::identity::ContentHash,
    /// How many of [`Config::exports`] the options gave (the command line's,
    /// `LINK`'s, a response file's), after the `.def` file's (as link.exe
    /// takes them: see `exports::settle`); the rest are the objects'
    /// directives'.
    pub option_exports: usize,
    /// For each object's export dropped as a `.def` file's or the command
    /// line's by its undecorated name
    /// ([`crate::exports::given_by_undecorated_name`]), and each given one
    /// dropped as another's ([`Config::drop_given_export`]), but a
    /// `PRIVATE` one, how many of [`Config::exports`] come before it
    /// (ascending): link.exe's
    /// import library keeps it a place in its index (the second linker
    /// member's list), empty (offset 0), after their members (measured).
    pub export_holes: Vec<usize>,
    /// What the link reads, noted for a repro case (only when one is asked
    /// for: see [`crate::reads::Reads`]).
    pub reads: Option<crate::reads::Reads>,
}

/// What reading options and directives found to say, kept for where
/// link.exe says it.
#[derive(Clone, Debug, Default)]
pub struct Unsaid {
    /// The exports' messages (LNK4051, LNK4197, LNK1161, LNK1119), said in
    /// link.exe's exports pass, after the inputs are loaded: the command
    /// line's, then each object's directives' (about the object) in the
    /// objects' order; the link ends at the first fatal one.
    pub exports: Vec<Diagnostic>,
    /// The options given (as they were) that change link-time code
    /// generation in a way turbonop-link doesn't do yet: a warning for each
    /// once the link has a `/GL` object.
    pub ltcg: Vec<String>,
}

/// The configuration a link is made with, once its symbols are resolved:
/// the options, and what the objects' directives added. Nothing changes it
/// after that.
#[derive(Debug)]
pub struct Settled(Config);

impl Settled {
    pub(crate) fn new(config: Config) -> Settled {
        Settled(config)
    }
}

impl std::ops::Deref for Settled {
    type Target = Config;

    fn deref(&self) -> &Config {
        &self.0
    }
}

impl Default for Config {
    fn default() -> Self {
        Config {
            inputs: Vec::new(),
            out: None,
            machine: None,
            dll: false,
            entry: Entry::Inferred,
            subsystem: None,
            subsystem_version: None,
            subsystem_version_text: None,
            os_version: None,
            version: (0, 0),
            base: None,
            fixed: None,
            dynamic_base: None,
            base_max: None,
            base_file: None,
            nx_compat: None,
            high_entropy_va: None,
            large_address_aware: None,
            ts_aware: None,
            app_container: false,
            hot_patch_compatible: false,
            cet_compat: false,
            cet_compat_strict: false,
            cet_dynamic_apis_in_proc: false,
            cet_ip_validation_relaxed: false,
            guard_cf: false,
            guard_ehcont: false,
            guard_longjmp: false,
            guard_memcpy: false,
            guard_symbols: Vec::new(),
            allow_bind: true,
            allow_isolation: true,
            integrity_check: false,
            stack: (DEFAULT_RESERVE, None),
            stack_given: false,
            heap: (DEFAULT_RESERVE, None),
            heap_given: false,
            align: None,
            file_align: None,
            lib_paths: Vec::new(),
            default_libs: Vec::new(),
            no_default_lib: NoDefaultLib::None,
            disallow_libs: Vec::new(),
            includes: Vec::new(),
            alternate_names: Vec::new(),
            alternate_index: turbonop_hash::Map::default(),
            merges: Vec::new(),
            sections: Vec::new(),
            exports: Vec::new(),
            def: None,
            implib: None,
            no_implib: false,
            no_exp: false,
            opt_ref: None,
            opt_icf: None,
            icf_iterations: None,
            opt_lbr: None,
            debug: Debug::None,
            pdb: None,
            pdb_alt_path: None,
            pdb_stripped: None,
            pdb_page_size: turbonop_pdb::msf::DEFAULT_BLOCK_SIZE,
            pdb_sources: Vec::new(),
            map: None,
            map_exports: false,
            map_pdata: false,
            debug_pdata: false,
            debug_fixup: false,
            ilk: None,
            order: None,
            delay_load: Vec::new(),
            delay_unload: false,
            delay_nobind: false,
            dependent_load_flag: None,
            function_pad_min: None,
            export_pad_min: None,
            emit_volatile_metadata: None,
            back_end_switches: Vec::new(),
            coff_group_info: true,
            vc_feature: true,
            managed_image: None,
            tool_version_info: true,
            fast_fail: false,
            pdb_inject_map: false,
            safe_seh: None,
            stub: None,
            driver: None,
            swap_run_cd: false,
            swap_run_net: false,
            release: false,
            profile: false,
            repro: false,
            whole_archive: Vec::new(),
            force_multiple: false,
            force_guard_ehcont: false,
            force_unresolved: false,
            manifest: Manifest::No,
            manifest_given: false,
            manifest_uac: None,
            manifest_dependencies: Vec::new(),
            manifest_file: None,
            manifest_inputs: Vec::new(),
            fail_if_mismatch: Vec::new(),
            warnings_as_errors: None,
            ignore_warnings: Vec::new(),
            no_logo: false,
            verbose: false,
            time: false,
            time_detail: false,
            turbonop: Turbonop::default(),
            ltcg: false,
            incremental: None,
            kernel: false,
            throwing_new: false,
            clr_net_core: false,
            command: crate::identity::ContentHash::NONE,
            words: Vec::new(),
            link_repro: None,
            link_repro_target: None,
            link_repro_full_path_rsp: None,
            no_link_repro: false,
            on_fail_repro: None,
            no_on_fail_repro: false,
            pdb_maps: Vec::new(),
            def_file: DefFile::default(),
            found: Found::default(),
            unsaid: Unsaid::default(),
        }
    }
}

impl Config {
    /// The image's base: `/BASE`, or the default for the machine and the
    /// kind of image (an x64 EXE not large address aware a 32-bit EXE's, as
    /// link.exe's).
    pub fn image_base(&self) -> u64 {
        if let Some(base) = self.base {
            return base;
        }
        let machine = self.machine.unwrap_or(Machine::DEFAULT);
        match (machine.is_64(), self.dll) {
            (true, false) if machine == Machine::X64 && self.small_addresses() => EXE_BASE_32,
            (true, false) => EXE_BASE_64,
            (true, true) => DLL_BASE_64,
            (false, false) => EXE_BASE_32,
            (false, true) => DLL_BASE_32,
        }
    }

    /// Adds `/ALTERNATENAME:from=to`, unless it's given already.
    fn add_alternate_name(&mut self, from: &str, to: &str) {
        use std::collections::hash_map::Entry;
        use std::hash::BuildHasher;
        let hash = self.alternate_index.hasher().hash_one((from, to));
        let next = u32::try_from(self.alternate_names.len()).unwrap_or(u32::MAX);
        match self.alternate_index.entry(hash) {
            Entry::Occupied(e) => {
                let (f, t) = &self.alternate_names[*e.get() as usize];
                if f == from && t == to {
                    return;
                }
            }
            Entry::Vacant(e) => {
                e.insert(next);
            }
        }
        self.alternate_names.push((from.to_owned(), to.to_owned()));
    }

    /// Whether the image has no relocations: `/FIXED`, or an EXE's
    /// `/DYNAMICBASE:NO`, as link.exe; never with `/PROFILE`.
    pub fn fixed(&self) -> bool {
        !self.profile
            && self
                .fixed
                .unwrap_or(!self.dll && self.dynamic_base == Some(false))
    }

    /// Whether the image may be loaded anywhere (`/DYNAMICBASE`, the
    /// default for what Windows loads), and has relocations to be.
    pub fn dynamic_base(&self) -> bool {
        self.dynamic_base.unwrap_or(!self.is_before_windows()) && !self.fixed()
    }

    /// Whether the image has `/GUARD`'s tables: the functions an indirect
    /// call may reach, and with them what each of `/GUARD`'s kinds lists.
    pub fn guard_tables(&self) -> bool {
        self.guard_cf || self.guard_ehcont || self.guard_longjmp
    }

    /// Whether the image is marked guarded.
    pub fn guarded(&self) -> bool {
        self.guard_tables() || self.guard_memcpy
    }

    /// Whether the image's data may be made not executable (`/NXCOMPAT`, the
    /// default for what Windows loads).
    pub fn nx_compat(&self) -> bool {
        self.nx_compat.unwrap_or(!self.is_before_windows())
    }

    /// Whether the image may be loaded at any 64-bit address
    /// (`/HIGHENTROPYVA`, the default for a 64-bit image Windows loads, with
    /// `/FIXED` or without `/DYNAMICBASE` too, as link.exe marks them); not
    /// when it isn't large address aware.
    pub fn high_entropy_va(&self) -> bool {
        !self.target_machine().is_x86()
            && self.high_entropy_va.unwrap_or(!self.is_before_windows())
            && self.large_addresses()
    }

    /// Whether Remote Desktop needn't compensate for the program
    /// (`/TSAWARE`, the default for an EXE that isn't a driver and that
    /// Windows' subsystems run).
    pub fn ts_aware(&self) -> bool {
        self.ts_aware != Some(false) && crate::loading::rules_out_ts_aware(self).is_none()
    }

    /// Whether `/LARGEADDRESSAWARE:NO` is given and has its effect: the
    /// image is for the first 2 GB of the address space.
    pub fn small_addresses(&self) -> bool {
        self.large_address_aware == Some(false)
            && crate::loading::rules_out_small_addresses(self).is_none()
    }

    /// Whether the image can be anywhere in its address space
    /// (`/LARGEADDRESSAWARE`, a 64-bit image's default).
    pub fn large_addresses(&self) -> bool {
        match self.large_address_aware {
            Some(true) => true,
            _ => !self.target_machine().is_x86() && !self.small_addresses(),
        }
    }

    /// Whether the image has the incremental layout (`/TURBONOP:incremental`):
    /// not one with a checksum, which a patch doesn't keep (a directive's
    /// `/SUBSYSTEM` may ask for it).
    pub fn incremental_layout(&self) -> bool {
        self.turbonop.incremental && !self.needs_checksum()
    }

    fn is_before_windows(&self) -> bool {
        self.subsystem.is_some_and(Subsystem::is_before_windows)
    }

    /// Whether the image has volatile metadata: what
    /// `/EMITVOLATILEMETADATA` says, else x64's without `/KERNEL`, and
    /// x86's. ARM64's never does.
    pub fn emits_volatile_metadata(&self) -> bool {
        let machine = self.target_machine();
        let by_default = !self.kernel || machine.is_x86();
        !machine.is_arm64() && self.emit_volatile_metadata.unwrap_or(by_default)
    }

    /// Whether link.exe would link incrementally: `/INCREMENTAL`, or
    /// `/DEBUG`'s default, unless an option rules it out (LNK4075's).
    pub fn link_exe_incremental(&self) -> bool {
        self.incremental.unwrap_or(self.debug != Debug::None)
            && !(self.kernel
                || self.ltcg
                || self.profile
                || self.force_multiple
                || self.force_unresolved
                || self.opt_icf == Some(true)
                || self.opt_ref == Some(true)
                || self.opt_lbr == Some(true)
                || self.order.is_some()
                || self.release
                || self.driver.is_some())
    }

    /// Counts the contents of the files the options name (`/ORDER`'s,
    /// `/STUB`'s, `/BASE:@`'s, `/MANIFESTINPUT`'s) in the options' hash, so
    /// that an incremental relink sees one that changed. (Not `/DEF`'s,
    /// with which no relink is a patch, nor `/NATVIS`'s and
    /// `/SOURCELINK`'s, which a patch compares with the PDB's.) One that
    /// can't be read counts as none: the link says so when it needs it.
    pub fn count_files(&mut self) {
        use crate::identity::ContentHash;
        let id = |p: &Path| std::fs::read(p).map_or(ContentHash::NONE, |b| ContentHash::of(&[&b]));
        self.found.order_contents = self.order.as_deref().map_or(ContentHash::NONE, id);
        // (`LIB`'s directories, which libraries are looked for in; and this
        // linker's own version, whose images alone it patches.)
        let searched = std::env::var_os("LIB").unwrap_or_default();
        let mut ids = vec![
            self.command,
            self.found.order_contents,
            ContentHash::of(&[
                searched.as_encoded_bytes(),
                env!("CARGO_PKG_VERSION").as_bytes(),
            ]),
        ];
        ids.extend(self.stub.as_deref().map(id));
        ids.extend(self.base_file.as_ref().map(|(p, _)| id(p)));
        ids.extend(self.manifest_inputs.iter().map(|p| id(p)));
        let ids: Vec<[u8; 16]> = ids.iter().map(|i| i.to_le_bytes()).collect();
        self.command = ContentHash::of(&[ids.as_flattened()]);
    }

    /// Whether the image has a checksum: `/RELEASE`'s, which
    /// `/SUBSYSTEM:NATIVE`, `BOOT_APPLICATION` and the EFI ones imply.
    pub fn needs_checksum(&self) -> bool {
        self.release
    }

    /// What the image's sections are aligned to in memory: `/ALIGN`'s, or a
    /// page; an EFI ROM image's 64 bytes on x86, and a page on the others,
    /// whatever `/ALIGN`.
    pub fn section_alignment(&self) -> u32 {
        match (self.subsystem, self.target_machine()) {
            (Some(Subsystem::EfiRom), Machine::X86) => EFI_ROM_X86_SECTION_ALIGNMENT,
            (Some(Subsystem::EfiRom), _) => PAGE,
            _ => self.align.unwrap_or(PAGE),
        }
    }

    /// What its sections are aligned to in the file: `/FILEALIGN`'s, or 512
    /// bytes (an EFI ROM image's 16).
    pub fn file_alignment(&self) -> u32 {
        if self.is_mapped_whole() {
            return self.section_alignment();
        }
        self.file_align
            .unwrap_or(if self.subsystem == Some(Subsystem::EfiRom) {
                EFI_ROM_FILE_ALIGNMENT
            } else {
                FILE_ALIGNMENT
            })
    }

    /// Whether the image's file is laid out as memory is, whatever
    /// `/FILEALIGN`: `/ALIGN`'s sections of less than a page aren't mapped
    /// one by one (an EFI ROM image's are placed as any other's).
    pub fn is_mapped_whole(&self) -> bool {
        self.subsystem != Some(Subsystem::EfiRom) && self.section_alignment() < PAGE
    }

    /// Whether the image's entry point is called as a DLL's is, with three
    /// arguments (what x86's LNK4086 is about). link.exe 14.52 takes a boot
    /// application's to be, unless it's a DLL, and no native, POSIX or EFI
    /// image's.
    pub fn is_entered_as_a_dll(&self) -> bool {
        match self.subsystem {
            Some(Subsystem::Native | Subsystem::Posix) => false,
            Some(Subsystem::BootApplication) => !self.dll,
            Some(s) if s.is_efi() => false,
            _ => self.dll,
        }
    }

    /// Whether Windows loads the image, and so reads its load
    /// configuration (what LNK4266 is about).
    pub fn is_for_windows(&self) -> bool {
        !self.subsystem.is_some_and(Subsystem::is_before_windows)
    }

    /// The image's machine: `/MACHINE`'s, or the first file's (which
    /// resolution sets), else [`Machine::DEFAULT`].
    pub fn target_machine(&self) -> Machine {
        self.machine.unwrap_or(Machine::DEFAULT)
    }

    /// `/SUBSYSTEM`'s version as link.exe 14.52 takes it: for a console,
    /// GUI or native image at least 5.01 on x86, 5.02 on x64, 6.02 on ARM64
    /// and with `/APPCONTAINER`, for the others at least 1.0.
    /// One below is dropped (the default assumed) and LNK4010's message
    /// returned: the version as given, but a native image's of major 1 or
    /// more, and any 5.x, as `major.minor` with two digits (`4.00`, `5.01`).
    pub fn settle_subsystem_version(&mut self) -> Option<String> {
        let (major, minor) = self.subsystem_version?;
        let windows = matches!(
            self.subsystem,
            None | Some(Subsystem::Console | Subsystem::Windows | Subsystem::Native)
        );
        let least = match self.machine {
            _ if !windows => (1, 0),
            _ if self.app_container => WINDOWS_8,
            // (Not known yet: the least of any.)
            None | Some(Machine::X86) => (5, 1),
            Some(Machine::X64) => (5, 2),
            Some(_) => WINDOWS_8,
        };
        // (A driver made for WDM: any.)
        if (major, minor) >= least || self.driver.is_some_and(|d| d.wdm) {
            return None;
        }
        self.subsystem_version = None;
        let shown = if (self.subsystem == Some(Subsystem::Native) && major >= 1) || major == 5 {
            format!("{major}.{minor:02}")
        } else {
            self.subsystem_version_text.clone().unwrap_or_default()
        };
        Some(format!(
            "{shown} isn't a possible subsystem version, so the default one is used"
        ))
    }

    /// The symbol C name `name` is in this image ([`Machine::symbol`]).
    pub fn symbol(&self, name: &[u8]) -> Vec<u8> {
        self.target_machine().symbol(name)
    }

    /// The incremental layout's state file for the image at `out`:
    /// `/ILK`'s, or `<out>.ilk`.
    pub fn ilk_path(&self, out: &Path) -> PathBuf {
        self.ilk
            .clone()
            .unwrap_or_else(|| out.with_extension("ilk"))
    }

    /// The extended DLL characteristics the options give (the debug
    /// directory's `IMAGE_DEBUG_TYPE_EX_DLLCHARACTERISTICS` entry, if not
    /// 0).
    pub fn ex_dll_characteristics(&self) -> u32 {
        use turbonop_pe_image::ex_dll_characteristics as flag;
        [
            (self.cet_compat, flag::CET_COMPAT),
            (self.cet_compat_strict, flag::CET_COMPAT_STRICT_MODE),
            (
                self.cet_ip_validation_relaxed,
                flag::CET_SET_CONTEXT_IP_VALIDATION_RELAXED_MODE,
            ),
            (
                self.cet_dynamic_apis_in_proc,
                flag::CET_DYNAMIC_APIS_ALLOW_IN_PROC,
            ),
            (self.hot_patch_compatible, flag::HOTPATCH_COMPATIBLE),
        ]
        .into_iter()
        .filter(|&(given, _)| given)
        .fold(0, |all, (_, bit)| all | bit)
    }

    /// Whether `/IGNORE` leaves `d` unsaid: one it names, of those it can.
    pub fn ignores(&self, d: &Diagnostic) -> bool {
        let named = |c: Code| c.can_be_ignored() && self.ignore_warnings.contains(&c);
        d.is_let_through() && d.code.is_some_and(named)
    }

    /// Whether `/WX` makes an error of `d`: `/WX` alone, or `/WX:nnnn,...`
    /// naming it (a later `/WX:NO` undoes either); not one
    /// `/IGNORE` leaves unsaid.
    pub fn makes_an_error_of(&self, d: &Diagnostic) -> bool {
        let Some(named) = &self.warnings_as_errors else {
            return false;
        };
        d.is_let_through()
            && !self.ignores(d)
            && (named.is_empty() || d.code.is_some_and(|c| named.contains(&c)))
    }

    /// Takes away given export `k` (the `.def` file's or the options'), as
    /// one of another's names: its ordinal still counts in the ordinals'
    /// range (see [`DefFile::dropped_ordinals`]), and the import library's
    /// index keeps its place, empty, but a `PRIVATE` one's
    /// ([`Found::export_holes`], whose places after it move with the
    /// exports).
    pub fn drop_given_export(&mut self, k: usize) {
        if k >= self.exports_given() || k >= self.exports.len() {
            return;
        }
        let e = self.exports.remove(k);
        if k < self.def_file.exports {
            self.def_file.exports -= 1;
        } else {
            self.found.option_exports = self.found.option_exports.saturating_sub(1);
        }
        self.def_file.dropped_ordinals.extend(e.ordinal);
        for hole in &mut self.found.export_holes {
            if *hole > k {
                *hole -= 1;
            }
        }
        if !e.private {
            let at = self.found.export_holes.partition_point(|&h| h <= k);
            self.found.export_holes.insert(at, k);
        }
    }

    /// How many of [`Config::exports`] the `.def` file and the options gave:
    /// those before the objects' directives'.
    pub fn exports_given(&self) -> usize {
        self.def_file.exports + self.found.option_exports
    }

    /// Whether `/DELAYLOAD` names DLL `dll` (as an import object names it;
    /// case aside).
    pub fn is_delay_loaded(&self, dll: &[u8]) -> bool {
        self.delay_load
            .iter()
            .any(|d| d.as_bytes().eq_ignore_ascii_case(dll))
    }

    /// Whether unreferenced functions and data are removed: `/OPT:REF`,
    /// by default unless `/DEBUG` (but with `/PROFILE`, which is `/DEBUG`
    /// too).
    pub fn gc_sections(&self) -> bool {
        self.opt_ref
            .unwrap_or(self.profile || self.debug == Debug::None)
    }

    /// Whether ARM64's range-extension thunks are made only where a branch
    /// needs one: `/OPT:LBR`, by default when `/OPT:REF` is. (Without it,
    /// room is left for one for each branch: [`crate::layout::Layout::islands`].)
    pub fn long_branches_optimized(&self) -> bool {
        self.opt_lbr.unwrap_or_else(|| self.gc_sections())
    }

    /// Whether identical COMDATs are folded: `/OPT:ICF`, by default when
    /// `/OPT:REF` is (given or not), but not with `/PROFILE`.
    pub fn icf(&self) -> bool {
        // (Not in the incremental layout: a stub for each function, and two
        // functions folded into one would be one address, or two stubs.)
        !self.incremental_layout()
            && self
                .opt_icf
                .unwrap_or_else(|| !self.profile && self.gc_sections())
    }
}

/// The size of a page of memory, which sections are mapped by.
pub const PAGE: u32 = 0x1000;
