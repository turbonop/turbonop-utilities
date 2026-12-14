//! What the command line asks for ([`Config`]), from its words
//! ([`crate::args`]), with `link.exe`'s defaults, and the diagnostics
//! `link.exe` would give for them.
//!
//! Every option `link.exe` knows is known here (its option table, from
//! the 14.52 tools, is [`KNOWN`]): an option turbonop-link doesn't implement
//! yet is reported as such ([`OptionProblem::NotYet`]), never mistaken for a
//! misspelling, which `link.exe` ignores with LNK4044.

use crate::diagnostic::{Code, Diagnostic};
use std::path::{Path, PathBuf};

use crate::args::Arg;
use crate::object::scn;

/// The target machine (`/MACHINE`, or the first object's).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Machine {
    /// `X64` (`AMD64`).
    X64,
    /// `X86`.
    X86,
    /// `ARM64`.
    Arm64,
}

impl Machine {
    fn parse(v: &str) -> Option<Machine> {
        Some(match v.to_ascii_lowercase().as_str() {
            "x64" | "amd64" => Machine::X64,
            "x86" | "i386" => Machine::X86,
            "arm64" => Machine::Arm64,
            _ => return None,
        })
    }

    /// The machine an object of COFF machine `m` makes the target (the
    /// first file's, without `/MACHINE`).
    pub fn of_coff(m: turbonop_coff::Machine) -> Option<Machine> {
        use turbonop_coff::Machine as M;
        Some(match m {
            M::AMD64 => Machine::X64,
            M::I386 => Machine::X86,
            M::ARM64 => Machine::Arm64,
            _ => return None,
        })
    }

    /// Whether a file of COFF machine `m` links into an image of this
    /// machine.
    pub fn takes(self, m: turbonop_coff::Machine) -> bool {
        self.coff() == m
    }

    /// Whether a library whose (first) members are of COFF machine `m` is
    /// searched for this machine's image: those of a machine it takes, and
    /// for ARM64, ARM64EC's too (the toolset's ARM64 libraries are hybrid,
    /// their first members ARM64EC's; link.exe gives no LNK4272 for them,
    /// nor for one of ARM64EC members only).
    pub fn searches(self, m: turbonop_coff::Machine) -> bool {
        self.takes(m) || (self == Machine::Arm64 && m == turbonop_coff::Machine::ARM64EC)
    }

    /// The COFF machine.
    pub fn coff(self) -> turbonop_coff::Machine {
        use turbonop_coff::Machine as M;
        match self {
            Machine::X64 => M::AMD64,
            Machine::X86 => M::I386,
            Machine::Arm64 => M::ARM64,
        }
    }

    /// Whether images for it are PE32+ (64-bit).
    pub fn is_64(self) -> bool {
        self != Machine::X86
    }

    /// Whether its code is ARM64's (A64 instructions; their relocations,
    /// thunks and unwind data).
    pub fn is_arm64(self) -> bool {
        self == Machine::Arm64
    }

    /// Whether its code is x86's (32-bit; C names decorated with a
    /// leading underscore, SafeSEH, no function table).
    pub fn is_x86(self) -> bool {
        self == Machine::X86
    }

    /// The symbol a C name `name` is on this machine: x86's with a leading
    /// underscore (`main` is `_main`, `__ImageBase` `___ImageBase`), every
    /// other machine's as it is.
    pub fn symbol(self, name: &[u8]) -> Vec<u8> {
        if self.is_x86() {
            [b"_", name].concat()
        } else {
            name.to_vec()
        }
    }

    /// The delay-load helper's symbol (delayimp.lib's
    /// `__delayLoadHelper2`; x86's, a `__stdcall` function,
    /// `___delayLoadHelper2@8`).
    pub fn delay_load_helper(self) -> &'static [u8] {
        if self.is_x86() {
            b"___delayLoadHelper2@8"
        } else {
            b"__delayLoadHelper2"
        }
    }

    /// The relocation types of its objects' relocations.
    pub fn relocation_types(self) -> turbonop_coff::relocation::Types {
        use turbonop_coff::relocation::Types;
        match self {
            Machine::X64 => Types::Amd64,
            Machine::X86 => Types::I386,
            Machine::Arm64 => Types::Arm64,
        }
    }
}

/// `/SUBSYSTEM`'s subsystem.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Subsystem {
    /// `CONSOLE`.
    Console,
    /// `WINDOWS`.
    Windows,
    /// `NATIVE`.
    Native,
    /// `POSIX`.
    Posix,
    /// `BOOT_APPLICATION`.
    BootApplication,
    /// `EFI_APPLICATION`.
    EfiApplication,
    /// `EFI_BOOT_SERVICE_DRIVER`.
    EfiBootServiceDriver,
    /// `EFI_ROM`.
    EfiRom,
    /// `EFI_RUNTIME_DRIVER`.
    EfiRuntimeDriver,
}

impl Subsystem {
    fn parse(v: &str) -> Option<Subsystem> {
        Some(match v.to_ascii_lowercase().as_str() {
            "console" => Subsystem::Console,
            "windows" => Subsystem::Windows,
            "native" => Subsystem::Native,
            "posix" => Subsystem::Posix,
            "boot_application" => Subsystem::BootApplication,
            "efi_application" => Subsystem::EfiApplication,
            "efi_boot_service_driver" => Subsystem::EfiBootServiceDriver,
            "efi_rom" => Subsystem::EfiRom,
            "efi_runtime_driver" => Subsystem::EfiRuntimeDriver,
            _ => return None,
        })
    }

    /// The optional header's `Subsystem` number.
    pub fn number(self) -> u16 {
        match self {
            Subsystem::Native => 1,
            Subsystem::Windows => 2,
            Subsystem::Console => 3,
            Subsystem::Posix => 7,
            Subsystem::EfiApplication => 10,
            Subsystem::EfiBootServiceDriver => 11,
            Subsystem::EfiRuntimeDriver => 12,
            Subsystem::EfiRom => 13,
            Subsystem::BootApplication => 16,
        }
    }

    /// `/SUBSYSTEM`'s name for it, as messages have it.
    pub fn name(self) -> &'static str {
        match self {
            Subsystem::Native => "NATIVE",
            Subsystem::Windows => "WINDOWS",
            Subsystem::Console => "CONSOLE",
            Subsystem::Posix => "POSIX",
            Subsystem::EfiApplication => "EFI_APPLICATION",
            Subsystem::EfiBootServiceDriver => "EFI_BOOT_SERVICE_DRIVER",
            Subsystem::EfiRuntimeDriver => "EFI_RUNTIME_DRIVER",
            Subsystem::EfiRom => "EFI_ROM",
            Subsystem::BootApplication => "BOOT_APPLICATION",
        }
    }

    /// Whether UEFI firmware loads the image.
    pub fn is_efi(self) -> bool {
        matches!(
            self,
            Subsystem::EfiApplication
                | Subsystem::EfiBootServiceDriver
                | Subsystem::EfiRuntimeDriver
                | Subsystem::EfiRom
        )
    }

    /// Whether something other than Windows loads the image: firmware, or
    /// the boot loader, which know nothing of `/DYNAMICBASE`, `/NXCOMPAT`,
    /// `/HIGHENTROPYVA` and exports.
    pub fn is_before_windows(self) -> bool {
        self.is_efi() || self == Subsystem::BootApplication
    }
}

/// What sections are aligned to in the file by default.
const FILE_ALIGNMENT: u32 = 0x200;
/// What an EFI ROM image's are.
const EFI_ROM_FILE_ALIGNMENT: u32 = 0x10;
/// What an x86 EFI ROM image's sections are aligned to in memory.
const EFI_ROM_X86_SECTION_ALIGNMENT: u32 = 0x40;

/// Windows 8's version: the first with ARM64 programs and app containers.
pub const WINDOWS_8: (u16, u16) = (6, 2);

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

/// One `/EXPORT` (or a `.def` file's export).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Export {
    /// The name the DLL exports it by.
    pub name: String,
    /// The symbol it is (`/EXPORT:name=internal`), if not `name`.
    pub internal: Option<String>,
    /// `@ordinal`.
    pub ordinal: Option<u16>,
    /// `NONAME`: by ordinal only.
    pub noname: bool,
    /// `DATA`.
    pub data: bool,
    /// A `.def` file's `CONSTANT` (obsolete: LNK4087): imported as a
    /// constant (`IMPORT_OBJECT_CONST`), its name and `__imp_` both.
    pub constant: bool,
    /// `PRIVATE`: not in the import library.
    pub private: bool,
    /// `EXPORTAS`, the name it is exported as (ARM64EC, and since 17.x
    /// any machine).
    pub export_as: Option<String>,
    /// The symbol it was found as, once the symbols are resolved, where
    /// that isn't the name given (x86's `_f` for `f`; an undecorated
    /// name's match, `_f@4`, `?f@@YAXXZ`: see
    /// [`crate::exports::target`]); a forwarder's, what its target was
    /// found as, whose decoration its own name takes.
    pub symbol: Option<String>,
    /// Whether its names are symbols' (an x86 object's directive's, as the
    /// compiler writes them, `/EXPORT:_f`, `/EXPORT:_g@4`): looked up as
    /// they are, with no undecorated match, and imported as named (an
    /// undecorated C name, `_f`, by no prefix: exported as `f`).
    pub as_symbol: bool,
}

impl Export {
    /// Parses `/EXPORT`'s value; see [`Export::parse_spec`].
    pub fn parse(v: &str) -> Result<Export, String> {
        Export::parse_spec(v).map_err(|e| format!("/EXPORT:{v}: {}", e.message))
    }

    /// Whether link.exe warns LNK4051 "/EXPORT has a
    /// comma too many" for `/EXPORT`'s value `v` (before any error in it).
    /// Inferred from probes of link.exe 14.52: one or two trailing empty
    /// fields and no empty field before them (`f,`, `f,DATA,,`; not
    /// `f,,,`, `f,,DATA,`), or a value ending in `=`.
    pub fn extra_delimiter(v: &str) -> bool {
        let fields: Vec<&str> = v.split(',').skip(1).collect();
        let trailing = fields.iter().rev().take_while(|f| f.is_empty()).count();
        let inner_empty = fields[..fields.len() - trailing]
            .iter()
            .any(|f| f.is_empty());
        v.ends_with('=') || ((1..=2).contains(&trailing) && !inner_empty)
    }

    /// Parses `/EXPORT`'s value as link.exe 14.52 does:
    /// `name[=internal][,@ordinal[,NONAME]][,DATA][,PRIVATE | ,EXPORTAS,name]`,
    /// the words in that order (any case), each at most once, nothing after
    /// `PRIVATE` or `EXPORTAS`'s name; empty fields are skipped. Or
    /// link.exe's fatal error: LNK1161 "malformed export", or
    /// LNK1119 for an ordinal outside
    /// 1..=65535 (read as decimal digits, as many as there are, in 32 bits
    /// that wrap: `@3x` is 3, `@4294967299` is 3).
    pub fn parse_spec(v: &str) -> Result<Export, Diagnostic> {
        let invalid = || Diagnostic::error(Code::BAD_EXPORT, "malformed export");
        let mut fields = v.split(',');
        let head = fields.next().unwrap_or_default();
        let (name, internal) = match head.split_once('=') {
            // `=` inside a quoted C++ name never occurs; `name==x` names
            // `name` exported as `=x`, which link.exe also reads so.
            Some((n, i)) => (n, Some(i.to_owned())),
            None => (head, None),
        };
        if head.is_empty() {
            return Err(invalid());
        }
        let mut e = Export {
            name: name.to_owned(),
            internal,
            ordinal: None,
            noname: false,
            data: false,
            constant: false,
            private: false,
            export_as: None,
            symbol: None,
            as_symbol: false,
        };
        // How far along the order the words given so far are: 1 after
        // `@ordinal`, 2 `NONAME`, 3 `DATA`, 4 `PRIVATE` or `EXPORTAS`.
        let mut at = 0;
        let mut words = fields.filter(|f| !f.is_empty());
        while let Some(w) = words.next() {
            if let Some(o) = w.strip_prefix('@') {
                if at >= 1 {
                    return Err(invalid());
                }
                let n = o.bytes().take_while(u8::is_ascii_digit).fold(0u32, |n, d| {
                    n.wrapping_mul(10).wrapping_add(u32::from(d - b'0'))
                });
                e.ordinal = Some(u16::try_from(n).ok().filter(|&n| n != 0).ok_or_else(|| {
                    Diagnostic::error(Code::BAD_ORDINAL, format!("not an export ordinal: '{o}'"))
                })?);
                at = 1;
                continue;
            }
            at = match (w.to_ascii_lowercase().as_str(), at) {
                ("noname", 1) => {
                    e.noname = true;
                    2
                }
                ("data", 0..=2) => {
                    e.data = true;
                    3
                }
                ("private", 0..=3) => {
                    e.private = true;
                    4
                }
                ("exportas", 0..=3) => {
                    e.export_as = Some(words.next().ok_or_else(invalid)?.to_owned());
                    4
                }
                _ => return Err(invalid()),
            };
        }
        Ok(e)
    }
}

/// `/SECTION:name,attributes[,ALIGN=n]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SectionAttributes {
    /// The section's name.
    pub name: String,
    /// Characteristics set (`IMAGE_SCN_*`).
    pub set: u32,
    /// Characteristics cleared (`!`).
    pub clear: u32,
    /// Whether read, write or execute was given, though cleared after: the
    /// section's access is then what's given alone (`.data,E`: execute
    /// only; `.data,W!W`: none).
    pub replaces_access: bool,
    /// `ALIGN=n` after the attributes: where the section may start.
    pub align: Option<SectionAlign>,
    /// A letter link.exe doesn't take: LNK1137 if the image has the
    /// section.
    pub invalid: bool,
    /// `!P`: not paged (a `/DRIVER`'s `PAGE...` section too).
    pub not_paged: bool,
    /// The value as given (`.text,RX`), for LNK1137.
    pub given: String,
}

/// `/SECTION`'s `ALIGN=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SectionAlign {
    /// A power of 2, [`SectionAlign::LARGEST`] or less.
    To(u32),
    /// Anything else: LNK1137 if the image has the section.
    Invalid,
}

impl SectionAlign {
    /// The most a section can be aligned to: what Windows bases images on.
    const LARGEST: u32 = 0x1_0000;

    /// Whether link.exe takes it in an image whose sections are aligned to
    /// `section_align`.
    pub fn is_valid(self, section_align: u32) -> bool {
        matches!(self, SectionAlign::To(n) if n >= section_align)
    }
}

impl SectionAttributes {
    /// Parses `/SECTION`'s value: a name, its attributes' letters, and
    /// `ALIGN=n`. (Anything else in its place is ignored, as link.exe 14.52
    /// does; an `ALIGN=` in the letters' isn't one.)
    pub fn parse(v: &str) -> Result<SectionAttributes, String> {
        let mut parts = v.splitn(3, ',');
        let name = parts.next().unwrap_or_default();
        let mut s = SectionAttributes {
            name: name.to_owned(),
            set: 0,
            clear: 0,
            replaces_access: false,
            align: None,
            invalid: false,
            not_paged: false,
            given: v.to_owned(),
        };
        if let Some(p) = parts.next() {
            // (As link.exe 14.52: a `!` is for every letter after it, up to
            // the next `!`, so `!ES` is neither and `!W!S` is S; and the
            // last of a letter counts.)
            let mut not = false;
            for c in p.chars() {
                let bit = match c.to_ascii_uppercase() {
                    '!' => {
                        not = !not;
                        continue;
                    }
                    'D' => scn::MEM_DISCARDABLE,
                    'E' => scn::MEM_EXECUTE,
                    // (Not paged, `!P`: a `/DRIVER`'s section kept in
                    // memory, `PAGE...` too.)
                    'P' => {
                        s.not_paged = not;
                        0
                    }
                    'K' => {
                        s.set &= !scn::MEM_NOT_CACHED;
                        if not {
                            s.set |= scn::MEM_NOT_CACHED;
                        }
                        0
                    }
                    // (Taken, and nothing done.)
                    'N' => 0,
                    'R' => scn::MEM_READ,
                    'S' => scn::MEM_SHARED,
                    'W' => scn::MEM_WRITE,
                    // (Another: LNK1137 if the image has the section, said
                    // when its attributes are given it.)
                    _ => {
                        s.invalid = true;
                        0
                    }
                };
                if not {
                    s.clear |= bit;
                    s.set &= !bit;
                } else {
                    s.set |= bit;
                    s.clear &= !bit;
                    s.replaces_access |= bit & scn::ACCESS != 0;
                }
            }
        }
        if let Some((option, value)) = parts.next().and_then(|p| p.split_once('='))
            && option.eq_ignore_ascii_case("align")
        {
            let n = parse_number(value).and_then(|n| u32::try_from(n).ok());
            s.align = Some(
                n.filter(|n| n.is_power_of_two() && *n <= SectionAlign::LARGEST)
                    .map_or(SectionAlign::Invalid, SectionAlign::To),
            );
        }
        Ok(s)
    }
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
    pub c2: Option<PathBuf>,
    pub in_process: bool,
    pub threads: Option<usize>,
    pub ltcg_keep: Option<PathBuf>,
    pub ltcg_keep_raw: Option<PathBuf>,
    pub worker: bool,
    /// `incremental`: a full link in the incremental layout (being built:
    /// docs/turbonop-link-incremental.md): the sections link.exe keeps apart
    /// in an incremental image (.idata, .didat, .00cfg, .tls) not merged,
    /// and room after each contribution of code and data. No folding.
    pub incremental: bool,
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
    pub kind: PdbSourceKind,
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
    pub from: String,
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
    /// The image's path, once the link knows it: `/OUT`'s, the `.def`
    /// file's, or the first object's ([`crate::output_paths::output_path`]).
    pub image: Option<PathBuf>,
    /// `/MACHINE`.
    pub machine: Option<Machine>,
    /// `/DLL`.
    pub dll: bool,
    /// `/ENTRY` or `/NOENTRY`.
    pub entry: Entry,
    /// `/SUBSYSTEM` and its version.
    pub subsystem: Option<Subsystem>,
    /// `/SUBSYSTEM:x,major.minor`.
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
    /// `/HIGHENTROPYVA` aside, `/ALLOWBIND`; `false`: `NO_BIND`.
    pub allow_bind: bool,
    /// `/ALLOWISOLATION`; `false`: `NO_ISOLATION`.
    pub allow_isolation: bool,
    /// `/INTEGRITYCHECK`.
    pub integrity_check: bool,
    /// `/STACK`: reserve, commit.
    pub stack: (u64, Option<u64>),
    /// Whether `/STACK` was given: a `.def`'s `STACKSIZE` then counts for
    /// nothing.
    pub stack_given: bool,
    /// `/HEAP`: reserve, commit.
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
    /// `/MERGE:from=to`.
    pub merges: Vec<Merge>,
    /// `/SECTION`s.
    pub sections: Vec<SectionAttributes>,
    /// `/EXPORT`s.
    pub exports: Vec<Export>,
    /// `/DEF`.
    pub def: Option<PathBuf>,
    /// Its bytes, as the link read them: what the export object says of it
    /// is their hash.
    pub def_contents: Option<Vec<u8>>,
    /// The `.def` file's `LIBRARY` name: the DLL's name in its export
    /// directory (else the output's file name).
    pub library_name: Option<String>,
    /// What the `.def` file's `LIBRARY` or `NAME` says to link with
    /// (` /DLL /OUT:x.dll`): the export object's `.drectve`.
    pub def_directives: Option<String>,
    /// `/IMPLIB`.
    pub implib: Option<PathBuf>,
    /// Whether `implib` is the link's own choice, not `/IMPLIB`'s: an `/OUT`
    /// directive, read later, then names the import library.
    pub implib_inferred: bool,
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
    /// The hash of the `/ORDER` file's contents (0 without one): an
    /// incremental relink keeps the last layout only if it's the same. Set
    /// as the link starts ([`Config::count_files`]).
    pub order_contents: u128,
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
    /// `/STUB`'s file, read (by the link) and padded to 8 bytes: the
    /// image's DOS header and stub, as given.
    pub stub_image: Option<Vec<u8>>,
    /// `/SWAPRUN:CD`, `/SWAPRUN:NET`.
    pub swap_run_cd: bool,
    /// `/SWAPRUN:NET`.
    pub swap_run_net: bool,
    /// `/RELEASE` (a checksum in the header).
    pub release: bool,
    /// `/PROFILE`.
    pub profile: bool,
    /// How many of `exports` the options gave (the command line's, `LINK`'s,
    /// a response file's), after the `.def` file's `def_exports` (as
    /// link.exe takes them: see `exports::settle`); the rest the objects'
    /// directives'.
    pub option_exports: usize,
    /// How many of `exports` the `.def` file gave (first).
    pub def_exports: usize,
    /// The ordinals of the `.def` file's exports dropped as repeats: link.exe
    /// still counts them in the ordinals' range (the directory's base and
    /// size, where numbering starts), though no export has them.
    pub def_dropped_ordinals: Vec<u16>,
    /// The exports' messages (LNK4051, LNK4197, LNK1161, LNK1119), said in
    /// link.exe's exports pass, after the inputs are loaded: the command
    /// line's, then each object's directives' (about the object) in the
    /// objects' order; the link ends at the first fatal one.
    pub export_messages: Vec<Diagnostic>,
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
    /// `/FAILIFMISMATCH:key=value`s.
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
    /// The options given (as they were) that change link-time code
    /// generation in a way turbonop-link doesn't do yet: a warning for each
    /// once the link has a `/GL` object.
    pub ltcg_undone: Vec<String>,
    /// `/INCREMENTAL`; turbonop-link links fully, always.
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
    /// The command line's options' hash (their words, after response files
    /// and `LINK`; its inputs are `inputs`): an incremental relink patches
    /// only an image the same options made. ([`Config::count_files`] adds
    /// the contents of the files they name.)
    pub command: u128,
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
    /// What the link reads, noted for a repro case (only when one is
    /// asked for: see [`crate::reads::Reads`]).
    pub reads: Option<crate::reads::Reads>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            inputs: Vec::new(),
            out: None,
            image: None,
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
            stack: (0x10_0000, None),
            stack_given: false,
            heap: (0x10_0000, None),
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
            library_name: None,
            def_contents: None,
            def_directives: None,
            implib: None,
            implib_inferred: false,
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
            pdb_page_size: 4096,
            pdb_sources: Vec::new(),
            map: None,
            map_exports: false,
            map_pdata: false,
            debug_pdata: false,
            debug_fixup: false,
            ilk: None,
            order: None,
            order_contents: 0,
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
            stub_image: None,
            swap_run_cd: false,
            swap_run_net: false,
            release: false,
            profile: false,
            option_exports: 0,
            def_exports: 0,
            def_dropped_ordinals: Vec::new(),
            export_messages: Vec::new(),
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
            ltcg_undone: Vec::new(),
            incremental: None,
            kernel: false,
            throwing_new: false,
            command: 0,
            words: Vec::new(),
            link_repro: None,
            link_repro_target: None,
            link_repro_full_path_rsp: None,
            no_link_repro: false,
            on_fail_repro: None,
            no_on_fail_repro: false,
            pdb_maps: Vec::new(),
            reads: None,
        }
    }
}

impl Config {
    /// The image's base: `/BASE`, or the default (0x140000000 for a 64-bit
    /// EXE, 0x180000000 for a 64-bit DLL; 0x400000 and 0x10000000 for 32-bit;
    /// an x64 EXE not large address aware 0x400000, as link.exe's).
    pub fn image_base(&self) -> u64 {
        if let Some(base) = self.base {
            return base;
        }
        let machine = self.machine.unwrap_or(Machine::X64);
        match (machine.is_64(), self.dll) {
            (true, false) if machine == Machine::X64 && self.large_address_aware == Some(false) => {
                0x40_0000
            }
            (true, false) => 0x1_4000_0000,
            (true, true) => 0x1_8000_0000,
            (false, false) => 0x40_0000,
            (false, true) => 0x1000_0000,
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
            && self.large_address_aware.unwrap_or(true)
    }

    /// Whether Remote Desktop needn't compensate for the program
    /// (`/TSAWARE`, the default for an EXE that isn't a driver and that
    /// Windows' subsystems run).
    pub fn ts_aware(&self) -> bool {
        self.ts_aware.unwrap_or(
            !self.dll
                && self.driver.is_none()
                && self
                    .subsystem
                    .is_none_or(|s| matches!(s, Subsystem::Console | Subsystem::Windows)),
        )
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
    /// `/SOURCELINK`'s, which a patch compares with the PDB's.) One that can't be read counts as none: the
    /// link says so when it needs it.
    pub fn count_files(&mut self) {
        use crate::identity::stable_id;
        let id = |p: &Path| std::fs::read(p).map_or(0, |b| stable_id(&[&b]));
        self.order_contents = self.order.as_deref().map_or(0, id);
        // (`LIB`'s directories, which libraries are looked for in; and this
        // linker's own version, whose images alone it patches.)
        let searched = std::env::var_os("LIB").unwrap_or_default();
        let mut ids = vec![
            self.command,
            self.order_contents,
            stable_id(&[
                searched.as_encoded_bytes(),
                env!("CARGO_PKG_VERSION").as_bytes(),
            ]),
        ];
        ids.extend(self.stub.as_deref().map(id));
        ids.extend(self.base_file.as_ref().map(|(p, _)| id(p)));
        ids.extend(self.manifest_inputs.iter().map(|p| id(p)));
        let ids: Vec<[u8; 16]> = ids.iter().map(|i| i.to_le_bytes()).collect();
        self.command = stable_id(&[ids.as_flattened()]);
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
    /// resolution sets), else x64.
    pub fn target_machine(&self) -> Machine {
        self.machine.unwrap_or(Machine::X64)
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
    /// 0): CET compatible (1), strict (2), context IP validation relaxed
    /// (4), dynamic APIs allowed in process (8); hot patch compatible (0x80).
    pub fn ex_dll_characteristics(&self) -> u32 {
        u32::from(self.cet_compat)
            | u32::from(self.cet_compat_strict) << 1
            | u32::from(self.cet_ip_validation_relaxed) << 2
            | u32::from(self.cet_dynamic_apis_in_proc) << 3
            | u32::from(self.hot_patch_compatible) << 7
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
        !self.turbonop.incremental
            && self
                .opt_icf
                .unwrap_or_else(|| !self.profile && self.gc_sections())
    }
}

/// Something the command line's reading says, to report.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OptionProblem {
    /// An option `link.exe` doesn't know (LNK4044: ignored).
    Unknown(String),
    /// An option `link.exe` knows that turbonop-link doesn't do yet.
    NotYet(String),
    /// An option turbonop-link accepts and has no use for (it means nothing
    /// for a native user-mode image, or only to `link.exe`'s internals).
    Ignored(String),
    /// A bad value (`link.exe` stops: LNK1117 and others).
    Bad(String),
    /// An option (as given) that needs a value and has none (`link.exe`
    /// stops: LNK1146).
    Missing(String),
    /// What says all of itself: an error the reading stops at, or a warning
    /// (the option is then ignored, or its value).
    Said(Diagnostic),
}

impl OptionProblem {
    /// An error that the reading stops at.
    pub fn error(code: Code, message: impl Into<String>) -> OptionProblem {
        OptionProblem::Said(Diagnostic::error(code, message))
    }

    /// A warning.
    pub fn warning(code: Code, message: impl Into<String>) -> OptionProblem {
        OptionProblem::Said(Diagnostic::warning(code, message))
    }

    /// What the linker says of it, if anything.
    pub fn message(&self) -> Option<Diagnostic> {
        Some(match self {
            OptionProblem::Unknown(o) => Diagnostic::warning(
                Code::UNKNOWN_OPTION,
                format!("unknown option '{o}', skipped"),
            ),
            OptionProblem::NotYet(o) => {
                Diagnostic::error(None, format!("'{o}' is not supported yet"))
            }
            OptionProblem::Ignored(_) => return None,
            OptionProblem::Bad(m) => Diagnostic::error(Code::OPTION_SYNTAX, m.clone()),
            OptionProblem::Missing(o) => Diagnostic::error(
                Code::MISSING_VALUE,
                format!("a value is missing for option '{o}'"),
            ),
            OptionProblem::Said(d) => d.clone(),
        })
    }

    /// Whether nothing after it is read (as link.exe stops at it); another
    /// error ends the link when the whole command line is read.
    pub fn stops(&self) -> bool {
        match self {
            OptionProblem::Bad(_) => true,
            OptionProblem::Said(d) => d.is_error(),
            _ => false,
        }
    }
}

/// The size of a page of memory, which sections are mapped by.
pub const PAGE: u32 = 0x1000;

/// LNK4226's message: `align`, `/ALIGN`'s or `/SECTION`'s, is more than
/// Windows maps sections by.
pub fn alignment_past_a_page(align: u32) -> String {
    format!(
        "an alignment of {align} is more than a page ({PAGE}): Windows may refuse to load the image"
    )
}

/// Whether `/DELAYLOAD` refuses DLL `dll` (case aside; its extension
/// included, as `/DELAYLOAD` names DLLs): the system's and the C run-time
/// libraries a program is loaded with, as link.exe 14.52 has them. (Its list
/// has no `msvcr100.dll`, nor `ucrtbase.dll` and `vcruntime140.dll`.)
fn never_delay_loaded(dll: &str) -> bool {
    const DLLS: [&str; 17] = [
        "kernel32.dll",
        "kernelbase.dll",
        "ntdll.dll",
        "msvcrt.dll",
        "msvcrtd.dll",
        "msvcr70.dll",
        "msvcr70d.dll",
        "msvcr71.dll",
        "msvcr71d.dll",
        "msvcr80.dll",
        "msvcr80d.dll",
        "msvcr90.dll",
        "msvcr90d.dll",
        "msvcr110.dll",
        "msvcr110d.dll",
        "msvcr120.dll",
        "msvcr120d.dll",
    ];
    DLLS.iter().any(|d| d.eq_ignore_ascii_case(dll))
}

/// The words of an option's value that is a list of them, in lower case
/// (an empty one without a value: no option takes that).
fn words(value: Option<&str>) -> Vec<String> {
    let value = value.unwrap_or_default();
    value.split(',').map(str::to_ascii_lowercase).collect()
}

/// A number as link.exe 14.52 reads an option's: spaces and tabs first, a
/// sign, then `0x` hexadecimal, `0` octal or decimal digits to the end, in
/// 64 bits that wrap (`-1` is all ones; `/STACK:-4096` reserves
/// 0xFFFFFFFFFFFFF000).
pub fn parse_number(s: &str) -> Option<u64> {
    let s = s.trim_start_matches([' ', '\t']);
    let (negative, s) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let (radix, digits) = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        (16, h)
    } else if s.len() > 1 && s.starts_with('0') {
        (8, &s[1..])
    } else {
        (10, s)
    };
    if digits.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for c in digits.chars() {
        n = n
            .wrapping_mul(u64::from(radix))
            .wrapping_add(u64::from(c.to_digit(radix)?));
    }
    Some(if negative { n.wrapping_neg() } else { n })
}

/// `/VERSION` and `/OSVERSION`'s `major[.minor]` as link.exe 14.52 reads
/// it: each part decimal (a sign allowed, in 32 bits that wrap), LNK1117
/// if it isn't, LNK1147 above 65535; after a `,`, the rest ignored
/// (LNK4056, said by the caller).
fn parse_image_version(s: &str) -> Result<((u16, u16), bool), Code> {
    let (s, extra) = match s.split_once(',') {
        Some((v, _)) => (v, true),
        None => (s, false),
    };
    let part = |p: &str| -> Result<u16, Code> {
        let p = p.trim_start_matches([' ', '\t']);
        let (negative, p) = match p.as_bytes().first() {
            Some(b'-') => (true, &p[1..]),
            Some(b'+') => (false, &p[1..]),
            _ => (false, p),
        };
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Code::OPTION_SYNTAX);
        }
        let n = p.bytes().fold(0u32, |n, b| {
            n.wrapping_mul(10).wrapping_add(u32::from(b - b'0'))
        });
        u16::try_from(if negative { n.wrapping_neg() } else { n }).map_err(|_| Code::BAD_NUMBER)
    };
    let (major, minor) = s.split_once('.').unwrap_or((s, "0"));
    Ok(((part(major)?, part(minor)?), extra))
}

/// `major[.minor]`.
fn parse_version(s: &str) -> Option<(u16, u16)> {
    let (a, b) = s.split_once('.').unwrap_or((s, "0"));
    Some((a.trim().parse().ok()?, b.trim().parse().ok()?))
}

/// `/STACK` and `/HEAP`'s `[reserve][,commit]` as link.exe 14.52 reads
/// it: each a number ([`parse_number`]) rounded up to 4 (in 64 bits that
/// wrap); the reserve may be left out (`,4`), not the commit (`4,` is
/// LNK1147); a third part ignored (LNK4056, by the caller).
fn parse_sizes(s: &str) -> Option<(Option<u64>, Option<u64>, bool)> {
    let round = |n: u64| n.wrapping_add(3) & !3;
    let mut parts = s.splitn(3, ',');
    let reserve = match parts.next().unwrap_or_default() {
        "" => None,
        r => Some(round(parse_number(r)?)),
    };
    let commit = match parts.next() {
        Some(c) => Some(round(parse_number(c)?)),
        None => None,
    };
    (reserve.is_some() || commit.is_some()).then_some((reserve, commit, parts.next().is_some()))
}

/// `a=b`.
fn pair(v: &str) -> Option<(String, String)> {
    pair_of(v).map(|(a, b)| (a.to_owned(), b.to_owned()))
}

/// `a=b`, not copied.
fn pair_of(v: &str) -> Option<(&str, &str)> {
    let (a, b) = v.split_once('=')?;
    (!a.is_empty() && !b.is_empty()).then_some((a, b))
}

/// The options `link.exe` 14.52 wants a value for: without one (`/OUT`),
/// LNK1146 before anything else of theirs (probed, each option of
/// [`KNOWN`]).
const NEEDS_VALUE: &[&str] = &[
    "align",
    "alternatename",
    "arm64xfunctionpadminx64",
    "assemblylinkresource",
    "assemblymodule",
    "assemblymodulemap",
    "assemblyresource",
    "base",
    "cgthreads",
    "clrimagetype",
    "clrloaderoptimization",
    "clrsignhash",
    "clrsupportlasterrordll",
    "clrthreadattribute",
    "coffsecttopdbstrm",
    "cvtres",
    "d2",
    "debugtype",
    "decisiondir",
    "def",
    "defaultlib",
    "delay",
    "delayload",
    "dependentloadflag",
    "disallowlib",
    "dllrename",
    "dynamicvaluefixupsym",
    "encpadsize",
    "entry",
    "expectedoutputsize",
    "experimental",
    "export",
    "exportarm64native",
    "fe",
    "filealign",
    "funcoverridedisablefunc",
    "funcoverrideemitcand",
    "guard",
    "guardsym",
    "heap",
    "icfsection",
    "idlout",
    "ignore",
    "ilk",
    "implib",
    "impthunkalign",
    "include",
    "includecoffsection",
    "keycontainer",
    "keyfile",
    "last",
    "layoutpagesize",
    "ltcgout",
    "machine",
    "manifestdependency",
    "manifestfile",
    "manifestinput",
    "mapinfo",
    "maxilksize",
    "merge",
    "midl",
    "midlexe",
    "minpdbpathlen",
    "mt",
    "natvis",
    "noilinkcoffgrppad",
    "objmap",
    "onfailrepro",
    "opt",
    "order",
    "osversion",
    "out",
    "pchmap",
    "pdb",
    "pdbaltpath",
    "pdbinject",
    "pdbmap",
    "pdbpagesize",
    "pdbthreads",
    "section",
    "sourcelink",
    "stack",
    "stub",
    "subsystem",
    "swaprun",
    "tlbid",
    "tlbout",
    "version",
    "winmdfile",
    "winmdkeycontainer",
    "winmdkeyfile",
];

/// The options `link.exe` 14.52 takes no value for: a value (`/NOENTRY:x`)
/// is LNK4056 and ignored, the option taken (probed, each option of
/// [`KNOWN`]).
const TAKES_NO_VALUE: &[&str] = &[
    "allowimagesizeover2gb",
    "allpdata",
    "arm64hazardexist",
    "arm64hazardfree",
    "arm64xaggressiverwdatafold",
    "arm64xcrossdebug",
    "arm64xcrossresolve",
    "arm64xemulatorbuild",
    "arm64xfastforward",
    "arm64xfoldrwdata",
    "arm64xhack",
    "arm64xnomergeimports",
    "arm64xnoreorderobjs",
    "brepro",
    "clrnetcore",
    "db",
    "didatownsection",
    "discardtrack",
    "dynamicdeopt-allowicf",
    "dynamicdeopt-deoptlink",
    "emitpogophaseinfo",
    "exportarm64native",
    "forcewinmdversion12",
    "fullbuild",
    "hybriddefupgrade",
    "ignoreidl",
    "integritycheck",
    "kernel",
    "lowmemory",
    "noassembly",
    "nocoffgrpinfo",
    "nocomentry",
    "noentry",
    "noexp",
    "noimplib",
    "nolinkrepro",
    "nologo",
    "noonfailrepro",
    "nooptgids",
    "nooptidata",
    "nooptrefbeforeltcg",
    "noopttls",
    "novcfeature",
    "noxdatamerge",
    "odr",
    "odrignoresamesize",
    "preprocessallmodules",
    "profile",
    "release",
    "reportnoncomdatguardfunc",
    "retryonfileopenfailure",
];

/// Options `link.exe` 14.52 takes `:NO` for and no other value (another,
/// LNK1117), checked before the option's own (those documented so; the
/// probes saw others refuse every value they tried, but not every value).
const YES_OR_NO: &[&str] = &[
    "allowbind",
    "appcontainer",
    "cetcompat",
    "clrunmanagedcodecheck",
    "delaysign",
    "dynamicbase",
    "emittoolversioninfo",
    "fixed",
    "highentropyva",
    "inferasanlibs",
    "largeaddressaware",
    "nxcompat",
    "safeseh",
    "time",
    "tsaware",
    "winmddelaysign",
];

/// The options whose value `link.exe` 14.52 reads as a number (one it
/// can't, LNK1147: [`parse_number`]), checked before the option's own
/// (up to a `,`) for those turbonop-link doesn't take.
const NUMBER_VALUED: &[&str] = &[
    "align",
    "arm64xfunctionpadminx64",
    "base",
    "cgthreads",
    "dependentloadflag",
    "encpadsize",
    "expectedoutputsize",
    "exportpadmin",
    "filealign",
    "functionpadmin",
    "heap",
    "ignore",
    "impthunkalign",
    "layoutpagesize",
    "maxilksize",
    "minpdbpathlen",
    "pdbpagesize",
    "pdbthreads",
    "stack",
    "tlbid",
    "wx",
];

/// Options link.exe 14.52 takes only from an object's directives: given on
/// the command line, LNK4044, ignored.
const DIRECTIVE_ONLY: &[&str] = &[
    "altsourcefiles",
    "arm64xsameaddress",
    "clrheader",
    "failifmismatch",
    "throwingnew",
];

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

/// The options for which `link.exe` 14.52 takes an empty value (`/X:`);
/// any other's is LNK1146.
const EMPTY_VALUE_TAKEN: &[&str] = &["linkrepro", "linkreprofullpathrsp", "linkreprotarget"];

/// Whether `value` is absent or `:NO` (for options such as
/// `/DYNAMICBASE[:NO]`): `Some(true)` for the option, `Some(false)` for
/// `:NO`, `None` for anything else.
fn yes_no(value: Option<&str>) -> Option<bool> {
    match value {
        None => Some(true),
        Some(v) if v.eq_ignore_ascii_case("no") => Some(false),
        _ => None,
    }
}

/// The options of `link.exe` 14.52's option table (its own list of the
/// words it takes, the documented and the undocumented), lower case.
/// What isn't here and isn't one of the common options handled by name
/// is unknown to `link.exe` too.
pub const KNOWN: &[&str] = &[
    "align",
    "allowbind",
    "allowimagesizeover2gb",
    "allowisolation",
    "allpdata",
    "alternatename",
    "altsourcefiles",
    "appcontainer",
    "arm64hazardexist",
    "arm64hazardfree",
    "arm64xaggressiverwdatafold",
    "arm64xcrossdebug",
    "arm64xcrossresolve",
    "arm64xemulatorbuild",
    "arm64xfastforward",
    "arm64xfoldrwdata",
    "arm64xfunctionpadminx64",
    "arm64xhack",
    "arm64xnewchameleonlibfmt",
    "arm64xnomergeimports",
    "arm64xnoreorderobjs",
    "arm64xsameaddress",
    "arm64xuselegacyffs",
    "assemblydebug",
    "assemblylinkresource",
    "assemblymodule",
    "assemblymodulemap",
    "assemblyresource",
    "base",
    "baserelocclustering",
    "brepro",
    "cetcompat",
    "cetcompatstrict",
    "cetdynamicapisinproc",
    "cetipvalidationrelaxed",
    "cgthreads",
    "clrheader",
    "clrimagetype",
    "clrloaderoptimization",
    "clrnetcore",
    "clrrvaentry",
    "clrsignhash",
    "clrsupportlasterror",
    "clrsupportlasterrordll",
    "clrthreadattribute",
    "clrunmanagedcodecheck",
    "coffsecttopdbstrm",
    "crashondiag",
    "cvtres",
    "cxxmodulestrongownership",
    "d2",
    "db",
    "debug",
    "debugtype",
    "decisiondir",
    "def",
    "defarm64native",
    "defaultlib",
    "delay",
    "delayload",
    "delaysign",
    "dependentloadflag",
    "didatownsection",
    "disallowlib",
    "discardtrack",
    "dll",
    "dllrename",
    "driver",
    "dynamicbase",
    "dynamicdeopt",
    "dynamicdeopt-allowicf",
    "dynamicdeopt-deoptlink",
    "dynamicvaluefixupsym",
    "editandcontinue",
    "emitasx64image",
    "emitpogophaseinfo",
    "emittoolversioninfo",
    "emitvolatilemetadata",
    "enclave",
    "encpadsize",
    "entry",
    "errorreport",
    "etm",
    "expectedoutputsize",
    "experimental",
    "export",
    "exportarm64native",
    "exportpadmin",
    "failifmismatch",
    "fastfail",
    "fastgenprofile",
    "fe",
    "filealign",
    "fixed",
    "force",
    "forcewinmdversion12",
    "fullbuild",
    "funcoverride",
    "funcoverridedisablefunc",
    "funcoverrideemitcand",
    "funcoverrideoncallsites",
    "functionpadmin",
    "genpdbfromscratch",
    "genprofile",
    "guard",
    "guardsym",
    "heap",
    "highentropyva",
    "hotpatchcompatible",
    "hybriddefupgrade",
    "hybridexportthunks",
    "hybriduseguestmachine",
    "icfsection",
    "idlout",
    "ignore",
    "ignoreidl",
    "ilk",
    "iltcgwarningoff",
    "implib",
    "impthunkalign",
    "include",
    "includecoffsection",
    "incremental",
    "inferasanlibs",
    "integritycheck",
    "kernel",
    "keycontainer",
    "keyfile",
    "largeaddressaware",
    "last",
    "layoutpagesize",
    "libpath",
    "linkrepro",
    "linkreprofullpathrsp",
    "linkreprotarget",
    "lowmemory",
    "ltcg",
    "ltcgasmlist",
    "ltcgout",
    "machine",
    "manifest",
    "manifestdependency",
    "manifestfile",
    "manifestinput",
    "manifestuac",
    "map",
    "mapinfo",
    "maxilksize",
    "merge",
    "midl",
    "midlexe",
    "minpdbpathlen",
    "mt",
    "natvis",
    "noassembly",
    "nocoffgrpinfo",
    "nocomentry",
    "nod",
    "nodefaultlib",
    "noentry",
    "noexp",
    "nofunctionpadsection",
    "noilinkcoffgrppad",
    "noimplib",
    "nolinkrepro",
    "nologo",
    "noonfailrepro",
    "nooptgids",
    "nooptidata",
    "nooptrefbeforeltcg",
    "noopttls",
    "novcfeature",
    "noxdatamerge",
    "nxcompat",
    "objmap",
    "odr",
    "odrignoresamesize",
    "onfailrepro",
    "opt",
    "opticfbytecomp",
    "order",
    "osversion",
    "out",
    "pchmap",
    "pdb",
    "pdbaltpath",
    "pdbinject",
    "pdbmap",
    "pdbpagesize",
    "pdbrpc",
    "pdbstripped",
    "pdbthreads",
    "preprocessallmodules",
    "profile",
    "release",
    "reportnoncomdatguardfunc",
    "retryonfileopenfailure",
    "safeseh",
    "section",
    "sourcelink",
    "stack",
    "stub",
    "subsystem",
    "swaprun",
    "throwingnew",
    "time",
    "tlbid",
    "tlbout",
    "tsaware",
    "useprofile",
    "verbose",
    "version",
    "wholearchive",
    "winmd",
    "winmddelaysign",
    "winmdfile",
    "winmdkeycontainer",
    "winmdkeyfile",
    "wowa64",
    "wx",
];

/// Options that mean nothing for a native user-mode image turbonop-link
/// writes (managed code, `link.exe`'s own machinery, its tools'
/// switches), accepted and ignored.
const IGNORED: &[&str] = &[
    "assemblydebug",
    "assemblylinkresource",
    "assemblymodule",
    "assemblyresource",
    "cgthreads",
    "clrloaderoptimization",
    "clrsupportlasterror",
    "clrthreadattribute",
    "clrunmanagedcodecheck",
    "delaysign",
    "editandcontinue",
    "experimental",
    "idlout",
    "ignoreidl",
    "iltcgwarningoff",
    "keycontainer",
    "keyfile",
    "lowmemory",
    "midl",
    "noassembly",
    "pdbthreads",
    "tlbid",
    "tlbout",
];

/// Whether a value is one of `words`, in any case.
fn one_of(value: Option<&str>, words: &[&str]) -> bool {
    value.is_some_and(|v| words.iter().any(|w| v.eq_ignore_ascii_case(w)))
}

/// A list of warning numbers, as `/IGNORE` and `/WX` take it: each a
/// number ([`parse_number`]) from 4000 to 4999. `Err(true)` when the
/// first is empty (LNK1146), `Err(false)` for another bad one (LNK1147).
fn warning_numbers(v: &str) -> Result<Vec<Code>, bool> {
    let mut list = Vec::new();
    for (i, part) in v.split(',').enumerate() {
        if i == 0 && part.is_empty() {
            return Err(true);
        }
        let number = parse_number(part).and_then(|n| u32::try_from(n).ok());
        list.push(number.and_then(Code::warning).ok_or(false)?);
    }
    Ok(list)
}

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
            // (Only a directive may give these: on the command line
            // link.exe doesn't know them, LNK4044; an empty value, LNK1146.)
            Arg::Option { name, value, .. } if DIRECTIVE_ONLY.contains(&name.as_ref()) => {
                diags.push(if value.as_deref() == Some("") {
                    OptionProblem::Missing(a.to_string())
                } else {
                    OptionProblem::Unknown(a.to_string())
                });
            }
            Arg::Option { name, value, .. } => apply(&mut c, name, value.as_deref(), a, diags),
        }
    }
    // (Its options' words, as the command line has them: its inputs apart,
    // in `inputs`.)
    c.command = crate::identity::stable_id(&[args
        .iter()
        .filter(|a| !matches!(a, Arg::Input(_)))
        .map(|a| {
            format!(
                "{a:?}
"
            )
        })
        .collect::<String>()
        .as_bytes()]);
    c.option_exports = c.exports.len();
    // `/INCREMENTAL` given, and an option that rules it out: link.exe's
    // LNK4075, naming one (in this order: /LTCG, /PROFILE, /FORCE,
    // /OPT:ICF, /OPT:REF, /ORDER, /RELEASE), but /OPT:LBR, which only the
    // first four come before, is its LNK1295. (/DEBUG's implied
    // /INCREMENTAL goes without a word.)
    let mut incremental_lbr = false;
    let incremental_kernel = c.kernel && c.incremental == Some(true);
    if c.incremental == Some(true) && !c.kernel {
        const LBR: &str = "/OPT:LBR";
        let reason = [
            (c.ltcg, "/LTCG"),
            (c.profile, "/PROFILE"),
            (c.force_multiple || c.force_unresolved, "/FORCE"),
            (c.opt_icf == Some(true), "/OPT:ICF"),
            (c.opt_lbr == Some(true), LBR),
            (c.opt_ref == Some(true), "/OPT:REF"),
            (c.order.is_some(), "/ORDER"),
            (c.release || c.driver.is_some(), "/RELEASE"),
        ]
        .into_iter()
        .find_map(|(given, name)| given.then_some(name));
        incremental_lbr = reason == Some(LBR);
        if let Some(name) = reason.filter(|_| !incremental_lbr) {
            diags.push(OptionProblem::warning(
                Code::OPTION_WITHOUT_EFFECT,
                format!("'/INCREMENTAL' has no effect together with '{name}'"),
            ));
        }
    }
    // `/FIXED` and `/DYNAMICBASE` both given (as they last are): link.exe's
    // LNK1295, even with `/PROFILE`. Else `/PROFILE` keeps the relocations,
    // LNK4075 if `/FIXED` was given.
    if c.fixed == Some(true) && c.dynamic_base == Some(true) {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/FIXED' can't be combined with '/DYNAMICBASE'; remove '/FIXED'",
        ));
    } else if incremental_kernel {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/INCREMENTAL' can't be combined with '/KERNEL'; remove '/INCREMENTAL'",
        ));
    } else if incremental_lbr {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/INCREMENTAL' can't be combined with '/OPT:LBR'; remove '/INCREMENTAL'",
        ));
    } else if c.fixed == Some(true) && c.profile {
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            "'/FIXED' has no effect together with '/PROFILE'",
        ));
    }
    // (`/DEBUGTYPE:FIXUP` lists the relocations of an image whose code
    // doesn't move: as link.exe's, not incremental.)
    if c.debug_fixup {
        c.turbonop.incremental = false;
    }
    // (`/ALIGN` is for drivers: link.exe's warning, after the options. Of
    // `/SECTION`'s `ALIGN=`, when the section is there.)
    if c.align.is_some() && c.driver.is_none() {
        diags.push(OptionProblem::warning(
            Code::ALIGNMENT_WITHOUT_DRIVER,
            "/ALIGN is meant for /DRIVER links: Windows may refuse to load the image",
        ));
    }
    if let Some(align) = c.align.filter(|&a| a > PAGE && c.driver.is_some()) {
        diags.push(OptionProblem::warning(
            Code::ALIGNMENT_ABOVE_PAGE,
            alignment_past_a_page(align),
        ));
    }
    if c.align.is_some() && c.subsystem == Some(Subsystem::EfiRom) {
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            "'/ALIGN' has no effect together with '/SUBSYSTEM:EFI_ROM'",
        ));
    }
    // (A patch keeps neither an image mapped whole, its file laid out as
    // memory is, nor sections aligned to their own.)
    if c.align.is_some_and(|a| a < PAGE) || c.sections.iter().any(|s| s.align.is_some()) {
        c.turbonop.incremental = false;
    }
    // Options a DLL ignores (LNK4075) or rules out (LNK1295, the link
    // ends), and `/DELAYSIGN` with no key (LNK1220): link.exe's, after the
    // options are read.
    let given = |option: &str| {
        args.iter().any(|a| {
            matches!(a, Arg::Option { name, value, .. }
                if name == option && value.as_deref().is_none_or(|v| !v.eq_ignore_ascii_case("no")))
        })
    };
    let given_at_all = |option: &str| {
        args.iter()
            .any(|a| matches!(a, Arg::Option { name, .. } if name == option))
    };
    // `/NOENTRY` is for DLLs (LNK1325); `/MANIFEST` not for drivers
    // (LNK1295).
    if c.entry == Entry::None && !c.dll {
        diags.push(OptionProblem::error(
            Code::NO_ENTRY_IS_FOR_DLLS,
            "/NOENTRY is for DLLs; remove it, or add /DLL",
        ));
    }
    if c.driver.is_some() && c.manifest != Manifest::No {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/MANIFEST' can't be combined with '/DRIVER'; remove '/MANIFEST'",
        ));
    }
    // A DLL the delay-load helper itself needs stays an ordinary import:
    // link.exe's LNK4194, once for each DLL.
    let mut refused: Vec<String> = Vec::new();
    c.delay_load.retain(|dll| {
        if !never_delay_loaded(dll) {
            return true;
        }
        if !refused.iter().any(|r| r.eq_ignore_ascii_case(dll)) {
            refused.push(dll.clone());
        }
        false
    });
    for dll in refused {
        diags.push(OptionProblem::warning(
            Code::CANNOT_DELAY_LOAD,
            format!("{dll} can't be delay-loaded; it is loaded with the program"),
        ));
    }
    if !c.delay_load.is_empty()
        && let Some(reason) = match (c.driver, c.subsystem) {
            (Some(_), _) => Some("/DRIVER"),
            (None, Some(Subsystem::Native)) => Some("/SUBSYSTEM:NATIVE"),
            _ => None,
        }
    {
        c.delay_load.clear();
        diags.push(OptionProblem::warning(
            Code::OPTION_WITHOUT_EFFECT,
            format!("'/DELAYLOAD' has no effect together with '{reason}'"),
        ));
    }
    // (An image with a checksum, written whole: the patch doesn't keep
    // it.)
    if c.needs_checksum() {
        c.turbonop.incremental = false;
    }
    if c.dll && given_at_all("allowisolation") {
        diags.push(OptionProblem::error(
            Code::OPTIONS_CONFLICT,
            "'/ALLOWISOLATION' can't be combined with '/DLL'; remove '/ALLOWISOLATION'",
        ));
    }
    if !c.dll && given_at_all("noassembly") {
        diags.push(OptionProblem::error(
            Code::NEEDS_OTHER_OPTION,
            "/NOASSEMBLY is for a DLL: give /DLL too",
        ));
    } else if given("delaysign") && !given_at_all("keyfile") && !given_at_all("keycontainer") {
        diags.push(OptionProblem::error(
            Code::NEEDS_OTHER_OPTION,
            "/DELAYSIGN needs a key: give /KEYFILE or /KEYCONTAINER",
        ));
    }
    c
}

pub(crate) fn apply(
    c: &mut Config,
    name: &str,
    value: Option<&str>,
    arg: &Arg,
    d: &mut Vec<OptionProblem>,
) {
    // link.exe's checks of a value by the option's kind, before the
    // option's own: none where one is wanted, or an empty one (`/X:`),
    // LNK1146; one where none is taken, LNK4056, the option taken.
    let wanted = value.is_none() && NEEDS_VALUE.contains(&name);
    if wanted || (value == Some("") && !EMPTY_VALUE_TAKEN.contains(&name)) {
        d.push(OptionProblem::Missing(arg.to_string()));
        return;
    }
    let value = match value {
        Some(_) if TAKES_NO_VALUE.contains(&name) => {
            d.push(OptionProblem::warning(
                Code::EXTRA_VALUES,
                format!("more values than needed, the rest unused, for option '{arg}'"),
            ));
            None
        }
        v => v,
    };
    if let Some(v) = value
        && YES_OR_NO.contains(&name)
        && !v.eq_ignore_ascii_case("no")
    {
        d.push(OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!(
                "syntax error in option '{}'",
                arg.to_string().trim_start_matches(['/', '-'])
            ),
        ));
        return;
    }
    // (A value link.exe can't read: LNK1117, the option as given without
    // its `/`; a number: LNK1147, with it. Written only when wanted.)
    let given = || arg.to_string();
    let bad = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::error(
            Code::OPTION_SYNTAX,
            format!(
                "syntax error in option '{}'",
                given().trim_start_matches(['/', '-'])
            ),
        ));
    };
    let bad_number = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::error(
            Code::BAD_NUMBER,
            format!("not a number this option can take: '{}'", given()),
        ));
    };
    let extra = |d: &mut Vec<OptionProblem>| {
        d.push(OptionProblem::warning(
            Code::EXTRA_VALUES,
            format!(
                "more values than needed, the rest unused, for option '{}'",
                given()
            ),
        ));
    };
    // (A value an option takes none of: LNK4056, the value ignored.)
    let no_value = |d: &mut Vec<OptionProblem>| {
        if value.is_some() {
            d.push(OptionProblem::warning(
                Code::EXTRA_VALUES,
                format!(
                    "more values than needed, the rest unused, for option '{}'",
                    given()
                ),
            ));
        }
    };
    let need = |d: &mut Vec<OptionProblem>| -> Option<String> {
        match value {
            Some(v) if !v.is_empty() => Some(v.to_owned()),
            _ => {
                d.push(OptionProblem::Missing(arg.to_string()));
                None
            }
        }
    };
    macro_rules! flag {
        ($field:expr) => {
            match yes_no(value) {
                Some(b) => $field = b.into(),
                None => bad(d),
            }
        };
    }
    if name == "manifest" {
        c.manifest_given = true;
    }
    match name {
        "out" => c.out = need(d).map(PathBuf::from),
        // (After a `,`, the rest ignored: LNK4056, after the value's own
        // warning.)
        "machine" => {
            let v = value.unwrap_or_default();
            let (v, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            match Machine::parse(v) {
                Some(m) => c.machine = Some(m),
                None if v.eq_ignore_ascii_case("arm") => d.push(OptionProblem::error(Code::MACHINE_NOT_SUPPORTED,
                    "/MACHINE:ARM is for 32-bit ARM images, which are no longer made",
                )),
                None if ["arm64ec", "arm64x", "ebc"]
                    .iter()
                    .any(|m| v.eq_ignore_ascii_case(m)) =>
                {
                    d.push(OptionProblem::NotYet(format!("/MACHINE:{v}")));
                }
                // (link.exe's: a warning, the option ignored.)
                None => d.push(OptionProblem::warning(Code::UNKNOWN_MACHINE,
                    format!(
                        "invalid value '{v}', not a machine known here (ARM64, ARM64X, EBC, X64, X86), so the option is skipped"
                    ),
                )),
            }
            if more {
                extra(d);
            }
        }
        // (`/DLL` takes no value: `/DLL:YES` is LNK1117.)
        "dll" if value.is_some() => bad(d),
        "dll" => c.dll = true,
        // (Either undoes the other: the last given counts.)
        "entry" => {
            if let Some(name) = need(d) {
                c.entry = Entry::Named(name);
            }
        }
        "noentry" => c.entry = Entry::None,
        "subsystem" => {
            let Some(v) = need(d) else { return };
            let (s, ver) = match v.split_once(',') {
                Some((s, ver)) => (s, Some(ver)),
                None => (v.as_str(), None),
            };
            let Some(s) = Subsystem::parse(s) else {
                return bad(d);
            };
            c.subsystem = Some(s);
            // (A checksum, which the kernel and firmware check, and an EFI
            // image a DLL: as link.exe, whatever `/SUBSYSTEM` follows.)
            c.release |= s == Subsystem::Native || s.is_before_windows();
            c.dll |= s.is_efi();
            if let Some(ver) = ver {
                match parse_version(ver) {
                    Some(v) => {
                        c.subsystem_version = Some(v);
                        c.subsystem_version_text = Some(ver.to_owned());
                    }
                    None => bad(d),
                }
            }
        }
        "osversion" | "version" => match parse_image_version(value.unwrap_or_default()) {
            Ok((v, more)) => {
                if more {
                    extra(d);
                }
                if name == "version" {
                    c.version = v;
                } else {
                    c.os_version = Some(v);
                }
            }
            Err(Code::BAD_NUMBER) => bad_number(d),
            Err(_) => bad(d),
        },
        "base" => {
            // `/BASE:address[,size]`, or `/BASE:@file,key` (a key is
            // needed: LNK1146 without one, as link.exe).
            let Some(v) = need(d) else { return };
            if let Some(file) = v.strip_prefix('@') {
                match file.rsplit_once(',') {
                    Some((f, key)) if !f.is_empty() && !key.is_empty() => {
                        c.base_file = Some((PathBuf::from(f), key.to_owned()));
                    }
                    _ => d.push(OptionProblem::Missing(arg.to_string())),
                }
                return;
            }
            // (Numbers link.exe can't read: LNK1147; a third part,
            // LNK1111.)
            let mut parts = v.split(',');
            let base = parts.next().and_then(parse_number);
            // (The size not negative.)
            let size = parts
                .next()
                .map(|s| parse_number(s).filter(|_| !s.trim_start().starts_with('-')));
            if parts.next().is_some() {
                return d.push(OptionProblem::error(
                    Code::BAD_BASE,
                    format!("/BASE can't be '{v}'"),
                ));
            }
            match (base, size) {
                (Some(b), None) => c.base = Some(b),
                (Some(b), Some(Some(s))) => {
                    c.base = Some(b);
                    c.base_max = Some(s);
                }
                _ => bad_number(d),
            }
        }
        "fixed" => flag!(c.fixed),
        "dynamicbase" => flag!(c.dynamic_base),
        "nxcompat" => match yes_no(value) {
            Some(b) => c.nx_compat = Some(b),
            None => bad(d),
        },
        "highentropyva" => match yes_no(value) {
            Some(b) => c.high_entropy_va = Some(b),
            None => bad(d),
        },
        "largeaddressaware" => match yes_no(value) {
            Some(b) => c.large_address_aware = Some(b),
            None => bad(d),
        },
        "tsaware" => match yes_no(value) {
            Some(b) => c.ts_aware = Some(b),
            None => bad(d),
        },
        "appcontainer" => flag!(c.app_container),
        "hotpatchcompatible" => flag!(c.hot_patch_compatible),
        "cetcompat" => flag!(c.cet_compat),
        "cetcompatstrict" => flag!(c.cet_compat_strict),
        "cetdynamicapisinproc" => flag!(c.cet_dynamic_apis_in_proc),
        "cetipvalidationrelaxed" => flag!(c.cet_ip_validation_relaxed),
        "allowbind" => flag!(c.allow_bind),
        "allowisolation" => flag!(c.allow_isolation),
        "integritycheck" => flag!(c.integrity_check),
        "guard" => {
            for p in need(d).unwrap_or_default().split(',') {
                match p.to_ascii_lowercase().as_str() {
                    "cf" => (c.guard_cf, c.guard_longjmp) = (true, true),
                    "no" => {
                        (c.guard_cf, c.guard_ehcont) = (false, false);
                        (c.guard_longjmp, c.guard_memcpy) = (false, false);
                    }
                    "ehcont" => c.guard_ehcont = true,
                    "noehcont" => c.guard_ehcont = false,
                    "longjmp" => c.guard_longjmp = true,
                    "nolongjmp" => c.guard_longjmp = false,
                    "memcpy" => c.guard_memcpy = true,
                    "nomemcpy" => c.guard_memcpy = false,
                    // (Its image is /GUARD:CF's: link.exe 14.52 changes
                    // nothing for it, delay loading or not.)
                    "delayloadsignret" => {}
                    // Kernel-mode retpoline (a dynamic value relocation
                    // table) and XFG.
                    "retpoline" | "xfg" => {
                        d.push(OptionProblem::NotYet(format!("/GUARD:{p}")));
                    }
                    _ => bad(d),
                }
            }
        }
        // (A commit larger than the reserve: LNK1229, as link.exe's.)
        "stack" | "heap" => {
            let Some((reserve, commit, more)) = value.and_then(parse_sizes) else {
                return bad_number(d);
            };
            if more {
                extra(d);
            }
            let (sizes, given) = if name == "stack" {
                (&mut c.stack, &mut c.stack_given)
            } else {
                (&mut c.heap, &mut c.heap_given)
            };
            *given = true;
            let reserve = reserve.unwrap_or(sizes.0);
            if commit.is_some_and(|commit| commit > reserve) {
                return d.push(OptionProblem::error(
                    Code::COMMIT_ABOVE_RESERVE,
                    format!(
                        "more memory committed than reserved by '/{}'",
                        name.to_ascii_uppercase()
                    ),
                ));
            }
            *sizes = (reserve, commit);
        }
        // (A number in 32 bits that wrap, link.exe's; after a `,`, the
        // rest ignored.)
        "align" | "filealign" => {
            let v = value.unwrap_or_default();
            let (v, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            let Some(n) = parse_number(v) else {
                return bad_number(d);
            };
            if more {
                extra(d);
            }
            #[allow(clippy::cast_possible_truncation)]
            match Some(n as u32) {
                Some(n) if n.is_power_of_two() && name == "align" => c.align = Some(n),
                Some(n) if n.is_power_of_two() => c.file_align = Some(n),
                // (Not a power of 2: link.exe's warning, the default kept.)
                Some(n) => d.push(OptionProblem::warning(
                    Code::NOT_A_POWER_OF_TWO,
                    format!(
                        "{n} isn't a power of 2, so '/{}' keeps its default",
                        name.to_ascii_uppercase()
                    ),
                )),
                None => {}
            }
        }
        // (No value: nothing, as link.exe.)
        "libpath" => {
            if let Some(v) = value {
                c.lib_paths.push(v.into());
            }
        }
        "defaultlib" => {
            if let Some(v) = need(d) {
                c.default_libs.push(v);
            }
        }
        "nodefaultlib" | "nod" => match value {
            None | Some("") => c.no_default_lib = NoDefaultLib::All,
            Some(v) => match &mut c.no_default_lib {
                NoDefaultLib::All => {}
                NoDefaultLib::These(list) => list.push(v.to_ascii_lowercase()),
                n @ NoDefaultLib::None => {
                    *n = NoDefaultLib::These(vec![v.to_ascii_lowercase()]);
                }
            },
        },
        "include" => {
            if let Some(v) = need(d) {
                c.includes.push(v);
            }
        }
        "alternatename" if value.is_some_and(|v| v.contains(',')) => bad(d),
        "alternatename" => match value.and_then(pair_of) {
            Some((from, to)) => c.add_alternate_name(from, to),
            None => bad(d),
        },
        "merge" => match value.and_then(pair) {
            Some((from, into)) => c.merges.push(Merge {
                from,
                into,
                by: None,
            }),
            None => bad(d),
        },
        // (`/SECTION:name,attributes`: no attributes, or ones it can't
        // read, LNK1117.)
        "section" => match value
            .filter(|v| v.contains(','))
            .map(SectionAttributes::parse)
        {
            Some(Ok(s)) => c.sections.push(s),
            Some(Err(_)) | None => bad(d),
        },
        // (link.exe's LNK1161 and LNK1119 are fatal; LNK4051 for each
        // value with an extra delimiter; said in the exports pass.)
        "export" => {
            if let Some(v) = need(d) {
                if Export::extra_delimiter(&v) {
                    c.export_messages.push(Diagnostic::warning(
                        Code::EXTRA_COMMA,
                        "/EXPORT has a comma too many",
                    ));
                }
                match Export::parse_spec(&v) {
                    Ok(e) => c.exports.push(e),
                    Err(e) => c.export_messages.push(e),
                }
            }
        }
        "def" => c.def = need(d).map(PathBuf::from),
        // (After /NOIMPLIB, it asks for the library again.)
        "implib" => {
            c.implib = need(d).map(PathBuf::from);
            c.no_implib = false;
        }
        "noimplib" => c.no_implib = true,
        "noexp" => c.no_exp = true,
        "opt" => {
            // (`ICF`'s iterations: `ICF=n`, what follows ignored, or the
            // next word.)
            let words = words(need(d).as_deref());
            let mut words = words.iter().map(String::as_str).peekable();
            while let Some(p) = words.next() {
                match p {
                    "ref" => c.opt_ref = Some(true),
                    "noref" => c.opt_ref = Some(false),
                    "icf" => {
                        c.opt_icf = Some(true);
                        if let Some(n) = words.peek().and_then(|w| parse_number(w)) {
                            c.icf_iterations = Some(n);
                            words.next();
                        }
                    }
                    "noicf" => c.opt_icf = Some(false),
                    "lbr" => c.opt_lbr = Some(true),
                    "nolbr" => c.opt_lbr = Some(false),
                    // Windows 98's alignment; nothing now.
                    "win98" | "nowin98" => {}
                    _ => match p.strip_prefix("icf=").and_then(parse_number) {
                        Some(n) => {
                            c.opt_icf = Some(true);
                            c.icf_iterations = Some(n);
                            if words.next().is_some() {
                                extra(d);
                            }
                            return;
                        }
                        None => return bad(d),
                    },
                }
            }
        }
        "debug" => match value.map(str::to_ascii_lowercase).as_deref() {
            None | Some("full") => c.debug = Debug::Full,
            Some("fastlink") => {
                c.debug = Debug::FastLink;
                d.push(OptionProblem::warning(
                    Code::NO_FASTLINK,
                    "/DEBUG:FASTLINK isn't available; linking with /DEBUG:FULL",
                ));
            }
            Some("none") => c.debug = Debug::None,
            Some("ctypes" | "pdbmap") => d.push(OptionProblem::Ignored(arg.to_string())),
            Some(_) => bad(d),
        },
        "debugtype" => {
            for p in need(d).unwrap_or_default().split(',') {
                match p.to_ascii_lowercase().as_str() {
                    "cv" => {}
                    "pdata" => c.debug_pdata = true,
                    "fixup" => c.debug_fixup = true,
                    _ => bad(d),
                }
            }
        }
        "pdb" => c.pdb = need(d).map(PathBuf::from),
        "ilk" => c.ilk = need(d).map(PathBuf::from),
        "pdbaltpath" => c.pdb_alt_path = need(d),
        "pdbstripped" => {
            c.pdb_stripped = Some(match value {
                Some(path) => StrippedPdb::At(path.into()),
                None => StrippedPdb::BesidePdb,
            });
        }
        "natvis" | "sourcelink" => {
            if let Some(v) = need(d) {
                c.pdb_sources.push(PdbSource {
                    kind: if name == "natvis" {
                        PdbSourceKind::Natvis
                    } else {
                        PdbSourceKind::SourceLink
                    },
                    path: v.into(),
                });
            }
        }
        "map" => c.map = Some(value.filter(|v| !v.is_empty()).map(PathBuf::from)),
        // (Not older link.exes' `LINES` and `FIXUPS`.)
        "mapinfo" => {
            for word in words(value) {
                match word.as_str() {
                    "exports" => c.map_exports = true,
                    "pdata" => c.map_pdata = true,
                    _ => return bad(d),
                }
            }
        }
        "order" => match value.and_then(|v| v.strip_prefix('@')) {
            Some(f) if !f.is_empty() => c.order = Some(f.into()),
            _ => bad(d),
        },
        "delayload" => {
            if let Some(v) = need(d) {
                c.delay_load.push(v);
            }
        }
        "delay" => {
            for word in words(value) {
                match word.as_str() {
                    "unload" => c.delay_unload = true,
                    "nobind" => c.delay_nobind = true,
                    _ => return bad(d),
                }
            }
        }
        // (A list: LNK1117; a number not 16 bits, LNK1147.)
        "dependentloadflag" => match value {
            Some(v) if v.contains(',') => bad(d),
            v => match v.and_then(parse_number).and_then(|n| u16::try_from(n).ok()) {
                Some(n) => c.dependent_load_flag = Some(n),
                None => bad_number(d),
            },
        },
        // (A number wrapping to 32 bits, `-1` taken; after a `,`, the
        // rest ignored: LNK4056.)
        "exportpadmin" | "functionpadmin" => {
            let (v, more) = match value {
                Some(v) => v.split_once(',').map_or((v, false), |(v, _)| (v, true)),
                None => ("0", false),
            };
            let Some(n) = parse_number(v) else {
                return bad_number(d);
            };
            #[allow(clippy::cast_possible_truncation)]
            let n = Some(n as u32);
            if name == "exportpadmin" {
                c.export_pad_min = n;
            } else {
                c.function_pad_min = n;
            }
            if more {
                extra(d);
            }
        }
        "emitvolatilemetadata" => flag!(c.emit_volatile_metadata),
        "emittoolversioninfo" => flag!(c.tool_version_info),
        "emitpogophaseinfo" | "nocoffgrpinfo" => c.coff_group_info = false,
        "novcfeature" => c.vc_feature = false,
        "fastfail" => flag!(c.fast_fail),
        // (Its one value: MAPFILE.)
        "pdbinject" => match value {
            Some(v) if v.eq_ignore_ascii_case("mapfile") => c.pdb_inject_map = true,
            _ => bad(d),
        },
        "safeseh" => match yes_no(value) {
            Some(b) => c.safe_seh = Some(b),
            None => bad(d),
        },
        "stub" => c.stub = need(d).map(PathBuf::from),
        "swaprun" => {
            for word in words(value) {
                match word.as_str() {
                    "cd" => c.swap_run_cd = true,
                    "net" => c.swap_run_net = true,
                    _ => return bad(d),
                }
            }
        }
        "release" => {
            no_value(d);
            c.release = true;
        }
        "brepro" => c.repro = true,
        // (A `,` in the name: LNK1117.)
        "wholearchive" if value.is_some_and(|v| v.contains(',')) => bad(d),
        "wholearchive" => c.whole_archive.push(value.map(str::to_owned)),
        "force" if value.is_none() => {
            c.force_multiple = true;
            c.force_unresolved = true;
        }
        "force" => {
            for word in words(value) {
                match word.as_str() {
                    "multiple" => c.force_multiple = true,
                    "unresolved" => c.force_unresolved = true,
                    // (Not a plain /FORCE's: link.exe 14.52's.)
                    "guardehcont" => c.force_guard_ehcont = true,
                    "pgorepro" => d.push(OptionProblem::Ignored(arg.to_string())),
                    _ => return bad(d),
                }
            }
        }
        // (Nothing is ever sent.)
        "errorreport" if value.is_none() => {}
        "errorreport" => {
            let known = ["none", "prompt", "queue", "send"];
            if !words(value).iter().all(|w| known.contains(&w.as_str())) {
                bad(d);
            }
        }
        "manifest" => match value.map(str::to_ascii_lowercase).as_deref() {
            None => c.manifest = Manifest::SideBySide,
            Some("no") => c.manifest = Manifest::No,
            Some(v) => {
                let mut parts = v.split(',');
                if parts.next() != Some("embed") {
                    return bad(d);
                }
                let mut id = None;
                for p in parts {
                    match p
                        .strip_prefix("id=")
                        .and_then(parse_number)
                        .and_then(|n| u16::try_from(n).ok())
                    {
                        Some(n) if id.is_none() => id = Some(n),
                        _ => return bad(d),
                    }
                }
                c.manifest = Manifest::Embed { id };
            }
        },
        "manifestuac" => match value {
            None => c.manifest_uac = Some(Some(String::new())),
            Some(v) if v.eq_ignore_ascii_case("no") => c.manifest_uac = Some(None),
            Some(v) => c.manifest_uac = Some(Some(v.to_owned())),
        },
        "manifestdependency" => {
            if let Some(v) = need(d) {
                c.manifest_dependencies.push(v);
            }
        }
        "manifestfile" => c.manifest_file = need(d).map(PathBuf::from),
        // (A list: LNK1117.)
        "manifestinput" => match need(d) {
            Some(v) if v.contains(',') => bad(d),
            Some(v) => c.manifest_inputs.push(v.into()),
            None => {}
        },
        "failifmismatch" => match value.and_then(pair) {
            Some(p) => c.fail_if_mismatch.push(p),
            None => bad(d),
        },
        "wx" | "ignore" if value.is_some_and(|v| v.contains('=')) => bad(d),
        "wx" => match value {
            None => c.warnings_as_errors = Some(Vec::new()),
            Some(v) if v.eq_ignore_ascii_case("no") => c.warnings_as_errors = None,
            Some(v) => match warning_numbers(v) {
                Ok(list) => c.warnings_as_errors = Some(list),
                Err(missing) => {
                    if missing {
                        d.push(OptionProblem::Missing(arg.to_string()));
                    } else {
                        bad_number(d);
                    }
                }
            },
        },
        "ignore" => match warning_numbers(value.unwrap_or_default()) {
            Ok(list) => c.ignore_warnings.extend(list),
            Err(true) => d.push(OptionProblem::Missing(arg.to_string())),
            Err(false) => bad_number(d),
        },
        "nologo" => {
            no_value(d);
            c.no_logo = true;
        }
        // (Its values link.exe takes, each of a list; another, LNK1117.)
        "verbose" => {
            let known = |w: &str| VERBOSE_VALUES.contains(&w.to_ascii_lowercase().as_str());
            if value.is_some_and(|v| !v.split(',').all(known)) {
                return bad(d);
            }
            c.verbose = true;
        }
        "time" => c.time = value.is_none(),
        "time+" => {
            c.time = true;
            c.time_detail = true;
        }
        "turbonop" => match value.map(|v| c.turbonop.apply(v)) {
            Some(Ok(())) => {}
            _ => bad(d),
        },
        "ltcg" | "ltcgout" | "useprofile" | "genprofile" | "fastgenprofile" => {
            let v = value.map(str::to_ascii_lowercase);
            // (`/LTCG`'s values; another, LNK1117.)
            let known = matches!(
                v.as_deref(),
                None | Some(
                    "off"
                        | "status"
                        | "nostatus"
                        | "incremental"
                        | "pginstrument"
                        | "pgoptimize"
                        | "pgupdate"
                )
            );
            if name == "ltcg" && !known {
                return bad(d);
            }
            c.ltcg = name != "ltcg" || v.as_deref() != Some("off");
            // (Plain LTCG is done; incremental LTCG, PGO, and each object's
            // code by itself, as `OFF` has it, aren't yet.)
            let plain =
                name == "ltcg" && matches!(v.as_deref(), None | Some("status" | "nostatus"));
            if !plain {
                c.ltcg_undone.push(arg.to_string());
            }
        }
        // (The back end writes it beside the objects' sources' names: in the
        // current directory.)
        "ltcgasmlist" if value.is_none() => c.back_end_switches.push("-FAa".to_owned()),
        "ltcgasmlist" => bad(d),
        // (The link is incremental all the same.)
        "incremental" if one_of(value, &["yes"]) => {
            c.incremental = Some(true);
            d.push(OptionProblem::warning(
                Code::OLD_OPTION,
                "'/INCREMENTAL:YES' is out of date: '/INCREMENTAL' says the same",
            ));
        }
        "incremental" => match yes_no(value) {
            Some(b) => c.incremental = Some(b),
            None => bad(d),
        },
        // (`/DRIVER[:WDM][,UPONLY]`, in either order, either case; another
        // value, LNK1117. Given again, the flags add up.)
        "driver" => {
            let mut driver = c.driver.unwrap_or_default();
            for p in value
                .map(|v| v.split(',').collect::<Vec<_>>())
                .unwrap_or_default()
            {
                if p.eq_ignore_ascii_case("wdm") {
                    driver.wdm = true;
                } else if p.eq_ignore_ascii_case("uponly") {
                    driver.up_only = true;
                } else {
                    return bad(d);
                }
            }
            c.driver = Some(driver);
        }
        "kernel" => {
            c.kernel = true;
        }
        // (Ignored for a native image, but their values checked: LNK1117.)
        "clrthreadattribute" if !one_of(value, &["mta", "sta", "none"]) => bad(d),
        "clrloaderoptimization" if !one_of(value, &["sd", "md", "mdh", "none"]) => bad(d),
        "clrsupportlasterror" if value.is_some() && !one_of(value, &["no", "systemdll"]) => bad(d),
        // (What a native image isn't, refused once the inputs are read.)
        "clrimagetype" => match value {
            Some(v) if one_of(value, &["pure", "safe", "safe32bitpreferred"]) => {
                c.managed_image = Some(v.to_owned());
            }
            _ if one_of(value, &["ijw"]) => c.managed_image = None,
            _ => bad(d),
        },
        "throwingnew" => c.throwing_new = true,
        // (No value: an option link.exe doesn't know, LNK4044. An empty
        // one: `/LINKREPRO`'s LNK4046, the option ignored;
        // `/LINKREPROTARGET`'s, nothing; `/LINKREPROFULLPATHRSP`'s, the
        // current directory to write to, LNK1104.)
        "linkrepro" | "linkreprotarget" | "linkreprofullpathrsp" if value.is_none() => {
            d.push(OptionProblem::Unknown(arg.to_string()));
        }
        "linkrepro" if value == Some("") => d.push(OptionProblem::warning(
            Code::EMPTY_REPRO_VARIABLE,
            "LINK_REPRO is empty, so no repro case is made",
        )),
        "linkreprotarget" if value == Some("") => {}
        "linkreprofullpathrsp" if value == Some("") => {
            let here = std::env::current_dir().unwrap_or_default();
            d.push(OptionProblem::error(
                Code::CANNOT_OPEN_FILE,
                format!("cannot open file '{}'", here.display()),
            ));
        }
        "linkrepro" => c.link_repro = need(d).map(PathBuf::from),
        "linkreprotarget" => c.link_repro_target = need(d),
        "linkreprofullpathrsp" => c.link_repro_full_path_rsp = need(d).map(PathBuf::from),
        "nolinkrepro" => c.no_link_repro = true,
        // (What link.exe adds to the command line it links again with to
        // make `/ONFAILREPRO`'s case.)
        "noonfailrepro" => c.no_on_fail_repro = true,
        "onfailrepro" => match value {
            Some(v) if !v.is_empty() => c.on_fail_repro = Some(PathBuf::from(v)),
            _ => d.push(OptionProblem::error(
                Code::MISSING_VALUE,
                format!(
                    "a value is missing for option '/{}'",
                    name.to_ascii_uppercase()
                ),
            )),
        },
        "pdbmap" => match value.and_then(|v| v.split_once('=')) {
            Some((from, to)) if !from.is_empty() && !to.is_empty() => {
                c.pdb_maps.push((from.to_owned(), PathBuf::from(to)));
            }
            _ => bad(d),
        },
        "profile" => {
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
        "disallowlib" => {
            if let Some(v) = need(d) {
                c.disallow_libs.push(v);
            }
        }
        // (`name,S`: link.exe takes no other letter, LNK1117.)
        "guardsym" => match value.map(|v| v.rsplit_once(',')) {
            Some(Some((symbol, "S"))) if !symbol.is_empty() => {
                c.guard_symbols.push(symbol.to_owned());
            }
            Some(_) => d.push(OptionProblem::Bad(format!(
                "syntax error in option '{}'",
                arg.to_string().trim_start_matches(['/', '-'])
            ))),
            None => {}
        },
        "inferasanlibs" => {}
        // (`:NO`, the default: nothing to do. `/WINMD` and `/WINMD:ONLY`
        // aren't done; another value, LNK1117.)
        "winmd" | "winmddelaysign" if value.is_some_and(|v| v.eq_ignore_ascii_case("no")) => {}
        "winmd" if value.is_some_and(|v| !v.eq_ignore_ascii_case("only")) => bad(d),
        // (Options otherwise ignored whose values link.exe checks; and
        // `/PDBPAGESIZE`.)
        "tlbid" | "cgthreads" | "pdbpagesize" | "pdbthreads" => {
            let v = value.unwrap_or_default();
            let (first, more) = v.split_once(',').map_or((v, false), |(v, _)| (v, true));
            let Some(n) = parse_number(first) else {
                return bad_number(d);
            };
            #[allow(clippy::cast_possible_truncation)]
            let n32 = n as u32;
            match name {
                "tlbid" if !(1..=65535).contains(&n32) => d.push(OptionProblem::warning(
                    Code::BAD_TLB_ID,
                    format!("/TLBID can't be {n32}; using the default"),
                )),
                "cgthreads" if !(1..=64).contains(&n32) => d.push(OptionProblem::warning(
                    Code::BAD_THREAD_COUNT,
                    format!("/CGTHREADS takes 1 to 64 threads, not {n32}; using 4"),
                )),
                "cgthreads" => c.back_end_switches.push(format!("-cgthreads{n32}")),
                "pdbpagesize" if ![4096, 8192, 16384, 32768].contains(&n32) => {
                    return d.push(OptionProblem::error(
                        Code::BAD_PDB_PAGE_SIZE,
                        format!(
                            "/PDBPAGESIZE can't be 0x{n32:08X}: choose 4096, 8192, 16384 or 32768"
                        ),
                    ));
                }
                "pdbpagesize" if more => extra(d),
                "pdbpagesize" => {
                    c.pdb_page_size = n32;
                    return;
                }
                _ => {}
            }
            d.push(OptionProblem::Ignored(arg.to_string()));
        }
        "d2" => (c.back_end_switches).extend(
            value
                .unwrap_or_default()
                .split_whitespace()
                .map(str::to_owned),
        ),
        _ if IGNORED.contains(&name) => d.push(OptionProblem::Ignored(arg.to_string())),
        // (A number link.exe can't read first: LNK1147.)
        _ if NUMBER_VALUED.contains(&name)
            && value.is_some_and(|v| {
                parse_number(v.split(',').next().unwrap_or_default()).is_none()
            }) =>
        {
            bad_number(d);
        }
        _ if KNOWN.contains(&name) => d.push(OptionProblem::NotYet(arg.to_string())),
        _ => d.push(OptionProblem::Unknown(arg.to_string())),
    }
}

#[cfg(test)]
mod tests;

/// A COFF machine as link.exe names it in a message (`x64`, `x86`,
/// `ARM64`...).
pub fn machine_name(m: turbonop_coff::Machine) -> String {
    use turbonop_coff::Machine as M;
    match m {
        M::AMD64 => "x64".to_owned(),
        M::I386 => "x86".to_owned(),
        M::ARM64 => "ARM64".to_owned(),
        M::ARM64EC => "ARM64EC".to_owned(),
        M::ARMNT => "ARM".to_owned(),
        M(n) => format!("0x{n:X}"),
    }
}

/// An input's name as link.exe takes it: of no extension, an object's
/// (`x` is `x.obj`); a trailing `.` says it has none (`x.` is `x`, as
/// Windows opens it).
fn with_default_extension(path: &str) -> String {
    let file = path.rsplit(['\\', '/']).next().unwrap_or(path);
    if file.contains('.') {
        path.to_owned()
    } else {
        format!("{path}.obj")
    }
}
