//! turbolib's own options, which every personality takes in its own
//! spelling: `/TURBOLIB:<option>` for `lib`, `--<option>` elsewhere, and in
//! the `TURBOLIB_OPTIONS` environment variable (`--<option>` words, read
//! before the command line's, so the command line wins), for build systems
//! that can't add arguments.
//!
//! An option is `name` or `name=value`, in any case:
//!
//! | Option | Values |
//! |---|---|
//! | `compact` | compaction on, in its complete, recommended mode (see below) |
//! | `fold` | `none`, `identical`, `select-any` |
//! | `pick` | `first`, `largest` (with `select-any`) |
//! | `pull` | `preserve`, `relaxed` |
//! | `locals` | `keep`, `copy`, `merge` |
//! | `precomp` | `none`, `library`, `clustered`, `clustered=<n>` |
//! | `precomp-min-size` | a number of bytes, `k` or `m` after it for KiB or MiB (default 2000000): shared types only in a library whose precompiled-types member would hold at least that many bytes of records; each such member costs every program loading it time at each incremental relink (COFF's) |
//! | `debug-types` | `complete`, `shared` (Mach-O synthesized members' classes) |
//! | `report` | `odr`: list the names whose definitions differ |
//! | `threads` (or `j`) | a number of threads, at least 1 |
//! | `diagnose` | say what was passed through, and why |
//! | `stats` | report what was done, when the library is written |
//! | `extract-whole` | `/EXTRACT` re-inlines folded units |
//! | `verify` | `full` (or `on`, or no value), `links`, `off`: check the folded library before it replaces the output, in full or its names and links alone |
//! | `strict` | a fold that fails is an error, not the unfolded library (for testing) |
//! | `max-members` | `auto` (members that save at least 256 KiB each, at most half the library's member count; `compact` implies it), `auto,min=<bytes>[k|m],cap=<p>%|none` (either knob alone too), `none` (one COFF synthesized member for each set of members) |
//! | `size-guard` | `on`, `off`: write the unfolded library if the folded one wouldn't be smaller (on by default, but for Mach-O without `compact`) |
//! | `inject-failure` | `panic`, `verify`, `layout`, `verify-reuse` (a library folded from the previous one only): make folding fail, to test the fallback |
//! | `pch` | a path: an object, or a library (archive) of objects, holding PCH objects (`/Yc`) that the library's members use but it doesn't hold; repeatable, in any order (COFF's; see below) |
//!
//! **`pch=<path>`** names PCH objects outside the library: a build that
//! archives its PCH objects together, apart from the libraries that use
//! them, passes that library (or each object). The path is the rest of the
//! option, as it is: it may hold colons (`C:\...`), commas, and `=`; with
//! spaces, quote it as the personality's command line or response file
//! quotes an argument (`"/TURBOLIB:pch=C:\My PCHs\pch.lib"`, or in
//! `TURBOLIB_OPTIONS`, `--pch="C:\My PCHs\pch.lib"`). A relative path is
//! from the current directory. Each PCH object found is used only if it
//! saves `min-saving` bytes, net (`turbonop_fold::coff::rewrite::external`);
//! none is ever written to the library. A path that can't be opened is a
//! warning (under `strict`, an error), and folding goes on without it.
//! ELF and Mach-O take it, and ignore it (it is CodeView's, as `precomp`
//! is). A build system that tracks inputs by the archiver's arguments
//! (Buck2) sees the file only if it is there, on the command line or in
//! a response file made from them, not in `TURBOLIB_OPTIONS`.
//! | `previous` | no value (the output's own path), or a path: the library this one was folded into before, folded from incrementally (COFF's; see below) |
//! | `previous-changes` | a percentage (default 100: never): the share of the library's members that may have changed since the previous library before `previous` folds afresh |
//! | `refold` | with `previous`: fold afresh whatever the previous library (getting back the saving unfolded members gave up, when a full link is coming anyway) |
//! | `previous-waste` | a percentage (default 100: never): the share of the library's saving the members written unfolded may give back before `previous` folds afresh |
//! | `sections` | `<pattern>:<kind>[,<pattern>:<kind>...]`: what sections turbolib has no rule for hold (`data`, `initializers`; a pattern is a name, or its start and `*`), so that their members fold; given again, adds to the list; `none` empties it (see `turbonop_fold::sections`) |
//!
//! **`previous`** (or **`previous=<path>`**) folds incrementally, for builds that link
//! incrementally: the library folded before (usually the output's own
//! path) is read, the members whose inputs didn't change are kept byte
//! for byte, the members turbolib made stay as they were, and the members
//! that changed are written unfolded, so that link.exe relinks against the
//! new library incrementally. A library missing, unreadable, made without
//! `previous`, or with other settings is folded afresh, as is one whose
//! unfolded members pass `previous-waste`. Without a value, the previous
//! library is the output (`/OUT`, before it is replaced), so that one
//! option in the flags every library gets (CMake's
//! `CMAKE_STATIC_LINKER_FLAGS`, MSBuild's `AdditionalOptions`, a Buck2
//! toolchain's archiver flags) does it for each; a path is quoted as
//! `pch`'s is. Without the option, turbolib never reads the output.
//!
//! Every option's name and value are read in any case but `sections`'
//! patterns, which are section names (case matters to the linkers).
//!
//! Folding never breaks a build: if it panics, if what it made can't be
//! laid out, or (under `verify`) if the check finds the folded library not
//! equivalent, the library is written unfolded, as `lib.exe` writes it,
//! with one warning line saying why (`strict` makes that an error).
//!
//! **The defaults are the tool turbolib replaces, permanently.** With no
//! options, in every personality and for every member format, nothing
//! folds and the library is byte for byte what `lib.exe`, `llvm-lib`,
//! `ar`, `llvm-ar`, `ranlib`, or `llvm-libtool-darwin` writes (with
//! `/Brepro` or deterministic mode where those need it). Compaction is
//! always opt-in; there is no plan to make any of it the default. `pick`
//! matters only with `select-any`, and `locals`, `pull`, `min-saving`,
//! `size-guard`, and `verify` only when something folds. The `defaults`
//! tests (`src/defaults.rs`) hold this against archives the real tools
//! made (testdata/turbolib/defaults).
//!
//! **`compact`** is the one option that turns compaction on, in its
//! complete, recommended mode for the library's format
//! ([`Settings::finish`]):
//!
//! | Format | `compact` means |
//! |---|---|
//! | COFF (`lib`, `llvm-lib`) | `fold=identical precomp=library max-members=auto` |
//! | ELF (`ar`, `llvm-ar`, `ranlib`) | `fold=identical` (`precomp` is CodeView's) |
//! | Mach-O (`ar`, `llvm-ar`, `ranlib`, `libtool`) | `fold=identical size-guard=on`: experimental, and not profitable (the plan's 7.7), so the guard writes the plain archive whenever folding wouldn't make it smaller |
//!
//! with the safe defaults of everything else (`pull=preserve`,
//! `locals=keep`, `min-saving=4096`, `size-guard=on`, `verify=full`).
//! An option that is named wins over what `compact` implies, wherever each
//! is given (`TURBOLIB_OPTIONS` or the command line) and in whatever order:
//! `compact` only fills in what no option names. So `compact precomp=none`
//! folds without shared types, and `compact fold=none` turns compaction off
//! (nothing folds, and `compact` implies no `precomp` either; a named
//! `precomp` still applies). Among named options the usual rule holds: the
//! last one wins, and the command line's come after `TURBOLIB_OPTIONS`'s.

/// The size guard's default for Mach-O archives (see
/// [`Settings::size_guard`]).
pub const MACHO_SIZE_GUARD: bool = false;

/// A library's object format, for the defaults that differ by format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    Coff,
    Elf,
    MachO,
}

/// `fold`: which copies count as the same.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fold {
    None,
    Identical,
    SelectAny,
}

/// `pick`: which copy survives under `select-any`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pick {
    First,
    Largest,
}

/// `pull`: whether which members a link loads may change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Pull {
    Preserve,
    Relaxed,
}

/// `locals`: units that reach internal-linkage symbols.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Locals {
    Keep,
    Copy,
    Merge,
}

/// `debug-types`: how a Mach-O synthesized member describes the classes
/// its moved code names (see the plan's 7.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugTypes {
    /// Whole, so that a dSYM has every class definition the original's
    /// has, as the original's link kept it (the default).
    Complete,
    /// As declarations where every giver defines them in every link that
    /// loads it: smaller, but which unit's version of a class the dSYM has
    /// may change.
    Shared,
}

/// `precomp`: shared types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Precomp {
    None,
    Library,
    /// Up to `n` precompiled-types members (`None`: as many as the cost
    /// model chooses, up to 16).
    Clustered(Option<u32>),
}

/// turbolib's options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Settings {
    /// `compact`: compaction on, in its recommended mode, for what no
    /// option names ([`Settings::finish`]).
    pub compact: bool,
    pub fold: Fold,
    pub pick: Pick,
    pub pull: Pull,
    pub locals: Locals,
    pub precomp: Precomp,
    /// `precomp-min-size=<bytes>`: shared types only where the library's
    /// precompiled-types member would hold at least this many bytes
    /// (`turbonop_fold::Options::precomp_min_size`).
    pub precomp_min_size: u64,
    pub debug_types: DebugTypes,
    pub threads: Option<usize>,
    pub diagnose: bool,
    pub stats: bool,
    pub extract_whole: bool,
    /// `report=odr`.
    pub report_odr: bool,
    /// `min-saving=<bytes>`: a COFF synthesized member is made only if it
    /// saves at least this many bytes (`turbonop_fold::Options`).
    pub min_saving: u64,
    /// `max-members=auto[,min=..][,cap=..]|none`: fewer COFF synthesized
    /// members (`turbonop_fold::coff::rewrite::budget`); `None` (one for each
    /// set of members) unless named or `compact` implies it.
    pub max_members: Option<turbonop_fold::coff::rewrite::budget::MaxMembers>,
    /// `partial-folds=on|off` (COFF's; `turbonop_fold::Options::partial_folds`).
    pub partial_folds: bool,
    /// `moved-names=commons|aliases|copies` (COFF's; `turbonop_fold::MovedNames`):
    /// commons unless named, which link.exe's incremental relinks read
    /// again without a full link where aliases' don't; `aliases` opts out
    /// (see `docs/turbolib.md`, "Incremental linking").
    pub moved_names: turbonop_fold::MovedNames,
    /// `max-commons=<n>|none` (COFF's; `turbonop_fold::Options::max_commons`).
    pub max_commons: Option<u32>,
    /// `previous[=<path>]` (COFF's): the library folded before, to fold
    /// from incrementally (`turbonop_fold::coff::rewrite::previous`).
    pub previous: Option<Previous>,
    /// `previous-waste=<percent>`: the share of the library's saving the
    /// unfolded members may give back (what they saved when last folded)
    /// before the library is folded afresh.
    pub previous_waste: u32,
    /// `previous-changes=<percent>`: the share of the library's members
    /// that may have changed since the previous library before it is
    /// folded afresh.
    pub previous_changes: u32,
    /// `refold` (with `previous`): fold afresh whatever the previous
    /// library.
    pub refold: bool,
    /// Check the folded library (`turbonop_verify`) before it is put in
    /// place, and write the unfolded one if the check fails.
    pub verify: Verify,
    /// A failed fold is an error rather than the unfolded library.
    pub strict: bool,
    /// `size-guard`: write the unfolded library if the folded one would
    /// be no smaller (`None`: the format's default, see
    /// [`Settings::size_guard`]).
    pub size_guard: Option<bool>,
    /// A failure to make on purpose, to test the fallback.
    pub inject: Option<Inject>,
    /// `pch=<path>`, each time given: files holding PCH objects outside
    /// the library (COFF's).
    pub pch: Vec<String>,
    /// `sections`: the sections the user declared, in the order given.
    pub sections: Vec<turbonop_fold::SectionDeclaration>,
    /// Whether an option named `fold` (which `compact` then leaves alone).
    named_fold: bool,
    /// Whether an option named `precomp`.
    named_precomp: bool,
    /// Whether an option named `max-members`.
    named_max_members: bool,
}

/// `previous`: where the library folded before is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Previous {
    /// The output's own path (`previous` alone).
    Output,
    /// A path (`previous=<path>`).
    Path(String),
}

/// `precomp-min-size`'s default: 2,000,000 bytes. link.exe's incremental
/// relinks read every precompiled-types module of a program again, and
/// hash its records, at each relink, whatever changed: about 2 ms for each
/// and 1 ms for each megabyte, on LLVM's opt (`docs/turbolib.md`, "What a
/// relink costs with shared types"). Against lib.exe's libraries, opt's
/// edit loop took 0.27 s longer with shared types in every library (48
/// members, a 23.0% saving), 0.13 s with them in those of at least 2 MB
/// (18, 21.3%), 0.07 s at 5 MB (8, 17.6%), and 0.04 s less without them
/// (10.5%).
pub const PRECOMP_MIN_SIZE: u64 = 2_000_000;

/// `previous-changes`' default: never by the number of members changed.
/// link.exe's incremental relink gives up past about 30% of a program's
/// modules changed (`tools/turbolib/incremental/toomany.py`), but a library
/// sees only its own members: on the LLVM replay, at 30% LLVMVectorize (15
/// of 47 members changed) and LLVMX86CodeGen (63 of 73) were folded afresh
/// where opt relinked incrementally against lib.exe's libraries, and the
/// fresh fold, turning unfolded members' own copies back into commons,
/// made opt's relink a full one ("previously initialized and is now
/// common"). `refold` gets the saving back when a full link is expected.
pub const PREVIOUS_CHANGES: u32 = 100;

/// `previous-waste`'s default: never by waste. A fresh fold changes fold
/// decisions, which costs every program linking the library a full link,
/// while an unfolded member costs only size; and a library whose saving
/// is in a few members that are edited often (LLVM's `LLVMVectorize`:
/// `LoopVectorize.cpp`, the `VPlan` files) would pass any lower limit at
/// each of their edits, and link in full every time (measured on the LLVM
/// replay at 50%). It is still folded afresh when its previous library is
/// missing or made otherwise, or a copy may be stale.
pub const PREVIOUS_WASTE: u32 = 100;

/// The member budget `compact` implies for COFF (see
/// [`Settings::compact_for`]): `max-members=auto`, its default rule
/// (members that save at least 256 KiB each, at most half the library's
/// member count; the plan's 2.9). A named `max-members` wins, `none`
/// included (one synthesized member for each set of members).
pub const COMPACT_MAX_MEMBERS: Option<turbonop_fold::coff::rewrite::budget::MaxMembers> =
    Some(turbonop_fold::coff::rewrite::budget::MaxMembers::Auto(
        turbonop_fold::coff::rewrite::budget::Auto::DEFAULT,
    ));

/// What `compact` sets, for one format ([`Settings::compact_for`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact {
    pub fold: Fold,
    pub precomp: Precomp,
    pub size_guard: bool,
    /// `max-members` (COFF's only; [`COMPACT_MAX_MEMBERS`]).
    pub max_members: Option<turbonop_fold::coff::rewrite::budget::MaxMembers>,
}

/// `verify`: how the folded library is checked before it is put in place
/// (see `turbonop_verify::Depth`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    /// Not checked.
    Off,
    /// Every check, contents included (the default; `on`).
    Full,
    /// Every check of names, references, the index, and loading, without
    /// the contents' fingerprints.
    Links,
}

/// `inject-failure`: where folding is made to fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Inject {
    /// Folding panics (on one of the worker threads, when there are any).
    Panic,
    /// The self-check reports a failure.
    Verify,
    /// Laying out the folded library fails.
    Layout,
    /// The self-check reports a failure of a library folded from the
    /// previous one (`previous`, not `refold`), and not of one folded
    /// afresh: the retry `previous` makes.
    VerifyReuse,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            compact: false,
            fold: Fold::None,
            pick: Pick::First,
            pull: Pull::Preserve,
            locals: Locals::Keep,
            precomp: Precomp::None,
            precomp_min_size: PRECOMP_MIN_SIZE,
            debug_types: DebugTypes::Complete,
            threads: None,
            diagnose: false,
            stats: false,
            extract_whole: false,
            report_odr: false,
            min_saving: turbonop_fold::MIN_SAVING,
            max_members: None,
            partial_folds: true,
            moved_names: turbonop_fold::MovedNames::Commons,
            max_commons: None,
            previous: None,
            previous_waste: PREVIOUS_WASTE,
            previous_changes: PREVIOUS_CHANGES,
            refold: false,
            verify: Verify::Full,
            strict: false,
            size_guard: None,
            inject: None,
            pch: Vec::new(),
            sections: Vec::new(),
            named_fold: false,
            named_precomp: false,
            named_max_members: false,
        }
    }
}

impl Settings {
    /// Applies one option, `name` or `name=value`.
    pub fn apply(&mut self, option: &str) -> Result<(), String> {
        let (name, value) = match option.split_once('=') {
            Some((n, v)) => (n, Some(v)),
            None => (option, None),
        };
        let lower = value.map(str::to_ascii_lowercase);
        let bad = || format!("{option}: not one of turbolib's options");
        match name.to_ascii_lowercase().as_str() {
            "fold" => self.named_fold = true,
            "precomp" => self.named_precomp = true,
            _ => {}
        }
        match (name.to_ascii_lowercase().as_str(), lower.as_deref()) {
            ("fold", Some("none")) => self.fold = Fold::None,
            ("fold", Some("identical")) => self.fold = Fold::Identical,
            ("fold", Some("select-any")) => self.fold = Fold::SelectAny,
            ("pick", Some("first")) => self.pick = Pick::First,
            ("pick", Some("largest")) => self.pick = Pick::Largest,
            ("pull", Some("preserve")) => self.pull = Pull::Preserve,
            ("pull", Some("relaxed")) => self.pull = Pull::Relaxed,
            ("locals", Some("keep")) => self.locals = Locals::Keep,
            ("locals", Some("copy")) => self.locals = Locals::Copy,
            ("locals", Some("merge")) => self.locals = Locals::Merge,
            ("debug-types", Some("complete")) => self.debug_types = DebugTypes::Complete,
            ("debug-types", Some("shared")) => self.debug_types = DebugTypes::Shared,
            ("precomp", Some("none")) => self.precomp = Precomp::None,
            ("precomp", Some("library")) => self.precomp = Precomp::Library,
            ("precomp", Some("clustered")) => self.precomp = Precomp::Clustered(None),
            ("precomp", Some(v)) if v.starts_with("clustered=") => {
                let n: u32 = v["clustered=".len()..]
                    .parse()
                    .ok()
                    .filter(|&n| n > 0)
                    .ok_or_else(bad)?;
                self.precomp = Precomp::Clustered(Some(n));
            }
            ("precomp-min-size", Some(v)) => {
                self.precomp_min_size = parse_bytes(v).ok_or_else(bad)?;
            }
            ("threads" | "j", Some(v)) => {
                let n: usize = v.parse().ok().filter(|&n| n > 0).ok_or_else(bad)?;
                self.threads = Some(n);
            }
            ("compact", None) => self.compact = true,
            ("diagnose", None) => self.diagnose = true,
            ("stats", None) => self.stats = true,
            ("extract-whole", None) => self.extract_whole = true,
            ("report", Some("odr")) => self.report_odr = true,
            ("min-saving", Some(v)) => self.min_saving = v.parse().map_err(|_| bad())?,
            ("max-members", Some("none")) => {
                self.max_members = None;
                self.named_max_members = true;
            }
            ("max-members", Some(v)) => {
                self.named_max_members = true;
                let rule = parse_auto(v).ok_or_else(bad)?;
                self.max_members =
                    Some(turbonop_fold::coff::rewrite::budget::MaxMembers::Auto(rule));
            }
            ("partial-folds", Some("on")) => self.partial_folds = true,
            ("partial-folds", Some("off")) => self.partial_folds = false,
            ("moved-names", Some("copies")) => {
                self.moved_names = turbonop_fold::MovedNames::Copies;
            }
            ("moved-names", Some("commons")) => {
                self.moved_names = turbonop_fold::MovedNames::Commons;
            }
            ("max-commons", Some("none")) => self.max_commons = None,
            ("max-commons", Some(v)) => {
                self.max_commons = Some(v.parse().map_err(|_| bad())?);
            }
            // (The path as given: not lowercased.)
            ("previous", None) => self.previous = Some(Previous::Output),
            ("refold", None) => self.refold = true,
            ("previous", Some(_)) => match value.map(unquote) {
                Some(path) if !path.is_empty() => self.previous = Some(Previous::Path(path)),
                _ => return Err(bad()),
            },
            ("previous-changes", Some(v)) => {
                let v = v.strip_suffix('%').unwrap_or(v);
                self.previous_changes =
                    v.parse().ok().filter(|&p: &u32| p <= 100).ok_or_else(bad)?;
            }
            ("previous-waste", Some(v)) => {
                let v = v.strip_suffix('%').unwrap_or(v);
                self.previous_waste = v.parse().ok().filter(|&p: &u32| p <= 100).ok_or_else(bad)?;
            }
            ("moved-names", Some("aliases")) => {
                self.moved_names = turbonop_fold::MovedNames::Aliases;
            }
            ("verify", None | Some("on" | "full")) => self.verify = Verify::Full,
            ("verify", Some("links")) => self.verify = Verify::Links,
            ("verify", Some("off")) => self.verify = Verify::Off,
            ("strict", None) => self.strict = true,
            ("size-guard", Some("on")) => self.size_guard = Some(true),
            ("size-guard", Some("off")) => self.size_guard = Some(false),
            ("inject-failure", Some("panic")) => self.inject = Some(Inject::Panic),
            ("inject-failure", Some("verify")) => self.inject = Some(Inject::Verify),
            ("inject-failure", Some("layout")) => self.inject = Some(Inject::Layout),
            ("inject-failure", Some("verify-reuse")) => self.inject = Some(Inject::VerifyReuse),
            // (The path as given: not lowercased.)
            ("pch", Some(_)) => match value.map(unquote) {
                Some(path) if !path.is_empty() => self.pch.push(path),
                _ => return Err(bad()),
            },
            ("sections", Some("none")) => self.sections.clear(),
            ("sections", Some(_)) => {
                let text = value.unwrap_or_default();
                let declared =
                    turbonop_fold::sections::parse(text).map_err(|e| format!("{option}: {e}"))?;
                self.sections.extend(declared);
            }
            _ => return Err(bad()),
        }
        Ok(())
    }

    /// Applies `TURBOLIB_OPTIONS`'s words: `--name[=value]`, and `-j N` or
    /// `-jN`. Words are separated by white space, but within double quotes
    /// (which are removed), so that a value can hold spaces:
    /// `--pch="C:\My PCHs\pch.lib"`. A backslash is a backslash.
    pub fn apply_env(&mut self, text: &str) -> Result<(), String> {
        let words = env_words(text)?;
        let mut words = words.iter().map(String::as_str);
        while let Some(w) = words.next() {
            if w == "-j" {
                let n = words.next().ok_or("-j needs a number")?;
                self.apply(&format!("threads={n}"))?;
            } else if let Some(n) = w.strip_prefix("-j") {
                self.apply(&format!("threads={n}"))?;
            } else if let Some(o) = w.strip_prefix("--") {
                self.apply(o)?;
            } else {
                return Err(format!("{w}: options start with --"));
            }
        }
        Ok(())
    }

    /// The declared sections, as folding and the self-check take them.
    pub fn sections(&self) -> turbonop_fold::Sections<'_> {
        turbonop_fold::Sections::new(&self.sections)
    }

    /// Whether the size guard applies to a library of `format`: as asked
    /// (`compact` asks for it), or the format's default (on for COFF and
    /// ELF; off for Mach-O, whose default `debug-types=complete` makes
    /// folded archives larger on purpose: [`MACHO_SIZE_GUARD`]).
    pub fn size_guard(&self, format: Format) -> bool {
        self.size_guard.unwrap_or(match format {
            Format::Coff | Format::Elf => true,
            Format::MachO => MACHO_SIZE_GUARD,
        })
    }

    /// What `compact` means for a library of `format`: the complete,
    /// recommended compaction (see the module's documentation).
    pub fn compact_for(format: Format) -> Compact {
        Compact {
            fold: Fold::Identical,
            precomp: match format {
                Format::Coff => Precomp::Library,
                // (CodeView's only: DWARF has no counterpart.)
                Format::Elf | Format::MachO => Precomp::None,
            },
            size_guard: true,
            max_members: match format {
                Format::Coff => COMPACT_MAX_MEMBERS,
                Format::Elf | Format::MachO => None,
            },
        }
    }

    /// Completes the settings once every option is applied (all of
    /// `TURBOLIB_OPTIONS`'s and the command line's), for a personality
    /// whose libraries are of `format` (`Format::Elf` for the `ar` and
    /// `libtool` personalities: `compact` means the same for ELF and
    /// Mach-O). `compact` sets what no option named: `fold`, then, if
    /// something folds, `precomp`, `size-guard`, and `max-members`. Then the modes asked
    /// for that turbolib can't do yet are an error (none, now).
    pub fn finish(&mut self, format: Format) -> Result<(), String> {
        if self.compact {
            let c = Settings::compact_for(format);
            if !self.named_fold {
                self.fold = c.fold;
            }
            if self.fold != Fold::None {
                if !self.named_precomp {
                    self.precomp = c.precomp;
                }
                self.size_guard.get_or_insert(c.size_guard);
                if !self.named_max_members {
                    self.max_members = c.max_members;
                }
            }
        }
        Ok(())
    }
}

/// `TURBOLIB_OPTIONS`'s words (see [`Settings::apply_env`]).
fn env_words(text: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                word.get_or_insert_with(String::new);
            }
            c if c.is_whitespace() && !quoted => words.extend(word.take()),
            c => word.get_or_insert_with(String::new).push(c),
        }
    }
    if quoted {
        return Err("a double quote isn't closed".into());
    }
    words.extend(word);
    Ok(words)
}

/// A path as an option's value: without the double quotes around it, if
/// the whole of it is quoted (as a response file line may leave it).
fn unquote(v: &str) -> String {
    v.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .unwrap_or(v)
        .to_string()
}

/// A number of bytes (lowercase), `k` or `m` after it for KiB or MiB.
fn parse_bytes(b: &str) -> Option<u64> {
    let (n, unit) = match b.as_bytes().last()? {
        b'k' => (&b[..b.len() - 1], 1024),
        b'm' => (&b[..b.len() - 1], 1024 * 1024),
        _ => (b, 1),
    };
    n.parse::<u64>().ok()?.checked_mul(unit)
}

/// `auto[,min=<bytes>][,cap=<percent>%|cap=none]` (lowercase): `auto`'s
/// default rule ([`turbonop_fold::coff::rewrite::budget::Auto::DEFAULT`]), with
/// what is named changed. `<bytes>` may end in `k` or `m` (KiB, MiB).
fn parse_auto(v: &str) -> Option<turbonop_fold::coff::rewrite::budget::Auto> {
    let mut rule = turbonop_fold::coff::rewrite::budget::Auto::DEFAULT;
    let mut words = v.split(',');
    if words.next()? != "auto" {
        return None;
    }
    for w in words {
        if let Some(b) = w.strip_prefix("min=") {
            rule.min_bytes = parse_bytes(b)?;
        } else if w == "cap=none" {
            rule.cap_percent = None;
        } else {
            let c = w.strip_prefix("cap=")?;
            rule.cap_percent = Some(c.strip_suffix('%')?.parse().ok()?);
        }
    }
    Some(rule)
}

#[cfg(test)]
#[path = "settings_tests.rs"]
mod tests;
