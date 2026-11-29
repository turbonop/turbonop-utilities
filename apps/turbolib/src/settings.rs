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
//! | `debug-types` | `complete`, `shared` (Mach-O synthesized members' classes) |
//! | `report` | `odr`: list the names whose definitions differ |
//! | `threads` (or `j`) | a number of threads, at least 1 |
//! | `diagnose` | say what was passed through, and why |
//! | `stats` | report what was done, when the library is written |
//! | `extract-whole` | `/EXTRACT` re-inlines folded units |
//! | `verify` | `full` (or `on`, or no value), `links`, `off`: check the folded library before it replaces the output, in full or its names and links alone |
//! | `strict` | a fold that fails is an error, not the unfolded library (for testing) |
//! | `max-members` | `auto` (by profitability: see `turbonop_fold::rewrite::budget::Auto`; `auto,min=<bytes>,rel=<p>%,cap=<p>%,knee` change its rule), `<p>%` (of the library's members), `<p>%:<floor>` (and at least `<floor>`), `<p>%:<floor>:<cap>` (and at most `<cap>`), `<n>`, `none`: at most so many COFF synthesized members, the groups of the others folded partially or not at all (`none`, the default: one member for each set of members) |
//! | `size-guard` | `on`, `off`: write the unfolded library if the folded one wouldn't be smaller (on by default, but for Mach-O without `compact`) |
//! | `inject-failure` | `panic`, `verify`, `layout`: make folding fail, to test the fallback |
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
//! | COFF (`lib`, `llvm-lib`) | `fold=identical precomp=library` |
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
    pub debug_types: DebugTypes,
    pub threads: Option<usize>,
    pub diagnose: bool,
    pub stats: bool,
    pub extract_whole: bool,
    /// `report=odr`.
    pub report_odr: bool,
    /// `min-saving=<bytes>`: a COFF synthesized member is made only if it
    /// saves at least this many bytes (`turbonop_fold::rewrite::Options`).
    pub min_saving: u64,
    /// `max-members=<p>%[:<floor>[:<cap>]]|<n>|none`: at most so many COFF synthesized
    /// members (`turbonop_fold::rewrite::budget`); `None` by default.
    pub max_members: Option<turbonop_fold::rewrite::budget::MaxMembers>,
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
    /// Whether an option named `fold` (which `compact` then leaves alone).
    named_fold: bool,
    /// Whether an option named `precomp`.
    named_precomp: bool,
    /// Whether an option named `max-members`.
    named_max_members: bool,
}

/// The member budget `compact` implies for COFF (see
/// [`Settings::compact_for`]): none yet, so `compact` makes one
/// synthesized member for each set of members, as before. Setting it
/// (`Some(MaxMembers::Percent { .. })`) makes `compact` fold to that budget
/// wherever no `max-members` is named.
pub const COMPACT_MAX_MEMBERS: Option<turbonop_fold::rewrite::budget::MaxMembers> = None;

/// What `compact` sets, for one format ([`Settings::compact_for`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Compact {
    pub fold: Fold,
    pub precomp: Precomp,
    pub size_guard: bool,
    /// `max-members` (COFF's only; [`COMPACT_MAX_MEMBERS`]).
    pub max_members: Option<turbonop_fold::rewrite::budget::MaxMembers>,
}

/// `verify`: how the folded library is checked before it is put in place
/// (see `turbonop_verify::library::Depth`).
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
            debug_types: DebugTypes::Complete,
            threads: None,
            diagnose: false,
            stats: false,
            extract_whole: false,
            report_odr: false,
            min_saving: turbonop_fold::rewrite::MIN_SAVING,
            max_members: None,
            verify: Verify::Full,
            strict: false,
            size_guard: None,
            inject: None,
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
            ("max-members", Some(v)) if v == "auto" || v.starts_with("auto,") => {
                self.named_max_members = true;
                let rule = parse_auto(v).ok_or_else(bad)?;
                self.max_members = Some(turbonop_fold::rewrite::budget::MaxMembers::Auto(rule));
            }
            ("max-members", Some(v)) => {
                self.named_max_members = true;
                use turbonop_fold::rewrite::budget::MaxMembers;
                let mut parts = v.split(':');
                let first = parts.next().unwrap_or_default();
                let number = |w: Option<&str>| -> Result<Option<u64>, String> {
                    w.map(|w| w.parse().map_err(|_| bad())).transpose()
                };
                let floor = number(parts.next())?;
                let cap = number(parts.next())?;
                if parts.next().is_some() {
                    return Err(bad());
                }
                self.max_members = Some(match first.strip_suffix('%') {
                    Some(p) => MaxMembers::Percent {
                        percent: p.parse().map_err(|_| bad())?,
                        floor: floor.unwrap_or(0),
                        cap,
                    },
                    None if floor.is_none() => MaxMembers::Count(first.parse().map_err(|_| bad())?),
                    None => return Err(bad()),
                });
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
            _ => return Err(bad()),
        }
        Ok(())
    }

    /// Applies `TURBOLIB_OPTIONS`'s words: `--name[=value]`, and `-j N` or
    /// `-jN`.
    pub fn apply_env(&mut self, text: &str) -> Result<(), String> {
        let mut words = text.split_whitespace();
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

/// `auto[,min=<bytes>][,rel=<percent>%][,cap=<percent>%|cap=none][,knee]`
/// (lowercase): `auto`'s default rule, with what is named changed.
/// `<bytes>` may end in `k` or `m` (KiB, MiB); `rel`'s percentage has at
/// most two decimals (basis points).
fn parse_auto(v: &str) -> Option<turbonop_fold::rewrite::budget::Auto> {
    let mut rule = turbonop_fold::rewrite::budget::Auto::DEFAULT;
    let mut words = v.split(',');
    if words.next()? != "auto" {
        return None;
    }
    for w in words {
        if w == "knee" {
            rule.knee = true;
        } else if let Some(b) = w.strip_prefix("min=") {
            let (n, unit) = match b.as_bytes().last()? {
                b'k' => (&b[..b.len() - 1], 1024),
                b'm' => (&b[..b.len() - 1], 1024 * 1024),
                _ => (b, 1),
            };
            rule.min_bytes = n.parse::<u64>().ok()?.checked_mul(unit)?;
        } else if let Some(r) = w.strip_prefix("rel=") {
            let r = r.strip_suffix('%')?;
            let (whole, frac) = r.split_once('.').unwrap_or((r, ""));
            if frac.len() > 2 || (whole.is_empty() && frac.is_empty()) {
                return None;
            }
            let whole: u64 = if whole.is_empty() {
                0
            } else {
                whole.parse().ok()?
            };
            let frac: u64 = if frac.is_empty() {
                0
            } else {
                format!("{frac:0<2}").parse().ok()?
            };
            rule.basis_points = whole.checked_mul(100)?.checked_add(frac)?;
        } else if w == "cap=none" {
            rule.cap_percent = None;
        } else if let Some(c) = w.strip_prefix("cap=") {
            rule.cap_percent = Some(c.strip_suffix('%')?.parse().ok()?);
        } else {
            return None;
        }
    }
    Some(rule)
}

#[cfg(test)]
mod tests;
