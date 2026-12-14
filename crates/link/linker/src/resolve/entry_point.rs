//! Where the program starts: the entry point, and the subsystem it implies.

use super::Linker;
use super::global::Referrer;
use super::global::ends_undefined;
use super::global::{Def, Synthetic};
use super::names::undecorated;
use super::{Ended, Step};
use crate::config::Entry;
use crate::config::Subsystem;
use crate::diagnostic::{Code, Diagnostic};
use crate::index::GlobalId;

/// The symbol `/ENTRY:name` names: x86's `name` with the `_` before it
/// that a C function's has, as link.exe adds it, whatever `name` is but a
/// C++ function's decorated name (`?f@@YAXXZ`).
pub(super) fn entry_symbol(name: &str, x86: bool) -> String {
    if x86 && !name.starts_with('?') {
        format!("_{name}")
    } else {
        name.to_owned()
    }
}

/// Whether a symbol is the one `/ENTRY:given` means, nothing being named
/// `given` itself: `given` is its undecorated name ([`undecorated`]), or,
/// for x86, its name but for the `@` before it (`f@8` for a `__fastcall`
/// function's `@f@8`) or a `__vectorcall` one's whole name (`f@@8`). (Not
/// another's: `_f` isn't `f`'s.)
fn is_entry_match(symbol: &[u8], given: &[u8], x86: bool) -> bool {
    let is_vectorcall = || symbol.windows(2).any(|w| w == b"@@") && !symbol.starts_with(b"?");
    undecorated(symbol, x86) == given
        || (x86
            && (symbol.strip_prefix(b"@") == Some(given) || (symbol == given && is_vectorcall())))
}

/// The entry point's name: `/ENTRY`, or what `link.exe` picks for the
/// subsystem (and, without `/SUBSYSTEM`, the subsystem from which of
/// `main`, `wmain`, `WinMain`, `wWinMain` the objects name), if the image
/// has one (or, without `/SUBSYSTEM`, none of those is named: the libraries
/// may name one). Its warnings join the link's; an image that needs `/ENTRY` is
/// LNK1561.
pub(super) fn entry_point(l: &mut Linker, mains: Mains) -> Result<Option<String>, Diagnostic> {
    let x86 = l.config.target_machine().is_x86();
    let subsystem = l.config.subsystem;
    let dll = l.config.dll;
    // (Whether or not the entry point is given, or wanted.)
    if subsystem.is_none() && mains.is_console() && mains.is_windows() {
        l.errors.push(Diagnostic::warning(
            Code::CONSOLE_ASSUMED,
            "no /SUBSYSTEM given; using CONSOLE",
        ));
    }
    match &l.config.entry {
        Entry::None => return Ok(None),
        Entry::Named(name) => return Ok(Some(entry_symbol(name, x86))),
        Entry::Inferred => {}
    }
    match subsystem {
        // (A DLL of these has none unless it's given.)
        Some(Subsystem::Native | Subsystem::Posix | Subsystem::BootApplication) if dll => {
            return Ok(None);
        }
        Some(
            Subsystem::BootApplication
            | Subsystem::EfiApplication
            | Subsystem::EfiBootServiceDriver
            | Subsystem::EfiRom
            | Subsystem::EfiRuntimeDriver,
        ) => {
            return Err(no_entry_point());
        }
        _ => {}
    }
    if dll {
        // (x86's a `__stdcall` function of three arguments.)
        return Ok(Some(
            if x86 {
                "__DllMainCRTStartup@12"
            } else {
                "_DllMainCRTStartup"
            }
            .to_owned(),
        ));
    }
    let Some(subsystem) = subsystem.or(mains.subsystem()) else {
        return Ok(None);
    };
    let (narrow, wide, names) = match subsystem {
        Subsystem::Native => (true, false, ["NtProcessStartup"; 2]),
        Subsystem::Posix => (true, false, ["__PosixProcessStartup"; 2]),
        Subsystem::Windows => (
            mains.win_main,
            mains.w_win_main,
            ["WinMainCRTStartup", "wWinMainCRTStartup"],
        ),
        _ => (
            mains.main,
            mains.wmain,
            ["mainCRTStartup", "wmainCRTStartup"],
        ),
    };
    let name = names[usize::from(wide && !narrow)];
    let ambiguous = narrow && wide;
    if ambiguous {
        l.errors.push(Diagnostic::warning(
            Code::SEVERAL_ENTRY_POINTS,
            format!("several entry points are possible; using '{name}'"),
        ));
    }
    Ok(Some(if x86 { format!("_{name}") } else { name.into() }))
}

/// LNK1561: nothing says where the program starts.
pub(super) fn no_entry_point() -> Diagnostic {
    Diagnostic::error(Code::NO_ENTRY_POINT, "no entry point: give /ENTRY")
}

/// Which of the functions a C program starts in the link names, defined or
/// not: link.exe tells the subsystem and the entry point by the names alone.
#[derive(Clone, Copy)]
pub(super) struct Mains {
    main: bool,
    wmain: bool,
    win_main: bool,
    w_win_main: bool,
}

impl Mains {
    /// Those the files name so far; `searched`, once the libraries were
    /// searched, those the directives export too.
    pub fn named(l: &Linker, searched: bool) -> Self {
        let x86 = l.config.target_machine().is_x86();
        let directives = l.config.def_file.exports + l.config.found.option_exports;
        let is_named = |symbol: &str| {
            l.names.get(symbol.as_bytes()).is_some()
                || (searched
                    && l.config.exports.iter().skip(directives).any(|e| {
                        crate::exports::given(e) == symbol
                            && crate::exports::forwarded_symbol(e).is_none()
                    }))
        };
        // (x86's WinMain and wWinMain are `__stdcall`, of four arguments.)
        let [main, wmain, win_main, w_win_main] = if x86 {
            ["_main", "_wmain", "_WinMain@16", "_wWinMain@16"]
        } else {
            ["main", "wmain", "WinMain", "wWinMain"]
        }
        .map(is_named);
        Self {
            main,
            wmain,
            win_main,
            w_win_main,
        }
    }

    fn is_console(self) -> bool {
        self.main || self.wmain
    }

    fn is_windows(self) -> bool {
        self.win_main || self.w_win_main
    }

    /// The subsystem they say, if any is named.
    pub fn subsystem(self) -> Option<Subsystem> {
        if self.is_console() {
            Some(Subsystem::Console)
        } else if self.is_windows() {
            Some(Subsystem::Windows)
        } else {
            None
        }
    }
}

impl Linker {
    /// For an entry point nothing defines by its name (`g`), once the
    /// libraries were searched for it: the one symbol an object defines whose
    /// undecorated name is the name given (`/ENTRY:f` takes `_f@4`, `@f@4`,
    /// `?f@@YAXXZ` or `f@4`), as link.exe matches it, wanted in its place.
    /// More than one is LNK4022, with an LNK4002 for each, and LNK1152 ends
    /// the link.
    pub fn match_entry(&mut self, g: GlobalId) -> Result<Option<GlobalId>, Vec<Diagnostic>> {
        if self.globals[g].def != Def::Undefined {
            return Ok(None);
        }
        let x86 = self.config.target_machine().is_x86();
        let name = self.globals[g].name;
        // (The name as given: x86's without the `_` the link added.)
        let given = match name.strip_prefix(b"_") {
            Some(given) if x86 => given,
            _ => name,
        };
        let found = self.definitions(|symbol| is_entry_match(symbol, given, x86));
        match &found[..] {
            [] => Ok(None),
            [one] => {
                let one = self.intern(one.symbol);
                // (A file that refers to the name as given gets the image's
                // base, as link.exe gives it; an export's is unresolved.)
                if self.globals[g].referenced_by == Referrer::COMMAND_LINE {
                    self.globals[g].referenced_by = Referrer::NONE;
                } else {
                    self.globals[g].def = Def::Synthetic(Synthetic::ImageBase);
                }
                if self.globals[one].referenced_by.is_none() {
                    self.globals[one].referenced_by = Referrer::COMMAND_LINE;
                }
                Ok(Some(one))
            }
            _ => {
                let given = String::from_utf8_lossy(given).into_owned();
                let mut errors: Vec<Diagnostic> = super::wanted::ambiguous(&given, &found)
                    .into_iter()
                    .collect();
                errors.push(Diagnostic::error(
                    Code::NAME_NOT_UNIQUE,
                    "an undecorated name must match just one symbol",
                ));
                Err(errors)
            }
        }
    }
}

/// Where the program starts, as far as it's known.
pub(super) struct Start {
    /// The entry point's name, and its symbol.
    name: Option<String>,
    pub entry: Option<GlobalId>,
    /// What the link names of the functions a program starts in.
    pub mains: Mains,
}

impl Linker {
    /// Finds where the program starts by the options and what the objects
    /// name, before the libraries are searched. No entry point where one is
    /// needed ends the link.
    pub fn find_start(&mut self) -> Step<Start> {
        // (A WDM driver is a native image, whatever it defines.)
        if self.config.driver.is_some_and(|d| d.wdm) {
            self.config.subsystem.get_or_insert(Subsystem::Native);
        }
        let mains = Mains::named(self, false);
        match entry_point(self, mains) {
            Ok(name) => {
                let entry = name.clone().map(|n| self.intern_owned(n));
                Ok(Start { name, entry, mains })
            }
            Err(e) => {
                self.errors.push(e);
                Err(Ended)
            }
        }
    }

    /// Finds where the program starts by what the libraries' members name
    /// too, if nothing the objects name says it (a DLL's is for Windows
    /// then), and searches the libraries for it.
    pub fn find_start_in_members(&mut self, start: &mut Start) {
        let is_known = self.config.subsystem.is_some() || start.mains.subsystem().is_some();
        if is_known || self.config.dll {
            return;
        }
        start.mains = Mains::named(self, true);
        // (Never an error: only a subsystem that's given has one.)
        let found = entry_point(self, start.mains).unwrap_or_default();
        if start.name.is_none()
            && let Some(name) = found
        {
            let g = self.intern_owned(name.clone());
            start.name = Some(name);
            start.entry = Some(g);
            self.want_for_command_line(g);
            self.command_line_wants.push(g);
            self.search_libraries();
        }
    }

    /// Generates the `/GL` objects' code, if the link gets that far.
    pub fn generate_code_from(&mut self, start: &mut Start) {
        // (Matched first: what only it refers to is generated. One that is
        // ambiguous is said after, as without code generation.)
        if let Some(Ok(Some(matched))) = start.entry.map(|g| self.match_entry(g)) {
            start.entry = Some(matched);
        }
        if !self.ends_before_code(start.entry) {
            self.generate_code(start.entry);
        }
    }

    /// The entry point's symbol, once everything is loaded. A name that
    /// more than one symbol matches ends the link.
    pub fn settle_entry(&mut self, start: &mut Start) -> Step {
        match start.entry.map_or(Ok(None), |g| self.match_entry(g)) {
            Ok(None) => {}
            Ok(matched) => start.entry = matched,
            Err(mut ambiguous) => {
                self.errors.append(&mut ambiguous);
                return Err(Ended);
            }
        }
        Ok(())
    }

    /// Without `/SUBSYSTEM`, link.exe's inference: what the link names
    /// (`main` or `wmain`: the console; `WinMain` or `wWinMain`: Windows),
    /// then a DLL's (Windows, entry point or not). An EXE's can't be
    /// inferred, which ends the link.
    pub fn infer_subsystem(&mut self, mains: Mains) -> Step {
        if self.config.subsystem.is_none() {
            let windows_dll = self.config.dll.then_some(Subsystem::Windows);
            self.config.subsystem = mains.subsystem().or(windows_dll);
        }
        if self.config.subsystem.is_some() {
            return Ok(());
        }
        // (Without /ENTRY, it's the entry point that isn't known.)
        self.stop_at(Some(if self.config.entry == Entry::Inferred {
            no_entry_point()
        } else {
            Diagnostic::error(
                Code::UNKNOWN_SUBSYSTEM,
                "can't tell the subsystem: give /SUBSYSTEM",
            )
        }))
    }

    /// The warnings about an entry point: one that's exported too (LNK4216),
    /// and an x86 DLL's that isn't `__stdcall` of three arguments (`_f@12`:
    /// LNK4086, about the image).
    pub fn say_entry_point(&mut self, start: &Start) {
        if let Some(entry) = &start.name
            && self.config.exports.iter().any(|e| e.name == *entry)
        {
            self.errors.push(Diagnostic::warning(
                Code::ENTRY_POINT_EXPORTED,
                format!("the entry point is exported too: {entry}"),
            ));
        }
        if !self.config.target_machine().is_x86() || !self.config.is_entered_as_a_dll() {
            return;
        }
        let entry = start.entry.map(|g| &self.globals[g]);
        if let Some(global) = entry.filter(|g| !ends_undefined(&self.globals, g))
            && !global.name.ends_with(b"@12")
        {
            let warning = Diagnostic::warning(
                Code::ENTRY_POINT_NOT_STDCALL,
                format!(
                    "the entry point '{}' should be __stdcall and take three arguments, as a DLL's does; loading the image may fail",
                    String::from_utf8_lossy(global.name)
                ),
            );
            self.errors.push(Diagnostic {
                source: self.output_name(),
                ..warning
            });
        }
    }
}
