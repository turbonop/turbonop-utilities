//! Where the program starts: the entry point, and the subsystem it implies.

use super::Linker;
use super::global::{COMMAND_LINE, Def, NONE, Synthetic};
use super::names::undecorated;
use crate::config::Entry;
use crate::diagnostic::{Code, Diagnostic};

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
    use crate::config::Subsystem;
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
    pub fn subsystem(self) -> Option<crate::config::Subsystem> {
        if self.is_console() {
            Some(crate::config::Subsystem::Console)
        } else if self.is_windows() {
            Some(crate::config::Subsystem::Windows)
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
    pub fn match_entry(&mut self, g: u32) -> Result<Option<u32>, Vec<Diagnostic>> {
        if self.globals[g as usize].def != Def::Undefined {
            return Ok(None);
        }
        let x86 = self.config.target_machine().is_x86();
        let name = self.globals[g as usize].name;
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
                if self.globals[g as usize].referenced_by == COMMAND_LINE {
                    self.globals[g as usize].referenced_by = NONE;
                } else {
                    self.globals[g as usize].def = Def::Synthetic(Synthetic::ImageBase);
                }
                if self.globals[one as usize].referenced_by == NONE {
                    self.globals[one as usize].referenced_by = COMMAND_LINE;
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
