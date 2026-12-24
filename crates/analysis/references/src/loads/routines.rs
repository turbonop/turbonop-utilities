//! The functions that load a library, find one loaded, or look a name up in
//! one, as their platforms document them.

/// What a function does with the name it is given.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Does {
    /// Loads the library.
    Loads,
    /// Finds the library if it is loaded already; doesn't load it.
    Finds,
    /// Finds a loaded bundle by its identifier, which no file is named by.
    FindsBundle,
    /// Looks a symbol up.
    LooksUp,
}

/// How a name is passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(super) enum Text {
    /// The address of bytes, ended by a zero.
    Narrow,
    /// The address of UTF-16, ended by a zero.
    Wide,
    /// The address of a `UNICODE_STRING`: a length in bytes, its room, and
    /// the address of UTF-16.
    Unicode,
    /// The address of an `ANSI_STRING`: the same, of bytes.
    Ansi,
    /// A constant `CFString`: its class, its flags, the address of its
    /// text, and its length.
    CoreFoundation,
    /// Rust's `&str` or `&[u8]`: an address, and in the next argument a
    /// length. (How Rust passes them isn't promised.)
    Slice,
}

/// A function that takes a library's or a symbol's name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Routine {
    /// Its name.
    pub name: &'static str,
    /// What it does.
    pub does: Does,
    /// Which argument the name is.
    pub(super) argument: u8,
    pub(super) text: Text,
    /// Which argument says how the library is looked for.
    pub(super) flags: Option<u8>,
    /// Which argument is the library a symbol is looked up in.
    pub(super) library: Option<u8>,
}

const fn routine(name: &'static str, does: Does, argument: u8, text: Text) -> Routine {
    Routine {
        name,
        does,
        argument,
        text,
        flags: None,
        library: None,
    }
}

impl Routine {
    const fn flags(self, argument: u8) -> Routine {
        Routine {
            flags: Some(argument),
            ..self
        }
    }

    const fn of(self, library: u8) -> Routine {
        Routine {
            library: Some(library),
            ..self
        }
    }
}

use Does::{Finds, FindsBundle, Loads, LooksUp};
use Text::{Ansi, CoreFoundation, Narrow, Unicode, Wide};

/// Windows': imported by these names from any DLL (an API set's, or
/// kernel32's).
const WINDOWS: &[Routine] = &[
    routine("LoadLibraryA", Loads, 0, Narrow),
    routine("LoadLibraryW", Loads, 0, Wide),
    routine("LoadLibraryExA", Loads, 0, Narrow).flags(2),
    routine("LoadLibraryExW", Loads, 0, Wide).flags(2),
    routine("LoadPackagedLibrary", Loads, 0, Wide),
    routine("GetModuleHandleA", Finds, 0, Narrow),
    routine("GetModuleHandleW", Finds, 0, Wide),
    routine("GetModuleHandleExA", Finds, 1, Narrow).flags(0),
    routine("GetModuleHandleExW", Finds, 1, Wide).flags(0),
    routine("GetProcAddress", LooksUp, 1, Narrow).of(0),
    routine("LdrLoadDll", Loads, 2, Unicode),
    routine("LdrGetDllHandle", Finds, 2, Unicode),
    routine("LdrGetProcedureAddress", LooksUp, 1, Ansi).of(0),
];

/// ELF platforms', macOS's (whose symbols have a `_` before them), and
/// WebAssembly's (Emscripten's).
const UNIX: &[Routine] = &[
    routine("dlopen", Loads, 0, Narrow).flags(1),
    routine("dlmopen", Loads, 1, Narrow).flags(2),
    routine("dlsym", LooksUp, 1, Narrow).of(0),
    routine("dlvsym", LooksUp, 1, Narrow).of(0),
];

/// macOS's own.
const MACOS: &[Routine] = &[
    routine("dlopen_preflight", Finds, 0, Narrow),
    routine("NSAddImage", Loads, 0, Narrow),
    routine("NSAddLibrary", Loads, 0, Narrow),
    routine("NSAddLibraryWithSearching", Loads, 0, Narrow),
    routine("NSLookupSymbolInImage", LooksUp, 1, Narrow).of(0),
    routine(
        "CFBundleGetBundleWithIdentifier",
        FindsBundle,
        0,
        CoreFoundation,
    ),
    routine(
        "CFBundleGetFunctionPointerForName",
        LooksUp,
        1,
        CoreFoundation,
    )
    .of(0),
    routine("CFBundleGetDataPointerForName", LooksUp, 1, CoreFoundation).of(0),
];

/// Emscripten's.
const EMSCRIPTEN: &[Routine] = &[routine("emscripten_dlopen", Loads, 0, Narrow).flags(1)];

/// The `libloading` crate's, not inlined: its functions make the name again
/// as they run, for what they call. (Without the pointer to the result,
/// which comes first where it is an argument.)
const LIBLOADING: &[Routine] = &[
    routine("libloading::Library::new", Loads, 0, Text::Slice),
    routine("libloading::Library::get", LooksUp, 1, Text::Slice).of(0),
];

/// The routine imported (or defined) as `name`.
pub(super) fn named(format: turbonop_image::Format, name: &[u8]) -> Option<&'static Routine> {
    use turbonop_image::Format;
    let find =
        |list: &'static [Routine], name: &[u8]| list.iter().find(|r| r.name.as_bytes() == name);
    match format {
        Format::Pe => find(WINDOWS, name),
        Format::MachO => {
            let name = name.strip_prefix(b"_").unwrap_or(name);
            find(UNIX, name).or_else(|| find(MACOS, name))
        }
        Format::Wasm => find(UNIX, name).or_else(|| find(EMSCRIPTEN, name)),
        // (With its version, if its name has it.)
        _ => {
            let end = name.iter().position(|&b| b == b'@').unwrap_or(name.len());
            find(UNIX, &name[..end])
        }
    }
}

/// The `libloading` function a symbol's name (demangled) is of.
pub(super) fn libloading(name: &str) -> Option<&'static Routine> {
    if !name.contains("libloading::") {
        return None;
    }
    let has = |what: &str| {
        name.split_once(what)
            .is_some_and(|(_, rest)| rest.is_empty() || rest.starts_with([':', '<']))
    };
    if has("Library::new") {
        Some(&LIBLOADING[0])
    } else if has("Library::get") {
        Some(&LIBLOADING[1])
    } else {
        None
    }
}
