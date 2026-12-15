//! What a driver shouldn't import.

use super::file::{File, FileKind, Files};
use crate::diagnostic::{Code, Diagnostic};

/// The DLLs of the Windows subsystems and their C runtimes, which a native
/// image (a driver, or what runs before Windows does) can't import from:
/// link.exe's list.
const WIN32_DLLS: [&str; 15] = [
    "ADVAPI32.DLL",
    "GDI32.DLL",
    "KERNEL32.DLL",
    "MSVCR100.DLL",
    "MSVCR110.DLL",
    "MSVCR120.DLL",
    "MSVCR70.DLL",
    "MSVCR71.DLL",
    "MSVCR80.DLL",
    "MSVCR90.DLL",
    "MSVCRT.DLL",
    "NETAPI32.DLL",
    "USER32.DLL",
    "WS2_32.DLL",
    "WSOCK32.DLL",
];

/// LNK4237 for each of [`WIN32_DLLS`] that `files` import from, in that
/// order, about the first import of it: what link.exe says of a native
/// image without `/DRIVER`.
pub(super) fn win32_imports(files: &Files) -> Vec<Diagnostic> {
    let mut first: [Option<&File>; WIN32_DLLS.len()] = [None; WIN32_DLLS.len()];
    for file in files {
        if let FileKind::Import { import, .. } = &file.kind
            && let Some(k) = WIN32_DLLS
                .iter()
                .position(|dll| import.dll.eq_ignore_ascii_case(dll.as_bytes()))
        {
            first[k].get_or_insert(file);
        }
    }
    WIN32_DLLS
        .iter()
        .zip(first)
        .filter_map(|(dll, file)| {
            let message = format!(
                "a native image can't import from {dll}, which needs a Windows subsystem: give /SUBSYSTEM:CONSOLE or /SUBSYSTEM:WINDOWS"
            );
            Some(Diagnostic::warning(Code::NATIVE_IMPORTS_WIN32, message).about(&file?.name))
        })
        .collect()
}
