//! What this Windows system keeps of its settings, and in no file that can be
//! read: strings of its registry, and the user's languages. (On other systems
//! there are none.)
//!
//! # Evidence
//!
//! Covers strings under `HKEY_LOCAL_MACHINE`, and the languages of the user's
//! interface. The unit tests (CI, on Windows) read ones every system has.

#![warn(missing_docs)]

#[cfg(test)]
use turbonop_global_alloc as _;

#[cfg(windows)]
mod windows;

/// The string `name` of the key `key` of `HKEY_LOCAL_MACHINE`; `None` if
/// there is none, or it can't be read.
#[cfg(windows)]
pub fn local_machine_string(key: &str, name: &str) -> Option<String> {
    windows::local_machine_string(key, name)
}

/// The string `name` of the key `key` of `HKEY_LOCAL_MACHINE`: none here.
#[cfg(not(windows))]
pub fn local_machine_string(_key: &str, _name: &str) -> Option<String> {
    None
}

/// The languages the user would have programs speak (`en-US`), the first
/// preferred: empty if that can't be told.
#[cfg(windows)]
pub fn user_languages() -> Vec<String> {
    windows::user_languages().unwrap_or_default()
}

/// The languages the user would have programs speak: none here.
#[cfg(not(windows))]
pub fn user_languages() -> Vec<String> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn languages() {
        let languages = user_languages();
        assert_eq!(languages.is_empty(), !cfg!(windows));
        assert!(languages.iter().all(|l| l.len() >= 2 && l.is_ascii()));
    }

    #[test]
    fn a_string() {
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        let root = local_machine_string(key, "SystemRoot");
        assert_eq!(root.is_some(), cfg!(windows));
        assert!(root.is_none_or(|r| r.to_ascii_lowercase().ends_with("windows")));
        assert_eq!(local_machine_string(key, "No such value"), None);
        assert_eq!(local_machine_string("No such key", "SystemRoot"), None);
        // (A zero in a name would end it.)
        assert_eq!(local_machine_string(key, "SystemRoot\0"), None);
    }
}
