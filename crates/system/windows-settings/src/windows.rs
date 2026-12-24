//! `RegGetValueW`, and `GetUserPreferredUILanguages`.

// Two calls to Windows, with buffers of the sizes they are told: that is all
// the `unsafe` there is.
#![allow(unsafe_code)]

use std::ffi::c_void;

#[link(name = "advapi32", kind = "raw-dylib")]
unsafe extern "system" {
    fn RegGetValueW(
        key: *mut c_void,
        sub_key: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> u32;
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn GetUserPreferredUILanguages(
        flags: u32,
        count: *mut u32,
        languages: *mut u16,
        size: *mut u32,
    ) -> i32;
}

/// `HKEY_LOCAL_MACHINE`.
const LOCAL_MACHINE: u32 = 0x8000_0002;
/// `RRF_RT_REG_SZ`: strings only (ended by a zero, whatever is stored).
const STRINGS: u32 = 2;
/// `MUI_LANGUAGE_NAME`: names, not numbers.
const NAMES: u32 = 8;
/// The longest string read, in UTF-16 units.
const LONGEST: usize = 4096;

pub(crate) fn local_machine_string(key: &str, name: &str) -> Option<String> {
    let wide = |s: &str| -> Option<Vec<u16>> {
        (!s.contains('\0')).then(|| s.encode_utf16().chain([0]).collect())
    };
    let (key, name) = (wide(key)?, wide(name)?);
    let mut data = vec![0u16; LONGEST];
    let mut size = u32::try_from(size_of_val(&data[..])).ok()?;
    // A predefined key is a number sign-extended to a pointer's width.
    let root = LOCAL_MACHINE as i32 as isize as *mut c_void;
    // SAFETY: both names end with a zero; `data` has the `size` bytes that
    // it says; the type isn't asked for.
    let status = unsafe {
        RegGetValueW(
            root,
            key.as_ptr(),
            name.as_ptr(),
            STRINGS,
            std::ptr::null_mut(),
            data.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != 0 {
        return None;
    }
    let end = data.iter().position(|&c| c == 0)?;
    String::from_utf16(&data[..end]).ok()
}

pub(crate) fn user_languages() -> Option<Vec<String>> {
    let mut data = vec![0u16; LONGEST];
    let mut size = u32::try_from(data.len()).ok()?;
    let mut count = 0;
    // SAFETY: `data` has the `size` units that it says.
    let done =
        unsafe { GetUserPreferredUILanguages(NAMES, &mut count, data.as_mut_ptr(), &mut size) };
    if done == 0 {
        return None;
    }
    // (Each ends with a zero, and the list with another.)
    data.split(|&c| c == 0)
        .take_while(|name| !name.is_empty())
        .map(|name| String::from_utf16(name).ok())
        .collect()
}
