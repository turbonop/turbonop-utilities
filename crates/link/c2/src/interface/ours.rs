//! The linker's objects, which the back end calls: each begins with its
//! vtable's address, as a COM object does. They are made once for a link and
//! never freed, so they count no references.

use std::ffi::c_void;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::com::{Com, E_NOINTERFACE, Guid, HResult, S_OK};
use super::tables::{ILinkDataRO, ILinkError2, IUnknown};
use crate::Events;

/// `IMemCoordinator`'s identifier, which the back end asks the linker's
/// object for (observed: docs/turbonop-link-c2.md, "Interface IDs").
const MEM_COORDINATOR: Guid = Guid::new(0x02e3_7a58_b410_44f5_88e5_83fe_d6d9_9711);

/// `ILinkNotify2`'s identifier, which the back end asks the linker's object
/// for (observed: docs/turbonop-link-c2.md, "Interface IDs").
const LINK_NOTIFY2: Guid = Guid::new(0xc0c2_1495_7642_4e6b_8181_94ca_7789_b241);

/// `IUnknown`'s three methods, first in every vtable.
#[repr(C)]
struct UnknownTable {
    query_interface:
        unsafe extern "system" fn(*mut c_void, *const Guid, *mut *mut c_void) -> HResult,
    add_reference: extern "system" fn(*mut c_void) -> u32,
    release: extern "system" fn(*mut c_void) -> u32,
}

/// Those of an object with no other interface.
const ALONE: UnknownTable = UnknownTable {
    query_interface: no_interface,
    add_reference,
    release,
};

unsafe extern "system" fn no_interface(
    _: *mut c_void,
    _: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    // SAFETY: where the caller wants an interface put.
    unsafe { *out = std::ptr::null_mut() };
    E_NOINTERFACE
}

extern "system" fn add_reference(_: *mut c_void) -> u32 {
    2
}

extern "system" fn release(_: *mut c_void) -> u32 {
    1
}

// ---------------------------------------------------------------------------
// ILinkDataRO.

#[repr(C)]
struct LinkDataTable {
    unknown: UnknownTable,
    data_pointer: unsafe extern "system" fn(*mut c_void, *mut *const u8, *mut i32) -> HResult,
}

#[repr(C)]
struct LinkData {
    table: &'static LinkDataTable,
    bytes: &'static [u8],
}

static LINK_DATA: LinkDataTable = LinkDataTable {
    unknown: ALONE,
    data_pointer,
};

unsafe extern "system" fn data_pointer(
    this: *mut c_void,
    bytes: *mut *const u8,
    count: *mut i32,
) -> HResult {
    // SAFETY: a `LinkData`: only its table has this method; and where the
    // caller wants the two put.
    unsafe {
        let data = (*this.cast::<LinkData>()).bytes;
        *bytes = if data.is_empty() {
            std::ptr::null()
        } else {
            data.as_ptr()
        };
        *count = i32::try_from(data.len()).unwrap_or(i32::MAX);
    }
    S_OK
}

/// `bytes`, for the back end (which may keep them).
pub fn link_data(bytes: Vec<u8>) -> Com<ILinkDataRO> {
    let data: &'static mut LinkData = Box::leak(Box::new(LinkData {
        table: &LINK_DATA,
        bytes: bytes.leak(),
    }));
    // SAFETY: an object with that interface's vtable.
    let object = unsafe { Com::new(std::ptr::from_mut(data).cast()) };
    object.expect("a reference isn't null")
}

// ---------------------------------------------------------------------------
// IMemCoordinator.

#[repr(C)]
struct CoordinatorTable {
    unknown: UnknownTable,
    register: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
    unregister: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
    notify_out_of_memory: extern "system" fn(*mut c_void) -> HResult,
}

#[repr(C)]
struct Coordinator {
    table: &'static CoordinatorTable,
}

static COORDINATOR: CoordinatorTable = CoordinatorTable {
    unknown: ALONE,
    register,
    unregister,
    notify_out_of_memory,
};

/// Keeps a reference to the back end's handler, as link.exe does.
unsafe extern "system" fn register(_: *mut c_void, handler: *mut c_void) -> HResult {
    // SAFETY: the back end's handler, a COM object.
    if let Some(handler) = unsafe { Com::<IUnknown>::new(handler) } {
        // (Kept: a `Com` lets go only when it's told to.)
        let _ = handler.add_reference();
    }
    S_OK
}

/// Lets it go, as link.exe does.
unsafe extern "system" fn unregister(_: *mut c_void, handler: *mut c_void) -> HResult {
    // SAFETY: the back end's handler, with `register`'s reference.
    if let Some(handler) = unsafe { Com::<IUnknown>::new(handler) } {
        handler.release();
    }
    S_OK
}

extern "system" fn notify_out_of_memory(_: *mut c_void) -> HResult {
    S_OK
}

// ---------------------------------------------------------------------------
// ILinkNotify2.

#[repr(C)]
struct NotifyTable {
    unknown: UnknownTable,
    on_error: unsafe extern "system" fn(*mut c_void, *mut c_void) -> HResult,
    on_status: extern "system" fn(*mut c_void, u32, u32) -> HResult,
    add_external_filenames: extern "system" fn(*mut c_void, *mut c_void) -> HResult,
}

/// Where the back end's messages go: to `events`.
#[repr(C)]
pub struct Notify {
    table: &'static NotifyTable,
    events: Events,
    /// How many there were (from any of the back end's threads).
    messages: AtomicUsize,
}

impl Notify {
    /// How many messages the back end gave.
    pub fn messages(&self) -> usize {
        self.messages.load(Ordering::Relaxed)
    }
}

static NOTIFY: NotifyTable = NotifyTable {
    unknown: ALONE,
    on_error,
    on_status,
    add_external_filenames,
};

unsafe extern "system" fn on_error(this: *mut c_void, error: *mut c_void) -> HResult {
    /// `ErrorType` of an error that ends the link: a switch the back end
    /// doesn't know, say (observed: docs/turbonop-link-c2.md).
    const FATAL: i32 = 5;
    // SAFETY: a `Notify`: only its table has this method; and the back end's
    // error.
    let (notify, error) = unsafe { (&*this.cast::<Notify>(), Com::<ILinkError2>::new(error)) };
    let Some(error) = error else { return S_OK };
    let text = match error.text() {
        // SAFETY: the back end's string.
        Ok(text) => unsafe { wide_string(text) },
        Err(_) => None,
    };
    (notify.events.message)(text.as_deref().unwrap_or("(an error without a text)"));
    notify.messages.fetch_add(1, Ordering::Relaxed);
    if error.kind() == Ok(FATAL) {
        (notify.events.fatal)();
    }
    S_OK
}

/// The NUL-terminated string at `text`; `None` if it's null.
///
/// # Safety
///
/// There is one there, if it isn't null.
unsafe fn wide_string(text: *const u16) -> Option<String> {
    if text.is_null() {
        return None;
    }
    // SAFETY: units of the string, up to its NUL.
    let units = unsafe {
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        std::slice::from_raw_parts(text, length)
    };
    Some(String::from_utf16_lossy(units))
}

extern "system" fn on_status(_: *mut c_void, _: u32, _: u32) -> HResult {
    S_OK
}

extern "system" fn add_external_filenames(_: *mut c_void, _: *mut c_void) -> HResult {
    S_OK
}

// ---------------------------------------------------------------------------
// The linker: what `Init` is given, and asked for the two above.

#[repr(C)]
struct Linker {
    table: &'static UnknownTable,
    coordinator: &'static Coordinator,
    notify: &'static Notify,
}

static LINKER: UnknownTable = UnknownTable {
    query_interface: linker_interface,
    add_reference,
    release,
};

unsafe extern "system" fn linker_interface(
    this: *mut c_void,
    id: *const Guid,
    out: *mut *mut c_void,
) -> HResult {
    // SAFETY: a `Linker`: only its table has this method; an interface's
    // identifier, and where the caller wants it put.
    unsafe {
        let linker = &*this.cast::<Linker>();
        *out = match *id {
            MEM_COORDINATOR => std::ptr::from_ref(linker.coordinator).cast_mut().cast(),
            LINK_NOTIFY2 => std::ptr::from_ref(linker.notify).cast_mut().cast(),
            _ => std::ptr::null_mut(),
        };
        if (*out).is_null() {
            E_NOINTERFACE
        } else {
            S_OK
        }
    }
}

/// The linker's object, and the part of it the back end gives its messages.
pub fn linker(events: Events) -> (Com<IUnknown>, &'static Notify) {
    let notify: &'static Notify = Box::leak(Box::new(Notify {
        table: &NOTIFY,
        events,
        messages: AtomicUsize::new(0),
    }));
    let linker: &'static mut Linker = Box::leak(Box::new(Linker {
        table: &LINKER,
        coordinator: Box::leak(Box::new(Coordinator {
            table: &COORDINATOR,
        })),
        notify,
    }));
    // SAFETY: an object whose vtable begins with `IUnknown`'s methods.
    let object = unsafe { Com::new(std::ptr::from_mut(linker).cast()) };
    (object.expect("a reference isn't null"), notify)
}

#[cfg(test)]
mod tests {
    use super::super::com::Interface;
    use super::*;

    /// Our bytes, read through the interface the back end reads them
    /// through (and we read its own).
    #[test]
    fn link_data_is_read_through_its_interface() {
        for bytes in [&b"handles"[..], b""] {
            let data = link_data(bytes.to_vec());
            let (at, count) = data.data_pointer().unwrap();
            assert_eq!(at.is_null(), bytes.is_empty());
            assert_eq!(usize::try_from(count), Ok(bytes.len()));
            assert_eq!(data.bytes().unwrap(), bytes);
            data.release();
        }
    }

    /// The linker's object has the two interfaces the back end asks for, and
    /// no other.
    #[test]
    fn the_linker_has_two_interfaces() {
        struct Coordination;
        impl Interface for Coordination {
            const ID: Guid = MEM_COORDINATOR;
        }
        struct Notification;
        impl Interface for Notification {
            const ID: Guid = LINK_NOTIFY2;
        }
        struct Other;
        impl Interface for Other {
            const ID: Guid = Guid::new(1);
        }
        let (linker, notify) = linker(Events {
            message: |_| (),
            fatal: || unreachable!(),
        });
        assert!(linker.query::<Coordination>().is_ok());
        let its = linker.query::<Notification>().unwrap();
        assert!(std::ptr::addr_eq(its.as_ptr(), notify));
        assert!(linker.query::<Other>().is_err());
        assert_eq!(notify.messages(), 0);
    }
}
