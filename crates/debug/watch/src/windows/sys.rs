//! What Windows has for a debugger: its events, the memory and registers of
//! the process it debugs, and the job that ends that process with this one.

// Every call here is to Windows (declared below), with buffers of this
// module's own: that is all the `unsafe` there is. No library here has these
// (the debugger's crates read dumps).
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::{AsRawHandle as _, FromRawHandle as _, OwnedHandle};
use std::path::PathBuf;
use std::process::Child;
use std::time::Duration;

type Handle = *mut c_void;

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn WaitForDebugEventEx(event: *mut c_void, milliseconds: u32) -> i32;
    fn ContinueDebugEvent(pid: u32, tid: u32, status: u32) -> i32;
    fn ReadProcessMemory(
        process: Handle,
        address: *const c_void,
        buffer: *mut c_void,
        size: usize,
        read: *mut usize,
    ) -> i32;
    fn WriteProcessMemory(
        process: Handle,
        address: *mut c_void,
        buffer: *const c_void,
        size: usize,
        written: *mut usize,
    ) -> i32;
    fn GetThreadContext(thread: Handle, context: *mut c_void) -> i32;
    fn Wow64GetThreadContext(thread: Handle, context: *mut c_void) -> i32;
    fn CreateJobObjectW(attributes: *const c_void, name: *const u16) -> Handle;
    fn SetInformationJobObject(job: Handle, class: i32, info: *const c_void, len: u32) -> i32;
    fn AssignProcessToJobObject(job: Handle, process: Handle) -> i32;
    fn TerminateJobObject(job: Handle, code: u32) -> i32;
    fn GetFinalPathNameByHandleW(file: Handle, path: *mut u16, len: u32, flags: u32) -> u32;
    fn GetErrorMode() -> u32;
    fn SetErrorMode(mode: u32) -> u32;
}

#[link(name = "ntdll", kind = "raw-dylib")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process: Handle,
        class: u32,
        info: *mut c_void,
        len: u32,
        ret: *mut u32,
    ) -> i32;
}

/// `DEBUG_ONLY_THIS_PROCESS` and `CREATE_NO_WINDOW`.
pub(super) const CREATION_FLAGS: u32 = 0x2 | 0x0800_0000;

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;
/// `SEM_FAILCRITICALERRORS`, `SEM_NOGPFAULTERRORBOX`, and
/// `SEM_NOOPENFILEERRORBOX`.
const NO_DIALOGS: u32 = 0x1 | 0x2 | 0x8000;
const ERROR_SEM_TIMEOUT: i32 = 121;
const DBG_CONTINUE: u32 = 0x0001_0002;
const DBG_EXCEPTION_NOT_HANDLED: u32 = 0x8001_0001;

/// While it lives, the processes this one starts show no dialog of Windows'
/// for a library that is missing, or a crash: they inherit this one's error
/// mode.
pub(super) struct NoDialogs(u32);

impl NoDialogs {
    pub(super) fn new() -> NoDialogs {
        // SAFETY: no pointers.
        let before = unsafe { GetErrorMode() };
        // SAFETY: no pointers.
        unsafe { SetErrorMode(before | NO_DIALOGS) };
        NoDialogs(before)
    }
}

impl Drop for NoDialogs {
    fn drop(&mut self) {
        // SAFETY: no pointers.
        unsafe { SetErrorMode(self.0) };
    }
}

fn checked(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// A job, whose processes end when it is closed: when this process ends, if
/// not before.
pub(super) struct Job(OwnedHandle);

impl Job {
    pub(super) fn new() -> io::Result<Job> {
        // SAFETY: no attributes, and no name.
        let handle = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the handle is new, and this is its only owner.
        let job = Job(unsafe { OwnedHandle::from_raw_handle(handle) });
        // JOBOBJECT_EXTENDED_LIMIT_INFORMATION: 144 bytes (112 where
        // pointers are 32-bit), its `LimitFlags` at 16.
        let size = if size_of::<usize>() == 8 { 144 } else { 112 };
        let mut info = [0u32; 36];
        info[4] = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: a structure of `size` bytes, which `info` has.
        checked(unsafe {
            SetInformationJobObject(
                job.0.as_raw_handle(),
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                info.as_ptr().cast(),
                size,
            )
        })?;
        Ok(job)
    }

    /// Puts `child` in it: what it starts will be too.
    pub(super) fn assign(&self, child: &Child) -> io::Result<()> {
        // SAFETY: two open handles.
        checked(unsafe { AssignProcessToJobObject(self.0.as_raw_handle(), child.as_raw_handle()) })
    }

    /// Ends every process in it.
    pub(super) fn end(&self) {
        // SAFETY: an open handle.
        unsafe { TerminateJobObject(self.0.as_raw_handle(), 1) };
    }
}

/// A `DEBUG_EVENT`, as words: 176 bytes (96 where pointers are 32-bit).
pub(super) struct Raw([u64; 22]);

impl Raw {
    /// The 32-bit number at `offset`.
    pub(super) fn u32(&self, offset: usize) -> u32 {
        let word = self.0.get(offset / 8).copied().unwrap_or(0);
        let half = if offset % 8 >= 4 { word >> 32 } else { word };
        u32::try_from(half & 0xffff_ffff).unwrap_or(0)
    }

    /// The 64-bit number at `offset`, a multiple of 8.
    pub(super) fn u64(&self, offset: usize) -> u64 {
        self.0.get(offset / 8).copied().unwrap_or(0)
    }

    pub(super) fn code(&self) -> u32 {
        self.u32(0)
    }

    pub(super) fn thread(&self) -> u32 {
        self.u32(8)
    }

    /// The file whose handle the event has at `offset`, which is closed: its
    /// path, if it has one.
    pub(super) fn file(&self, offset: usize) -> Option<PathBuf> {
        let handle = self.u64(offset) as Handle;
        if handle.is_null() {
            return None;
        }
        // SAFETY: a debugger closes the file handles that creation and load
        // events give it: this is its only owner. (`file` is called once for
        // each event.)
        let file = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut path = vec![0u16; 32 * 1024];
        let len = u32::try_from(path.len()).unwrap_or(0);
        // SAFETY: an open handle, and a buffer of `len` UTF-16 units.
        let used =
            unsafe { GetFinalPathNameByHandleW(file.as_raw_handle(), path.as_mut_ptr(), len, 0) };
        let used = usize::try_from(used).ok().filter(|&n| n > 0)?;
        let path = String::from_utf16_lossy(path.get(..used)?);
        // (As paths are written: without the prefix of those not to be
        // parsed.)
        let path = match path.strip_prefix(r"\\?\") {
            Some(rest) => match rest.strip_prefix(r"UNC\") {
                Some(share) => format!(r"\\{share}"),
                None => rest.to_string(),
            },
            None => path,
        };
        Some(path.into())
    }
}

/// The next event of the process this thread debugs; `None` if none comes in
/// `time`.
pub(super) fn wait(time: Duration) -> io::Result<Option<Raw>> {
    let mut event = [0u64; 22];
    let time = u32::try_from(time.as_millis()).unwrap_or(u32::MAX - 1);
    // SAFETY: a buffer as large as a DEBUG_EVENT, and as aligned.
    if unsafe { WaitForDebugEventEx(event.as_mut_ptr().cast(), time) } != 0 {
        return Ok(Some(Raw(event)));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(ERROR_SEM_TIMEOUT) {
        Ok(None)
    } else {
        Err(e)
    }
}

/// Lets the process go on from `event`; `handled`: an exception isn't passed
/// to it.
pub(super) fn go_on(event: &Raw, handled: bool) -> io::Result<()> {
    let status = if handled {
        DBG_CONTINUE
    } else {
        DBG_EXCEPTION_NOT_HANDLED
    };
    // SAFETY: no pointers.
    checked(unsafe { ContinueDebugEvent(event.u32(4), event.u32(8), status) })
}

/// Copies the process's memory at `address` into `buffer`; whether all of it
/// could be.
pub(super) fn read(process: &Child, address: u64, buffer: &mut [u8]) -> bool {
    let mut read = 0;
    let Ok(address) = usize::try_from(address) else {
        return false;
    };
    // SAFETY: an open handle, and a buffer of the size given; the address is
    // the other process's, which Windows checks.
    let ok = unsafe {
        ReadProcessMemory(
            process.as_raw_handle(),
            address as *const c_void,
            buffer.as_mut_ptr().cast(),
            buffer.len(),
            &raw mut read,
        )
    };
    ok != 0 && read == buffer.len()
}

/// Writes `value` to the process's memory at `address`.
pub(super) fn write(process: &Child, address: u64, value: u32) -> bool {
    let bytes = value.to_le_bytes();
    let mut written = 0;
    let Ok(address) = usize::try_from(address) else {
        return false;
    };
    // SAFETY: as in `read`, its bytes this function's own.
    let ok = unsafe {
        WriteProcessMemory(
            process.as_raw_handle(),
            address as *mut c_void,
            bytes.as_ptr().cast(),
            bytes.len(),
            &raw mut written,
        )
    };
    ok != 0 && written == bytes.len()
}

/// Where the process's environment block is; and its 32-bit one, if it is a
/// 32-bit process.
pub(super) fn environment_blocks(process: &Child) -> (Option<u64>, Option<u64>) {
    const BASIC_INFORMATION: u32 = 0;
    const WOW64_INFORMATION: u32 = 26;
    let query = |class: u32, words: usize| {
        let mut info = [0usize; 6];
        let len = u32::try_from(words * size_of::<usize>()).unwrap_or(0);
        // SAFETY: an open handle, and a buffer of at least `len` bytes (no
        // more than six words are asked for).
        let status = unsafe {
            NtQueryInformationProcess(
                process.as_raw_handle(),
                class,
                info.as_mut_ptr().cast(),
                len,
                std::ptr::null_mut(),
            )
        };
        (status >= 0).then_some(info)
    };
    let known = |address: usize| (address != 0).then_some(address as u64);
    (
        query(BASIC_INFORMATION, 6).and_then(|i| known(i[1])),
        query(WOW64_INFORMATION, 1).and_then(|i| known(i[0])),
    )
}

/// A thread's registers, as Windows' `CONTEXT` has them.
#[repr(C, align(16))]
pub(super) struct Context([u8; 2048]);

impl Context {
    pub(super) fn u32(&self, offset: usize) -> u32 {
        let bytes = self.0.get(offset..offset + 4);
        bytes.map_or(0, |b| u32::from_le_bytes(b.try_into().unwrap_or_default()))
    }

    pub(super) fn u64(&self, offset: usize) -> u64 {
        u64::from(self.u32(offset)) | u64::from(self.u32(offset + 4)) << 32
    }

    /// The registers of the thread whose handle an event gave (still open:
    /// the thread hasn't ended). `at`: where the `CONTEXT` of its kind has its
    /// flags, and `flags`, which registers are asked for.
    pub(super) fn of(thread: u64, wow64: bool, at: usize, flags: u32) -> Option<Box<Context>> {
        let mut context = Box::new(Context([0; 2048]));
        context
            .0
            .get_mut(at..at + 4)?
            .copy_from_slice(&flags.to_le_bytes());
        let (thread, to) = (thread as Handle, (&raw mut context.0).cast());
        // SAFETY: a buffer larger than any CONTEXT, aligned as each needs,
        // its flags those of the machine asked about.
        let ok = unsafe {
            if wow64 {
                Wow64GetThreadContext(thread, to)
            } else {
                GetThreadContext(thread, to)
            }
        };
        (ok != 0).then_some(context)
    }
}
