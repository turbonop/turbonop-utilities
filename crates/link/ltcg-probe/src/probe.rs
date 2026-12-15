//! The probe: proxies for every interface pointer passed between the
//! linker and the back end, each call through one logged and forwarded.
//!
//! # How a call is forwarded
//!
//! Every proxy shares one table of generic slots (`thunk::<N>`), each taking
//! `this` and twelve integer arguments and calling the real object's slot N
//! with the same twelve. On x64 Windows that is exact for these interfaces:
//! every parameter of every method is an integer or a pointer (no floating
//! point, no structure by value), so the first four travel in RCX, RDX, R8,
//! R9 and the rest on the stack, where a callee reads only those it takes;
//! the eight read past a shorter method's own are the caller's stack (its
//! frame, above the arguments), read and passed on, never used. Rust calls
//! this undefined (a function pointer called with another signature); the
//! ABI makes it defined, and nothing else here could forward a call whose
//! signature is only known at run time. That, the Windows calls, and reading
//! the objects' memory (each read checked with `VirtualQuery` first) are the
//! unsafe code, all of it in this module.
//!
//! # Which pointer each side sees
//!
//! A pointer passed into a module is the real object if that module owns it
//! (its vtable is in that module: the back end casts its own interfaces to
//! its classes), else a proxy (so that the calls it makes on it are
//! logged). Any argument that is a proxy whose object is the callee's is
//! unwrapped, whatever its declared type.

#![allow(unsafe_code)]
// (x64 only: usize and u64 are one size; the casts between them are exact.)
#![allow(clippy::cast_possible_truncation)]

use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fmt::Write as _;
use std::fs::File;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, PoisonError};

use crate::signature::{self, Method, Parameter};

// ---------------------------------------------------------------------------
// Windows.

/// `MEMORY_BASIC_INFORMATION` (Windows SDK, x64), which `VirtualQuery`
/// fills.
#[repr(C)]
#[derive(Default)]
struct MemoryBasicInformation {
    base: usize,
    allocation_base: usize,
    allocation_protect: u32,
    partition_id: u16,
    region_size: usize,
    state: u32,
    protect: u32,
    kind: u32,
}

#[link(name = "kernel32", kind = "raw-dylib")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    fn GetModuleHandleExW(flags: u32, address: *const c_void, out: *mut *mut c_void) -> i32;
    fn GetModuleFileNameW(module: *mut c_void, buffer: *mut u16, len: u32) -> u32;
    fn GetCurrentThreadId() -> u32;
    fn GetCurrentProcessId() -> u32;
    fn GetCommandLineW() -> *const u16;
    fn VirtualQuery(address: *const c_void, info: *mut MemoryBasicInformation, len: usize)
    -> usize;
}

/// `GetModuleHandleExW`: the module is the one at an address
/// (`GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS`, Windows SDK).
const FROM_ADDRESS: u32 = 4;
/// `GetModuleHandleExW`: the module's reference count is left as it is
/// (`GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT`, Windows SDK).
const UNCHANGED_REFCOUNT: u32 = 2;
/// `VirtualQuery`'s state of committed memory (`MEM_COMMIT`, Windows SDK).
const MEM_COMMIT: u32 = 0x1000;
/// Memory that can't be read (`PAGE_NOACCESS`, Windows SDK).
const PAGE_NOACCESS: u32 = 0x01;
/// A guard page, which faults when it's read (`PAGE_GUARD`, Windows SDK).
const PAGE_GUARD: u32 = 0x100;
/// An unspecified failure (`E_FAIL`, Windows SDK): what the probe's exports
/// return without a real back end.
const E_FAIL: u32 = 0x8000_4005;

/// The lowest address Windows maps: the first 64 KB are never, so a number
/// below it is no pointer.
const LOWEST_ADDRESS: usize = 0x1_0000;

/// A pointer's size, and so a vtable slot's and a handle's (x64).
const WORD: usize = size_of::<usize>();

/// `ILinkDataRO::GetDataPointer`'s slot (docs/turbonop-link-c2.md).
const GET_DATA_POINTER_SLOT: usize = 3;

/// The arguments a proxy's slot forwards after `this`: more than any method
/// link.exe and the back end were seen to call takes (`CodeGen6`'s nine).
const FORWARDED_ARGUMENTS: usize = 12;

/// The slots of the proxies' vtable: more than any of these interfaces'
/// vtables was seen to have.
const SLOTS: usize = 128;

/// The most characters of a module's path read.
const MOST_PATH_UNITS: usize = 1024;

/// The most characters of a string argument shown (twice `MAX_PATH`).
const MOST_SHOWN_UNITS: usize = 520;

/// The most characters of an argument vector's string shown, or one
/// returned.
const MOST_SWITCH_UNITS: usize = 1024;

/// The most characters of the command line read: Windows's limit for one.
const MOST_COMMAND_LINE_UNITS: usize = 32_768;

/// The most strings of an argument vector shown.
const MOST_SWITCHES: usize = 256;

/// The most of anything listed (handles named, objects an enumerator
/// gives).
const MOST_LISTED: usize = 4096;

/// The most bytes of link data read for a public's name.
const MOST_NAME_BYTES: usize = 1 << 20;

/// The most handles of `RgISymRefs`' array shown.
const MOST_REFERENCES: usize = 1 << 16;

/// The most bytes shown of data that isn't text.
const SHOWN_BINARY_BYTES: usize = 64;

/// The most bytes shown of data that is text: symbol names are long.
const SHOWN_TEXT_BYTES: usize = 4096;

/// A buffer argument's size is the parameter after it if that is below
/// this; else it isn't a size.
const LARGEST_BUFFER: usize = 1 << 30;

/// The bytes shown of a buffer of no known size: as many as an auxiliary
/// symbol record has, what `ICOFFAuxSym::ImgAuxSym`'s buffer holds.
const UNSIZED_BUFFER_BYTES: usize = 18;

/// The deepest nesting of calls shown by indentation.
const DEEPEST_INDENT: usize = 40;

/// `text`, as Windows takes it: UTF-16, NUL-terminated.
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(Some(0)).collect()
}

/// Whether `length` bytes at `address` can be read.
fn readable(address: usize, length: usize) -> bool {
    if address < LOWEST_ADDRESS {
        return false;
    }
    let Some(end) = address.checked_add(length.max(1)) else {
        return false;
    };
    let mut at = address;
    while at < end {
        let mut info = MemoryBasicInformation::default();
        // SAFETY: VirtualQuery writes at most `size_of` bytes of `info`.
        let got = unsafe {
            VirtualQuery(
                at as *const c_void,
                &raw mut info,
                size_of::<MemoryBasicInformation>(),
            )
        };
        if got == 0
            || info.state != MEM_COMMIT
            || info.protect & (PAGE_NOACCESS | PAGE_GUARD) != 0
            || info.protect == 0
        {
            return false;
        }
        at = info.base + info.region_size;
    }
    true
}

/// The address of element `index` of an array at `address` of `size`-byte
/// elements; `None` past the address space.
fn element(address: usize, index: usize, size: usize) -> Option<usize> {
    address.checked_add(index.checked_mul(size)?)
}

/// The word at `address`, if it can be read.
fn word(address: usize) -> Option<usize> {
    // SAFETY: checked readable.
    readable(address, WORD).then(|| unsafe { (address as *const usize).read_unaligned() })
}

/// `length` bytes at `address`, if they can be read.
fn bytes(address: usize, length: usize) -> Option<Vec<u8>> {
    // SAFETY: checked readable.
    readable(address, length)
        .then(|| unsafe { std::slice::from_raw_parts(address as *const u8, length) }.to_vec())
}

/// The NUL-terminated wide string at `address` (up to `max` units).
fn wide_string(address: usize, max: usize) -> Option<String> {
    let mut units = Vec::new();
    while units.len() < max {
        let at = address + 2 * units.len();
        if !readable(at, 2) {
            return None;
        }
        // SAFETY: checked readable.
        let u = unsafe { (at as *const u16).read_unaligned() };
        if u == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(u);
    }
    Some(String::from_utf16_lossy(&units) + "...")
}

/// The NUL-terminated narrow string at `address` (up to `max` bytes).
fn narrow_string(address: usize, max: usize) -> Option<String> {
    let mut out = Vec::new();
    while out.len() < max {
        let b = *bytes(address + out.len(), 1)?.first()?;
        if b == 0 {
            return Some(String::from_utf8_lossy(&out).into_owned());
        }
        out.push(b);
    }
    Some(String::from_utf8_lossy(&out).into_owned() + "...")
}

/// The module `address` is in: its base and its file's name (lowercase, the
/// real back end's as `c2.dll`).
fn module_of(address: usize) -> Option<(usize, String)> {
    let mut module = std::ptr::null_mut();
    // SAFETY: a lookup by address, the handle not kept counted.
    let ok = unsafe {
        GetModuleHandleExW(
            FROM_ADDRESS | UNCHANGED_REFCOUNT,
            address as *const c_void,
            &raw mut module,
        )
    };
    if ok == 0 {
        return None;
    }
    let mut buffer = [0u16; MOST_PATH_UNITS];
    // SAFETY: writes at most `buffer.len()` units.
    let n =
        unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    let path = String::from_utf16_lossy(&buffer[..n]);
    let name = path.rsplit('\\').next().unwrap_or(&path).to_lowercase();
    let name = if name == "c2real.dll" {
        "c2.dll".to_string()
    } else {
        name
    };
    Some((module as usize, name))
}

/// This DLL's directory.
fn own_directory() -> PathBuf {
    let mut module = std::ptr::null_mut();
    // SAFETY: a lookup by the address of this function.
    unsafe {
        GetModuleHandleExW(
            FROM_ADDRESS | UNCHANGED_REFCOUNT,
            own_directory as *const c_void,
            &raw mut module,
        );
    }
    let mut buffer = [0u16; MOST_PATH_UNITS];
    // SAFETY: writes at most `buffer.len()` units.
    let n =
        unsafe { GetModuleFileNameW(module, buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    let path = PathBuf::from(String::from_utf16_lossy(&buffer[..n]));
    path.parent().map(PathBuf::from).unwrap_or_default()
}

// ---------------------------------------------------------------------------
// The interfaces: each vtable's methods, from `hexcavator vtables -json`.

/// A vtable's interface: a name to show and its methods.
struct Table {
    /// The interface (`IObjFile2`, or the class's last name:
    /// `XObjHandler10`).
    label: String,
    /// Its methods, by slot.
    methods: Vec<Method>,
}

/// Every known vtable, by (module, RVA).
struct Tables {
    /// Each vtable's interface, by its module and RVA.
    by_vtable: HashMap<(String, u64), Arc<Table>>,
}

impl Tables {
    fn load() -> Self {
        let dir = std::env::var_os("C2PROBE_META").map_or_else(own_directory, PathBuf::from);
        let mut by_vtable = HashMap::new();
        for module in ["c2.dll", "link.exe"] {
            let path = dir.join(format!("{module}.vtables.json"));
            let Ok(text) = std::fs::read_to_string(&path) else {
                log(&format!(
                    "(no {}: its objects are not wrapped)",
                    path.display()
                ));
                continue;
            };
            let text = text.trim_start_matches('\u{feff}');
            let Ok(json) = serde_json::from_str::<serde_json::Value>(text) else {
                log(&format!("({}: not JSON)", path.display()));
                continue;
            };
            for t in json.as_array().into_iter().flatten() {
                let Some(rva) = t["rva"]
                    .as_str()
                    .and_then(|r| u64::from_str_radix(r.trim_start_matches("0x"), 16).ok())
                else {
                    continue;
                };
                let class = t["class"].as_str().unwrap_or("?");
                let label = t["for"].as_str().map_or_else(
                    || class.rsplit("::").next().unwrap_or(class).to_string(),
                    |b| format!("{}:{b}", class.rsplit("::").next().unwrap_or(class)),
                );
                let methods = t["slots"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(slot_method)
                    .collect();
                by_vtable.insert(
                    (module.to_string(), rva),
                    Arc::new(Table { label, methods }),
                );
            }
        }
        Self { by_vtable }
    }
}

/// A slot's method: its function's name and parameters, or (folded with
/// others) its candidates' names.
fn slot_method(slot: &serde_json::Value) -> Method {
    if let Some((name, parameters)) = slot["name"].as_str().and_then(signature::parse) {
        return Method {
            name,
            parameters,
            known: true,
        };
    }
    let own = slot["own"].as_u64().unwrap_or(0) as usize;
    let names: Vec<&str> = slot["names"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .collect();
    let shown = names.get(..own).filter(|_| own > 0).unwrap_or(&names);
    let name = shown
        .iter()
        .filter_map(|n| signature::parse(n).map(|(m, _)| m))
        .collect::<Vec<_>>()
        .join("|");
    Method {
        name: if name.is_empty() { "?".into() } else { name },
        parameters: Vec::new(),
        known: false,
    }
}

/// The vtables, read once.
fn tables() -> &'static Tables {
    static TABLES: OnceLock<Tables> = OnceLock::new();
    TABLES.get_or_init(Tables::load)
}

// ---------------------------------------------------------------------------
// The log.

/// The log: `C2PROBE_LOG`, else `c2probe-<pid>.log` beside this DLL (none,
/// if it can't be made).
fn log_file() -> &'static Mutex<Option<File>> {
    static LOG: OnceLock<Mutex<Option<File>>> = OnceLock::new();
    LOG.get_or_init(|| {
        let path = std::env::var_os("C2PROBE_LOG").map_or_else(
            || {
                // SAFETY: no arguments.
                let pid = unsafe { GetCurrentProcessId() };
                own_directory().join(format!("c2probe-{pid}.log"))
            },
            PathBuf::from,
        );
        Mutex::new(File::create(path).ok())
    })
}

/// Writes `line` to the log, after the calling thread's identifier.
fn log(line: &str) {
    // SAFETY: no arguments.
    let thread = unsafe { GetCurrentThreadId() };
    let mut g = log_file().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(f) = g.as_mut() {
        let _ = writeln!(f, "[{thread:>5}] {line}");
    }
}

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    /// The count the last `CRefs` returned on this thread: how many
    /// handles the `RgISymRefs` after it fills.
    static LAST_REFERENCE_COUNT: Cell<usize> = const { Cell::new(0) };
}

// ---------------------------------------------------------------------------
// Proxies.

type RealMethod = unsafe extern "system" fn(
    *mut c_void,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
) -> u64;

type Thunk = unsafe extern "system" fn(
    *mut Proxy,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
    u64,
) -> u64;

/// A proxy: what the other side holds in place of an object.
#[repr(C)]
struct Proxy {
    /// Its vtable: the generic slots (first, as COM has it).
    vtable: *const Thunk,
    /// The object.
    real: usize,
    /// The object's vtable (to tell a reused address from the object).
    real_vtable: usize,
    /// The module that owns the object.
    owner: String,
    /// Its interface.
    table: Arc<Table>,
}

/// Every proxy, by its object, and the set of proxies.
#[derive(Default)]
struct Proxies {
    /// Each object's proxy, by the object's address.
    by_real: HashMap<usize, usize>,
    /// Every proxy's address.
    all: HashSet<usize>,
}

/// Every proxy made.
fn proxies() -> &'static Mutex<Proxies> {
    static PROXIES: OnceLock<Mutex<Proxies>> = OnceLock::new();
    PROXIES.get_or_init(Mutex::default)
}

/// The proxy `address` is, if it is one.
fn as_proxy(address: usize) -> Option<&'static Proxy> {
    let p = proxies().lock().unwrap_or_else(PoisonError::into_inner);
    // SAFETY: proxies are leaked boxes, never freed.
    p.all
        .contains(&address)
        .then(|| unsafe { &*(address as *const Proxy) })
}

/// The owner of the object at `address` (by its vtable's module), and its
/// table, if known.
fn identify(address: usize) -> Option<(usize, String, Option<Arc<Table>>)> {
    let vtable = word(address)?;
    let (base, module) = module_of(vtable)?;
    let table = tables()
        .by_vtable
        .get(&(module.clone(), (vtable - base) as u64))
        .cloned();
    Some((vtable, module, table))
}

/// A proxy for the object at `address` (the same one each time), if its
/// interface is known.
fn wrap(address: usize) -> Option<usize> {
    let (vtable, owner, table) = identify(address)?;
    let Some(table) = table else {
        log(&format!(
            "(not wrapped: an object at {address:#x} of an unknown vtable in {owner})"
        ));
        return None;
    };
    let mut p = proxies().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(&proxy) = p.by_real.get(&address) {
        // SAFETY: proxies are leaked boxes, never freed.
        if unsafe { &*(proxy as *const Proxy) }.real_vtable == vtable {
            return Some(proxy);
        }
    }
    let label = table.label.clone();
    let proxy = Box::into_raw(Box::new(Proxy {
        vtable: THUNKS.as_ptr(),
        real: address,
        real_vtable: vtable,
        owner: owner.clone(),
        table,
    })) as usize;
    p.by_real.insert(address, proxy);
    p.all.insert(proxy);
    drop(p);
    log(&format!(
        "(new {label} of {owner}: {address:#x}, as {proxy:#x})"
    ));
    Some(proxy)
}

/// What to pass a callee owned by `callee` for the object or proxy `value`.
fn into(value: usize, callee: &str) -> usize {
    if value == 0 {
        return 0;
    }
    if let Some(proxy) = as_proxy(value) {
        return if proxy.owner == callee {
            proxy.real
        } else {
            value
        };
    }
    match identify(value) {
        Some((_, owner, _)) if owner != callee => wrap(value).unwrap_or(value),
        _ => value,
    }
}

/// What to give the caller of a callee owned by `callee` for the object or
/// proxy `value` it returned.
fn out_of(value: usize, callee: &str) -> usize {
    if value == 0 {
        return 0;
    }
    if let Some(proxy) = as_proxy(value) {
        return if proxy.owner == callee {
            value
        } else {
            proxy.real
        };
    }
    match identify(value) {
        Some((_, owner, _)) if owner == callee => wrap(value).unwrap_or(value),
        _ => value,
    }
}

/// Fixes up an interface returned through `slot` (a `T**`).
fn fix_returned(slot: usize, callee: &str) -> Option<usize> {
    let value = word(slot)?;
    let w = out_of(value, callee);
    if w != value {
        // SAFETY: the slot was read (so is mapped), and the callee wrote it.
        unsafe { (slot as *mut usize).write_unaligned(w) };
    }
    Some(w)
}

/// A name for an object or proxy: its interface and address.
fn object(value: usize) -> String {
    if value == 0 {
        return "null".into();
    }
    if let Some(proxy) = as_proxy(value) {
        return format!("{}@{:#x}", proxy.table.label, proxy.real);
    }
    match identify(value) {
        Some((_, _, Some(t))) => format!("{}@{value:#x}", t.label),
        Some((vtable, owner, None)) => format!("?{owner}+vtbl{vtable:#x}@{value:#x}"),
        None => format!("{value:#x}"),
    }
}

/// A link data object's bytes, summarized (its `GetDataPointer`, slot 3).
fn link_data(value: usize) -> String {
    let real = as_proxy(value).map_or(value, |p| p.real);
    let Some(vtable) = word(real) else {
        return String::new();
    };
    let Some(f) = element(vtable, GET_DATA_POINTER_SLOT, WORD).and_then(word) else {
        return String::new();
    };
    let mut data: usize = 0;
    let mut count: i32 = 0;
    // SAFETY: GetDataPointer(this, BYTE**, int*), the object's own slot 3.
    let result = unsafe {
        let f: unsafe extern "system" fn(usize, *mut usize, *mut i32) -> i32 =
            std::mem::transmute::<usize, _>(f);
        f(real, &raw mut data, &raw mut count)
    };
    if result < 0 {
        return format!(" data:hr={result:#x}");
    }
    let n = usize::try_from(count).unwrap_or(0);
    let strings = pointed_strings(data, n);
    format!(" data[{n}]={}{strings}", preview(data, n))
}

/// The back end's symbol handles (`IPublicSym::ISym`'s) and names
/// (`SzName`'s), by the public symbol object each came from, and the names
/// by handle once both are known.
#[derive(Default)]
struct Handles {
    /// Each public symbol object's handle.
    handle: HashMap<usize, usize>,
    /// Each public symbol object's name.
    name: HashMap<usize, String>,
    /// Each handle's name.
    named: HashMap<usize, String>,
}

/// The handles and names seen.
fn handles() -> &'static Mutex<Handles> {
    static HANDLES: OnceLock<Mutex<Handles>> = OnceLock::new();
    HANDLES.get_or_init(Mutex::default)
}

/// Notes a public symbol object's handle or name.
fn note_symbol(object: usize, handle: Option<usize>, name: Option<String>) {
    let mut h = handles().lock().unwrap_or_else(PoisonError::into_inner);
    if let Some(value) = handle {
        h.handle.insert(object, value);
    }
    if let Some(n) = name {
        h.name.insert(object, n);
    }
    if let (Some(&value), Some(n)) = (h.handle.get(&object), h.name.get(&object).cloned()) {
        h.named.insert(value, n);
    }
}

/// A link data object's bytes (its `GetDataPointer`, slot 3).
fn link_data_bytes(value: usize) -> Option<Vec<u8>> {
    let real = as_proxy(value).map_or(value, |p| p.real);
    let f = word(element(word(real)?, GET_DATA_POINTER_SLOT, WORD)?)?;
    let mut data: usize = 0;
    let mut count: i32 = 0;
    // SAFETY: GetDataPointer(this, BYTE**, int*), the object's own slot 3.
    let result = unsafe {
        let f: unsafe extern "system" fn(usize, *mut usize, *mut i32) -> i32 =
            std::mem::transmute::<usize, _>(f);
        f(real, &raw mut data, &raw mut count)
    };
    if result < 0 {
        return None;
    }
    bytes(data, usize::try_from(count).ok()?.min(MOST_NAME_BYTES))
}

/// The names of an array, of `count` bytes, of the back end's symbol
/// handles, if every word of it is one, as ` -> [a b]`.
fn pointed_strings(address: usize, count: usize) -> String {
    if count == 0 || !count.is_multiple_of(WORD) {
        return String::new();
    }
    let h = handles().lock().unwrap_or_else(PoisonError::into_inner);
    let mut out = Vec::new();
    for i in 0..(count / WORD).min(MOST_LISTED) {
        let Some(p) = element(address, i, WORD).and_then(word) else {
            return String::new();
        };
        match h.named.get(&p) {
            Some(s) => out.push(s.clone()),
            None => return String::new(),
        }
    }
    format!(" -> symbols [{}]", out.join(" "))
}

/// The first of the `count` bytes at `address`: as text if they are, else
/// as hex.
fn preview(address: usize, count: usize) -> String {
    let first = count.min(SHOWN_BINARY_BYTES);
    let Some(b) = bytes(address, first) else {
        return format!("{address:#x}(unreadable)");
    };
    let text = b
        .iter()
        .take_while(|&&c| c != 0)
        .all(|&c| (0x20..0x7f).contains(&c) || c == b'\t');
    let take = if text {
        count.min(SHOWN_TEXT_BYTES)
    } else {
        first
    };
    let b = if take > first {
        bytes(address, take).unwrap_or(b)
    } else {
        b
    };
    let text = text
        && b.iter()
            .take_while(|&&c| c != 0)
            .all(|&c| (0x20..0x7f).contains(&c) || c == b'\t');
    let shown = if text && !b.is_empty() && b[0] != 0 {
        let s: String = b
            .iter()
            .take_while(|&&c| c != 0)
            .map(|&c| c as char)
            .collect();
        format!("{s:?}")
    } else {
        b.iter().fold(String::new(), |mut s, c| {
            let _ = write!(s, "{c:02x}");
            s
        })
    };
    if count > take {
        format!("{shown}...")
    } else {
        shown
    }
}

/// The GUID at `address`, as its text is written (its address if it can't
/// be read).
fn guid(address: usize) -> String {
    match bytes(address, 16) {
        Some(b) => format!(
            "{{{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}}}",
            u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            u16::from_le_bytes([b[4], b[5]]),
            u16::from_le_bytes([b[6], b[7]]),
            b[8],
            b[9],
            b[10],
            b[11],
            b[12],
            b[13],
            b[14],
            b[15]
        ),
        None => format!("{address:#x}"),
    }
}

/// An argument, shown before the call.
fn show_argument(
    parameter: &Parameter,
    value: usize,
    previous: Option<usize>,
    method: &str,
) -> String {
    match parameter {
        Parameter::Scalar => format!("{value:#x}"),
        Parameter::Guid => guid(value),
        Parameter::WideString | Parameter::WideStringOrOut => {
            match wide_string(value, MOST_SHOWN_UNITS) {
                Some(s) if value != 0 => format!("{s:?}"),
                _ => format!("{value:#x}"),
            }
        }
        Parameter::WideStrings if method.starts_with("CodeGen") || method == "Init" => {
            // An argument vector of `previous` strings.
            let n = previous.unwrap_or(0).min(MOST_SWITCHES);
            let mut s = String::from("[");
            for i in 0..n {
                let string = element(value, i, WORD)
                    .and_then(word)
                    .and_then(|p| wide_string(p, MOST_SWITCH_UNITS));
                let _ = write!(
                    s,
                    "{}{:?}",
                    if i > 0 { " " } else { "" },
                    string.unwrap_or_default()
                );
            }
            s.push(']');
            s
        }
        Parameter::NarrowString => match narrow_string(value, MOST_SHOWN_UNITS) {
            Some(s) if value != 0 => format!("{s:?}"),
            _ => format!("{value:#x}"),
        },
        Parameter::Interface(name) => {
            let data = if name.starts_with("ILinkData") && value != 0 {
                link_data(value)
            } else {
                String::new()
            };
            format!("{}{data}", object(value))
        }
        Parameter::WideStrings
        | Parameter::OutInterface(_)
        | Parameter::OutScalar(_)
        | Parameter::Bytes
        | Parameter::Raw => {
            format!("{value:#x}")
        }
    }
}

/// An argument, shown after the call (what it returned, for an out
/// parameter), if anything.
fn show_returned(
    parameter: &Parameter,
    value: usize,
    next: Option<usize>,
    callee: &str,
) -> Option<String> {
    if value == 0 {
        return None;
    }
    match parameter {
        Parameter::OutScalar(w) => {
            let b = bytes(value, usize::from(*w))?;
            let mut x = [0u8; 8];
            x[..b.len()].copy_from_slice(&b);
            Some(format!("{:#x}", u64::from_le_bytes(x)))
        }
        Parameter::WideStringOrOut => {
            bytes(value, 2).map(|b| format!("{:#x}", u16::from_le_bytes([b[0], b[1]])))
        }
        Parameter::WideStrings => word(value)
            .and_then(|s| wide_string(s, MOST_SWITCH_UNITS))
            .map(|s| format!("{s:?}")),
        Parameter::OutInterface(name) => {
            let w = fix_returned(value, callee)?;
            let data = if name.starts_with("ILinkData") && w != 0 {
                link_data(w)
            } else {
                String::new()
            };
            Some(format!("{}{data}", object(w)))
        }
        Parameter::Bytes => {
            let n = next
                .filter(|&n| n > 0 && n < LARGEST_BUFFER)
                .unwrap_or(UNSIZED_BUFFER_BYTES);
            Some(preview(value, n))
        }
        _ => None,
    }
}

/// A method's arguments, shown before the call: those its parameters say
/// (no more than the forwarded ones), or the first six as numbers.
fn shown_arguments(method: &Method, arguments: &[usize; FORWARDED_ARGUMENTS]) -> String {
    if method.known {
        method
            .parameters
            .iter()
            .zip(arguments)
            .enumerate()
            .map(|(i, (p, &value))| {
                show_argument(
                    p,
                    value,
                    i.checked_sub(1).map(|j| arguments[j]),
                    &method.name,
                )
            })
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        arguments[..6]
            .iter()
            .map(|value| format!("{value:#x}"))
            .collect::<Vec<_>>()
            .join(", ")
            + ", ..."
    }
}

/// A call through slot `slot` of a proxy: logged and forwarded.
///
/// # Safety
///
/// `this` is a proxy, and the caller called its slot `slot` with `forwarded`.
unsafe fn call(slot: usize, this: *mut Proxy, forwarded: [u64; FORWARDED_ARGUMENTS]) -> u64 {
    // SAFETY: a proxy (the caller holds it: it is never freed).
    let proxy = unsafe { &*this };
    let callee = proxy.owner.as_str();
    let unknown = Method {
        name: format!("slot{slot}"),
        parameters: Vec::new(),
        known: false,
    };
    let method = proxy.table.methods.get(slot).unwrap_or(&unknown);
    let mut arguments = forwarded.map(|value| value as usize);
    // Proxies of the callee's own objects, unwrapped; interfaces of the
    // caller's given, wrapped.
    for value in &mut arguments {
        if let Some(p) = as_proxy(*value)
            && p.owner == callee
        {
            *value = p.real;
        }
    }
    let is_query_interface = method.name == "QueryInterface";
    for (i, p) in method
        .parameters
        .iter()
        .enumerate()
        .take(FORWARDED_ARGUMENTS)
    {
        if let Parameter::Interface(_) = p {
            arguments[i] = into(arguments[i], callee);
        }
    }
    // The call, shown.
    let depth = DEPTH.with(|d| {
        let value = d.get();
        d.set(value + 1);
        value
    });
    let indent = "  ".repeat(depth.min(DEEPEST_INDENT));
    let shown = shown_arguments(method, &arguments);
    log(&format!(
        "{indent}> {}.{}({shown})  [{callee}]",
        proxy.table.label, method.name
    ));
    // SAFETY: the object's slot `slot`, called as the caller called ours
    // (see the module's documentation).
    let r = unsafe {
        let vtable = (proxy.real as *const *const RealMethod).read();
        let f = vtable.add(slot).read();
        f(
            proxy.real as *mut c_void,
            arguments[0] as u64,
            arguments[1] as u64,
            arguments[2] as u64,
            arguments[3] as u64,
            arguments[4] as u64,
            arguments[5] as u64,
            arguments[6] as u64,
            arguments[7] as u64,
            arguments[8] as u64,
            arguments[9] as u64,
            arguments[10] as u64,
            arguments[11] as u64,
        )
    };
    DEPTH.with(|d| d.set(depth));
    let result = r as u32 as i32;
    // What it returned: interfaces wrapped or unwrapped for the caller.
    let mut shown_outputs = Vec::new();
    if is_query_interface {
        if result >= 0 {
            shown_outputs.push(format!(
                "{} -> {}",
                guid(arguments[0]),
                object(fix_returned(arguments[1], callee).unwrap_or(0))
            ));
        } else {
            shown_outputs.push(guid(arguments[0]));
        }
    } else if method.name == "Next"
        && matches!(
            method.parameters.as_slice(),
            [
                Parameter::Scalar,
                Parameter::OutInterface(_),
                Parameter::OutScalar(_)
            ]
        )
    {
        // An enumerator's: `n` asked for, `*fetched` given.
        let fetched = if arguments[2] == 0 {
            if result == 0 { arguments[0] } else { 0 }
        } else {
            bytes(arguments[2], 4)
                .map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        };
        let mut got = Vec::new();
        for i in 0..fetched.min(MOST_LISTED) {
            if let Some(w) = element(arguments[1], i, WORD).and_then(|at| fix_returned(at, callee))
            {
                got.push(object(w));
            }
        }
        shown_outputs.push(format!("[{}]", got.join(" ")));
    } else if method.known {
        for (i, p) in method.parameters.iter().enumerate().take(arguments.len()) {
            if result < 0 && matches!(p, Parameter::OutInterface(_)) {
                continue;
            }
            if let Some(s) = show_returned(p, arguments[i], arguments.get(i + 1).copied(), callee) {
                shown_outputs.push(format!("#{i}={s}"));
            }
        }
    }
    // A definition's references: `CRefs`' count, then the handles
    // `RgISymRefs` fills (as the linker reads them).
    if result >= 0 && method.name == "CRefs" {
        let n = bytes(arguments[0], 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
        LAST_REFERENCE_COUNT.with(|c| c.set(n as usize));
    }
    if result >= 0 && method.name == "RgISymRefs" {
        // (Its argument receives a pointer to the array: ULONGLONG**.)
        let n = LAST_REFERENCE_COUNT.with(Cell::get).min(MOST_REFERENCES);
        let array = word(arguments[0]).unwrap_or(0);
        let handles: Vec<String> = (0..n)
            .filter_map(|i| bytes(element(array, i, WORD)?, WORD))
            .map(|b| {
                let mut x = [0u8; 8];
                x.copy_from_slice(&b[..8]);
                format!("{:#x}", u64::from_le_bytes(x))
            })
            .collect();
        shown_outputs.push(format!("refs=[{}]", handles.join(" ")));
    }
    // A public symbol's handle and name, remembered (to name the handles
    // the linker passes back).
    if result >= 0 && proxy.table.label.starts_with("XPublicSym") {
        match method.name.as_str() {
            "ISym" => note_symbol(proxy.real, word(arguments[0]), None),
            "SzName" => {
                let name = word(arguments[0]).and_then(link_data_bytes).map(|b| {
                    String::from_utf8_lossy(b.split(|&c| c == 0).next().unwrap_or(&[])).into_owned()
                });
                note_symbol(proxy.real, None, name);
            }
            _ => {}
        }
    }
    let shown_result = if matches!(method.name.as_str(), "AddRef" | "Release") {
        format!("{}", r as u32)
    } else {
        format!("{result:#x}")
    };
    log(&format!(
        "{indent}< {}.{} = {shown_result}{}{}",
        proxy.table.label,
        method.name,
        if shown_outputs.is_empty() { "" } else { "  " },
        shown_outputs.join(", ")
    ));
    r
}

/// The generic slot `N`.
unsafe extern "system" fn thunk<const N: usize>(
    this: *mut Proxy,
    a1: u64,
    a2: u64,
    a3: u64,
    a4: u64,
    a5: u64,
    a6: u64,
    a7: u64,
    a8: u64,
    a9: u64,
    a10: u64,
    a11: u64,
    a12: u64,
) -> u64 {
    // SAFETY: called through a proxy's vtable, as its slot N.
    unsafe { call(N, this, [a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12]) }
}

macro_rules! thunks {
    ($($n:literal)*) => { [$(thunk::<$n> as Thunk),*] };
}

/// The proxies' vtable.
static THUNKS: [Thunk; SLOTS] = thunks!(
    0 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31
    32 33 34 35 36 37 38 39 40 41 42 43 44 45 46 47 48 49 50 51 52 53 54 55 56 57 58 59 60
    61 62 63 64 65 66 67 68 69 70 71 72 73 74 75 76 77 78 79 80 81 82 83 84 85 86 87 88 89
    90 91 92 93 94 95 96 97 98 99 100 101 102 103 104 105 106 107 108 109 110 111 112 113
    114 115 116 117 118 119 120 121 122 123 124 125 126 127
);

// ---------------------------------------------------------------------------
// The back end's exports.

/// The real back end (`c2real.dll`, beside this one).
fn real() -> usize {
    static REAL: OnceLock<usize> = OnceLock::new();
    *REAL.get_or_init(|| {
        let path = own_directory().join("c2real.dll");
        let w = wide(&path.to_string_lossy());
        // SAFETY: a NUL-terminated path.
        let m = unsafe { LoadLibraryW(w.as_ptr()) } as usize;
        // SAFETY: no arguments; the command line is NUL-terminated.
        let command_line = wide_string(
            unsafe { GetCommandLineW() } as usize,
            MOST_COMMAND_LINE_UNITS,
        )
        .unwrap_or_default();
        log(&format!("(probe: {command_line})"));
        log(&format!("(real back end {}: {m:#x})", path.display()));
        m
    })
}

/// The real back end's export `name` (NUL-terminated).
fn export(name: &[u8]) -> usize {
    let m = real();
    if m == 0 {
        return 0;
    }
    // SAFETY: a module handle and a NUL-terminated name.
    unsafe { GetProcAddress(m as *mut c_void, name.as_ptr()) as usize }
}

/// `HRESULT DllGetObjHandler(REFCLSID, REFIID, void**)`: the back end's
/// object handler, the linker's way in.
///
/// # Safety
///
/// As the real one's.
#[unsafe(no_mangle)]
pub unsafe extern "system" fn DllGetObjHandler(
    clsid: *const c_void,
    iid: *const c_void,
    out: *mut *mut c_void,
) -> i32 {
    let f = export(b"DllGetObjHandler\0");
    log(&format!(
        "> DllGetObjHandler({}, {})",
        guid(clsid as usize),
        guid(iid as usize)
    ));
    if f == 0 {
        log("< DllGetObjHandler: no real back end");
        return E_FAIL.cast_signed();
    }
    // SAFETY: the real export, with this one's arguments.
    let result = unsafe {
        let f: unsafe extern "system" fn(*const c_void, *const c_void, *mut *mut c_void) -> i32 =
            std::mem::transmute::<usize, _>(f);
        f(clsid, iid, out)
    };
    let got = if result >= 0 {
        fix_returned(out as usize, "c2.dll").map_or_else(|| "?".into(), object)
    } else {
        String::new()
    };
    log(&format!("< DllGetObjHandler = {result:#x}  {got}"));
    result
}

/// Forwards an export the linker doesn't call through the handler: the
/// compiler passes' entry points, and the rest, by their real ones.
macro_rules! forward {
    ($($name:ident)*) => {$(
        /// Forwarded to the real back end's export of the same name.
        ///
        /// # Safety
        ///
        /// As the real one's.
        #[unsafe(no_mangle)]
        pub unsafe extern "system" fn $name(
            a1: u64, a2: u64, a3: u64, a4: u64, a5: u64, a6: u64, a7: u64, a8: u64,
        ) -> u64 {
            let f = export(concat!(stringify!($name), "\0").as_bytes());
            log(concat!("(forwarded ", stringify!($name), ")"));
            if f == 0 {
                return E_FAIL.into();
            }
            // SAFETY: the real export, with this one's arguments (see the
            // module's documentation: integers and pointers only).
            unsafe {
                let f: unsafe extern "system" fn(u64, u64, u64, u64, u64, u64, u64, u64) -> u64 =
                    std::mem::transmute::<usize, _>(f);
                f(a1, a2, a3, a4, a5, a6, a7, a8)
            }
        }
    )*};
}

forward!(
    AbortCompilerPass CloseTypeServerPDB InvokeCompilerPass InvokeCompilerPassW
    UtcBldCompileSerializedFile UtcBldGetFormatVersion UtcBldRustDemangleFree
    UtcBldRustDemangleWithBuffer
);

#[cfg(test)]
mod tests {
    use super::*;

    /// A folded slot's method is named by its own candidates, or by all of
    /// them if it says it has more than there are (that was a panic).
    #[test]
    fn a_folded_slot_is_named_by_its_candidates() {
        let names = serde_json::json!([
            "public: virtual long __cdecl A::Init(int)",
            "public: virtual long __cdecl A::RequestPchSymbol(int)",
        ]);
        for (own, expected) in [
            (0, "Init|RequestPchSymbol"),
            (1, "Init"),
            (3, "Init|RequestPchSymbol"),
        ] {
            let method = slot_method(&serde_json::json!({ "own": own, "names": names }));
            assert_eq!(
                (method.name.as_str(), method.known),
                (expected, false),
                "{own}"
            );
        }
    }

    /// A method of more parameters than are forwarded has those forwarded
    /// shown (that was a panic).
    #[test]
    fn only_the_forwarded_arguments_are_shown() {
        let method = Method {
            name: "Many".into(),
            parameters: vec![Parameter::Scalar; 13],
            known: true,
        };
        let shown = shown_arguments(&method, &std::array::from_fn(|i| i));
        assert_eq!(
            shown,
            "0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb"
        );
    }
    /// An object whose vtable's address is at the end of the address space
    /// has no data shown, and an array there no elements (that was a
    /// panic).
    #[test]
    fn addresses_past_the_end_are_unreadable() {
        let object: usize = usize::MAX - 8;
        assert_eq!(link_data(std::ptr::from_ref(&object) as usize), "");
        assert_eq!(link_data_bytes(std::ptr::from_ref(&object) as usize), None);
        assert!(!readable(usize::MAX, 0));
        assert_eq!(element(usize::MAX - 4, 1, WORD), None);
        assert_eq!(element(LOWEST_ADDRESS, 2, WORD), Some(LOWEST_ADDRESS + 16));
    }
}
