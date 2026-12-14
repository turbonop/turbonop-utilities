//! How fast Windows faults pages in, and whether batching helps: 4 GB of
//! private memory and of a cached mapped file, touched one byte per page in
//! several orders and thread counts, or first locked (`VirtualLock`) or
//! prefetched (`PrefetchVirtualMemory`). Prints each way's time and page
//! faults.
//!
//!     cargo run --release -p turbonop-mmap --example faults -- <scratch dir> [GB]
//!
//! (A measurement: the calls are declared here, unsafe, rather than added to
//! the crate.)

// (Windows calls, declared here: see above.)
#![allow(unsafe_code)]

use turbonop_global_alloc as _;

#[cfg(windows)]
mod win {
    use std::ffi::c_void;

    #[repr(C)]
    #[derive(Default)]
    pub struct MemoryCounters {
        pub cb: u32,
        pub page_fault_count: u32,
        pub peak_working_set_size: usize,
        pub working_set_size: usize,
        pub quota_peak_paged_pool_usage: usize,
        pub quota_paged_pool_usage: usize,
        pub quota_peak_non_paged_pool_usage: usize,
        pub quota_non_paged_pool_usage: usize,
        pub pagefile_usage: usize,
        pub peak_pagefile_usage: usize,
    }

    #[repr(C)]
    pub struct RangeEntry {
        pub address: *mut c_void,
        pub size: usize,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn VirtualAlloc(addr: *mut c_void, size: usize, kind: u32, protect: u32)
        -> *mut c_void;
        pub fn VirtualFree(addr: *mut c_void, size: usize, kind: u32) -> i32;
        pub fn VirtualLock(addr: *mut c_void, size: usize) -> i32;
        pub fn VirtualUnlock(addr: *mut c_void, size: usize) -> i32;
        pub fn GetCurrentProcess() -> *mut c_void;
        pub fn SetProcessWorkingSetSize(p: *mut c_void, min: usize, max: usize) -> i32;
        pub fn K32GetProcessMemoryInfo(p: *mut c_void, c: *mut MemoryCounters, cb: u32) -> i32;
        pub fn PrefetchVirtualMemory(
            p: *mut c_void,
            n: usize,
            r: *const RangeEntry,
            flags: u32,
        ) -> i32;
        pub fn GetLastError() -> u32;
    }

    pub const MEM_COMMIT: u32 = 0x1000;
    pub const MEM_RESERVE: u32 = 0x2000;
    pub const MEM_RELEASE: u32 = 0x8000;
    pub const PAGE_READWRITE: u32 = 0x04;

    pub fn faults() -> u32 {
        let mut c = MemoryCounters {
            cb: u32::try_from(std::mem::size_of::<MemoryCounters>()).expect("small"),
            ..Default::default()
        };
        // SAFETY: c is a valid counters struct of the size given.
        unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut c, c.cb) };
        c.page_fault_count
    }
}

#[cfg(windows)]
fn main() {
    use std::time::Instant;
    use win::*;
    const PAGE: usize = 4096;
    let args: Vec<String> = std::env::args().collect();
    let dir = std::path::PathBuf::from(args.get(1).expect("usage: faults <scratch dir> [GB]"));
    let gb: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(4);
    let len = gb << 30;
    let pages = len / PAGE;
    let threads = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);

    // Touches one byte of each page of `base[..len]`, in `order`, on `t` threads.
    let touch = |base: usize, order: &[usize], t: usize, write: bool| -> u64 {
        let chunk = order.len().div_ceil(t);
        std::thread::scope(|s| {
            let hs: Vec<_> = order
                .chunks(chunk)
                .map(|part| {
                    s.spawn(move || {
                        let mut sum = 0u64;
                        for &p in part {
                            let a = (base + p * PAGE) as *mut u8;
                            // SAFETY: a is inside the region, committed or mapped.
                            unsafe {
                                if write {
                                    a.write_volatile(1);
                                } else {
                                    sum += u64::from(a.read_volatile());
                                }
                            }
                        }
                        sum
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).sum()
        })
    };
    let sequential: Vec<usize> = (0..pages).collect();
    let mut random = sequential.clone();
    {
        // (A fixed shuffle.)
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for i in (1..random.len()).rev() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            random.swap(i, usize::try_from(x % (i as u64 + 1)).expect("an index"));
        }
    }
    let report = |what: &str, t: Instant, f0: u32| {
        let f = faults().wrapping_sub(f0);
        let s = t.elapsed().as_secs_f64();
        println!(
            "{what:58} {s:7.3} s  {f:9} faults  {:6.2} GB/s",
            gb as f64 / s
        );
    };
    // A larger minimum working set, so that a region can be locked (no
    // privilege beyond "increase a process working set", which users have).
    // SAFETY: plain calls on this process.
    let ws_ok = unsafe {
        SetProcessWorkingSetSize(GetCurrentProcess(), len + (256 << 20), len * 2 + (1 << 30))
    };
    println!(
        "{gb} GB, {threads} threads; working set raised: {}",
        ws_ok != 0
    );

    println!("-- private memory (VirtualAlloc, first touch: demand-zero faults)");
    let private = |what: &str, prep: &dyn Fn(usize) -> bool, order: &[usize], t: usize| {
        // SAFETY: a fresh region, released below.
        let base = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        } as usize;
        assert!(base != 0);
        let f0 = faults();
        let t0 = Instant::now();
        let ok = prep(base);
        touch(base, order, t, true);
        report(
            &format!("{what}{}", if ok { "" } else { " (prep FAILED)" }),
            t0,
            f0,
        );
        // SAFETY: the region allocated above.
        unsafe {
            VirtualUnlock(base as *mut _, len);
            VirtualFree(base as *mut _, 0, MEM_RELEASE);
        }
    };
    let none = |_: usize| true;
    let lock_all = |base: usize| -> bool {
        // SAFETY: the region is committed.
        let ok = unsafe { VirtualLock(base as *mut _, len) } != 0;
        if !ok {
            // SAFETY: plain call.
            eprintln!("VirtualLock: error {}", unsafe { GetLastError() });
        }
        ok
    };
    let lock_parallel = |base: usize| -> bool {
        let part = len / threads / PAGE * PAGE;
        std::thread::scope(|s| {
            let hs: Vec<_> = (0..threads)
                .map(|i| {
                    let n = if i + 1 == threads {
                        len - part * i
                    } else {
                        part
                    };
                    // SAFETY: each thread locks its own part of the region.
                    s.spawn(move || unsafe { VirtualLock((base + part * i) as *mut _, n) } != 0)
                })
                .collect();
            hs.into_iter().all(|h| h.join().unwrap())
        })
    };
    private("touch, sequential, 1 thread", &none, &sequential, 1);
    private(
        &format!("touch, slices, {threads} threads"),
        &none,
        &sequential,
        threads,
    );
    private("touch, random order, 1 thread", &none, &random, 1);
    private(
        &format!("touch, random order, {threads} threads"),
        &none,
        &random,
        threads,
    );
    private(
        "VirtualLock whole, then touch (1 thread)",
        &lock_all,
        &sequential,
        1,
    );
    private(
        &format!("VirtualLock in {threads} parts at once, then touch"),
        &lock_parallel,
        &sequential,
        threads,
    );
    let pretouch = |base: usize| -> bool {
        touch(base, &sequential, threads, true);
        true
    };
    private(
        &format!("pre-touch in {threads} slices, then random (1 thread)"),
        &pretouch,
        &random,
        1,
    );
    private(
        &format!("pre-touch in {threads} slices, then random ({threads} threads)"),
        &pretouch,
        &random,
        threads,
    );

    println!("-- a mapped file, cached (soft faults)");
    let path = dir.join("faults-probe.bin");
    if std::fs::metadata(&path).ok().map(|m| m.len()) != Some(len as u64) {
        let mut f = std::fs::File::create(&path).unwrap();
        let block = vec![7u8; 64 << 20];
        use std::io::Write;
        for _ in 0..len / block.len() {
            f.write_all(&block).unwrap();
        }
    }
    // (Read once, so it is in the cache.)
    let _ = std::fs::read(&path).map(|v| v.len());
    // The file read into private memory instead, each thread reading its
    // slice at its offset (fresh memory: the reads' copies fault it in).
    // (And into memory touched first, in slices on every core: the time
    // includes the touching.)
    for (t, first) in [(1, false), (threads, false), (threads, true)] {
        // SAFETY: a fresh region, released below.
        let base = unsafe {
            VirtualAlloc(
                std::ptr::null_mut(),
                len,
                MEM_RESERVE | MEM_COMMIT,
                PAGE_READWRITE,
            )
        } as usize;
        let file = std::fs::File::open(&path).unwrap();
        let f0 = faults();
        let t0 = Instant::now();
        if first {
            touch(base, &sequential, threads, true);
        }
        let part = (len / t).div_ceil(1 << 20) << 20;
        std::thread::scope(|s| {
            for i in 0..t {
                let file = &file;
                s.spawn(move || {
                    use std::os::windows::fs::FileExt;
                    let from = (part * i).min(len);
                    let to = (part * (i + 1)).min(len);
                    // SAFETY: each thread writes its own slice of the region.
                    let buf = unsafe {
                        std::slice::from_raw_parts_mut((base + from) as *mut u8, to - from)
                    };
                    let mut at = 0;
                    while at < buf.len() {
                        let n = (buf.len() - at).min(16 << 20);
                        let got = file
                            .seek_read(&mut buf[at..at + n], (from + at) as u64)
                            .unwrap();
                        assert!(got > 0);
                        at += got;
                    }
                });
            }
        });
        report(
            &format!(
                "ReadFile into private memory, {t} thread(s){}",
                if first { ", touched first" } else { "" }
            ),
            t0,
            f0,
        );
        // SAFETY: the region allocated above.
        unsafe { VirtualFree(base as *mut _, 0, MEM_RELEASE) };
    }
    let mapped = |what: &str, prep: &dyn Fn(usize) -> bool, order: &[usize], t: usize| {
        let file = std::fs::File::open(&path).unwrap();
        // SAFETY: the file isn't changed while mapped (this program's own).
        let map = unsafe { memmap2::Mmap::map(&file).unwrap() };
        let base = map.as_ptr() as usize;
        let f0 = faults();
        let t0 = Instant::now();
        let ok = prep(base);
        touch(base, order, t, false);
        report(
            &format!("{what}{}", if ok { "" } else { " (prep FAILED)" }),
            t0,
            f0,
        );
        // SAFETY: the mapping above.
        unsafe { VirtualUnlock(base as *mut _, len) };
    };
    let prefetch = |base: usize| -> bool {
        let r = RangeEntry {
            address: base as *mut _,
            size: len,
        };
        // SAFETY: the range is this process's mapping.
        unsafe { PrefetchVirtualMemory(GetCurrentProcess(), 1, &r, 0) != 0 }
    };
    mapped("touch, sequential, 1 thread", &none, &sequential, 1);
    mapped(
        &format!("touch, slices, {threads} threads"),
        &none,
        &sequential,
        threads,
    );
    mapped("touch, random order, 1 thread", &none, &random, 1);
    mapped(
        &format!("touch, random order, {threads} threads"),
        &none,
        &random,
        threads,
    );
    mapped(
        "PrefetchVirtualMemory, then touch (1 thread)",
        &prefetch,
        &sequential,
        1,
    );
    mapped(
        &format!("PrefetchVirtualMemory, then touch ({threads} threads)"),
        &prefetch,
        &sequential,
        threads,
    );
    mapped(
        "VirtualLock whole, then touch (1 thread)",
        &lock_all,
        &sequential,
        1,
    );
    mapped(
        &format!("VirtualLock in {threads} parts at once, then touch"),
        &lock_parallel,
        &sequential,
        threads,
    );
    let _ = std::fs::remove_file(&path);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("faults measures Windows' page faults");
}
