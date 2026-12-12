//! The allocator of every TurboNOP program and test. Linking this crate
//! makes it the program's global allocator, so each program's root (its
//! `main.rs`), each test binary's, and each library's unit tests say
//!
//! ```ignore
//! use turbonop_global_alloc as _;
//! ```
//!
//! (A crate no code names isn't linked, and its allocator with it.)
//!
//! - Natively, mimalloc. Each thread has its own heap, where the system
//!   allocators share theirs: musl's serializes every thread's
//!   allocations, and the others take locks that analyses on every core
//!   contend for. What is shipped is what is tested.
//! - On WebAssembly, `turbonop_alloc::Cached` over the system's
//!   allocator: wasi-libc's dlmalloc takes one lock for every thread's
//!   allocations, and mimalloc doesn't build for WASI.
//!
//! (A program with an allocator of its own, as the fuzzer's counting one,
//! doesn't link this crate, whose allocator would be a second: it puts its
//! own over mimalloc instead.)

#[cfg(not(target_family = "wasm"))]
#[global_allocator]
static ALLOCATOR: memstat::Counting = memstat::Counting;

/// The native allocator: mimalloc, but for huge blocks.
#[cfg(not(target_family = "wasm"))]
mod native {
    use std::alloc::{GlobalAlloc, Layout};

    /// The size from which a block is the system's own pages, not
    /// mimalloc's: mapped when it is made, and given back when it is freed.
    /// mimalloc keeps what is freed (see [`super::for_batch_work`]) for
    /// reuse, and a huge block, wanting room of its own in one piece,
    /// seldom finds it among what smaller ones left: a link of chrome.dll
    /// made 3 GB of blocks over 256 MB late, on top of 5 GB its earlier
    /// steps had freed and mimalloc still held. Few blocks are this large,
    /// and each is mostly written once: the system's calls and its pages'
    /// first touches cost little against the work that fills them.
    pub const HUGE: usize = 64 << 20;

    /// Whether `layout`'s block is the system's (its alignment no more
    /// than a page's, which the system's pages have).
    fn huge(layout: Layout) -> bool {
        layout.size() >= HUGE && layout.align() <= 4096
    }

    pub struct Allocator;

    // SAFETY: each block is mimalloc's or the system's by its layout's
    // size alone, which `dealloc` and `realloc` are given as `alloc` was
    // (GlobalAlloc's contract): each is freed by whichever made it. The
    // system's pages are page aligned and zeroed.
    #[allow(unsafe_code)]
    unsafe impl GlobalAlloc for Allocator {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
            if huge(layout) {
                os::map(layout.size())
            } else {
                // SAFETY: the caller's layout, as GlobalAlloc's contract.
                unsafe { mimalloc::MiMalloc.alloc(layout) }
            }
        }

        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
            if huge(layout) {
                // (The system's pages are zeroed.)
                os::map(layout.size())
            } else {
                // SAFETY: as in `alloc`.
                unsafe { mimalloc::MiMalloc.alloc_zeroed(layout) }
            }
        }

        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
            if huge(layout) {
                // SAFETY: `ptr` was mapped with this size (see above).
                unsafe { os::unmap(ptr, layout.size()) }
            } else {
                // SAFETY: mimalloc's block, as the caller's contract.
                unsafe { mimalloc::MiMalloc.dealloc(ptr, layout) }
            }
        }

        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
            // SAFETY: GlobalAlloc's contract: `new_size`, rounded up to
            // `layout.align()`, doesn't overflow.
            let new = unsafe { Layout::from_size_align_unchecked(new_size, layout.align()) };
            if !huge(layout) && !huge(new) {
                // SAFETY: mimalloc's block, as the caller's contract.
                return unsafe { mimalloc::MiMalloc.realloc(ptr, layout, new_size) };
            }
            // (Both the system's: grown or shrunk where it is, if it can
            // be: a growing vector's pages neither copied nor touched
            // anew.)
            if huge(layout) && huge(new) {
                // SAFETY: `ptr` was mapped with `layout`'s size (see above).
                let out = unsafe { os::resize(ptr, layout.size(), new_size) };
                if !out.is_null() {
                    return out;
                }
            }
            // (Else made anew and copied.)
            // SAFETY: a valid layout, nonzero (one of them is huge).
            let out = unsafe { self.alloc(new) };
            if !out.is_null() {
                // SAFETY: both blocks hold at least the smaller size, and
                // are apart (`out` is new).
                unsafe {
                    std::ptr::copy_nonoverlapping(ptr, out, layout.size().min(new_size));
                    self.dealloc(ptr, layout);
                }
            }
            out
        }
    }

    /// The system's pages, read-write, mapped and given back.
    #[cfg(windows)]
    mod os {
        #[allow(unsafe_code)]
        unsafe extern "system" {
            fn VirtualAlloc(address: *mut u8, size: usize, kind: u32, protect: u32) -> *mut u8;
            fn VirtualFree(address: *mut u8, size: usize, kind: u32) -> i32;
        }
        const MEM_COMMIT: u32 = 0x1000;
        const MEM_RESERVE: u32 = 0x2000;
        const MEM_DECOMMIT: u32 = 0x4000;
        const MEM_RELEASE: u32 = 0x8000;
        const PAGE_READWRITE: u32 = 0x04;

        /// The addresses reserved for a block of `size` bytes: room to grow
        /// to four times that (a vector doubling twice), 1 GB at least.
        /// (Addresses alone: only what is committed is memory.)
        fn room(size: usize) -> usize {
            size.saturating_mul(4).max(1 << 30)
        }

        /// `size` bytes of new pages (null if there is no room), with room
        /// after them to grow into ([`resize`]).
        pub fn map(size: usize) -> *mut u8 {
            // SAFETY: new pages, at an address the system picks: reserved,
            // then the block's committed at its start (or, without room
            // for both, the block alone).
            #[allow(unsafe_code)]
            unsafe {
                let base = VirtualAlloc(
                    std::ptr::null_mut(),
                    room(size),
                    MEM_RESERVE,
                    PAGE_READWRITE,
                );
                if base.is_null() {
                    return VirtualAlloc(
                        std::ptr::null_mut(),
                        size,
                        MEM_COMMIT | MEM_RESERVE,
                        PAGE_READWRITE,
                    );
                }
                let p = VirtualAlloc(base, size, MEM_COMMIT, PAGE_READWRITE);
                if p.is_null() {
                    VirtualFree(base, 0, MEM_RELEASE);
                }
                p
            }
        }

        /// The block [`map`] made at `ptr`, of `old` bytes, made `new`
        /// bytes where it is: committed further into its room, or its
        /// pages past the new end given back. Null if it can't grow there
        /// (past its room).
        ///
        /// # Safety
        /// `ptr` and `old` are what [`map`] gave and was given (or what
        /// this gave and was given), not given back.
        #[allow(unsafe_code)]
        pub unsafe fn resize(ptr: *mut u8, old: usize, new: usize) -> *mut u8 {
            // SAFETY: within the block's reservation (the caller's), or a
            // commit past it, which the system refuses.
            unsafe {
                if new > old {
                    if VirtualAlloc(ptr.add(old), new - old, MEM_COMMIT, PAGE_READWRITE).is_null() {
                        return std::ptr::null_mut();
                    }
                } else {
                    let keep = new.next_multiple_of(4096);
                    if keep < old {
                        VirtualFree(ptr.add(keep), old - keep, MEM_DECOMMIT);
                    }
                }
            }
            ptr
        }

        /// Gives back what [`map`] made at `ptr`.
        ///
        /// # Safety
        /// `ptr` is what [`map`] gave, not given back already.
        #[allow(unsafe_code)]
        pub unsafe fn unmap(ptr: *mut u8, _size: usize) {
            // SAFETY: `ptr` is a whole mapping's start (the caller's).
            unsafe {
                VirtualFree(ptr, 0, MEM_RELEASE);
            }
        }
    }

    /// The system's pages, read-write, mapped and given back.
    #[cfg(unix)]
    mod os {
        /// `size` bytes of new pages (null if there is no room).
        pub fn map(size: usize) -> *mut u8 {
            // SAFETY: a new private anonymous mapping, at an address the
            // system picks.
            #[allow(unsafe_code)]
            let p = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    size,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE | libc::MAP_ANON,
                    -1,
                    0,
                )
            };
            if p == libc::MAP_FAILED {
                std::ptr::null_mut()
            } else {
                p.cast()
            }
        }

        /// The block [`map`] made at `ptr`, of `old` bytes, made `new`
        /// bytes: on Linux, its pages moved (not copied) if it can't grow
        /// where it is; elsewhere shrunk where it is, and null to grow (to
        /// be copied).
        ///
        /// # Safety
        /// `ptr` and `old` are what [`map`] gave and was given (or what
        /// this gave and was given), not given back.
        #[allow(unsafe_code)]
        pub unsafe fn resize(ptr: *mut u8, old: usize, new: usize) -> *mut u8 {
            #[cfg(target_os = "linux")]
            {
                // SAFETY: a whole mapping (the caller's).
                let p = unsafe { libc::mremap(ptr.cast(), old, new, libc::MREMAP_MAYMOVE) };
                if p == libc::MAP_FAILED {
                    std::ptr::null_mut()
                } else {
                    p.cast()
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                if new > old {
                    return std::ptr::null_mut();
                }
                let page = 4096;
                let (keep, end) = (new.next_multiple_of(page), old.next_multiple_of(page));
                if keep < end {
                    // SAFETY: whole pages of the mapping, past its new end.
                    unsafe {
                        libc::munmap(ptr.add(keep).cast(), end - keep);
                    }
                }
                ptr
            }
        }

        /// Gives back what [`map`] made at `ptr`, `size` bytes.
        ///
        /// # Safety
        /// `ptr` and `size` are what [`map`] gave and was given, not given
        /// back already.
        #[allow(unsafe_code)]
        pub unsafe fn unmap(ptr: *mut u8, size: usize) {
            // SAFETY: a whole mapping (the caller's).
            unsafe {
                libc::munmap(ptr.cast(), size);
            }
        }
    }
}

// TMP: live bytes by size, against commit, printed every 200 ms
// (TURBONOP_MEMSTAT set). Never to be merged.
#[allow(unsafe_code, missing_docs, clippy::all)]
pub mod memstat {
    use std::alloc::{GlobalAlloc, Layout};
    use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering::Relaxed};
    const B: usize = 9;
    #[repr(align(128))]
    struct Stripe([AtomicI64; 2 * B]);
    static STRIPES: [Stripe; 64] = [const { Stripe([const { AtomicI64::new(0) }; 2 * B]) }; 64];
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    thread_local! { static MINE: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) }; }
    fn stripe() -> &'static Stripe {
        let i = MINE.with(|m| {
            let mut v = m.get();
            if v == usize::MAX { v = NEXT.fetch_add(1, Relaxed) % 64; m.set(v); }
            v
        });
        &STRIPES[i]
    }
    fn bucket(n: usize) -> usize {
        // <=1K, 8K, 64K, 512K, 4M, 32M, 256M, 2G, more
        let mut b = 0; let mut lim = 1024usize;
        while b < B - 1 && n > lim { b += 1; lim *= 8; }
        b
    }
    fn add(n: usize, d: i64) {
        let s = stripe(); let b = bucket(n);
        s.0[b].fetch_add(d * n as i64, Relaxed);
        if d > 0 { s.0[B + b].fetch_add(n as i64, Relaxed); sample(n); record(n); }
    }

    // TMP: every allocation's stack (raw return addresses), counted by
    // thread; written at exit to TURBONOP_ALLOCREC's file.
    const FRAMES: usize = 16;
    #[derive(Default, Clone, Copy)]
    struct Site { count: u64, bytes: u64, max: u64, buckets: [u64; B] }
    #[derive(Default)]
    struct Fx(u64);
    impl std::hash::Hasher for Fx {
        fn finish(&self) -> u64 { self.0 }
        fn write(&mut self, b: &[u8]) { for &x in b { self.0 = (self.0.rotate_left(5) ^ x as u64).wrapping_mul(0x51_7cc1_b727_220a_95); } }
        fn write_usize(&mut self, i: usize) { self.0 = (self.0.rotate_left(5) ^ i as u64).wrapping_mul(0x51_7cc1_b727_220a_95); }
    }
    type Sites = std::collections::HashMap<[usize; FRAMES], Site, std::hash::BuildHasherDefault<Fx>>;
    static RECORDING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static TABLES: std::sync::Mutex<Vec<std::sync::Arc<std::sync::Mutex<Sites>>>> = std::sync::Mutex::new(Vec::new());
    thread_local! {
        static MY_TABLE: std::cell::OnceCell<std::sync::Arc<std::sync::Mutex<Sites>>> = const { std::cell::OnceCell::new() };
        static IN_RECORD: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    #[cfg(windows)]
    unsafe extern "system" {
        fn RtlCaptureStackBackTrace(skip: u32, n: u32, out: *mut usize, hash: *mut u32) -> u16;
        fn GetModuleHandleW(name: *const u16) -> usize;
    }
    fn record(n: usize) {
        if !RECORDING.load(Relaxed) { return; }
        #[cfg(windows)]
        {
            if IN_RECORD.try_with(|i| i.replace(true)).unwrap_or(true) { return; }
            let mut frames = [0usize; FRAMES];
            unsafe { RtlCaptureStackBackTrace(0, FRAMES as u32, frames.as_mut_ptr(), std::ptr::null_mut()); }
            let _ = MY_TABLE.try_with(|t| {
                let t = t.get_or_init(|| {
                    let t = std::sync::Arc::new(std::sync::Mutex::new(Sites::default()));
                    TABLES.lock().unwrap().push(t.clone());
                    t
                });
                let mut m = t.lock().unwrap();
                let e = m.entry(frames).or_default();
                e.count += 1; e.bytes += n as u64; e.max = e.max.max(n as u64); e.buckets[bucket(n)] += 1;
            });
            let _ = IN_RECORD.try_with(|i| i.set(false));
        }
        #[cfg(not(windows))]
        let _ = n;
    }
    fn write_records() {
        let Some(path) = std::env::var_os("TURBONOP_ALLOCREC") else { return };
        RECORDING.store(false, Relaxed);
        IN_RECORD.with(|i| i.set(true));
        let mut all = Sites::default();
        for t in TABLES.lock().unwrap().iter() {
            for (k, v) in t.lock().unwrap().iter() {
                let e = all.entry(*k).or_default();
                e.count += v.count; e.bytes += v.bytes; e.max = e.max.max(v.max);
                for b in 0..B { e.buckets[b] += v.buckets[b]; }
            }
        }
        #[cfg(windows)]
        let base = unsafe { GetModuleHandleW(std::ptr::null()) };
        #[cfg(not(windows))]
        let base = 0usize;
        let mut v: Vec<_> = all.into_iter().collect();
        v.sort_by(|a, b| b.1.count.cmp(&a.1.count));
        let mut out = String::new();
        use std::fmt::Write as _;
        for (k, s) in &v {
            let _ = write!(out, "{} {} {}", s.count, s.bytes, s.max);
            for b in s.buckets { let _ = write!(out, " {b}"); }
            out.push_str(" |");
            for &f in k.iter().take_while(|&&f| f != 0) {
                if f >= base && f - base < 0x1000_0000 { let _ = write!(out, " turbonop-link+0x{:x}", f - base - 1); } else { let _ = write!(out, " 0x{f:x}"); }
            }
            out.push('\n');
        }
        let _ = std::fs::write(path, out);
    }
    const EVERY: usize = 32 << 20;
    static SAMPLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static TOTAL: AtomicUsize = AtomicUsize::new(0);
    static SAMPLES: std::sync::Mutex<Vec<(usize, usize, std::backtrace::Backtrace)>> = std::sync::Mutex::new(Vec::new());
    thread_local! { static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    static COUNT_EVERY: AtomicUsize = AtomicUsize::new(0);
    static COUNT: AtomicUsize = AtomicUsize::new(0);
    fn sample(n: usize) {
        if !SAMPLING.load(Relaxed) { return; }
        let ce = COUNT_EVERY.load(Relaxed);
        let w = if ce > 0 {
            let c = COUNT.fetch_add(1, Relaxed);
            if (c + 1) % ce != 0 { return; }
            ce
        } else {
            let old = TOTAL.fetch_add(n, Relaxed);
            let k = (old + n) / EVERY - old / EVERY;
            if k == 0 { return; }
            k * EVERY
        };
        if INSIDE.with(|i| i.replace(true)) { return; }
        let bt = std::backtrace::Backtrace::force_capture();
        if let Ok(mut v) = SAMPLES.lock() { v.push((w, n, bt)); }
        INSIDE.with(|i| i.set(false));
    }
    /// Prints the sampled allocation sites, by bytes.
    pub fn dump() {
        write_records();
        if !SAMPLING.load(Relaxed) { return; }
        SAMPLING.store(false, Relaxed);
        INSIDE.with(|i| i.set(true));
        let v = std::mem::take(&mut *SAMPLES.lock().unwrap());
        let mut by1: std::collections::HashMap<String, (usize, usize, usize)> = Default::default();
        let mut by3: std::collections::HashMap<String, usize> = Default::default();
        for (w, n, bt) in &v {
            let text = format!("{bt}");
            let mut frames: Vec<String> = Vec::new();
            for line in text.lines() {
                let t = line.trim_start();
                if let Some((num, name)) = t.split_once(": ") {
                    if num.chars().all(|c| c.is_ascii_digit()) {
                        let name = name.trim();
                        let short: String = name.split("::h").next().unwrap_or(name).to_string();
                        if short.starts_with("turbonop") && !short.starts_with("turbonop_global_alloc") && !short.contains("turbonop_alloc") {
                            frames.push(short);
                        }
                    }
                }
            }
            let f1 = frames.first().cloned().unwrap_or_else(|| "?".into());
            let e = by1.entry(f1).or_default(); e.0 += w; e.1 += 1; e.2 = e.2.max(*n);
            let f3 = frames.iter().take(4).cloned().collect::<Vec<_>>().join("  <-  ");
            *by3.entry(f3).or_default() += w;
        }
        let mut a: Vec<_> = by1.into_iter().collect(); a.sort_by(|x, y| y.1.0.cmp(&x.1.0));
        let ce = COUNT_EVERY.load(Relaxed);
        let (unit, div) = if ce > 0 { ("M", 1e6) } else { ("GiB", (1u64 << 30) as f64) };
        eprintln!("ALLOCSITES {} samples; every {} {}; {} allocations in all", v.len(), if ce > 0 { ce } else { EVERY >> 20 }, if ce > 0 { "allocations" } else { "MiB" }, COUNT.load(Relaxed));
        for (k, (w, c, m)) in a.iter().take(80) { eprintln!("ALLOC1 {:9.2} {unit} {:5} max {:>12} {k}", *w as f64 / div, c, m); }
        let mut b: Vec<_> = by3.into_iter().collect(); b.sort_by(|x, y| y.1.cmp(&x.1));
        for (k, w) in b.iter().take(100) { eprintln!("ALLOC4 {:9.2} {unit} {k}", *w as f64 / div); }
    }
    pub struct Counting;
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { add(l.size(), 1); unsafe { crate::native::Allocator.alloc(l) } }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { add(l.size(), 1); unsafe { crate::native::Allocator.alloc_zeroed(l) } }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { add(l.size(), -1); unsafe { crate::native::Allocator.dealloc(p, l) } }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            add(l.size(), -1); add(n, 1); unsafe { crate::native::Allocator.realloc(p, l, n) }
        }
    }
    pub fn start() {
        if std::env::var_os("TURBONOP_MEMSTAT").is_none() { return; }
        if std::env::var_os("TURBONOP_ALLOCSITES").is_some() { SAMPLING.store(true, Relaxed); }
        if std::env::var_os("TURBONOP_ALLOCREC").is_some() { RECORDING.store(true, Relaxed); }
        if let Some(n) = std::env::var("TURBONOP_ALLOCCOUNT").ok().and_then(|v| v.parse::<usize>().ok()) { COUNT_EVERY.store(n, Relaxed); SAMPLING.store(true, Relaxed); }
        let t0 = std::time::Instant::now();
        std::thread::spawn(move || loop {
            let mut live = [0i64; B]; let mut cum = [0i64; B];
            for s in &STRIPES { for b in 0..B { live[b] += s.0[b].load(Relaxed); cum[b] += s.0[B + b].load(Relaxed); } }
            let (mut a, mut c) = ([0usize; 6], 0usize);
            unsafe { libmimalloc_sys::mi_process_info(&mut a[0], &mut a[1], &mut a[2], &mut a[3], &mut a[4], &mut c, &mut a[5], std::ptr::null_mut()); }
            let g = |v: i64| v as f64 / (1u64 << 30) as f64;
            let total: i64 = live.iter().sum();
            let mut line = format!("MEMSTAT {:7.2} commit {:6.2} live {:6.2} frag {:6.2} |", t0.elapsed().as_secs_f64(), g(c as i64), g(total), g(c as i64 - total));
            for b in 0..B { line += &format!(" {:.2}/{:.1}", g(live[b]), g(cum[b])); }
            eprintln!("{line}");
            std::thread::sleep(std::time::Duration::from_millis(200));
        });
    }
}

/// mimalloc 2's `mi_option_purge_delay` (its `mi_option_e`'s 16th entry;
/// the bindings name 14 and 16 but not this one). A test checks it by its
/// default, 10 ms.
#[cfg(not(target_family = "wasm"))]
const MI_OPTION_PURGE_DELAY: libmimalloc_sys::mi_option_t = 15;

/// mimalloc 2's `mi_option_eager_commit` (its `mi_option_e`'s 4th entry,
/// which the bindings don't name either). A test checks it by its
/// default, 1.
#[cfg(not(target_family = "wasm"))]
const MI_OPTION_EAGER_COMMIT: libmimalloc_sys::mi_option_t = 3;

/// Tunes the allocator for a batch program (one that reads its inputs,
/// works, writes, and exits), at the start of `main`: freed memory is kept
/// for reuse rather than returned to the operating system after mimalloc's
/// purge delay (10 ms). A program that frees and allocates large amounts
/// again and again otherwise spends much of its time returning pages and
/// faulting them back in (turbonop-lib's ELF folding: about two fifths of its
/// CPU time was system time, and `MIMALLOC_PURGE_DELAY=-1` cut that about
/// fourfold). Not for long-running programs, whose memory would then only
/// grow to its peak and stay there.
///
/// And segments are committed as their pages are used, not whole when a
/// thread takes one (mimalloc's default after a thread's first segment):
/// a program whose threads come and go (`turbonop_par` makes them for each
/// parallel step) otherwise holds a mostly unused 32 MiB segment for each.
/// Measured on turbonop-lib making `clangSema.lib` (984 MiB) on 8 threads, its
/// peak commit went from 289 MiB to 167 MiB without folding, in the same
/// CPU time.
///
/// Either is left as it is where its environment variable
/// (`MIMALLOC_PURGE_DELAY`, `MIMALLOC_EAGER_COMMIT`) sets it, to measure or
/// tune them.
pub fn for_batch_work() {
    #[cfg(not(target_family = "wasm"))]
    {
        memstat::start();
        let set = |name: &str| std::env::var_os(name).is_some();
        let purge = !set("MIMALLOC_PURGE_DELAY");
        let eager = !set("MIMALLOC_EAGER_COMMIT");
        // SAFETY: `mi_option_set` sets one of mimalloc's option values,
        // which it reads with relaxed atomics; any thread may call it at
        // any time.
        #[allow(unsafe_code)]
        unsafe {
            if purge {
                libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, -1);
            }
            if eager {
                libmimalloc_sys::mi_option_set(MI_OPTION_EAGER_COMMIT, 0);
            }
        }
    }
}

#[cfg(target_family = "wasm")]
#[global_allocator]
static ALLOCATOR: turbonop_alloc::Cached<std::alloc::System> =
    turbonop_alloc::Cached::new(std::alloc::System);

#[cfg(test)]
mod tests {
    /// Option 15 is the purge delay (its default is 10 ms), tuning for
    /// batch work sets it to -1, and allocation still works after it.
    #[test]
    #[cfg(not(target_family = "wasm"))]
    fn batch_tuning() {
        // SAFETY: reading an option value, as any thread may.
        #[allow(unsafe_code)]
        let get = || unsafe { libmimalloc_sys::mi_option_get(super::MI_OPTION_PURGE_DELAY) };
        let before = get();
        assert!(before == 10 || before == -1, "{before}");
        // SAFETY: as above.
        #[allow(unsafe_code)]
        let eager = || unsafe { libmimalloc_sys::mi_option_get(super::MI_OPTION_EAGER_COMMIT) };
        let e = eager();
        assert!(e == 1 || e == 0, "{e}");
        super::for_batch_work();
        assert_eq!(get(), -1);
        assert_eq!(eager(), 0);
        let v = vec![7u8; 1 << 20];
        drop(v);
        let w = vec![9u8; 1 << 20];
        assert_eq!(w[12_345], 9);
    }

    /// Huge blocks (the system's pages) are zeroed when asked, hold what is
    /// written, and keep it through growing and shrinking across the size
    /// where blocks become the system's.
    #[test]
    #[cfg(not(target_family = "wasm"))]
    fn huge_blocks() {
        let huge = super::native::HUGE;
        let byte = |i: usize| u8::try_from(i % 251).unwrap_or(0);
        let z = vec![0u64; huge / 8 + 3];
        assert!(z.iter().step_by(4099).all(|&x| x == 0));
        drop(z);
        let mut v: Vec<u8> = Vec::with_capacity(16);
        for i in 0..huge + 4096 {
            v.push(byte(i));
        }
        assert!(
            v.iter()
                .enumerate()
                .step_by(997)
                .all(|(i, &b)| b == byte(i))
        );
        // (Grown from huge to more: the system's block, grown where it is
        // on Windows and Linux.)
        let at = v.as_ptr();
        v.reserve_exact(v.capacity() * 2);
        if cfg!(windows) {
            assert_eq!(v.as_ptr(), at);
        }
        assert!(
            v.iter()
                .enumerate()
                .step_by(997)
                .all(|(i, &b)| b == byte(i))
        );
        v.truncate(1000);
        v.shrink_to_fit();
        assert!(v.iter().enumerate().all(|(i, &b)| b == byte(i)));
        let mut w = vec![5u8; huge * 2];
        w.truncate(huge + 1);
        w.shrink_to_fit();
        assert_eq!(w.len(), huge + 1);
        assert!(w.iter().step_by(4096).all(|&b| b == 5));
        // (Aligned past a page: mimalloc's.)
        #[repr(align(8192))]
        #[derive(Clone, Copy)]
        struct Aligned([u8; 8192]);
        let a = vec![Aligned([1; 8192]); huge / 8192 + 1];
        assert_eq!(a.as_ptr() as usize % 8192, 0);
        assert_eq!(a[a.len() - 1].0[8191], 1);
    }

    /// Allocations go through it: many threads allocating and freeing at
    /// once, of every size class's neighborhood.
    #[test]
    fn threads_allocate_and_free() {
        let threads: Vec<_> = (0..16)
            .map(|t| {
                std::thread::spawn(move || {
                    let mut kept: Vec<Vec<u8>> = Vec::new();
                    for i in 0..20_000usize {
                        let n = (i * 7 + t) % 70_000;
                        let v = vec![u8::try_from(i % 251).unwrap_or(0); n];
                        assert!(v.iter().all(|&b| b == v.first().copied().unwrap_or(0)));
                        if i % 3 == 0 {
                            kept.push(v);
                        }
                        if kept.len() > 64 {
                            kept.clear();
                        }
                    }
                    kept.len()
                })
            })
            .collect();
        for t in threads {
            assert!(t.join().unwrap() <= 64);
        }
    }
}
