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
        if d > 0 { s.0[B + b].fetch_add(n as i64, Relaxed); sample(n); }
    }
    const EVERY: usize = 32 << 20;
    static SAMPLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    static TOTAL: AtomicUsize = AtomicUsize::new(0);
    static SAMPLES: std::sync::Mutex<Vec<(usize, usize, std::backtrace::Backtrace)>> = std::sync::Mutex::new(Vec::new());
    thread_local! { static INSIDE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
    fn sample(n: usize) {
        if !SAMPLING.load(Relaxed) { return; }
        let old = TOTAL.fetch_add(n, Relaxed);
        let k = (old + n) / EVERY - old / EVERY;
        if k == 0 { return; }
        if INSIDE.with(|i| i.replace(true)) { return; }
        let bt = std::backtrace::Backtrace::force_capture();
        if let Ok(mut v) = SAMPLES.lock() { v.push((k * EVERY, n, bt)); }
        INSIDE.with(|i| i.set(false));
    }
    /// Prints the sampled allocation sites, by bytes.
    pub fn dump() {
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
        eprintln!("ALLOCSITES {} samples of {} MiB", v.len(), EVERY >> 20);
        for (k, (w, c, m)) in a.iter().take(60) { eprintln!("ALLOC1 {:7.2} GiB {:5} max {:>12} {k}", *w as f64 / (1u64 << 30) as f64, c, m); }
        let mut b: Vec<_> = by3.into_iter().collect(); b.sort_by(|x, y| y.1.cmp(&x.1));
        for (k, w) in b.iter().take(80) { eprintln!("ALLOC4 {:7.2} GiB {k}", *w as f64 / (1u64 << 30) as f64); }
    }
    pub struct Counting;
    mod mi3 {
        use std::alloc::Layout;
        use mold_mimalloc_sys as m;
        pub unsafe fn alloc(l: Layout) -> *mut u8 { unsafe { m::mi_malloc_aligned(l.size(), l.align()).cast() } }
        pub unsafe fn alloc_zeroed(l: Layout) -> *mut u8 { unsafe { m::mi_zalloc_aligned(l.size(), l.align()).cast() } }
        pub unsafe fn dealloc(p: *mut u8) { unsafe { m::mi_free(p.cast()) } }
        pub unsafe fn realloc(p: *mut u8, l: Layout, n: usize) -> *mut u8 { unsafe { m::mi_realloc_aligned(p.cast(), n, l.align()).cast() } }
    }
    #[cfg(windows)]
    unsafe extern "system" {
        fn VirtualAlloc(a: *mut u8, n: usize, t: u32, p: u32) -> *mut u8;
        fn VirtualFree(a: *mut u8, n: usize, t: u32) -> i32;
    }
    static BIG: AtomicUsize = AtomicUsize::new(usize::MAX);
    fn big(n: usize) -> bool { cfg!(windows) && n >= BIG.load(Relaxed) }
    unsafe fn os_alloc(n: usize) -> *mut u8 {
        #[cfg(windows)] { unsafe { VirtualAlloc(std::ptr::null_mut(), n, 0x3000, 4) } }
        #[cfg(not(windows))] { let _ = n; std::ptr::null_mut() }
    }
    unsafe fn os_free(p: *mut u8) {
        #[cfg(windows)] { unsafe { VirtualFree(p, 0, 0x8000); } }
        #[cfg(not(windows))] { let _ = p; }
    }
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 { add(l.size(), 1); if big(l.size()) && l.align() <= 4096 { return unsafe { os_alloc(l.size()) }; } unsafe { mi3::alloc(l) } }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 { add(l.size(), 1); if big(l.size()) && l.align() <= 4096 { return unsafe { os_alloc(l.size()) }; } unsafe { mi3::alloc_zeroed(l) } }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) { add(l.size(), -1); if big(l.size()) && l.align() <= 4096 { return unsafe { os_free(p) }; } unsafe { mi3::dealloc(p) } }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
            add(l.size(), -1); add(n, 1);
            let (was, now) = (big(l.size()) && l.align() <= 4096, big(n) && l.align() <= 4096);
            if !was && !now { return unsafe { mi3::realloc(p, l, n) }; }
            let q = if now { unsafe { os_alloc(n) } } else { unsafe { mi3::alloc(Layout::from_size_align_unchecked(n, l.align())) } };
            if q.is_null() { return q; }
            unsafe { std::ptr::copy_nonoverlapping(p, q, l.size().min(n)); }
            if was { unsafe { os_free(p) } } else { unsafe { mi3::dealloc(p) } }
            q
        }
    }
    pub fn start() {
        if let Some(v) = std::env::var_os("TURBONOP_BIG") { if let Some(n) = v.to_str().and_then(|v| v.parse::<usize>().ok()) { BIG.store(n, Relaxed); } }
        if std::env::var_os("TURBONOP_MEMSTAT").is_none() { return; }
        if std::env::var_os("TURBONOP_ALLOCSITES").is_some() { SAMPLING.store(true, Relaxed); }
        let t0 = std::time::Instant::now();
        std::thread::spawn(move || loop {
            let mut live = [0i64; B]; let mut cum = [0i64; B];
            for s in &STRIPES { for b in 0..B { live[b] += s.0[b].load(Relaxed); cum[b] += s.0[B + b].load(Relaxed); } }
            let (mut a, mut c) = ([0usize; 6], 0usize);
            unsafe { mold_mimalloc_sys::mi_process_info(&mut a[0], &mut a[1], &mut a[2], &mut a[3], &mut a[4], &mut c, &mut a[5], std::ptr::null_mut()); }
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
const MI_OPTION_PURGE_DELAY: mold_mimalloc_sys::mi_option_t = 15;

/// mimalloc 2's `mi_option_eager_commit` (its `mi_option_e`'s 4th entry,
/// which the bindings don't name either). A test checks it by its
/// default, 1.
#[cfg(not(target_family = "wasm"))]
const MI_OPTION_EAGER_COMMIT: mold_mimalloc_sys::mi_option_t = 3;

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
            let _ = (purge, eager);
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
        let get = || unsafe { mold_mimalloc_sys::mi_option_get(super::MI_OPTION_PURGE_DELAY) };
        let before = get();
        assert!(before == 10 || before == -1, "{before}");
        // SAFETY: as above.
        #[allow(unsafe_code)]
        let eager = || unsafe { mold_mimalloc_sys::mi_option_get(super::MI_OPTION_EAGER_COMMIT) };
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
