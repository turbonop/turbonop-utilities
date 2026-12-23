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
//! - Under Miri, which runs no C, its own.
//!
//! (A program with an allocator of its own, as the fuzzer's counting one,
//! doesn't link this crate, whose allocator would be a second: it puts its
//! own over mimalloc instead.)

#[cfg(not(any(target_family = "wasm", miri)))]
#[global_allocator]
static ALLOCATOR: native::Allocator = native::Allocator;

/// The native allocator: mimalloc, but for huge blocks.
#[cfg(not(target_family = "wasm"))]
#[cfg_attr(miri, allow(dead_code))]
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

/// mimalloc 2's `mi_option_destroy_on_exit` (its `mi_option_e`'s 23rd
/// entry): above 1, it does nothing as the program ends.
#[cfg(all(windows, not(miri)))]
const MI_OPTION_DESTROY_ON_EXIT: libmimalloc_sys::mi_option_t = 22;

/// As a program ends, mimalloc goes through the ending thread's heap to give
/// its memory back, which the system is about to do anyway. On Windows, the
/// other threads have been killed by then, wherever each was: if one was
/// telling this thread of a block it freed, mimalloc waits for it to finish,
/// forever (`_mi_page_use_delayed_free`), and the program never ends. So it
/// is told not to, before `main` (the C runtime runs what this section
/// points to), in every program that has this allocator. `tests/exit.rs`
/// hangs without this.
#[cfg(all(windows, not(miri)))]
#[allow(unsafe_code)]
// SAFETY: a pointer to a function of the type the C runtime calls from this
// section, once, before `main`.
#[unsafe(link_section = ".CRT$XCU")]
#[used]
static LEAVE_MEMORY_AT_EXIT: extern "C" fn() = {
    extern "C" fn leave_memory_at_exit() {
        // SAFETY: as in `for_batch_work`.
        unsafe { libmimalloc_sys::mi_option_set(MI_OPTION_DESTROY_ON_EXIT, 2) }
    }
    leave_memory_at_exit
};

/// mimalloc's purge delay for batch work: longer than any run, so that
/// nothing freed is given back of itself, but what is freed is noted, to
/// be given back at once by [`give_back_freed`]. (A delay of -1 would
/// make segments that can never be purged at all. Its arenas' delay is
/// ten times this, within 32 bits.)
#[cfg(not(target_family = "wasm"))]
const BATCH_PURGE_DELAY: std::ffi::c_long = 100_000_000;

/// Tunes the allocator for a batch program (one that reads its inputs,
/// works, writes, and exits), at the start of `main`: freed memory is kept
/// for reuse rather than returned to the operating system after mimalloc's
/// purge delay (10 ms), but where [`give_back_freed`] gives it back. A
/// program that frees and allocates large amounts again and again
/// otherwise spends much of its time returning pages and faulting them
/// back in (turbonop-lib's ELF folding: about two fifths of its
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
        let set = |name: &str| std::env::var_os(name).is_some();
        let purge = !set("MIMALLOC_PURGE_DELAY");
        let eager = !set("MIMALLOC_EAGER_COMMIT");
        // SAFETY: `mi_option_set` sets one of mimalloc's option values,
        // which it reads with relaxed atomics; any thread may call it at
        // any time.
        #[allow(unsafe_code)]
        unsafe {
            if purge {
                libmimalloc_sys::mi_option_set(MI_OPTION_PURGE_DELAY, BATCH_PURGE_DELAY);
            }
            if eager {
                libmimalloc_sys::mi_option_set(MI_OPTION_EAGER_COMMIT, 0);
            }
        }
    }
}

/// What the program freed and the allocator keeps for reuse (see
/// [`for_batch_work`]) given back to the system now, but for what it
/// keeps for each thread's next few allocations: the calling thread's
/// own, and what the threads gave up together. Run on every thread that
/// allocates (a thread pool's threads, and the caller's) before a step
/// whose memory is the program's peak, so that what the steps before it
/// left free isn't counted in it, nor kept until the end. (What is given
/// back and used again is faulted in again.)
pub fn give_back_freed() {
    // SAFETY: `mi_collect` frees and purges the calling thread's heap's
    // and the program's free memory; any thread may call it.
    #[cfg(not(target_family = "wasm"))]
    #[allow(unsafe_code)]
    unsafe {
        libmimalloc_sys::mi_collect(true);
    }
}

#[cfg(target_family = "wasm")]
#[global_allocator]
static ALLOCATOR: turbonop_alloc::Cached<std::alloc::System> =
    turbonop_alloc::Cached::new(std::alloc::System);

#[cfg(test)]
mod tests {
    /// Option 15 is the purge delay (its default is 10 ms), tuning for
    /// batch work sets it past any run, and allocation still works after
    /// it, and after what was freed is given back.
    #[test]
    #[cfg(not(target_family = "wasm"))]
    fn batch_tuning() {
        // SAFETY: reading an option value, as any thread may.
        #[allow(unsafe_code)]
        let get = || unsafe { libmimalloc_sys::mi_option_get(super::MI_OPTION_PURGE_DELAY) };
        let before = get();
        assert!(
            before == 10 || before == super::BATCH_PURGE_DELAY,
            "{before}"
        );
        // SAFETY: as above.
        #[allow(unsafe_code)]
        let eager = || unsafe { libmimalloc_sys::mi_option_get(super::MI_OPTION_EAGER_COMMIT) };
        let e = eager();
        assert!(e == 1 || e == 0, "{e}");
        super::for_batch_work();
        assert_eq!(get(), super::BATCH_PURGE_DELAY);
        assert_eq!(eager(), 0);
        let v = vec![7u8; 1 << 20];
        drop(v);
        let w = vec![9u8; 1 << 20];
        assert_eq!(w[12_345], 9);
        super::give_back_freed();
        let x = vec![3u8; 1 << 20];
        assert_eq!(x[54_321], 3);
        assert_eq!(w[12_345], 9);
    }

    /// The option for a program's end is set before `main` (what it does is
    /// `tests/exit.rs`'s).
    #[test]
    #[cfg(windows)]
    fn memory_is_left_at_exit() {
        // SAFETY: reading an option value, as any thread may.
        #[allow(unsafe_code)]
        let value = unsafe { libmimalloc_sys::mi_option_get(super::MI_OPTION_DESTROY_ON_EXIT) };
        assert_eq!(value, 2);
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
