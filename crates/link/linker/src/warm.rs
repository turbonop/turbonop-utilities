//! Work on mapped inputs done ahead of its use, on threads of their own,
//! while symbol resolution leaves most processors idle: a page's first
//! touch maps it into the process (a page fault, its cost in the kernel),
//! so objects' type records are touched as they load; and a precompiled
//! header's records hashed (its users' hashing waits for them).

use std::sync::{Arc, Mutex, mpsc};

/// Precompiled headers' records' hashes and flags (see
/// `turbonop_pdb_write::merge::hash_records`), by signature.
pub type HeaderHashes = Arc<Mutex<turbonop_hash::Map<u32, Vec<(u128, u8)>>>>;

/// What the threads do.
enum Job {
    /// Touch these bytes, a page at a time.
    Touch(&'static [u8]),
    /// Touch these relocations, a page at a time.
    TouchRelocations(&'static [turbonop_coff::raw::Relocation]),
    /// Hash this `.debug$P` section's records.
    Header(&'static [u8]),
}

/// The threads that do what they're sent; stopped when given up (what was
/// sent is done first).
pub struct Warm {
    /// Each thread's jobs.
    sends: Vec<mpsc::Sender<Job>>,
    headers: HeaderHashes,
    /// The thread the next header goes to (they go round: their users
    /// wait for them).
    next_header: std::sync::atomic::AtomicUsize,
    /// The last page sent to be touched: one an object's next section
    /// (or its relocations) is often in too, not sent again.
    last_page: std::sync::atomic::AtomicUsize,
}

/// The span of a leaf page table (512 pages of 4 KB): a fault takes its
/// table's lock, and faults under one table on several threads wait for
/// each other. A touch is cut at these bounds, each piece touched by the
/// thread its span falls to: no two threads touch under one table.
const SPAN: usize = 2 << 20;

/// A page's size, as the touches step.
const PAGE: usize = 4096;

/// Every thread a [`Warm`] started (see [`join_all`]).
static THREADS: std::sync::Mutex<Vec<std::thread::JoinHandle<()>>> =
    std::sync::Mutex::new(Vec::new());

/// Waits for every [`Warm`]'s threads: each ends once its `Warm` is gone
/// and what was sent is done (a link's ends with its symbol resolution).
pub fn join_all() {
    let handles: Vec<std::thread::JoinHandle<()>> = std::mem::take(
        &mut *THREADS
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    for h in handles {
        let _ = h.join();
    }
}

impl Warm {
    /// `threads` threads doing what's sent.
    pub fn start(threads: usize) -> Warm {
        let headers: HeaderHashes = Arc::default();
        let mut sends = Vec::new();
        for _ in 0..threads.max(1) {
            let (send, take) = mpsc::channel::<Job>();
            sends.push(send);
            let headers = Arc::clone(&headers);
            let handle = std::thread::spawn(move || {
                loop {
                    match take.recv() {
                        Ok(Job::Touch(bytes)) => {
                            let mut sum = 0u8;
                            for at in (0..bytes.len()).step_by(PAGE) {
                                sum = sum.wrapping_add(bytes[at]);
                            }
                            std::hint::black_box(sum);
                        }
                        Ok(Job::TouchRelocations(relocations)) => {
                            let step = PAGE / std::mem::size_of::<turbonop_coff::raw::Relocation>();
                            let mut sum = 0u32;
                            for r in relocations.iter().step_by(step) {
                                sum = sum.wrapping_add(r.virtual_address.get());
                            }
                            std::hint::black_box(sum);
                        }
                        Ok(Job::Header(section)) => {
                            let recs = crate::pdb::type_records(section);
                            let Some(sig) = crate::pdb::header_signature(&recs) else {
                                continue;
                            };
                            if let Ok(h) = turbonop_pdb_write::merge::hash_records(
                                &recs,
                                turbonop_pdb_write::merge::TypeHash::Folded,
                            ) && let Ok(mut m) = headers.lock()
                            {
                                m.insert(sig, h);
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
            THREADS
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(handle);
        }
        Warm {
            sends,
            headers,
            next_header: std::sync::atomic::AtomicUsize::new(0),
            last_page: std::sync::atomic::AtomicUsize::new(usize::MAX),
        }
    }

    /// `bytes` touched, a page at a time, on the threads.
    pub fn touch(&self, mut bytes: &'static [u8]) {
        let Some(rest) = self.unsent(bytes.as_ptr() as usize, bytes.len()) else {
            return;
        };
        bytes = &bytes[bytes.len() - rest..];
        while !bytes.is_empty() {
            let at = bytes.as_ptr() as usize;
            let n = (SPAN - at % SPAN).min(bytes.len());
            let (piece, rest) = bytes.split_at(n);
            let _ = self.sends[at / SPAN % self.sends.len()].send(Job::Touch(piece));
            bytes = rest;
        }
    }

    /// How much of the `len` bytes at `at` is past the last page sent (its
    /// end's page sent next); `None` if none is.
    fn unsent(&self, at: usize, len: usize) -> Option<usize> {
        use std::sync::atomic::Ordering;
        let skip = if at / PAGE == self.last_page.load(Ordering::Relaxed) {
            (PAGE - at % PAGE).min(len)
        } else {
            0
        };
        let rest = len - skip;
        if rest == 0 {
            return None;
        }
        self.last_page
            .store((at + len - 1) / PAGE, Ordering::Relaxed);
        Some(rest)
    }

    /// `relocations` touched, a page at a time, on the threads (by the
    /// thread of their span, as [`Warm::touch`]'s).
    pub fn touch_relocations(&self, relocations: &'static [turbonop_coff::raw::Relocation]) {
        if let Some(r) = relocations.first()
            && self
                .unsent(
                    std::ptr::from_ref(r) as usize,
                    std::mem::size_of_val(relocations),
                )
                .is_some()
        {
            let at = std::ptr::from_ref(r) as usize;
            let _ =
                self.sends[at / SPAN % self.sends.len()].send(Job::TouchRelocations(relocations));
        }
    }

    /// A precompiled header's `.debug$P` section's records hashed, on the
    /// threads (see [`Warm::headers`]).
    pub fn hash_header(&self, section: &'static [u8]) {
        if !section.is_empty() {
            let k = self
                .next_header
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let _ = self.sends[k % self.sends.len()].send(Job::Header(section));
        }
    }

    /// The precompiled headers' hashes as they're made (those sent so far,
    /// once done).
    pub fn headers(&self) -> HeaderHashes {
        Arc::clone(&self.headers)
    }
}
