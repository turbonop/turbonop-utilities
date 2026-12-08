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
    /// Hash this `.debug$P` section's records.
    Header(&'static [u8]),
}

/// The threads that do what they're sent; stopped when given up (what was
/// sent is done first).
pub struct Warm {
    send: mpsc::Sender<Job>,
    headers: HeaderHashes,
}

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
        let (send, take) = mpsc::channel::<Job>();
        let take = Arc::new(Mutex::new(take));
        let headers: HeaderHashes = Arc::default();
        for _ in 0..threads.max(1) {
            let take = Arc::clone(&take);
            let headers = Arc::clone(&headers);
            let handle = std::thread::spawn(move || {
                loop {
                    let next = match take.lock() {
                        Ok(t) => t.recv(),
                        Err(_) => return,
                    };
                    match next {
                        Ok(Job::Touch(bytes)) => {
                            let mut sum = 0u8;
                            for at in (0..bytes.len()).step_by(PAGE) {
                                sum = sum.wrapping_add(bytes[at]);
                            }
                            std::hint::black_box(sum);
                        }
                        Ok(Job::Header(section)) => {
                            let recs = crate::pdb::type_records(section);
                            let Some(sig) = crate::pdb::header_signature(&recs) else {
                                continue;
                            };
                            if let Ok(h) = turbonop_pdb_write::merge::hash_records(&recs)
                                && let Ok(mut m) = headers.lock()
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
        Warm { send, headers }
    }

    /// `bytes` touched, a page at a time, on the threads.
    pub fn touch(&self, bytes: &'static [u8]) {
        if !bytes.is_empty() {
            let _ = self.send.send(Job::Touch(bytes));
        }
    }

    /// A precompiled header's `.debug$P` section's records hashed, on the
    /// threads (see [`Warm::headers`]).
    pub fn hash_header(&self, section: &'static [u8]) {
        if !section.is_empty() {
            let _ = self.send.send(Job::Header(section));
        }
    }

    /// The precompiled headers' hashes as they're made (those sent so far,
    /// once done).
    pub fn headers(&self) -> HeaderHashes {
        Arc::clone(&self.headers)
    }
}
