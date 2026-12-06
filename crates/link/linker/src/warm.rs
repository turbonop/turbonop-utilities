//! Mapped input bytes touched ahead of their use, on threads of their own:
//! a page's first touch maps it into the process (a page fault, its cost
//! in the kernel); touched while symbol resolution leaves most processors
//! idle, the PDB's type work later finds its objects' types mapped.

use std::sync::{Arc, Mutex, mpsc};

/// The threads that touch what they're sent; stopped when given up (what
/// was sent is touched first).
pub struct Warm {
    send: mpsc::Sender<&'static [u8]>,
}

/// A page's size, as the touches step.
const PAGE: usize = 4096;

impl Warm {
    /// `threads` threads touching what's sent.
    pub fn start(threads: usize) -> Warm {
        let (send, take) = mpsc::channel::<&'static [u8]>();
        let take = Arc::new(Mutex::new(take));
        for _ in 0..threads.max(1) {
            let take = Arc::clone(&take);
            std::thread::spawn(move || {
                loop {
                    let next = match take.lock() {
                        Ok(t) => t.recv(),
                        Err(_) => return,
                    };
                    let Ok(bytes) = next else { return };
                    let mut sum = 0u8;
                    for at in (0..bytes.len()).step_by(PAGE) {
                        sum = sum.wrapping_add(bytes[at]);
                    }
                    std::hint::black_box(sum);
                }
            });
        }
        Warm { send }
    }

    /// `bytes` touched, a page at a time, on the threads.
    pub fn touch(&self, bytes: &'static [u8]) {
        if !bytes.is_empty() {
            let _ = self.send.send(bytes);
        }
    }
}
