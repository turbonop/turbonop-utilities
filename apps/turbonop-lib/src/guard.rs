//! Running folding so that nothing it does can break a build: a panic, on
//! any thread, becomes an error naming where it happened, printed by the
//! caller as one line (the panic's own message isn't printed), and the
//! library is then written without folding.
//!
//! Each [`catch`] has an id, which the threads working for it carry
//! (`turbonop_par::inherited`: its workers inherit it from the thread that
//! starts them), so the panic hook records a panic's message and place for
//! the catch it belongs to; two catches running at once (tests) each get
//! their own panic's.

use std::collections::HashMap;
use std::panic::{self, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, Once};

/// How many [`catch`]es are running: while any is, panics are recorded,
/// not printed.
static CATCHING: AtomicUsize = AtomicUsize::new(0);

/// The next catch's id (0 is no catch's).
static NEXT: AtomicU64 = AtomicU64::new(1);

/// Each running catch's first panic, by its id.
static FIRST: Mutex<Option<HashMap<u64, String>>> = Mutex::new(None);

static HOOK: Once = Once::new();

fn install_hook() {
    HOOK.call_once(|| {
        let default = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            let id = turbonop_par::inherited();
            // (A test binary runs other tests while one catches: their
            // panics are printed too.)
            if id == 0 || CATCHING.load(Ordering::SeqCst) == 0 || cfg!(test) {
                default(info);
                if id == 0 || CATCHING.load(Ordering::SeqCst) == 0 {
                    return;
                }
            }
            let at = info
                .location()
                .map(|l| format!(" at {}:{}", l.file(), l.line()))
                .unwrap_or_default();
            let text = format!("{}{at}", one_line(&message(info.payload())));
            FIRST
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .get_or_insert_with(HashMap::new)
                .entry(id)
                .or_insert(text);
        }));
    });
}

/// A panic's message.
fn message(payload: &(dyn std::any::Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|s| (*s).to_string())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "(no message)".to_string())
}

/// `text` on one line.
fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// `f`'s result, or, if it panicked (on this thread or a worker
/// `turbonop_par` started for it), "panic: <message> at <file>:<line>".
/// (A panic on a thread started otherwise and resumed here is named by
/// its message alone.)
pub fn catch<R>(f: impl FnOnce() -> R) -> Result<R, String> {
    install_hook();
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    CATCHING.fetch_add(1, Ordering::SeqCst);
    let result = panic::catch_unwind(AssertUnwindSafe(|| turbonop_par::with_inherited(id, f)));
    CATCHING.fetch_sub(1, Ordering::SeqCst);
    let first = FIRST
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .as_mut()
        .and_then(|m| m.remove(&id));
    result.map_err(|payload| {
        format!(
            "panic: {}",
            first.unwrap_or_else(|| one_line(&message(&*payload)))
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_on_a_worker_thread_is_caught_and_named() {
        let r = catch(|| {
            let items = [0u8; 64];
            turbonop_par::map(&items, 1, |_| -> u32 { panic!("bad\nmember {}", 7) })
        });
        let e = r.unwrap_err();
        assert!(e.starts_with("panic: bad member 7 at "), "{e}");
        assert!(e.contains("guard.rs"), "{e}");
        assert_eq!(catch(|| 5).unwrap(), 5);
    }

    /// Catches running at once, each with its own panics on its workers:
    /// each names its own (CI once saw one take another's).
    #[test]
    fn catches_at_once_name_their_own_panics() {
        let results: Vec<String> = std::thread::scope(|s| {
            let hs: Vec<_> = (0..8)
                .map(|k| {
                    s.spawn(move || {
                        catch(|| {
                            let items = [0u8; 64];
                            turbonop_par::map(&items, 1, |_| -> u32 { panic!("catch {k}") })
                        })
                        .unwrap_err()
                    })
                })
                .collect();
            hs.into_iter().map(|h| h.join().unwrap()).collect()
        });
        for (k, e) in results.iter().enumerate() {
            assert!(e.starts_with(&format!("panic: catch {k} at ")), "{e}");
        }
    }

    /// A panic on a thread `turbonop_par` didn't start, resumed in the
    /// catch: named by its message, without a place.
    #[test]
    fn a_panic_on_another_thread_is_named_by_its_message() {
        let r = catch(|| {
            std::thread::scope(|s| {
                let h = s.spawn(|| -> u32 { panic!("elsewhere") });
                h.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
            })
        });
        assert_eq!(r.unwrap_err(), "panic: elsewhere");
    }
}
