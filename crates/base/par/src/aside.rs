//! Threads beside the pool's: for work that waits (on a file, on a
//! channel), or that goes on while the caller has all of the pool.
//!
//! The system may refuse a thread (`std::thread::spawn` then panics): the
//! work is then done on the caller's.

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{Builder, JoinHandle, Scope, ScopedJoinHandle};

/// Work on a thread of its own, or done already ([`aside`]): what it ended
/// with from [`Aside::join`]. Dropped, it goes on by itself (but not past
/// the end of its scope, if it has one).
pub enum Aside<'scope, R> {
    /// On a thread of its own ([`aside`]).
    Thread(JoinHandle<R>),
    /// On a thread of a scope's ([`aside_in`]).
    Scoped(ScopedJoinHandle<'scope, R>),
    /// Done on the caller's thread: the system gave none. (Locked only so
    /// that threads can share it: a panic's payload can't be.)
    Done(Mutex<std::thread::Result<R>>),
}

impl<R> Aside<'_, R> {
    /// The work's result, waited for, or its panic.
    pub fn join(self) -> std::thread::Result<R> {
        match self {
            Aside::Thread(thread) => thread.join(),
            Aside::Scoped(thread) => thread.join(),
            Aside::Done(result) => result.into_inner().unwrap_or_else(PoisonError::into_inner),
        }
    }
}

/// Begins `work` on a thread of its own, inheriting
/// [`inherited`](crate::inherited); done here, before this returns, if the
/// system gives no thread. So `work` mustn't wait for what its caller does
/// after.
pub fn aside<R: Send + 'static>(work: impl FnOnce() -> R + Send + 'static) -> Aside<'static, R> {
    aside_of(Builder::new(), work)
}

/// [`aside`], the thread made by `builder`.
fn aside_of<R: Send + 'static>(
    builder: Builder,
    work: impl FnOnce() -> R + Send + 'static,
) -> Aside<'static, R> {
    let (theirs, ours) = either(work);
    match builder.spawn(theirs) {
        Ok(thread) => Aside::Thread(thread),
        Err(_) => Aside::Done(Mutex::new(catch_unwind(AssertUnwindSafe(ours)))),
    }
}

/// [`aside`], the thread one of `scope`'s.
pub fn aside_in<'scope, R: Send + 'scope>(
    scope: &'scope Scope<'scope, '_>,
    work: impl FnOnce() -> R + Send + 'scope,
) -> Aside<'scope, R> {
    let (theirs, ours) = either(work);
    match Builder::new().spawn_scoped(scope, theirs) {
        Ok(thread) => Aside::Scoped(thread),
        Err(_) => Aside::Done(Mutex::new(catch_unwind(AssertUnwindSafe(ours)))),
    }
}

/// `work`, to be run by one of the two (a thread that isn't made drops what
/// it was given).
fn either<R, F: FnOnce() -> R>(work: F) -> (impl FnOnce() -> R, impl FnOnce() -> R) {
    let work = Arc::new(Mutex::new(Some(work)));
    let run = |work: &Mutex<Option<F>>| {
        let value = crate::inherited();
        let work = work.lock().unwrap_or_else(PoisonError::into_inner).take();
        crate::with_inherited(value, work.expect("one of the two runs"))
    };
    let theirs = Arc::clone(&work);
    (move || run(&theirs), move || run(&work))
}

/// `work` run on `threads` threads at once, none of them the pool's, all
/// ended when this returns: for parts that each take the next from, each
/// mostly waiting (on a drive). On as many threads as the system gives, if
/// it gives fewer; on the caller's, if none.
pub fn on_threads(threads: usize, work: &(impl Fn() + Sync)) {
    on_threads_of(&Builder::new, threads, work);
}

/// [`on_threads`], the threads made by `builder`'s.
fn on_threads_of(builder: &dyn Fn() -> Builder, threads: usize, work: &(impl Fn() + Sync)) {
    std::thread::scope(|scope| {
        for i in 0..threads {
            if builder().spawn_scoped(scope, work).is_err() {
                if i == 0 {
                    work();
                }
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// One whose stack no system has room for.
    fn refused() -> Builder {
        Builder::new().stack_size(1 << 60)
    }

    #[test]
    fn work_aside_is_done_with_a_thread_or_without() {
        for builder in [Builder::new(), refused()] {
            let here = std::thread::current().id();
            let aside = aside_of(builder, move || std::thread::current().id() == here);
            let done_here = matches!(aside, Aside::Done(_));
            assert_eq!(aside.join().unwrap(), done_here);
        }
        assert!(matches!(aside_of(refused(), || ()), Aside::Done(_)));
        assert!(aside_of(refused(), || panic!("passed on")).join().is_err());
        let words = [1, 2, 3];
        let sum = std::thread::scope(|s| aside_in(s, || words.iter().sum::<i32>()).join());
        assert_eq!(sum.unwrap(), 6);
    }

    #[test]
    fn work_on_threads_is_done_with_them_or_without() {
        for builder in [&Builder::new as &dyn Fn() -> Builder, &refused] {
            let (next, sum) = (AtomicUsize::new(0), AtomicUsize::new(0));
            on_threads_of(builder, 4, &|| {
                while let i @ 0..100 = next.fetch_add(1, Ordering::Relaxed) {
                    sum.fetch_add(i, Ordering::Relaxed);
                }
            });
            assert_eq!(sum.into_inner(), 4950);
        }
    }
}
