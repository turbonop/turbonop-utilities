//! Data parallelism: work over a slice split across every core, in order,
//! on a pool of threads kept for the process (rayon's: a thread made and
//! ended for each piece of work cost a link of chrome.dll 5,300 threads,
//! and seconds of CPU in their starts and exits). Below a size where
//! threads cost more than they save, the work runs on the caller's thread.

#[cfg(test)]
use turbonop_global_alloc as _;

mod aside;
pub use aside::{Aside, aside, aside_in, on_threads};

use std::num::NonZero;
use std::sync::OnceLock;

static THREADS: OnceLock<usize> = OnceLock::new();

std::thread_local! {
    static INHERITED: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// A value each worker thread this crate starts has while it works: the
/// starting thread's. For a caller that needs to know, on a worker, which
/// of its operations the work is for (turbonop-lib's panic guard names the
/// catch a panic belongs to by it). 0 unless [`with_inherited`] set it.
pub fn inherited() -> u64 {
    INHERITED.with(std::cell::Cell::get)
}

/// `f`, with [`inherited`] `value` on this thread (and so on the workers
/// it starts) until `f` returns or unwinds.
pub fn with_inherited<R>(value: u64, f: impl FnOnce() -> R) -> R {
    struct Restore(u64);
    impl Drop for Restore {
        fn drop(&mut self) {
            INHERITED.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(INHERITED.with(|c| c.replace(value)));
    f()
}

/// The pool: [`configured`]'s threads, made the first time work is split
/// (fewer, if the system doesn't give as many).
static POOL: OnceLock<rayon_core::ThreadPool> = OnceLock::new();

fn pool() -> &'static rayon_core::ThreadPool {
    POOL.get_or_init(|| {
        let pool = |threads| {
            rayon_core::ThreadPoolBuilder::new()
                .num_threads(threads)
                .thread_name(|i| format!("turbonop-par {i}"))
                .build()
        };
        std::iter::successors(Some(configured()), |&n| Some(n / 2).filter(|&n| n > 0))
            .find_map(|threads| pool(threads).ok())
            .expect("a thread, at least")
    })
}

/// `f` run once on each of the pool's threads (none if the pool hasn't
/// been made: nothing has run on it), and on the caller's: to give back
/// what a step kept on each thread (a scratch buffer's room) once it ends.
pub fn on_every_thread(f: impl Fn() + Sync) {
    f();
    if let Some(pool) = POOL.get() {
        pool.broadcast(|_| f());
    }
}

/// `f` run on the caller's thread now, and once on each of the pool's threads
/// as each next has nothing else to do: nothing waits for a thread in the
/// middle of other work (another step's, run at once with the caller's).
pub fn on_every_thread_soon(f: fn()) {
    f();
    if let Some(pool) = POOL.get() {
        pool.spawn_broadcast(move |_| f());
    }
}

/// Each of `tasks` run on the pool, each inheriting [`inherited`]; their
/// results in order. A task's panic is passed on once all have ended.
fn run_all<R: Send, F: FnOnce() -> R + Send>(tasks: Vec<F>) -> Vec<R> {
    let value = inherited();
    let mut slots: Vec<Option<R>> = (0..tasks.len()).map(|_| None).collect();
    pool().in_place_scope(|scope| {
        for (task, slot) in tasks.into_iter().zip(slots.iter_mut()) {
            scope.spawn(move |_| *slot = Some(with_inherited(value, task)));
        }
    });
    slots
        .into_iter()
        .map(|r| r.expect("each task ran"))
        .collect()
}

/// Sets how many threads work is split across (a program's `-j`), before
/// anything has asked; 1 runs everything on the caller's thread, with no
/// thread created. Returns whether it was set (false once [`threads`] has
/// been read or this already called).
pub fn set_threads(n: usize) -> bool {
    THREADS.set(n.max(1)).is_ok()
}

/// How many threads work is split across: what [`set_threads`] set, or the
/// machine's parallelism (`TURBONOP_THREADS` overrides it; 1 runs
/// everything on the caller's thread); no more than [`set_limit`]'s.
pub fn threads() -> usize {
    let n = configured();
    match LIMIT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => n,
        limit => n.min(limit),
    }
}

/// The threads [`threads`] gives without a limit.
pub fn configured() -> usize {
    *THREADS.get_or_init(|| {
        let from_env = if IGNORE_ENVIRONMENT.load(std::sync::atomic::Ordering::Relaxed) {
            None
        } else {
            std::env::var("TURBONOP_THREADS").ok()
        };
        from_env
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&n| n > 0)
            .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, NonZero::get))
    })
}

/// Whether `TURBONOP_THREADS` is ignored ([`ignore_environment`]).
static IGNORE_ENVIRONMENT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// From now on `TURBONOP_THREADS` is ignored: for a program that takes no
/// environment variables of its own (a linker, a librarian), whose threads
/// are its options' or the machine's.
pub fn ignore_environment() {
    IGNORE_ENVIRONMENT.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// The most threads, for now (0: no limit): a program sharing the machine
/// with others (see turbonop-lib's slots) changes it as it goes. Work already
/// split keeps its threads.
pub fn set_limit(n: usize) {
    LIMIT.store(n, std::sync::atomic::Ordering::Relaxed);
}

static LIMIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The chunk size that splits `len` items across the threads, each chunk
/// at least `min` items; `None` if one thread should do it all.
fn chunk(len: usize, min: usize) -> Option<usize> {
    let threads = threads();
    if threads < 2 || len < min.max(1).saturating_mul(2) {
        return None;
    }
    Some(len.div_ceil(threads).max(min.max(1)))
}

/// `f` of each item, in order; split across the threads when there are
/// at least twice `min` items.
pub fn map<T: Sync, R: Send>(items: &[T], min: usize, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    use rayon::prelude::*;
    let Some(size) = chunk(items.len(), min) else {
        return items.iter().map(f).collect();
    };
    let value = inherited();
    in_place(items.len(), |out| {
        items
            .par_iter()
            .with_min_len(size)
            .map_init(Inheriting::new(value), |_, x| f(x))
            .collect_into_vec(out);
    })
}

/// A result of `len` items, each written where it goes by the thread that
/// made it (rayon's indexed collect: no part made on each thread and
/// copied after, on one, as each was: on chrome.dll's link, a gigabyte of
/// parts made and given back, scattered among the threads' heaps).
fn in_place<R: Send>(len: usize, fill: impl FnOnce(&mut Vec<R>) + Send) -> Vec<R> {
    let mut out = Vec::with_capacity(len);
    pool().install(|| fill(&mut out));
    out
}

/// [`inherited`]'s value on a worker for one piece of work, restored when
/// it ends (a piece taken while a worker waits runs within another).
struct Inheriting(u64);

impl Inheriting {
    /// What makes one for each piece of work: `value` set.
    fn new(value: u64) -> impl Fn() -> Inheriting + Sync + Send {
        move || Inheriting(INHERITED.with(|c| c.replace(value)))
    }
}

impl Drop for Inheriting {
    fn drop(&mut self) {
        INHERITED.with(|c| c.set(self.0));
    }
}

/// `f` of each item of `items` (taken: for work that consumes them), in
/// order; split across the threads when there are at least twice `min`.
pub fn map_into<T: Send, R: Send>(
    mut items: Vec<T>,
    min: usize,
    f: impl Fn(T) -> R + Sync,
) -> Vec<R> {
    let Some(size) = chunk(items.len(), min) else {
        return items.into_iter().map(f).collect();
    };
    let mut parts: Vec<Vec<T>> = Vec::new();
    while !items.is_empty() {
        let at = items.len().saturating_sub(size);
        parts.push(items.split_off(at));
    }
    parts.reverse();
    let f = &f;
    run_all(
        parts
            .into_iter()
            .map(|part| move || part.into_iter().map(f).collect::<Vec<R>>())
            .collect(),
    )
    .into_iter()
    .flatten()
    .collect()
}

/// `f` of each index of `0..len`, in order; split across the threads when
/// there are at least twice `min` of them.
pub fn map_range<R: Send>(len: usize, min: usize, f: impl Fn(usize) -> R + Sync) -> Vec<R> {
    use rayon::prelude::*;
    let Some(size) = chunk(len, min) else {
        return (0..len).map(f).collect();
    };
    let value = inherited();
    in_place(len, |out| {
        (0..len)
            .into_par_iter()
            .with_min_len(size)
            .map_init(Inheriting::new(value), |_, i| f(i))
            .collect_into_vec(out);
    })
}

/// The items of `items` that `keep` keeps (given each one's place), in
/// order: counted by stretches on every core, then each stretch's written
/// where it goes in the one result (no list made for each stretch and
/// joined after, on one thread). `keep` is asked twice of each.
pub fn kept<T: Copy + Send + Sync>(items: &[T], keep: impl Fn(usize) -> bool + Sync) -> Vec<T> {
    use rayon::prelude::*;
    /// The items of a stretch.
    const STRETCH: usize = 1 << 16;
    let stretch = |number: usize| number * STRETCH..((number + 1) * STRETCH).min(items.len());
    let stretches = items.len().div_ceil(STRETCH);
    let counts: Vec<usize> = map_range(stretches, 1, |number| {
        stretch(number).filter(|&i| keep(i)).count()
    });
    let total: usize = counts.iter().sum();
    let Some(&first) = items.first() else {
        return Vec::new();
    };
    // (Made whole first, on every core: its pages touched there, not on
    // one thread.)
    let mut out = in_place(total, |out| {
        rayon::iter::repeat_n(first, total).collect_into_vec(out);
    });
    let mut parts: Vec<(usize, &mut [T])> = Vec::with_capacity(stretches);
    let mut rest: &mut [T] = &mut out;
    for (number, &count) in counts.iter().enumerate() {
        let (mine, tail) = std::mem::take(&mut rest).split_at_mut(count);
        parts.push((number, mine));
        rest = tail;
    }
    for_each_chunk_mut(&mut parts, 1, |chunk| {
        for (number, destination) in chunk.iter_mut() {
            let mut at = 0;
            for i in stretch(*number) {
                if keep(i) {
                    destination[at] = items[i];
                    at += 1;
                }
            }
        }
    });
    out
}

/// `f` of each chunk of `items` (each chunk's results in order, the
/// chunks' in order): for work that keeps state across a chunk's items
/// (a cache, a reusable buffer).
pub fn map_chunks<T: Sync, R: Send>(
    items: &[T],
    min: usize,
    f: impl Fn(&[T]) -> Vec<R> + Sync,
) -> Vec<R> {
    let Some(size) = chunk(items.len(), min) else {
        return f(items);
    };
    let f = &f;
    let parts = run_all(items.chunks(size).map(|part| move || f(part)).collect());
    let mut out = Vec::with_capacity(items.len());
    for part in parts {
        out.extend(part);
    }
    out
}

/// `f` of each item, in order, for items whose costs differ widely (one
/// may take a thousand times another's): threads take `batch` items at a
/// time as they finish, rather than an equal share each up front.
pub fn map_balanced<T: Sync, R: Send>(
    items: &[T],
    batch: usize,
    f: impl Fn(&T) -> R + Sync,
) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let batch = batch.max(1);
    let batches = items.len().div_ceil(batch);
    let threads = threads().min(batches);
    if threads < 2 {
        return items.iter().map(f).collect();
    }
    let next = AtomicUsize::new(0);
    let (f, next) = (&f, &next);
    let done: Vec<Vec<(usize, Vec<R>)>> = run_all(
        (0..threads)
            .map(|_| {
                move || {
                    let mut mine = Vec::new();
                    loop {
                        let number = next.fetch_add(1, Ordering::Relaxed);
                        let start = number.saturating_mul(batch);
                        let Some(part) = items.get(start..items.len().min(start + batch)) else {
                            break;
                        };
                        if part.is_empty() {
                            break;
                        }
                        mine.push((number, part.iter().map(f).collect()));
                    }
                    mine
                }
            })
            .collect(),
    );
    let mut parts: Vec<Option<Vec<R>>> = (0..batches).map(|_| None).collect();
    for (number, part) in done.into_iter().flatten() {
        parts[number] = Some(part);
    }
    let mut out = Vec::with_capacity(items.len());
    for part in parts.into_iter().flatten() {
        out.extend(part);
    }
    out
}

/// `f` of each index of `0..len`, in order, for work whose cost `cost`
/// estimates: threads take the dearest first, one at a time as they
/// finish (so one large item, met last, doesn't leave the others idle).
/// The results don't depend on the schedule.
pub fn map_costed<R: Send>(
    len: usize,
    cost: impl Fn(usize) -> u64,
    f: impl Fn(usize) -> R + Sync,
) -> Vec<R> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let threads = threads().min(len);
    if threads < 2 {
        return (0..len).map(f).collect();
    }
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(cost(i)));
    let next = AtomicUsize::new(0);
    let (f, next, order) = (&f, &next, &order);
    let done: Vec<Vec<(usize, R)>> = run_all(
        (0..threads)
            .map(|_| {
                move || {
                    let mut mine = Vec::new();
                    while let Some(&i) = order.get(next.fetch_add(1, Ordering::Relaxed)) {
                        mine.push((i, f(i)));
                    }
                    mine
                }
            })
            .collect(),
    );
    let mut slots: Vec<Option<R>> = (0..len).map(|_| None).collect();
    for (i, result) in done.into_iter().flatten() {
        slots[i] = Some(result);
    }
    slots.into_iter().flatten().collect()
}

/// `f` over chunks of `items`, mutably, in parallel.
pub fn for_each_chunk_mut<T: Send>(items: &mut [T], min: usize, f: impl Fn(&mut [T]) + Sync) {
    let Some(size) = chunk(items.len(), min) else {
        f(items);
        return;
    };
    let f = &f;
    run_all(items.chunks_mut(size).map(|part| move || f(part)).collect());
}

/// The fewest items [`sort_by`] sorts on a thread: below twice this, it
/// sorts on the caller's.
const MIN_SORT_RUN: usize = 16 * 1024;

/// Sorts `items` stably by `cmp`, on every core: each chunk sorted on its
/// own thread, then the sorted runs merged, pairs at once (of equal
/// items, the earlier run's first: as `slice::sort_by` orders them).
pub fn sort_by<T: Send>(items: &mut Vec<T>, cmp: impl Fn(&T, &T) -> std::cmp::Ordering + Sync) {
    let Some(size) = chunk(items.len(), MIN_SORT_RUN) else {
        items.sort_by(cmp);
        return;
    };
    let cmp = &cmp;
    let mut runs: Vec<Vec<T>> = Vec::new();
    while !items.is_empty() {
        let at = items.len().saturating_sub(size);
        runs.push(items.split_off(at));
    }
    runs.reverse();
    run_all(
        runs.iter_mut()
            .map(|run| move || run.sort_by(cmp))
            .collect(),
    );
    while runs.len() > 1 {
        let mut pairs = Vec::with_capacity(runs.len().div_ceil(2));
        let mut remaining = runs.into_iter();
        while let Some(first) = remaining.next() {
            pairs.push((first, remaining.next()));
        }
        runs = run_all(
            pairs
                .into_iter()
                .map(|(first, second)| {
                    move || match second {
                        Some(second) => merge(first, second, cmp),
                        None => first,
                    }
                })
                .collect(),
        );
    }
    *items = runs.pop().unwrap_or_default();
}

/// `a` and `b` (each sorted) merged; of equal items, `a`'s first.
fn merge<T>(a: Vec<T>, b: Vec<T>, cmp: &impl Fn(&T, &T) -> std::cmp::Ordering) -> Vec<T> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    let mut a = a.into_iter().peekable();
    let mut b = b.into_iter().peekable();
    loop {
        let take_a = match (a.peek(), b.peek()) {
            (Some(x), Some(y)) => cmp(y, x) != std::cmp::Ordering::Less,
            (Some(_), None) => true,
            (None, Some(_)) => false,
            (None, None) => break,
        };
        out.extend(if take_a { a.next() } else { b.next() });
    }
    out
}

/// Everything reachable from `roots`, each item visited once by whichever
/// thread is free: `visit(item, more, acc)` handles an item, pushing what
/// it leads to onto `more` (claiming them first, so nothing is pushed
/// twice) and its findings into `acc`, one `acc` (from `new_acc`) per
/// thread; the accumulators come back in no particular order.
///
/// Each thread works from a stack of its own, and while no work is queued
/// for the others it hands half of its stack to the queue (and, its stack
/// past 256, all but 128); one that runs out takes half of what's queued
/// (at most 128). There's no step to wait for the slowest thread at: on a
/// machine busy with other programs, which pause some threads, the others
/// take the work. Serial if `parallel` is false or there's one thread.
pub fn traverse<T: Send, A: Send>(
    roots: Vec<T>,
    parallel: bool,
    new_acc: impl Fn() -> A + Sync,
    visit: impl Fn(T, &mut Vec<T>, &mut A) + Sync,
) -> Vec<A> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Condvar, Mutex, PoisonError};
    let threads = threads();
    if threads < 2 || !parallel {
        let mut acc = new_acc();
        let mut stack = roots;
        while let Some(item) = stack.pop() {
            visit(item, &mut stack, &mut acc);
        }
        return vec![acc];
    }
    /// The queue, how many threads have started on it and how many of
    /// those wait on it, and whether all is done. (Started, not all: on a
    /// pool kept busy by other work, some may start only after the rest
    /// are done, and then find nothing.)
    struct Queue<T> {
        items: Vec<T>,
        started: usize,
        waiting: usize,
        done: bool,
    }
    let queue = Mutex::new(Queue {
        items: roots,
        started: 0,
        waiting: 0,
        done: false,
    });
    let wake = Condvar::new();
    // How many items are queued (a hint, read without the lock).
    let queued = AtomicUsize::new(1);
    /// The most of its stack a thread keeps to itself, past twice this.
    const KEEP: usize = 128;
    /// Ends the traversal if its thread panics, so the others don't wait
    /// for it forever (the scope then passes the panic on).
    struct OnPanic<'a, T>(&'a Mutex<Queue<T>>, &'a Condvar);
    impl<T> Drop for OnPanic<'_, T> {
        fn drop(&mut self) {
            if std::thread::panicking() {
                self.0.lock().unwrap_or_else(PoisonError::into_inner).done = true;
                self.1.notify_all();
            }
        }
    }
    let work = || {
        let _guard = OnPanic(&queue, &wake);
        let mut acc = new_acc();
        let mut stack: Vec<T> = Vec::new();
        {
            let mut shared = queue.lock().unwrap_or_else(PoisonError::into_inner);
            if shared.done {
                return acc;
            }
            shared.started += 1;
        }
        loop {
            while let Some(item) = stack.pop() {
                visit(item, &mut stack, &mut acc);
                // Shared: half the stack while nothing is queued, and all
                // but KEEP of a stack past twice that (a thread the machine
                // pauses holds up only what it keeps).
                let hungry = stack.len() >= 2 && queued.load(Ordering::Relaxed) == 0;
                if hungry || stack.len() > 2 * KEEP {
                    let mut shared = queue.lock().unwrap_or_else(PoisonError::into_inner);
                    let give = if hungry {
                        stack.len() / 2
                    } else {
                        stack.len() - KEEP
                    };
                    // The oldest: what leads to the most.
                    shared.items.extend(stack.drain(..give));
                    queued.store(shared.items.len(), Ordering::Relaxed);
                    if shared.waiting > 0 {
                        wake.notify_all();
                    }
                }
            }
            let mut shared = queue.lock().unwrap_or_else(PoisonError::into_inner);
            loop {
                if shared.done {
                    return acc;
                }
                if !shared.items.is_empty() {
                    // At most KEEP: a thread taking more than it may keep
                    // would hand the rest straight back, under the lock,
                    // after its next visit (with a million roots queued,
                    // the threads did little but move them back and forth).
                    let take = shared.items.len().div_ceil(2).min(KEEP);
                    let from = shared.items.len() - take;
                    stack.extend(shared.items.drain(from..));
                    queued.store(shared.items.len(), Ordering::Relaxed);
                    break;
                }
                shared.waiting += 1;
                if shared.waiting == shared.started {
                    shared.done = true;
                    wake.notify_all();
                    return acc;
                }
                shared = wake.wait(shared).unwrap_or_else(PoisonError::into_inner);
                shared.waiting -= 1;
            }
        }
    };
    let work = &work;
    let value = inherited();
    let mut others: Vec<Option<A>> = (1..threads).map(|_| None).collect();
    let mine = pool().in_place_scope(|scope| {
        for slot in &mut others {
            scope.spawn(move |_| *slot = Some(with_inherited(value, work)));
        }
        work()
    });
    let mut all = vec![mine];
    all.extend(others.into_iter().map(|r| r.expect("each worker ran")));
    all
}

/// What `cell` holds, or else what `make` gives, for a `make` that splits
/// its work over the pool. `OnceLock::get_or_init` mustn't have such a one: a
/// pool thread that waits for the parts of its own `make` takes up other
/// work meanwhile, and if that wants the same cell, it waits for a `make`
/// that can't go on before it returns: forever. So no one waits here:
/// threads that want it at once each make it, and the first's is kept. (Where
/// several will, make it before they start.)
pub fn once<T>(cell: &OnceLock<T>, make: impl FnOnce() -> T) -> &T {
    if let Some(made) = cell.get() {
        return made;
    }
    let made = make();
    cell.get_or_init(|| made)
}

/// Whether this is one of the pool's threads: one that must not wait for
/// what work on the pool gives, but by way of this crate (see [`once`]).
pub fn on_pool() -> bool {
    POOL.get()
        .is_some_and(|p| p.current_thread_index().is_some())
}

/// `a` and `b`, run at once.
pub fn join<A: Send, B: Send>(a: impl FnOnce() -> A + Send, b: impl FnOnce() -> B) -> (A, B) {
    if threads() < 2 {
        return (a(), b());
    }
    let value = inherited();
    let mut first = None;
    let slot = &mut first;
    let b = pool().in_place_scope(|scope| {
        scope.spawn(move |_| *slot = Some(with_inherited(value, a)));
        b()
    });
    (first.expect("a ran"), b)
}

/// Work begun on the pool while its caller goes on ([`spawn`]): its result
/// from [`Task::join`]. Dropped, it is called off if no thread has begun
/// it, else waited for (so that nothing it reads is read after).
pub struct Task<R> {
    shared: std::sync::Arc<TaskShared<R>>,
}

struct TaskShared<R> {
    state: std::sync::Mutex<TaskState<R>>,
    done: std::sync::Condvar,
}

/// A task's work, boxed.
type Work<R> = Box<dyn FnOnce() -> R + Send>;

enum TaskState<R> {
    /// Not begun: the work.
    Waiting(Work<R>),
    /// Begun on a pool thread.
    Running,
    /// Ended there: its result, or its panic.
    Done(std::thread::Result<R>),
    /// Joined, or called off.
    Gone,
}

impl<R> TaskShared<R> {
    fn lock(&self) -> std::sync::MutexGuard<'_, TaskState<R>> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The work, if no one has taken it yet (running where it's taken).
    fn take(&self) -> Option<Work<R>> {
        let mut state = self.lock();
        match std::mem::replace(&mut *state, TaskState::Running) {
            TaskState::Waiting(work) => Some(work),
            other => {
                *state = other;
                None
            }
        }
    }

    /// Waits until the work has ended, and takes what it ended with (none
    /// if it never began or was taken already).
    fn wait(&self) -> Option<std::thread::Result<R>> {
        let mut state = self.lock();
        loop {
            match std::mem::replace(&mut *state, TaskState::Gone) {
                TaskState::Running => {
                    *state = TaskState::Running;
                    state = self
                        .done
                        .wait(state)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                TaskState::Done(r) => return Some(r),
                TaskState::Waiting(_) | TaskState::Gone => return None,
            }
        }
    }
}

/// Begins `work` on the pool, inheriting [`inherited`], and returns at once:
/// for work whose result is wanted later (a library's index, when the
/// library is first searched), without a thread made for it. Joining
/// ([`Task::join`]) runs the work on the joining thread if no pool thread
/// has begun it, so a join never waits for a free pool thread (a pool
/// thread may join). With one thread ([`set_threads`]), the work runs only
/// when joined.
pub fn spawn<R: Send + 'static>(work: impl FnOnce() -> R + Send + 'static) -> Task<R> {
    let value = inherited();
    let shared = std::sync::Arc::new(TaskShared {
        state: std::sync::Mutex::new(TaskState::Waiting(Box::new(move || {
            with_inherited(value, work)
        }))),
        done: std::sync::Condvar::new(),
    });
    if threads() >= 2 {
        let theirs = std::sync::Arc::clone(&shared);
        pool().spawn(move || {
            if let Some(work) = theirs.take() {
                let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(work));
                *theirs.lock() = TaskState::Done(r);
                theirs.done.notify_all();
            }
        });
    }
    Task { shared }
}

impl<R> Task<R> {
    /// The work's result: waited for, or the work run here if no thread
    /// has begun it. Its panic is passed on.
    pub fn join(self) -> R {
        if let Some(work) = self.shared.take() {
            *self.shared.lock() = TaskState::Gone;
            return work();
        }
        match self.shared.wait() {
            Some(Ok(r)) => r,
            Some(Err(panic)) => std::panic::resume_unwind(panic),
            None => unreachable!("a task's result is taken once, by its join"),
        }
    }
}

impl<R> Drop for Task<R> {
    fn drop(&mut self) {
        // (Called off if not begun; else, if running, waited for.)
        let mut state = self.shared.lock();
        if matches!(*state, TaskState::Waiting(_)) {
            *state = TaskState::Gone;
            return;
        }
        drop(state);
        let _ = self.shared.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Held by each test that sets the thread limit, or depends on it
    /// staying put (the limit is the process's: tests run at once).
    static LIMIT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn limit_lock() -> std::sync::MutexGuard<'static, ()> {
        LIMIT_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Many threads that want one thing, which takes the pool to make, all
    /// have it: no one waits for a `make` its own thread is in the middle of
    /// (`OnceLock::get_or_init` hangs here).
    #[test]
    fn made_once_on_the_pool() {
        for _ in 0..50 {
            let cell = OnceLock::new();
            let make = || {
                let parts = map_range(64, 1, |i| {
                    std::thread::yield_now();
                    i as u64
                });
                parts.into_iter().sum::<u64>()
            };
            let seen = map_range(256, 1, |_| *once(&cell, make));
            assert!(seen.iter().all(|&s| s == 64 * 63 / 2));
            assert_eq!(cell.get(), Some(&(64 * 63 / 2)));
        }
        assert!(!on_pool());
        assert!(threads() < 2 || join(on_pool, || ()).0);
    }

    /// [`kept`] keeps what a filter would, in order, across stretches and
    /// at none.
    #[test]
    fn kept_keeps_in_order() {
        for len in [0usize, 1, 5, (1 << 16) - 1, 1 << 16, (1 << 16) * 3 + 17] {
            let items: Vec<u64> = (0..len as u64).map(|i| i * 3).collect();
            let keep = |i: usize| i % 7 == 2 || i.is_multiple_of(65536);
            let want: Vec<u64> = items
                .iter()
                .enumerate()
                .filter(|&(i, _)| keep(i))
                .map(|(_, &x)| x)
                .collect();
            assert_eq!(kept(&items, keep), want, "{len}");
            assert!(kept(&items, |_| false).is_empty());
            assert_eq!(kept(&items, |_| true), items);
        }
    }

    /// Every worker has the starting thread's [`inherited`] value, the
    /// caller's is restored after (and after a panic), and nested values
    /// reach nested workers.
    #[test]
    fn workers_inherit_the_value() {
        let items: Vec<u32> = (0..4096).collect();
        assert_eq!(inherited(), 0);
        let seen = with_inherited(7, || map(&items, 1, |_| inherited()));
        assert!(seen.iter().all(|&v| v == 7));
        assert_eq!(inherited(), 0);
        let nested = with_inherited(3, || {
            join(
                || with_inherited(9, || map(&items, 1, |_| inherited())),
                inherited,
            )
        });
        assert!(nested.0.iter().all(|&v| v == 9));
        assert_eq!(nested.1, 3);
        let r = std::panic::catch_unwind(|| with_inherited(5, || panic!("unwound")));
        assert!(r.is_err());
        assert_eq!(inherited(), 0);
    }

    #[test]
    fn traverse_visits_everything_reachable_once() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let _limit = limit_lock();
        // A graph: i leads to 2i+1 and 2i+2 (a binary tree) and to i/3,
        // below 200_000; from roots 0 and 7.
        let n = 200_000usize;
        let seen: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
        let claim = |i: usize| i < n && !seen[i].swap(true, Ordering::Relaxed);
        let mut roots = Vec::new();
        for r in [0usize, 7] {
            if claim(r) {
                roots.push(r);
            }
        }
        for parallel in [false, true] {
            if parallel {
                for b in &seen {
                    b.store(false, Ordering::Relaxed);
                }
                for &r in &roots {
                    seen[r].store(true, Ordering::Relaxed);
                }
            }
            let counts = traverse(
                roots.clone(),
                parallel,
                || 0usize,
                |i, more, count| {
                    *count += 1;
                    for j in [2 * i + 1, 2 * i + 2, i / 3] {
                        if claim(j) {
                            more.push(j);
                        }
                    }
                },
            );
            assert_eq!(counts.iter().sum::<usize>(), n, "parallel {parallel}");
            assert!(seen.iter().all(|b| b.load(Ordering::Relaxed)));
        }
        // Nothing to do: no thread waits forever.
        assert_eq!(
            traverse(Vec::<u32>::new(), true, || 0u32, |_, _, _| {}).len(),
            threads()
        );
    }

    #[test]
    fn in_order() {
        let _limit = limit_lock();
        let items: Vec<u32> = (0..10_000).collect();
        assert_eq!(
            map(&items, 10, |x| x * 2),
            items.iter().map(|x| x * 2).collect::<Vec<_>>()
        );
        let chunked = map_chunks(&items, 10, |p| p.iter().map(|x| x + 1).collect());
        assert_eq!(chunked, items.iter().map(|x| x + 1).collect::<Vec<_>>());
        let mut m = items.clone();
        for_each_chunk_mut(&mut m, 10, |p| p.iter_mut().for_each(|x| *x += 3));
        assert_eq!(m, items.iter().map(|x| x + 3).collect::<Vec<_>>());
        assert!(map(&[] as &[u32], 1, |x| *x).is_empty());
        for batch in [1, 3, 64, 10_000, 20_000] {
            assert_eq!(
                map_balanced(&items, batch, |x| x * 5),
                items.iter().map(|x| x * 5).collect::<Vec<_>>()
            );
        }
        assert!(map_balanced(&[] as &[u32], 4, |x| *x).is_empty());
        for len in [0usize, 1, 19, 10_000] {
            let owned: Vec<String> = (0..len).map(|i| i.to_string()).collect();
            assert_eq!(
                map_into(owned.clone(), 3, |s| s + "!"),
                owned.iter().map(|s| format!("{s}!")).collect::<Vec<_>>()
            );
        }
        for len in [0, 1, 19, 10_000] {
            assert_eq!(
                map_range(len, 3, |i| i * 7),
                (0..len).map(|i| i * 7).collect::<Vec<_>>()
            );
        }
        for len in [0usize, 1, 19, 10_000] {
            assert_eq!(
                map_costed(len, |i| (i as u64 * 7919) % 101, |i| i * 3),
                (0..len).map(|i| i * 3).collect::<Vec<_>>()
            );
        }
        assert_eq!(join(|| 1, || 2), (1, 2));
        // A limit caps the threads, and splitting still gives the same.
        set_limit(1);
        assert_eq!(threads(), 1);
        assert_eq!(
            map(&items, 10, |x| x * 2),
            items.iter().map(|x| x * 2).collect::<Vec<_>>()
        );
        set_limit(0);
        assert_eq!(threads(), configured());
        // A stable sort: of equal keys, the original order.
        let mut pairs: Vec<(u32, u32)> = (0..200_000u32).map(|i| ((i * 7919) % 1000, i)).collect();
        let mut want = pairs.clone();
        want.sort_by_key(|p| p.0);
        sort_by(&mut pairs, |a, b| a.0.cmp(&b.0));
        assert_eq!(pairs, want);
    }

    /// A spawned task's result comes back from its join, whether a pool
    /// thread ran it or the joining thread did; its panic is passed on.
    #[test]
    fn a_task_gives_its_result() {
        let _limit = limit_lock();
        for limit in [0, 1] {
            set_limit(limit);
            let tasks: Vec<Task<u64>> = (0..64u64).map(|i| spawn(move || (0..=i).sum())).collect();
            for (i, t) in (0u64..).zip(tasks) {
                assert_eq!(t.join(), i * (i + 1) / 2);
            }
        }
        set_limit(0);
        let t = spawn(|| -> u32 { panic!("the task's panic") });
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| t.join()))
            .expect_err("the join panics");
        assert_eq!(panic.downcast_ref::<&str>(), Some(&"the task's panic"));
    }

    /// A task dropped before any thread begins it never runs; one dropped
    /// while it runs is waited for.
    #[test]
    fn a_dropped_task_is_called_off_or_waited_for() {
        use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
        let _limit = limit_lock();
        set_limit(1);
        let ran = std::sync::Arc::new(AtomicBool::new(false));
        let r = std::sync::Arc::clone(&ran);
        drop(spawn(move || r.store(true, SeqCst)));
        assert!(!ran.load(SeqCst));
        set_limit(0);
        if threads() < 2 {
            return;
        }
        let (started, has_started) = std::sync::mpsc::channel();
        let finished = std::sync::Arc::new(AtomicBool::new(false));
        let f = std::sync::Arc::clone(&finished);
        let t = spawn(move || {
            let _ = started.send(());
            std::thread::sleep(std::time::Duration::from_millis(50));
            f.store(true, SeqCst);
        });
        has_started.recv().expect("the task began");
        drop(t);
        assert!(finished.load(SeqCst));
    }
}
