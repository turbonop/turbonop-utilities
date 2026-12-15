//! Library members parsed ahead of the search, on other threads.

use super::input::{LoadedKind, load};
use super::library::member_bytes;
use crate::diagnostic::{Code, Diagnostic};
use crate::object::SymbolKind;
use turbonop_archive::Archive;
use turbonop_coff::weak_search;
use turbonop_hash::{Map, Set};

/// Library members parsed ahead of a walk, by helper threads that last the
/// whole search: those the walk will ask for, then what each one's
/// undefined symbols lead to in the library (most of which the walk then
/// loads). A walk never waits for the helpers but for a member one is
/// parsing.
pub(super) struct Prefetch {
    /// What the walk and the helpers share.
    pub state: std::sync::Mutex<PrefetchState>,
    /// Signalled when there's a member to parse, or the search is over.
    pub work: std::sync::Condvar,
    /// Signalled when a member is parsed.
    pub ready: std::sync::Condvar,
}

/// How many library members were parsed (for `/TIME`).
pub(super) static PARSED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// A parsed member (its name for messages, and what it is), or the error.
pub(super) type Parsed = Result<(String, LoadedKind), Diagnostic>;

/// What [`Prefetch`]'s threads share.
#[derive(Default)]
pub(super) struct PrefetchState {
    /// The walk going on, if any.
    session: Option<Session>,
    /// Which walk it is (a member parsed for an earlier one is dropped).
    generation: u64,
    /// Whether the search is over.
    over: bool,
}

/// One walk of a library, as [`Prefetch`] parses its members.
pub(super) struct Session {
    /// The library's index.
    pub index: std::sync::Arc<turbonop_hash::Names<'static, u64>>,
    /// The library.
    pub archive: Archive<'static>,
    /// Its path, as messages name it.
    pub path: std::sync::Arc<str>,
    /// The members to parse, the walk's first.
    pub queue: std::collections::VecDeque<u64>,
    /// Every member queued, parsed or loaded.
    pub requested: Set<u64>,
    /// Every member a thread has started parsing (or that was parsed).
    pub started: Set<u64>,
    /// The members parsed and not yet taken.
    pub done: Map<u64, Parsed>,
}

impl Prefetch {
    fn lock(&self) -> std::sync::MutexGuard<'_, PrefetchState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Starts a walk.
    pub fn begin(&self, session: Session) {
        let mut state = self.lock();
        state.generation += 1;
        state.session = Some(session);
        drop(state);
        self.work.notify_all();
    }

    /// Ends the walk: what was parsed and not taken.
    pub fn end(&self) -> Map<u64, Parsed> {
        self.lock()
            .session
            .take()
            .map(|s| s.done)
            .unwrap_or_default()
    }

    /// Ends the search: the helpers stop.
    pub fn shut_down(&self) {
        self.lock().over = true;
        self.work.notify_all();
    }

    /// Parses the member at `offset` for walk `generation` (its library's
    /// `archive`, `path` and `index`), and queues the members its undefined
    /// symbols lead to.
    fn parse(
        &self,
        offset: u64,
        generation: u64,
        archive: Archive<'static>,
        path: &str,
        index: &turbonop_hash::Names<'static, u64>,
    ) {
        PARSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let parsed = match archive.member_at_offset(offset) {
            None => Err(Diagnostic::error(
                Code::UNKNOWN_FILE_KIND,
                format!("no member at offset {offset:#x}"),
            )
            .about(path)),
            Some(m) => {
                let name = format!("{path}({})", String::from_utf8_lossy(&m.name));
                member_bytes(&archive, path, &m)
                    .and_then(|data| load(data, &name))
                    .map(|k| (name, k))
            }
        };
        let mut next = Vec::new();
        if let Ok((_, LoadedKind::Object(object))) = &parsed {
            let externals = object.symbols.iter().filter(|s| s.is_external());
            for (symbol, &hash) in externals.zip(&object.hashes) {
                // (Not for a weak external that searches no library.)
                if matches!(
                    symbol.kind,
                    SymbolKind::Undefined
                        | SymbolKind::Weak {
                            search: weak_search::LIBRARY | weak_search::ANTI_DEPENDENCY,
                            ..
                        }
                ) && let Some(&m) = index.get_hashed(hash, symbol.name(object))
                {
                    next.push(m);
                }
            }
        }
        let mut state = self.lock();
        if state.generation != generation {
            return;
        }
        let Some(session) = state.session.as_mut() else {
            return;
        };
        let mut queued = false;
        for m in next {
            if session.requested.insert(m) {
                session.queue.push_back(m);
                queued = true;
            }
        }
        session.done.insert(offset, parsed);
        drop(state);
        self.ready.notify_all();
        if queued {
            self.work.notify_all();
        }
    }

    /// A helper thread: parses what's queued until the search is over.
    pub fn work(&self) {
        loop {
            let mut state = self.lock();
            let job = loop {
                if state.over {
                    return;
                }
                let generation = state.generation;
                if let Some(session) = state.session.as_mut() {
                    let mut job = None;
                    while let Some(m) = session.queue.pop_front() {
                        if session.started.insert(m) {
                            job = Some((
                                m,
                                generation,
                                session.archive,
                                session.path.clone(),
                                session.index.clone(),
                            ));
                            break;
                        }
                    }
                    if let Some(job) = job {
                        break job;
                    }
                }
                state = self
                    .work
                    .wait(state)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            };
            drop(state);
            let (offset, generation, archive, path, index) = job;
            self.parse(offset, generation, archive, &path, &index);
        }
    }

    /// The member at `offset`, parsed: taken from what's done, parsed here
    /// if no thread has started it, or waited for.
    pub fn get(&self, offset: u64) -> Parsed {
        let mut state = self.lock();
        loop {
            let generation = state.generation;
            let Some(session) = state.session.as_mut() else {
                return Err(Diagnostic::error(
                    Code::UNKNOWN_FILE_KIND,
                    format!("no walk going on for the member at {offset:#x}"),
                ));
            };
            if let Some(p) = session.done.remove(&offset) {
                return p;
            }
            session.requested.insert(offset);
            if session.started.insert(offset) {
                let (archive, path, index) =
                    (session.archive, session.path.clone(), session.index.clone());
                drop(state);
                self.parse(offset, generation, archive, &path, &index);
                state = self.lock();
                continue;
            }
            state = self
                .ready
                .wait(state)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
        }
    }
}
