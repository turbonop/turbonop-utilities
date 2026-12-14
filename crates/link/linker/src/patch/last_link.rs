//! What the last link left, and how this one's command line differs from it.

use super::Declined;
use super::objects::key_of;
use crate::config::Config;
use crate::identity::{ContentHash, ObjectKey};
use crate::ilk::{Ilk, kind};
use crate::incremental::{Offsets, References, State, SymbolTable, stamp_of};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;
use turbonop_hash::Set;

/// The last link, as its files and state have it, and the link that would
/// patch it.
pub(super) struct LastLink<'a> {
    pub config: &'a Config,
    pub image: &'a Path,
    /// When this link began: a file written since then has no stamp to be
    /// trusted.
    pub started: SystemTime,
    pub ilk: Arc<Ilk>,
    pub state: State,
    /// Where the state's records are in its file.
    pub offsets: Offsets,
    pub symbols: SymbolTable,
    /// How the command line's inputs changed.
    pub inputs: InputsNow,
}

/// The command line's inputs beside the last link's.
pub(super) enum InputsNow {
    Same,
    /// This object more, after the last link's objects.
    Added(String),
    /// This object fewer.
    Removed(String),
}

impl<'a> LastLink<'a> {
    /// Reads it; why it can't be patched whatever has changed, if it can't.
    pub fn read(
        config: &'a Config,
        image: &'a Path,
        pdb: &'a Path,
        started: SystemTime,
        ilk: Arc<Ilk>,
    ) -> Result<LastLink<'a>, Declined> {
        let (state, offsets) =
            crate::incremental::load_for_patch(&ilk.side(kind::STATE)).ok_or("no state")?;
        if state.command != config.command {
            return Err("the command line's options changed".into());
        }
        let inputs = InputsNow::of(&state, &config.inputs)?;
        if config.repro {
            return Err("/Brepro, whose time stamp is the whole image's hash".into());
        }
        if state.image.is_none() || stamp_of(image) != state.image {
            return Err("the image isn't the last link's".into());
        }
        if !pdb.is_file() {
            return Err("no PDB".into());
        }
        if config.def.is_some() {
            return Err("a .def file".into());
        }
        // (Every input one the state has: an object on the command line, or
        // a library, whose stamps it keeps. A `.res` file isn't.)
        let known: Set<&str> = (state.inputs.iter().map(|x| &x.0[..]))
            .chain(state.libraries.iter().map(|x| &x.0[..]))
            .collect();
        for input in &config.inputs {
            let library = Path::new(input)
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("lib"));
            if !library && inputs.added() != Some(input) && !known.contains(&input[..]) {
                return Err(format!("{input}: an input the state doesn't have").into());
            }
        }
        let symbols = SymbolTable::open(&ilk.side(kind::SYMBOLS), state.link)
            .ok_or("no symbol table of the last link")?;
        Ok(LastLink {
            config,
            image,
            started,
            ilk,
            state,
            offsets,
            symbols,
            inputs,
        })
    }

    /// Which of the sections of the object `key` the link kept.
    pub fn kept(&self, key: ObjectKey) -> Option<&[u8]> {
        let kept = &self.state.kept;
        let i = kept.binary_search_by_key(&key, |k| k.0).ok()?;
        Some(&kept[i].1)
    }

    /// The object `key`'s contents' hash.
    pub fn contents(&self, key: ObjectKey) -> Option<ContentHash> {
        let objects = &self.state.objects;
        let i = objects.binary_search_by_key(&key, |o| o.0).ok()?;
        Some(objects[i].1)
    }

    /// The object `key`'s shape (see [`crate::incremental::shape`]).
    pub fn shape(&self, key: ObjectKey) -> Option<ContentHash> {
        let shapes = &self.state.shapes;
        let i = shapes.binary_search_by_key(&key, |s| s.0).ok()?;
        Some(shapes[i].1)
    }

    /// The path of the command line's object `key`, if it's one of the last
    /// link's.
    pub fn path_of(&self, key: ObjectKey) -> Option<&str> {
        let mut paths = self.state.inputs.iter().map(|x| &x.0[..]);
        paths.find(|path| key_of(path) == key)
    }
}

/// The last link's references (each object's names, and what it defines):
/// large, and read only if something needs them.
#[derive(Default)]
pub(super) struct LastReferences {
    /// Once read: none, if there are none of the last link.
    read: Option<Option<References>>,
    changed: bool,
}

impl LastReferences {
    /// Them, to be read.
    pub fn get(&mut self, last: &LastLink<'_>) -> Option<&References> {
        self.load(last).as_ref()
    }

    /// Them, to be changed as the patch changes the link.
    pub fn change(&mut self, last: &LastLink<'_>) -> Option<&mut References> {
        self.changed = true;
        self.load(last).as_mut()
    }

    fn load(&mut self, last: &LastLink<'_>) -> &mut Option<References> {
        self.read.get_or_insert_with(|| {
            crate::incremental::load_references(&last.ilk.side(kind::REFERENCES), last.state.link)
        })
    }

    /// Them, if they were read to be changed.
    pub fn changed(&mut self) -> Option<&mut References> {
        self.read.as_mut()?.as_mut().filter(|_| self.changed)
    }
}

impl InputsNow {
    /// `now`, the command line's inputs, beside `last`'s; how they differ, if
    /// that's by more than one object.
    fn of(last: &State, now: &[String]) -> Result<InputsNow, Declined> {
        if last.command_inputs == now {
            return Ok(InputsNow::Same);
        }
        let added = object_added(last, now).map(InputsNow::Added);
        added
            .or_else(|| object_removed(last, now).map(InputsNow::Removed))
            .ok_or_else(|| inputs_changed(last, now).into())
    }

    pub fn added(&self) -> Option<&String> {
        match self {
            InputsNow::Added(path) => Some(path),
            _ => None,
        }
    }

    pub fn removed(&self) -> Option<&String> {
        match self {
            InputsNow::Removed(path) => Some(path),
            _ => None,
        }
    }
}

/// The object `now` leaves out of the last link's command line, if that's
/// all that changed: one input fewer, one of the last link's objects, the
/// others in their order.
fn object_removed(last: &State, now: &[String]) -> Option<String> {
    let was = &last.command_inputs;
    if was.len() != now.len() + 1 {
        return None;
    }
    let at = (0..was.len()).find(|&k| was.get(k) != now.get(k))?;
    if was[..at] != now[..at] || was[at + 1..] != now[at..] {
        return None;
    }
    let gone = &was[at];
    last.inputs
        .iter()
        .any(|x| &x.0 == gone)
        .then(|| gone.clone())
}

/// The object `now` adds to the last link's command line, if that's all
/// that changed: one input more, after every object the last link had, the
/// others in their order; and an object (a COFF object's machine, not an
/// archive's signature).
fn object_added(last: &State, now: &[String]) -> Option<String> {
    let was = &last.command_inputs;
    if now.len() != was.len() + 1 {
        return None;
    }
    let at = (0..now.len()).find(|&k| was.get(k) != now.get(k))?;
    if now[..at] != was[..at] || now[at + 1..] != was[at..] {
        return None;
    }
    let added = &now[at];
    // (After the objects: none of the last link's objects after it.)
    let after: Set<&String> = now[at + 1..].iter().collect();
    if last.inputs.iter().any(|x| after.contains(&x.0)) {
        return None;
    }
    let mut head = [0u8; 8];
    let mut f = std::fs::File::open(added).ok()?;
    std::io::Read::read_exact(&mut f, &mut head).ok()?;
    let machine = u16::from_le_bytes([head[0], head[1]]);
    // (x64's, or a big object's header: 0, 0xFFFF.)
    let object = machine == 0x8664 || (machine == 0 && head[2..4] == [0xFF, 0xFF]);
    (object
        && &head
            != b"!<arch>
")
    .then(|| added.clone())
}

/// How the command line's inputs changed from the last link's (`now`), as
/// a patch's fallback says: an object added or removed (each one alone, the
/// others in their order), a library's or another input's change, or their
/// order.
fn inputs_changed(last: &State, now: &[String]) -> String {
    let was = &last.command_inputs;
    let (in_was, in_now): (Set<&String>, Set<&String>) =
        (was.iter().collect(), now.iter().collect());
    let (kept_was, removed): (Vec<&String>, Vec<&String>) =
        was.iter().partition(|i| in_now.contains(i));
    let (kept_now, added): (Vec<&String>, Vec<&String>) =
        now.iter().partition(|i| in_was.contains(i));
    if kept_was != kept_now {
        return "the command line's inputs in another order".to_owned();
    }
    // (An object of the last link's: one of its inputs on the command line,
    // not a library or a resource file.)
    let object = |i: &String| last.inputs.iter().any(|x| &x.0 == i);
    match (removed.as_slice(), added.as_slice()) {
        ([], [_]) => "the command line changed: an input added".to_owned(),
        ([r], []) if object(r) => "the command line changed: an object removed".to_owned(),
        _ => "the command line changed: its inputs".to_owned(),
    }
}
