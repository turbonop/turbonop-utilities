//! The link as resolved.

use super::file::{FileKind, Files, GlObject};
use super::global::{Globals, definition};
use crate::index::{FileId, GlobalId, List, Place, SectionId, SymbolId};
use std::path::PathBuf;
use turbonop_hash::Map;

/// The link after symbol resolution.
pub struct Resolved {
    /// The loaded files, in order (their place is their index).
    pub files: Files,
    /// The globals.
    pub globals: Globals,
    /// The globals that were commons when first defined, in that order
    /// (some may be defined otherwise since, or be here twice).
    pub commons: Vec<GlobalId>,
    /// Each name's global.
    pub names: crate::global_names::GlobalNames,
    /// The entry point's global, if there is one.
    pub entry: Option<GlobalId>,
    /// The configuration, with what the objects' directives added.
    pub config: crate::config::Settled,
    /// `/VERBOSE`'s lines.
    pub log: Vec<String>,
    /// The `.res` files, in order: their names and contents.
    pub resources: Vec<(String, &'static [u8])>,
    /// Its phases' times.
    pub times: Vec<(&'static str, std::time::Duration)>,
    /// The libraries (their indices, as files name them) in the order they
    /// are searched: the command line's, then the default libraries.
    pub library_order: Vec<u32>,
    /// Where link.exe's line about the import library ("   Creating
    /// library ...") goes among the link's messages: where its exports
    /// pass ended (before the unresolved symbols' lines and the layout's
    /// warnings).
    pub creating_library_at: usize,
    /// Whether the link had `/GL` objects (their code generated).
    pub ltcg: bool,
    /// The `/GL` objects there were, where each was in the link.
    pub ltcg_objects: Vec<GlObject>,
    /// Where the generated object joined the link: the first of `files`
    /// loaded after code generation (the files before it, the generated
    /// object aside, were loaded before).
    pub ltcg_join: u32,
    /// Where link.exe loads the export object: before this one of `files`,
    /// the first loaded after the exports were looked up.
    pub export_object_at: u32,
    /// For each of the generated object's symbol records, the `/GL` object
    /// its definition came from: its place in [`Self::ltcg_objects`].
    pub ltcg_origins: List<SymbolId, Option<u32>>,
    /// The generated object's sections whose address is taken
    /// ([`GeneratedCode::address_taken`](super::code_generation::GeneratedCode::address_taken)).
    pub ltcg_address_taken: List<SectionId, bool>,
    /// Each library's path, by its index (see [`super::file::File::library`]).
    pub library_paths: Vec<PathBuf>,
    /// Each library's names whose lookups loaded its members (their
    /// globals), with the members (their headers' offsets), by its index.
    pub library_found_by: Vec<Vec<(GlobalId, u64)>>,
    /// Precompiled headers' records' hashes, made while symbols were
    /// resolved (see [`crate::warm`]): some, or all, or none.
    pub header_hashes: crate::warm::HeaderHashes,
}

/// One of the link's modules, as link.exe walks them ([`Resolved::walk`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Walked {
    /// A file, the generated object too.
    File(FileId),
    /// A `/GL` object, whose code is the generated object's now.
    Generated,
}

impl Resolved {
    /// The link's modules in the order link.exe walks them (its Rich header
    /// shows it, and `/DEBUGTYPE:FIXUP`'s list): the command line's objects
    /// from the last to the first, then library by library as they are
    /// searched, each one's members from the last in the archive to the first.
    /// (link.exe makes the command line's modules in order, and a library's in
    /// the order of their offsets, each put at the front of its list.)
    pub(crate) fn walk(&self) -> Vec<Walked> {
        let mut walk = Vec::with_capacity(self.files.len() + self.ltcg_objects.len());
        // (Each library's members, gathered once: not every file looked at
        // for each library.)
        let mut members: Map<u32, Vec<(Option<u64>, Walked)>> = Map::default();
        let mut generated_after = vec![0usize; self.files.len() + 1];
        for object in &self.ltcg_objects {
            match object.library {
                Some(library) => {
                    let of_library = members.entry(library).or_default();
                    of_library.push((object.member, Walked::Generated));
                }
                None => generated_after[object.after as usize] += 1,
            }
        }
        let put =
            |walk: &mut Vec<Walked>, n| walk.extend(std::iter::repeat_n(Walked::Generated, n));
        put(&mut walk, generated_after[self.files.len()]);
        for (i, file) in self.files.enumerate().rev() {
            put(&mut walk, generated_after[i.index()]);
            let walked = Walked::File(i);
            match file.library {
                Some(library) => members
                    .entry(library)
                    .or_default()
                    .push((file.member, walked)),
                None => walk.push(walked),
            }
        }
        let mut of_library = |library: u32| {
            let mut mine = members.remove(&library).unwrap_or_default();
            mine.sort_by_key(|&(member, _)| std::cmp::Reverse(member));
            walk.extend(mine.into_iter().map(|(_, walked)| walked));
        };
        for &library in &self.library_order {
            of_library(library);
        }
        // (Any library not searched in order: after the rest.)
        for library in 0..crate::n32(self.library_paths.len()) {
            of_library(library);
        }
        walk
    }

    /// The global that defines `g`, its aliases followed.
    pub fn definition(&self, g: GlobalId) -> GlobalId {
        definition(&self.globals, g)
    }

    /// Whether any import was loaded from a library, in the image or not:
    /// any that's delay-loaded, or any that isn't.
    pub fn loads_imports(&self, delayed: bool) -> bool {
        (self.files.iter())
            .any(|f| matches!(f.kind, FileKind::Import { delay, .. } if delay == delayed))
    }

    /// The `/GL` object that defines the generated object's symbol record
    /// `k`, if one does.
    pub fn gl_object(&self, k: SymbolId) -> Option<&GlObject> {
        let object = (*self.ltcg_origins.get(k)?)?;
        self.ltcg_objects.get(object as usize)
    }

    /// Whether section `section` of file `file` is kept: not a COMDAT
    /// another copy of which is, nor one associated with such.
    pub fn keeps(&self, file: FileId, section: SectionId) -> bool {
        match self.files.get(file).map(|f| &f.kind) {
            Some(FileKind::Object { kept, .. }) => kept.get(section).copied().unwrap_or(true),
            _ => true,
        }
    }
}
