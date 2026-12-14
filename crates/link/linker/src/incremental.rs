//! The incremental layout's state (`<output>.ilk`, turbonop-link's own
//! format): where the last link placed each contribution, and its room;
//! the stubs' numbers; and the sections. And what a relink pinned to it
//! would do (docs/turbonop-link-incremental.md, "Two relinks").
//!
//! A contribution is known across links by its identity: its file's name,
//! its section's name and COMDAT symbol (a function's, for code compiled
//! `/Gy`), and its ordinal among the file's sections alike in both; a
//! chunk the linker makes, by its group and ordinal there. Not by file or
//! section index, which an edit renumbers.
//!
//! Each module but the pinned relink's has one subject, and the regions of the
//! `.ilk` (see [`crate::ilk`]) that keep it.

mod globals;
mod gsi;
mod known_types;
mod libraries;
mod objects;
mod pinned;
mod places;
mod references;
mod region;
mod stamps;
mod state;
mod symbols;
mod this_link;
mod type_sources;

pub use globals::{
    KeptGlobals, ModuleGlobals, globals_append_fits, globals_are, load_globals, save_globals,
};
pub use gsi::{
    GsiState, ModuleGsi, SharedRecord, load_gsi, load_gsi_beside, public_id, publics_hash,
    save_gsi, save_gsi_changes,
};
pub use known_types::{KnownTable, save_hashes};
pub use libraries::{LibraryLayout, first_names, library_layout, library_layouts, member_identity};
pub use objects::{
    definitions, is_initializer_piece, is_plain, key_of, may_drop, object_key, pch_signature,
    references, section_forms, section_identities, section_layouts, sections_hash, shape,
    stable_id_parallel, types_hash, weak_names,
};
pub use pinned::prepare;
pub use places::Place;
pub use references::{ObjectReferences, References, intersect, load_references, save_references};
pub use region::PdbKey;
pub use stamps::{Stamp, library_stamp, stamp, stamp_of};
pub use state::{
    ChangedRecords, Contents, Offsets, PchObject, SectionState, State, encode, encode_overlay,
    load_for_patch, read_stubs, set_image_stamp, update_records,
};
pub use symbols::{
    SymbolPlace, SymbolTable, add_aliases, add_syms, aliases_of, save_syms, write_gone, write_moved,
};
pub use this_link::state;
pub use type_sources::{
    SERVER_CHUNK, ServerHashes, TypeServers, load_pch_hashes, load_pch_indices, load_server_hashes,
    save_pch_hashes, save_pch_indices, save_server_hashes,
};

#[cfg(test)]
mod tests {
    /// An empty directory for a test's files.
    pub(super) fn side_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("turbonop-{name}-{}", std::process::id()));
        // (Empty: an earlier run of the same process id leaves its files,
        // an overlay a state written whole here doesn't take away.)
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }
}
