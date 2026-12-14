//! The debug directory: its entries, and each one's data.

use super::chunk::ChunkKind;
use crate::config::Config;
use turbonop_pe_image::debug_type;

/// The debug directory's entries, each its type, in link.exe's order, which
/// is their data's too: the CodeView and VC feature entries with `/DEBUG`,
/// the POGO entry (the COFF groups), `/Brepro`'s, and the extended DLL
/// characteristics. Options leave some out; with none, there is no debug
/// directory.
pub fn debug_entries(c: &Config) -> Vec<u32> {
    let mut v = Vec::new();
    if c.debug != crate::config::Debug::None {
        v.push(debug_type::CODEVIEW);
        if c.vc_feature && !c.profile {
            v.push(debug_type::VC_FEATURE);
        }
    }
    if c.coff_group_info {
        v.push(debug_type::POGO);
    }
    if c.repro {
        v.push(debug_type::REPRO);
    }
    if c.ex_dll_characteristics() != 0 {
        v.push(debug_type::EX_DLLCHARACTERISTICS);
    }
    v
}

/// The data of a debug directory entry ([`debug_entries`]) of the type `ty`.
pub fn debug_data(ty: u32) -> ChunkKind {
    match ty {
        debug_type::CODEVIEW => ChunkKind::CodeView,
        debug_type::VC_FEATURE => ChunkKind::VcFeature,
        debug_type::POGO => ChunkKind::CoffGroups,
        debug_type::EX_DLLCHARACTERISTICS => ChunkKind::ExDllCharacteristics,
        _ => ChunkKind::Repro,
    }
}
