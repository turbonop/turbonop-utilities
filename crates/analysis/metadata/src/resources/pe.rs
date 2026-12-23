//! A PE image's resources.

use turbonop_pe_image::resources::{ResourceName, ResourceTarget};

use super::*;

/// A predefined resource type's name.
pub(super) fn type_name(id: u16) -> Option<&'static str> {
    Some(match id {
        1 => "CURSOR",
        2 => "BITMAP",
        3 => "ICON",
        4 => "MENU",
        5 => "DIALOG",
        6 => "STRING",
        7 => "FONTDIR",
        8 => "FONT",
        9 => "ACCELERATOR",
        10 => "RCDATA",
        11 => "MESSAGETABLE",
        12 => "GROUP_CURSOR",
        14 => "GROUP_ICON",
        16 => "VERSION",
        17 => "DLGINCLUDE",
        19 => "PLUGPLAY",
        20 => "VXD",
        21 => "ANICURSOR",
        22 => "ANIICON",
        23 => "HTML",
        24 => "MANIFEST",
        240 => "DLGINIT",
        241 => "TOOLBAR",
        _ => return None,
    })
}

fn name_text(n: Option<ResourceName<'_>>) -> (String, Option<u16>) {
    match n {
        Some(ResourceName::Id(id)) => (format!("#{id}"), Some(id)),
        Some(other) => (other.text(), None),
        None => ("?".into(), None),
    }
}

/// The resources of `pe`, a file of `size` bytes.
pub(super) fn pe_items<'d>(pe: &turbonop_pe_image::ImageFile<'d>, size: usize) -> Resources<'d> {
    let mut out = Vec::new();
    let mut left = most_bytes(size);
    let Some(root) = pe.resource_root() else {
        return out.into();
    };
    for t in root.iter() {
        let ResourceTarget::Directory(names) = t.target else {
            continue;
        };
        let (tname, type_id) = name_text(t.name);
        let group = type_id
            .and_then(type_name)
            .map_or(tname.clone(), str::to_string);
        let Some(names) = pe.resource_directory(root.base(), names) else {
            continue;
        };
        for n in names.iter() {
            let ResourceTarget::Directory(langs) = n.target else {
                continue;
            };
            let (name, name_id) = name_text(n.name);
            let Some(langs) = pe.resource_directory(root.base(), langs) else {
                continue;
            };
            for l in langs.iter() {
                let ResourceTarget::Data(entry) = l.target else {
                    continue;
                };
                let lang = match l.name {
                    Some(ResourceName::Id(id)) => id,
                    _ => 0,
                };
                let data = pe
                    .resource_data_entry(entry)
                    .and_then(|e| {
                        pe.bytes_at_rva(turbonop_core::Rva(e.data.get()), e.size.get())
                            .ok()
                    })
                    .unwrap_or_default();
                let id = format!("{group}/{name}/{lang}");
                // (With its names: many entries can share a long one.)
                let bytes = data.len() + id.len() + group.len() + name.len();
                left = match left.checked_sub(bytes) {
                    Some(left) if out.len() < MAX_ITEMS => left,
                    _ => {
                        return Resources {
                            items: out,
                            cut: true,
                        };
                    }
                };
                let view = match type_id {
                    Some(1) => View::Image { cursor: true },
                    Some(2) => View::Bitmap,
                    Some(3) => View::Image { cursor: false },
                    Some(4) => View::Menu,
                    Some(5) => View::Dialog,
                    Some(6) => View::Strings,
                    Some(9) => View::Accelerators,
                    Some(11) => View::Messages,
                    Some(12 | 14) => View::Group,
                    Some(16) => View::Version,
                    Some(17 | 23 | 24) => View::Text,
                    _ if looks_like_text(data) => View::Text,
                    _ => View::Hex,
                };
                out.push(Item {
                    id,
                    group: group.clone(),
                    name: name.clone(),
                    language: Some(lang),
                    data,
                    view,
                    type_id,
                    name_id,
                    pairs: Vec::new(),
                });
            }
        }
    }
    out.into()
}
