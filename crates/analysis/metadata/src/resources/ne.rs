//! A 16-bit (NE) image's resources.

use super::pe::type_name;
use super::*;

pub(super) fn ne_items<'d>(ne: &turbonop_ne::NeFile<'d>, size: usize) -> Resources<'d> {
    let id = |i: &turbonop_ne::Id| match i {
        turbonop_ne::Id::Int(n) => (format!("#{n}"), Some(*n)),
        turbonop_ne::Id::Name(s) => (s.clone(), None),
    };
    let all = ne.resources();
    let mut left = most_bytes(size);
    let items: Vec<Item<'d>> = all
        .iter()
        .take(MAX_ITEMS)
        .take_while(|r| {
            let rest = left.checked_sub(ne.resource_data(r).len());
            left = rest.unwrap_or(0);
            rest.is_some()
        })
        .map(|r| {
            let (t, type_id) = id(&r.kind);
            let group = type_id.and_then(type_name).map_or(t, str::to_string);
            let (name, name_id) = id(&r.id);
            let data = ne.resource_data(r);
            let view = match type_id {
                Some(6) => View::Strings,
                _ if looks_like_text(data) => View::Text,
                _ => View::Hex,
            };
            let mut item = Item::new(format!("{group}/{name}"), &group, &name, data, view);
            item.type_id = type_id;
            item.name_id = name_id;
            item
        })
        .collect();
    let cut = items.len() < all.len();
    Resources {
        cut,
        ..items.into()
    }
}
