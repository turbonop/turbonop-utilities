//! The method tables of a program that .NET compiled ahead of time: each
//! type's virtual methods, those of its base types first. One that nothing
//! can call has no code, and its slot is empty.

use turbonop_debuginfo::native_aot_backend::NativeAotInfo;

use super::{At, Slot, Span, Vtable, section_of};

pub(super) fn tables(
    info: &NativeAotInfo<'_>,
    at: &At<'_>,
    sections: &[(String, Span)],
) -> Vec<Vtable> {
    let program = info.program();
    let width = program.pointer_size();
    let all = program.types().iter();
    let types = all.filter(|t| !t.table.methods.is_empty());
    types
        .map(|t| {
            let class = t.name.as_deref().unwrap_or("of a type not known");
            let slots = t.table.methods.iter().enumerate().map(|(i, method)| {
                let (names, own) =
                    method.map_or_else(|| ([].into(), [].into()), |m| at.names(m, class));
                Slot {
                    offset: t.table.slot(i, width) - t.table.address,
                    target: method.unwrap_or(0),
                    names,
                    own,
                }
            });
            Vtable {
                name: format!("[method table] {class}"),
                aliases: Vec::new(),
                class: class.to_string(),
                for_base: None,
                rva: t.table.address,
                section: section_of(sections, t.table.address)
                    .map_or_else(String::new, |(n, _)| n.clone()),
                sized: true,
                by_rtti: false,
                by_use: false,
                object: None,
                slots: slots.collect(),
            }
        })
        .collect()
}
