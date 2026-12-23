//! `hexcavator types --templates`, as text: what function templates'
//! instances take, and what folding the identical ones would save.

use std::fmt::Write as _;

use turbonop_explore::types::{Template, Templates};

/// The templates; if `each`, the instances of each, too.
pub(super) fn text(found: &Templates, each: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} function templates with several instances: {} bytes of code. Folding the identical \
         ones (the same code, that refers to the same things) would save {} bytes.",
        found.templates, found.size, found.saving
    );
    if found.list.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "{:>8} {:>10} {:>9} {:>8} {:>8} {:>6}  Template",
        "Saving", "Size", "Instances", "Copies", "Distinct", "Alike"
    );
    for t in &found.list {
        let _ = writeln!(
            out,
            "{:>8} {:>10} {:>9} {:>8} {:>8} {:>6}  {}",
            t.saving,
            t.size,
            t.instances,
            t.copies,
            t.distinct,
            t.similarity
                .map_or_else(|| "-".into(), |s| format!("{}%", s / 10)),
            t.name
        );
        if each {
            instances(&mut out, t);
        }
    }
    super::more(&mut out, found.list.len(), found.templates);
    let _ = writeln!(
        out,
        "(Instances: by name; a name's overloads are one template's. Copies: those with code of \
         their own, however many of a name. Distinct: how many copies would be left with the \
         identical ones folded. Alike: the bytes that are equal at equal offsets, from one copy \
         to the next.)"
    );
    out
}

/// A template's instances: those that are identical together.
fn instances(out: &mut String, t: &Template) {
    for body in &t.bodies {
        let _ = match body.copies.len() {
            1 => writeln!(out, "    {} bytes:", body.size),
            n => writeln!(out, "    {n} identical, of {} bytes each:", body.size),
        };
        for copy in &body.copies {
            for (i, name) in copy.names.iter().enumerate() {
                let folded = if i == 0 { "" } else { "  (folded into it)" };
                let _ = writeln!(out, "      {:#x}  {name}{folded}", copy.rva.0);
            }
        }
    }
    if !t.folded_elsewhere.is_empty() {
        let _ = writeln!(out, "    folded into other functions:");
        for name in &t.folded_elsewhere {
            let _ = writeln!(out, "      {name}");
        }
    }
}
