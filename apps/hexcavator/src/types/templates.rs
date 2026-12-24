//! `hexcavator types --templates`, as text: what function templates'
//! instances take, and what folding the identical ones would save.

use std::fmt::Write as _;

use turbonop_explore::types::{Template, Templates};

use crate::out::num;

/// The templates; if `each`, the instances of each, too.
pub(super) fn text(found: &Templates, each: bool) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "{} with several instances: {} bytes of code. Folding the identical \
         ones (the same code, that refers to the same things) would save {} bytes.",
        crate::out::counted(
            found.template_count,
            "function template",
            "function templates"
        ),
        num(found.size),
        num(found.saving)
    );
    if found.templates.is_empty() {
        return out;
    }
    let _ = writeln!(
        out,
        "{:>11} {:>11} {:>9} {:>8} {:>8} {:>6}  Template",
        "Saving", "Size", "Instances", "Copies", "Distinct", "Alike"
    );
    for t in &found.templates {
        let _ = writeln!(
            out,
            "{:>11} {:>11} {:>9} {:>8} {:>8} {:>6}  {}",
            num(t.saving),
            num(t.size),
            num(t.instance_count),
            num(t.copy_count),
            num(t.distinct_count),
            t.similarity
                .map_or_else(|| "-".into(), |s| format!("{}%", s / 10)),
            t.name
        );
        if each {
            instances(&mut out, t);
        }
    }
    crate::out::more(&mut out, found.templates.len(), found.template_count);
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
            1 => writeln!(out, "    {} bytes:", num(body.size)),
            n => writeln!(
                out,
                "    {} identical, of {} bytes each:",
                num(n),
                num(body.size)
            ),
        };
        for copy in &body.copies {
            for (i, name) in copy.names.iter().enumerate() {
                let folded = if i == 0 { "" } else { "  (folded into it)" };
                let _ = writeln!(out, "      {}  {name}{folded}", copy.rva);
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
