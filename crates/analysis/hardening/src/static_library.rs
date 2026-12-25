//! A static library's mitigations: each of its objects', together.

use turbonop_image::StaticLibrary;

use crate::{Check, State};

/// The checks of `library`'s objects, each once: its state where all that
/// have one agree, else partial, saying which objects lack it.
pub(super) fn checks(library: &StaticLibrary<'_>) -> (&'static str, Vec<Check>) {
    let members = library.members();
    let all = turbonop_par::map(members, 16, |m| crate::check(&m.image));
    let format = all.first().map_or("", |a| a.0);
    let mut names: Vec<&'static str> = Vec::new();
    for check in all.iter().flat_map(|a| &a.1) {
        if !names.contains(&check.name) {
            names.push(check.name);
        }
    }
    let together = names.into_iter().map(|name| {
        let of = |checks: &'_ Vec<Check>| checks.iter().position(|c| c.name == name);
        let own: Vec<(String, &Check)> = members
            .iter()
            .zip(&all)
            .filter_map(|(m, (_, checks))| Some((m.name().into_owned(), &checks[of(checks)?])))
            .collect();
        together(name, &own, members.len())
    });
    let mut out = vec![Check {
        name: "image",
        state: State::Info,
        detail: format!("a static library of {} objects, not linked", members.len()),
    }];
    out.extend(together.filter(|c| c.name != "image"));
    (format, out)
}

/// The check `name` of the objects that have it (`own`, by their names), of
/// `count` objects.
fn together(name: &'static str, own: &[(String, &Check)], count: usize) -> Check {
    let with = |state: State| own.iter().filter(move |o| o.1.state == state);
    // (Of objects that say nothing, nothing is known; the others decide.)
    let decided = [State::On, State::Partial, State::Off];
    let mut states = decided.into_iter().filter(|&s| with(s).next().is_some());
    let state = match (states.next(), states.next()) {
        (Some(only), None) => only,
        (Some(_), Some(_)) => State::Partial,
        (None, _) => own.first().map_or(State::Unknown, |o| o.1.state),
    };
    let mut details: Vec<(&str, usize)> = Vec::new();
    for (_, check) in own {
        match details.iter_mut().find(|d| d.0 == check.detail) {
            Some(known) => known.1 += 1,
            None => details.push((&check.detail, 1)),
        }
    }
    if let [(detail, n)] = details[..]
        && n == count
    {
        let detail = detail.to_string();
        return Check {
            name,
            state,
            detail,
        };
    }
    let lacking: Vec<&str> = with(State::Off)
        .chain(with(State::Partial))
        .map(|o| o.0.as_str())
        .collect();
    let on = with(State::On).count();
    let detail = match (on, lacking.len()) {
        (0, 0) => {
            details.sort_by_key(|d| std::cmp::Reverse(d.1));
            let each = details.iter().map(|(d, n)| format!("{n}: {d}"));
            each.collect::<Vec<_>>().join("; ")
        }
        (on, 0) => format!("{on} of {count} objects have it; the others don't say"),
        (0, n) if n == count => "no object has it".to_string(),
        (_, n) => format!(
            "{n} of {count} objects don't have it: {}",
            lacking.join(", ")
        ),
    };
    Check {
        name,
        state,
        detail,
    }
}
