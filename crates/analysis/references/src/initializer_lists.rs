//! The lists of functions the Visual C++ runtime calls at startup and exit,
//! which are a PE image's `.CRT$X*` and `.rtc$*` sections: each a COFF group,
//! or, where no debug information names those (a stripped PDB), what is between
//! the runtime's two variables that bracket the list (`__xc_a`, `__xc_z`).

use turbonop_program_model::Model;

/// One of the lists.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct List {
    /// Its section's name (`.CRT$XCU`), or as much as is known (`.CRT$XC`).
    pub name: String,
    pub start: u64,
    pub end: u64,
}

/// The variables that bracket each list, without their leading underscores
/// (32-bit x86's names have one more).
const BRACKETS: [(&str, &str, &str); 6] = [
    ("xi_a", "xi_z", ".CRT$XI"),
    ("xc_a", "xc_z", ".CRT$XC"),
    ("xp_a", "xp_z", ".CRT$XP"),
    ("xt_a", "xt_z", ".CRT$XT"),
    ("rtc_iaa", "rtc_izz", ".rtc$I"),
    ("rtc_taa", "rtc_tzz", ".rtc$T"),
];

/// The lists of an image: `names` has its symbols, and where they are.
pub(crate) fn of<'n>(model: &Model, names: impl Iterator<Item = (&'n str, u64)>) -> Vec<List> {
    if model.has_named_groups() {
        return model
            .groups
            .iter()
            .filter(|g| g.name.starts_with(".CRT$X") || g.name.starts_with(".rtc$"))
            .map(|g| List {
                name: g.name.clone(),
                start: g.addr,
                end: g.addr.saturating_add(g.extent()),
            })
            .collect();
    }
    let mut found = [(None, None); BRACKETS.len()];
    for (name, at) in names.filter(|(n, _)| n.starts_with("__")) {
        let name = name.trim_start_matches('_');
        for ((first, last, _), (start, end)) in BRACKETS.iter().zip(&mut found) {
            if name == *first {
                *start = Some(at);
            } else if name == *last {
                *end = Some(at);
            }
        }
    }
    BRACKETS
        .iter()
        .zip(found)
        .filter_map(|((_, _, list), (start, end))| {
            let (start, end) = (start?, end?);
            (start < end).then(|| List {
                name: (*list).to_string(),
                start,
                end,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_between_the_runtimes_variables() {
        let names = [
            ("___xi_z", 0x20),
            ("___xi_a", 0x10),
            ("__xc_a", 0x30),
            ("__xp_z", 0x40),
            ("__xp_a", 0x50),
            ("xt_a", 0x60),
        ];
        let lists = of(&Model::default(), names.into_iter());
        // (One without an end, or with its ends the wrong way round: none.)
        let want = List {
            name: ".CRT$XI".into(),
            start: 0x10,
            end: 0x20,
        };
        assert_eq!(lists, [want]);
    }
}
