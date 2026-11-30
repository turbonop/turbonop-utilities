//! The `--max-members` choice's curve: `budget_curve <lib>...` prints, for
//! each library, one line of JSON: its name, its member count, and the
//! estimated net saving of each synthesized member the greedy choice would
//! make with no limit, in the order it chooses them (the curve
//! `--max-members` and `auto`'s rule cut). Nothing is made (the limit is 0),
//! so it is cheap; `--fold=identical --pull=preserve --min-saving=4096`.
//! `--min-saving=<n>` changes the minimum, and `--drop=<k>` leaves out each
//! library's k-th member (from 0), for the rules' stability.
use turbonop_fold::coff::rewrite::budget::MaxMembers;
use turbonop_fold::coff::rewrite::{Precomp, rewrite};
use turbonop_fold::{Fold, Input, Locals, Options, Pull};
use turbonop_global_alloc as _;

fn main() {
    let mut min_saving = turbonop_fold::MIN_SAVING;
    let mut drop: Option<usize> = None;
    for path in std::env::args().skip(1) {
        if let Some(v) = path.strip_prefix("--min-saving=") {
            min_saving = v.parse().unwrap();
            continue;
        }
        if let Some(v) = path.strip_prefix("--drop=") {
            drop = Some(v.parse().unwrap());
            continue;
        }
        let data = std::fs::read(&path).unwrap();
        let archive = turbonop_archive::Archive::parse(&data).unwrap();
        let mut members: Vec<_> = archive.files().collect();
        if let Some(k) = drop
            && k < members.len()
        {
            members.remove(k);
        }
        let inputs: Vec<Input<'_>> = members
            .iter()
            .map(|m| Input {
                name: &m.name,
                data: m.data,
            })
            .collect();
        let r = rewrite(
            &inputs,
            Options {
                pull: Pull::Preserve,
                weak_externals: false,
                min_saving,
                max_members: Some(MaxMembers::Count(0)),
                fold: Fold::Identical,
                locals: Locals::Keep,
                odr: false,
                precomp: Precomp::None,
                ..Options::DEFAULT
            },
        )
        .report;
        let curve = r.budget.map(|b| b.curve).unwrap_or_default();
        let name = std::path::Path::new(&path)
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        let list: Vec<String> = curve.iter().map(i64::to_string).collect();
        println!(
            "{{\"lib\": \"{name}\", \"members\": {}, \"curve\": [{}]}}",
            inputs.len(),
            list.join(",")
        );
    }
}
