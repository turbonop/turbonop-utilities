//! The sizes of each distinct set of labels, for a viewer to group.

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

use regex::Regex;
use serde::{Serialize, Serializer};
use turbonop_mmap::Mmap;
use turbonop_program::maps::Files;
use turbonop_size::rust_builds;
use turbonop_size::sources::Source;

use super::{DataSource, Images, Noted, Reader, customized};
use crate::{Error, Session};

/// The sizes of each distinct set of labels that data sources give, all at
/// once: any grouping of them is their rows summed. With a base, each row
/// is a set of labels either build has: the unchanged too, whose base sizes
/// their groups' need.
///
/// It serializes as `{"columns": [source names], "strings": [labels],
/// "rows": [[label index per column..., file, vm]], "file", "vm"}`; with a
/// base, `"diff": true`, each row `[label index..., file change, vm change,
/// base file, base vm]`, and the totals' changes and base sizes
/// (`"oldFile"`, `"oldVm"`). With a filter, `"filtered"` is what it left
/// out: `{"file", "vm"}`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Table {
    /// The sources' names.
    pub columns: Vec<String>,
    /// The labels, each once, in the order first used. The first is
    /// `[None]`: what a source gives no label.
    pub strings: Vec<String>,
    /// The rows' labels: an index into `strings` for each column, a row
    /// after another.
    pub labels: Vec<u32>,
    /// The rows' sizes.
    pub sizes: Vec<RowSize>,
    /// Their sum.
    pub total: RowSize,
    /// Whether it is a diff's.
    pub diff: bool,
    /// What a filter left out, if there was one (of a diff: the new
    /// build's).
    pub filtered: Option<RowSize>,
}

/// A row's size.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RowSize {
    /// In the file (of a diff: the change).
    pub file: i64,
    /// In memory (of a diff: the change).
    pub vm: i64,
    /// In the base's file.
    pub old_file: i64,
    /// In the base's memory.
    pub old_vm: i64,
}

const NONE: &str = "[None]";

/// A build's rows: their labels by name (the two builds' are matched by
/// that), and their sizes.
type Rows = Vec<(Vec<String>, i64, i64)>;

/// A build's rows (its images' together), what a filter left out of them,
/// and what is to be said of them.
#[derive(Default)]
struct Build {
    rows: Rows,
    filtered: RowSize,
    notes: Vec<String>,
}

/// The table of an image, or of several, summed (or of what changed from
/// the base's), by `sources`, or, if none are given, by section, COFF group,
/// object, library, and symbol (and mangled name, where names are). With
/// `filter`: of only what some label of matches it, as [`super::report`]'s.
///
/// # Errors
///
/// If a file can't be read, or isn't what it is given as; if a data source
/// needs debug information that isn't found; or `session` was cancelled.
pub fn table(
    session: &Session,
    images: &Images<'_>,
    sources: &[DataSource],
    filter: Option<&Regex>,
) -> Result<Noted<Table>, Error> {
    session.check()?;
    let path = images.image.image;
    let given = !sources.is_empty();
    let sources = if sources.is_empty() {
        let data = Mmap::open(path).map_err(turbonop_program::Error::io(path))?;
        // (Objects are read as PE images are.)
        let mangled = !data.starts_with(b"MZ") && !turbonop_size::objects::is_input(&data);
        [
            Source::Sections,
            Source::Groups,
            Source::CompileUnits,
            Source::Libraries,
            Source::Symbols,
        ]
        .into_iter()
        .chain(mangled.then_some(Source::RawSymbols))
        .map(DataSource::from)
        .collect()
    } else {
        sources.to_vec()
    };
    let rows_of = |first: &Files<'_>, more: &[PathBuf]| -> Result<Build, Error> {
        let mut reader = Reader::new(session, images);
        reader.of_libraries = given;
        let mut build = Build::default();
        for files in std::iter::once(*first).chain(more.iter().map(|p| Files::of(p))) {
            let maps = customized(reader.maps(&files, &sources)?, &sources);
            let name = |l: Option<_>| l.map_or(NONE, |l| maps.labels.name(l));
            // (Whether the filter matches each label: once for each.)
            let mut matches = HashMap::new();
            for (labels, file, vm) in turbonop_size::rollup::table(&maps) {
                let kept = filter.is_none_or(|re| {
                    let mut is = |l| *matches.entry(l).or_insert_with(|| re.is_match(name(l)));
                    labels.iter().any(|&l| is(l))
                });
                if kept {
                    let labels = labels.into_iter().map(|l| name(l).to_string());
                    build.rows.push((labels.collect(), file, vm));
                } else {
                    build.filtered.file = build.filtered.file.saturating_add(file);
                    build.filtered.vm = build.filtered.vm.saturating_add(vm);
                }
            }
        }
        build.notes = reader.notes;
        Ok(build)
    };
    // (Both builds at once: each is read apart.)
    let (new, old) = std::thread::scope(|scope| {
        let old = images
            .base
            .as_ref()
            .map(|base| scope.spawn(|| rows_of(base, images.more_bases)));
        let new = rows_of(&images.image, images.more);
        let old = old.map(|thread| match thread.join() {
            Ok(rows) => rows,
            Err(panic) => std::panic::resume_unwind(panic),
        });
        (new, old)
    });
    let Build {
        rows: mut new,
        filtered,
        mut notes,
    } = new?;
    let mut table = Table {
        columns: sources
            .iter()
            .map(|s| match &s.custom {
                Some(custom) => custom.name.clone(),
                None => s.source.name().to_string(),
            })
            .collect(),
        strings: vec![NONE.to_string()],
        labels: Vec::new(),
        sizes: Vec::new(),
        total: RowSize::default(),
        diff: old.is_some(),
        filtered: filter.map(|_| filtered),
    };
    let mut index = HashMap::from([(NONE.to_string(), 0)]);
    match old.transpose()? {
        None => {
            for (labels, file, vm) in &new {
                let size = RowSize {
                    file: *file,
                    vm: *vm,
                    ..RowSize::default()
                };
                table.push(&mut index, labels, size);
            }
        }
        Some(Build {
            rows: mut old,
            notes: more,
            ..
        }) => {
            notes.extend(more);
            pair_rust_builds(&mut old, &mut new);
            let mut before = summed(&old);
            let mut now = summed(&new);
            // Every set of labels, once: the new build's, then what only
            // the base has.
            for (labels, _, _) in new.iter().chain(&old) {
                let (old, new) = (before.remove(&labels[..]), now.remove(&labels[..]));
                if old.is_none() && new.is_none() {
                    continue;
                }
                let ((of, ov), (nf, nv)) = (old.unwrap_or_default(), new.unwrap_or_default());
                let size = RowSize {
                    file: nf - of,
                    vm: nv - ov,
                    old_file: of,
                    old_vm: ov,
                };
                table.push(&mut index, labels, size);
            }
        }
    }
    Ok(Noted {
        answer: table,
        notes,
    })
}

/// Has a Rust program's objects and libraries, whose names carry a build's
/// hash, compared by crate, as [`super::report`] has them.
fn pair_rust_builds(old: &mut Rows, new: &mut Rows) {
    let width = old.first().map_or(0, |(labels, ..)| labels.len());
    for column in 0..width {
        let names = |rows: &Rows| -> HashSet<String> {
            let hashed = |name: &&String| rust_builds::in_any_build(name).is_some();
            let names = rows.iter().filter_map(|(labels, ..)| labels.get(column));
            names.filter(hashed).cloned().collect()
        };
        let (before, after) = (names(old), names(new));
        let pairs = rust_builds::paired(
            before.iter().map(String::as_str),
            after.iter().map(String::as_str),
        );
        if pairs.is_empty() {
            continue;
        }
        for (labels, ..) in old.iter_mut().chain(new.iter_mut()) {
            if let Some(label) = labels.get_mut(column)
                && let Some(any) = pairs.get(label.as_str())
            {
                label.clone_from(any);
            }
        }
    }
}

/// The sizes of each set of labels.
fn summed(rows: &Rows) -> HashMap<&[String], (i64, i64)> {
    let mut out: HashMap<&[String], (i64, i64)> = HashMap::with_capacity(rows.len());
    for (labels, file, vm) in rows {
        let e = out.entry(labels.as_slice()).or_default();
        e.0 += file;
        e.1 += vm;
    }
    out
}

impl Table {
    fn push(&mut self, index: &mut HashMap<String, u32>, labels: &[String], size: RowSize) {
        for l in labels {
            let i = match index.get(l) {
                Some(&i) => i,
                None => {
                    // (As many labels as that don't fit in memory.)
                    let i = u32::try_from(self.strings.len()).unwrap_or(u32::MAX);
                    self.strings.push(l.clone());
                    index.insert(l.clone(), i);
                    i
                }
            };
            self.labels.push(i);
        }
        self.sizes.push(size);
        self.total.file += size.file;
        self.total.vm += size.vm;
        self.total.old_file += size.old_file;
        self.total.old_vm += size.old_vm;
    }
}

impl Serialize for Table {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Form<'a> {
            columns: &'a [String],
            #[serde(skip_serializing_if = "Option::is_none")]
            diff: Option<bool>,
            rows: Rows<'a>,
            strings: &'a [String],
            file: i64,
            vm: i64,
            #[serde(rename = "oldFile", skip_serializing_if = "Option::is_none")]
            old_file: Option<i64>,
            #[serde(rename = "oldVm", skip_serializing_if = "Option::is_none")]
            old_vm: Option<i64>,
            #[serde(skip_serializing_if = "Option::is_none")]
            filtered: Option<Filtered>,
        }
        #[derive(Serialize)]
        struct Filtered {
            file: i64,
            vm: i64,
        }
        struct Rows<'a>(&'a Table);
        impl Serialize for Rows<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let table = self.0;
                let labels = table.labels.chunks(table.columns.len().max(1));
                let rows = labels.zip(&table.sizes);
                serializer.collect_seq(rows.map(|(l, s)| Row(l, s, table.diff)))
            }
        }
        struct Row<'a>(&'a [u32], &'a RowSize, bool);
        impl Serialize for Row<'_> {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                let Row(labels, size, diff) = self;
                let sizes = [size.file, size.vm, size.old_file, size.old_vm];
                let shown = if *diff { 4 } else { 2 };
                let labels = labels.iter().map(|&l| i64::from(l));
                serializer.collect_seq(labels.chain(sizes.into_iter().take(shown)))
            }
        }
        let base = |size: i64| self.diff.then_some(size);
        Form {
            columns: &self.columns,
            diff: self.diff.then_some(true),
            rows: Rows(self),
            strings: &self.strings,
            file: self.total.file,
            vm: self.total.vm,
            old_file: base(self.total.old_file),
            old_vm: base(self.total.old_vm),
            filtered: self.filtered.map(|f| Filtered {
                file: f.file,
                vm: f.vm,
            }),
        }
        .serialize(serializer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A Rust crate's objects of two builds are one in the table too.
    #[test]
    fn a_crates_objects_are_compared_together() {
        let row = |object: &str| (vec![".text".to_string(), object.to_string()], 1, 1);
        let mut old = vec![
            row("shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.0.rcgu.o"),
            row("shop-a4e97fb23164d66b.shop.36c822adaf339e28-cgu.1.rcgu.o"),
            row("a.obj"),
        ];
        let new_name = "shop-b432f2583442b491.20wcsc6tfn85jvzdfanlh6ybu.1hp8xkl.rcgu.o";
        let mut new = vec![row(new_name), row("b.obj")];
        pair_rust_builds(&mut old, &mut new);
        let any = "shop-*.rcgu.o";
        assert_eq!(old, [row(any), row(any), row("a.obj")]);
        assert_eq!(new, [row(any), row("b.obj")]);
    }
}
