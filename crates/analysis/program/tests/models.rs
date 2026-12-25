//! What each public fixture's model, symbols, and (of a PE image) size
//! sources are, as `testdata/golden/models.txt` records them: a line for each
//! list of each fixture, with its length, size, and hash.
//!
//! `UPDATE_GOLDEN=1` writes the record again. The lists themselves are too
//! long to keep; those of a fixture that differs (or all, when the record is
//! written) are in `target/tmp/models`, to compare with those of a checkout
//! from before.
//!
//! (A program of its own: another test here is of what the process keeps in
//! memory, which this one would replace.)

use turbonop_global_alloc as _;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use turbonop_image::{AnyImage, ImageView as _};
use turbonop_program::Opened;
use turbonop_program::maps::{Counting, Files, maps_of, model_of_map};
use turbonop_program_model::symbols::Symbol;
use turbonop_program_model::{Model, NO_GROUP, Size};
use turbonop_size::sources::Source;

fn testdata() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../testdata")
}

/// The FNV-1a hash of a text.
fn hash(text: &str) -> u64 {
    text.bytes().fold(0xcbf2_9ce4_8422_2325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3)
    })
}

/// A fixture's record: a line for each of its lists, and the lists in full.
struct Record {
    name: String,
    lines: Vec<String>,
    lists: String,
}

impl Record {
    fn of(what: &str) -> Self {
        Self {
            name: what.to_string(),
            lines: Vec::new(),
            lists: String::new(),
        }
    }

    /// Adds the list `name`: a line of `text` for each thing, `size` in all.
    fn add(&mut self, name: &str, text: &str, size: Size) {
        let root = testdata().display().to_string();
        let text = text.replace(&root, "testdata");
        self.lines.push(format!(
            "{} {name} {} {:#x} {:#x} {:016x}",
            self.name,
            text.lines().count(),
            size.file,
            size.vm,
            hash(&text)
        ));
        let _ = write!(self.lists, "== {name}\n{text}");
    }

    fn add_model(&mut self, m: &Model, symbols: &[Symbol]) {
        let mut out = String::new();
        let mut total = Size::default();
        for s in &m.sections {
            total += s.size;
            let _ = writeln!(
                out,
                "{:#x} {:#x} {:#x} +{:#x} {:x} {:?} {}",
                s.addr, s.size.file, s.size.vm, s.vm_padding, s.characteristics, s.flags, s.name
            );
        }
        self.add("sections", &out, total);
        (out, total) = Default::default();
        for g in &m.groups {
            total += g.size;
            let _ = writeln!(
                out,
                "{:#x} {:#x} {:#x} +{:#x} +{:#x} {:x} {:?} {} {}",
                g.addr,
                g.size.file,
                g.size.vm,
                g.padding.file,
                g.padding.vm,
                g.characteristics,
                g.origin,
                g.section,
                g.name
            );
        }
        self.add("groups", &out, total);
        out.clear();
        for c in &m.compilands {
            let library = &m.libraries[c.library as usize].name;
            // (The fixture itself, if it is one: by its name, not where it
            // is on this machine.)
            let own = library.replace('\\', "/").ends_with(&self.name);
            let library = if own { &self.name } else { library };
            let _ = writeln!(out, "{} [{} {library}]", c.name, c.library);
        }
        self.add("compilands", &out, Size::default());
        (out, total) = Default::default();
        for p in &m.pieces {
            let r = p.range;
            total += Size::new(if r.zero_fill { 0 } else { r.len }, r.len);
            let group = if p.group == NO_GROUP {
                "-".to_string()
            } else {
                p.group.to_string()
            };
            let zero_fill = if r.zero_fill { " zero" } else { "" };
            let _ = writeln!(
                out,
                "{:#x} {:#x}{zero_fill} {} {} {group}",
                r.addr, r.len, p.compiland, p.section
            );
        }
        self.add("pieces", &out, total);
        (out, total) = Default::default();
        for s in symbols {
            total += s.size;
            let _ = writeln!(
                out,
                "{:#x} {:#x} {:#x} {}{}{} {:?} {}",
                s.addr,
                s.size.file,
                s.size.vm,
                s.kind.label(),
                if s.folded { " folded" } else { "" },
                if s.file_static { " static" } else { "" },
                s.compiland,
                s.name
            );
        }
        self.add("symbols", &out, total);
    }

    /// What each source says of a PE image's bytes.
    fn add_sources(&mut self, files: &Files<'_>) {
        for &source in Source::ALL {
            // (Named by the file's own path.)
            if source == Source::InputFiles {
                continue;
            }
            // (One that needs debug information there is none of: no maps.)
            let Ok(maps) = maps_of(files, &[source], Counting::default(), Default::default())
            else {
                continue;
            };
            let mut out = String::new();
            let mut total = Size::default();
            for vm in [false, true] {
                let map = maps.counted(0, vm);
                *(if vm { &mut total.vm } else { &mut total.file }) = map.total();
                for e in map.iter() {
                    let domain = if vm { 'M' } else { 'F' };
                    let label = maps.labels.name(e.label);
                    let _ = writeln!(out, "{domain} {:#x} {:#x} {label}", e.start, e.end);
                }
            }
            self.add(&format!("size:{}", source.name()), &out, total);
        }
    }
}

/// The records of the fixture at `path`: none if it isn't an image.
fn records(path: &Path, name: &str) -> Vec<Record> {
    let Ok(data) = std::fs::read(path) else {
        return Vec::new();
    };
    let Ok(image) = AnyImage::parse(&data) else {
        return Vec::new();
    };
    let is_pe = image.pe().is_some() && image.kind() != turbonop_image::FileType::Object;
    let mut out = Vec::new();
    // (Of a universal file, the same image on every host.)
    let mut slice = turbonop_macho::SliceChoice::named("x86_64").unwrap();
    if AnyImage::parse_with(&data, slice).is_err() {
        slice = turbonop_macho::SliceChoice::Host;
    }
    if is_pe && turbonop_program_model::clr::is_managed(&data) {
        if let Ok((model, symbols)) = turbonop_program_model::clr::model(&image) {
            let mut r = Record::of(name);
            r.add_model(&model, &symbols);
            r.add_sources(&Files::of(path));
            out.push(r);
        }
    } else if let Ok(opened) = Opened::open_or_infer(path, None, slice)
        && let Ok(program) = opened.program()
        && let Ok(model) = program.model()
        && let Ok(symbols) = program.symbols()
    {
        let mut r = Record::of(name);
        r.add_model(model, symbols);
        if is_pe {
            r.add_sources(&Files::of(path));
        }
        out.push(r);
    }
    let map = path.with_extension("map");
    if is_pe
        && map.is_file()
        && let Ok((model, symbols)) = model_of_map(&image, &map)
    {
        let mut r = Record::of(&format!("{name}(map)"));
        r.add_model(&model, &symbols);
        r.add_sources(&Files {
            map: Some(&map),
            ..Files::of(path)
        });
        out.push(r);
    }
    out
}

#[test]
fn models_symbols_and_sources_are_as_recorded() {
    let mut paths: Vec<(String, PathBuf)> = Vec::new();
    for folder in [
        "android",
        "arm32",
        "clr",
        "coff",
        "dex",
        "elf",
        "four-formats",
        "java",
        "java/main/fixture",
        "llvm-bitcode",
        "lines",
        "macho",
        "mingw",
        "resources",
        "rust",
        "sizebench/bin",
        "vtables",
        "wasm",
    ] {
        for e in std::fs::read_dir(testdata().join(folder)).unwrap() {
            let path = e.unwrap().path();
            if path.is_file() {
                let name = path.file_name().unwrap().to_string_lossy().into_owned();
                paths.push((format!("{folder}/{name}"), path));
            }
        }
    }
    paths.sort();
    let records: Vec<Record> = turbonop_par::map_balanced(&paths, 1, |(n, p)| records(p, n))
        .into_iter()
        .flatten()
        .collect();
    assert!(records.len() > 100, "{}", records.len());

    let update = std::env::var_os("UPDATE_GOLDEN").is_some();
    let golden = testdata().join("golden/models.txt");
    let known = std::fs::read_to_string(&golden).unwrap_or_default();
    let known: Vec<&str> = known.lines().filter(|l| !l.starts_with('#')).collect();
    let lists = Path::new(env!("CARGO_TARGET_TMPDIR")).join("models");
    // (Known by the fixture and the list: the line's first two words.)
    let key = |line: &str| {
        let mut words = line.split(' ');
        (
            words.next().map(str::to_string),
            words.next().map(str::to_string),
        )
    };
    let was: BTreeMap<_, &str> = known.iter().map(|l| (key(l), *l)).collect();
    let now: BTreeMap<_, &str> = records
        .iter()
        .flat_map(|r| &r.lines)
        .map(|l| (key(l), l.as_str()))
        .collect();
    let mut different = String::new();
    for r in &records {
        let mut same = true;
        for l in &r.lines {
            let was = was.get(&key(l)).copied();
            if was != Some(l) {
                same = false;
                let _ = writeln!(different, "{l}\n  was {}", was.unwrap_or("nothing"));
            }
        }
        if update || !same {
            std::fs::create_dir_all(&lists).unwrap();
            let file = lists.join(format!("{}.txt", r.name.replace('/', "~")));
            std::fs::write(file, &r.lists).unwrap();
        }
    }
    for (key, line) in &was {
        if !now.contains_key(key) {
            let _ = writeln!(different, "nothing\n  was {line}");
        }
    }
    if update {
        let mut out =
            "# Each fixture's lists: how long each is, its size in the file and in memory,\n\
             # and its hash (crates/analysis/program/tests/models.rs).\n"
                .to_string();
        for l in records.iter().flat_map(|r| &r.lines) {
            out.push_str(l);
            out.push('\n');
        }
        std::fs::write(&golden, out).unwrap();
    } else {
        assert!(
            different.is_empty(),
            "the lists are in {}\n{different}",
            lists.display()
        );
    }
}
