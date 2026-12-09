//! CPU features, XED's ISA sets, and CPU models (`tables/features.txt`,
//! `tables/isa-sets.txt`, `tables/cpus.txt`, all written by
//! `tools/x86/xedisa.py`), compiled to bit sets.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;

pub struct Feature {
    pub name: String,
    pub implies: Vec<String>,
    pub off: bool,
}

pub struct CpuData {
    pub features: Vec<Feature>,
    feature_index: HashMap<String, usize>,
    /// Each ISA set: its name and its alternatives (feature indices).
    pub sets: Vec<(String, Vec<Vec<usize>>)>,
    set_index: HashMap<String, usize>,
    /// Each CPU model: its name, features, and description.
    pub models: Vec<(String, Vec<usize>, String)>,
    /// Bit-set words for features, and for ISA sets.
    pub feature_words: usize,
    pub set_words: usize,
}

fn lines(path: &Path) -> Vec<String> {
    std::fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .filter(|l| !l.trim_start().starts_with('#') && !l.trim().is_empty())
        .map(str::to_string)
        .collect()
}

impl CpuData {
    pub fn load(dir: &Path) -> Result<CpuData, Vec<String>> {
        let mut errors = Vec::new();
        let mut features = Vec::new();
        for line in lines(&dir.join("features.txt")) {
            let (head, off) = match line.split_once(';') {
                Some((h, rest)) => (h, rest.trim() == "off"),
                None => (line.as_str(), false),
            };
            let (name, implies) = match head.split_once(':') {
                Some((n, i)) => (n.trim(), i.split_whitespace().map(str::to_string).collect()),
                None => (head.trim(), Vec::new()),
            };
            features.push(Feature {
                name: name.to_string(),
                implies,
                off,
            });
        }
        let feature_index: HashMap<String, usize> = features
            .iter()
            .enumerate()
            .map(|(i, f)| (f.name.clone(), i))
            .collect();
        let index = |name: &str, errors: &mut Vec<String>| {
            feature_index.get(name).copied().or_else(|| {
                errors.push(format!("unknown feature '{name}'"));
                None
            })
        };
        for f in &features {
            for g in &f.implies {
                index(g, &mut errors);
            }
        }
        let mut sets = Vec::new();
        for line in lines(&dir.join("isa-sets.txt")) {
            let Some((name, rest)) = line.split_once(':') else {
                errors.push(format!("isa-sets.txt: bad line '{line}'"));
                continue;
            };
            let alternatives = rest
                .split('|')
                .map(|alt| {
                    alt.split_whitespace()
                        .filter(|&f| f != "-")
                        .filter_map(|f| index(f, &mut errors))
                        .collect()
                })
                .collect();
            sets.push((name.trim().to_string(), alternatives));
        }
        let set_index = sets
            .iter()
            .enumerate()
            .map(|(i, (n, _))| (n.clone(), i))
            .collect();
        let mut models = Vec::new();
        for line in lines(&dir.join("cpus.txt")) {
            let (head, description) = line.split_once(';').unwrap_or((&line, ""));
            let Some((name, feats)) = head.split_once(':') else {
                errors.push(format!("cpus.txt: bad line '{line}'"));
                continue;
            };
            let feats = feats
                .split_whitespace()
                .filter_map(|f| index(f, &mut errors))
                .collect();
            models.push((
                name.trim().to_string(),
                feats,
                description.trim().to_string(),
            ));
        }
        let names: [(&str, Vec<String>); 3] = [
            (
                "feature",
                features.iter().map(|f| camel(&f.name, "Amd")).collect(),
            ),
            (
                "ISA set",
                sets.iter().map(|(n, _)| camel(n, "Amd")).collect(),
            ),
            (
                "CPU model",
                models.iter().map(|(n, _, _)| camel(n, "I")).collect(),
            ),
        ];
        for (kind, list) in &names {
            let mut seen = std::collections::HashSet::new();
            for n in list {
                if !seen.insert(n) {
                    errors.push(format!("two {kind}s are named {n} in Rust"));
                }
            }
        }
        if !errors.is_empty() {
            return Err(errors);
        }
        let feature_words = features.len().div_ceil(64);
        let set_words = sets.len().div_ceil(64);
        Ok(CpuData {
            features,
            feature_index,
            sets,
            set_index,
            models,
            feature_words,
            set_words,
        })
    }

    /// A feature and everything it implies.
    fn closure(&self, start: &[usize]) -> Vec<bool> {
        let mut on = vec![false; self.features.len()];
        let mut work: Vec<usize> = start.to_vec();
        while let Some(i) = work.pop() {
            if on[i] {
                continue;
            }
            on[i] = true;
            for g in &self.features[i].implies {
                work.push(self.feature_index[g]);
            }
        }
        on
    }

    fn words(&self, on: &[bool], count: usize) -> Vec<u64> {
        let mut w = vec![0u64; count];
        for (i, &b) in on.iter().enumerate() {
            if b {
                w[i / 64] |= 1 << (i % 64);
            }
        }
        w
    }

    fn default_features(&self) -> Vec<bool> {
        let on: Vec<usize> = (0..self.features.len())
            .filter(|&i| !self.features[i].off)
            .collect();
        self.closure(&on)
    }

    /// Whether ISA set `s` is on with these features.
    pub fn set_enabled(&self, s: usize, on: &[bool]) -> bool {
        self.sets[s].1.iter().any(|alt| alt.iter().all(|&f| on[f]))
    }

    /// Whether ISA set `s` is on by default.
    pub fn set_default(&self, s: usize) -> bool {
        self.set_enabled(s, &self.default_features())
    }

    pub fn set(&self, name: &str) -> Option<usize> {
        self.set_index.get(name).copied()
    }

    pub fn feature(&self, name: &str) -> Option<usize> {
        self.feature_index.get(name).copied()
    }

    pub fn emit(&self, out: &mut String) {
        let fw = self.feature_words;
        let sw = self.set_words;
        let words = |w: &[u64]| {
            let items: Vec<String> = w.iter().map(|x| format!("{x:#x}")).collect();
            format!("[{}]", items.join(", "))
        };
        writeln!(out, "pub(crate) const FEATURE_WORDS: usize = {fw};").unwrap();
        writeln!(out, "pub(crate) const ISA_SET_WORDS: usize = {sw};\n").unwrap();

        out.push_str("/// A CPU feature: an extension, a generation's additions, or a\n");
        out.push_str("/// vendor's instructions.\n");
        out.push_str("#[allow(missing_docs)]\n#[repr(u8)]\n");
        out.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n");
        out.push_str("pub enum Feature {\n");
        for f in &self.features {
            writeln!(out, "    {},", camel(&f.name, "Amd")).unwrap();
        }
        out.push_str("}\n\n");
        writeln!(
            out,
            "pub(crate) static FEATURES: [Feature; {}] = [",
            self.features.len()
        )
        .unwrap();
        for f in &self.features {
            writeln!(out, "    Feature::{},", camel(&f.name, "Amd")).unwrap();
        }
        out.push_str("];\n\n");
        writeln!(
            out,
            "pub(crate) static FEATURE_NAMES: [&str; {}] = [",
            self.features.len()
        )
        .unwrap();
        for f in &self.features {
            writeln!(out, "    {:?},", f.name).unwrap();
        }
        out.push_str("];\n\n");
        out.push_str("/// Each feature and what it implies.\n");
        writeln!(
            out,
            "pub(crate) static FEATURE_CLOSURE: [[u64; {fw}]; {}] = [",
            self.features.len()
        )
        .unwrap();
        for i in 0..self.features.len() {
            writeln!(out, "    {},", words(&self.words(&self.closure(&[i]), fw))).unwrap();
        }
        out.push_str("];\n\n");
        let all = vec![true; self.features.len()];
        let default = self.default_features();
        writeln!(
            out,
            "pub(crate) const ALL_FEATURES: [u64; {fw}] = {};",
            words(&self.words(&all, fw))
        )
        .unwrap();
        writeln!(
            out,
            "pub(crate) const DEFAULT_FEATURES: [u64; {fw}] = {};\n",
            words(&self.words(&default, fw))
        )
        .unwrap();

        out.push_str("/// An Intel XED ISA set: a group of instructions that need the\n");
        out.push_str("/// same features.\n");
        out.push_str("#[allow(missing_docs)]\n#[repr(u16)]\n");
        out.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n");
        out.push_str("pub enum IsaSet {\n");
        for (name, _) in &self.sets {
            writeln!(out, "    {},", camel(name, "Amd")).unwrap();
        }
        out.push_str("}\n\n");
        writeln!(
            out,
            "pub(crate) static ISA_SETS: [IsaSet; {}] = [",
            self.sets.len()
        )
        .unwrap();
        for (name, _) in &self.sets {
            writeln!(out, "    IsaSet::{},", camel(name, "Amd")).unwrap();
        }
        out.push_str("];\n\n");
        writeln!(
            out,
            "pub(crate) static ISA_SET_NAMES: [&str; {}] = [",
            self.sets.len()
        )
        .unwrap();
        for (name, _) in &self.sets {
            writeln!(out, "    {name:?},").unwrap();
        }
        out.push_str("];\n\n");
        out.push_str(
            "/// Each ISA set's alternatives: the feature sets any one of which it needs.\n",
        );
        writeln!(
            out,
            "pub(crate) static ISA_SET_ALTERNATIVES: [&[[u64; {fw}]]; {}] = [",
            self.sets.len()
        )
        .unwrap();
        for (_, alts) in &self.sets {
            let items: Vec<String> = alts
                .iter()
                .map(|alt| {
                    let mut on = vec![false; self.features.len()];
                    for &f in alt {
                        on[f] = true;
                    }
                    words(&self.words(&on, fw))
                })
                .collect();
            writeln!(out, "    &[{}],", items.join(", ")).unwrap();
        }
        out.push_str("];\n\n");
        let default_sets: Vec<bool> = (0..self.sets.len())
            .map(|s| self.set_enabled(s, &default))
            .collect();
        writeln!(
            out,
            "pub(crate) const DEFAULT_ISA_SETS: [u64; {sw}] = {};\n",
            words(&self.words(&default_sets, sw))
        )
        .unwrap();

        out.push_str("/// A CPU model: a processor, a generation, or a level of the x86-64\n");
        out.push_str("/// psABI.\n");
        out.push_str("#[allow(missing_docs)]\n#[repr(u8)]\n");
        out.push_str("#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]\n");
        out.push_str("pub enum CpuModel {\n");
        for (name, _, description) in &self.models {
            writeln!(out, "    /// {description}.").unwrap();
            writeln!(out, "    {},", camel(name, "I")).unwrap();
        }
        out.push_str("}\n\n");
        let n = self.models.len();
        writeln!(out, "pub(crate) static CPU_MODELS: [CpuModel; {n}] = [").unwrap();
        for (name, _, _) in &self.models {
            writeln!(out, "    CpuModel::{},", camel(name, "I")).unwrap();
        }
        out.push_str("];\n\n");
        writeln!(out, "pub(crate) static CPU_MODEL_NAMES: [&str; {n}] = [").unwrap();
        for (name, _, _) in &self.models {
            writeln!(out, "    {name:?},").unwrap();
        }
        out.push_str("];\n\n");
        writeln!(
            out,
            "pub(crate) static CPU_MODEL_DESCRIPTIONS: [&str; {n}] = ["
        )
        .unwrap();
        for (_, _, description) in &self.models {
            writeln!(out, "    {description:?},").unwrap();
        }
        out.push_str("];\n\n");
        writeln!(
            out,
            "pub(crate) static CPU_MODEL_FEATURES: [[u64; {fw}]; {n}] = ["
        )
        .unwrap();
        for (_, feats, _) in &self.models {
            writeln!(out, "    {},", words(&self.words(&self.closure(feats), fw))).unwrap();
        }
        out.push_str("];\n\n");
    }
}

/// A name as a Rust type or variant name: `avx512-fp16` as `Avx512Fp16`,
/// `sse4.1` as `Sse4_1`; one that starts with a digit gets `prefix`
/// (`3dnow` as `Amd3dnow`).
pub fn camel(name: &str, prefix: &str) -> String {
    let mut s = String::new();
    if name.starts_with(|c: char| c.is_ascii_digit()) {
        s.push_str(prefix);
    }
    let lower = name.to_ascii_lowercase();
    for part in lower.split(|c: char| !c.is_ascii_alphanumeric()) {
        if part.is_empty() {
            continue;
        }
        if s.ends_with(|c: char| c.is_ascii_digit())
            && part.starts_with(|c: char| c.is_ascii_digit())
        {
            s.push('_');
        }
        let mut chars = part.chars();
        if let Some(c) = chars.next() {
            if s.is_empty() || !c.is_ascii_digit() {
                s.extend(c.to_uppercase());
            } else {
                s.push(c);
            }
            s.extend(chars);
        }
    }
    s
}
