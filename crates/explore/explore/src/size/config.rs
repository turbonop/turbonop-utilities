//! The data sources there are to report by, and what a configuration
//! (Bloaty's files) adds to them.

use std::path::Path;

use serde::Serialize;
use turbonop_image::Format;
use turbonop_size::custom::{Config, CustomSource, parse_config};
use turbonop_size::sources::Source;
use turbonop_size::terms;

use crate::Error;

/// What a configuration file and `texts` (each as such a file's) give
/// together: every custom source, and what the last to say so says of the
/// rest.
///
/// # Errors
///
/// If the file can't be read; if it or a text isn't a configuration, or
/// makes a data source no report can have; or if two define one source.
pub fn configuration<'a>(
    file: Option<&Path>,
    texts: impl Iterator<Item = &'a str>,
) -> Result<Config, Error> {
    let mut all = Config::default();
    if let Some(path) = file {
        let named = |e: String| Error::Request(format!("{}: {e}", path.display()));
        let text = std::fs::read_to_string(path).map_err(turbonop_program::Error::io(path))?;
        add(&mut all, parse_config(&text).map_err(named)?).map_err(named)?;
    }
    for text in texts {
        let given = |e: String| Error::Request(format!("the configuration given: {e}"));
        add(&mut all, parse_config(text).map_err(given)?).map_err(given)?;
    }
    Ok(all)
}

/// Adds what `more` gives to `all`.
fn add(all: &mut Config, more: Config) -> Result<(), String> {
    for source in more.custom_sources {
        let name = &source.name;
        if name.is_empty() || name.contains(',') {
            return Err(format!(
                "custom data source '{name}': a name is asked for in a list, so it needs one, \
                 without commas"
            ));
        }
        if all.custom_sources.iter().any(|s| &s.name == name) {
            return Err(format!("custom data source '{name}' is defined twice"));
        }
        all.custom_sources.push(source);
    }
    for (ours, theirs) in [
        (&mut all.data_sources, more.data_sources),
        (&mut all.filenames, more.filenames),
        (&mut all.base_filenames, more.base_filenames),
    ] {
        if !theirs.is_empty() {
            *ours = theirs;
        }
    }
    all.source_filter = more.source_filter.or(all.source_filter.take());
    Ok(())
}

/// The data sources there are, and what a configuration asks for.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Sources {
    /// Those every report has.
    pub sources: Vec<BuiltIn>,
    /// Those the configuration defines.
    pub custom: Vec<Custom>,
    /// The sources the configuration reports by.
    pub data_sources: Vec<String>,
    /// Its source filter.
    pub source_filter: Option<String>,
    /// The images it names, and the base images.
    pub filenames: Vec<String>,
    /// The base images.
    pub base_filenames: Vec<String>,
}

/// A data source every report has.
#[derive(Clone, Debug, Serialize)]
pub struct BuiltIn {
    /// Its name.
    pub name: &'static str,
    /// What its labels are: in the format asked about, if one is.
    pub description: &'static str,
    /// Whether that format has it: without it, bytes are labeled by section,
    /// and the description says why.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub available: Option<bool>,
    /// What they are in each format, if none is asked about.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub formats: Vec<InFormat>,
}

/// What a data source is in a format.
#[derive(Clone, Copy, Debug, Serialize)]
pub struct InFormat {
    /// The format: `PE`, `ELF`, `Mach-O`, or `WebAssembly`.
    pub format: &'static str,
    /// Whether it has it.
    pub available: bool,
    /// What its labels are, or why there are none.
    pub description: &'static str,
}

/// A data source made by rewriting another's labels.
#[derive(Clone, Debug, Serialize)]
pub struct Custom {
    /// Its name.
    pub name: String,
    /// The source whose labels it rewrites.
    pub base: &'static str,
    /// Its rules: the first that matches a label rewrites it.
    pub rewrites: Vec<Rewrite>,
}

/// A rule that rewrites labels.
#[derive(Clone, Debug, Serialize)]
pub struct Rewrite {
    /// The regular expression of the labels it is for.
    pub pattern: String,
    /// What they become (`\1` is the first group's match).
    pub replacement: String,
}

impl From<&CustomSource> for Custom {
    fn from(source: &CustomSource) -> Self {
        let rewrites = source.rewrites.iter();
        Self {
            name: source.name.clone(),
            base: source.base.name(),
            rewrites: rewrites
                .map(|(pattern, replacement)| Rewrite {
                    pattern: pattern.as_str().to_string(),
                    replacement: replacement.clone(),
                })
                .collect(),
        }
    }
}

/// The data sources there are, with `config`: as they are in every format,
/// or, if one is given, in `format`'s terms.
pub fn sources(config: &Config, format: Option<Format>) -> Sources {
    described(config, |s| format.map(|f| terms::in_format(s, f)))
}

/// The data sources there are, with `config`, in a .NET assembly's terms.
pub fn assembly_sources(config: &Config) -> Sources {
    described(config, |s| Some(terms::in_an_assembly(s)))
}

/// The data sources there are, with `config`, each as `described` has it, or
/// as it is in every format.
fn described(
    config: &Config,
    described: impl Fn(Source) -> Option<Result<&'static str, &'static str>>,
) -> Sources {
    let built_in = |s: Source| match described(s) {
        Some(found) => BuiltIn {
            name: s.name(),
            description: found.unwrap_or_else(|why| why),
            available: Some(found.is_ok()),
            formats: Vec::new(),
        },
        None => BuiltIn {
            name: s.name(),
            description: s.description(),
            available: None,
            formats: (terms::FORMATS.iter())
                .map(|&f| (f, terms::in_format(s, f)))
                .map(|(f, found)| InFormat {
                    format: terms::format_name(f),
                    available: found.is_ok(),
                    description: found.unwrap_or_else(|why| why),
                })
                .collect(),
        },
    };
    Sources {
        sources: Source::ALL.iter().map(|&s| built_in(s)).collect(),
        custom: config.custom_sources.iter().map(Custom::from).collect(),
        // (By the names they have here: a file may use an older one.)
        data_sources: config
            .data_sources
            .iter()
            .map(|name| Source::parse(name).map_or(name.clone(), |s| s.name().to_string()))
            .collect(),
        source_filter: config.source_filter.clone(),
        filenames: config.filenames.clone(),
        base_filenames: config.base_filenames.clone(),
    }
}
